#!/usr/bin/env python3
"""Update test: an installed vsfw finds the latest GitHub release and installs it.

  python3 -I packaging/image/update-test.py <bios .qcow2> <test .deb>

<test .deb> is the build under test, with a version older than the latest published
release (VSFW_VERSION=<older> sh packaging/build-deb.sh). In QEMU (SeaBIOS, 256 MB),
on a copy-on-write overlay of the image:
1. the sample configuration (tests/fixtures) is imported and applied, so the vsfw
   services run;
2. the test package is installed over the image's vsfw: every running service that
   runs the vsfw binary must restart;
3. `vsfw updates check` must find the latest release on GitHub, newer than the test
   build; System > Updates must offer it (the page is saved as updates.html);
4. "Install all now" in the web interface must download the release's package,
   verify it against SHA256SUMS and install it: vsfw --version must then report it.
Needs internet access (GitHub) through QEMU's user network.
"""
import base64, gzip, http.client, json, os, re, secrets, shutil, socket, ssl, subprocess, sys, tempfile, time, urllib.parse

image, deb = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
repo = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
work = tempfile.mkdtemp(prefix="vsfw-update-")
os.makedirs(f"{work}/share")
shutil.copy(deb, f"{work}/share/")
disk = f"{work}/disk.qcow2"
# 1 GB, as installed: the image itself (330 MB) has no room for apt's package lists.
subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", image, disk, "1G"], check=True)
kvm = ["-enable-kvm", "-cpu", "host"] if os.access("/dev/kvm", os.W_OK) else []
t0 = time.time()
port = 18447

def step(msg):
    print(f"[{time.time() - t0:6.0f} s] {msg}", flush=True)

sock = f"{work}/ser"
qemu = subprocess.Popen(["qemu-system-x86_64", *kvm, "-m", "256", "-smp", "2", "-machine", "q35",
    "-drive", f"file={disk},if=none,id=d0", "-device", "virtio-blk-pci,drive=d0,bootindex=1,addr=0x5",
    # The test package, on a read-only FAT disk made from a folder.
    "-drive", f"file=fat:{work}/share,format=raw,if=none,id=d1,readonly=on", "-device", "virtio-blk-pci,drive=d1,addr=0x6",
    "-netdev", "user,id=wan", "-device", "virtio-net-pci,netdev=wan,addr=0x2",
    "-netdev", f"user,id=lan,net=10.20.30.0/24,host=10.20.30.2,dhcpstart=10.20.30.200,hostfwd=tcp:127.0.0.1:{port}-10.20.30.1:443",
    "-device", "virtio-net-pci,netdev=lan,addr=0x3",
    "-display", "none", "-monitor", "none", "-serial", f"unix:{sock},server=on,wait=off"])
for _ in range(50):
    if os.path.exists(sock):
        break
    time.sleep(0.2)
time.sleep(0.5)
ser = socket.socket(socket.AF_UNIX); ser.connect(sock)
log = open(f"{work}/serial.log", "w")
buf = ""

def expect(pattern, timeout):
    global buf
    end = time.time() + timeout
    while time.time() < end:
        m = re.search(pattern, buf, re.S)
        if m:
            text = buf[:m.end()]
            buf = buf[m.end():]
            return m, text
        ser.settimeout(max(0.1, end - time.time()))
        try:
            data = ser.recv(4096).decode("utf-8", "replace")
        except socket.timeout:
            continue
        log.write(data); log.flush()
        buf += data
    raise SystemExit(f"timeout waiting for {pattern!r}; serial log: {log.name}")

def run(cmd, timeout=120):
    """Run a shell command in the VM; return its output (without the echo)."""
    tag = secrets.token_hex(4)
    time.sleep(0.2)
    # The markers as printed, not as echoed with the command line ("echo B-..").
    ser.sendall(f"echo B-{tag}; {cmd}; echo; echo E-{tag}\n".encode())
    expect(rf"(^|[\r\n])B-{tag}[\r\n]", timeout)
    m, text = expect(rf"[\r\n]E-{tag}", timeout)
    return text.rsplit(f"E-{tag}", 1)[0].replace("\r", "").strip()

def pids():
    units = run("systemctl list-units --type=service --state=running --plain --no-legend 'vsfw-*' | awk '{print $1}'").split()
    # Not the console menus (this shell runs in one): the package leaves them alone.
    return {u: run(f"systemctl show -p MainPID --value {u}") for u in units
            if not u.startswith("vsfw-console@") and "/usr/sbin/vsfw " in run(f"systemctl show -p ExecStart --value {u}")}

ok = False
try:
    expect(r"Select: ", 900)
    ser.sendall(b"s\n")
    expect(r"Type exit", 30)
    time.sleep(1)
    run("stty -echo; export SYSTEMD_PAGER= PAGER=cat")
    # 1. The sample configuration (as in packaging/screenshots/capture.py).
    xml = open(os.path.join(repo, "tests/fixtures/pfsense-sample.xml"), "rb").read()
    b64 = base64.b64encode(gzip.compress(xml, 9)).decode()
    for i in range(0, len(b64), 200):
        run(f"echo {b64[i:i + 200]} >> /tmp/s.b64")
    run("base64 -d /tmp/s.b64 | gunzip > /tmp/s.xml && vsfw import /tmp/s.xml --map vtnet1=enp0s2 --map vtnet0=enp0s3 -o /etc/vsfw/config.toml"
        " && sed -i -e '0,/^block_private = true/ s//block_private = false/' -e '/^monitor_ip4 = /d' /etc/vsfw/config.toml >/dev/null 2>&1")
    pw = secrets.token_urlsafe(12)
    run(f"printf '%s\\n' '{pw}' | vsfw passwd admin >/dev/null")
    out = run("vsfw apply >/tmp/apply.log 2>&1; vsfw confirm; tail -1 /tmp/apply.log", 600)
    if "rolled back" in out.lower():
        raise SystemExit(f"the sample configuration did not apply: {out}")
    step(f"sample configuration applied; {run('vsfw --version')}")

    # 2. The package under test, over the image's vsfw.
    before = pids()
    if not before:
        raise SystemExit("no vsfw services are running")
    out = run(f"mount -o ro /dev/vdb1 /mnt && DEBIAN_FRONTEND=noninteractive apt-get install -y -q --allow-downgrades /mnt/{os.path.basename(deb)} 2>&1 | tail -3", 300)
    step(f"test package installed: {run('vsfw --version')}")
    after = pids()
    same = [u for u in before if after.get(u) == before[u]]
    if same:
        raise SystemExit(f"still running the old binary after the package install: {same} ({before} -> {after})")
    step(f"restarted with it: {', '.join(sorted(before))}")

    # 3. The release check.
    out = run("vsfw updates check 2>&1 | grep -v '^\\(Get\\|Hit\\|Ign\\):' | tail -12", 300)
    step(f"check: {out.splitlines()[-1] if out else '(no output)'}")
    if "is available" not in out:
        print(out)
        print(run("cat /etc/resolv.conf; getent hosts api.github.com deb.debian.org; ls -la /var/lib/vsfw"))
    state = json.loads(run("cat /var/lib/vsfw/release.json"))
    latest = (state.get("latest") or {}).get("version")
    if not latest or state.get("error"):
        raise SystemExit(f"the release check failed: {state}")
    if "is available" not in out:
        raise SystemExit(f"release {latest} is not offered as an update: {out}")

    ctx = ssl._create_unverified_context()
    c = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=60)
    origin = {"Origin": f"https://127.0.0.1:{port}"}
    c.request("POST", "/login", urllib.parse.urlencode({"username": "admin", "password": pw}),
              {"Content-Type": "application/x-www-form-urlencoded", **origin})
    r = c.getresponse(); r.read()
    cookie = (r.getheader("set-cookie") or "").split(";")[0]
    if not cookie:
        raise SystemExit(f"login failed: {r.status}")
    hdr = {"Cookie": cookie}
    c.request("GET", "/system/updates", headers=hdr); r = c.getresponse(); page = r.read().decode()
    open(f"{work}/updates.html", "w").write(page)
    if latest not in page or "update available" not in page or "Install all now" not in page:
        raise SystemExit(f"System > Updates does not offer {latest} (saved: {work}/updates.html)")
    step(f"System > Updates offers {latest}")

    # 4. "Install all now", from the web interface.
    c.request("POST", "/system/updates/install", "", {"Content-Type": "application/x-www-form-urlencoded", **origin, **hdr})
    r = c.getresponse(); r.read()
    step(f"install started: HTTP {r.status}")
    end = time.time() + 1800
    while time.time() < end:
        time.sleep(10)
        state = run("systemctl is-active vsfw-upgrade-now 2>/dev/null")
        if state != "active" and state != "activating":
            break
    out = run("journalctl -u vsfw-upgrade-now --no-pager -o cat | grep -E 'Checksum|vsfw updated|Error|failed' | tail -5")
    step("install log: " + " | ".join(out.splitlines()))
    version = run("vsfw --version")
    if version != f"vsfw {latest}":
        raise SystemExit(f"after the update: {version}, expected vsfw {latest}")
    step(f"updated: {version}; package {run('dpkg-query -W vsfw')}")
    ok = True
finally:
    qemu.kill()
    os.remove(disk)
    print(f"work dir (serial log, updates.html): {work}")
sys.exit(0 if ok else 1)
