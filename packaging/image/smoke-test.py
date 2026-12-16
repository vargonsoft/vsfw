#!/usr/bin/env python3
"""Boot a vsfw image in QEMU (UEFI, 256 MB, two NICs) and set it up through the
serial console menu, then sign in to the web interface from the LAN side; restart it
and check that the boot settings applied (the connection table's size).

  python3 -I packaging/image/smoke-test.py target/image/vsfw-<ver>-x86_64-uefi.qcow2
  python3 -I packaging/image/smoke-test.py --bios target/image/vsfw-<ver>-x86_64-bios.qcow2

--bios boots with QEMU's legacy BIOS (SeaBIOS) instead of UEFI firmware.
Needs qemu-system-x86, and ovmf for UEFI. Without KVM it runs emulated (a few minutes).
"""
import os, re, secrets, shutil, socket, ssl, subprocess, sys, tempfile, time, urllib.parse, http.client

bios = "--bios" in sys.argv[1:]
image = os.path.abspath([a for a in sys.argv[1:] if a != "--bios"][0])
work = tempfile.mkdtemp(prefix="vsfw-smoke-")
sock_path = os.path.join(work, "serial")
log = open(os.path.join(work, "serial.log"), "w")
# The image's own size (1 GiB), as a VM made from it gets.
subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", "-b", image, "-F", "qcow2", f"{work}/disk.qcow2"], check=True)
firmware = []
if not bios:
    shutil.copy("/usr/share/OVMF/OVMF_VARS_4M.fd", f"{work}/vars.fd")
    firmware = ["-drive", "if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd",
                "-drive", f"if=pflash,format=raw,file={work}/vars.fd"]
kvm = ["-enable-kvm", "-cpu", "host"] if os.access("/dev/kvm", os.W_OK) else []
qemu = subprocess.Popen(["qemu-system-x86_64", *kvm, "-m", "256", "-smp", "2", "-machine", "q35",
    *firmware,
    "-drive", f"file={work}/disk.qcow2,if=virtio",
    "-netdev", "user,id=wan", "-device", "virtio-net-pci,netdev=wan",
    "-netdev", "user,id=lan,net=192.168.1.0/24,host=192.168.1.2,dhcpstart=192.168.1.200,hostfwd=tcp:127.0.0.1:18445-192.168.1.1:443",
    "-device", "virtio-net-pci,netdev=lan",
    "-display", "none", "-monitor", "none", "-serial", f"unix:{sock_path},server=on,wait=off"])
for _ in range(50):
    if os.path.exists(sock_path):
        break
    time.sleep(0.2)
s = socket.socket(socket.AF_UNIX)
s.connect(sock_path)
buf = ""
t0 = time.time()

def expect(pattern, timeout=120):
    global buf
    end = time.time() + timeout
    while time.time() < end:
        m = re.search(pattern, buf, re.S)
        if m:
            buf = buf[m.end():]
            return m
        s.settimeout(max(0.1, end - time.time()))
        try:
            data = s.recv(4096).decode("utf-8", "replace")
        except socket.timeout:
            continue
        log.write(data); log.flush()
        buf += data
    raise SystemExit(f"timeout waiting for {pattern!r}; serial log: {log.name}")

def send(text):
    time.sleep(0.3)
    s.sendall(text.encode())

def step(msg):
    print(f"[{time.time() - t0:6.0f} s] {msg}", flush=True)

try:
    expect(r"Select: ", 900)
    step("console menu up")
    send("1\n")
    m = expect(r"Network ports on this system:\r?\n(.*?)\r?\nEnter a port", 60)
    nics = [l.split()[0] for l in m.group(1).splitlines() if l.strip()]
    step(f"ports: {nics}")
    for n in nics[:2]:
        expect(r"\]: ")
        send(n + "\n")
    expect(r"Save\? \[y/N\] "); send("y\n")
    expect(r"Saved"); expect(r"Press Enter"); send("\n")
    expect(r"Select: "); send("3\n")
    pw = secrets.token_urlsafe(12)
    expect(r"User \[admin\]: "); send("\n")
    expect(r"Create it\? \[y/N\] "); send("y\n")
    expect(r"New password: "); send(pw + "\n")
    expect(r"Repeat the password: "); send(pw + "\n")
    expect(r"Saved"); expect(r"Press Enter"); send("\n")
    step("admin user created")
    expect(r"Select: "); send("5\n")
    expect(r"Keep the change\? \[y/N\] ", 600); send("y\n")
    expect(r"Changes kept", 120); expect(r"Press Enter"); send("\n")
    step("applied and kept")
    expect(r"Select: "); send("s\n")
    expect(r"Type exit"); time.sleep(2)
    send("echo; free -m; df -h / /boot/efi /run; du -sh /usr; systemctl is-active vsfw vsfw-dnsmasq vsfw-chrony vsfw-gwmon vsfw-dnswatch ssh; "
         "systemctl --failed --no-legend; ip -br addr; nft list tables; echo END-OF-CHECKS\n")
    m = expect(r"echo END-OF-CHECKS\r?\n(.*?)END-OF-CHECKS", 120)
    print(m.group(1).replace("\r", ""))
    send("exit\n")
    expect(r"Select: ")
    # Web interface from the LAN side (forwarded to 192.168.1.1:443).
    ctx = ssl._create_unverified_context()
    c = http.client.HTTPSConnection("127.0.0.1", 18445, context=ctx, timeout=30)
    c.request("GET", "/login"); r = c.getresponse(); r.read()
    step(f"GET /login: {r.status}")
    body = urllib.parse.urlencode({"username": "admin", "password": pw})
    c.request("POST", "/login", body, {"Content-Type": "application/x-www-form-urlencoded", "Origin": "https://127.0.0.1:18445"})
    r = c.getresponse(); r.read()
    step(f"POST /login: {r.status} -> {r.getheader('location')}")
    cookie = (r.getheader("set-cookie") or "").split(";")[0]
    c.request("GET", "/", headers={"Cookie": cookie}); r = c.getresponse(); page = r.read().decode()
    step(f"dashboard: {r.status}, {'signed in' if 'Log out' in page else 'NOT signed in'}")
    # A restart with the configuration in place: the boot settings must apply in full
    # (the connection table's size needs nf_conntrack loaded before systemd-sysctl).
    send("s\n"); expect(r"Type exit"); time.sleep(1)
    send("systemctl reboot\n")
    expect(r"Select: ", 900)
    step("restarted: console menu up")
    send("s\n"); expect(r"Type exit"); time.sleep(2)
    send("echo; echo ct=$(cat /proc/sys/net/netfilter/nf_conntrack_max); systemctl is-active vsfw vsfw-dnsmasq; systemctl --failed --no-legend; echo END-OF-CHECKS\n")
    m = expect(r"echo END-OF-CHECKS\r?\n(.*?)END-OF-CHECKS", 120)
    print(m.group(1).replace("\r", ""))
    ct = re.search(r"ct=(\d+)", m.group(1))
    step(f"after the restart: connection table size {ct.group(1) if ct else '?'}")
    if not ct or ct.group(1) != "65536":
        raise SystemExit(f"connection table size after a restart: {ct.group(1) if ct else 'unknown'}, not 65536")
    send("exit\n")
finally:
    qemu.kill()
    print(f"serial log: {log.name}")
