#!/usr/bin/env python3
"""Screenshots for the README, from a real install in QEMU (run on a Debian 13 build machine).

  python3 -I packaging/screenshots/capture.py <installer.iso> <out dir>

1. Boots the installer ISO with legacy BIOS (as on Proxmox), 256 MB and a blank 1 GB
   disk, and captures the screen at each step: boot menu, disk choice, confirmation,
   writing, done (out/installer-*.png).
2. Boots the installed disk and captures the console menu (out/console-menu.png).
3. Loads the synthetic tests/fixtures/pfsense-sample.xml through the serial console
   (import, admin password, apply), signs in to the web interface and saves pages as
   HTML (out/pages/*.html). packaging/screenshots/render.sh turns those into PNGs.

Nothing here is real: the sample config uses example.test and 10.x networks.
The screen is captured with QEMU's screendump; keys go in through the monitor.
"""
import base64, gzip, http.client, json, os, re, secrets, socket, ssl, struct, subprocess, sys, tempfile, time, urllib.parse, zlib

iso, out = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
repo = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
os.makedirs(os.path.join(out, "pages"), exist_ok=True)
work = tempfile.mkdtemp(prefix="vsfw-shots-")
disk = f"{work}/disk.qcow2"
subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", disk, "1G"], check=True)
kvm = ["-enable-kvm", "-cpu", "host"] if os.access("/dev/kvm", os.W_OK) else []
t0 = time.time()

def step(msg):
    print(f"[{time.time() - t0:6.0f} s] {msg}", flush=True)

class VM:
    def __init__(self, extra):
        self.dir = tempfile.mkdtemp(dir=work)
        self.p = subprocess.Popen(["qemu-system-x86_64", *kvm, "-m", "256", "-smp", "2", "-machine", "q35",
            "-drive", f"file={disk},if=none,id=d0", "-device", "virtio-blk-pci,drive=d0,bootindex=1,addr=0x5", *extra,
            "-display", "none", "-monitor", f"unix:{self.dir}/mon,server=on,wait=off",
            "-serial", f"unix:{self.dir}/ser,server=on,wait=off"])
        for _ in range(50):
            if os.path.exists(f"{self.dir}/ser") and os.path.exists(f"{self.dir}/mon"):
                break
            time.sleep(0.2)
        time.sleep(0.5)
        self.mon = socket.socket(socket.AF_UNIX); self.mon.connect(f"{self.dir}/mon")
        self.ser = socket.socket(socket.AF_UNIX); self.ser.connect(f"{self.dir}/ser")
        self.buf = ""
        self.log = open(f"{self.dir}/serial.log", "w")

    def cmd(self, c):
        self.mon.sendall((c + "\n").encode()); time.sleep(0.3)
        self.mon.settimeout(0.2)
        try:
            while self.mon.recv(65536):
                pass
        except socket.timeout:
            pass

    def keys(self, text):
        names = {" ": "spc", "\n": "ret", "-": "minus", ".": "dot", "/": "slash"}
        for ch in text:
            self.cmd("sendkey " + names.get(ch, ch))

    def shot(self, name):
        ppm = f"{self.dir}/s.ppm"
        if os.path.exists(ppm):
            os.remove(ppm)
        self.cmd(f"screendump {ppm}")
        for _ in range(50):
            if os.path.exists(ppm) and os.path.getsize(ppm) > 100:
                break
            time.sleep(0.1)
        time.sleep(0.3)
        d = open(ppm, "rb").read()
        magic, dims, maxv, px = d.split(b"\n", 3)
        w, h = map(int, dims.split())
        # Twice the size, pixel for pixel, so the text stays sharp on high-density screens.
        rows = []
        for y in range(h):
            line = px[y * w * 3:(y + 1) * w * 3]
            big = b"".join(line[i:i + 3] * 2 for i in range(0, len(line), 3))
            rows += [b"\x00" + big] * 2
        def chunk(t, b):
            return struct.pack(">I", len(b)) + t + b + struct.pack(">I", zlib.crc32(t + b) & 0xffffffff)
        png = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w * 2, h * 2, 8, 2, 0, 0, 0))
               + chunk(b"IDAT", zlib.compress(b"".join(rows), 9)) + chunk(b"IEND", b""))
        open(os.path.join(out, name + ".png"), "wb").write(png)
        step(f"{name}.png ({w}x{h})")

    def expect(self, pattern, timeout=120):
        end = time.time() + timeout
        while time.time() < end:
            m = re.search(pattern, self.buf, re.S)
            if m:
                text = self.buf[:m.end()]
                self.buf = self.buf[m.end():]
                return m, text
            self.ser.settimeout(max(0.1, end - time.time()))
            try:
                data = self.ser.recv(4096).decode("utf-8", "replace")
            except socket.timeout:
                continue
            self.log.write(data); self.log.flush()
            self.buf += data
        raise SystemExit(f"timeout waiting for {pattern!r}; serial log: {self.log.name}")

    def send(self, text):
        time.sleep(0.2)
        self.ser.sendall(text.encode())

    def stop(self):
        if self.p.poll() is None:
            self.p.kill()

# 1. The installer, on the screen (first boot menu entry).
vm = VM(["-drive", f"file={iso},if=none,id=cd,media=cdrom,readonly=on", "-device", "ide-cd,drive=cd,bus=ide.1,bootindex=2"])
try:
    vm.expect(r"executed automatically in", 120)   # the countdown under GRUB's menu, on the serial port too
    time.sleep(1)
    vm.cmd("sendkey down"); vm.cmd("sendkey up")   # stops the countdown
    time.sleep(1)
    vm.shot("installer-1-boot-menu")
    vm.cmd("sendkey ret")
    time.sleep(45)
    vm.shot("installer-2-disks")
    vm.keys("1\n")
    time.sleep(2)
    vm.shot("installer-3-confirm")
    vm.keys("yes\n")
    time.sleep(10)
    vm.shot("installer-4-writing")
    time.sleep(60)
    vm.shot("installer-5-done")
    vm.keys("off\n")
    vm.p.wait(60)
finally:
    vm.stop()

# 2. The installed system: the console menu on the screen.
vm = VM(["-netdev", "user,id=wan", "-device", "virtio-net-pci,netdev=wan,addr=0x2",   # enp0s2
         "-netdev", "user,id=lan,net=10.20.30.0/24,host=10.20.30.2,dhcpstart=10.20.30.200,hostfwd=tcp:127.0.0.1:18446-10.20.30.1:443",
         "-device", "virtio-net-pci,netdev=lan,addr=0x3"])   # enp0s3
try:
    vm.expect(r"Select: ", 900)

    # 3. The sample configuration, through the serial console's shell.
    vm.send("s\n")
    vm.expect(r"Type exit", 30)
    time.sleep(1)
    xml = open(os.path.join(repo, "tests/fixtures/pfsense-sample.xml"), "rb").read()
    b64 = base64.b64encode(gzip.compress(xml, 9)).decode()
    vm.send("stty -echo; rm -f /tmp/s.b64\n")
    for i in range(0, len(b64), 200):
        vm.send(f"echo {b64[i:i + 200]} >> /tmp/s.b64\n")
    pw = secrets.token_urlsafe(12)
    vm.send("stty echo; base64 -d /tmp/s.b64 | gunzip > /tmp/s.xml"
            " && vsfw import /tmp/s.xml --map vtnet1=enp0s2 --map vtnet0=enp0s3 -o /etc/vsfw/config.toml"
            " && sed -i '/^\\[system\\]/,/^\\[/ s/^hostname = .*/hostname = \"firewall\"/' /etc/vsfw/config.toml"
            # The VM's WAN is QEMU's private 10.0.2.0/24: blocking private sources there would
            # drop the gateway's replies. The sample's monitor address (192.0.2.53) answers
            # nothing; the gateway itself is monitored instead.
            " && sed -i -e '0,/^block_private = true/ s//block_private = false/' -e '/^monitor_ip4 = /d' /etc/vsfw/config.toml"
            "; grep -A3 '^\\[system\\]' /etc/vsfw/config.toml; echo IMPORT-DONE\n")
    m, text = vm.expect(r"[\r\n]IMPORT-DONE", 60)
    step("imported the sample configuration")
    vm.send(f"stty -echo; printf '%s\\n' '{pw}' | vsfw passwd admin; stty echo; echo PW-DONE\n")
    vm.expect(r"[\r\n]PW-DONE", 60)
    vm.send("vsfw apply >/tmp/apply.log 2>&1; vsfw confirm; tail -3 /tmp/apply.log; echo APPLY-DONE\n")
    m, text = vm.expect(r"[\r\n]APPLY-DONE", 600)
    if "rolled back" in text:
        raise SystemExit("the sample configuration did not apply; see /var/lib/vsfw/apply/last.log in the VM")
    step("applied: " + " | ".join(l.strip() for l in text.splitlines()[-4:-1]))
    # Some traffic for the graphs, and a minute for the gateway monitor and graphs to fill.
    # The console menu on the screen, redrawn now that the ports are assigned and up.
    vm.send("printf '\\033[H\\033[2J' > /dev/tty1; echo CLEAR-DONE\n")
    vm.expect(r"[\r\n]CLEAR-DONE", 30)
    vm.cmd("sendkey ret")
    time.sleep(5)
    vm.shot("console-menu")
    vm.send("ping -c 30 -i 0.2 10.0.2.2 | tail -2; echo PING-DONE\n")
    m, text = vm.expect(r"[\r\n]PING-DONE", 120)
    step("ping 10.0.2.2: " + " | ".join(l.strip() for l in text.splitlines()[-3:-1]))
    time.sleep(60)

    # The web interface from the LAN side.
    ctx = ssl._create_unverified_context()
    c = http.client.HTTPSConnection("127.0.0.1", 18446, context=ctx, timeout=60)
    c.request("GET", "/login"); r = c.getresponse(); login_page = r.read().decode()
    open(os.path.join(out, "pages", "login.html"), "w").write(login_page)
    body = urllib.parse.urlencode({"username": "admin", "password": pw})
    c.request("POST", "/login", body, {"Content-Type": "application/x-www-form-urlencoded", "Origin": "https://127.0.0.1:18446"})
    r = c.getresponse(); r.read()
    cookie = (r.getheader("set-cookie") or "").split(";")[0]
    if not cookie:
        raise SystemExit(f"login failed: {r.status}")
    pages = {"dashboard": "/", "rules": "/firewall/rules/lan", "aliases": "/firewall/aliases", "forwards": "/firewall/forwards",
             "interfaces": "/interfaces", "dhcp": "/services/dhcp/lan", "traffic": "/status/traffic", "services": "/status/services",
             "backup": "/system/backup", "ping": "/diagnostics/ping"}
    for name, path in pages.items():
        c.request("GET", path, headers={"Cookie": cookie}); r = c.getresponse(); html = r.read().decode()
        open(os.path.join(out, "pages", name + ".html"), "w").write(html)
        step(f"saved {path}: {r.status}")
    json.dump({"login": "/login", **pages}, open(os.path.join(out, "pages", "index.json"), "w"), indent=1)
    # The data behind the traffic charts on the saved pages (render.sh serves it back).
    os.makedirs(os.path.join(out, "pages", "data"), exist_ok=True)
    charts = set()
    for name in pages:
        html = open(os.path.join(out, "pages", name + ".html")).read()
        for tag in re.findall(r"<[^>]*data-dev=[^>]*>", html):
            dev, rng = re.search(r'data-dev="([^"]+)"', tag), re.search(r'data-range="([^"]+)"', tag)
            if dev and rng:
                charts.add((dev.group(1), rng.group(1)))
    for dev, rng in sorted(charts):
        c.request("GET", f"/status/traffic/data?dev={urllib.parse.quote(dev)}&range={rng}", headers={"Cookie": cookie})
        r = c.getresponse()
        open(os.path.join(out, "pages", "data", f"{dev}__{rng}.json"), "wb").write(r.read())
    step(f"saved data for {len(charts)} charts")
finally:
    vm.stop()
os.remove(disk)   # a few hundred MB, often on a tmpfs /tmp
print(f"work dir (serial logs): {work}")
