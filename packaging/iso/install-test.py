#!/usr/bin/env python3
"""Install vsfw from the installer ISO in QEMU (256 MB, a blank 1 GB disk), through the
serial console, then boot the installed disk with packaging/image/smoke-test.py.

  python3 -I packaging/iso/install-test.py target/release/<ver>/vsfw-<ver>-x86_64.iso
  python3 -I packaging/iso/install-test.py --bios target/release/<ver>/vsfw-<ver>-x86_64.iso

--bios boots with QEMU's legacy BIOS (SeaBIOS) instead of UEFI firmware, so the
installer writes the bios image. --usb attaches the ISO as a USB drive (as written
with dd) in place of a CD drive. Needs qemu-system-x86, qemu-utils, and ovmf for UEFI.
"""
import os, re, shutil, socket, subprocess, sys, tempfile, time

bios = "--bios" in sys.argv[1:]
usb = "--usb" in sys.argv[1:]
iso = os.path.abspath([a for a in sys.argv[1:] if not a.startswith("--")][0])
here = os.path.dirname(os.path.abspath(__file__))
work = tempfile.mkdtemp(prefix="vsfw-install-")
disk = f"{work}/disk.qcow2"
sock_path = os.path.join(work, "serial")
log = open(os.path.join(work, "serial.log"), "w")
subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", disk, "1G"], check=True)
firmware = []
if not bios:
    shutil.copy("/usr/share/OVMF/OVMF_VARS_4M.fd", f"{work}/vars.fd")
    firmware = ["-drive", "if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd",
                "-drive", f"if=pflash,format=raw,file={work}/vars.fd"]
kvm = ["-enable-kvm", "-cpu", "host"] if os.access("/dev/kvm", os.W_OK) else []
qemu = subprocess.Popen(["qemu-system-x86_64", *kvm, "-m", "256", "-smp", "2", "-machine", "q35",
    *firmware,
    # The blank disk first in the boot order, as a VM would be set up: it falls through to the CD.
    # A USB drive goes first instead, as when it is picked in a PC's boot menu: SeaBIOS
    # counts it as a hard disk and boots only the first hard disk.
    "-drive", f"file={disk},if=none,id=d0", "-device", f"virtio-blk-pci,drive=d0,bootindex={2 if usb else 1}",
    *(["-device", "qemu-xhci,id=xhci",
       "-drive", f"file={iso},if=none,id=usb,format=raw,readonly=on", "-device", "usb-storage,bus=xhci.0,drive=usb,bootindex=1"]
      if usb else
      ["-drive", f"file={iso},if=none,id=cd,media=cdrom,readonly=on", "-device", "ide-cd,drive=cd,bus=ide.1,bootindex=2"]),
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
            text = buf[:m.end()]
            buf = buf[m.end():]
            return m, text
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

ok = False
try:
    # GRUB: the second entry talks to the serial port.
    expect(r"serial console", 120)
    step("boot menu up")
    time.sleep(1)
    send("\x1b[B"); send("\r")
    expect(r"vsfw \S+ installer", 120)
    m, _ = expect(r"Firmware: (\w+)\. Image: (\S+)\.\r?\n", 120)
    step(f"installer up: firmware {m.group(1)}, image {m.group(2)}")
    want = "bios" if bios else "uefi"
    if m.group(1) != want:
        raise SystemExit(f"installer saw firmware {m.group(1)}, expected {want}")
    m, text = expect(r"Install vsfw on which disk\? \[1-(\d+), q to quit\]: ", 60)
    rows = re.findall(r"^\s+(\d+)\) (\S+)\s+(.*?)\r?$", text, re.M)
    step(f"disks offered: {[(n, d) for n, d, _ in rows]}")
    if [d for _, d, _ in rows if d != "vda"]:
        raise SystemExit("the installer offered a disk other than the blank one (the installation media?)")
    choice = [n for n, d, _ in rows if d == "vda"]
    if not choice:
        raise SystemExit("the blank disk vda was not offered")
    send(choice[0] + "\r")
    expect(r"Type yes to continue", 30)
    send("yes\r")
    expect(r"Writing ", 30)
    step("writing")
    expect(r"Verified\.", 900)
    m, _ = expect(r"vsfw (\S+) is installed on /dev/(\w+)\.", 30)
    step(f"installed {m.group(1)} on /dev/{m.group(2)}, checksum verified")
    expect(r"> ", 30)
    send("off\r")
    qemu.wait(60)
    step("powered off")
    ok = True
finally:
    if qemu.poll() is None:
        qemu.kill()
    print(f"serial log: {log.name}")

if ok:
    # The installed disk, without the ISO, through the image smoke test (setup, apply, web login).
    step("booting the installed disk")
    r = subprocess.run([sys.executable, "-I", os.path.join(here, "..", "image", "smoke-test.py"),
                        *(["--bios"] if bios else []), disk])
    os.remove(disk)   # a few hundred MB, often on a tmpfs /tmp
    sys.exit(r.returncode)
os.remove(disk)
