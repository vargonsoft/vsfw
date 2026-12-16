## Downloads

| File | What it is |
|---|---|
| `vsfw-@V@-x86_64.iso` | The installer: for a PC (CD or USB drive) or a virtual machine; BIOS or UEFI |
| `vsfw_@V@_amd64.deb` | The package, for an existing Debian 13 (trixie) system on x86-64 |
| `vsfw-@V@-x86_64-bios.qcow2` | Disk image for legacy BIOS (Proxmox's default, SeaBIOS; the one to use on Proxmox) |
| `vsfw-@V@-x86_64-bios.raw.zst` | The same image as a raw disk, compressed with zstd |
| `vsfw-@V@-x86_64-uefi.qcow2` | Disk image for UEFI firmware (OVMF, with an EFI disk without pre-enrolled keys) |
| `vsfw-@V@-x86_64-uefi.raw.zst` | The same image as a raw disk, compressed with zstd |
| `SHA256SUMS` | SHA-256 checksums of the files above |

Check the downloads with `sha256sum -c --ignore-missing SHA256SUMS`. The checksums are not signed yet.

**Disk images:** the qcow2 images are 1 GB and the raw images 512 MB; the root partition grows to fill a larger disk at first boot.

**Requirements:** 256 MB of RAM at least, 512 MB recommended; a 512 MB disk (1 GB recommended); two network ports, or one with VLANs.

## Tested

Built and tested by GitHub Actions: the images booted in QEMU (UEFI and SeaBIOS, 256 MB) at their own size, set up from the console, applied, signed in to the web interface, and restarted (the boot settings checked after the restart); the ISO installed from a CD (UEFI and SeaBIOS) and from a USB drive (SeaBIOS), then the installed disk through the same test.
