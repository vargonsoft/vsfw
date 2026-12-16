//! WiFi cards whose driver needs firmware, and which Debian package has it.
//!
//! A card without its firmware often has no network device at all, so the cards are found
//! on the buses: PCI network controllers of the "other" (wireless) class and USB
//! interfaces of the vendor-specific class. Each one's driver (the bound one, or the
//! one modprobe would load for its modalias) counts only when it is a WiFi driver
//! (kernel/drivers/net/wireless); its firmware files (modinfo) tell whether the
//! firmware is installed and which package has it. Nothing here needs root.

use std::path::{Path, PathBuf};
use std::process::Command;

pub const FIRMWARE_DIR: &str = "/usr/lib/firmware";

#[derive(Debug, Clone, PartialEq)]
pub struct Need {
    /// "pci" or "usb".
    pub bus: String,
    /// The device's name on its bus: 0000:03:00.0, 1-2:1.0.
    pub id: String,
    /// Vendor and product: 8086:2723.
    pub ids: String,
    pub module: String,
    /// Whether the driver is bound to the card.
    pub bound: bool,
    pub package: &'static str,
    /// None of the driver's firmware files is present.
    pub missing: bool,
}

/// What modinfo says of a module: its file and its firmware files.
pub struct ModInfo {
    pub filename: String,
    pub firmware: Vec<String>,
}

pub fn parse_modinfo(text: &str) -> ModInfo {
    let mut m = ModInfo { filename: String::new(), firmware: vec![] };
    for l in text.lines() {
        if let Some((k, v)) = l.split_once(':') {
            match k.trim() {
                "filename" => m.filename = v.trim().to_string(),
                "firmware" => m.firmware.push(v.trim().to_string()),
                _ => {}
            }
        }
    }
    m
}

/// The Debian package (trixie) with a firmware file, by its directory or name.
pub fn package_of(file: &str) -> &'static str {
    let f = file.trim_start_matches('/');
    let pre = |p: &[&str]| p.iter().any(|x| f.starts_with(x));
    if pre(&["iwlwifi-"]) {
        "firmware-iwlwifi"
    } else if pre(&["rtw88/", "rtw89/", "rtlwifi/", "rtl_bt/", "rtl8"]) {
        "firmware-realtek"
    } else if pre(&["ath9k_htc/"]) {
        "firmware-ath9k-htc"
    } else if pre(&["carl9170"]) {
        "firmware-carl9170"
    } else if pre(&["ath10k/", "ath11k/", "ath12k/", "ath6k/", "ath3k", "htc_"]) {
        "firmware-atheros"
    } else if pre(&["mediatek/", "mt7", "rt2", "rt3", "rt73"]) {
        "firmware-mediatek"
    } else if pre(&["brcm/", "cypress/"]) {
        "firmware-brcm80211"
    } else if pre(&["mrvl/", "libertas/"]) {
        "firmware-libertas"
    } else if pre(&["ti-connectivity/"]) {
        "firmware-ti-connectivity"
    } else {
        "firmware-misc-nonfree"
    }
}

/// The package most of a driver's firmware files are in (the free ath9k_htc and carl9170
/// packages first: they replace the non-free files).
pub fn package_for(files: &[String]) -> &'static str {
    let mut count: Vec<(&'static str, usize)> = vec![];
    for f in files {
        let p = package_of(f);
        if matches!(p, "firmware-ath9k-htc" | "firmware-carl9170") {
            return p;
        }
        match count.iter_mut().find(|c| c.0 == p) {
            Some(c) => c.1 += 1,
            None => count.push((p, 1)),
        }
    }
    count.iter().max_by_key(|c| c.1).map(|c| c.0).unwrap_or("firmware-misc-nonfree")
}

fn present(dir: &Path, file: &str) -> bool {
    ["", ".xz", ".zst"].iter().any(|z| dir.join(format!("{file}{z}")).exists())
}

fn read(p: &Path) -> String {
    std::fs::read_to_string(p).map(|s| s.trim().to_string()).unwrap_or_default()
}

/// The cards that may be WiFi cards: (bus, device directory).
fn candidates(sys: &Path) -> Vec<(String, PathBuf)> {
    let mut out = vec![];
    for e in std::fs::read_dir(sys.join("bus/pci/devices")).into_iter().flatten().flatten() {
        if read(&e.path().join("class")).starts_with("0x0280") {
            out.push(("pci".into(), e.path()));
        }
    }
    for e in std::fs::read_dir(sys.join("bus/usb/devices")).into_iter().flatten().flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if name.contains(':') && read(&e.path().join("bInterfaceClass")) == "ff" {
            out.push(("usb".into(), e.path()));
        }
    }
    out.sort_by(|a, b| a.1.cmp(&b.1));
    out
}

fn ids(bus: &str, dev: &Path) -> String {
    let hex = |p: PathBuf| read(&p).trim_start_matches("0x").to_string();
    if bus == "pci" {
        format!("{}:{}", hex(dev.join("vendor")), hex(dev.join("device")))
    } else {
        let parent = dev.parent().map(Path::to_path_buf).unwrap_or_default();
        // An interface's directory sits in its device's: read the device's ids there,
        // or through the symlink's target.
        let d = std::fs::canonicalize(dev).ok().and_then(|p| p.parent().map(Path::to_path_buf)).unwrap_or(parent);
        format!("{}:{}", hex(d.join("idVendor")), hex(d.join("idProduct")))
    }
}

/// The WiFi cards found, each with its driver's firmware package. `modules(modalias)`
/// resolves a modalias to module names; `modinfo(module)` describes one.
pub fn scan_with(sys: &Path, fw: &Path, modules: impl Fn(&str) -> Vec<String>, modinfo: impl Fn(&str) -> Option<ModInfo>) -> Vec<Need> {
    let mut out = vec![];
    for (bus, dev) in candidates(sys) {
        let bound = std::fs::read_link(dev.join("driver/module")).ok().and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_string()));
        let mods = match &bound {
            Some(m) => vec![m.clone()],
            None => modules(&read(&dev.join("modalias"))),
        };
        for m in mods {
            let Some(info) = modinfo(&m) else { continue };
            if !info.filename.contains("/net/wireless/") || info.firmware.is_empty() {
                continue;
            }
            out.push(Need {
                bus: bus.clone(),
                id: dev.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default(),
                ids: ids(&bus, &dev),
                module: m.clone(),
                bound: bound.is_some(),
                package: package_for(&info.firmware),
                missing: !info.firmware.iter().any(|f| present(fw, f)),
            });
            break;
        }
    }
    out
}

fn tool(name: &str) -> String {
    let p = format!("/usr/sbin/{name}");
    if Path::new(&p).exists() { p } else { name.to_string() }
}

pub fn scan() -> Vec<Need> {
    scan_with(
        Path::new("/sys"),
        Path::new(FIRMWARE_DIR),
        |alias| {
            if alias.is_empty() {
                return vec![];
            }
            Command::new(tool("modprobe"))
                .args(["-R", alias])
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).split_whitespace().map(str::to_string).collect())
                .unwrap_or_default()
        },
        |m| {
            let o = Command::new(tool("modinfo")).arg(m).output().ok()?;
            o.status.success().then(|| parse_modinfo(&String::from_utf8_lossy(&o.stdout)))
        },
    )
}

/// Bind the drivers of the cards that use `package` again, so they load the firmware just
/// installed (root).
pub fn reprobe(package: &str) {
    for n in scan().into_iter().filter(|n| n.package == package) {
        let dev = Path::new("/sys/bus").join(&n.bus).join("devices").join(&n.id);
        if n.bound {
            let _ = std::fs::write(dev.join("driver/unbind"), &n.id);
        }
        let r = std::fs::write(Path::new("/sys/bus").join(&n.bus).join("drivers_probe"), &n.id);
        println!("{} {} ({}): driver {} {}.", n.bus.to_uppercase(), n.id, n.ids, n.module, if r.is_ok() { "started again" } else { "not started again: restart the firewall" });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packages() {
        assert_eq!(package_of("iwlwifi-cc-a0-77.ucode"), "firmware-iwlwifi");
        assert_eq!(package_of("rtw88/rtw8822c_fw.bin"), "firmware-realtek");
        assert_eq!(package_of("rtlwifi/rtl8192cufw.bin"), "firmware-realtek");
        assert_eq!(package_of("mt7601u.bin"), "firmware-mediatek");
        assert_eq!(package_of("rt2870.bin"), "firmware-mediatek");
        assert_eq!(package_of("mediatek/WIFI_RAM_CODE_MT7961_1.bin"), "firmware-mediatek");
        assert_eq!(package_of("ath10k/QCA6174/hw3.0/firmware-6.bin"), "firmware-atheros");
        assert_eq!(package_of("brcm/brcmfmac43455-sdio.bin"), "firmware-brcm80211");
        assert_eq!(package_of("mrvl/pcie8997_wlan_v4.bin"), "firmware-libertas");
        assert_eq!(package_for(&["htc_9271.fw".into(), "ath9k_htc/htc_9271-1.4.0.fw".into()]), "firmware-ath9k-htc");
        let m = parse_modinfo("filename:       /lib/modules/6.12/kernel/drivers/net/wireless/intel/iwlwifi/iwlwifi.ko.xz\nfirmware:       iwlwifi-cc-a0-77.ucode\nfirmware:       iwlwifi-ty-a0-gf-a0-89.ucode\nlicense: GPL\n");
        assert!(m.filename.contains("/net/wireless/"));
        assert_eq!(m.firmware.len(), 2);
    }

    #[test]
    fn scan_tree() {
        let t = std::env::temp_dir().join(format!("vsfw-fw-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&t);
        let w = |p: &str, s: &str| {
            let p = t.join(p);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, s).unwrap();
        };
        // An Intel card (unbound: no firmware), an Ethernet card, a USB Realtek adapter
        // (firmware present) and a USB serial adapter.
        w("sys/bus/pci/devices/0000:03:00.0/class", "0x028000\n");
        w("sys/bus/pci/devices/0000:03:00.0/vendor", "0x8086\n");
        w("sys/bus/pci/devices/0000:03:00.0/device", "0x2723\n");
        w("sys/bus/pci/devices/0000:03:00.0/modalias", "pci:v00008086d00002723\n");
        w("sys/bus/pci/devices/0000:02:00.0/class", "0x020000\n");
        w("sys/bus/usb/devices/1-2/idVendor", "0bda\n");
        w("sys/bus/usb/devices/1-2/idProduct", "8179\n");
        w("sys/bus/usb/devices/1-2/1-2:1.0/bInterfaceClass", "ff\n");
        w("sys/bus/usb/devices/1-2/1-2:1.0/modalias", "usb:v0BDAp8179\n");
        w("sys/bus/usb/devices/1-3/1-3:1.0/bInterfaceClass", "ff\n");
        w("sys/bus/usb/devices/1-3/1-3:1.0/modalias", "usb:v0403p6001\n");
        // Interfaces also show directly under bus/usb/devices, as in sysfs (symlinks there).
        std::os::unix::fs::symlink(t.join("sys/bus/usb/devices/1-2/1-2:1.0"), t.join("sys/bus/usb/devices/1-2:1.0")).unwrap();
        std::os::unix::fs::symlink(t.join("sys/bus/usb/devices/1-3/1-3:1.0"), t.join("sys/bus/usb/devices/1-3:1.0")).unwrap();
        w("fw/rtlwifi/rtl8188efw.bin", "x");
        let n = scan_with(
            &t.join("sys"),
            &t.join("fw"),
            |a| match a {
                "pci:v00008086d00002723" => vec!["iwlwifi".into()],
                "usb:v0BDAp8179" => vec!["rtl8xxxu".into()],
                "usb:v0403p6001" => vec!["ftdi_sio".into()],
                _ => vec![],
            },
            |m| {
                Some(match m {
                    "iwlwifi" => ModInfo { filename: "/k/drivers/net/wireless/intel/iwlwifi.ko".into(), firmware: vec!["iwlwifi-cc-a0-77.ucode".into()] },
                    "rtl8xxxu" => ModInfo { filename: "/k/drivers/net/wireless/realtek/rtl8xxxu.ko".into(), firmware: vec!["rtlwifi/rtl8188efw.bin".into()] },
                    _ => ModInfo { filename: "/k/drivers/usb/serial/ftdi_sio.ko".into(), firmware: vec![] },
                })
            },
        );
        let _ = std::fs::remove_dir_all(&t);
        let got: Vec<(&str, &str, &str, &str, bool)> = n.iter().map(|x| (x.bus.as_str(), x.id.as_str(), x.ids.as_str(), x.package, x.missing)).collect();
        assert_eq!(got, vec![("pci", "0000:03:00.0", "8086:2723", "firmware-iwlwifi", true), ("usb", "1-2:1.0", "0bda:8179", "firmware-realtek", false)]);
    }
}
