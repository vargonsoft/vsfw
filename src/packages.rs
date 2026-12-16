//! System > Packages, the root side: optional Debian packages from a fixed list,
//! installed and removed with apt. Only packages known not to interfere with the
//! firewall are offered: others (another firewall, a network manager) could take over
//! the network configuration that vsfw generates.

use anyhow::{Context, Result, bail};
use std::process::Command;

pub const UNIT: &str = "vsfw-packages";

pub struct Optional {
    pub name: &'static str,
    pub title: &'static str,
    /// What it is, in a sentence.
    pub what: &'static str,
    /// What it provides on the firewall.
    pub provides: &'static str,
    /// The service the package runs, if any, shown with its state.
    pub service: Option<&'static str>,
    /// systemd-detect-virt values for which the package is suggested ("wifi": when the
    /// machine has a WiFi card).
    pub virt: &'static [&'static str],
    /// Installed along with it (and left installed when it is removed: other packages of
    /// the list may use them too).
    pub with: &'static [&'static str],
    /// Firmware for WiFi cards: listed only where a card needs it (crate::firmware) or
    /// when it is installed.
    pub firmware: Firmware,
}

#[derive(PartialEq, Clone, Copy)]
pub enum Firmware {
    No,
    /// In Debian's main component.
    Main,
    /// In non-free-firmware, which the firewall's apt sources gain when it is installed.
    NonFree,
}

pub const CATALOG: &[Optional] = &[
    Optional {
        name: "hostapd",
        title: "WiFi access point",
        what: "hostapd, the access point daemon for Linux WiFi cards, with iw (WiFi device settings), wireless-regdb (the channels and powers each country allows) and rfkill (turns on radios switched off in software).",
        provides: "Interfaces > Wireless: WiFi networks served by the firewall's WiFi cards, each one an interface or a bridge port. Most cards also need their firmware package.",
        service: None,
        virt: &["wifi"],
        with: &["iw", "wireless-regdb", "rfkill"],
        firmware: Firmware::No,
    },
    Optional {
        name: "wpasupplicant",
        title: "WiFi client",
        what: "wpa_supplicant, the program that connects a Linux WiFi card to a network (WPA2, WPA3), with iw, wireless-regdb and rfkill.",
        provides: "Interfaces > Wireless: a WiFi card in client mode joins another network, for example as a WAN (a hotspot, a building's WiFi). Most cards also need their firmware package.",
        service: None,
        virt: &["wifi"],
        with: &["iw", "wireless-regdb", "rfkill"],
        firmware: Firmware::No,
    },
    Optional {
        name: "qemu-guest-agent",
        title: "QEMU guest agent",
        what: "A small service that lets the host of a QEMU/KVM virtual machine (Proxmox VE, libvirt) talk to the system inside it.",
        provides: "Clean shutdown and restart from the host, the firewall's addresses in the host's summary, and frozen file systems during backups for consistent snapshots. Needs the virtual machine's QEMU Guest Agent option (Proxmox: Options); the agent starts when the virtual machine has the agent's channel.",
        service: Some("qemu-guest-agent.service"),
        virt: &["kvm", "qemu"],
        with: &[],
        firmware: Firmware::No,
    },
    Optional {
        name: "open-vm-tools",
        title: "VMware tools",
        what: "The open-source VMware Tools: the service that lets a VMware host (ESXi, Workstation, Fusion) talk to the system inside a virtual machine.",
        provides: "Clean shutdown and restart from the host, the firewall's addresses in vSphere, time synchronization with the host, and quiesced snapshots.",
        service: Some("open-vm-tools.service"),
        virt: &["vmware"],
        with: &[],
        firmware: Firmware::No,
    },
    Optional {
        name: "hyperv-daemons",
        title: "Hyper-V daemons",
        what: "The Linux integration services for Microsoft Hyper-V virtual machines.",
        provides: "Key-value exchange (the firewall's addresses in Hyper-V Manager), file copy from the host, and backups with the volume shadow copy service.",
        service: Some("hv-kvp-daemon.service"),
        virt: &["microsoft"],
        with: &[],
        firmware: Firmware::No,
    },
    Optional {
        name: "mtr-tiny",
        title: "mtr",
        what: "A command-line network diagnostic tool, mtr without its graphical interface.",
        provides: "An mtr tab on Diagnostics > Traceroute: the loss and delay at each hop to a destination, over many rounds. Also the `mtr` command.",
        service: None,
        virt: &[],
        with: &[],
        firmware: Firmware::No,
    },
    Optional {
        name: "iperf3",
        title: "iperf3",
        what: "A command-line tool that measures network throughput between two machines.",
        provides: "Diagnostics > Throughput: a test against an iperf3 server, or the firewall as the server for a machine on a LAN (port 5201 opened only during the test). Also the `iperf3` command; no server runs otherwise.",
        service: None,
        virt: &[],
        with: &[],
        firmware: Firmware::No,
    },
    Optional {
        name: "ethtool",
        title: "ethtool",
        what: "A command-line tool for network card drivers and hardware.",
        provides: "On Status > Network Ports: firmware versions, supported and advertised link modes, and the driver's statistics. Also the `ethtool` command for offload and ring buffer settings.",
        service: None,
        virt: &[],
        with: &[],
        firmware: Firmware::No,
    },
    Optional {
        name: "firmware-iwlwifi",
        title: "Intel WiFi firmware",
        what: "Firmware for Intel WiFi cards (iwlwifi driver), about 16 MB.",
        provides: "The WiFi card's driver starts with it. Debian's non-free-firmware component: its source is added to the firewall's apt sources when installing.",
        service: None,
        virt: &[],
        with: &[],
        firmware: Firmware::NonFree,
    },
    Optional {
        name: "firmware-realtek",
        title: "Realtek firmware",
        what: "Firmware for Realtek WiFi cards and USB adapters (rtw88, rtw89, rtlwifi, rtl8xxxu drivers), about 3 MB.",
        provides: "The WiFi card's driver starts with it. Debian's non-free-firmware component: its source is added to the firewall's apt sources when installing.",
        service: None,
        virt: &[],
        with: &[],
        firmware: Firmware::NonFree,
    },
    Optional {
        name: "firmware-mediatek",
        title: "MediaTek and Ralink firmware",
        what: "Firmware for MediaTek and Ralink WiFi cards and USB adapters (mt76, mt7601u, rt2800 drivers), about 19 MB.",
        provides: "The WiFi card's driver starts with it. Debian's non-free-firmware component: its source is added to the firewall's apt sources when installing.",
        service: None,
        virt: &[],
        with: &[],
        firmware: Firmware::NonFree,
    },
    Optional {
        name: "firmware-atheros",
        title: "Qualcomm Atheros firmware",
        what: "Firmware for Qualcomm Atheros WiFi cards (ath10k, ath11k, ath12k, ath6kl drivers), about 29 MB.",
        provides: "The WiFi card's driver starts with it. Debian's non-free-firmware component: its source is added to the firewall's apt sources when installing.",
        service: None,
        virt: &[],
        with: &[],
        firmware: Firmware::NonFree,
    },
    Optional {
        name: "firmware-brcm80211",
        title: "Broadcom firmware",
        what: "Firmware for Broadcom and Cypress WiFi cards (brcmfmac driver), about 5 MB.",
        provides: "The WiFi card's driver starts with it. Debian's non-free-firmware component: its source is added to the firewall's apt sources when installing.",
        service: None,
        virt: &[],
        with: &[],
        firmware: Firmware::NonFree,
    },
    Optional {
        name: "firmware-libertas",
        title: "Marvell firmware",
        what: "Firmware for Marvell WiFi cards (mwifiex, libertas drivers), about 4 MB.",
        provides: "The WiFi card's driver starts with it. Debian's non-free-firmware component: its source is added to the firewall's apt sources when installing.",
        service: None,
        virt: &[],
        with: &[],
        firmware: Firmware::NonFree,
    },
    Optional {
        name: "firmware-ti-connectivity",
        title: "Texas Instruments firmware",
        what: "Firmware for Texas Instruments WiFi chips (wlcore driver), about 1 MB.",
        provides: "The WiFi card's driver starts with it. Debian's non-free-firmware component: its source is added to the firewall's apt sources when installing.",
        service: None,
        virt: &[],
        with: &[],
        firmware: Firmware::NonFree,
    },
    Optional {
        name: "firmware-misc-nonfree",
        title: "Other firmware",
        what: "Firmware for other WiFi cards, about 4 MB.",
        provides: "The WiFi card's driver starts with it. Debian's non-free-firmware component: its source is added to the firewall's apt sources when installing.",
        service: None,
        virt: &[],
        with: &[],
        firmware: Firmware::NonFree,
    },
    Optional {
        name: "firmware-ath9k-htc",
        title: "Atheros USB firmware (free)",
        what: "Free firmware for Atheros AR9271 and AR7010 USB adapters (ath9k_htc driver).",
        provides: "The WiFi card's driver starts with it.",
        service: None,
        virt: &[],
        with: &[],
        firmware: Firmware::Main,
    },
    Optional {
        name: "firmware-carl9170",
        title: "Atheros AR9170 firmware (free)",
        what: "Free firmware for Atheros AR9170 USB adapters (carl9170 driver).",
        provides: "The WiFi card's driver starts with it.",
        service: None,
        virt: &[],
        with: &[],
        firmware: Firmware::Main,
    },
];

pub fn find(name: &str) -> Option<&'static Optional> {
    CATALOG.iter().find(|p| p.name == name)
}

/// Installed versions of the catalog's packages (missing: not installed).
pub fn installed() -> std::collections::HashMap<String, String> {
    let names: Vec<&str> = CATALOG.iter().map(|p| p.name).collect();
    let out = Command::new("dpkg-query").args(["-W", "-f", "${Package} ${Version} ${db:Status-Status}\n"]).args(&names).output();
    parse_installed(&out.map(|o| String::from_utf8_lossy(&o.stdout).to_string()).unwrap_or_default())
}

pub fn parse_installed(text: &str) -> std::collections::HashMap<String, String> {
    text.lines()
        .filter_map(|l| {
            let mut p = l.split_whitespace();
            match (p.next(), p.next(), p.next()) {
                (Some(n), Some(v), Some("installed")) => Some((n.to_string(), v.to_string())),
                _ => None,
            }
        })
        .collect()
}

/// Whether the machine has a WiFi card (one without its firmware too).
pub fn has_wifi() -> bool {
    std::fs::read_dir("/sys/class/net").into_iter().flatten().flatten().any(|e| e.path().join("wireless").exists()) || !crate::firmware::scan().is_empty()
}

/// systemd-detect-virt's answer ("none" on hardware).
pub fn virt() -> String {
    Command::new("systemd-detect-virt").output().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default()
}

pub fn service_state(unit: &str) -> String {
    Command::new("systemctl").args(["is-active", unit]).output().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default()
}

fn apt(args: &[&str]) -> Result<()> {
    println!("$ apt-get {}", args.join(" "));
    let st = Command::new("apt-get").args(args).env("DEBIAN_FRONTEND", "noninteractive").status().context("running apt-get")?;
    if !st.success() {
        bail!("apt-get {} failed ({st})", args.join(" "));
    }
    Ok(())
}

/// Install or remove a catalog package (action "install" or "remove").
pub fn change(action: &str, name: &str) -> Result<()> {
    let Some(p) = find(name) else { bail!("{name} is not one of the optional packages") };
    match action {
        "install" => {
            if p.firmware == Firmware::NonFree {
                non_free_sources(true)?;
            }
            apt(&["update", "-q"])?;
            crate::updates::repair()?;
            let mut args = vec!["install", "-y", "-q", "--no-install-recommends", p.name];
            args.extend(p.with);
            let r = apt(&args);
            let _ = Command::new("apt-get").arg("clean").status();
            r?;
            println!("{} is installed.", p.name);
            if p.firmware != Firmware::No {
                crate::firmware::reprobe(p.name);
            }
            if let Some(u) = p.service {
                // Some (the QEMU agent) start only when their device appears, at boot: start
                // them now. Where the device is missing (no agent channel), this fails.
                if service_state(u) != "active" {
                    let out = Command::new("systemctl").args(["start", u]).output();
                    if !out.is_ok_and(|o| o.status.success()) {
                        println!("{u} could not start; it may need a device this machine does not have (for the QEMU agent: the virtual machine's agent option, then a shutdown and start of the virtual machine).");
                    }
                }
                println!("{u}: {}", service_state(u));
            }
        }
        "remove" => {
            apt(&["remove", "-y", "-q", "--autoremove", p.name])?;
            println!("{} is removed.", p.name);
            if p.firmware == Firmware::NonFree {
                let left = installed();
                if !CATALOG.iter().any(|q| q.firmware == Firmware::NonFree && left.contains_key(q.name)) {
                    non_free_sources(false)?;
                }
            }
        }
        _ => bail!("unknown action '{action}' (install or remove)"),
    }
    Ok(())
}

pub const NON_FREE_SOURCES: &str = "/etc/apt/sources.list.d/vsfw-non-free-firmware.sources";

/// Whether apt's sources (other than ours) already have the non-free-firmware component.
fn sources_have_non_free() -> bool {
    let mut files = vec![std::path::PathBuf::from("/etc/apt/sources.list")];
    files.extend(std::fs::read_dir("/etc/apt/sources.list.d").into_iter().flatten().flatten().map(|e| e.path()));
    files.iter().filter(|f| f.as_path() != std::path::Path::new(NON_FREE_SOURCES)).any(|f| {
        std::fs::read_to_string(f).unwrap_or_default().lines().any(|l| !l.trim_start().starts_with('#') && l.contains("non-free-firmware"))
    })
}

/// Debian's non-free-firmware component for this release, in a sources file of its own.
pub fn non_free_text(codename: &str) -> String {
    format!(
        "# Added by vsfw (System > Packages) for WiFi firmware; removed with the last firmware package.
Types: deb
URIs: http://deb.debian.org/debian
Suites: {codename} {codename}-updates
Components: non-free-firmware

Types: deb
URIs: http://security.debian.org/debian-security
Suites: {codename}-security
Components: non-free-firmware
"
    )
}

fn non_free_sources(on: bool) -> Result<()> {
    if !on {
        if std::path::Path::new(NON_FREE_SOURCES).exists() {
            std::fs::remove_file(NON_FREE_SOURCES)?;
            println!("Removed {NON_FREE_SOURCES}.");
        }
        return Ok(());
    }
    if sources_have_non_free() {
        return Ok(());
    }
    let os = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
    let codename = os.lines().find_map(|l| l.strip_prefix("VERSION_CODENAME=")).map(|v| v.trim_matches('"').to_string()).unwrap_or_default();
    if codename.is_empty() {
        bail!("no VERSION_CODENAME in /etc/os-release");
    }
    std::fs::write(NON_FREE_SOURCES, non_free_text(&codename))?;
    println!("Added Debian's non-free-firmware component: {NON_FREE_SOURCES}.");
    Ok(())
}

/// Install or remove in a transient unit, so the web page can follow the log.
pub fn start(action: &str, name: &str) -> Result<()> {
    let Some(p) = find(name) else { bail!("{name} is not one of the optional packages") };
    if !matches!(action, "install" | "remove") {
        bail!("unknown action '{action}' (install or remove)");
    }
    if crate::updates::running_now() {
        bail!("updates are being installed; try again when they are done");
    }
    let what = if action == "install" { "install" } else { "remove" };
    let st = Command::new("systemd-run")
        .args([&format!("--unit={UNIT}"), &format!("--description=vsfw: {what} {}", p.name), "--collect", crate::VSFW_BIN, "packages", action, p.name])
        .status()?;
    if !st.success() {
        bail!("could not start (is a package change already running?)");
    }
    Ok(())
}

pub fn running() -> bool {
    Command::new("systemctl").args(["is-active", "--quiet", &format!("{UNIT}.service")]).status().is_ok_and(|s| s.success())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installed_versions() {
        let m = parse_installed("qemu-guest-agent 1:10.0.2+ds-2 installed\nmtr-tiny 0.95-1 config-files\n");
        assert_eq!(m.get("qemu-guest-agent").map(String::as_str), Some("1:10.0.2+ds-2"));
        assert!(!m.contains_key("mtr-tiny"));
    }

    #[test]
    fn catalog() {
        assert!(find("qemu-guest-agent").is_some() && find("network-manager").is_none());
        let mut n: Vec<&str> = CATALOG.iter().map(|p| p.name).collect();
        n.sort();
        n.dedup();
        assert_eq!(n.len(), CATALOG.len());
    }
}
