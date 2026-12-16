//! System > Power: restart, shut down, restart once into another boot entry (an older
//! kernel, GRUB's recovery mode) or into the UEFI firmware setup.
//!
//! The boot entries come from the boot loader: systemd-boot (UEFI images; `bootctl list`)
//! or GRUB (BIOS images and most Debian installs; /boot/grub/grub.cfg). A one-time entry
//! is set with `systemctl reboot --boot-loader-entry` (systemd-boot) or `grub-reboot`;
//! later restarts use the default again.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::process::Command;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    /// The boot loader's id: "debian-6.12.122+deb13-amd64.conf" or GRUB's
    /// "submenu-id>entry-id".
    pub id: String,
    pub title: String,
    /// The kernel version, when the entry names one.
    pub version: String,
    /// Console only, network off (GRUB's recovery mode).
    pub recovery: bool,
    pub default: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Boot {
    /// "systemd-boot", "grub" or "" (unknown: no entries offered).
    pub loader: String,
    pub entries: Vec<Entry>,
    /// The firmware can be asked to open its setup at the next start (UEFI).
    pub firmware_setup: bool,
}

const GRUB_CFG: &str = "/boot/grub/grub.cfg";
const OS_INDICATIONS: &str = "/sys/firmware/efi/efivars/OsIndicationsSupported-8be4df61-93ca-11d2-aa0d-00e098032b8c";

/// `bootctl list --json=short`: the loader's own entries (Type #1), not the automatic
/// ones (firmware setup, reboot).
pub fn parse_bootctl(json: &str) -> Vec<Entry> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct B {
        id: String,
        #[serde(default)]
        show_title: String,
        #[serde(default)]
        version: String,
        #[serde(default)]
        is_default: bool,
        #[serde(default, rename = "type")]
        kind: String,
    }
    let list: Vec<B> = serde_json::from_str(json).unwrap_or_default();
    list.into_iter()
        .filter(|b| b.kind.starts_with("type") && !b.id.starts_with("auto-"))
        .map(|b| Entry { recovery: false, default: b.is_default, title: if b.show_title.is_empty() { b.id.clone() } else { b.show_title }, version: b.version, id: b.id })
        .collect()
}

/// The text between the first pair of single quotes after `from`.
fn quoted(s: &str) -> Option<&str> {
    let a = s.find('\'')? + 1;
    let b = a + s[a..].find('\'')?;
    Some(&s[a..b])
}

/// grub.cfg's entries with their ids ("submenu>entry" inside a submenu). The first
/// top-level entry is the default (GRUB_DEFAULT=0) and repeats the newest kernel: it is
/// left out, and that kernel's own entry marked default. The firmware setup entry is
/// left out (offered on its own).
pub fn parse_grub(cfg: &str) -> Vec<Entry> {
    let mut out: Vec<Entry> = vec![];
    let mut depth = 0usize;
    let mut menus: Vec<(usize, String)> = vec![];
    let mut first_top = true;
    for line in cfg.lines() {
        let t = line.trim();
        if t == "}" {
            depth = depth.saturating_sub(1);
            while menus.last().is_some_and(|m| m.0 > depth) {
                menus.pop();
            }
            continue;
        }
        let opens = t.ends_with('{');
        let kind = if t.starts_with("submenu ") {
            "submenu"
        } else if t.starts_with("menuentry ") {
            "menuentry"
        } else {
            ""
        };
        if !kind.is_empty() {
            let title = quoted(t).unwrap_or("").to_string();
            let id = t.rsplit_once("$menuentry_id_option").and_then(|(_, r)| quoted(r)).unwrap_or("").to_string();
            if kind == "submenu" {
                if opens {
                    depth += 1;
                    menus.push((depth, id));
                }
                continue;
            }
            let top = menus.is_empty();
            let skip = (top && first_top) || id == "uefi-firmware" || id.is_empty();
            if top && first_top {
                first_top = false;
            }
            if !skip {
                let path = menus.iter().map(|m| m.1.as_str()).chain([id.as_str()]).collect::<Vec<_>>().join(">");
                let version = title.split("with Linux ").nth(1).map(|v| v.split_whitespace().next().unwrap_or("").to_string()).unwrap_or_default();
                out.push(Entry { id: path, recovery: title.contains("(recovery mode)"), title, version, default: false });
            }
        }
        if opens {
            depth += 1;
        }
    }
    // The default is the newest kernel's normal entry (the first one listed).
    if let Some(e) = out.iter_mut().find(|e| !e.recovery && !e.version.is_empty()) {
        e.default = true;
    }
    out
}

/// The UEFI variable's value (after its 4 attribute bytes): bit 0 = boot to firmware UI.
pub fn firmware_ui(var: &[u8]) -> bool {
    var.get(4).is_some_and(|b| b & 1 == 1)
}

fn systemd_boot() -> bool {
    Command::new("bootctl").arg("is-installed").output().is_ok_and(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "yes")
}

/// The boot loader and its entries (root: the ESP and grub.cfg may be unreadable).
pub fn boot() -> Boot {
    let firmware_setup = std::fs::read(OS_INDICATIONS).is_ok_and(|v| firmware_ui(&v));
    if systemd_boot() {
        let o = Command::new("bootctl").args(["list", "--json=short", "--no-pager"]).output();
        let entries = parse_bootctl(&o.map(|o| String::from_utf8_lossy(&o.stdout).to_string()).unwrap_or_default());
        return Boot { loader: "systemd-boot".into(), entries, firmware_setup };
    }
    if let Ok(cfg) = std::fs::read_to_string(GRUB_CFG) {
        return Boot { loader: "grub".into(), entries: parse_grub(&cfg), firmware_setup };
    }
    Boot { firmware_setup, ..Default::default() }
}

fn systemctl(args: &[&str]) -> Result<()> {
    let st = Command::new("systemctl").args(args).status().context("running systemctl")?;
    if !st.success() {
        bail!("systemctl {} failed ({st})", args.join(" "));
    }
    Ok(())
}

/// `action`: reboot, poweroff, reboot-entry (with `id`), reboot-firmware.
pub fn run(action: &str, id: Option<&str>) -> Result<()> {
    match action {
        "entries" => {
            println!("{}", serde_json::to_string(&boot())?);
            Ok(())
        }
        "reboot" => systemctl(&["reboot"]),
        "poweroff" => systemctl(&["poweroff"]),
        "reboot-firmware" => {
            if !boot().firmware_setup {
                bail!("this firmware cannot be asked to open its setup");
            }
            systemctl(&["reboot", "--firmware-setup"])
        }
        "reboot-entry" => {
            let id = id.context("which boot entry?")?;
            let b = boot();
            if !b.entries.iter().any(|e| e.id == id) {
                bail!("no boot entry '{id}'");
            }
            match b.loader.as_str() {
                "systemd-boot" => systemctl(&["reboot", &format!("--boot-loader-entry={id}")]),
                _ => {
                    let st = Command::new("grub-reboot").arg(id).status().context("running grub-reboot")?;
                    if !st.success() {
                        bail!("grub-reboot failed ({st})");
                    }
                    systemctl(&["reboot"])
                }
            }
        }
        _ => bail!("unknown action '{action}' (entries, reboot, poweroff, reboot-entry ID, reboot-firmware)"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn systemd_boot_entries() {
        let j = r#"[{"type":"type1","id":"debian-6.12.122+deb13-amd64.conf","showTitle":"Debian GNU/Linux 13 (trixie) (6.12.122+deb13-amd64)","version":"6.12.122+deb13-amd64","isDefault":true},
                   {"type":"type1","id":"debian-6.12.121+deb13-amd64.conf","showTitle":"Debian GNU/Linux 13 (trixie) (6.12.121+deb13-amd64)","version":"6.12.121+deb13-amd64","isDefault":false},
                   {"type":"loader","id":"auto-reboot-to-firmware-setup","showTitle":"Reboot Into Firmware Interface"}]"#;
        let e = parse_bootctl(j);
        assert_eq!(e.len(), 2);
        assert!(e[0].default && !e[1].default && e[1].version == "6.12.121+deb13-amd64");
    }

    #[test]
    fn grub_entries() {
        let cfg = "if [ \"${next_entry}\" ] ; then\n   set default=\"${next_entry}\"\nfi\n\
menuentry 'vsfw GNU/Linux' --class debian $menuentry_id_option 'gnulinux-simple-U' {\n\tlinux /boot/vmlinuz-6.12.122\n}\n\
submenu 'Advanced options for vsfw GNU/Linux' $menuentry_id_option 'gnulinux-advanced-U' {\n\
\tmenuentry 'vsfw GNU/Linux, with Linux 6.12.122+deb13-amd64' --class debian $menuentry_id_option 'gnulinux-6.12.122+deb13-amd64-advanced-U' {\n\t\tif [ x$feature_all_video_module = xy ]; then\n\t\t\tinsmod all_video\n\t\tfi\n\t}\n\
\tmenuentry 'vsfw GNU/Linux, with Linux 6.12.122+deb13-amd64 (recovery mode)' --class debian $menuentry_id_option 'gnulinux-6.12.122+deb13-amd64-recovery-U' {\n\t}\n\
\tmenuentry 'vsfw GNU/Linux, with Linux 6.12.121+deb13-amd64' --class debian $menuentry_id_option 'gnulinux-6.12.121+deb13-amd64-advanced-U' {\n\t}\n\
}\nmenuentry 'UEFI Firmware Settings' $menuentry_id_option 'uefi-firmware' {\n\tfwsetup\n}\n";
        let e = parse_grub(cfg);
        let got: Vec<(&str, &str, bool, bool)> = e.iter().map(|x| (x.id.as_str(), x.version.as_str(), x.recovery, x.default)).collect();
        assert_eq!(
            got,
            vec![
                ("gnulinux-advanced-U>gnulinux-6.12.122+deb13-amd64-advanced-U", "6.12.122+deb13-amd64", false, true),
                ("gnulinux-advanced-U>gnulinux-6.12.122+deb13-amd64-recovery-U", "6.12.122+deb13-amd64", true, false),
                ("gnulinux-advanced-U>gnulinux-6.12.121+deb13-amd64-advanced-U", "6.12.121+deb13-amd64", false, false),
            ]
        );
    }

    #[test]
    fn firmware_setup_bit() {
        assert!(firmware_ui(&[6, 0, 0, 0, 0x41, 0, 0, 0, 0, 0, 0, 0]));
        assert!(!firmware_ui(&[6, 0, 0, 0, 0x40, 0, 0, 0]) && !firmware_ui(&[]));
    }
}
