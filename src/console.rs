//! Console menu (`vsfw console`, as root): recovery when the web interface is
//! out of reach. Assign network ports, set an address, reset a password,
//! restore an earlier configuration, apply, reboot.

use crate::model::*;
use anyhow::{Result, bail};
use std::io::{BufRead, Write};
use std::path::Path;
use std::process::{Command, Stdio};

const CONFIRM_SECS: u64 = 120;

unsafe extern "C" {
    fn geteuid() -> u32;
}

pub(crate) fn is_root() -> bool {
    unsafe { geteuid() == 0 }
}

struct Con<'a> {
    config: &'a Path,
    state: &'a Path,
    apply_dir: &'a Path,
}

/// Read a line; None at end of input.
fn ask(q: &str) -> Option<String> {
    print!("{q}");
    let _ = std::io::stdout().flush();
    let mut s = String::new();
    match std::io::stdin().lock().read_line(&mut s) {
        Ok(0) | Err(_) => None,
        Ok(_) => Some(s.trim().to_string()),
    }
}

fn yes(q: &str) -> bool {
    matches!(ask(&format!("{q} [y/N] ")).as_deref(), Some("y" | "Y" | "yes"))
}

pub(crate) fn secret(q: &str) -> Option<String> {
    let echo = |on: bool| {
        let _ = Command::new("stty").arg(if on { "echo" } else { "-echo" }).stdin(Stdio::inherit()).stderr(Stdio::null()).status();
    };
    echo(false);
    let r = ask(q);
    echo(true);
    println!();
    r
}

fn pause() {
    let _ = ask("\nPress Enter to continue.");
}

fn run(prog: &str, args: &[&str]) -> String {
    Command::new(prog).args(args).output().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default()
}

/// Network ports on this system: (name, MAC address, link state). Physical ports first.
fn system_nics() -> Vec<(String, String, String)> {
    let mut v: Vec<(bool, String, String, String)> = std::fs::read_dir("/sys/class/net")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let n = e.file_name().to_string_lossy().to_string();
            if n == "lo" {
                return None;
            }
            let p = e.path();
            let rd = |f: &str| std::fs::read_to_string(p.join(f)).unwrap_or_default().trim().to_string();
            Some((!p.join("device").exists(), n, rd("address"), rd("operstate")))
        })
        .collect();
    v.sort();
    v.into_iter().map(|(_, n, m, s)| (n, m, s)).collect()
}

impl Con<'_> {
    fn load(&self) -> Result<Config> {
        if self.config.exists() { Config::load(self.config) } else { Ok(Config::default()) }
    }

    /// Check, save, record in the history and reload the web interface.
    fn save(&self, c: &Config, what: &str) -> bool {
        let errs = validate(c);
        if !errs.is_empty() {
            println!("\nNot saved. The configuration has errors:");
            for e in errs {
                println!("  - {e}");
            }
            return false;
        }
        if let Err(e) = c.save(self.config) {
            println!("\nNot saved: {e:#}");
            return false;
        }
        if let Err(e) = crate::history::record(self.state, &c.to_toml().unwrap_or_default(), "console", what) {
            println!("Saving the configuration history failed: {e:#}");
        }
        // The web interface keeps the configuration in memory.
        let _ = Command::new("systemctl").args(["try-restart", "vsfw.service"]).status();
        println!("\nSaved. Select \"Apply the configuration\" to activate it.");
        true
    }

    fn status(&self) {
        let host = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
        println!("\n vsfw {} on {}", env!("VSFW_VERSION"), host.trim());
        println!(" {}", "-".repeat(70));
        let Ok(c) = self.load() else {
            println!(" The configuration at {} cannot be read.", self.config.display());
            return;
        };
        for i in c.interfaces.iter().filter(|i| i.enabled) {
            let live = run("ip", &["-br", "addr", "show", "dev", &i.device]);
            let mut f = live.split_whitespace();
            let state = f.nth(1).unwrap_or("missing");
            // Addresses only (ip also prints "metric 1024" and the like), one per line.
            let addrs: Vec<&str> = f.filter(|a| a.contains('/') && !a.starts_with("fe80")).collect();
            println!(" {:<10} {:<10} {:<8} {:<20} {}", i.label(), i.device, state, i.ipv4, addrs.first().unwrap_or(&"-"));
            for a in addrs.iter().skip(1) {
                println!(" {:<51} {a}", "");
            }
        }
        let port = c.management.webui_port;
        for i in c.lans() {
            if let Some((ip, _)) = parse_cidr4(&i.ipv4) {
                println!(" Web interface: https://{ip}{}/", if port == 443 { String::new() } else { format!(":{port}") });
            }
        }
        if let Some(p) = crate::apply::pending(self.apply_dir) {
            let left = p.deadline.saturating_sub(crate::apply::now());
            println!(" A change is waiting for confirmation; it is rolled back in {left} s.");
        } else if !crate::apply::is_applied(&c, self.apply_dir) {
            println!(" The configuration has changes that are not applied.");
        } else if !crate::apply::outdated(&c, self.apply_dir).is_empty() {
            println!(" This version writes some system files differently: apply to use them.");
        }
    }

    fn assign(&self) -> Result<()> {
        let mut c = self.load()?;
        let nics = system_nics();
        println!("\nNetwork ports on this system:");
        for (n, mac, st) in &nics {
            println!("  {n:<16} {mac:<18} {st}");
        }
        println!("\nEnter a port for each interface (Enter keeps the current one).");
        for i in c.interfaces.iter_mut().filter(|i| i.vlan_parent.is_empty()) {
            let Some(a) = ask(&format!("{} [{}]: ", i.label(), i.device)) else { return Ok(()) };
            if a.is_empty() {
                continue;
            }
            if !nics.iter().any(|(n, _, _)| *n == a) && !yes(&format!("{a} is not a port on this system. Use it anyway?")) {
                continue;
            }
            i.device = a;
        }
        let mut seen = std::collections::HashSet::new();
        for i in c.interfaces.iter().filter(|i| i.enabled && i.vlan_parent.is_empty()) {
            if !seen.insert(i.device.clone()) {
                bail!("{} is assigned to more than one interface; nothing saved.", i.device);
            }
        }
        for i in c.interfaces.iter().filter(|i| i.vlan_parent.is_empty()) {
            if let Some(b) = c.bridges.iter().find(|b| b.members.contains(&i.device)) {
                bail!("{} is a port of bridge {}; assign {} instead. Nothing saved.", i.device, b.device, b.device);
            }
        }
        if yes("Save?") {
            self.save(&c, "console: assign interfaces");
        }
        Ok(())
    }

    fn pick_iface(&self, c: &Config) -> Option<String> {
        println!();
        for (n, i) in c.interfaces.iter().enumerate() {
            println!("  {}) {} ({}, {})", n + 1, i.label(), i.device, i.ipv4);
        }
        let a = ask("Interface: ")?;
        let n: usize = a.parse().ok()?;
        c.interfaces.get(n.checked_sub(1)?).map(|i| i.id.clone())
    }

    fn set_ip(&self) -> Result<()> {
        let mut c = self.load()?;
        let Some(id) = self.pick_iface(&c) else { return Ok(()) };
        let wan = c.iface(&id).is_some_and(|i| i.is_wan());
        let hint = if wan { "dhcp, none, or an address with prefix length such as 203.0.113.2/24" } else { "an address with prefix length such as 192.168.1.1/24, or none" };
        let Some(addr) = ask(&format!("IPv4 address ({hint}): ")) else { return Ok(()) };
        let ok = addr == "none" || (wan && addr == "dhcp") || parse_cidr4(&addr).is_some();
        if !ok {
            println!("Not a valid value.");
            return Ok(());
        }
        let mut gw = String::new();
        if wan && parse_cidr4(&addr).is_some() {
            gw = ask("Gateway (Enter for none): ").unwrap_or_default();
        }
        {
            let i = c.interfaces.iter_mut().find(|i| i.id == id).unwrap();
            i.ipv4 = addr.clone();
            if wan {
                i.gateway4 = gw;
            }
        }
        // A DHCP server whose range is outside the new subnet: ask for a new range.
        if let Some(d) = c.dhcp4.iter_mut().find(|d| d.interface == id && d.enabled) {
            let inside = |ip: &str| match (ip.parse::<std::net::Ipv4Addr>(), parse_cidr4(&addr)) {
                (Ok(a), Some((net, len))) => {
                    let m = u32::from(netmask4(len));
                    u32::from(a) & m == u32::from(net) & m
                }
                _ => false,
            };
            if !inside(&d.range_start) || !inside(&d.range_end) {
                println!("The DHCP server range {} - {} is outside the new subnet.", d.range_start, d.range_end);
                let start = ask("New range start (Enter disables the DHCP server): ").unwrap_or_default();
                if start.is_empty() {
                    d.enabled = false;
                } else {
                    d.range_start = start;
                    d.range_end = ask("New range end: ").unwrap_or_default();
                }
            }
        }
        if yes("Save?") {
            self.save(&c, &format!("console: set the {id} address"));
        }
        Ok(())
    }

    fn password(&self) -> Result<()> {
        let mut c = self.load()?;
        let names: Vec<String> = c.users.iter().map(|u| u.name.clone()).collect();
        let def = if names.iter().any(|n| n == "admin") || names.is_empty() { "admin".to_string() } else { names[0].clone() };
        println!("\nUsers: {}", if names.is_empty() { "none".into() } else { names.join(", ") });
        let Some(mut user) = ask(&format!("User [{def}]: ")) else { return Ok(()) };
        if user.is_empty() {
            user = def;
        }
        if !names.contains(&user) && !yes(&format!("There is no user '{user}'. Create it?")) {
            return Ok(());
        }
        let Some(pw) = secret("New password: ") else { return Ok(()) };
        if pw.len() < 8 {
            println!("The password must be at least 8 characters.");
            return Ok(());
        }
        if secret("Repeat the password: ").as_deref() != Some(pw.as_str()) {
            println!("The passwords do not match.");
            return Ok(());
        }
        let hash = bcrypt::hash(&pw, 10)?;
        match c.users.iter_mut().find(|u| u.name == user) {
            Some(u) => {
                u.bcrypt_hash = hash;
                // The way back in after losing the phone with the authenticator app.
                if !u.totp_secret.is_empty() && yes("Two-factor login is on for this user. Turn it off?") {
                    u.totp_secret.clear();
                }
            }
            None => c.users.push(User { name: user.clone(), bcrypt_hash: hash, ..Default::default() }),
        }
        self.save(&c, &format!("console: password for {user}"));
        Ok(())
    }

    fn restore(&self) -> Result<()> {
        let list = crate::history::list(self.state);
        if list.is_empty() {
            println!("\nNo saved versions.");
            return Ok(());
        }
        println!("\nSaved versions (newest first; times in UTC):");
        for (n, e) in list.iter().take(20).enumerate() {
            let t = run("date", &["-u", "-d", &format!("@{}", e.time), "+%Y-%m-%d %H:%M"]);
            println!("  {:>2}) {t}  {:<10} {}", n + 1, if e.user.is_empty() { "system" } else { &e.user }, e.change);
        }
        let Some(a) = ask("Version to restore (Enter cancels): ") else { return Ok(()) };
        let Some(e) = a.parse::<usize>().ok().and_then(|n| list.get(n.checked_sub(1)?)) else { return Ok(()) };
        let text = crate::history::read(self.state, &e.id).unwrap_or_default();
        let c = match Config::parse(&text) {
            Ok(c) => c,
            Err(err) => {
                println!("This version cannot be restored: {err:#}");
                return Ok(());
            }
        };
        let cur = self.load().map(|c| c.to_toml().unwrap_or_default()).unwrap_or_default();
        let changed = crate::history::diff(&cur, &text).iter().filter(|d| d.0 != crate::history::Op::Same).count();
        println!("{changed} lines differ from the current configuration.");
        if yes("Restore this version?") {
            self.save(&c, "console: restore an earlier version");
        }
        Ok(())
    }

    /// Restore a full backup: one kept on the firewall, on a USB stick, or from a URL.
    fn restore_backup(&self) -> Result<()> {
        let mut found: Vec<(String, std::path::PathBuf)> = crate::backup::local().into_iter().map(|(n, ..)| (format!("{n} (on the firewall)"), Path::new(crate::backup::DIR).join(n))).collect();
        let mnt = Path::new("/run/vsfw-usb");
        let mut mounted = vec![];
        // Removable disks (and any unmounted partition): mounted read-only to look for backups.
        for line in run("lsblk", &["-rno", "NAME,FSTYPE,MOUNTPOINT"]).lines() {
            let f: Vec<&str> = line.split(' ').collect();
            let (name, fstype, mp) = (f.first().copied().unwrap_or(""), f.get(1).copied().unwrap_or(""), f.get(2).copied().unwrap_or(""));
            if !["vfat", "exfat", "ext4", "ext3", "ext2"].contains(&fstype) || !mp.is_empty() {
                continue;
            }
            let dir = mnt.join(name);
            let _ = std::fs::create_dir_all(&dir);
            if Command::new("mount").args(["-o", "ro"]).arg(format!("/dev/{name}")).arg(&dir).status().is_ok_and(|s| s.success()) {
                mounted.push(dir.clone());
                for p in find_backups(&dir, 2) {
                    found.push((format!("{} (on {name})", p.file_name().unwrap_or_default().to_string_lossy()), p));
                }
            }
        }
        println!();
        if found.is_empty() {
            println!("No backup files (*.vsfwbak) on the firewall or on a USB stick.");
        } else {
            println!("Backups found (newest of each place first):");
            for (n, (label, _)) in found.iter().enumerate() {
                println!("  {:>2}) {label}", n + 1);
            }
        }
        println!("   u) Download from a web address (http or https)");
        let a = ask("Backup to restore (Enter cancels): ");
        let data = match a.as_deref() {
            None | Some("") => None,
            Some("u") | Some("U") => match ask("Address: ") {
                Some(url) if url.starts_with("http://") || url.starts_with("https://") => match download(&url) {
                    Ok(d) => Some(d),
                    Err(e) => {
                        println!("Download failed: {e:#}");
                        None
                    }
                },
                _ => None,
            },
            Some(x) => x.parse::<usize>().ok().and_then(|n| found.get(n.checked_sub(1)?)).and_then(|(_, p)| std::fs::read(p).ok()),
        };
        for d in &mounted {
            let _ = Command::new("umount").arg(d).status();
            let _ = std::fs::remove_dir(d);
        }
        let Some(data) = data else { return Ok(()) };
        let Some(pass) = secret("Backup passphrase: ") else { return Ok(()) };
        println!("The configuration and the firewall's state files (certificate, SSH host keys, leases, Tailscale) are replaced.");
        if !yes("Restore this backup?") {
            return Ok(());
        }
        match crate::backup::restore(&data, &pass, self.config, self.state, "console") {
            Ok(log) => {
                for l in log {
                    println!("  {l}");
                }
                // The web interface reads the restored certificate and configuration.
                let _ = Command::new("systemctl").args(["try-restart", "vsfw.service"]).status();
                println!("\nCheck the interface assignment (option 1), then apply (option 5).");
            }
            Err(e) => println!("Not restored: {e:#}"),
        }
        Ok(())
    }

    fn apply(&self) -> Result<()> {
        if crate::apply::pending(self.apply_dir).is_some() {
            println!("\nA change is already waiting for confirmation. Keep or roll it back first.");
            return Ok(());
        }
        println!();
        // A new system: apply the defaults (after assigning interfaces) without a saved file.
        if !self.config.exists() && !self.save(&self.load()?, "console: defaults") {
            return Ok(());
        }
        if let Err(e) = crate::apply::apply_config(self.config, self.apply_dir, CONFIRM_SECS) {
            println!("\nNot applied: {e:#}");
            return Ok(());
        }
        self.keep_or_roll_back();
        Ok(())
    }

    fn keep_or_roll_back(&self) {
        let Some(p) = crate::apply::pending(self.apply_dir) else {
            println!("\nNo change is waiting for confirmation.");
            return;
        };
        let left = p.deadline.saturating_sub(crate::apply::now());
        println!("\nCheck that the network works. Without an answer the change is rolled back in {left} s.");
        let keep = yes("Keep the change?");
        let r = if crate::apply::pending(self.apply_dir).is_none() {
            println!("The change was already rolled back (no answer in time).");
            return;
        } else if keep {
            crate::apply::confirm(self.apply_dir)
        } else {
            crate::apply::rollback(self.apply_dir)
        };
        match r {
            Ok(()) => println!("{}", if keep { "Changes kept." } else { "Rolled back." }),
            Err(e) => println!("{e:#}"),
        }
    }

    fn menu(&self) -> Result<()> {
        // A clean screen with the logo, where the start-up screen had it: no boot
        // messages above the menu.
        // The cursor too (the start-up screen hides it).
        print!("\x1b[H\x1b[2J\x1b[?25h");
        print_banner();
        loop {
            self.status();
            let pending = crate::apply::pending(self.apply_dir).is_some();
            println!();
            println!("  1) Assign interfaces              6) Restart the web interface");
            println!("  2) Set an interface IP address    7) Reboot");
            println!("  3) Reset a user's password        8) Power off");
            println!("  4) Restore an earlier configuration");
            println!("  5) Apply the configuration        s) Shell");
            println!("  b) Restore a full backup (file on the firewall, USB stick or web address)");
            if pending {
                println!("  9) Keep or roll back the pending change");
            }
            println!("  0) Exit");
            let Some(a) = ask("\nSelect: ") else { return Ok(()) };
            let r = match a.as_str() {
                "1" => self.assign(),
                "2" => self.set_ip(),
                "3" => self.password(),
                "4" => self.restore(),
                "b" | "B" => self.restore_backup(),
                "5" => self.apply(),
                "9" if pending => {
                    self.keep_or_roll_back();
                    Ok(())
                }
                "6" => {
                    let ok = Command::new("systemctl").args(["restart", "vsfw.service"]).status().is_ok_and(|s| s.success());
                    println!("{}", if ok { "Web interface restarted." } else { "Restart failed; see journalctl -u vsfw." });
                    Ok(())
                }
                "7" if yes("Reboot now?") => {
                    let _ = Command::new("systemctl").arg("reboot").status();
                    return Ok(());
                }
                "8" if yes("Power off now?") => {
                    let _ = Command::new("systemctl").arg("poweroff").status();
                    return Ok(());
                }
                "s" => {
                    println!("\nType exit to return to the menu.\n");
                    let shell = std::env::var("SHELL").ok().filter(|s| !s.is_empty()).unwrap_or_else(|| "/bin/bash".into());
                    let _ = Command::new(shell).arg("-l").status();
                    continue;
                }
                "0" | "q" => return Ok(()),
                _ => continue,
            };
            if let Err(e) = r {
                println!("\n{e:#}");
            }
            pause();
        }
    }
}

/// The logo: the shield (17 columns) and the lettering, 6 rows. Each shield row has a
/// color map of the same length: B blue, O orange, W white, G green, space none.
const SHIELD: [(&str, &str); 6] = [
    ("▄███████████████▄", "BBBBBBBBBBBBBBBBB"),
    ("██▌▄▄▄▄▄▄▄▄▄▄▄▐██", "BBOWWWWWWWWWWWOBB"),
    ("██▌█▀       ▀█▐██", "BBOWG       OWOBB"),
    ("▀█▌█ ┴┴┴┴┴┴┴ █▐█▀", "BBOW BBBBBBB WOBB"),
    (" ▀█▄▀▀▀▀▀▀▀▀▀▄█▀ ", " BBOWWWWWWWWWOBB "),
    ("    ▀▀█████▀▀    ", "    BBBBBBBBB    "),
];
/// "vsfw" as the web interface shows it: heavy lowercase, "vs" (the first 18 columns)
/// orange and "fw" white. Half blocks: two pixels per row.
const LETTERS: [&str; 6] = [
    "                      ▄███              ",
    "▄▄▄   ▄▄▄  ▄▄▄▄▄▄  ▄▄▄███▄ ▄▄▄   ▄   ▄▄▄",
    "███   ███ ███  ▀▀▀ ▀▀███▀▀ ███  ███  ███",
    " ██▄ ▄██   ▀████▄▄   ███    ██▄█████▄██ ",
    "  ██▄██   ▄▄▄  ███   ███     ███▀ ▀███  ",
    "   ███    ▀██▄▄██▀   ███     ▀█▀   ▀█▀  ",
];
const VS_COLUMNS: usize = 18;

/// The logo's colors (the web interface's accent orange, the shield's blue, the
/// port's green light).
const ORANGE: (u8, u8, u8) = (0xe2, 0x53, 0x3c);
const BLUE: (u8, u8, u8) = (0x53, 0x86, 0xe4);
const GREEN: (u8, u8, u8) = (0x22, 0xc5, 0x5e);

/// Is standard output a Linux virtual terminal (the screen), not a serial port or a
/// terminal emulator?
fn on_vt() -> bool {
    std::fs::read_link("/proc/self/fd/1").is_ok_and(|p| p.to_string_lossy().strip_prefix("/dev/tty").is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())))
}

/// The escape sequence for a color letter of the maps above. The screen has 16 colors:
/// its brown, bright blue and bright green are set to the logo's colors (Linux's
/// palette sequence) and used in bold, which is the bright half there. Elsewhere,
/// 24-bit color, which terminal emulators show as is.
fn color(c: char, vt: bool) -> String {
    let rgb = |(r, g, b): (u8, u8, u8)| format!("\x1b[38;2;{r};{g};{b}m");
    match (c, vt) {
        ('O', true) => "\x1b[0;33m".into(),
        ('B', true) => "\x1b[1;34m".into(),
        ('G', true) => "\x1b[1;32m".into(),
        ('W', true) => "\x1b[1;37m".into(),
        ('O', false) => rgb(ORANGE),
        ('B', false) => rgb(BLUE),
        ('G', false) => rgb(GREEN),
        ('W', false) => "\x1b[1;97m".into(),
        _ => "\x1b[0m".into(),
    }
}

/// The logo, in color, as rows of text with escape sequences.
pub fn banner(vt: bool) -> Vec<String> {
    SHIELD
        .iter()
        .zip(LETTERS)
        .map(|((art, map), letters)| {
            let mut out = String::new();
            let mut cur = ' ';
            let cells = art.chars().zip(map.chars()).chain("  ".chars().map(|c| (c, ' '))).chain(letters.chars().enumerate().map(|(i, c)| (c, if i < VS_COLUMNS { 'O' } else { 'W' })));
            for (ch, c) in cells {
                let c = if ch == ' ' { cur } else { c };
                if c != cur {
                    out += &color(c, vt);
                    cur = c;
                }
                out.push(ch);
            }
            out + "\x1b[0m"
        })
        .collect()
}

fn print_banner() {
    let vt = on_vt();
    if vt {
        let hex = |(r, g, b): (u8, u8, u8)| format!("{r:02x}{g:02x}{b:02x}");
        // Palette entries: 3 brown, C bright blue, A bright green.
        print!("\x1b]P3{}\x1b]PC{}\x1b]PA{}", hex(ORANGE), hex(BLUE), hex(GREEN));
    }
    println!();
    for l in banner(vt) {
        println!("  {l}");
    }
}

fn active(unit: &str) -> bool {
    std::process::Command::new("systemctl").args(["-q", "is-active", unit]).status().is_ok_and(|s| s.success())
}

/// What the boot waits for, for the start-up screen.
fn starting_what() -> &'static str {
    if active("network-online.target") { "Starting the services" } else { "Waiting for the network" }
}

/// `vsfw splash`: the banner, then a "Starting" line with the time since the start, until
/// the boot is finished (or the console menu stops this service). At most 10 minutes.
pub fn splash() -> Result<()> {
    use std::io::Write;
    let mut out = std::io::stdout();
    // No cursor blinking after the "Starting" line.
    print!("\x1b[H\x1b[2J\x1b[?25l");
    print_banner();
    println!("\n  vsfw {}\n", env!("VSFW_VERSION"));
    let t0 = std::time::Instant::now();
    let spin = ['|', '/', '-', '\\'];
    let mut i = 0usize;
    loop {
        let s = t0.elapsed().as_secs();
        let state = std::process::Command::new("systemctl").arg("is-system-running").output().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
        if state != "starting" && state != "initializing" || s > 600 {
            println!("\r  Started.{:40}\x1b[?25h", "");
            return Ok(());
        }
        print!("\r  {} {} ({s} s){:10}", spin[i % 4], starting_what(), "");
        let _ = out.flush();
        i += 1;
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
}

pub fn run_menu(config: &Path, state: &Path, apply_dir: &Path) -> Result<()> {
    if unsafe { geteuid() } != 0 {
        bail!("the console menu needs root (sudo vsfw console)");
    }
    Con { config, state, apply_dir }.menu()
}

/// Backup files under `dir`, `depth` folder levels deep.
fn find_backups(dir: &Path, depth: u32) -> Vec<std::path::PathBuf> {
    let mut v = vec![];
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() && depth > 0 {
                v.extend(find_backups(&p, depth - 1));
            } else if p.extension().is_some_and(|x| x == "vsfwbak") {
                v.push(p);
            }
        }
    }
    v.sort();
    v.reverse();
    v
}

fn download(url: &str) -> Result<Vec<u8>> {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let agent: ureq::Agent = ureq::Agent::config_builder().timeout_global(Some(std::time::Duration::from_secs(120))).build().into();
    let mut r = agent.get(url).call()?;
    Ok(r.body_mut().with_config().limit(256 * 1024 * 1024).read_to_vec()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn banner_rows_line_up() {
        for (art, map) in SHIELD {
            assert_eq!((art.chars().count(), map.chars().count()), (17, 17), "{art}");
        }
        assert!(LETTERS.iter().all(|l| l.chars().count() == LETTERS[0].chars().count()));
        // Without the escape sequences, every row is as wide: shield, 2 spaces, letters.
        let strip = |s: &str| {
            let mut out = String::new();
            let mut esc = false;
            for c in s.chars() {
                match (esc, c) {
                    (false, '\x1b') => esc = true,
                    (true, 'm') => esc = false,
                    (false, c) => out.push(c),
                    _ => {}
                }
            }
            out
        };
        for vt in [true, false] {
            let rows = banner(vt);
            assert!(rows.iter().all(|r| strip(r).chars().count() == 17 + 2 + 40), "{rows:?}");
            assert!(rows.iter().all(|r| r.ends_with("\x1b[0m")));
        }
        // "vs" orange, "fw" white.
        assert!(banner(false)[1].contains("\x1b[38;2;226;83;60m▄▄▄"));
        assert!(banner(true)[1].contains("\x1b[0;33m▄▄▄"));
    }
}
