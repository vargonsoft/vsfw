//! Root-side helpers for the web interface's Status and Diagnostics pages:
//! service control, packet capture and the connection state table. The web
//! interface runs them through sudo (`vsfw service|capture|states`), so each
//! checks its arguments itself.

use anyhow::{Result, anyhow, bail};
use std::process::Command;
use std::time::{Duration, Instant};

/// Services shown on Status > Services and the dashboard: unit and what it does.
/// vsfw-* units exist only when the configuration uses them.
pub const SERVICES: &[(&str, &str)] = &[
    ("vsfw", "Web interface"),
    ("systemd-networkd", "Interfaces"),
    ("nftables", "Firewall"),
    ("vsfw-dnsmasq", "DNS and DHCP"),
    ("vsfw-dnswatch", "Upstream DNS tracking"),
    ("vsfw-gwmon", "Gateway monitoring"),
    ("vsfw-chrony", "Time (NTP)"),
    ("vsfw-ddns", "Dynamic DNS"),
    ("vsfw-miniupnpd", "UPnP and NAT-PMP"),
    ("vsfw-syslog", "Remote syslog"),
    ("ssh", "SSH"),
];

/// Services that may only be restarted: stopping them would open the firewall
/// (nftables flushes the ruleset), drop the network, or end this web interface.
pub const RESTART_ONLY: &[&str] = &["vsfw", "systemd-networkd", "nftables", "ssh"];

/// `vsfw service start|stop|restart <unit>`
pub fn service(action: &str, unit: &str) -> Result<()> {
    if !SERVICES.iter().any(|(u, _)| *u == unit) {
        bail!("'{unit}' is not a service vsfw manages");
    }
    match action {
        "start" | "restart" => {}
        "stop" if !RESTART_ONLY.contains(&unit) => {}
        "stop" => bail!("{unit} can only be restarted"),
        _ => bail!("unknown action '{action}' (start, stop or restart)"),
    }
    let mut c = Command::new("systemctl");
    // The web interface restarting itself: answer the request first.
    if unit == "vsfw" {
        c.arg("--no-block");
    }
    let out = c.args([action, &format!("{unit}.service")]).output()?;
    if !out.status.success() {
        bail!("systemctl {action} {unit}: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(())
}

pub fn valid_device(dev: &str) -> bool {
    !dev.is_empty()
        && dev.len() <= 15
        && dev.chars().all(|c| c.is_ascii_alphanumeric() || "._-@".contains(c))
        && !dev.starts_with('-')
        && std::path::Path::new(&format!("/sys/class/net/{dev}")).exists()
}

/// A tcpdump filter expression: printable text, not an option.
pub fn valid_filter(f: &str) -> bool {
    f.len() <= 500 && !f.trim_start().starts_with('-') && f.chars().all(|c| c.is_ascii_graphic() || c == ' ')
}

/// `vsfw capture`: packets on a device as a pcap file, base64 on stdout.
pub fn capture(dev: &str, count: u32, secs: u64, filter: &str) -> Result<()> {
    use base64::Engine;
    use std::io::Read;
    if dev != "any" && !valid_device(dev) {
        bail!("no network device '{dev}'");
    }
    if !valid_filter(filter) {
        bail!("invalid filter");
    }
    let tcpdump = ["/usr/bin/tcpdump", "/usr/sbin/tcpdump"].into_iter().find(|p| std::path::Path::new(p).exists());
    let tcpdump = tcpdump.ok_or_else(|| anyhow!("tcpdump is not installed (apt install tcpdump)"))?;
    let count = count.clamp(1, 10_000).to_string();
    let mut args = vec!["-i", dev, "-n", "-s", "262144", "-U", "-w", "-", "-c", count.as_str()];
    // Run as root: tcpdump otherwise drops to the tcpdump user, which may not exist.
    args.extend(["-Z", "root"]);
    if !filter.trim().is_empty() {
        args.push(filter.trim());
    }
    let mut child = Command::new(tcpdump).args(&args).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn()?;
    let mut stdout = child.stdout.take().ok_or_else(|| anyhow!("no output"))?;
    let reader = std::thread::spawn(move || {
        let mut buf = vec![];
        let _ = stdout.by_ref().take(16 << 20).read_to_end(&mut buf);
        buf
    });
    let deadline = Instant::now() + Duration::from_secs(secs.clamp(1, 120));
    let status = loop {
        if let Some(s) = child.try_wait()? {
            break Some(s);
        }
        if Instant::now() >= deadline {
            // SIGINT-like end: tcpdump flushes what it has.
            let _ = Command::new("kill").args(["-INT", &child.id().to_string()]).status();
            std::thread::sleep(Duration::from_millis(500));
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let pcap = reader.join().unwrap_or_default();
    if pcap.is_empty() {
        let mut err = String::new();
        if let Some(mut e) = child.stderr.take() {
            let _ = e.read_to_string(&mut err);
        }
        bail!("tcpdump captured nothing: {}", err.lines().last().unwrap_or("").trim());
    }
    let _ = status;
    print!("{}", base64::engine::general_purpose::STANDARD.encode(&pcap));
    Ok(())
}

/// `vsfw states list`: the kernel's connection table, one entry per line.
pub fn states_list(filter: &str, limit: usize) -> Result<()> {
    let t = std::fs::read_to_string("/proc/net/nf_conntrack").map_err(|e| anyhow!("reading the connection table: {e}"))?;
    let f = filter.trim();
    for l in t.lines().filter(|l| f.is_empty() || l.contains(f)).take(limit) {
        println!("{l}");
    }
    Ok(())
}

unsafe extern "C" {
    fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
    fn sendto(fd: i32, buf: *const u8, len: usize, flags: i32, addr: *const u8, addrlen: u32) -> isize;
    fn recv(fd: i32, buf: *mut u8, len: usize, flags: i32) -> isize;
    fn close(fd: i32) -> i32;
}

/// `vsfw states flush`: empty the connection table (ctnetlink delete with no
/// tuple, for IPv4 and IPv6). Existing connections are then matched again by
/// the rules as they continue.
pub fn states_flush() -> Result<()> {
    const AF_NETLINK: i32 = 16;
    const NETLINK_NETFILTER: i32 = 12;
    // SOCK_RAW | SOCK_CLOEXEC
    let fd = unsafe { socket(AF_NETLINK, 3 | 0o2000000, NETLINK_NETFILTER) };
    if fd < 0 {
        bail!("netlink socket: {}", std::io::Error::last_os_error());
    }
    let result = (|| -> Result<()> {
        for (seq, family) in [(1u32, 2u8), (2, 10)] {
            let mut m = vec![];
            m.extend(20u32.to_ne_bytes()); // length: header 16 + nfgenmsg 4
            m.extend(((1u16 << 8) | 2).to_ne_bytes()); // NFNL_SUBSYS_CTNETLINK, IPCTNL_MSG_CT_DELETE
            m.extend(5u16.to_ne_bytes()); // NLM_F_REQUEST | NLM_F_ACK
            m.extend(seq.to_ne_bytes());
            m.extend(0u32.to_ne_bytes());
            m.extend([family, 0, 0, 0]); // nfgenmsg: family, version 0, res_id 0
            let mut addr = [0u8; 12];
            addr[0..2].copy_from_slice(&(AF_NETLINK as u16).to_ne_bytes());
            if unsafe { sendto(fd, m.as_ptr(), m.len(), 0, addr.as_ptr(), 12) } < 0 {
                bail!("netlink send: {}", std::io::Error::last_os_error());
            }
            let mut buf = [0u8; 4096];
            let n = unsafe { recv(fd, buf.as_mut_ptr(), buf.len(), 0) };
            if n < 20 {
                bail!("netlink: no reply");
            }
            // NLMSG_ERROR (2) carrying error 0 is the acknowledgement.
            let ty = u16::from_ne_bytes([buf[4], buf[5]]);
            let err = i32::from_ne_bytes([buf[16], buf[17], buf[18], buf[19]]);
            if ty == 2 && err != 0 && err != -2 {
                bail!("flushing the connection table: {}", std::io::Error::from_raw_os_error(-err));
            }
        }
        Ok(())
    })();
    unsafe { close(fd) };
    result
}

/// One connection-table line, parsed for display.
#[derive(Debug, Default, PartialEq)]
pub struct State {
    pub family: String,
    pub proto: String,
    pub expires: u64,
    /// TCP state (ESTABLISHED, ...), empty for others.
    pub tcp: String,
    pub src: String,
    pub dst: String,
    pub sport: String,
    pub dport: String,
    /// Reply direction: where the answer comes from and goes to (differs under NAT).
    pub rsrc: String,
    pub rdst: String,
    pub rsport: String,
    pub rdport: String,
    pub assured: bool,
    pub unreplied: bool,
}

pub fn parse_state(l: &str) -> Option<State> {
    let f: Vec<&str> = l.split_whitespace().collect();
    if f.len() < 6 {
        return None;
    }
    let mut s = State { family: f[0].into(), proto: f[2].into(), expires: f[4].parse().ok()?, ..Default::default() };
    let mut dir = 0;
    for x in &f[5..] {
        match x.split_once('=') {
            Some(("src", v)) => {
                dir += 1;
                if dir == 1 { s.src = v.into() } else { s.rsrc = v.into() }
            }
            Some(("dst", v)) => {
                if dir <= 1 { s.dst = v.into() } else { s.rdst = v.into() }
            }
            Some(("sport", v)) => {
                if dir <= 1 { s.sport = v.into() } else { s.rsport = v.into() }
            }
            Some(("dport", v)) => {
                if dir <= 1 { s.dport = v.into() } else { s.rdport = v.into() }
            }
            Some(_) => {}
            None if *x == "[ASSURED]" => s.assured = true,
            None if *x == "[UNREPLIED]" => s.unreplied = true,
            None if dir == 0 && x.chars().all(|c| c.is_ascii_uppercase() || c == '_') => s.tcp = x.to_string(),
            None => {}
        }
    }
    Some(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_states() {
        let l = "ipv4     2 tcp      6 431720 ESTABLISHED src=10.99.0.5 dst=104.26.13.205 sport=37332 dport=443 src=104.26.13.205 dst=192.168.50.131 sport=443 dport=37332 [ASSURED] mark=0 zone=0 use=2";
        let s = parse_state(l).unwrap();
        assert_eq!((s.proto.as_str(), s.tcp.as_str(), s.expires, s.assured), ("tcp", "ESTABLISHED", 431720, true));
        assert_eq!((s.src.as_str(), s.dst.as_str(), s.sport.as_str(), s.dport.as_str()), ("10.99.0.5", "104.26.13.205", "37332", "443"));
        assert_eq!((s.rsrc.as_str(), s.rdst.as_str()), ("104.26.13.205", "192.168.50.131"));
        let u = parse_state("ipv4     2 udp      17 25 src=10.99.0.5 dst=1.1.1.1 sport=5000 dport=53 [UNREPLIED] src=1.1.1.1 dst=10.99.0.5 sport=53 dport=5000 mark=0 use=1").unwrap();
        assert!(u.unreplied && u.tcp.is_empty());
        assert!(service("restart", "sshd-fake").is_err() && service("stop", "nftables").is_err());
        assert!(valid_filter("tcp port 443 and host 10.0.0.1") && !valid_filter("-w /etc/x") && !valid_filter("a;b\n"));
    }
}
