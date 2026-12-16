//! Interfaces > Wireless: hostapd's configuration (one file per radio) and its unit.

use super::{GEN_DIR, HEADER};
use crate::model::*;
use std::fmt::Write;

pub const UNIT: &str = "/etc/systemd/system/vsfw-hostapd.service";

/// The radios hostapd serves: enabled, with at least the first network on.
pub fn active(c: &Config) -> impl Iterator<Item = &Radio> {
    c.wifi.radios.iter().filter(|r| r.enabled && !r.is_client() && r.networks.first().is_some_and(|s| s.enabled))
}

pub fn conf_path(r: &Radio) -> String {
    format!("{GEN_DIR}/hostapd-{}.conf", r.device)
}

/// 40 MHz: the second channel above or below ("HT40+" / "HT40-").
fn ht40(band: &str, ch: u16) -> &'static str {
    let above = if band == "2g" { ch <= 7 } else { (ch / 4) % 2 == 1 };
    if above { "[HT40+]" } else { "[HT40-]" }
}

/// 80 MHz: the centre channel of the block of four a 5 GHz channel is in.
fn center80(ch: u16) -> u16 {
    match ch {
        36..=48 => 42,
        52..=64 => 58,
        100..=112 => 106,
        116..=128 => 122,
        132..=144 => 138,
        _ => 155,
    }
}

/// 160 MHz: the centre channel of the block of eight (36 to 64, 100 to 128).
fn center160(ch: u16) -> u16 {
    if ch <= 64 { 50 } else { 114 }
}

/// hostapd's operating width (1: 80 MHz, 2: 160 MHz) and centre channel, beyond 40 MHz.
fn wide(r: &Radio) -> Option<(u8, u16)> {
    match r.width {
        _ if r.channel == 0 || r.band != "5g" => None,
        80 => Some((1, center80(r.channel))),
        160 => Some((2, center160(r.channel))),
        _ => None,
    }
}

pub fn hostapd(c: &Config, r: &Radio) -> String {
    let mut o = String::new();
    macro_rules! l { ($($t:tt)*) => {{ let _ = writeln!(o, $($t)*); }} }
    let g5 = r.band == "5g";
    l!("# {HEADER}");
    l!("# WiFi radio {}{}", r.device, if r.description.is_empty() { String::new() } else { format!(" ({})", r.description.replace('\n', " ")) });
    l!("interface={}", r.device);
    l!("driver=nl80211");
    l!("ctrl_interface=/run/hostapd");
    l!("ctrl_interface_group=0");
    l!("country_code={}", c.wifi.country);
    l!("ieee80211d=1");
    if g5 {
        l!("# Radar detection on the channels that require it.");
        l!("ieee80211h=1");
    }
    l!("hw_mode={}", if g5 { "a" } else { "g" });
    l!("channel={}", r.channel);
    l!("wmm_enabled=1");
    l!("ieee80211n=1");
    if r.width >= 40 && r.channel != 0 {
        l!("ht_capab={}", ht40(&r.band, r.channel));
    }
    if g5 {
        l!("ieee80211ac=1");
        if r.width == 160 {
            // hostapd refuses this where the card cannot do 160 MHz.
            l!("vht_capab=[VHT160]");
        }
        if let Some((w, centre)) = wide(r) {
            l!("vht_oper_chwidth={w}");
            l!("vht_oper_centr_freq_seg0_idx={centre}");
        }
    }
    if r.wifi6 {
        l!("ieee80211ax=1");
        if let Some((w, centre)) = wide(r) {
            l!("he_oper_chwidth={w}");
            l!("he_oper_centr_freq_seg0_idx={centre}");
        }
    }
    for (n, s) in r.networks.iter().enumerate().filter(|(_, s)| s.enabled) {
        l!("");
        if n > 0 {
            l!("bss={}", s.device);
        }
        l!("ssid={}", s.ssid);
        l!("utf8_ssid=1");
        if let Some(b) = c.bridges.iter().find(|b| b.members.contains(&s.device)) {
            l!("bridge={}", b.device);
        }
        if s.hidden {
            l!("ignore_broadcast_ssid=1");
        }
        if s.isolate {
            l!("ap_isolate=1");
        }
        l!("auth_algs=1");
        let (mgmt, mfp) = match s.security.as_str() {
            "wpa2" => ("WPA-PSK", 0),
            "wpa3" => ("SAE", 2),
            "wpa2-wpa3" => ("WPA-PSK SAE", 1),
            _ => ("", 0),
        };
        if mgmt.is_empty() {
            l!("wpa=0");
            continue;
        }
        l!("wpa=2");
        l!("wpa_key_mgmt={mgmt}");
        l!("rsn_pairwise=CCMP");
        l!("wpa_passphrase={}", s.passphrase);
        if mfp > 0 {
            l!("ieee80211w={mfp}");
        }
        if mfp == 1 {
            l!("sae_require_mfp=1");
        }
    }
    o
}

pub fn unit(c: &Config) -> String {
    let confs: Vec<String> = active(c).map(conf_path).collect();
    format!(
        "# {HEADER}
[Unit]
Description=vsfw WiFi access points (hostapd)
After=network-pre.target
Before=network.target

[Service]
Type=simple
# A radio may start switched off (rfkill).
ExecStartPre=-/usr/sbin/rfkill unblock wlan
ExecStart=/usr/sbin/hostapd {}
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
",
        confs.join(" ")
    )
}

pub const CLIENT_UNIT: &str = "/etc/systemd/system/vsfw-wpa-supplicant.service";

/// Radios in client mode that join a network.
pub fn clients(c: &Config) -> impl Iterator<Item = &Radio> {
    c.wifi.radios.iter().filter(|r| r.enabled && r.is_client())
}

pub fn client_path(r: &Radio) -> String {
    format!("{GEN_DIR}/wpa_supplicant-{}.conf", r.device)
}

fn hex(s: &str) -> String {
    s.bytes().map(|b| format!("{b:02x}")).collect()
}

/// wpa_supplicant's file for a radio in client mode. The name is written in hex, so any
/// character is safe; a quoted password ends at its last quote.
pub fn wpa_supplicant(c: &Config, r: &Radio) -> String {
    let k = &r.client;
    let mut o = String::new();
    macro_rules! l { ($($t:tt)*) => {{ let _ = writeln!(o, $($t)*); }} }
    l!("# {HEADER}");
    l!("# WiFi client on {}: joins \"{}\"", r.device, k.ssid.replace('\n', " "));
    l!("ctrl_interface=DIR=/run/wpa_supplicant GROUP=root");
    l!("country={}", c.wifi.country);
    l!("update_config=0");
    l!("network={{");
    l!("\tssid={}", hex(&k.ssid));
    if k.hidden {
        l!("\tscan_ssid=1");
    }
    match k.security.as_str() {
        "open" => l!("\tkey_mgmt=NONE"),
        "wpa2" => {
            l!("\tkey_mgmt=WPA-PSK");
            l!("\tpsk=\"{}\"", k.passphrase);
        }
        "wpa3" => {
            l!("\tkey_mgmt=SAE");
            l!("\tieee80211w=2");
            l!("\tsae_password=\"{}\"", k.passphrase);
        }
        _ => {
            l!("\tkey_mgmt=WPA-PSK SAE");
            l!("\tieee80211w=1");
            l!("\tpsk=\"{}\"", k.passphrase);
            l!("\tsae_password=\"{}\"", k.passphrase);
        }
    }
    l!("}}");
    o
}

/// One wpa_supplicant for every client radio (-N starts the next interface).
pub fn client_unit(c: &Config) -> String {
    let args: Vec<String> = clients(c).map(|r| format!("-D nl80211 -i {} -c {}", r.device, client_path(r))).collect();
    format!(
        "# {HEADER}
[Unit]
Description=vsfw WiFi clients (wpa_supplicant)
After=network-pre.target
Before=network.target

[Service]
Type=simple
ExecStartPre=-/usr/sbin/rfkill unblock wlan
ExecStart=/usr/sbin/wpa_supplicant -s {}
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
",
        args.join(" -N ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::confgen::tests::sample;

    fn wifi() -> Config {
        let mut c = sample();
        c.wifi.country = "DE".into();
        c.wifi.radios.push(Radio {
            device: "wlan0".into(),
            enabled: true,
            band: "5g".into(),
            channel: 44,
            width: 80,
            networks: vec![
                Ssid { enabled: true, device: "wlan0".into(), ssid: "Home".into(), security: "wpa2-wpa3".into(), passphrase: "correct horse".into(), ..Default::default() },
                Ssid { enabled: true, device: "wlan0_1".into(), ssid: "Guests".into(), security: "wpa2".into(), passphrase: "guestpass1".into(), isolate: true, ..Default::default() },
                Ssid { enabled: false, device: "wlan0_2".into(), ssid: "Off".into(), security: "open".into(), ..Default::default() },
            ],
            ..Default::default()
        });
        c.bridges.push(Bridge { device: "br0".into(), members: vec!["wlan0".into()], ..Default::default() });
        c
    }

    #[test]
    fn hostapd_conf() {
        let c = wifi();
        assert!(validate_wifi(&c).is_empty(), "{:?}", validate_wifi(&c));
        let s = hostapd(&c, &c.wifi.radios[0]);
        for want in [
            "interface=wlan0\n",
            "country_code=DE\n",
            "hw_mode=a\nchannel=44\n",
            "ht_capab=[HT40+]\n",
            "vht_oper_chwidth=1\nvht_oper_centr_freq_seg0_idx=42\n",
            "ssid=Home\nutf8_ssid=1\nbridge=br0\n",
            "wpa_key_mgmt=WPA-PSK SAE\n",
            "ieee80211w=1\nsae_require_mfp=1\n",
            "bss=wlan0_1\nssid=Guests\n",
            "ap_isolate=1\n",
        ] {
            assert!(s.contains(want), "{want:?} missing:\n{s}");
        }
        assert!(!s.contains("wlan0_2") && !s.contains("ssid=Off"));
        assert!(unit(&c).contains("ExecStart=/usr/sbin/hostapd /etc/vsfw/generated/hostapd-wlan0.conf\n"));
        assert_eq!((ht40("5g", 48), ht40("2g", 11), center80(157)), ("[HT40-]", "[HT40-]", 155));
        let mut c = c;
        c.wifi.radios[0].width = 160;
        c.wifi.radios[0].channel = 100;
        c.wifi.radios[0].wifi6 = true;
        assert!(validate_wifi(&c).is_empty(), "{:?}", validate_wifi(&c));
        let s = hostapd(&c, &c.wifi.radios[0]);
        assert!(s.contains("vht_capab=[VHT160]\nvht_oper_chwidth=2\nvht_oper_centr_freq_seg0_idx=114\n") && s.contains("he_oper_chwidth=2\nhe_oper_centr_freq_seg0_idx=114\n"), "{s}");
        for (ch, ok) in [(0, false), (36, true), (64, true), (132, false), (149, false)] {
            c.wifi.radios[0].channel = ch;
            assert_eq!(validate_wifi(&c).is_empty(), ok, "channel {ch}: {:?}", validate_wifi(&c));
        }
        c.wifi.radios[0].band = "2g".into();
        c.wifi.radios[0].channel = 6;
        assert!(!validate_wifi(&c).is_empty());
    }

    #[test]
    fn client_conf() {
        let mut c = sample();
        c.wifi.country = "US".into();
        let mk = |dev: &str, sec: &str| Radio {
            device: dev.into(),
            enabled: true,
            mode: "client".into(),
            client: WifiClient { ssid: "Café \"Up\"".into(), security: sec.into(), passphrase: "pass\"word 1".into(), hidden: true },
            ..Default::default()
        };
        c.wifi.radios = vec![mk("wlan0", "wpa2-wpa3"), mk("wlan1", "wpa3")];
        assert!(validate_wifi(&c).is_empty(), "{:?}", validate_wifi(&c));
        let s = wpa_supplicant(&c, &c.wifi.radios[0]);
        for want in ["country=US\n", "\tssid=436166c3a92022557022\n", "\tscan_ssid=1\n", "\tkey_mgmt=WPA-PSK SAE\n\tieee80211w=1\n\tpsk=\"pass\"word 1\"\n"] {
            assert!(s.contains(want), "{want:?} missing:\n{s}");
        }
        assert!(wpa_supplicant(&c, &c.wifi.radios[1]).contains("\tkey_mgmt=SAE\n\tieee80211w=2\n\tsae_password="));
        assert!(client_unit(&c).contains("-s -D nl80211 -i wlan0 -c /etc/vsfw/generated/wpa_supplicant-wlan0.conf -N -D nl80211 -i wlan1 -c"));
        assert_eq!(active(&c).count(), 0, "no access point for client radios");
        c.bridges.push(Bridge { device: "br0".into(), members: vec!["wlan0".into()], ..Default::default() });
        c.wifi.radios[1].client.passphrase = "short".into();
        let e = validate_wifi(&c).join("\n");
        assert!(e.contains("cannot be a bridge port") && e.contains("8 to 63"), "{e}");
    }

    #[test]
    fn wifi_checks() {
        let mut c = wifi();
        c.wifi.country = "XX".into();
        c.wifi.radios[0].channel = 13;
        c.wifi.radios[0].networks[1].passphrase = "short".into();
        c.wifi.radios[0].networks[0].device = "wlan9".into();
        let e = validate_wifi(&c).join("\n");
        for want in ["choose the country", "channel 13 is not a 5 GHz channel", "8 to 63 printable", "radio's own device"] {
            assert!(e.contains(want), "{want}: {e}");
        }
    }
}
