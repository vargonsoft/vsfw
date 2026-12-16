//! Firewall > Traffic Shaper: CAKE smart queue management per WAN.

use super::ui::*;
use super::*;
use crate::model::*;
use axum::Extension;
use maud::{Markup, html};

/// "95", "2.5" (Mbit/s) → kbit/s; "" → 0.
pub(super) fn parse_mbit(s: &str) -> Option<u32> {
    let s = s.trim();
    if s.is_empty() {
        return Some(0);
    }
    let v: f64 = s.parse().ok().filter(|v: &f64| v.is_finite() && *v >= 0.0)?;
    Some((v * 1000.0).round() as u32)
}

pub(super) fn mbit(kbit: u32) -> String {
    match kbit {
        0 => String::new(),
        k if k % 1000 == 0 => (k / 1000).to_string(),
        k => format!("{}", k as f64 / 1000.0),
    }
}

fn fmt_bytes(b: u64) -> String {
    match b {
        b if b >= 1 << 30 => format!("{:.1} GB", b as f64 / (1u64 << 30) as f64),
        b if b >= 1 << 20 => format!("{:.1} MB", b as f64 / (1u64 << 20) as f64),
        b => format!("{:.0} kB", b as f64 / 1024.0),
    }
}

fn form(c: &Config, errs: &[String]) -> Markup {
    let links: Vec<(&str, &str)> = crate::sqm::LINKS.to_vec();
    let status = crate::sqm::status();
    html! {
        (super::qos::shaper_tabs("/firewall/shaper"))
        (errors(errs))
        p.muted {
            "Smart queue management keeps latency low while the line is busy (bufferbloat): the firewall sends and receives slightly below the line's speed, so the queue builds here, where CAKE shares it fairly between hosts, instead of in the modem. "
            "Set the speeds to about 90% of a measured speed test; set a direction to 0 or blank to leave it unshaped."
        }
        form method="post" {
            @if c.wans().next().is_none() { p { "No WAN interface is enabled." } }
            @for w in c.wans() {
                @let q = c.sqm.iter().find(|q| q.interface == w.id).cloned().unwrap_or_default();
                @let id = &w.id;
                (panel(&format!("{} ({})", w.label(), w.device), html! {
                    (check_field("Enable", &format!("{id}_enabled"), q.enabled, "Shape the traffic of this WAN with CAKE", ""))
                    (text_field("Download (Mbit/s)", &format!("{id}_download"), &mbit(q.download_kbit), "Traffic from the internet to the LAN."))
                    (text_field("Upload (Mbit/s)", &format!("{id}_upload"), &mbit(q.upload_kbit), "Traffic from the LAN to the internet."))
                    (select_field("Link type", &format!("{id}_link"), &q.link, &links,
                        "Compensates for the per-packet overhead of the access link, so the shaper's rate matches what the line carries. When unsure, choose Ethernet and set the speeds a little lower."))
                }))
            }
            (save_bar(""))
        }
        @if !status.is_empty() {
            (panel_flush("Active Queues", html! {
                table.table {
                    thead { tr { th { "Device" } th { "Direction" } th { "Rate" } th { "Sent" } th { "Packets" } th { "Dropped" } } }
                    tbody {
                        @for (dev, up, down) in &status {
                            @for (dir, st) in [("Upload", up), ("Download", down)] {
                                @if let Some(s) = st {
                                    tr {
                                        td.mono { (dev) } td { (dir) }
                                        td { (super::traffic::fmt_bps(s.rate as f64)) }
                                        td { (fmt_bytes(s.bytes)) } td { (s.packets) } td { (s.drops) }
                                    }
                                }
                            }
                        }
                    }
                }
            }))
        }
    }
}

pub async fn view(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let body = tokio::task::spawn_blocking(move || form(&c, &[])).await.unwrap_or_default();
    html(page(&ctx, &["Firewall", "Traffic Shaper"], body))
}

pub async fn save(State(st): State<S>, Extension(s): Extension<Sess>, Form(f): Form<F>) -> Response {
    let r = st
        .mutate(|c| {
            let mut e = vec![];
            let mut list = vec![];
            for w in c.wans() {
                let id = &w.id;
                let mut q = Sqm { interface: id.clone(), enabled: fon(&f, &format!("{id}_enabled")), link: fget(&f, &format!("{id}_link")), ..Default::default() };
                let mut parsed = true;
                for (field, out) in [("download", &mut q.download_kbit), ("upload", &mut q.upload_kbit)] {
                    match parse_mbit(&fget(&f, &format!("{id}_{field}"))) {
                        Some(v) => *out = v,
                        None => {
                            parsed = false;
                            e.push(format!("{}: the {field} speed must be a number of Mbit/s.", w.label()));
                        }
                    }
                }
                if parsed {
                    e.extend(validate_sqm(c, &q));
                }
                list.push(q);
            }
            if !e.is_empty() {
                return Err(e);
            }
            // Entries of WANs that are not enabled now are kept.
            let mut keep: Vec<Sqm> = c.sqm.iter().filter(|q| !list.iter().any(|n| n.interface == q.interface)).cloned().collect();
            keep.extend(list);
            c.sqm = keep;
            Ok(())
        })
        .await;
    match r {
        Ok(()) => back(&st, &s, "/firewall/shaper", "success", "Traffic shaper saved."),
        Err(e) => {
            let ctx = st.ctx(&s).await;
            let c = st.config().await;
            html(page(&ctx, &["Firewall", "Traffic Shaper"], form(&c, &e)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn speeds() {
        assert_eq!(parse_mbit("95"), Some(95000));
        assert_eq!(parse_mbit(" 2.5 "), Some(2500));
        assert_eq!(parse_mbit(""), Some(0));
        assert_eq!(parse_mbit("-1"), None);
        assert_eq!(parse_mbit("fast"), None);
        assert_eq!(mbit(2500), "2.5");
        assert_eq!(mbit(95000), "95");
    }
}
