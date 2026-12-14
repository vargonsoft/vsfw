//! Services > NTP: time servers with On/Off switches, the LAN time server, and sync status.

use super::ui::*;
use super::*;
use super::services::after;
use crate::confgen::ntp::KNOWN;
use crate::model::*;
use axum::extract::Path;
use axum::Extension;
use maud::{Markup, PreEscaped, html};

/// One line of `chronyc -c -n sources`.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Source {
    pub address: String,
    pub state: String,
    pub stratum: String,
    pub reach: u32,
    pub last_rx: String,
    pub offset_s: Option<f64>,
}

pub fn parse_sources(csv: &str) -> Vec<Source> {
    csv.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(',').collect();
            if f.len() < 8 || f[0] == "#" {
                return None;
            }
            Some(Source {
                state: f[1].into(),
                address: f[2].into(),
                stratum: f[3].into(),
                reach: u32::from_str_radix(f[5], 8).unwrap_or(0),
                last_rx: f[6].into(),
                offset_s: f[7].parse().ok(),
            })
        })
        .collect()
}

fn state_label(s: &str) -> (&'static str, &'static str) {
    match s {
        "*" => ("badge-ok", "Selected"),
        "+" => ("badge-ok", "Combined"),
        "-" => ("badge-muted", "Not combined"),
        "?" => ("badge-bad", "Unreachable"),
        "x" => ("badge-bad", "False ticker"),
        "~" => ("badge-warn", "Too variable"),
        _ => ("badge-muted", "Unknown"),
    }
}

fn fmt_offset(v: Option<f64>) -> String {
    match v {
        None => "–".into(),
        Some(v) if v.abs() < 0.001 => format!("{:+.0} µs", v * 1e6),
        Some(v) if v.abs() < 1.0 => format!("{:+.1} ms", v * 1e3),
        Some(v) => format!("{v:+.2} s"),
    }
}

fn chronyc(args: &[&str]) -> Option<String> {
    let o = std::process::Command::new("chronyc").args(args).output().ok()?;
    o.status.success().then(|| String::from_utf8_lossy(&o.stdout).to_string())
}

fn status_panel(c: &Config) -> Markup {
    let installed = std::path::Path::new("/usr/sbin/chronyd").exists();
    let sources = if installed { chronyc(&["-c", "-n", "sources"]) } else { None };
    let tracking = if installed { chronyc(&["-c", "tracking"]) } else { None };
    html! {
        (panel_flush("Status", html! {
            @if !installed {
                p.panel-note { "chrony is not installed, so the clock is not synchronized. Install the Debian package " code { "chrony" } " and apply the configuration." }
            } @else if !c.ntp.enabled {
                p.panel-note { "Time synchronization is disabled." }
            } @else if sources.is_none() {
                p.panel-note { "chrony is not running. Apply the configuration to start it." }
            } @else {
                @if let Some(t) = &tracking {
                    @let f: Vec<&str> = t.trim().split(',').collect();
                    @if f.len() > 4 {
                        p.panel-note {
                            "Stratum " (f[2]) ". System clock offset: " (fmt_offset(f[4].parse::<f64>().ok().map(|v| -v))) "."
                        }
                    }
                }
                table.table {
                    thead { tr { th { "Server" } th { "State" } th { "Stratum" } th { "Reachability" } th { "Last reply" } th { "Offset" } } }
                    tbody {
                        @let list = parse_sources(sources.as_deref().unwrap_or(""));
                        @if list.is_empty() { (empty_row(6, "No servers yet. Name resolution of the servers may still be in progress.")) }
                        @for s in &list {
                            @let (class, text) = state_label(&s.state);
                            tr {
                                td.mono { (s.address) }
                                td { span class={ "badge " (class) } { (text) } }
                                td { (s.stratum) }
                                td { (s.reach.count_ones()) " of last 8" }
                                td { @if s.last_rx == "-" || s.last_rx.is_empty() { "–" } @else { (s.last_rx) " s ago" } }
                                td.mono { (fmt_offset(s.offset_s)) }
                            }
                        }
                    }
                }
            }
        }))
    }
}

fn ntp_page(c: &Config, errs: &[String]) -> Markup {
    let enc = |a: &str| a.replace('%', "%25").replace(':', "%3A");
    let lans: Vec<&Interface> = c.interfaces.iter().filter(|i| i.enabled && !i.is_wan()).collect();
    let unused: Vec<&(&str, bool, &str)> = KNOWN.iter().filter(|(a, _, _)| !c.ntp.servers.iter().any(|s| s.address == *a)).collect();
    html! {
        (errors(errs))
        p.lead { "The firewall sets its clock from the NTP servers below, and can serve the time to hosts on LAN interfaces." }
        form method="post" action="/services/ntp" {
            (panel("NTP", html! {
                (check_field("Enable", "enabled", c.ntp.enabled, "Synchronize the system clock",
                    "When disabled, the clock is not synchronized at all. Logs, certificates and Dynamic DNS rely on a correct clock."))
                div.form-row {
                    label { "Serve time on" }
                    div.field {
                        @if lans.is_empty() { span.muted { "No LAN interfaces." } }
                        @for i in &lans {
                            label.check { input type="checkbox" name={ "serve_" (i.id) } checked[c.ntp.serve.contains(&i.id)]; " " (i.label()) }
                        }
                        (help("Hosts on these interfaces may query the firewall's clock (UDP port 123), and DHCP clients there receive the firewall as their NTP server."))
                    }
                }
            }))
            (save_bar(""))
        }
        (panel_flush("Time Servers", html! {
            table.table {
                thead { tr { th.w-switch { "On" } th { "Server" } th { "Type" } th { "NTS" } th { "About" } th.actions { "Actions" } } }
                tbody {
                    @if c.ntp.servers.is_empty() { (empty_row(6, "No time servers. Add at least one.")) }
                    @for s in &c.ntp.servers {
                        @let about = KNOWN.iter().find(|(a, _, _)| *a == s.address).map(|(_, _, n)| *n).unwrap_or("");
                        tr class=[(!s.enabled).then_some("disabled")] {
                            td { (switch_btn(&format!("/services/ntp/server/toggle?addr={}", enc(&s.address)), s.enabled, "this time server", None)) }
                            td.mono { (s.address) }
                            td { @if s.pool { "Pool" } @else { "Server" } }
                            td { (switch_btn(&format!("/services/ntp/server/nts?addr={}", enc(&s.address)), s.nts, "NTS for this time server", None)) }
                            td.muted.small { (about) }
                            td.actions { (post_btn(&format!("/services/ntp/server/delete?addr={}", enc(&s.address)), ICON_DELETE, "Delete", "danger", Some("Delete this time server?"))) }
                        }
                    }
                }
            }
        }))
        form method="post" action="/services/ntp/server/add" {
            div.form-actions.inline-add.picker {
                select name="addr_pick" data-custom="__custom" aria-label="Time server" {
                    @for (a, _, n) in &unused { option value=(a) { (a) " – " (n) } }
                    option value="__custom" selected[unused.is_empty()] { "Other (enter a hostname or address)" }
                }
                input type="text" name="addr" placeholder="ntp.example.com or 192.0.2.123" aria-label="Time server address" hidden[!unused.is_empty()];
                label.check { input type="checkbox" name="pool"; " Pool" }
                label.check { input type="checkbox" name="nts"; " NTS" }
                button.btn.btn-success type="submit" { (PreEscaped(ICON_ADD)) " Add time server" }
            }
            p.muted.small { "A pool is a name that resolves to several servers; up to four of them are used. NTS (Network Time Security) authenticates the server, so the time cannot be forged on the way; only servers that offer it can be used with it (for example time.cloudflare.com, nts.netnod.se). For a listed server both are set automatically." }
        }
        (status_panel(c))
    }
}

pub async fn ntp(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let body = { let c = c.clone(); tokio::task::spawn_blocking(move || ntp_page(&c, &[])).await.unwrap_or_default() };
    html(page(&ctx, &["Services", "NTP"], body))
}

pub async fn ntp_save(State(st): State<S>, Extension(s): Extension<Sess>, Form(f): Form<F>) -> Response {
    let enabled = fon(&f, "enabled");
    let r = st
        .mutate(|c| {
            c.ntp.enabled = enabled;
            c.ntp.serve = c.interfaces.iter().filter(|i| fon(&f, &format!("serve_{}", i.id))).map(|i| i.id.clone()).collect();
            Ok(())
        })
        .await;
    after(&st, &s, r, "/services/ntp", "Saved.").await
}

pub async fn server_add(State(st): State<S>, Extension(s): Extension<Sess>, Form(f): Form<F>) -> Response {
    let pick = fget(&f, "addr_pick");
    let (addr, pool, nts) = match KNOWN.iter().find(|(a, _, _)| *a == pick) {
        Some((a, p, _)) => (a.to_string(), *p, crate::confgen::ntp::NTS_KNOWN.contains(a)),
        None => (fget(&f, "addr"), fon(&f, "pool"), fon(&f, "nts")),
    };
    let r = st
        .mutate(|c| {
            if !is_hostname_or_ip(&addr) {
                return Err(vec![format!("'{addr}' is not a hostname or IP address.")]);
            }
            if c.ntp.servers.iter().any(|s| s.address == addr) {
                return Err(vec![format!("{addr} is already in the list.")]);
            }
            c.ntp.servers.push(NtpServer { address: addr.clone(), enabled: true, pool, nts });
            Ok(())
        })
        .await;
    after(&st, &s, r, "/services/ntp", "Time server added.").await
}

type Q = axum::extract::Query<std::collections::HashMap<String, String>>;

pub async fn server_op(State(st): State<S>, Extension(s): Extension<Sess>, Path(op): Path<String>, axum::extract::Query(q): Q) -> Response {
    let a = q.get("addr").cloned().unwrap_or_default();
    let r = st
        .mutate(|c| {
            let Some(i) = c.ntp.servers.iter().position(|s| s.address == a) else { return Err(vec!["The time server does not exist.".into()]) };
            match op.as_str() {
                "toggle" => c.ntp.servers[i].enabled = !c.ntp.servers[i].enabled,
                "nts" => c.ntp.servers[i].nts = !c.ntp.servers[i].nts,
                "delete" => {
                    c.ntp.servers.remove(i);
                }
                _ => return Err(vec!["Unknown operation.".into()]),
            }
            Ok(())
        })
        .await;
    match (r, op.as_str()) {
        (Ok(()), "delete") => back(&st, &s, "/services/ntp", "success", "Time server deleted."),
        (Ok(()), _) => Redirect::to("/services/ntp").into_response(),
        (Err(e), _) => back(&st, &s, "/services/ntp", "danger", e.join("\n")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_chronyc_sources() {
        let csv = "^,*,162.159.200.1,3,6,377,23,-0.000123456,-0.000120000,0.012\n^,?,192.0.2.1,0,6,0,-,0.0,0.0,0.0\n";
        let v = parse_sources(csv);
        assert_eq!(v.len(), 2);
        assert_eq!((v[0].state.as_str(), v[0].address.as_str(), v[0].reach.count_ones()), ("*", "162.159.200.1", 8));
        assert_eq!(fmt_offset(v[0].offset_s), "-123 µs");
        assert_eq!(v[1].reach, 0);
    }
}
