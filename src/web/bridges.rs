//! Interfaces > Bridges: devices that join network ports into one network.

use super::ui::*;
use super::*;
use crate::model::*;
use crate::sysinfo;
use axum::Extension;
use axum::extract::Path;
use maud::{Markup, PreEscaped, html};

const BASE: &str = "/interfaces/bridges";

/// Network ports that can join a bridge: devices with hardware behind them (not VLANs,
/// bridges or tunnels), plus the bridge's current members.
fn ports(c: &Config, ifs: &[sysinfo::IfInfo], b: &Bridge) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = ifs
        .iter()
        .filter(|i| !i.name.contains('.') && std::path::Path::new(&format!("/sys/class/net/{}/device", i.name)).exists())
        .map(|i| (i.name.clone(), i.mac.clone()))
        .collect();
    for r in &c.wifi.radios {
        for n in &r.networks {
            match v.iter_mut().find(|(d, _)| *d == n.device) {
                Some(x) => x.1 = format!("WiFi: {}", n.ssid),
                None => v.push((n.device.clone(), format!("WiFi: {}", n.ssid))),
            }
        }
    }
    for m in &b.members {
        if !v.iter().any(|(n, _)| n == m) {
            v.push((m.clone(), "not on this system".into()));
        }
    }
    v.sort();
    v
}

/// Who uses a device, if anything: an interface (as its port or VLAN parent) or another bridge.
fn used_by(c: &Config, dev: &str, this: &str) -> Option<String> {
    if let Some(i) = c.interfaces.iter().find(|i| i.device == dev) {
        return Some(format!("port of interface {}", i.label()));
    }
    if let Some(i) = c.interfaces.iter().find(|i| i.vlan_parent == dev) {
        return Some(format!("carries VLAN interface {}", i.label()));
    }
    c.bridges.iter().find(|b| b.device != this && b.members.iter().any(|m| m == dev)).map(|b| format!("member of {}", b.device))
}

pub async fn list(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let body = html! {
        p.lead {
            "A bridge joins network ports into one network, like a switch: the hosts on all of them share one subnet. "
            "Assign the bridge to an interface (Interfaces > Assignments) to give it addresses, DHCP and firewall rules. "
            "Traffic between the ports of a bridge is not filtered by the firewall."
        }
        (panel_flush("Bridges", html! {
            table.table {
                thead { tr { th { "Bridge" } th { "Network ports" } th { "Interface" } th { "Spanning tree" } th { "Description" } th.actions { "Actions" } } }
                tbody {
                    @if c.bridges.is_empty() { (empty_row(6, "No bridges.")) }
                    @for (n, b) in c.bridges.iter().enumerate() {
                        @let href = format!("{BASE}/edit/{n}");
                        tr data-href=(href) tabindex="0" title="Edit bridge" {
                            td.mono { (b.device) }
                            td.mono { (b.members.join(", ")) }
                            td {
                                @match c.interfaces.iter().find(|i| i.device == b.device || i.vlan_parent == b.device) {
                                    Some(i) => a href={ "/interfaces/" (i.id) } { (i.label()) },
                                    None => span.muted { "not assigned" },
                                }
                            }
                            td { @if b.stp { "On" } @else { span.muted { "Off" } } }
                            td { (b.description) }
                            td.actions {
                                a.icon-btn href=(href) title="Edit" aria-label="Edit" { (PreEscaped(ICON_EDIT)) }
                                (post_btn(&format!("{BASE}/{n}/delete"), ICON_DELETE, "Delete", "danger", Some(&format!("Delete bridge {}?", b.device))))
                            }
                        }
                    }
                }
            }
        }))
        div.form-actions { a.btn.btn-success href=(format!("{BASE}/edit/new")) { (PreEscaped(ICON_ADD)) " Add bridge" } }
    };
    html(page(&ctx, &["Interfaces", "Bridges"], body))
}

fn form(c: &Config, b: &Bridge, ifs: &[sysinfo::IfInfo], errs: &[String]) -> Markup {
    html! {
        (errors(errs))
        form method="post" {
            (panel("Bridge", html! {
                (text_field("Name", "device", &b.device, "The bridge's device name. Example: br0."))
                div.form-row {
                    span.label { "Network ports" }
                    div.field {
                        @for (dev, mac) in ports(c, ifs, b) {
                            @let used = used_by(c, &dev, &b.device);
                            label.check.block {
                                input type="checkbox" name={ "member_" (dev) } checked[b.members.contains(&dev)] disabled[used.is_some()];
                                " " span.mono { (dev) } " " span.muted.small { (mac) @if let Some(u) = &used { ", " (u) } }
                            }
                        }
                        (help("The ports joined to the bridge. A port that is an interface's own port cannot join: move that interface to the bridge, then add the port."))
                    }
                }
                (check_field("Spanning tree", "stp", b.stp, "Enable the spanning tree protocol (STP)", "Prevents loops when two ports of the bridge reach the same switch. Delays traffic on a port for about 30 seconds after its link comes up."))
                (text_field("Description", "description", &b.description, ""))
            }))
            (save_bar(BASE))
        }
    }
}

pub async fn edit(State(st): State<S>, Extension(s): Extension<Sess>, Path(idx): Path<String>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let b = match parse_idx(&idx) {
        Some(Idx::New) => {
            let n = (0..).find(|n| !c.bridges.iter().any(|b| b.device == format!("br{n}"))).unwrap_or(0);
            Bridge { device: format!("br{n}"), ..Default::default() }
        }
        Some(Idx::At(i)) => match c.bridges.get(i) {
            Some(b) => b.clone(),
            None => return not_found(),
        },
        None => return not_found(),
    };
    let ifs = tokio::task::spawn_blocking(sysinfo::interfaces).await.unwrap_or_default();
    html(page(&ctx, &["Interfaces", "Bridges", if idx == "new" { "Add" } else { "Edit" }], form(&c, &b, &ifs, &[])))
}

pub async fn save(State(st): State<S>, Extension(s): Extension<Sess>, Path(idx): Path<String>, Form(f): Form<F>) -> Response {
    let Some(idx) = parse_idx(&idx) else { return not_found() };
    let mut members: Vec<String> = f.iter().filter(|(k, v)| k.starts_with("member_") && *v == "on").map(|(k, _)| k["member_".len()..].to_string()).collect();
    members.sort();
    let b = Bridge { device: fget(&f, "device").trim().to_string(), members, stp: fon(&f, "stp"), description: fget(&f, "description").trim().to_string() };
    let res = st
        .mutate(|c| {
            let old = match idx {
                Idx::New => None,
                Idx::At(i) => Some(c.bridges.get(i).cloned().ok_or(vec!["The bridge does not exist.".to_string()])?),
            };
            let mut e = vec![];
            if c.interfaces.iter().any(|i| i.device == b.device && old.as_ref().is_none_or(|o| o.device != b.device)) {
                e.push(format!("{} is already an interface's network port.", b.device));
            }
            // A renamed bridge: the interfaces on it follow.
            if let Some(o) = old.as_ref().filter(|o| o.device != b.device) {
                for i in c.interfaces.iter_mut() {
                    if i.device == o.device {
                        i.device = b.device.clone();
                    }
                    if i.vlan_parent == o.device {
                        i.vlan_parent = b.device.clone();
                        i.device = super::pages::vlan_device(&b.device, i.vlan_tag);
                    }
                }
            }
            match idx {
                Idx::New => c.bridges.push(b.clone()),
                Idx::At(i) => c.bridges[i] = b.clone(),
            }
            e.extend(validate_bridge(c, &b));
            if e.is_empty() { Ok(()) } else { Err(e) }
        })
        .await;
    match res {
        Ok(()) => back(&st, &s, BASE, "success", "Bridge saved. Apply the change to use it."),
        Err(e) => {
            let ctx = st.ctx(&s).await;
            let c = st.config().await;
            let ifs = tokio::task::spawn_blocking(sysinfo::interfaces).await.unwrap_or_default();
            html(page(&ctx, &["Interfaces", "Bridges", "Edit"], form(&c, &b, &ifs, &e)))
        }
    }
}

pub async fn delete(State(st): State<S>, Extension(s): Extension<Sess>, Path(idx): Path<usize>) -> Response {
    let res = st
        .mutate(|c| {
            let b = c.bridges.get(idx).ok_or(vec!["The bridge does not exist.".to_string()])?;
            if let Some(i) = c.interfaces.iter().find(|i| i.device == b.device || i.vlan_parent == b.device) {
                return Err(vec![format!("Bridge {} is used by interface {}. Give that interface another network port first.", b.device, i.label())]);
            }
            c.bridges.remove(idx);
            Ok(())
        })
        .await;
    match res {
        Ok(()) => back(&st, &s, BASE, "success", "Bridge deleted. Apply the change to remove it."),
        Err(e) => back(&st, &s, BASE, "danger", e.join("\n")),
    }
}
