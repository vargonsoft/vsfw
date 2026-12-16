//! System > Power: restart, shut down, restart once into another boot entry or into the
//! firmware setup (crate::power).

use super::ui::*;
use super::*;
use axum::Extension;
use axum::extract::Path;
use maud::{Markup, html};

const BASE: &str = "/system/power";

fn boot_entries(json: &str) -> crate::power::Boot {
    serde_json::from_str(json.trim()).unwrap_or_default()
}

/// The Restart button, for this page and the dashboard (which has no Shut Down button:
/// a firewall shut down by mistake stays off until someone starts it).
pub fn restart_button() -> Markup {
    post_text_btn(&format!("{BASE}/reboot"), "Restart", "Restart the firewall", "btn-default btn-border-danger btn-sm", Some("Restart the firewall now? The network is down until it is back up, usually within a minute."))
}

/// Restart and Shut Down buttons, for this page.
fn buttons() -> Markup {
    html! {
        (restart_button())
        " "
        (post_text_btn(&format!("{BASE}/poweroff"), "Shut Down", "Shut the firewall down", "btn-danger btn-sm", Some("Shut the firewall down now? The network stays down until the firewall is started again: with its power button, or from the hypervisor.")))
    }
}

fn form(b: &crate::power::Boot, running: &str, pending: bool) -> Markup {
    html! {
        @if pending {
            div.alert.alert-warning { "An applied change waits for confirmation. Confirm it (or roll it back) before restarting." }
        }
        (panel("Restart or Shut Down", html! {
            p { (buttons()) }
            p.muted.small { "Running kernel: " span.mono { (running) } ". After a shutdown the firewall stays off until it is started again: with its power button, or from the hypervisor (for example Start in Proxmox)." }
        }))
        (panel_flush("Restart Into", html! {
            @if b.entries.is_empty() {
                p.panel-note { "The boot loader's entries are not available (" (if b.loader.is_empty() { "neither systemd-boot nor GRUB found" } else { b.loader.as_str() }) ")." }
            } @else {
                p.panel-note {
                    "Once: the restart after that one starts the default entry again. "
                    "An older kernel helps if there are problems with a kernel update. "
                    @if b.entries.iter().any(|e| e.recovery) { "Recovery mode starts a console only, without the network: it needs the console (the screen, a serial cable or the hypervisor's console). " }
                    "Boot loader: " (b.loader) "."
                }
                table.table {
                    thead { tr { th { "Entry" } th { "Kernel" } th {} th.actions {} } }
                    tbody {
                        @for e in &b.entries {
                            tr {
                                td { (if e.recovery { "Recovery mode: console only, no network" } else { "Normal" }) }
                                td.mono { (e.version) }
                                td {
                                    @if e.version == running && !e.recovery { span.badge.badge-ok { "running" } " " }
                                    @if e.default { span.badge.badge-info { "default" } }
                                }
                                td.actions {
                                    form.inline method="post" action=(format!("{BASE}/reboot-entry")) data-confirm=(if e.recovery {
                                        format!("Restart into recovery mode ({})? The firewall comes up without the network: only its console works until it is restarted again.", e.version)
                                    } else {
                                        format!("Restart once into {}? The network is down until it is back up.", e.title)
                                    }) {
                                        input type="hidden" name="id" value=(e.id);
                                        button.btn.btn-sm.btn-default type="submit" { "Restart into this" }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }))
        @if b.firmware_setup {
            (panel("Firmware Setup", html! {
                p { (post_text_btn(&format!("{BASE}/reboot-firmware"), "Restart into the firmware setup", "Restart into the UEFI firmware setup", "btn-default btn-sm", Some("Restart into the firmware setup? The firewall stays off the network until the setup is left: it needs the console (the screen or the hypervisor's console)."))) }
                p.muted.small { "The UEFI setup screen (boot order, devices, Secure Boot), shown on the console. The firewall starts normally when the setup is left." }
            }))
        }
    }
}

pub async fn view(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let ctx = st.ctx(&s).await;
    let json = st.privileged(&["power", "entries"]).await.unwrap_or_default();
    let running = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default().trim().to_string();
    let pending = ctx.pending.is_some();
    html(page(&ctx, &["System", "Power"], form(&boot_entries(&json), &running, pending)))
}

pub async fn act(State(st): State<S>, Extension(s): Extension<Sess>, Path(op): Path<String>, Form(f): Form<F>) -> Response {
    let id = fget(&f, "id");
    let mut args = vec!["power", op.as_str()];
    match op.as_str() {
        "reboot" | "poweroff" | "reboot-firmware" => {}
        "reboot-entry" if !id.is_empty() => args.push(&id),
        _ => return back(&st, &s, BASE, "danger", "Unknown action."),
    }
    match st.privileged(&args).await {
        Ok(_) if op == "poweroff" => html(shutdown_page()),
        Ok(_) => html(restart_page()),
        Err(e) => back(&st, &s, BASE, "danger", e.trim().to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page() {
        let b = crate::power::Boot {
            loader: "grub".into(),
            firmware_setup: true,
            entries: vec![
                crate::power::Entry { id: "a>b".into(), title: "vsfw, with Linux 6.12.122".into(), version: "6.12.122".into(), recovery: false, default: true },
                crate::power::Entry { id: "a>c".into(), title: "vsfw, with Linux 6.12.122 (recovery mode)".into(), version: "6.12.122".into(), recovery: true, default: false },
            ],
        };
        let h = form(&b, "6.12.122", true).into_string();
        for want in ["/system/power/reboot", "/system/power/poweroff", "value=\"a&gt;b\"", "Recovery mode: console only", "Restart into the firmware setup", "waits for confirmation", "running"] {
            assert!(h.contains(want), "{want} missing");
        }
        assert_eq!(boot_entries(&serde_json::to_string(&b).unwrap()), b);
        assert!(!form(&crate::power::Boot::default(), "x", false).into_string().contains("firmware setup"));
    }
}
