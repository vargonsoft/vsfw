//! Pending changes: what differs between the applied configuration and the
//! current one, and Discard (back to the applied configuration).

use super::ui::*;
use super::*;
use crate::history;
use crate::model::*;
use axum::Extension;
use maud::html;

const HERE: &str = "/apply/changes";

/// The applied configuration's text, in this version's form (new settings with their
/// defaults), and the saved version it matches. From applied.toml when recorded;
/// otherwise the newest saved version with the applied hash. None when unknown.
pub fn applied_text(state_dir: &std::path::Path, apply_dir: &std::path::Path) -> Option<(Option<history::Entry>, String)> {
    let target = crate::apply::applied_config(apply_dir);
    let hash = crate::apply::applied_hash(apply_dir);
    let found = history::list(state_dir).into_iter().find_map(|e| {
        let c = Config::parse(&history::read(state_dir, &e.id)?).ok()?;
        let same = match &target { Some(t) => *t == c, None => !hash.is_empty() && config_hash(&c) == hash };
        same.then_some((e, c))
    });
    match (target, found) {
        (_, Some((e, c))) => Some((Some(e), c.to_toml().ok()?)),
        (Some(t), None) => Some((None, t.to_toml().ok()?)),
        (None, None) => None,
    }
}

pub async fn view(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let ctx = st.ctx(&s).await;
    let cur = st.config().await;
    let dir = st.state_dir().to_path_buf();
    let adir = st.apply_dir().to_path_buf();
    let applied = tokio::task::spawn_blocking(move || applied_text(&dir, &adir)).await.ok().flatten();
    // Device details that need no apply (icons, notes) are not pending changes.
    let applied = applied.map(|(e, t)| {
        let t = Config::parse(&t).and_then(|a| a.with_device_details_of(&cur).to_toml()).unwrap_or(t);
        (e, t)
    });
    let pending = !crate::apply::is_applied(&cur, st.apply_dir());
    let can_apply = ctx.user_rec.as_ref().is_some_and(|u| u.can_edit_any());
    let body = html! {
        @if !ctx.outdated.is_empty() {
            p.lead { "The configuration is unchanged, but these system files differ from what this version of vsfw writes for it, as happens after an update. Applying brings them up to date." }
            (panel("System files to update", html! {
                ul { @for f in &ctx.outdated { li.mono { (f) } } }
            }))
            @if can_apply {
                div.form-actions {
                    form.inline method="post" action="/apply" {
                        button.btn.btn-success type="submit" { "✓ Apply changes" }
                    }
                }
            }
        } @else if !pending {
            div.alert.alert-success { "The configuration in use is the saved configuration: there is nothing to apply." }
        } @else {
            p.lead { "Changes saved since the configuration was last applied. They take effect only when applied." }
            @match &applied {
                Some((e, text)) => {
                    @if let Some(e) = e { p.small.muted { "Applied version: saved " (super::backup::when(e.time)) "." } }
                    (panel("Applied → saved now", html! {
                        (super::backup::diff_table(text, &cur.to_toml().unwrap_or_default()))
                        p.help { "Passwords, password hashes and keys are hidden." }
                    }))
                }
                None => {
                    div.alert.alert-info {
                        "The applied configuration is not in the saved history, so the changes cannot be listed or discarded here. "
                        "Earlier versions are under " a href="/system/backup/history" { "System › Backup & History › History" } "."
                    }
                }
            }
            @if can_apply {
                div.form-actions {
                    form.inline method="post" action="/apply" {
                        button.btn.btn-success type="submit" { "✓ Apply changes" }
                    }
                    @if applied.is_some() {
                        form.inline method="post" action="/apply/discard"
                            data-confirm="Discard every change saved since the last apply? User and password changes are undone too." {
                            button.btn.btn-default type="submit" { "Discard changes" }
                        }
                    }
                }
            }
        }
        p.small.muted { a href="/status/generated" { "System files generated from the saved configuration" } }
    };
    html(page(&ctx, &["Status", "Pending Changes"], body))
}

pub async fn discard(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let dir = st.state_dir().to_path_buf();
    let adir = st.apply_dir().to_path_buf();
    let Some((_, text)) = tokio::task::spawn_blocking(move || applied_text(&dir, &adir)).await.ok().flatten() else {
        return back(&st, &s, HERE, "danger", "Not discarded: the applied configuration is not in the saved history.");
    };
    let next = match Config::parse(&text) {
        Ok(c) => c,
        Err(e) => return back(&st, &s, HERE, "danger", format!("Not discarded: {e:#}")),
    };
    match st.mutate(|c| { *c = next.with_device_details_of(c); Ok(()) }).await {
        Ok(()) => back(&st, &s, "/", "success", "Changes discarded: the saved configuration is the applied one again."),
        Err(e) => back(&st, &s, HERE, "danger", e.join("\n")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_applied_version() {
        let base = std::env::temp_dir().join(format!("vsfw-changes-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (dir, adir) = (base.join("state"), base.join("apply"));
        std::fs::create_dir_all(&adir).unwrap();
        let mut c = crate::confgen::tests::sample();
        let applied = c.to_toml().unwrap();
        history::record(&dir, &applied, "admin", "first").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(5));
        c.system.hostname = "changed".into();
        history::record(&dir, &c.to_toml().unwrap(), "admin", "second").unwrap();
        // By hash (a change applied by an older vsfw).
        std::fs::write(adir.join("applied.hash"), config_hash(&Config::parse(&applied).unwrap())).unwrap();
        let (e, text) = applied_text(&dir, &adir).expect("found");
        assert_eq!((e.unwrap().change.as_str(), text.as_str()), ("first", applied.as_str()));
        std::fs::write(adir.join("applied.hash"), "nope").unwrap();
        assert!(applied_text(&dir, &adir).is_none());

        // By content: written by an older vsfw, without a section this one adds.
        let old = applied.split("\n[tailscale]").next().unwrap().to_string();
        assert!(!old.contains("[tailscale]") && applied.contains("[tailscale]"), "the test needs the section to cut");
        std::fs::write(adir.join("applied.toml"), &old).unwrap();
        let (e, text) = applied_text(&dir, &adir).expect("found");
        assert_eq!((e.unwrap().change.as_str(), text.as_str()), ("first", applied.as_str()));
        let first = Config::parse(&applied).unwrap();
        assert!(crate::apply::is_applied(&first, &adir), "new settings at their defaults are no change");
        assert!(!crate::apply::is_applied(&c, &adir), "a real change still is");
        std::fs::remove_dir_all(&base).unwrap();
    }
}
