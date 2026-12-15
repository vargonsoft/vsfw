//! Pending changes: what differs between the applied configuration and the
//! current one, and Discard (back to the applied configuration).

use super::ui::*;
use super::*;
use crate::history;
use crate::model::*;
use axum::Extension;
use maud::html;

const HERE: &str = "/apply/changes";

/// The applied configuration's text: the newest saved version whose hash is the
/// applied hash. None when nothing was applied yet or that version is no longer kept.
pub fn applied_text(state_dir: &std::path::Path, applied_hash: &str) -> Option<(history::Entry, String)> {
    if applied_hash.is_empty() {
        return None;
    }
    history::list(state_dir).into_iter().find_map(|e| {
        let text = history::read(state_dir, &e.id)?;
        let c = Config::parse(&text).ok()?;
        (config_hash(&c) == applied_hash).then_some((e, text))
    })
}

pub async fn view(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let ctx = st.ctx(&s).await;
    let cur = st.config().await;
    let hash = crate::apply::applied_hash(st.apply_dir());
    let dir = st.state_dir().to_path_buf();
    let h = hash.clone();
    let applied = tokio::task::spawn_blocking(move || applied_text(&dir, &h)).await.ok().flatten();
    let pending = config_hash(&cur) != hash;
    let can_apply = ctx.user_rec.as_ref().is_some_and(|u| u.can_edit_any());
    let body = html! {
        @if !pending {
            div.alert.alert-success { "The configuration in use is the saved configuration: there is nothing to apply." }
        } @else {
            p.lead { "Changes saved since the configuration was last applied. They take effect only when applied." }
            @match &applied {
                Some((e, text)) => {
                    p.small.muted { "Applied version: saved " (super::backup::when(e.time)) "." }
                    (panel("Applied → saved now", html! {
                        (super::backup::diff_table(text, &cur.to_toml().unwrap_or_default()))
                        p.help { "Passwords, password hashes and keys are hidden." }
                    }))
                }
                None => {
                    div.alert.alert-info {
                        "The applied configuration is not in the saved history, so the changes cannot be listed or discarded here. "
                        "Earlier versions are under " a href="/system/backup" { "System › Backup & History" } "."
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
    let hash = crate::apply::applied_hash(st.apply_dir());
    let dir = st.state_dir().to_path_buf();
    let Some((_, text)) = tokio::task::spawn_blocking(move || applied_text(&dir, &hash)).await.ok().flatten() else {
        return back(&st, &s, HERE, "danger", "Not discarded: the applied configuration is not in the saved history.");
    };
    let next = match Config::parse(&text) {
        Ok(c) => c,
        Err(e) => return back(&st, &s, HERE, "danger", format!("Not discarded: {e:#}")),
    };
    match st.mutate(|c| { *c = next; Ok(()) }).await {
        Ok(()) => back(&st, &s, "/", "success", "Changes discarded: the saved configuration is the applied one again."),
        Err(e) => back(&st, &s, HERE, "danger", e.join("\n")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_applied_version_by_hash() {
        let dir = std::env::temp_dir().join(format!("vsfw-changes-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut c = crate::confgen::tests::sample();
        let applied = c.to_toml().unwrap();
        history::record(&dir, &applied, "admin", "first").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(5));
        c.system.hostname = "changed".into();
        history::record(&dir, &c.to_toml().unwrap(), "admin", "second").unwrap();
        let h = config_hash(&Config::parse(&applied).unwrap());
        let (e, text) = applied_text(&dir, &h).expect("found");
        assert_eq!(e.change, "first");
        assert_eq!(text, applied);
        assert!(applied_text(&dir, "nope").is_none());
        assert!(applied_text(&dir, "").is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
