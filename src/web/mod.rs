//! Web server: HTTPS, login sessions, routing and shared state.

mod firewall;
mod pages;
mod services;
mod cert;
mod updates;
mod packages;
mod power;
mod qos;
mod tailscale;
mod tools;
mod notify;
mod shaper;
mod backup;
mod bridges;
mod fullbackup;
mod diag;
mod traffic;
mod users;
pub(crate) mod wireless;
pub(crate) mod leases;
mod devices;
mod maclookup;
mod usage;
mod upnp;
mod changes;
mod logs;
mod ntp;
mod routing;
mod status;
mod ui;

use crate::model::{Config, USER_SECTIONS, User};
use crate::pfsense::Note;
use anyhow::{Context, Result};
use axum::{
    Router,
    extract::{Form, Request, State},
    http::{HeaderMap, Method, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use ui::{Ctx, Flash};

const COOKIE: &str = "vsfw_session";
/// Time to enter the two-factor code after the password.
const CODE_TTL: Duration = Duration::from_secs(300);
/// Signed-in sessions, kept across restarts of the web interface (an update restarts it).
const SESSIONS_FILE: &str = "sessions.json";

#[derive(serde::Serialize, serde::Deserialize)]
struct SavedSession {
    token: String,
    user: String,
    cred: String,
    /// Unix time.
    expires: u64,
}

/// A short digest of a user's password hash: it changes when the password does.
fn cred_print(bcrypt_hash: &str) -> String {
    ring::digest::digest(&ring::digest::SHA256, bcrypt_hash.as_bytes()).as_ref()[..12].iter().map(|b| format!("{b:02x}")).collect()
}

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// The saved sessions that are still valid: not expired, and their user still exists
/// with the same password.
fn load_sessions(path: &std::path::Path, cfg: &Config) -> HashMap<String, Session> {
    let saved: Vec<SavedSession> = std::fs::read_to_string(path).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
    let now = unix_now();
    saved
        .into_iter()
        .filter(|x| x.expires > now && cfg.users.iter().any(|u| u.name == x.user && cred_print(&u.bcrypt_hash) == x.cred))
        .map(|x| {
            let s = Session { user: x.user, cred: x.cred, expires: Some(Instant::now() + Duration::from_secs(x.expires - now)), ..Default::default() };
            (x.token, s)
        })
        .collect()
}
const CODE_TRIES: u8 = 5;

pub struct PendingImport {
    pub config: Config,
    pub notes: Vec<Note>,
    pub problems: Vec<String>,
}

#[derive(Default)]
struct Session {
    user: String,
    /// The user's password hash as at sign-in (cred_print): a saved session is restored
    /// after a restart only while it still matches.
    cred: String,
    expires: Option<Instant>,
    /// The password was right; the two-factor code is still needed.
    code_needed: bool,
    code_tries: u8,
    /// A two-factor secret being set up on the Account page, not yet confirmed.
    totp_setup: Option<String>,
    flash: Option<Flash>,
    /// An uploaded pfSense config waiting for its network cards to be mapped.
    pending_xml: Option<Arc<String>>,
    pending_import: Option<Arc<PendingImport>>,
}

type FileStamp = (std::time::SystemTime, u64);

fn file_stamp(p: &std::path::Path) -> Option<FileStamp> {
    let m = std::fs::metadata(p).ok()?;
    Some((m.modified().ok()?, m.len()))
}

pub struct AppState {
    cfg: RwLock<Config>,
    cfg_path: PathBuf,
    /// Modification time and size of the config file as last loaded or saved here, to notice
    /// edits made outside the web interface (console, command line, a text editor).
    cfg_stamp: Mutex<Option<FileStamp>>,
    /// The last look for outdated system files: when, applied.hash then, and the files.
    outdated: Mutex<Option<(std::time::Instant, Option<FileStamp>, Vec<String>)>>,
    state_dir: PathBuf,
    sessions: Mutex<HashMap<String, Session>>,
    /// Live apply state (see crate::apply).
    apply_dir: PathBuf,
    /// "https", or "http" in --dev-http mode (loopback only).
    scheme: &'static str,
    /// Interface traffic history (Status > Traffic Graphs).
    traffic: Mutex<crate::traffic::Traffic>,
    /// CPU time readings, one a second, the last few (for the dashboard's CPU usage).
    cpu: Mutex<std::collections::VecDeque<(u64, u64)>>,
    /// The last two-factor time step used by each user (a code works once).
    totp_last: Mutex<HashMap<String, u64>>,
    /// The HTTPS server's certificate, replaced in place (System > Certificate).
    tls: std::sync::OnceLock<axum_server::tls_rustls::RustlsConfig>,
    /// One ACME request at a time.
    acme_lock: tokio::sync::Mutex<()>,
}

pub type S = Arc<AppState>;

/// Who is making the current request, for the configuration history.
#[derive(Clone)]
struct Actor {
    user: String,
    change: String,
}

tokio::task_local! {
    static ACTOR: Actor;
}

/// The logged-in session, added to each request by the auth middleware.
#[derive(Clone)]
pub struct Sess {
    pub token: String,
    pub user: String,
    pub admin: bool,
}

/// What a page needs from the user.
#[derive(Debug, PartialEq)]
pub enum Need {
    /// Every user: the dashboard, the own account, logging out.
    Anyone,
    /// Applying, confirming and rolling back: anyone who can change something.
    Apply,
    Admin,
    Section(&'static str),
}

pub fn need(path: &str) -> Need {
    let seg: Vec<&str> = path.trim_start_matches('/').splitn(3, '/').collect();
    match (seg[0], seg.get(1).copied().unwrap_or("")) {
        ("", _) | ("logout", _) | ("system", "account") => Need::Anyone,
        ("apply", _) => Need::Apply,
        ("system", "users" | "backup" | "packages" | "power") | ("status", "import") => Need::Admin,
        (s, _) => USER_SECTIONS.iter().find(|(k, _, _)| *k == s).map(|(k, _, _)| Need::Section(k)).unwrap_or(Need::Admin),
    }
}

pub fn allowed(u: &User, path: &str, write: bool) -> bool {
    match need(path) {
        Need::Anyone => true,
        Need::Apply => !write || u.can_edit_any(),
        Need::Admin => u.is_admin(),
        Need::Section(s) => u.can(s, write),
    }
}

impl AppState {
    /// The certificate in use: the configured source's files when present, else the
    /// self-signed one. Returns (source, (cert, key)).
    pub fn tls_files(&self, c: &Config) -> (&'static str, (PathBuf, PathBuf)) {
        let src = match c.management.certificate.source.as_str() {
            "upload" => "upload",
            "acme" => "acme",
            _ => "self",
        };
        let (cert, key) = crate::acme::files(&self.state_dir, src);
        if src != "self" && cert.exists() && key.exists() {
            return (src, (cert, key));
        }
        ("self", crate::acme::files(&self.state_dir, "self"))
    }

    /// Serve the certificate the configuration names (no restart needed).
    pub async fn reload_tls(&self) {
        let c = self.config().await;
        let (src, (cert, key)) = self.tls_files(&c);
        if let Some(tls) = self.tls.get() {
            if let Err(e) = tls.reload_from_pem_file(&cert, &key).await {
                eprintln!("Loading the {src} certificate failed: {e}");
            }
        }
    }

    /// Request an ACME certificate when one is due (or `force`), then serve it.
    pub async fn renew(&self, force: bool) -> anyhow::Result<()> {
        let _g = self.acme_lock.lock().await;
        let c = self.config().await;
        if c.management.certificate.source != "acme" {
            return Ok(());
        }
        let a = c.management.certificate.acme.clone();
        let state = self.state_dir.clone();
        let r = tokio::task::spawn_blocking(move || if force || crate::acme::due(&state, &a) { crate::acme::issue(&state, &a).map(|_| true) } else { Ok(false) })
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        if r? {
            self.reload_tls().await;
        }
        Ok(())
    }

    /// Start an ACME request in the background.
    pub fn renew_soon(self: &Arc<Self>) {
        let st = self.clone();
        tokio::spawn(async move {
            if let Err(e) = st.renew(false).await {
                eprintln!("ACME: {e:#}");
            }
        });
    }

    pub async fn config(&self) -> Config {
        self.cfg.read().await.clone()
    }

    /// Load the config file again when it changed on disk since it was last loaded or
    /// saved here. A file that does not load (a half-written edit) is reported and skipped:
    /// the next check tries again. Returns true when the config was replaced.
    pub async fn reload_if_changed(&self) -> bool {
        let mut cur = self.cfg.write().await;
        self.reload_locked(&mut cur)
    }

    fn reload_locked(&self, cur: &mut Config) -> bool {
        let stamp = file_stamp(&self.cfg_path);
        if stamp.is_none() || stamp == *self.cfg_stamp.lock().unwrap() {
            return false;
        }
        match Config::load(&self.cfg_path) {
            Ok(c) => {
                *self.cfg_stamp.lock().unwrap() = stamp;
                if c != *cur {
                    eprintln!("{} changed on disk; reloaded.", self.cfg_path.display());
                    if let Err(e) = crate::history::record(&self.state_dir, &c.to_toml().unwrap_or_default(), "", "edited outside the web interface") {
                        eprintln!("Saving the configuration history failed: {e:#}");
                    }
                    *cur = c;
                    return true;
                }
                false
            }
            Err(e) => {
                eprintln!("{} changed on disk but does not load; keeping the previous configuration: {e:#}", self.cfg_path.display());
                *self.cfg_stamp.lock().unwrap() = stamp;
                false
            }
        }
    }

    /// Apply a change to a copy of the config, save it, then swap it in.
    pub async fn mutate<F>(&self, f: F) -> Result<(), Vec<String>>
    where
        F: FnOnce(&mut Config) -> Result<(), Vec<String>>,
    {
        let mut cur = self.cfg.write().await;
        // Never save over an edit made outside the web interface.
        self.reload_locked(&mut cur);
        let mut next = cur.clone();
        f(&mut next)?;
        next.save(&self.cfg_path).map_err(|e| vec![format!("Failed to save the configuration: {e:#}")])?;
        *self.cfg_stamp.lock().unwrap() = file_stamp(&self.cfg_path);
        let a = ACTOR.try_with(|a| a.clone()).unwrap_or_else(|_| Actor { user: String::new(), change: "web interface".into() });
        if let Err(e) = crate::history::record(&self.state_dir, &next.to_toml().unwrap_or_default(), &a.user, &a.change) {
            eprintln!("Saving the configuration history failed: {e:#}");
        }
        *cur = next;
        Ok(())
    }

    pub fn flash(&self, s: &Sess, kind: &'static str, msg: impl Into<String>) {
        if let Some(sess) = self.sessions.lock().unwrap().get_mut(&s.token) {
            sess.flash = Some(Flash { kind, msg: msg.into() });
        }
    }

    /// System files this version writes differently than they are (see apply::outdated), for
    /// the applied configuration. Looked up again once a minute and after each apply.
    fn outdated(&self, cfg: &Config) -> Vec<String> {
        let stamp = file_stamp(&self.apply_dir.join("applied.hash"));
        let mut o = self.outdated.lock().unwrap();
        match &*o {
            Some((t, s, v)) if *s == stamp && t.elapsed().as_secs() < 60 => v.clone(),
            _ => {
                let v = crate::apply::outdated(cfg, &self.apply_dir);
                *o = Some((std::time::Instant::now(), stamp, v.clone()));
                v
            }
        }
    }

    pub async fn ctx(&self, s: &Sess) -> Ctx {
        let flash = self.sessions.lock().unwrap().get_mut(&s.token).and_then(|x| x.flash.take());
        let cfg = self.cfg.read().await;
        let dirty = !crate::apply::is_applied(&cfg, &self.apply_dir);
        let pending = crate::apply::pending(&self.apply_dir);
        Ctx {
            user: s.user.clone(),
            hostname: cfg.system.hostname.clone(),
            domain: cfg.system.domain.clone(),
            dirty,
            outdated: if dirty || pending.is_some() { vec![] } else { self.outdated(&cfg) },
            pending: pending.map(|p| p.deadline.saturating_sub(crate::apply::now())),
            flash,
            ifaces: cfg.interfaces.iter().map(|i| (i.id.clone(), i.label(), i.enabled)).collect(),
            user_rec: cfg.users.iter().find(|u| u.name == s.user).cloned(),
        }
    }

    /// End the sessions of a user (deleted, or the password changed), except `keep`,
    /// which takes the user's current password.
    pub async fn end_sessions(&self, user: &str, keep: Option<&str>) {
        let cred = self.cfg.read().await.users.iter().find(|u| u.name == user).map(|u| cred_print(&u.bcrypt_hash)).unwrap_or_default();
        {
            let mut sessions = self.sessions.lock().unwrap();
            sessions.retain(|t, x| x.user != user || Some(t.as_str()) == keep);
            if let Some(s) = keep.and_then(|k| sessions.get_mut(k)) {
                s.cred = cred;
            }
        }
        self.save_sessions();
    }

    /// Keep the signed-in sessions on disk (mode 600), so a restart signs no one out.
    pub fn save_sessions(&self) {
        let now_i = Instant::now();
        let now = unix_now();
        let list: Vec<SavedSession> = self
            .sessions
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, s)| !s.code_needed && s.expires.is_some_and(|e| e > now_i))
            .map(|(t, s)| SavedSession { token: t.clone(), user: s.user.clone(), cred: s.cred.clone(), expires: now + s.expires.map(|e| (e - now_i).as_secs()).unwrap_or(0) })
            .collect();
        let path = self.state_dir.join(SESSIONS_FILE);
        let tmp = path.with_extension("tmp");
        let res = (|| -> std::io::Result<()> {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
            f.write_all(serde_json::to_string(&list).unwrap_or_default().as_bytes())?;
            std::fs::rename(&tmp, &path)
        })();
        if let Err(e) = res {
            eprintln!("Saving the sessions failed: {e}");
        }
    }

    pub fn totp_setup(&self, s: &Sess) -> Option<String> {
        self.sessions.lock().unwrap().get(&s.token).and_then(|x| x.totp_setup.clone())
    }

    pub fn set_totp_setup(&self, s: &Sess, secret: Option<String>) {
        if let Some(sess) = self.sessions.lock().unwrap().get_mut(&s.token) {
            sess.totp_setup = secret;
        }
    }

    /// Check a two-factor code of a user; a code is accepted once.
    pub fn check_code(&self, user: &str, secret: &str, code: &str) -> bool {
        let mut last = self.totp_last.lock().unwrap();
        let prev = last.get(user).copied().unwrap_or(0);
        match crate::totp::check(secret, code, crate::apply::now(), prev) {
            Some(step) => {
                last.insert(user.to_string(), step);
                true
            }
            None => false,
        }
    }

    pub fn set_pending_import(&self, s: &Sess, p: Option<PendingImport>) {
        if let Some(sess) = self.sessions.lock().unwrap().get_mut(&s.token) {
            sess.pending_import = p.map(Arc::new);
        }
    }

    pub fn set_pending_xml(&self, s: &Sess, x: Option<String>) {
        if let Some(sess) = self.sessions.lock().unwrap().get_mut(&s.token) {
            sess.pending_xml = x.map(Arc::new);
        }
    }

    pub fn pending_xml(&self, s: &Sess) -> Option<Arc<String>> {
        self.sessions.lock().unwrap().get(&s.token).and_then(|x| x.pending_xml.clone())
    }

    pub fn pending_import(&self, s: &Sess) -> Option<Arc<PendingImport>> {
        self.sessions.lock().unwrap().get(&s.token).and_then(|x| x.pending_import.clone())
    }

    /// CPU use in percent over the last `CPU_WINDOW` seconds (None until two readings exist).
    pub fn cpu_percent(&self) -> Option<f64> {
        let q = self.cpu.lock().unwrap();
        crate::sysinfo::cpu_percent(*q.front()?, *q.back()?)
    }

    pub fn apply_dir(&self) -> &std::path::Path {
        &self.apply_dir
    }

    /// Run a live-apply subcommand of this program as root (through sudo when not root).
    /// Returns its output; Err carries the output of a failed run.
    pub async fn engine(&self, args: &[&str]) -> std::result::Result<String, String> {
        let mut a: Vec<&str> = args.to_vec();
        let dir = self.apply_dir.to_string_lossy().to_string();
        a.extend(["--dir", dir.as_str()]);
        self.privileged(&a).await
    }

    /// Run a vsfw subcommand as root (directly when already root, else via sudo).
    pub async fn privileged(&self, args: &[&str]) -> std::result::Result<String, String> {
        self.privileged_input(args, None).await
    }

    /// privileged() with text on the command's standard input (secrets stay out of its arguments).
    pub async fn privileged_input(&self, args: &[&str], input: Option<&str>) -> std::result::Result<String, String> {
        use std::os::unix::fs::MetadataExt;
        // After an upgrade the running binary shows as "<path> (deleted)"; the path holds the new one.
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let exe = std::path::PathBuf::from(exe.to_string_lossy().trim_end_matches(" (deleted)").to_string());
        let root = std::fs::metadata("/proc/self").map(|m| m.uid() == 0).unwrap_or(false);
        let mut cmd = if root { tokio::process::Command::new(&exe) } else {
            let mut c = tokio::process::Command::new("sudo");
            c.arg("-n").arg(&exe);
            c
        };
        cmd.args(args);
        let out = match input {
            None => cmd.output().await,
            Some(text) => {
                use tokio::io::AsyncWriteExt;
                cmd.stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
                let mut child = cmd.spawn().map_err(|e| format!("Failed to run vsfw as root: {e}"))?;
                if let Some(mut si) = child.stdin.take() {
                    let _ = si.write_all(text.as_bytes()).await;
                }
                child.wait_with_output().await
            }
        };
        let out = out.map_err(|e| format!("Failed to run vsfw as root: {e}"))?;
        let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        if out.status.success() { Ok(text) } else { Err(text) }
    }

    pub fn cfg_path(&self) -> &std::path::Path {
        &self.cfg_path
    }

    pub fn state_dir(&self) -> &std::path::Path {
        &self.state_dir
    }
}


/// Redirect after a POST, with a message shown on the next page.
/// Seconds of CPU readings the dashboard's CPU usage spans.
pub const CPU_WINDOW: usize = 5;

pub fn back(st: &S, s: &Sess, to: &str, kind: &'static str, msg: impl Into<String>) -> Response {
    st.flash(s, kind, msg);
    Redirect::to(to).into_response()
}

pub fn html(m: maud::Markup) -> Response {
    Html(m.into_string()).into_response()
}

pub type F = HashMap<String, String>;

/// Form text field, trimmed.
pub fn fget(f: &F, k: &str) -> String {
    f.get(k).map(|s| s.trim().to_string()).unwrap_or_default()
}

/// Checkbox: present means checked.
pub fn fon(f: &F, k: &str) -> bool {
    f.contains_key(k)
}

/// A list typed one per line or comma-separated.
pub fn flist(f: &F, k: &str) -> Vec<String> {
    fget(f, k)
        .split(|c| c == '\n' || c == ',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

pub fn fnum(f: &F, k: &str) -> Option<u32> {
    let v = fget(f, k);
    if v.is_empty() { Some(0) } else { v.parse().ok() }
}

/// "new" or a list index.
pub enum Idx {
    New,
    At(usize),
}

pub fn parse_idx(s: &str) -> Option<Idx> {
    if s == "new" { Some(Idx::New) } else { s.parse().ok().map(Idx::At) }
}

pub fn not_found() -> Response {
    (StatusCode::NOT_FOUND, "Not found").into_response()
}

fn random_token() -> String {
    use std::io::Read;
    let mut b = [0u8; 32];
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b)).expect("reading /dev/urandom");
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn cookie_token(h: &HeaderMap) -> Option<String> {
    h.get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == COOKIE)
        .map(|(_, v)| v.to_string())
}

/// Refuse cross-site form posts: the Origin (or Referer) must match the host the request was sent to.
/// HTTP/2 carries the host in the request URI (:authority), HTTP/1.1 in the Host header.
fn same_origin(h: &HeaderMap, uri: &axum::http::Uri, scheme: &str) -> bool {
    let host = match uri.authority().map(|a| a.as_str().to_string()).or_else(|| h.get(header::HOST).and_then(|v| v.to_str().ok()).map(String::from)) {
        Some(x) => x,
        None => return false,
    };
    if let Some(o) = h.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        return o == format!("{scheme}://{host}");
    }
    if let Some(r) = h.get(header::REFERER).and_then(|v| v.to_str().ok()) {
        return r.starts_with(&format!("{scheme}://{host}/"));
    }
    false
}

async fn auth(State(st): State<S>, mut req: Request, next: Next) -> Response {
    if req.method() == Method::POST && !same_origin(req.headers(), req.uri(), st.scheme) {
        return (StatusCode::FORBIDDEN, "Cross-site request rejected.").into_response();
    }
    let path = req.uri().path();
    if path.starts_with("/static/") || path == "/favicon.ico" || path == "/login" || path == "/login/code" {
        return next.run(req).await;
    }
    let ttl = session_ttl(&st).await;
    let found = cookie_token(req.headers()).and_then(|t| {
        let mut sessions = st.sessions.lock().unwrap();
        sessions.retain(|_, s| s.expires.is_some_and(|e| e > Instant::now()));
        let s = sessions.get_mut(&t)?;
        if s.code_needed {
            return None;
        }
        s.expires = Some(Instant::now() + ttl);
        Some(Sess { token: t, user: s.user.clone(), admin: false })
    });
    // The user's privileges are read on every request, so changes apply at once.
    let user = match &found {
        Some(s) => st.cfg.read().await.users.iter().find(|u| u.name == s.user).cloned(),
        None => None,
    };
    let found = match (found, user) {
        (Some(mut s), Some(u)) => {
            s.admin = u.is_admin();
            if !allowed(&u, req.uri().path(), req.method() != Method::GET) {
                let msg = if req.method() == Method::GET { "Your account has no access to that page." } else { "Your account cannot make that change." };
                return back(&st, &s, "/", "danger", msg);
            }
            Some(s)
        }
        _ => None,
    };
    match found {
        Some(s) => {
            let actor = Actor { user: s.user.clone(), change: req.uri().path().to_string() };
            req.extensions_mut().insert(s);
            let mut resp = ACTOR.scope(actor, next.run(req)).await;
            resp.headers_mut().insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
            resp
        }
        None => Redirect::to("/login").into_response(),
    }
}

async fn session_ttl(st: &S) -> Duration {
    Duration::from_secs(u64::from(st.cfg.read().await.management.session_minutes.clamp(5, 1440)) * 60)
}

/// A browser-session cookie: the server ends idle sessions (System > Users).
fn session_cookie(token: &str) -> String {
    format!("{COOKIE}={token}; Path=/; HttpOnly; Secure; SameSite=Strict")
}

async fn login_get(State(st): State<S>) -> Response {
    let no_users = st.cfg.read().await.users.is_empty();
    html(ui::login_page(None, no_users))
}

async fn login_post(
    State(st): State<S>,
    axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<std::net::SocketAddr>,
    Form(f): Form<HashMap<String, String>>,
) -> Response {
    let user = f.get("username").cloned().unwrap_or_default();
    let pass = f.get("password").cloned().unwrap_or_default();
    let (hash, totp, no_users) = {
        let c = st.cfg.read().await;
        let u = c.users.iter().find(|u| u.name == user);
        (u.map(|u| u.bcrypt_hash.clone()), u.is_some_and(|u| !u.totp_secret.is_empty()), c.users.is_empty())
    };
    let cred = hash.as_deref().map(cred_print).unwrap_or_default();
    let ok = match hash {
        Some(h) => tokio::task::spawn_blocking(move || bcrypt::verify(pass, &h).unwrap_or(false)).await.unwrap_or(false),
        None => false,
    };
    // Written to the journal (Status > Logs > Logins) when the web UI runs as a service.
    let who: String = user.chars().filter(|c| c.is_ascii_graphic()).take(64).collect();
    if !ok {
        eprintln!("vsfw-auth: Web UI login failed for user '{who}' from {}", peer.ip());
        tokio::time::sleep(Duration::from_secs(1)).await; // slow down guessing
        return html(ui::login_page(Some("Invalid username or password."), no_users));
    }
    let token = random_token();
    if totp {
        st.sessions.lock().unwrap().insert(token.clone(), Session { user, cred, expires: Some(Instant::now() + CODE_TTL), code_needed: true, ..Default::default() });
        return ([(header::SET_COOKIE, session_cookie(&token))], Redirect::to("/login/code")).into_response();
    }
    eprintln!("vsfw-auth: Web UI login succeeded for user '{who}' from {}", peer.ip());
    let ttl = session_ttl(&st).await;
    st.sessions.lock().unwrap().insert(token.clone(), Session { user, cred, expires: Some(Instant::now() + ttl), ..Default::default() });
    st.save_sessions();
    ([(header::SET_COOKIE, session_cookie(&token))], Redirect::to("/")).into_response()
}

/// The user of a session waiting for its two-factor code.
fn code_session(st: &S, h: &HeaderMap) -> Option<(String, String)> {
    let t = cookie_token(h)?;
    let sessions = st.sessions.lock().unwrap();
    let s = sessions.get(&t)?;
    (s.code_needed && s.expires.is_some_and(|e| e > Instant::now())).then(|| (t.clone(), s.user.clone()))
}

async fn login_code_get(State(st): State<S>, h: HeaderMap) -> Response {
    match code_session(&st, &h) {
        Some(_) => html(ui::code_page(None)),
        None => Redirect::to("/login").into_response(),
    }
}

async fn login_code_post(
    State(st): State<S>,
    axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<std::net::SocketAddr>,
    h: HeaderMap,
    Form(f): Form<HashMap<String, String>>,
) -> Response {
    let Some((token, user)) = code_session(&st, &h) else { return Redirect::to("/login").into_response() };
    let secret = st.cfg.read().await.users.iter().find(|u| u.name == user).map(|u| u.totp_secret.clone()).unwrap_or_default();
    let who: String = user.chars().filter(|c| c.is_ascii_graphic()).take(64).collect();
    let code = f.get("code").map(String::as_str).unwrap_or("");
    if !secret.is_empty() && st.check_code(&user, &secret, code) {
        eprintln!("vsfw-auth: Web UI login succeeded for user '{who}' from {} (with two-factor code)", peer.ip());
        let ttl = session_ttl(&st).await;
        if let Some(s) = st.sessions.lock().unwrap().get_mut(&token) {
            s.code_needed = false;
            s.expires = Some(Instant::now() + ttl);
        }
        st.save_sessions();
        return Redirect::to("/").into_response();
    }
    eprintln!("vsfw-auth: Web UI login failed for user '{who}' from {}: wrong two-factor code", peer.ip());
    tokio::time::sleep(Duration::from_secs(1)).await;
    let tries = {
        let mut sessions = st.sessions.lock().unwrap();
        let n = sessions.get_mut(&token).map(|s| {
            s.code_tries += 1;
            s.code_tries
        });
        if n.is_none_or(|n| n >= CODE_TRIES) {
            sessions.remove(&token);
        }
        n.unwrap_or(CODE_TRIES)
    };
    if tries >= CODE_TRIES {
        let no_users = st.cfg.read().await.users.is_empty();
        return html(ui::login_page(Some("Too many wrong codes. Log in again."), no_users));
    }
    html(ui::code_page(Some("Wrong code. Codes change every 30 seconds; check the time on the phone and on the firewall.")))
}

async fn logout(State(st): State<S>, axum::Extension(s): axum::Extension<Sess>) -> Response {
    st.sessions.lock().unwrap().remove(&s.token);
    st.save_sessions();
    let cookie = format!("{COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0");
    ([(header::SET_COOKIE, cookie)], Redirect::to("/login")).into_response()
}

async fn static_css() -> Response {
    ([(header::CONTENT_TYPE, "text/css; charset=utf-8")], include_str!("../../static/style.css")).into_response()
}

async fn static_logo() -> Response {
    ([(header::CONTENT_TYPE, "image/svg+xml"), (header::CACHE_CONTROL, "max-age=86400")], include_str!("../../static/logo.svg")).into_response()
}

async fn static_logo_180() -> Response {
    ([(header::CONTENT_TYPE, "image/png"), (header::CACHE_CONTROL, "max-age=86400")], include_bytes!("../../static/logo-180.png").as_slice()).into_response()
}

/// Also served as /favicon.ico, which browsers ask for on their own (PNG content is accepted there).
async fn static_favicon() -> Response {
    ([(header::CONTENT_TYPE, "image/png"), (header::CACHE_CONTROL, "max-age=86400")], include_bytes!("../../static/favicon-48.png").as_slice()).into_response()
}

async fn static_theme_js() -> Response {
    ([(header::CONTENT_TYPE, "text/javascript; charset=utf-8")], include_str!("../../static/theme.js")).into_response()
}

async fn static_js() -> Response {
    ([(header::CONTENT_TYPE, "text/javascript; charset=utf-8")], include_str!("../../static/app.js")).into_response()
}

fn router(st: S) -> Router {
    Router::new()
        .route("/login", get(login_get).post(login_post))
        .route("/logout", post(logout))
        .route("/static/style.css", get(static_css))
        .route("/static/app.js", get(static_js))
        .route("/static/theme.js", get(static_theme_js))
        .route("/static/logo.svg", get(static_logo))
        .route("/static/logo-180.png", get(static_logo_180))
        .route("/static/favicon-48.png", get(static_favicon))
        .route("/favicon.ico", get(static_favicon))
        .route("/", get(pages::dashboard))
        .route("/system/general", get(pages::general).post(pages::general_save))
        .route("/system/logging", get(pages::logging).post(pages::logging_save))
        .route("/system/backup", get(backup::view))
        .route("/system/backup/history", get(backup::history_view))
        .route("/system/backup/settings", post(fullbackup::save_settings))
        .route("/system/backup/now", post(fullbackup::now))
        .route("/system/backup/file/{name}", get(fullbackup::download_file))
        .route("/system/backup/file/{name}/restore", get(fullbackup::restore_local_form).post(fullbackup::restore_local))
        .route("/system/backup/restore-file", post(fullbackup::restore_file))
        .route("/system/backup/destinations", get(fullbackup::dests))
        .route("/system/backup/destinations/new", get(fullbackup::new_dest).post(fullbackup::create_dest))
        .route("/system/backup/destinations/install-smb", post(fullbackup::install_smb))
        .route("/system/backup/destinations/{idx}", get(fullbackup::edit_dest).post(fullbackup::update_dest))
        .route("/system/backup/destinations/{idx}/test", post(fullbackup::test_dest))
        .route("/system/backup/destinations/{idx}/delete", post(fullbackup::delete_dest))
        .route("/system/backup/download", get(backup::download_current))
        .route("/system/backup/restore", post(backup::restore_upload))
        .route("/system/backup/history/{id}", get(backup::version))
        .route("/system/backup/history/{id}/download", get(backup::download_version))
        .route("/system/backup/history/{id}/restore", post(backup::restore_version))
        .route("/system/routing", get(routing::gateways).post(routing::thresholds_save))
        .route("/system/routing/gateway/{iface}", get(routing::gateway_edit).post(routing::gateway_save))
        .route("/system/routing/routes", get(routing::routes))
        .route("/system/routing/routes/edit/{idx}", get(routing::route_edit).post(routing::route_save))
        .route("/system/routing/routes/{idx}/{op}", post(routing::route_op))
        .route("/status/routes", get(routing::status_routes))
        .route("/status/leases", get(leases::view))
        .route("/status/upnp", get(upnp::view))
        .route("/login/code", get(login_code_get).post(login_code_post))
        .route("/system/notifications", get(notify::view).post(notify::save))
        .route("/system/notifications/test", post(notify::test))
        .route("/system/packages", get(packages::view))
        .route("/system/packages/install", post(packages::install))
        .route("/system/packages/remove", post(packages::remove))
        .route("/system/packages/log", get(packages::log))
        .route("/system/packages/log/close", post(packages::close_log))
        .route("/vpn/tailscale", get(tailscale::view).post(tailscale::save))
        .route("/vpn/tailscale/install", post(tailscale::install))
        .route("/vpn/tailscale/install-log", get(tailscale::install_log))
        .route("/vpn/tailscale/login", post(tailscale::login))
        .route("/vpn/tailscale/logout", post(tailscale::logout))
        .route("/vpn/tailscale/domain", post(tailscale::use_domain))
        .route("/system/updates", get(updates::view).post(updates::save))
        .route("/system/updates/check", post(updates::check))
        .route("/system/updates/log", get(updates::log))
        .route("/system/updates/log/close", post(updates::close_log))
        .route("/system/updates/install", post(updates::install))
        .route("/system/updates/install-vsfw", post(updates::install_vsfw))
        .route("/system/updates/reboot", post(updates::reboot))
        .route("/system/power", get(power::view))
        .route("/system/power/{op}", post(power::act))
        .route("/system/certificate", get(cert::view).post(cert::save))
        .route("/system/certificate/upload", post(cert::upload))
        .route("/system/certificate/acme", post(cert::acme_now))
        .route("/system/users", get(users::list))
        .route("/system/users/settings", post(users::settings))
        .route("/system/users/new", get(users::new_form).post(users::save_new))
        .route("/system/users/{name}", get(users::edit_form).post(users::save_edit))
        .route("/system/users/{name}/delete", post(users::delete))
        .route("/system/account", get(users::account))
        .route("/system/account/password", post(users::change_password))
        .route("/system/account/totp/start", post(users::totp_start))
        .route("/system/account/totp/enable", post(users::totp_enable))
        .route("/system/account/totp/cancel", post(users::totp_cancel))
        .route("/system/account/totp/disable", post(users::totp_disable))
        .route("/status/services", get(diag::services))
        .route("/status/traffic", get(traffic::view))
        .route("/status/usage", get(usage::view))
        .route("/status/usage/data", get(usage::data))
        .route("/status/devices", get(devices::list))
        .route("/status/devices/{mac}", get(devices::view))
        .route("/status/devices/{mac}/edit", get(devices::edit).post(devices::save))
        .route("/status/devices/{mac}/delete", get(devices::delete_ask).post(devices::delete))
        .route("/status/traffic/data", get(traffic::data))
        .route("/status/services/{unit}/{op}", post(diag::service_op))
        .route("/diagnostics/arp", get(diag::arp))
        .route("/diagnostics/mac", get(maclookup::view))
        .route("/diagnostics/ndp", get(diag::ndp))
        .route("/diagnostics/ping", get(diag::ping).post(diag::ping))
        .route("/diagnostics/ping/stream", post(diag::ping_stream))
        .route("/diagnostics/traceroute", get(diag::traceroute).post(diag::traceroute))
        .route("/diagnostics/traceroute/stream", post(diag::traceroute_stream))
        .route("/diagnostics/mtr", get(tools::mtr).post(tools::mtr))
        .route("/diagnostics/mtr/stream", post(tools::mtr_stream))
        .route("/diagnostics/throughput", get(tools::throughput).post(tools::throughput))
        .route("/diagnostics/throughput/stream", post(tools::throughput_stream))
        .route("/diagnostics/throughput/server", post(tools::throughput_server))
        .route("/status/ports", get(tools::network_ports))
        .route("/diagnostics/dns", get(diag::dns_lookup).post(diag::dns_lookup))
        .route("/diagnostics/port", get(diag::test_port).post(diag::test_port))
        .route("/diagnostics/capture", get(diag::capture).post(diag::capture))
        .route("/diagnostics/capture/download", get(diag::capture_download))
        .route("/diagnostics/states", get(diag::states))
        .route("/diagnostics/states/reset", post(diag::states_reset))
        .route("/interfaces", get(pages::assignments).post(pages::iface_add))
        .route("/interfaces/wireless", get(wireless::view).post(wireless::save_country))
        .route("/interfaces/wireless/{dev}/radio", get(wireless::radio_edit).post(wireless::radio_save))
        .route("/interfaces/wireless/{dev}/client", get(wireless::client_edit).post(wireless::client_save))
        .route("/interfaces/wireless/{dev}/delete", post(wireless::radio_delete))
        .route("/interfaces/wireless/{dev}/net/{idx}", get(wireless::net_edit).post(wireless::net_save))
        .route("/interfaces/wireless/{dev}/net/{idx}/{op}", post(wireless::net_op))
        .route("/interfaces/bridges", get(bridges::list))
        .route("/interfaces/bridges/edit/{idx}", get(bridges::edit).post(bridges::save))
        .route("/interfaces/bridges/{idx}/delete", post(bridges::delete))
        .route("/interfaces/{iface}", get(pages::interface).post(pages::interface_save))
        .route("/interfaces/{iface}/delete", post(pages::iface_delete))
        .route("/interfaces/{iface}/toggle", post(pages::iface_toggle))
        .route("/system/dns/add", post(pages::dns_add))
        .route("/system/dns/toggle", post(pages::dns_toggle))
        .route("/system/dns/delete", post(pages::dns_delete))
        .route("/system/dns/isp", post(pages::dns_isp))
        .route("/firewall/shaper", get(shaper::view).post(shaper::save))
        .route("/firewall/shaper/priorities", get(qos::priorities))
        .route("/firewall/shaper/priorities/edit/{idx}", get(qos::prio_edit).post(qos::prio_save))
        .route("/firewall/shaper/priorities/{idx}/{op}", post(qos::prio_op))
        .route("/firewall/shaper/limits", get(qos::limits))
        .route("/firewall/shaper/limits/edit/{idx}", get(qos::limit_edit).post(qos::limit_save))
        .route("/firewall/shaper/limits/{idx}/{op}", post(qos::limit_op))
        .route("/firewall/shaper/status", get(qos::status))
        .route("/firewall/aliases", get(firewall::aliases))
        .route("/firewall/aliases/edit/{idx}", get(firewall::alias_edit).post(firewall::alias_save))
        .route("/firewall/aliases/{idx}/delete", post(firewall::alias_delete))
        .route("/firewall/aliases/update", post(firewall::aliases_update))
        .route("/firewall/aliases/geoip", post(firewall::geoip_save))
        .route("/firewall/rules", get(firewall::rules_first))
        .route("/firewall/rules/{iface}", get(firewall::rules))
        .route("/firewall/rules/tailscale/default", post(tailscale::default_rule))
        .route("/firewall/rules/{iface}/edit/{idx}", get(firewall::rule_edit).post(firewall::rule_save))
        .route("/firewall/rules/{iface}/{idx}/{op}", post(firewall::rule_op))
        .route("/firewall/rules/{iface}/separator/{idx}", get(firewall::sep_edit).post(firewall::sep_save))
        .route("/firewall/schedules", get(firewall::schedules))
        .route("/firewall/schedules/edit/{idx}", get(firewall::schedule_edit).post(firewall::schedule_save))
        .route("/firewall/schedules/{idx}/delete", post(firewall::schedule_delete))
        .route("/firewall/nat", get(|| async { Redirect::permanent("/firewall/forwards") }))
        .route("/firewall/forwards", get(firewall::forwards))
        .route("/firewall/forwards/edit/{idx}", get(firewall::pf_edit).post(firewall::pf_save))
        .route("/firewall/forwards/{idx}/{op}", post(firewall::pf_op))
        .route("/firewall/nat/onetoone", get(firewall::one_to_one))
        .route("/firewall/nat/onetoone/edit/{idx}", get(firewall::oto_edit).post(firewall::oto_save))
        .route("/firewall/nat/onetoone/{idx}/{op}", post(firewall::oto_op))
        .route("/firewall/nat/outbound", get(firewall::outbound))
        .route("/firewall/nat/outbound/mode", post(firewall::outbound_mode))
        .route("/firewall/nat/outbound/edit/{idx}", get(firewall::out_edit).post(firewall::out_save))
        .route("/firewall/nat/outbound/{idx}/{op}", post(firewall::out_op))
        .route("/services/dhcp", get(services::dhcp_first))
        .route("/services/dhcp/{iface}", get(services::dhcp).post(services::dhcp_save))
        .route("/services/dhcp/{iface}/static/{idx}", get(services::static4_edit).post(services::static4_save))
        .route("/services/dhcp/{iface}/static/{idx}/delete", post(services::static4_delete))
        .route("/services/dhcpv6", get(services::dhcp6_first))
        .route("/services/dhcpv6/{iface}", get(services::dhcp6).post(services::dhcp6_save))
        .route("/services/dhcpv6/{iface}/static/{idx}", get(services::static6_edit).post(services::static6_save))
        .route("/services/dhcpv6/{iface}/static/{idx}/delete", post(services::static6_delete))
        .route("/services/dns", get(services::dns).post(services::dns_save))
        .route("/services/dns/host/{idx}", get(services::host_edit).post(services::host_save))
        .route("/services/dns/host/{idx}/delete", post(services::host_delete))
        .route("/services/dns/domain/{idx}", get(services::domain_edit).post(services::domain_save))
        .route("/services/dns/domain/{idx}/delete", post(services::domain_delete))
        .route("/services/ddns", get(services::ddns))
        .route("/services/ddns/service", post(services::ddns_service))
        .route("/services/ddns/update-now", post(services::ddns_update_now))
        .route("/services/ddns/edit/{idx}", get(services::ddns_edit).post(services::ddns_save))
        .route("/services/ddns/{idx}/{op}", post(services::ddns_op))
        .route("/services/upnp", get(services::upnp).post(services::upnp_save))
        .route("/services/ntp", get(ntp::ntp).post(ntp::ntp_save))
        .route("/services/ntp/server/add", post(ntp::server_add))
        .route("/services/ntp/server/{op}", post(ntp::server_op))
        .route("/status/generated", get(status::generated))
        .route("/apply", post(status::apply))
        .route("/apply/changes", get(changes::view))
        .route("/apply/discard", post(changes::discard))
        .route("/apply/confirm", post(status::apply_confirm))
        .route("/apply/rollback", post(status::apply_rollback))
        .route("/status/apply", get(status::apply_status))
        .route("/status/logs", get(|| async { Redirect::to("/status/logs/firewall") }))
        .route("/status/logs/{source}", get(logs::view))
        .route("/status/logs/{source}/download", get(logs::download))
        .route("/status/import", get(status::import_form).post(status::import_upload))
        .route("/status/import/map", post(status::import_map))
        .route("/status/import/confirm", post(status::import_confirm))
        .route("/status/import/cancel", post(status::import_cancel))
        .layer(axum::extract::DefaultBodyLimit::max(8 * 1024 * 1024))
        .layer(middleware::from_fn_with_state(st.clone(), auth))
        .with_state(st)
}

fn ensure_cert(dir: &std::path::Path, hostname: &str) -> Result<(PathBuf, PathBuf)> {
    let (cert, key) = (dir.join("cert.pem"), dir.join("key.pem"));
    if cert.exists() && key.exists() {
        return Ok((cert, key));
    }
    std::fs::create_dir_all(dir)?;
    let status = std::process::Command::new("openssl")
        .args(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "3650"])
        .arg("-keyout")
        .arg(&key)
        .arg("-out")
        .arg(&cert)
        .args(["-subj", &format!("/CN={hostname}/O=vsfw self-signed")])
        .args(["-addext", &format!("subjectAltName=DNS:{hostname}")])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .context("running openssl to make a self-signed certificate")?;
    anyhow::ensure!(status.success(), "openssl failed to create a certificate");
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600))?;
    Ok((cert, key))
}

pub async fn serve(cfg_path: PathBuf, state_dir: PathBuf, listen: Option<String>, dev_http: bool, apply_dir: PathBuf) -> Result<()> {
    let cfg = if cfg_path.exists() {
        Config::load(&cfg_path)?
    } else {
        eprintln!("{} does not exist yet; starting with defaults.", cfg_path.display());
        Config::default()
    };
    std::fs::create_dir_all(&state_dir).with_context(|| format!("creating {}", state_dir.display()))?;
    // The configuration as found at startup (also after a manual edit or a console change).
    if cfg_path.exists() {
        if let Err(e) = crate::history::record(&state_dir, &cfg.to_toml()?, "", "configuration at startup") {
            eprintln!("Saving the configuration history failed: {e:#}");
        }
    }
    let hostname = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default().trim().to_string();
    let addr = listen.unwrap_or_else(|| format!("0.0.0.0:{}", cfg.management.webui_port));
    let sock: std::net::SocketAddr = addr.parse().with_context(|| format!("bad listen address {addr}"))?;
    anyhow::ensure!(!dev_http || sock.ip().is_loopback(), "--dev-http only listens on 127.0.0.1 or ::1");

    let state_dir_for_traffic = state_dir.join("traffic.json");
    let sessions = load_sessions(&state_dir.join(SESSIONS_FILE), &cfg);
    let st = Arc::new(AppState {
        cfg: RwLock::new(cfg),
        cfg_stamp: Mutex::new(file_stamp(&cfg_path)),
        outdated: Mutex::new(None),
        cfg_path,
        state_dir,
        sessions: Mutex::new(sessions),
        apply_dir,
        scheme: if dev_http { "http" } else { "https" },
        traffic: Mutex::new(crate::traffic::Traffic::load(&state_dir_for_traffic)),
        cpu: Mutex::new(std::collections::VecDeque::new()),
        totp_last: Mutex::new(HashMap::new()),
        tls: std::sync::OnceLock::new(),
        acme_lock: tokio::sync::Mutex::new(()),
    });
    // New vsfw releases: checked every hour (and when the dashboard or Updates opens).
    updates::release_check_loop(st.clone());
    // Pick up config edits made outside the web interface within a couple of seconds.
    {
        let st = st.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(2));
            loop {
                tick.tick().await;
                st.reload_if_changed().await;
            }
        });
    }
    // Sample the interface counters each second; keep the history on disk every 5 minutes.
    {
        let st = st.clone();
        tokio::spawn(async move {
            let path = st.state_dir.join("traffic.json");
            let mut tick = tokio::time::interval(Duration::from_secs(crate::traffic::SAMPLE_SECS));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            // Keep the history when the service stops (upgrade, restart, shutdown).
            let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
            for n in 1u64.. {
                let stop = tokio::select! {
                    _ = tick.tick() => false,
                    _ = async { match term.as_mut() { Some(t) => { t.recv().await; } None => std::future::pending::<()>().await } } => true,
                };
                if stop {
                    let _ = st.traffic.lock().unwrap().save(&path);
                    // With the sessions' current expiry times.
                    st.save_sessions();
                    std::process::exit(0);
                }
                let ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);
                st.traffic.lock().unwrap().sample(ms);
                if let Some(t) = crate::sysinfo::cpu_times() {
                    let mut q = st.cpu.lock().unwrap();
                    q.push_back(t);
                    while q.len() > CPU_WINDOW + 1 {
                        q.pop_front();
                    }
                }
                if n % (300 / crate::traffic::SAMPLE_SECS) == 0 {
                    let res = st.traffic.lock().unwrap().save(&path);
                    if let Err(e) = res {
                        eprintln!("Saving the traffic history failed: {e}");
                    }
                }
            }
        });
    }

    if dev_http {
        eprintln!("vsfw web UI (development, plain HTTP) on http://{sock}");
        let listener = tokio::net::TcpListener::bind(sock).await?;
        axum::serve(listener, router(st).into_make_service_with_connect_info::<std::net::SocketAddr>()).await?;
        return Ok(());
    }
    ensure_cert(&st.state_dir.join("tls"), &hostname)?;
    // ring keeps the binary small and needs no C toolchain; rustls marks it deprecated
    // only because it lacks post-quantum key exchange.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (src, (cert, key)) = st.tls_files(&st.config().await);
    let tls = match axum_server::tls_rustls::RustlsConfig::from_pem_file(&cert, &key).await {
        Ok(t) => t,
        Err(e) => {
            eprintln!("The {src} certificate cannot be used ({e}); serving the self-signed one.");
            let (c, k) = crate::acme::files(&st.state_dir, "self");
            axum_server::tls_rustls::RustlsConfig::from_pem_file(c, k).await?
        }
    };
    let _ = st.tls.set(tls.clone());
    // ACME renewal: shortly after start, then every 6 hours.
    {
        let st = st.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(120)).await;
            loop {
                if let Err(e) = st.renew(false).await {
                    eprintln!("ACME: {e:#}");
                }
                tokio::time::sleep(std::time::Duration::from_secs(6 * 3600)).await;
            }
        });
    }
    eprintln!("vsfw web UI on https://{sock}");
    axum_server::bind_rustls(sock, tls).serve(router(st).into_make_service_with_connect_info::<std::net::SocketAddr>()).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_origin_http1_and_http2() {
        let mut h = HeaderMap::new();
        h.insert(header::ORIGIN, "https://fw.example:8443".parse().unwrap());
        // HTTP/2: no Host header, the authority is in the URI.
        let u2: axum::http::Uri = "https://fw.example:8443/login".parse().unwrap();
        assert!(same_origin(&h, &u2, "https"));
        // HTTP/1.1: origin-form URI and a Host header.
        let u1: axum::http::Uri = "/login".parse().unwrap();
        assert!(!same_origin(&h, &u1, "https"));
        h.insert(header::HOST, "fw.example:8443".parse().unwrap());
        assert!(same_origin(&h, &u1, "https"));
        h.insert(header::ORIGIN, "https://evil.example".parse().unwrap());
        assert!(!same_origin(&h, &u2, "https") && !same_origin(&h, &u1, "https"));
     }

    #[test]
    fn saved_sessions() {
        let mut cfg = Config::default();
        cfg.users.push(User { name: "admin".into(), bcrypt_hash: "$2b$12$old".into(), ..Default::default() });
        let dir = std::env::temp_dir().join(format!("vsfw-sessions-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(SESSIONS_FILE);
        let now = unix_now();
        let cred = cred_print("$2b$12$old");
        let saved = vec![
            SavedSession { token: "ok".into(), user: "admin".into(), cred: cred.clone(), expires: now + 600 },
            SavedSession { token: "expired".into(), user: "admin".into(), cred: cred.clone(), expires: now - 1 },
            SavedSession { token: "gone".into(), user: "deleted".into(), cred: cred.clone(), expires: now + 600 },
            SavedSession { token: "oldpass".into(), user: "admin".into(), cred: cred_print("$2b$12$older"), expires: now + 600 },
        ];
        std::fs::write(&path, serde_json::to_string(&saved).unwrap()).unwrap();
        let got = load_sessions(&path, &cfg);
        assert_eq!(got.keys().collect::<Vec<_>>(), vec!["ok"]);
        let left = got["ok"].expires.unwrap() - Instant::now();
        assert!(left > Duration::from_secs(590) && left <= Duration::from_secs(600));
        // A password change ends the saved sessions too.
        cfg.users[0].bcrypt_hash = "$2b$12$new".into();
        assert!(load_sessions(&path, &cfg).is_empty());
        // A missing or broken file: no sessions.
        std::fs::write(&path, "not json").unwrap();
        assert!(load_sessions(&path, &cfg).is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

#[cfg(test)]
mod privilege_tests {
    use super::*;
    use crate::model::validate_user_access;

    #[test]
    fn needs() {
        assert_eq!(need("/"), Need::Anyone);
        assert_eq!(need("/system/account/password"), Need::Anyone);
        assert_eq!(need("/apply/confirm"), Need::Apply);
        assert_eq!(need("/apply/discard"), Need::Apply);
        assert_eq!(need("/apply/changes"), Need::Apply);
        assert_eq!(need("/system/users/bob"), Need::Admin);
        assert_eq!(need("/system/backup/restore"), Need::Admin);
        assert_eq!(need("/status/import"), Need::Admin);
        assert_eq!(need("/status/logs"), Need::Section("status"));
        assert_eq!(need("/firewall/nat/outbound"), Need::Section("firewall"));
        assert_eq!(need("/system/general"), Need::Section("system"));
        assert_eq!(need("/whatever"), Need::Admin);
        let mut u = User { name: "op".into(), role: "limited".into(), ..Default::default() };
        u.access.insert("firewall".into(), "edit".into());
        u.access.insert("status".into(), "view".into());
        assert!(allowed(&u, "/firewall/rules/lan", true));
        assert!(allowed(&u, "/status/logs", false) && !allowed(&u, "/status/services/restart", true));
        assert!(!allowed(&u, "/services/dns", false) && !allowed(&u, "/system/users", false));
        assert!(allowed(&u, "/apply", true) && allowed(&u, "/", false) && allowed(&u, "/system/account", true));
        u.access.remove("firewall");
        assert!(!allowed(&u, "/apply", true));
        let admin = User { name: "a".into(), ..Default::default() };
        assert!(allowed(&admin, "/system/users", true));
        let mut c = Config::default();
        c.users = vec![u.clone()];
        assert!(crate::model::validate(&c).iter().any(|e| e.contains("must be an administrator")));
        u.ssh_keys = vec!["ssh-ed25519 AAAA x".into()];
        assert!(validate_user_access(&u).iter().any(|e| e.contains("SSH keys")));
    }
}
