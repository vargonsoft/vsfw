//! ACME (RFC 8555) client for the web interface's certificate: Let's Encrypt or a
//! private CA. Runs in the web process (user vsfw): the account key, JWS
//! signatures (ES256) and the HTTP-01 responder are here; openssl makes the
//! certificate key and the CSR. DNS-01 records go through RFC 2136 or Cloudflare.

use crate::model::Acme;
use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

pub const LETSENCRYPT: &str = "https://acme-v02.api.letsencrypt.org/directory";
pub const LETSENCRYPT_STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";
/// Renew when the certificate expires within this many days.
pub const RENEW_DAYS: u64 = 30;

pub fn directory_url(server: &str) -> &str {
    match server {
        "letsencrypt" | "" => LETSENCRYPT,
        "letsencrypt-staging" => LETSENCRYPT_STAGING,
        url => url,
    }
}

pub fn b64u(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

/// The JWK of a P-256 public key (65 bytes, uncompressed), members in the order
/// RFC 7638 needs for the thumbprint.
pub fn jwk(public: &[u8]) -> String {
    format!(r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#, b64u(&public[1..33]), b64u(&public[33..65]))
}

pub fn thumbprint(public: &[u8]) -> String {
    b64u(ring::digest::digest(&ring::digest::SHA256, jwk(public).as_bytes()).as_ref())
}

/// The TXT value for a DNS-01 challenge.
pub fn dns_value(key_auth: &str) -> String {
    b64u(ring::digest::digest(&ring::digest::SHA256, key_auth.as_bytes()).as_ref())
}

/// A flattened JWS (RFC 7515) signed with ES256: `kid` once the account exists, else the JWK.
pub fn jws(key: &EcdsaKeyPair, kid: Option<&str>, nonce: &str, url: &str, payload: &str) -> Result<String> {
    let mut protected = json!({"alg": "ES256", "nonce": nonce, "url": url});
    match kid {
        Some(k) => protected["kid"] = json!(k),
        None => protected["jwk"] = serde_json::from_str(&jwk(key.public_key().as_ref()))?,
    }
    let p = b64u(protected.to_string().as_bytes());
    let pl = b64u(payload.as_bytes());
    let sig = key.sign(&SystemRandom::new(), format!("{p}.{pl}").as_bytes()).map_err(|_| anyhow!("signing failed"))?;
    Ok(json!({"protected": p, "payload": pl, "signature": b64u(sig.as_ref())}).to_string())
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct AccountFile {
    directory: String,
    kid: String,
}

/// Outcome of the last attempt, for the web page.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Status {
    pub time: u64,
    pub ok: bool,
    pub message: String,
}

pub fn status(state: &Path) -> Status {
    std::fs::read_to_string(state.join("acme/status.json")).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

fn save_status(state: &Path, ok: bool, message: &str) {
    let s = Status { time: crate::apply::now(), ok, message: message.to_string() };
    let _ = std::fs::create_dir_all(state.join("acme"));
    let _ = std::fs::write(state.join("acme/status.json"), serde_json::to_string(&s).unwrap_or_default());
}

struct Client {
    agent: ureq::Agent,
    key: EcdsaKeyPair,
    kid: Option<String>,
    nonce: Option<String>,
    dir: Value,
}

struct Reply {
    status: u16,
    location: String,
    body: String,
}

impl Reply {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or(Value::Null)
    }
}

/// An ACME problem document as a message.
fn problem(r: &Reply) -> String {
    let v = r.json();
    let detail = v["detail"].as_str().unwrap_or("");
    let ty = v["type"].as_str().unwrap_or("").trim_start_matches("urn:ietf:params:acme:error:");
    let sub: Vec<String> = v["subproblems"].as_array().into_iter().flatten().filter_map(|s| s["detail"].as_str().map(String::from)).collect();
    let mut m = format!("HTTP {}: {ty} {detail}", r.status);
    if !sub.is_empty() {
        m.push_str(&format!(" ({})", sub.join("; ")));
    }
    m
}

fn agent(ca_file: &str) -> Result<ureq::Agent> {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut b = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(30)))
        .http_status_as_error(false)
        .user_agent(concat!("vsfw/", env!("CARGO_PKG_VERSION")));
    if !ca_file.is_empty() {
        let pem = std::fs::read(ca_file).with_context(|| format!("reading {ca_file}"))?;
        let certs: Vec<_> = ureq::tls::parse_pem(&pem)
            .filter_map(|i| match i {
                Ok(ureq::tls::PemItem::Certificate(c)) => Some(c),
                _ => None,
            })
            .collect();
        anyhow::ensure!(!certs.is_empty(), "{ca_file} holds no certificate");
        b = b.tls_config(ureq::tls::TlsConfig::builder().root_certs(ureq::tls::RootCerts::new_with_certs(&certs)).build());
    }
    Ok(b.build().into())
}

impl Client {
    fn get_json(&self, url: &str) -> Result<Value> {
        let mut r = self.agent.get(url).call().map_err(|e| anyhow!("{url}: {e}"))?;
        let body = r.body_mut().read_to_string()?;
        serde_json::from_str(&body).with_context(|| format!("{url}: not JSON"))
    }

    fn new_nonce(&mut self) -> Result<String> {
        let url = self.dir["newNonce"].as_str().ok_or_else(|| anyhow!("the directory has no newNonce"))?.to_string();
        let r = self.agent.head(&url).call().map_err(|e| anyhow!("{url}: {e}"))?;
        r.headers().get("replay-nonce").and_then(|v| v.to_str().ok()).map(String::from).ok_or_else(|| anyhow!("no nonce from {url}"))
    }

    /// POST a JWS; `payload` None is POST-as-GET. A bad nonce is retried once.
    fn post(&mut self, url: &str, payload: Option<&Value>) -> Result<Reply> {
        for attempt in 0..2 {
            let nonce = match self.nonce.take() {
                Some(n) => n,
                None => self.new_nonce()?,
            };
            let body = jws(&self.key, self.kid.as_deref(), &nonce, url, &payload.map(|p| p.to_string()).unwrap_or_default())?;
            let mut r = self.agent.post(url).header("Content-Type", "application/jose+json").send(body).map_err(|e| anyhow!("{url}: {e}"))?;
            let h = |k: &str| r.headers().get(k).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
            let (nonce, location) = (h("replay-nonce"), h("location"));
            let status = r.status().as_u16();
            let body = r.body_mut().with_config().limit(1 << 20).read_to_string().unwrap_or_default();
            if !nonce.is_empty() {
                self.nonce = Some(nonce);
            }
            let reply = Reply { status, location, body };
            if status == 400 && reply.json()["type"] == "urn:ietf:params:acme:error:badNonce" && attempt == 0 {
                continue;
            }
            return Ok(reply);
        }
        unreachable!()
    }

    fn post_ok(&mut self, url: &str, payload: Option<&Value>) -> Result<Reply> {
        let r = self.post(url, payload)?;
        if r.status >= 300 {
            bail!("{}", problem(&r));
        }
        Ok(r)
    }

    /// POST-as-GET `url` until `field` leaves the pending states.
    fn poll(&mut self, url: &str, wait: &[&str], secs: u64) -> Result<Value> {
        let end = std::time::Instant::now() + Duration::from_secs(secs);
        loop {
            let v = self.post_ok(url, None)?.json();
            let st = v["status"].as_str().unwrap_or("");
            if !wait.contains(&st) || std::time::Instant::now() > end {
                return Ok(v);
            }
            std::thread::sleep(Duration::from_secs(2));
        }
    }
}

fn account_key(dir: &Path) -> Result<EcdsaKeyPair> {
    let p = dir.join("account.p8");
    let rng = SystemRandom::new();
    if !p.exists() {
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).map_err(|_| anyhow!("key generation failed"))?;
        crate::write_file(&p, "", 0o600)?;
        std::fs::write(&p, doc.as_ref())?;
    }
    let der = std::fs::read(&p)?;
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &der, &rng).map_err(|_| anyhow!("{} is not a usable key", p.display()))
}

/// Answers HTTP-01 challenges on port 80 while it lives.
struct HttpResponder {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl HttpResponder {
    fn start(answers: Vec<(String, String)>) -> Result<HttpResponder> {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("[::]:80").context("listening on port 80 for the HTTP-01 challenge")?;
        let stop = Arc::new(AtomicBool::new(false));
        let st = stop.clone();
        let thread = std::thread::spawn(move || {
            for conn in l.incoming() {
                if st.load(Ordering::Relaxed) {
                    break;
                }
                let Ok(mut s) = conn else { continue };
                let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req.split_whitespace().nth(1).unwrap_or("");
                let token = path.strip_prefix("/.well-known/acme-challenge/").unwrap_or("");
                let resp = match answers.iter().find(|(t, _)| t == token) {
                    Some((_, ka)) => format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ka}", ka.len()),
                    None => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
                };
                let _ = s.write_all(resp.as_bytes());
            }
        });
        Ok(HttpResponder { stop, thread: Some(thread) })
    }
}

impl Drop for HttpResponder {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = std::net::TcpStream::connect_timeout(&"[::1]:80".parse().unwrap(), Duration::from_secs(1));
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// DNS-01 records: add now, remove on drop.
struct DnsRecords<'a> {
    a: &'a Acme,
    added: Vec<(String, String, String)>, // (name, value, cloudflare record id)
}

impl DnsRecords<'_> {
    fn add(&mut self, name: &str, value: &str) -> Result<()> {
        let id = match self.a.challenge.as_str() {
            "rfc2136" => {
                crate::ddns::rfc2136_txt(&self.a.dns_server, &self.a.key_name, &self.a.key_algorithm, &self.a.key_secret, &self.a.zone, name, value, true)?;
                String::new()
            }
            "cloudflare" => cloudflare(&self.a.api_token, name, Some(value), "")?,
            c => bail!("unknown challenge {c}"),
        };
        self.added.push((name.into(), value.into(), id));
        Ok(())
    }
}

impl Drop for DnsRecords<'_> {
    fn drop(&mut self) {
        for (name, value, id) in &self.added {
            let r = match self.a.challenge.as_str() {
                "rfc2136" => crate::ddns::rfc2136_txt(&self.a.dns_server, &self.a.key_name, &self.a.key_algorithm, &self.a.key_secret, &self.a.zone, name, value, false),
                _ => cloudflare(&self.a.api_token, name, None, id).map(|_| ()),
            };
            if let Err(e) = r {
                eprintln!("ACME: removing the TXT record {name} failed: {e:#}");
            }
        }
    }
}

/// Cloudflare: add a TXT record (returns its id) or, with `value` None, delete record `id`.
fn cloudflare(token: &str, name: &str, value: Option<&str>, id: &str) -> Result<String> {
    let a = agent("")?;
    let api = "https://api.cloudflare.com/client/v4";
    let auth = format!("Bearer {}", token.trim());
    let call = |method: &str, url: &str, body: Option<Value>| -> Result<Value> {
        let mut r = match (method, body) {
            ("POST", Some(b)) => a.post(url).header("Authorization", &auth).header("Content-Type", "application/json").send(b.to_string()),
            ("DELETE", _) => a.delete(url).header("Authorization", &auth).call(),
            _ => a.get(url).header("Authorization", &auth).call(),
        }
        .map_err(|e| anyhow!("Cloudflare: {e}"))?;
        let v: Value = serde_json::from_str(&r.body_mut().read_to_string()?).unwrap_or(Value::Null);
        if v["success"] != true {
            bail!("Cloudflare: {}", v["errors"].as_array().into_iter().flatten().filter_map(|e| e["message"].as_str()).collect::<Vec<_>>().join("; "));
        }
        Ok(v)
    };
    // The zone: the longest suffix of the name that Cloudflare has.
    let labels: Vec<&str> = name.trim_end_matches('.').split('.').collect();
    let mut zone_id = None;
    for i in 0..labels.len().saturating_sub(1) {
        let z = labels[i..].join(".");
        let v = call("GET", &format!("{api}/zones?name={z}"), None)?;
        if let Some(id) = v["result"][0]["id"].as_str() {
            zone_id = Some(id.to_string());
            break;
        }
    }
    let zone = zone_id.ok_or_else(|| anyhow!("Cloudflare: no zone for {name} with this token"))?;
    match value {
        Some(v) => {
            let r = call("POST", &format!("{api}/zones/{zone}/dns_records"), Some(json!({"type": "TXT", "name": name, "content": v, "ttl": 60})))?;
            Ok(r["result"]["id"].as_str().unwrap_or("").to_string())
        }
        None => call("DELETE", &format!("{api}/zones/{zone}/dns_records/{id}"), None).map(|_| String::new()),
    }
}

/// Certificate details from openssl: (subject, issuer, notAfter, DNS names).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    pub not_after: String,
    pub names: Vec<String>,
}

pub fn parse_x509_text(t: &str) -> CertInfo {
    let mut i = CertInfo::default();
    let mut san = false;
    for line in t.lines() {
        let l = line.trim();
        if let Some(v) = l.strip_prefix("subject=") {
            i.subject = v.trim().to_string();
        } else if let Some(v) = l.strip_prefix("issuer=") {
            i.issuer = v.trim().to_string();
        } else if let Some(v) = l.strip_prefix("notAfter=") {
            i.not_after = v.trim().to_string();
        } else if l.starts_with("X509v3 Subject Alternative Name") {
            san = true;
        } else if san {
            i.names = l.split(',').filter_map(|x| x.trim().strip_prefix("DNS:")).map(String::from).collect();
            san = false;
        }
    }
    i
}

pub fn cert_info(cert: &Path) -> Option<CertInfo> {
    let o = Command::new("openssl")
        .args(["x509", "-noout", "-subject", "-issuer", "-enddate", "-ext", "subjectAltName", "-nameopt", "RFC2253", "-in"])
        .arg(cert)
        .output()
        .ok()?;
    o.status.success().then(|| parse_x509_text(&String::from_utf8_lossy(&o.stdout)))
}

/// Whether the certificate is valid for at least `secs` more seconds.
pub fn valid_for(cert: &Path, secs: u64) -> bool {
    Command::new("openssl").args(["x509", "-noout", "-checkend", &secs.to_string(), "-in"]).arg(cert).output().is_ok_and(|o| o.status.success())
}

/// The certificate and key files for a source.
pub fn files(state: &Path, source: &str) -> (PathBuf, PathBuf) {
    let d = match source {
        "upload" => state.join("tls/upload"),
        "acme" => state.join("tls/acme"),
        _ => state.join("tls"),
    };
    (d.join("cert.pem"), d.join("key.pem"))
}

/// Whether an ACME certificate is due: missing, for other names, or expiring soon.
pub fn due(state: &Path, a: &Acme) -> bool {
    let (cert, key) = files(state, "acme");
    if !cert.exists() || !key.exists() || !valid_for(&cert, RENEW_DAYS * 86400) {
        return true;
    }
    let mut want: Vec<String> = a.names.iter().map(|n| n.to_lowercase()).collect();
    let mut have = cert_info(&cert).map(|i| i.names).unwrap_or_default();
    want.sort();
    have.sort();
    want != have
}

/// Get a certificate for `a.names` and install it as tls/acme/{cert,key}.pem.
pub fn issue(state: &Path, a: &Acme) -> Result<()> {
    let r = issue_inner(state, a);
    match &r {
        Ok(()) => save_status(state, true, &format!("Certificate issued for {}.", a.names.join(", "))),
        Err(e) => save_status(state, false, &format!("{e:#}")),
    }
    r
}

fn issue_inner(state: &Path, a: &Acme) -> Result<()> {
    let adir = state.join("acme");
    std::fs::create_dir_all(&adir)?;
    let dir_url = directory_url(&a.server).to_string();
    let agent = agent(&a.ca_file)?;
    let key = account_key(&adir)?;
    let mut c = Client { agent, key, kid: None, nonce: None, dir: Value::Null };
    c.dir = c.get_json(&dir_url)?;
    let thumb = thumbprint(c.key.public_key().as_ref());

    // The account: kept per directory.
    let acct_path = adir.join("account.json");
    let acct: AccountFile = std::fs::read_to_string(&acct_path).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
    if acct.directory == dir_url && !acct.kid.is_empty() {
        c.kid = Some(acct.kid);
    } else {
        let url = c.dir["newAccount"].as_str().ok_or_else(|| anyhow!("the directory has no newAccount"))?.to_string();
        let mut p = json!({"termsOfServiceAgreed": true});
        if !a.email.is_empty() {
            p["contact"] = json!([format!("mailto:{}", a.email)]);
        }
        let r = c.post_ok(&url, Some(&p))?;
        anyhow::ensure!(!r.location.is_empty(), "the server returned no account URL");
        c.kid = Some(r.location.clone());
        std::fs::write(&acct_path, serde_json::to_string(&AccountFile { directory: dir_url.clone(), kid: r.location })?)?;
        eprintln!("ACME: account registered with {dir_url}");
    }

    // The order.
    let url = c.dir["newOrder"].as_str().ok_or_else(|| anyhow!("the directory has no newOrder"))?.to_string();
    let ids: Vec<Value> = a.names.iter().map(|n| json!({"type": "dns", "value": n})).collect();
    let r = c.post_ok(&url, Some(&json!({"identifiers": ids})))?;
    let order_url = r.location.clone();
    let order = r.json();
    let finalize = order["finalize"].as_str().ok_or_else(|| anyhow!("the order has no finalize URL"))?.to_string();

    // Challenges.
    let kind = if a.challenge == "http" { "http-01" } else { "dns-01" };
    let mut todo = vec![]; // (authz url, challenge url, name, token)
    for az in order["authorizations"].as_array().into_iter().flatten().filter_map(|v| v.as_str()) {
        let v = c.post_ok(az, None)?.json();
        if v["status"] == "valid" {
            continue;
        }
        let name = v["identifier"]["value"].as_str().unwrap_or("").to_string();
        let ch = v["challenges"].as_array().into_iter().flatten().find(|x| x["type"] == kind).ok_or_else(|| anyhow!("the server offers no {kind} challenge for {name}"))?;
        todo.push((az.to_string(), ch["url"].as_str().unwrap_or("").to_string(), name, ch["token"].as_str().unwrap_or("").to_string()));
    }
    let _http;
    let mut dns = DnsRecords { a, added: vec![] };
    if !todo.is_empty() {
        if kind == "http-01" {
            _http = HttpResponder::start(todo.iter().map(|t| (t.3.clone(), format!("{}.{thumb}", t.3))).collect())?;
        } else {
            for (_, _, name, token) in &todo {
                dns.add(&format!("_acme-challenge.{name}"), &dns_value(&format!("{token}.{thumb}")))?;
            }
            std::thread::sleep(Duration::from_secs(a.dns_wait as u64));
        }
        for (_, ch, _, _) in &todo {
            c.post_ok(ch, Some(&json!({})))?;
        }
        for (az, _, name, _) in &todo {
            let v = c.poll(az, &["pending", "processing"], 90)?;
            if v["status"] != "valid" {
                let err = v["challenges"].as_array().into_iter().flatten().find_map(|x| x["error"]["detail"].as_str().map(String::from)).unwrap_or_else(|| format!("status {}", v["status"]));
                bail!("{name} was not validated: {err}");
            }
        }
    }
    drop(dns);

    // Key and CSR from openssl, then finalize.
    let tmp = adir.join("new");
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp)?;
    let san: Vec<String> = a.names.iter().map(|n| format!("DNS:{n}")).collect();
    let o = Command::new("openssl")
        .args(["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-outform", "DER"])
        .arg("-keyout")
        .arg(tmp.join("key.pem"))
        .arg("-out")
        .arg(tmp.join("csr.der"))
        .args(["-subj", &format!("/CN={}", a.names[0])])
        .args(["-addext", &format!("subjectAltName={}", san.join(","))])
        .output()
        .context("running openssl")?;
    anyhow::ensure!(o.status.success(), "openssl: {}", String::from_utf8_lossy(&o.stderr).trim());
    let csr = std::fs::read(tmp.join("csr.der"))?;
    c.post_ok(&finalize, Some(&json!({"csr": b64u(&csr)})))?;
    let v = c.poll(&order_url, &["pending", "ready", "processing"], 120)?;
    let cert_url = v["certificate"].as_str().ok_or_else(|| anyhow!("the order did not become valid (status {})", v["status"]))?.to_string();
    let chain = c.post_ok(&cert_url, None)?.body;
    anyhow::ensure!(chain.contains("BEGIN CERTIFICATE"), "the server returned no certificate");

    // Install: check that the pair works for TLS first.
    std::fs::write(tmp.join("cert.pem"), &chain)?;
    check_pair(&tmp.join("cert.pem"), &tmp.join("key.pem"))?;
    let (cert, keyf) = files(state, "acme");
    std::fs::create_dir_all(cert.parent().unwrap())?;
    crate::write_file(&keyf, &std::fs::read_to_string(tmp.join("key.pem"))?, 0o600)?;
    crate::write_file(&cert, &chain, 0o644)?;
    let _ = std::fs::remove_dir_all(&tmp);
    eprintln!("ACME: certificate issued for {}", a.names.join(", "));
    Ok(())
}

/// A PEM certificate chain and private key that rustls accepts as a pair.
pub fn check_pair(cert: &Path, key: &Path) -> Result<()> {
    check_pem(&std::fs::read(cert)?, &std::fs::read(key)?)
}

pub fn check_pem(cert: &[u8], key: &[u8]) -> Result<()> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    #[allow(deprecated)]
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let certs: Vec<CertificateDer> = CertificateDer::pem_slice_iter(cert).collect::<Result<_, _>>().map_err(|e| anyhow!("certificate: {e}"))?;
    anyhow::ensure!(!certs.is_empty(), "no certificate in the PEM data");
    let k = PrivateKeyDer::from_pem_slice(key).map_err(|e| anyhow!("private key: {e}"))?;
    rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| anyhow!("{e}"))?
        .with_no_client_auth()
        .with_single_cert(certs, k)
        .map_err(|e| anyhow!("{e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jws_and_thumbprint() {
        let rng = SystemRandom::new();
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, doc.as_ref(), &rng).unwrap();
        let pubk = key.public_key().as_ref().to_vec();
        assert_eq!(pubk.len(), 65);
        let j = jwk(&pubk);
        assert!(j.starts_with(r#"{"crv":"P-256","kty":"EC","x":""#));
        assert_eq!(thumbprint(&pubk).len(), 43);
        let body: Value = serde_json::from_str(&jws(&key, None, "n0nce", "https://x/new", r#"{"a":1}"#).unwrap()).unwrap();
        let dec = |f: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(body[f].as_str().unwrap()).unwrap();
        let prot: Value = serde_json::from_slice(&dec("protected")).unwrap();
        assert_eq!((prot["alg"].as_str(), prot["nonce"].as_str(), prot["url"].as_str()), (Some("ES256"), Some("n0nce"), Some("https://x/new")));
        assert_eq!(prot["jwk"]["x"].as_str().unwrap(), &b64u(&pubk[1..33]));
        // The signature verifies with the public key (fixed r||s, as JWS needs).
        let msg = format!("{}.{}", body["protected"].as_str().unwrap(), body["payload"].as_str().unwrap());
        let pk = ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_FIXED, &pubk);
        assert!(pk.verify(msg.as_bytes(), &dec("signature")).is_ok());
        // POST-as-GET: empty payload; with an account, kid in place of the JWK.
        let body: Value = serde_json::from_str(&jws(&key, Some("https://x/acct/1"), "n", "https://x/o", "").unwrap()).unwrap();
        assert_eq!(body["payload"], "");
        let prot: Value = serde_json::from_slice(&dec2(body["protected"].as_str().unwrap())).unwrap();
        assert_eq!(prot["kid"], "https://x/acct/1");
        assert!(prot.get("jwk").is_none());
        // RFC 8555 8.4: the TXT value is base64url(SHA-256(key authorization)).
        assert_eq!(dns_value("abc"), "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0");
    }

    fn dec2(s: &str) -> Vec<u8> {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s).unwrap()
    }

    #[test]
    fn x509_text() {
        let t = "subject=CN=fw.example.com\nissuer=CN=R11,O=Let's Encrypt,C=US\nnotAfter=Mar 14 12:00:00 2027 GMT\nX509v3 Subject Alternative Name: \n    DNS:fw.example.com, DNS:*.example.com\n";
        let i = parse_x509_text(t);
        assert_eq!(i.subject, "CN=fw.example.com");
        assert_eq!(i.issuer, "CN=R11,O=Let's Encrypt,C=US");
        assert_eq!(i.not_after, "Mar 14 12:00:00 2027 GMT");
        assert_eq!(i.names, ["fw.example.com", "*.example.com"]);
        assert_eq!(directory_url("letsencrypt-staging"), LETSENCRYPT_STAGING);
    }
}
