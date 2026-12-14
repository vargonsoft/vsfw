//! Dynamic DNS client (`vsfw ddns`, run as vsfw-ddns.service): publishes the
//! WAN address to DNS providers when it changes. Replaces ddclient.
//!
//! The policy (with credentials) is generated from config.toml into a
//! root-only file; status for the web interface goes to /run/vsfw/ddns.json.

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;

pub const STATUS: &str = "/run/vsfw/ddns.json";
const STATE: &str = "/var/lib/vsfw/ddns-state.json";
/// Re-send an unchanged address this often, so the provider does not expire the host.
const REFRESH_SECS: u64 = 25 * 86400;
/// How often the address is checked.
const CHECK_SECS: u64 = 60;
/// External address checks at most this often.
const WEB_CHECK_SECS: u64 = 300;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Kind {
    Namecheap,
    /// The dyndns2 protocol (DynDNS, No-IP and many others): basic auth, GET with hostname and myip.
    Dyndns2 { server: &'static str, path: &'static str, host_param: &'static str },
    /// dyndns2 on a server given in the entry (`server` = https://host/path).
    Dyndns2Custom,
    DuckDns,
    Dynv6,
    FreeDns,
    FreeDns2,
    Cloudflare,
    DigitalOcean,
    Gandi,
    GoDaddy,
    Porkbun,
    Hetzner,
    Linode,
    Desec,
    /// A URL with %IP%, %HOST%, %DOMAIN%, %USER%, %PASS%; success when the reply contains `match_text`.
    Custom,
}

/// What an entry needs: labels for the fields a provider uses (None = field not used).
pub struct Provider {
    pub id: &'static str,
    pub name: &'static str,
    pub kind: Kind,
    /// Label of the username field.
    pub user: Option<&'static str>,
    /// Label of the password/token field.
    pub pass: &'static str,
    /// Label of the second secret.
    pub secret: Option<&'static str>,
    /// The domain field: the DNS zone (Some(label)), or not used (the host is the full name).
    pub zone: Option<&'static str>,
    pub v6: bool,
    pub help: &'static str,
}

const fn d2(server: &'static str) -> Kind {
    Kind::Dyndns2 { server, path: "/nic/update", host_param: "hostname" }
}

pub const PROVIDERS: &[Provider] = &[
    Provider { id: "namecheap", name: "Namecheap", kind: Kind::Namecheap, user: None, pass: "Dynamic DNS password", secret: None, zone: Some("Domain"), v6: false,
        help: "Host: the record name (@ for the domain itself). The password is shown in Namecheap under Advanced DNS › Dynamic DNS. IPv4 only." },
    Provider { id: "cloudflare", name: "Cloudflare", kind: Kind::Cloudflare, user: Some("Account email (Global API key only)"), pass: "API token (or Global API key)", secret: None, zone: Some("Zone"), v6: true,
        help: "An API token with Zone.DNS Edit permission for the zone; leave the email blank. (Older setups: the account email with the Global API key.) The record is created when missing; its proxy setting is kept." },
    Provider { id: "duckdns", name: "Duck DNS", kind: Kind::DuckDns, user: None, pass: "Token", secret: None, zone: None, v6: true,
        help: "Host: the subdomain only (myhome for myhome.duckdns.org)." },
    Provider { id: "noip", name: "No-IP", kind: d2("dynupdate.no-ip.com"), user: Some("Username or DDNS key username"), pass: "Password or DDNS key", secret: None, zone: None, v6: true,
        help: "Host: the full hostname. Free hosts must still be confirmed at No-IP every 30 days." },
    Provider { id: "dyndns", name: "Dyn (DynDNS)", kind: d2("members.dyndns.org"), user: Some("Username"), pass: "Updater client key", secret: None, zone: None, v6: false,
        help: "Host: the full hostname." },
    Provider { id: "dynu", name: "Dynu", kind: d2("api.dynu.com"), user: Some("Username"), pass: "Password (or its MD5/SHA-256)", secret: None, zone: None, v6: true,
        help: "Host: the full hostname." },
    Provider { id: "he-net", name: "Hurricane Electric (dns.he.net)", kind: d2("dyn.dns.he.net"), user: None, pass: "Dynamic DNS key", secret: None, zone: None, v6: true,
        help: "Host: the full hostname; enable dynamic DNS for the record at dns.he.net and generate its key." },
    Provider { id: "dynv6", name: "dynv6", kind: Kind::Dynv6, user: None, pass: "HTTP token", secret: None, zone: None, v6: true,
        help: "Host: the full hostname (myhome.dynv6.net)." },
    Provider { id: "desec", name: "deSEC (dedyn.io)", kind: Kind::Desec, user: None, pass: "Token", secret: None, zone: None, v6: true,
        help: "Host: the full hostname (myhome.dedyn.io)." },
    Provider { id: "freedns", name: "FreeDNS (afraid.org), v1", kind: Kind::FreeDns, user: None, pass: "Update token", secret: None, zone: None, v6: false,
        help: "The token is the part after update.php? in the host's Direct URL. The host is for display only." },
    Provider { id: "freedns2", name: "FreeDNS (afraid.org), v2", kind: Kind::FreeDns2, user: None, pass: "Update token", secret: None, zone: None, v6: true,
        help: "The token is the part after /u/ in the host's sync.afraid.org URL. The host is for display only." },
    Provider { id: "digitalocean", name: "DigitalOcean", kind: Kind::DigitalOcean, user: None, pass: "API token", secret: None, zone: Some("Domain"), v6: true,
        help: "Personal access token with write access. The record is created when missing." },
    Provider { id: "gandi", name: "Gandi LiveDNS", kind: Kind::Gandi, user: None, pass: "Personal access token", secret: None, zone: Some("Domain"), v6: true,
        help: "Personal access token with permission to manage the domain's DNS records." },
    Provider { id: "godaddy", name: "GoDaddy", kind: Kind::GoDaddy, user: Some("API key"), pass: "API secret", secret: None, zone: Some("Domain"), v6: true,
        help: "Production API key and secret from developer.godaddy.com." },
    Provider { id: "porkbun", name: "Porkbun", kind: Kind::Porkbun, user: Some("API key"), pass: "Secret API key", secret: None, zone: Some("Domain"), v6: true,
        help: "Enable API access for the domain in Porkbun. The record is created when missing." },
    Provider { id: "hetzner", name: "Hetzner DNS", kind: Kind::Hetzner, user: None, pass: "API token", secret: None, zone: Some("Zone"), v6: true,
        help: "DNS Console API token. The record is created when missing." },
    Provider { id: "linode", name: "Linode (Akamai)", kind: Kind::Linode, user: None, pass: "Personal access token", secret: None, zone: Some("Domain"), v6: true,
        help: "Token with Domains read/write access. The record is created when missing." },
    Provider { id: "ovh", name: "OVH DynHost", kind: d2("www.ovh.com"), user: Some("DynHost username"), pass: "Password", secret: None, zone: None, v6: false,
        help: "Host: the full hostname of the DynHost record." },
    Provider { id: "strato", name: "Strato", kind: d2("dyndns.strato.com"), user: Some("Domain"), pass: "DynDNS password", secret: None, zone: None, v6: true,
        help: "Host: the full hostname." },
    Provider { id: "selfhost", name: "selfHOST", kind: d2("carol.selfhost.de"), user: Some("Username"), pass: "Password", secret: None, zone: None, v6: true,
        help: "Host: the full hostname." },
    Provider { id: "dnsomatic", name: "DNS-O-Matic", kind: d2("updates.dnsomatic.com"), user: Some("Username"), pass: "Password", secret: None, zone: None, v6: false,
        help: "Host: all.dnsomatic.com updates every service in the account." },
    Provider { id: "inwx", name: "INWX", kind: d2("dyndns.inwx.com"), user: Some("DynDNS username"), pass: "Password", secret: None, zone: None, v6: true,
        help: "Host: the full hostname." },
    Provider { id: "spdyn", name: "Securepoint (spdyn.de)", kind: d2("update.spdyn.de"), user: Some("Username or hostname"), pass: "Password or update token", secret: None, zone: None, v6: true,
        help: "Host: the full hostname." },
    Provider { id: "all-inkl", name: "ALL-INKL.COM", kind: d2("dyndns.kasserver.com"), user: Some("DDNS username"), pass: "Password", secret: None, zone: None, v6: true,
        help: "Host: the full hostname." },
    Provider { id: "easydns", name: "easyDNS", kind: Kind::Dyndns2 { server: "members.easydns.com", path: "/dyn/dyndns.php", host_param: "hostname" }, user: Some("Username"), pass: "Dynamic DNS token", secret: None, zone: None, v6: true,
        help: "Host: the full hostname." },
    Provider { id: "ydns", name: "YDNS", kind: Kind::Dyndns2 { server: "ydns.io", path: "/api/v1/update/", host_param: "host" }, user: Some("API username"), pass: "API secret", secret: None, zone: None, v6: true,
        help: "Host: the full hostname." },
    Provider { id: "dyndns2", name: "Other dyndns2 service", kind: Kind::Dyndns2Custom, user: Some("Username"), pass: "Password", secret: Some("Update URL"), zone: None, v6: true,
        help: "Any service that speaks the dyndns2 protocol. Update URL: for example https://members.example.com/nic/update" },
    Provider { id: "custom", name: "Custom URL", kind: Kind::Custom, user: Some("Username (optional, HTTP basic auth)"), pass: "Password (optional)", secret: Some("Update URL"), zone: None, v6: true,
        help: "A GET request to the update URL, with %IP%, %HOST%, %DOMAIN%, %USER% and %PASS% replaced. Success: HTTP 2xx, and the reply contains the success text when one is set." },
];

pub fn provider(id: &str) -> Option<&'static Provider> {
    PROVIDERS.iter().find(|p| p.id == id)
}

/// One record to keep up to date (written by confgen, read by the daemon).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Entry {
    pub provider: String,
    pub host: String,
    pub domain: String,
    pub username: String,
    pub password: String,
    /// Update URL (custom, dyndns2) or other second value.
    pub secret: String,
    /// Custom: text the reply must contain.
    pub match_text: String,
    /// A or AAAA
    pub record: String,
    /// Network device whose address is published, or "" for the external address check.
    pub device: String,
    pub description: String,
}

impl Entry {
    /// The full DNS name.
    pub fn fqdn(&self) -> String {
        fqdn(&self.host, &self.domain)
    }

    pub fn key(&self) -> String {
        format!("{}|{}|{}", self.provider, self.fqdn(), self.record)
    }

    fn v6(&self) -> bool {
        self.record == "AAAA"
    }
}

pub fn fqdn(host: &str, domain: &str) -> String {
    match (host, domain) {
        (_, "") => host.to_string(),
        ("@" | "", d) => d.to_string(),
        (h, d) => format!("{h}.{d}"),
    }
}

/// The record name relative to the zone ("@" for the apex).
fn rel(host: &str) -> &str {
    if host.is_empty() { "@" } else { host }
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Policy {
    pub entries: Vec<Entry>,
}

/// Per-record status for the web interface (no secrets).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Status {
    pub key: String,
    pub fqdn: String,
    pub provider: String,
    pub record: String,
    /// Address found now ("" = none).
    pub address: String,
    /// Address the provider last accepted.
    pub published: String,
    pub last_ok: u64,
    pub last_try: u64,
    /// Last error, "" after a success.
    pub error: String,
}

// ---------------------------------------------------------------- HTTP

pub struct Req {
    pub method: &'static str,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
}

impl Req {
    fn get(url: String) -> Req {
        Req { method: "GET", url, headers: vec![], body: None }
    }
    fn with(mut self, k: &str, v: impl Into<String>) -> Req {
        self.headers.push((k.into(), v.into()));
        self
    }
    fn json(method: &'static str, url: String, body: Value) -> Req {
        Req { method, url, headers: vec![("Content-Type".into(), "application/json".into())], body: Some(body.to_string()) }
    }
    fn basic(self, user: &str, pass: &str) -> Req {
        use base64::Engine;
        let t = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
        self.with("Authorization", format!("Basic {t}"))
    }
}

pub trait Http {
    fn send(&self, r: Req) -> Result<(u16, String)>;
}

pub struct Ureq(ureq::Agent);

impl Ureq {
    pub fn new() -> Ureq {
        // ring, as for the web server (see web::serve).
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let cfg = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(30)))
            .http_status_as_error(false)
            .user_agent(concat!("vsfw/", env!("CARGO_PKG_VERSION")))
            .build();
        Ureq(cfg.into())
    }
}

impl Http for Ureq {
    fn send(&self, r: Req) -> Result<(u16, String)> {
        let host = r.url.split('/').nth(2).unwrap_or("").to_string();
        macro_rules! hdrs {
            ($b:expr) => {{
                let mut b = $b;
                for (k, v) in &r.headers {
                    b = b.header(k.as_str(), v.as_str());
                }
                b
            }};
        }
        let res = match (r.method, r.body) {
            ("GET", _) => hdrs!(self.0.get(&r.url)).call(),
            ("DELETE", _) => hdrs!(self.0.delete(&r.url)).call(),
            ("POST", b) => hdrs!(self.0.post(&r.url)).send(b.unwrap_or_default()),
            ("PUT", b) => hdrs!(self.0.put(&r.url)).send(b.unwrap_or_default()),
            ("PATCH", b) => hdrs!(self.0.patch(&r.url)).send(b.unwrap_or_default()),
            (m, _) => bail!("unsupported method {m}"),
        };
        let mut res = res.map_err(|e| anyhow!("{host}: {e}"))?;
        let status = res.status().as_u16();
        let body = res.body_mut().with_config().limit(1 << 20).read_to_string().unwrap_or_default();
        Ok((status, body))
    }
}

fn enc(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => o.push(b as char),
            _ => o.push_str(&format!("%{b:02X}")),
        }
    }
    o
}

fn short(body: &str) -> String {
    let t: String = body.split_whitespace().collect::<Vec<_>>().join(" ");
    t.chars().take(160).collect()
}

fn ok2xx(status: u16, body: &str, what: &str) -> Result<()> {
    if (200..300).contains(&status) {
        Ok(())
    } else {
        bail!("{what}: HTTP {status} {}", short(body))
    }
}

fn parse_json(body: &str) -> Value {
    serde_json::from_str(body).unwrap_or(Value::Null)
}

// ---------------------------------------------------------------- providers

/// Send the update for `e` with address `ip`. Ok(message) on success.
pub fn update(http: &dyn Http, e: &Entry, ip: &str) -> Result<String> {
    let p = provider(&e.provider).ok_or_else(|| anyhow!("unknown provider '{}'", e.provider))?;
    if e.v6() && !p.v6 {
        bail!("{} does not support IPv6 (AAAA) records", p.name);
    }
    let rtype = if e.v6() { "AAAA" } else { "A" };
    let fq = e.fqdn();
    match p.kind {
        Kind::Namecheap => {
            let url = format!(
                "https://dynamicdns.park-your-domain.com/update?host={}&domain={}&password={}&ip={}",
                enc(rel(&e.host)),
                enc(&e.domain),
                enc(&e.password),
                enc(ip)
            );
            let (st, body) = http.send(Req::get(url))?;
            ok2xx(st, &body, "Namecheap")?;
            namecheap_result(&body)
        }
        Kind::Dyndns2 { server, path, host_param } => {
            let user = if e.username.is_empty() { fq.clone() } else { e.username.clone() };
            let url = format!("https://{server}{path}?{host_param}={}&myip={}", enc(&fq), enc(ip));
            let (st, body) = http.send(Req::get(url).basic(&user, &e.password))?;
            dyndns2_result(st, &body)
        }
        Kind::Dyndns2Custom => {
            let base = e.secret.trim();
            if !base.starts_with("https://") && !base.starts_with("http://") {
                bail!("the update URL must start with https://");
            }
            let sep = if base.contains('?') { '&' } else { '?' };
            let url = format!("{base}{sep}hostname={}&myip={}", enc(&fq), enc(ip));
            let (st, body) = http.send(Req::get(url).basic(&e.username, &e.password))?;
            dyndns2_result(st, &body)
        }
        Kind::Desec => {
            let url = format!("https://update.dedyn.io/?hostname={}&myip={}", enc(&fq), enc(ip));
            let (st, body) = http.send(Req::get(url).basic(&fq, &e.password))?;
            dyndns2_result(st, &body)
        }
        Kind::DuckDns => {
            let sub = fq.trim_end_matches(".duckdns.org");
            let param = if e.v6() { "ipv6" } else { "ip" };
            let url = format!("https://www.duckdns.org/update?domains={}&token={}&{param}={}", enc(sub), enc(&e.password), enc(ip));
            let (st, body) = http.send(Req::get(url))?;
            ok2xx(st, &body, "Duck DNS")?;
            if body.trim().starts_with("OK") { Ok("OK".into()) } else { bail!("Duck DNS refused the update (KO): check the subdomain and token") }
        }
        Kind::Dynv6 => {
            let param = if e.v6() { "ipv6" } else { "ipv4" };
            let url = format!("https://dynv6.com/api/update?hostname={}&token={}&{param}={}", enc(&fq), enc(&e.password), enc(ip));
            let (st, body) = http.send(Req::get(url))?;
            ok2xx(st, &body, "dynv6")?;
            Ok(short(&body))
        }
        Kind::FreeDns => {
            let url = format!("https://freedns.afraid.org/dynamic/update.php?{}&address={}", enc(&e.password), enc(ip));
            let (st, body) = http.send(Req::get(url))?;
            freedns_result(st, &body)
        }
        Kind::FreeDns2 => {
            let host = if e.v6() { "v6.sync.afraid.org" } else { "sync.afraid.org" };
            let url = format!("https://{host}/u/{}/?address={}", enc(&e.password), enc(ip));
            let (st, body) = http.send(Req::get(url))?;
            freedns_result(st, &body)
        }
        Kind::Cloudflare => cloudflare(http, e, rtype, ip),
        Kind::DigitalOcean => digitalocean(http, e, rtype, ip),
        Kind::Gandi => {
            let url = format!("https://api.gandi.net/v5/livedns/domains/{}/records/{}/{rtype}", enc(&e.domain), enc(rel(&e.host)));
            let r = Req::json("PUT", url, json!({"rrset_values": [ip], "rrset_ttl": 300})).with("Authorization", format!("Bearer {}", e.password));
            let (st, body) = http.send(r)?;
            ok2xx(st, &body, "Gandi")?;
            Ok(parse_json(&body)["message"].as_str().unwrap_or("updated").to_string())
        }
        Kind::GoDaddy => {
            let url = format!("https://api.godaddy.com/v1/domains/{}/records/{rtype}/{}", enc(&e.domain), enc(rel(&e.host)));
            let r = Req::json("PUT", url, json!([{"data": ip, "ttl": 600}])).with("Authorization", format!("sso-key {}:{}", e.username, e.password));
            let (st, body) = http.send(r)?;
            if (200..300).contains(&st) {
                Ok("updated".into())
            } else {
                bail!("GoDaddy: HTTP {st} {}", parse_json(&body)["message"].as_str().map(String::from).unwrap_or_else(|| short(&body)))
            }
        }
        Kind::Porkbun => porkbun(http, e, rtype, ip),
        Kind::Hetzner => hetzner(http, e, rtype, ip),
        Kind::Linode => linode(http, e, rtype, ip),
        Kind::Custom => {
            let url = e
                .secret
                .trim()
                .replace("%IP%", &enc(ip))
                .replace("%HOST%", &enc(&e.host))
                .replace("%DOMAIN%", &enc(&e.domain))
                .replace("%USER%", &enc(&e.username))
                .replace("%PASS%", &enc(&e.password));
            if !url.starts_with("https://") && !url.starts_with("http://") {
                bail!("the update URL must start with https://");
            }
            let mut r = Req::get(url);
            if !e.username.is_empty() {
                r = r.basic(&e.username, &e.password);
            }
            let (st, body) = http.send(r)?;
            ok2xx(st, &body, "update URL")?;
            if !e.match_text.is_empty() && !body.contains(&e.match_text) {
                bail!("the reply does not contain '{}': {}", e.match_text, short(&body));
            }
            Ok(short(&body))
        }
    }
}

fn namecheap_result(body: &str) -> Result<String> {
    let tag = |t: &str| body.split(&format!("<{t}>")).nth(1).and_then(|s| s.split(&format!("</{t}>")).next()).map(str::trim);
    match tag("ErrCount") {
        Some("0") => Ok("updated".into()),
        _ => bail!("Namecheap: {}", tag("Err1").unwrap_or("unexpected reply")),
    }
}

fn dyndns2_result(status: u16, body: &str) -> Result<String> {
    let code = body.split_whitespace().next().unwrap_or("");
    match code {
        "good" | "nochg" => Ok(short(body)),
        "badauth" => bail!("wrong username or password (badauth)"),
        "notfqdn" => bail!("the hostname is not a full domain name (notfqdn)"),
        "nohost" => bail!("the hostname does not exist in this account (nohost)"),
        "numhost" => bail!("too many hosts in one request (numhost)"),
        "abuse" => bail!("the host is blocked for abuse (abuse)"),
        "badagent" => bail!("the provider refused this client (badagent)"),
        "!donator" => bail!("the account does not have this feature (!donator)"),
        "dnserr" | "911" => bail!("the provider has a problem; retrying later ({code})"),
        _ if status == 401 => bail!("wrong username or password (HTTP 401)"),
        _ => bail!("unexpected reply: HTTP {status} {}", short(body)),
    }
}

fn freedns_result(status: u16, body: &str) -> Result<String> {
    ok2xx(status, body, "FreeDNS")?;
    if body.contains("ERROR") || body.contains("Invalid") {
        bail!("FreeDNS: {}", short(body));
    }
    Ok(short(body))
}

fn cloudflare(http: &dyn Http, e: &Entry, rtype: &str, ip: &str) -> Result<String> {
    const API: &str = "https://api.cloudflare.com/client/v4";
    let auth = |r: Req| {
        if e.username.is_empty() { r.with("Authorization", format!("Bearer {}", e.password)) } else { r.with("X-Auth-Email", e.username.clone()).with("X-Auth-Key", e.password.clone()) }
    };
    let check = |st: u16, body: &str| -> Result<Value> {
        let v = parse_json(body);
        if v["success"].as_bool() == Some(true) {
            return Ok(v);
        }
        let msg = v["errors"][0]["message"].as_str().map(String::from).unwrap_or_else(|| short(body));
        bail!("Cloudflare: HTTP {st} {msg}")
    };
    let (st, body) = http.send(auth(Req::get(format!("{API}/zones?name={}", enc(&e.domain)))))?;
    let v = check(st, &body)?;
    let zone = v["result"][0]["id"].as_str().ok_or_else(|| anyhow!("Cloudflare: zone {} not found for this token", e.domain))?.to_string();
    let fq = e.fqdn();
    let (st, body) = http.send(auth(Req::get(format!("{API}/zones/{zone}/dns_records?type={rtype}&name={}", enc(&fq)))))?;
    let v = check(st, &body)?;
    let (st, body) = match v["result"][0]["id"].as_str() {
        Some(id) => http.send(auth(Req::json("PATCH", format!("{API}/zones/{zone}/dns_records/{id}"), json!({"content": ip}))))?,
        None => http.send(auth(Req::json(
            "POST",
            format!("{API}/zones/{zone}/dns_records"),
            json!({"type": rtype, "name": fq, "content": ip, "ttl": 1, "proxied": false}),
        )))?,
    };
    check(st, &body)?;
    Ok("updated".into())
}

fn digitalocean(http: &dyn Http, e: &Entry, rtype: &str, ip: &str) -> Result<String> {
    let base = format!("https://api.digitalocean.com/v2/domains/{}/records", enc(&e.domain));
    let auth = |r: Req| r.with("Authorization", format!("Bearer {}", e.password));
    let (st, body) = http.send(auth(Req::get(format!("{base}?type={rtype}&name={}", enc(&e.fqdn())))))?;
    ok2xx(st, &body, "DigitalOcean")?;
    let v = parse_json(&body);
    let (st, body) = match v["domain_records"][0]["id"].as_u64() {
        Some(id) => http.send(auth(Req::json("PUT", format!("{base}/{id}"), json!({"data": ip}))))?,
        None => http.send(auth(Req::json("POST", base.clone(), json!({"type": rtype, "name": rel(&e.host), "data": ip, "ttl": 300}))))?,
    };
    ok2xx(st, &body, "DigitalOcean")?;
    Ok("updated".into())
}

fn porkbun(http: &dyn Http, e: &Entry, rtype: &str, ip: &str) -> Result<String> {
    const API: &str = "https://api.porkbun.com/api/json/v3/dns";
    let sub = if e.host == "@" { "" } else { e.host.as_str() };
    let keys = |extra: Value| {
        let mut v = json!({"apikey": e.username, "secretapikey": e.password});
        if let (Some(m), Some(x)) = (v.as_object_mut(), extra.as_object()) {
            m.extend(x.clone());
        }
        v
    };
    let check = |st: u16, body: &str| -> Result<Value> {
        let v = parse_json(body);
        if v["status"].as_str() == Some("SUCCESS") {
            return Ok(v);
        }
        bail!("Porkbun: HTTP {st} {}", v["message"].as_str().map(String::from).unwrap_or_else(|| short(body)))
    };
    let (st, body) = http.send(Req::json("POST", format!("{API}/retrieveByNameType/{}/{rtype}/{}", enc(&e.domain), enc(sub)), keys(json!({}))))?;
    let v = check(st, &body)?;
    let exists = v["records"].as_array().is_some_and(|a| !a.is_empty());
    let (st, body) = if exists {
        http.send(Req::json("POST", format!("{API}/editByNameType/{}/{rtype}/{}", enc(&e.domain), enc(sub)), keys(json!({"content": ip, "ttl": "600"}))))?
    } else {
        http.send(Req::json("POST", format!("{API}/create/{}", enc(&e.domain)), keys(json!({"name": sub, "type": rtype, "content": ip, "ttl": "600"}))))?
    };
    check(st, &body)?;
    Ok("updated".into())
}

fn hetzner(http: &dyn Http, e: &Entry, rtype: &str, ip: &str) -> Result<String> {
    const API: &str = "https://dns.hetzner.com/api/v1";
    let auth = |r: Req| r.with("Auth-API-Token", e.password.clone());
    let (st, body) = http.send(auth(Req::get(format!("{API}/zones?name={}", enc(&e.domain)))))?;
    ok2xx(st, &body, "Hetzner")?;
    let zone = parse_json(&body)["zones"][0]["id"].as_str().ok_or_else(|| anyhow!("Hetzner: zone {} not found", e.domain))?.to_string();
    let (st, body) = http.send(auth(Req::get(format!("{API}/records?zone_id={}", enc(&zone)))))?;
    ok2xx(st, &body, "Hetzner")?;
    let name = rel(&e.host);
    let recs = parse_json(&body);
    let id = recs["records"].as_array().into_iter().flatten().find(|r| r["name"] == name && r["type"] == rtype).and_then(|r| r["id"].as_str()).map(String::from);
    let rec = json!({"zone_id": zone, "type": rtype, "name": name, "value": ip, "ttl": 300});
    let (st, body) = match id {
        Some(id) => http.send(auth(Req::json("PUT", format!("{API}/records/{id}"), rec)))?,
        None => http.send(auth(Req::json("POST", format!("{API}/records"), rec)))?,
    };
    ok2xx(st, &body, "Hetzner")?;
    Ok("updated".into())
}

fn linode(http: &dyn Http, e: &Entry, rtype: &str, ip: &str) -> Result<String> {
    const API: &str = "https://api.linode.com/v4/domains";
    let auth = |r: Req| r.with("Authorization", format!("Bearer {}", e.password));
    let (st, body) = http.send(auth(Req::get(API.to_string())).with("X-Filter", json!({"domain": e.domain}).to_string()))?;
    ok2xx(st, &body, "Linode")?;
    let dom = parse_json(&body)["data"][0]["id"].as_u64().ok_or_else(|| anyhow!("Linode: domain {} not found", e.domain))?;
    let (st, body) = http.send(auth(Req::get(format!("{API}/{dom}/records?page_size=500"))))?;
    ok2xx(st, &body, "Linode")?;
    let name = if e.host == "@" { "" } else { e.host.as_str() };
    let recs = parse_json(&body);
    let id = recs["data"].as_array().into_iter().flatten().find(|r| r["name"] == name && r["type"] == rtype).and_then(|r| r["id"].as_u64());
    let (st, body) = match id {
        Some(id) => http.send(auth(Req::json("PUT", format!("{API}/{dom}/records/{id}"), json!({"target": ip}))))?,
        None => http.send(auth(Req::json("POST", format!("{API}/{dom}/records"), json!({"type": rtype, "name": name, "target": ip, "ttl_sec": 300}))))?,
    };
    ok2xx(st, &body, "Linode")?;
    Ok("updated".into())
}

// ---------------------------------------------------------------- addresses

fn is_public_v6(a: &std::net::Ipv6Addr) -> bool {
    let s = a.segments()[0];
    !(a.is_loopback() || a.is_unspecified() || (s & 0xfe00) == 0xfc00 || (s & 0xffc0) == 0xfe80)
}

/// First global address of `family` on a device, from `ip -j addr`.
pub fn iface_addr(json_text: &str, v6: bool) -> Option<String> {
    let v: Value = serde_json::from_str(json_text).ok()?;
    for link in v.as_array()? {
        for a in link["addr_info"].as_array().into_iter().flatten() {
            let fam = a["family"].as_str().unwrap_or("");
            if a["scope"] != "global" || a["deprecated"] == true || a["temporary"] == true || a["tentative"] == true {
                continue;
            }
            let local = a["local"].as_str().unwrap_or("");
            match (v6, fam) {
                (false, "inet") => return Some(local.to_string()),
                (true, "inet6") if local.parse().is_ok_and(|x: std::net::Ipv6Addr| is_public_v6(&x)) => return Some(local.to_string()),
                _ => {}
            }
        }
    }
    None
}

fn device_addr(dev: &str, v6: bool) -> Option<String> {
    let fam = if v6 { "-6" } else { "-4" };
    let o = std::process::Command::new("ip").args(["-j", fam, "addr", "show", "dev", dev]).output().ok()?;
    iface_addr(&String::from_utf8_lossy(&o.stdout), v6)
}

fn web_addr(http: &dyn Http, v6: bool) -> Result<String> {
    let urls: &[&str] = if v6 { &["https://api6.ipify.org", "https://ipv6.icanhazip.com"] } else { &["https://api.ipify.org", "https://ipv4.icanhazip.com"] };
    let mut last = anyhow!("no address check answered");
    for u in urls {
        match http.send(Req::get(u.to_string())) {
            Ok((200, body)) => {
                let t = body.trim();
                let ok = if v6 { t.parse::<std::net::Ipv6Addr>().is_ok() } else { t.parse::<std::net::Ipv4Addr>().is_ok() };
                if ok {
                    return Ok(t.to_string());
                }
                last = anyhow!("{u}: unexpected reply");
            }
            Ok((st, _)) => last = anyhow!("{u}: HTTP {st}"),
            Err(e) => last = e,
        }
    }
    Err(last)
}

// ---------------------------------------------------------------- daemon

#[derive(Debug, Default, Serialize, Deserialize)]
struct Saved {
    ip: String,
    time: u64,
}

fn now() -> u64 {
    crate::apply::now()
}

fn write_status(v: &[Status]) {
    let _ = std::fs::create_dir_all("/run/vsfw");
    let tmp = format!("{STATUS}.tmp");
    if std::fs::write(&tmp, serde_json::to_string_pretty(v).unwrap_or_default()).is_ok() {
        let _ = std::fs::rename(&tmp, STATUS);
    }
}

pub fn status() -> Vec<Status> {
    std::fs::read_to_string(STATUS).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

/// Retry delay after `fails` consecutive failures: 5, 10, 20, 40, 60 minutes.
fn backoff(fails: u32) -> u64 {
    (300u64 << fails.saturating_sub(1).min(4)).min(3600)
}

pub fn run(policy_path: &Path, once: bool) -> Result<()> {
    let text = std::fs::read_to_string(policy_path).with_context(|| format!("reading {}", policy_path.display()))?;
    let policy: Policy = serde_json::from_str(&text)?;
    let http = Ureq::new();
    let mut saved: HashMap<String, Saved> = std::fs::read_to_string(STATE).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
    let mut st: Vec<Status> = policy
        .entries
        .iter()
        .map(|e| {
            let s = saved.get(&e.key());
            Status {
                key: e.key(),
                fqdn: e.fqdn(),
                provider: e.provider.clone(),
                record: e.record.clone(),
                published: s.map(|s| s.ip.clone()).unwrap_or_default(),
                last_ok: s.map(|s| s.time).unwrap_or(0),
                ..Default::default()
            }
        })
        .collect();
    let mut fails = vec![0u32; st.len()];
    let mut next_try = vec![0u64; st.len()];
    let mut web_cache: HashMap<bool, (u64, Result<String, String>)> = HashMap::new();
    eprintln!("Dynamic DNS: {} record(s).", st.len());
    loop {
        let t = now();
        let mut addr_of: HashMap<(String, bool), Result<String, String>> = HashMap::new();
        for (i, e) in policy.entries.iter().enumerate() {
            let v6 = e.v6();
            let addr = addr_of
                .entry((e.device.clone(), v6))
                .or_insert_with(|| {
                    if e.device.is_empty() {
                        let c = web_cache.get(&v6);
                        if let Some((when, r)) = c.filter(|(w, _)| t.saturating_sub(*w) < WEB_CHECK_SECS) {
                            let _ = when;
                            return r.clone();
                        }
                        let r = web_addr(&http, v6).map_err(|e| format!("external address check failed: {e:#}"));
                        web_cache.insert(v6, (t, r.clone()));
                        r
                    } else {
                        device_addr(&e.device, v6).ok_or_else(|| format!("{} has no public {} address", e.device, if v6 { "IPv6" } else { "IPv4" }))
                    }
                })
                .clone();
            let s = &mut st[i];
            let ip = match addr {
                Ok(ip) => ip,
                Err(msg) => {
                    s.address.clear();
                    s.error = msg;
                    continue;
                }
            };
            s.address = ip.clone();
            let due = s.published != ip || t.saturating_sub(s.last_ok) > REFRESH_SECS;
            if !due || t < next_try[i] {
                continue;
            }
            s.last_try = t;
            match update(&http, e, &ip) {
                Ok(msg) => {
                    eprintln!("Dynamic DNS: {} {} → {ip}: {msg}", s.fqdn, s.record);
                    s.published = ip.clone();
                    s.last_ok = t;
                    s.error.clear();
                    fails[i] = 0;
                    saved.insert(e.key(), Saved { ip, time: t });
                    let _ = crate::write_file(Path::new(STATE), &serde_json::to_string(&saved).unwrap_or_default(), 0o600);
                }
                Err(err) => {
                    fails[i] += 1;
                    next_try[i] = t + backoff(fails[i]);
                    s.error = format!("{err:#}");
                    eprintln!("Dynamic DNS: {} {} → {ip} failed: {err:#} (retry in {} min)", s.fqdn, s.record, backoff(fails[i]) / 60);
                }
            }
        }
        write_status(&st);
        if once {
            let failed = st.iter().filter(|s| !s.error.is_empty()).count();
            if failed > 0 {
                bail!("{failed} record(s) not updated");
            }
            return Ok(());
        }
        std::thread::sleep(Duration::from_secs(CHECK_SECS));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// Replies in order; records requests.
    struct Fake {
        replies: RefCell<Vec<(u16, String)>>,
        seen: RefCell<Vec<String>>,
    }

    impl Fake {
        fn new(r: &[(u16, &str)]) -> Fake {
            Fake { replies: RefCell::new(r.iter().rev().map(|(s, b)| (*s, b.to_string())).collect()), seen: RefCell::new(vec![]) }
        }
        fn seen(&self) -> Vec<String> {
            self.seen.borrow().clone()
        }
    }

    impl Http for Fake {
        fn send(&self, r: Req) -> Result<(u16, String)> {
            let auth: Vec<String> = r.headers.iter().filter(|(k, _)| k != "Content-Type").map(|(k, v)| format!("{k}={v}")).collect();
            self.seen.borrow_mut().push(format!("{} {} [{}] {}", r.method, r.url, auth.join(","), r.body.unwrap_or_default()));
            Ok(self.replies.borrow_mut().pop().expect("unexpected request"))
        }
    }

    fn e(provider: &str, host: &str, domain: &str) -> Entry {
        Entry { provider: provider.into(), host: host.into(), domain: domain.into(), username: "u".into(), password: "p w".into(), record: "A".into(), ..Default::default() }
    }

    #[test]
    fn every_provider_is_reachable() {
        for p in PROVIDERS {
            assert!(provider(p.id).is_some());
        }
        let mut ids: Vec<&str> = PROVIDERS.iter().map(|p| p.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), PROVIDERS.len(), "duplicate provider id");
    }

    #[test]
    fn namecheap() {
        let f = Fake::new(&[(200, "<interface-response><ErrCount>0</ErrCount></interface-response>")]);
        assert!(update(&f, &e("namecheap", "home", "example.com"), "203.0.113.5").is_ok());
        assert_eq!(f.seen()[0], "GET https://dynamicdns.park-your-domain.com/update?host=home&domain=example.com&password=p%20w&ip=203.0.113.5 [] ");
        let f = Fake::new(&[(200, "<ErrCount>1</ErrCount><errors><Err1>Passwords do not match</Err1></errors>")]);
        assert_eq!(update(&f, &e("namecheap", "@", "example.com"), "203.0.113.5").unwrap_err().to_string(), "Namecheap: Passwords do not match");
        let mut v6 = e("namecheap", "home", "example.com");
        v6.record = "AAAA".into();
        assert!(update(&Fake::new(&[]), &v6, "2001:db8::1").is_err());
    }

    #[test]
    fn dyndns2_family() {
        let f = Fake::new(&[(200, "good 203.0.113.5")]);
        update(&f, &e("noip", "home.ddns.net", ""), "203.0.113.5").unwrap();
        assert_eq!(f.seen()[0], "GET https://dynupdate.no-ip.com/nic/update?hostname=home.ddns.net&myip=203.0.113.5 [Authorization=Basic dTpwIHc=] ");
        assert!(update(&Fake::new(&[(200, "nochg 203.0.113.5")]), &e("dynu", "h.example.net", ""), "203.0.113.5").is_ok());
        let err = update(&Fake::new(&[(200, "badauth")]), &e("dyndns", "h.example.net", ""), "203.0.113.5").unwrap_err().to_string();
        assert!(err.contains("badauth"));
        // he.net: the hostname is the username.
        let f = Fake::new(&[(200, "good")]);
        let mut he = e("he-net", "h.example.net", "");
        he.username.clear();
        update(&f, &he, "203.0.113.5").unwrap();
        assert!(f.seen()[0].contains("Basic aC5leGFtcGxlLm5ldDpwIHc="));
        let f = Fake::new(&[(200, "good")]);
        update(&f, &e("ydns", "h.ydns.eu", ""), "203.0.113.5").unwrap();
        assert!(f.seen()[0].starts_with("GET https://ydns.io/api/v1/update/?host=h.ydns.eu&myip="));
        let f = Fake::new(&[(200, "good")]);
        let mut c = e("dyndns2", "h.example.org", "");
        c.secret = "https://dyn.example.org/nic/update".into();
        update(&f, &c, "203.0.113.5").unwrap();
        assert!(f.seen()[0].starts_with("GET https://dyn.example.org/nic/update?hostname=h.example.org&myip="));
    }

    #[test]
    fn token_services() {
        let f = Fake::new(&[(200, "OK")]);
        update(&f, &e("duckdns", "myhome", ""), "203.0.113.5").unwrap();
        assert_eq!(f.seen()[0], "GET https://www.duckdns.org/update?domains=myhome&token=p%20w&ip=203.0.113.5 [] ");
        assert!(update(&Fake::new(&[(200, "KO")]), &e("duckdns", "myhome.duckdns.org", ""), "203.0.113.5").is_err());
        let f = Fake::new(&[(200, "addresses updated")]);
        let mut d = e("dynv6", "h.dynv6.net", "");
        d.record = "AAAA".into();
        update(&f, &d, "2001:db8::1").unwrap();
        assert!(f.seen()[0].contains("&ipv6=2001%3Adb8%3A%3A1"));
        let f = Fake::new(&[(200, "Updated 1 host(s) h.mooo.com to 203.0.113.5")]);
        update(&f, &e("freedns2", "h.mooo.com", ""), "203.0.113.5").unwrap();
        assert_eq!(f.seen()[0], "GET https://sync.afraid.org/u/p%20w/?address=203.0.113.5 [] ");
        assert!(update(&Fake::new(&[(200, "ERROR: Unable to locate this record")]), &e("freedns", "x", ""), "203.0.113.5").is_err());
        let f = Fake::new(&[(200, "good")]);
        update(&f, &e("desec", "h.dedyn.io", ""), "203.0.113.5").unwrap();
        assert!(f.seen()[0].starts_with("GET https://update.dedyn.io/?hostname=h.dedyn.io&myip=203.0.113.5"));
    }

    #[test]
    fn cloudflare_updates_or_creates() {
        let f = Fake::new(&[
            (200, r#"{"success":true,"result":[{"id":"Z1"}]}"#),
            (200, r#"{"success":true,"result":[{"id":"R1"}]}"#),
            (200, r#"{"success":true,"result":{}}"#),
        ]);
        let cf = |host: &str| Entry { username: String::new(), ..e("cloudflare", host, "example.com") };
        update(&f, &cf("home"), "203.0.113.5").unwrap();
        let s = f.seen();
        assert_eq!(s[0], "GET https://api.cloudflare.com/client/v4/zones?name=example.com [Authorization=Bearer p w] ");
        assert_eq!(s[1], "GET https://api.cloudflare.com/client/v4/zones/Z1/dns_records?type=A&name=home.example.com [Authorization=Bearer p w] ");
        assert_eq!(s[2], r#"PATCH https://api.cloudflare.com/client/v4/zones/Z1/dns_records/R1 [Authorization=Bearer p w] {"content":"203.0.113.5"}"#);
        let f = Fake::new(&[(200, r#"{"success":true,"result":[{"id":"Z1"}]}"#), (200, r#"{"success":true,"result":[]}"#), (200, r#"{"success":true}"#)]);
        update(&f, &cf("@"), "203.0.113.5").unwrap();
        assert!(f.seen()[2].starts_with("POST https://api.cloudflare.com/client/v4/zones/Z1/dns_records "));
        assert!(f.seen()[2].contains(r#""name":"example.com""#));
        let err = update(&Fake::new(&[(403, r#"{"success":false,"errors":[{"message":"Authentication error"}]}"#)]), &cf("h"), "1.2.3.4").unwrap_err();
        assert_eq!(err.to_string(), "Cloudflare: HTTP 403 Authentication error");
        // Global API key: account email and key headers.
        let f = Fake::new(&[(400, r#"{"success":false,"errors":[{"message":"x"}]}"#)]);
        let _ = update(&f, &e("cloudflare", "h", "example.com"), "1.2.3.4");
        assert!(f.seen()[0].contains("[X-Auth-Email=u,X-Auth-Key=p w]"));
    }

    #[test]
    fn rest_apis() {
        let f = Fake::new(&[(200, r#"{"domain_records":[{"id":42}]}"#), (200, "{}")]);
        update(&f, &e("digitalocean", "home", "example.com"), "203.0.113.5").unwrap();
        assert_eq!(f.seen()[1], r#"PUT https://api.digitalocean.com/v2/domains/example.com/records/42 [Authorization=Bearer p w] {"data":"203.0.113.5"}"#);
        let f = Fake::new(&[(201, r#"{"message":"DNS Record Created"}"#)]);
        update(&f, &e("gandi", "home", "example.com"), "203.0.113.5").unwrap();
        assert!(f.seen()[0].starts_with("PUT https://api.gandi.net/v5/livedns/domains/example.com/records/home/A [Authorization=Bearer p w]"));
        let f = Fake::new(&[(200, "")]);
        update(&f, &e("godaddy", "@", "example.com"), "203.0.113.5").unwrap();
        assert_eq!(f.seen()[0], r#"PUT https://api.godaddy.com/v1/domains/example.com/records/A/%40 [Authorization=sso-key u:p w] [{"data":"203.0.113.5","ttl":600}]"#);
        let f = Fake::new(&[(200, r#"{"status":"SUCCESS","records":[]}"#), (200, r#"{"status":"SUCCESS","id":1}"#)]);
        update(&f, &e("porkbun", "home", "example.com"), "203.0.113.5").unwrap();
        assert!(f.seen()[1].starts_with("POST https://api.porkbun.com/api/json/v3/dns/create/example.com "));
        let f = Fake::new(&[(200, r#"{"zones":[{"id":"zz"}]}"#), (200, r#"{"records":[{"id":"r9","name":"home","type":"A"}]}"#), (200, "{}")]);
        update(&f, &e("hetzner", "home", "example.com"), "203.0.113.5").unwrap();
        assert!(f.seen()[2].starts_with("PUT https://dns.hetzner.com/api/v1/records/r9 [Auth-API-Token=p w]"));
        let f = Fake::new(&[(200, r#"{"data":[{"id":7}]}"#), (200, r#"{"data":[]}"#), (200, "{}")]);
        update(&f, &e("linode", "home", "example.com"), "203.0.113.5").unwrap();
        assert!(f.seen()[2].starts_with("POST https://api.linode.com/v4/domains/7/records "));
    }

    #[test]
    fn custom_url() {
        let f = Fake::new(&[(200, "Updated ok")]);
        let mut c = e("custom", "home", "example.com");
        c.username.clear();
        c.secret = "https://x.example/up?h=%HOST%.%DOMAIN%&ip=%IP%&k=%PASS%".into();
        c.match_text = "ok".into();
        update(&f, &c, "203.0.113.5").unwrap();
        assert_eq!(f.seen()[0], "GET https://x.example/up?h=home.example.com&ip=203.0.113.5&k=p%20w [] ");
        assert!(update(&Fake::new(&[(200, "nope")]), &c, "203.0.113.5").is_err());
    }

    #[test]
    fn addresses_and_names() {
        let j = r#"[{"ifname":"ens18","addr_info":[{"family":"inet","local":"192.0.2.10","scope":"global"},
            {"family":"inet6","local":"fe80::1","scope":"link"},{"family":"inet6","local":"fd00::5","scope":"global"},
            {"family":"inet6","local":"2001:db8::aa","scope":"global","temporary":true},{"family":"inet6","local":"2001:db8::5","scope":"global"}]}]"#;
        assert_eq!(iface_addr(j, false).as_deref(), Some("192.0.2.10"));
        assert_eq!(iface_addr(j, true).as_deref(), Some("2001:db8::5"));
        assert_eq!(fqdn("@", "example.com"), "example.com");
        assert_eq!(fqdn("h.ddns.net", ""), "h.ddns.net");
        assert_eq!(fqdn("www", "example.com"), "www.example.com");
        assert_eq!((backoff(1), backoff(2), backoff(9)), (300, 600, 3600));
    }
}
