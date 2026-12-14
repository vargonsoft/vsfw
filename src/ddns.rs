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
/// Created by the web interface (Update now): send every record at once.
pub const FORCE: &str = "/var/lib/vsfw/ddns-update-now";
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
    /// A URL with %IP%, %HOST%, %DOMAIN%, %USER%, %PASS%; success when the reply contains `extra`.
    Custom,
    Route53,
    Azure,
    Dnsimple,
    Cloudns,
    NameCom,
    Mythic,
    DnsExit,
    DnsMadeEasy,
    ZoneEdit,
    Glesys,
    Njalla,
    /// RFC 2136 dynamic update to an authoritative server, signed with a TSIG key.
    Rfc2136,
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
    /// Label of the second value (update URL, zone ID).
    pub secret: Option<&'static str>,
    /// Label of a further value; "(optional)" in it marks it optional.
    pub extra: Option<&'static str>,
    /// The domain field: the DNS zone (Some(label)), or not used (the host is the full name).
    pub zone: Option<&'static str>,
    pub v6: bool,
    pub help: &'static str,
}

const fn d2(server: &'static str) -> Kind {
    Kind::Dyndns2 { server, path: "/nic/update", host_param: "hostname" }
}

pub const PROVIDERS: &[Provider] = &[
    Provider { id: "namecheap", name: "Namecheap", kind: Kind::Namecheap, user: None, pass: "Dynamic DNS password", secret: None, extra: None, zone: Some("Domain"), v6: false,
        help: "Host: the record name (@ for the domain itself). The password is shown in Namecheap under Advanced DNS › Dynamic DNS. IPv4 only." },
    Provider { id: "cloudflare", name: "Cloudflare", kind: Kind::Cloudflare, user: Some("Account email (Global API key only)"), pass: "API token (or Global API key)", secret: None, extra: None, zone: Some("Zone"), v6: true,
        help: "An API token with Zone.DNS Edit permission for the zone; leave the email blank. (Older setups: the account email with the Global API key.) The record is created when missing; its proxy setting is kept." },
    Provider { id: "duckdns", name: "Duck DNS", kind: Kind::DuckDns, user: None, pass: "Token", secret: None, extra: None, zone: None, v6: true,
        help: "Host: the subdomain only (myhome for myhome.duckdns.org)." },
    Provider { id: "noip", name: "No-IP", kind: d2("dynupdate.no-ip.com"), user: Some("Username or DDNS key username"), pass: "Password or DDNS key", secret: None, extra: None, zone: None, v6: true,
        help: "Host: the full hostname. Free hosts must still be confirmed at No-IP every 30 days." },
    Provider { id: "dyndns", name: "Dyn (DynDNS)", kind: d2("members.dyndns.org"), user: Some("Username"), pass: "Updater client key", secret: None, extra: None, zone: None, v6: false,
        help: "Host: the full hostname." },
    Provider { id: "dynu", name: "Dynu", kind: d2("api.dynu.com"), user: Some("Username"), pass: "Password (or its MD5/SHA-256)", secret: None, extra: None, zone: None, v6: true,
        help: "Host: the full hostname." },
    Provider { id: "he-net", name: "Hurricane Electric (dns.he.net)", kind: d2("dyn.dns.he.net"), user: None, pass: "Dynamic DNS key", secret: None, extra: None, zone: None, v6: true,
        help: "Host: the full hostname; enable dynamic DNS for the record at dns.he.net and generate its key." },
    Provider { id: "dynv6", name: "dynv6", kind: Kind::Dynv6, user: None, pass: "HTTP token", secret: None, extra: None, zone: None, v6: true,
        help: "Host: the full hostname (myhome.dynv6.net)." },
    Provider { id: "desec", name: "deSEC (dedyn.io)", kind: Kind::Desec, user: None, pass: "Token", secret: None, extra: None, zone: None, v6: true,
        help: "Host: the full hostname (myhome.dedyn.io)." },
    Provider { id: "freedns", name: "FreeDNS (afraid.org), v1", kind: Kind::FreeDns, user: None, pass: "Update token", secret: None, extra: None, zone: None, v6: false,
        help: "The token is the part after update.php? in the host's Direct URL. The host is for display only." },
    Provider { id: "freedns2", name: "FreeDNS (afraid.org), v2", kind: Kind::FreeDns2, user: None, pass: "Update token", secret: None, extra: None, zone: None, v6: true,
        help: "The token is the part after /u/ in the host's sync.afraid.org URL. The host is for display only." },
    Provider { id: "digitalocean", name: "DigitalOcean", kind: Kind::DigitalOcean, user: None, pass: "API token", secret: None, extra: None, zone: Some("Domain"), v6: true,
        help: "Personal access token with write access. The record is created when missing." },
    Provider { id: "gandi", name: "Gandi LiveDNS", kind: Kind::Gandi, user: None, pass: "Personal access token", secret: None, extra: None, zone: Some("Domain"), v6: true,
        help: "Personal access token with permission to manage the domain's DNS records." },
    Provider { id: "godaddy", name: "GoDaddy", kind: Kind::GoDaddy, user: Some("API key"), pass: "API secret", secret: None, extra: None, zone: Some("Domain"), v6: true,
        help: "Production API key and secret from developer.godaddy.com." },
    Provider { id: "porkbun", name: "Porkbun", kind: Kind::Porkbun, user: Some("API key"), pass: "Secret API key", secret: None, extra: None, zone: Some("Domain"), v6: true,
        help: "Enable API access for the domain in Porkbun. The record is created when missing." },
    Provider { id: "hetzner", name: "Hetzner DNS", kind: Kind::Hetzner, user: None, pass: "API token", secret: None, extra: None, zone: Some("Zone"), v6: true,
        help: "DNS Console API token. The record is created when missing." },
    Provider { id: "linode", name: "Linode (Akamai)", kind: Kind::Linode, user: None, pass: "Personal access token", secret: None, extra: None, zone: Some("Domain"), v6: true,
        help: "Token with Domains read/write access. The record is created when missing." },
    Provider { id: "ovh", name: "OVH DynHost", kind: d2("www.ovh.com"), user: Some("DynHost username"), pass: "Password", secret: None, extra: None, zone: None, v6: false,
        help: "Host: the full hostname of the DynHost record." },
    Provider { id: "strato", name: "Strato", kind: d2("dyndns.strato.com"), user: Some("Domain"), pass: "DynDNS password", secret: None, extra: None, zone: None, v6: true,
        help: "Host: the full hostname." },
    Provider { id: "selfhost", name: "selfHOST", kind: d2("carol.selfhost.de"), user: Some("Username"), pass: "Password", secret: None, extra: None, zone: None, v6: true,
        help: "Host: the full hostname." },
    Provider { id: "dnsomatic", name: "DNS-O-Matic", kind: d2("updates.dnsomatic.com"), user: Some("Username"), pass: "Password", secret: None, extra: None, zone: None, v6: false,
        help: "Host: all.dnsomatic.com updates every service in the account." },
    Provider { id: "inwx", name: "INWX", kind: d2("dyndns.inwx.com"), user: Some("DynDNS username"), pass: "Password", secret: None, extra: None, zone: None, v6: true,
        help: "Host: the full hostname." },
    Provider { id: "spdyn", name: "Securepoint (spdyn.de)", kind: d2("update.spdyn.de"), user: Some("Username or hostname"), pass: "Password or update token", secret: None, extra: None, zone: None, v6: true,
        help: "Host: the full hostname." },
    Provider { id: "all-inkl", name: "ALL-INKL.COM", kind: d2("dyndns.kasserver.com"), user: Some("DDNS username"), pass: "Password", secret: None, extra: None, zone: None, v6: true,
        help: "Host: the full hostname." },
    Provider { id: "easydns", name: "easyDNS", kind: Kind::Dyndns2 { server: "members.easydns.com", path: "/dyn/dyndns.php", host_param: "hostname" }, user: Some("Username"), pass: "Dynamic DNS token", secret: None, extra: None, zone: None, v6: true,
        help: "Host: the full hostname." },
    Provider { id: "ydns", name: "YDNS", kind: Kind::Dyndns2 { server: "ydns.io", path: "/api/v1/update/", host_param: "host" }, user: Some("API username"), pass: "API secret", secret: None, extra: None, zone: None, v6: true,
        help: "Host: the full hostname." },
    Provider { id: "route53", name: "Amazon Route 53", kind: Kind::Route53, user: Some("Access key ID"), pass: "Secret access key", secret: Some("Hosted zone ID"), extra: None, zone: Some("Domain"), v6: true,
        help: "Keys of an IAM user allowed route53:ChangeResourceRecordSets on the hosted zone. The record is created or replaced, TTL 60 seconds." },
    Provider { id: "azure", name: "Azure DNS", kind: Kind::Azure, user: Some("Application (client) ID"), pass: "Client secret", secret: Some("DNS zone resource ID"), extra: Some("Tenant ID (optional)"), zone: Some("Zone"), v6: true,
        help: "An app registration with the DNS Zone Contributor role on the zone. Resource ID: /subscriptions/…/resourceGroups/…/providers/Microsoft.Network/dnszones/example.com. When the tenant ID is blank it is found from the subscription." },
    Provider { id: "dnsimple", name: "DNSimple", kind: Kind::Dnsimple, user: Some("Account ID"), pass: "API access token", secret: None, extra: None, zone: Some("Domain"), v6: true,
        help: "Account ID: the number in the DNSimple account URL. The record is created when missing." },
    Provider { id: "cloudns", name: "ClouDNS", kind: Kind::Cloudns, user: Some("Auth ID (sub-123 for a sub-user)"), pass: "Auth password", secret: None, extra: None, zone: Some("Domain"), v6: true,
        help: "An API user from ClouDNS › API & Resellers. The record is created when missing." },
    Provider { id: "namecom", name: "Name.com", kind: Kind::NameCom, user: Some("Username"), pass: "API token", secret: None, extra: None, zone: Some("Domain"), v6: true,
        help: "A production API token from Name.com › Account › API. The record is created when missing." },
    Provider { id: "mythic", name: "Mythic Beasts", kind: Kind::Mythic, user: Some("API key ID"), pass: "API secret", secret: None, extra: None, zone: Some("Zone"), v6: true,
        help: "A DNS API key with write access to the record. The record is created or replaced." },
    Provider { id: "dnsexit", name: "DNSExit", kind: Kind::DnsExit, user: None, pass: "API key", secret: None, extra: None, zone: None, v6: true,
        help: "Host: the full hostname." },
    Provider { id: "dnsmadeeasy", name: "DNS Made Easy", kind: Kind::DnsMadeEasy, user: Some("Username"), pass: "Dynamic DNS password", secret: None, extra: Some("Record ID"), zone: None, v6: true,
        help: "Record ID: the ID of the dynamic record in DNS Made Easy. Host: the full hostname, for display." },
    Provider { id: "zoneedit", name: "ZoneEdit", kind: Kind::ZoneEdit, user: Some("Username"), pass: "Dynamic DNS token", secret: None, extra: None, zone: None, v6: true,
        help: "Host: the full hostname." },
    Provider { id: "glesys", name: "GleSYS", kind: Kind::Glesys, user: Some("API user (CL12345)"), pass: "API key", secret: None, extra: Some("Record ID"), zone: None, v6: true,
        help: "An API key with domain/updaterecord permission. Host: the full hostname, for display." },
    Provider { id: "njalla", name: "Njalla", kind: Kind::Njalla, user: None, pass: "Dynamic record key", secret: None, extra: None, zone: None, v6: true,
        help: "Host: the full hostname of a Dynamic record; its key is shown in the record's settings." },
    Provider { id: "loopia", name: "Loopia", kind: Kind::Dyndns2 { server: "dyndns.loopia.se", path: "/", host_param: "hostname" }, user: Some("Username"), pass: "Password", secret: None, extra: None, zone: None, v6: true,
        help: "Host: the full hostname. Loopia DNS (LoopiaDNS) must be active for the domain." },
    Provider { id: "infomaniak", name: "Infomaniak", kind: d2("infomaniak.com"), user: Some("Dynamic DNS username"), pass: "Password", secret: None, extra: None, zone: None, v6: true,
        help: "Host: the full hostname." },
    Provider { id: "ipv64", name: "IPv64.net", kind: d2("ipv64.net"), user: None, pass: "Domain update hash", secret: None, extra: None, zone: None, v6: true,
        help: "Host: the full hostname (myhome.home64.de)." },
    Provider { id: "eurodns", name: "EuroDNS", kind: Kind::Dyndns2 { server: "update.eurodyndns.org", path: "/update/", host_param: "hostname" }, user: Some("Username"), pass: "Password", secret: None, extra: None, zone: None, v6: false,
        help: "Host: the full hostname." },
    Provider { id: "citynetwork", name: "City Network", kind: d2("dyndns.citynetwork.se"), user: Some("Username"), pass: "Password", secret: None, extra: None, zone: None, v6: false,
        help: "Host: the full hostname." },
    Provider { id: "opendns", name: "OpenDNS (Cisco Umbrella)", kind: d2("updates.opendns.com"), user: Some("Email address"), pass: "Password", secret: None, extra: None, zone: None, v6: false,
        help: "Host: the network label in the OpenDNS dashboard. Updates the address of that network." },
    Provider { id: "he-tunnel", name: "Hurricane Electric tunnel endpoint", kind: d2("ipv4.tunnelbroker.net"), user: Some("Username"), pass: "Update key", secret: None, extra: None, zone: None, v6: false,
        help: "Updates the IPv4 endpoint of a tunnelbroker.net tunnel. Host: the tunnel ID. The update key is on the tunnel's Advanced tab." },
    Provider { id: "rfc2136", name: "RFC 2136 (nsupdate) to own DNS server", kind: Kind::Rfc2136, user: Some("Key name"), pass: "Key secret", secret: Some("Server"), extra: Some("Zone (optional)"), zone: None, v6: true,
        help: "A signed dynamic update (as nsupdate sends) to an authoritative server such as BIND, Knot or PowerDNS. Host: the full hostname. Key name and secret: the key's name and its secret line, as in tsig-keygen output. Server: name or address, optionally :port. When the zone is blank it is asked from the server." },
    Provider { id: "dyndns2", name: "Other dyndns2 service", kind: Kind::Dyndns2Custom, user: Some("Username"), pass: "Password", secret: Some("Update URL"), extra: None, zone: None, v6: true,
        help: "Any service that speaks the dyndns2 protocol. Update URL: for example https://members.example.com/nic/update" },
    Provider { id: "custom", name: "Custom URL", kind: Kind::Custom, user: Some("Username (optional, HTTP basic auth)"), pass: "Password (optional)", secret: Some("Update URL"), extra: Some("Success text (optional)"), zone: None, v6: true,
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
    pub extra: String,
    /// A or AAAA
    pub record: String,
    /// RFC 2136: TSIG algorithm ("" = hmac-sha256) and TTL (0 = 60).
    pub algorithm: String,
    pub ttl: u32,
    /// Network device whose address is published, or "" for the external address check.
    pub device: String,
    /// RFC 2136: network device whose address the update is sent from ("" = automatic).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub source: String,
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
    /// The WWW-Authenticate header of an unauthenticated GET.
    fn www_auth(&self, url: String) -> Result<String>;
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

    fn www_auth(&self, url: String) -> Result<String> {
        let res = self.0.get(&url).call().map_err(|e| anyhow!("{}: {e}", url.split('/').nth(2).unwrap_or("")))?;
        Ok(res.headers().get("www-authenticate").and_then(|v| v.to_str().ok()).unwrap_or("").to_string())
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

/// The error message in an API reply (JSON or XML), else the start of the reply.
fn api_msg(body: &str) -> String {
    let v = parse_json(body);
    for p in ["/message", "/error/message", "/errors/0/message", "/error_description", "/error", "/statusDescription", "/detail", "/response/status/text"] {
        if let Some(s) = v.pointer(p).and_then(Value::as_str) {
            return s.lines().next().unwrap_or("").to_string();
        }
    }
    xml_tag(body, "Message").map(String::from).unwrap_or_else(|| short(body))
}

fn xml_tag<'a>(body: &'a str, t: &str) -> Option<&'a str> {
    body.split(&format!("<{t}>")).nth(1).and_then(|s| s.split(&format!("</{t}>")).next()).map(str::trim)
}

fn xml_esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

fn ok2xx(status: u16, body: &str, what: &str) -> Result<()> {
    if (200..300).contains(&status) {
        Ok(())
    } else {
        bail!("{what}: HTTP {status} {}", api_msg(body))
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
        Kind::Route53 => route53(http, e, rtype, ip, now()),
        Kind::Rfc2136 => rfc2136(e, rtype, ip, now()),
        Kind::Azure => azure(http, e, rtype, ip),
        Kind::Dnsimple => dnsimple(http, e, rtype, ip),
        Kind::Cloudns => cloudns(http, e, rtype, ip),
        Kind::NameCom => namecom(http, e, rtype, ip),
        Kind::Mythic => {
            let url = format!("https://api.mythic-beasts.com/dns/v2/zones/{}/records/{}/{rtype}", enc(&e.domain), enc(rel(&e.host)));
            let (st, body) = http.send(Req::json("PUT", url, json!({"records": [{"data": ip, "ttl": 300}]})).basic(&e.username, &e.password))?;
            ok2xx(st, &body, "Mythic Beasts")?;
            Ok(api_msg(&body))
        }
        Kind::DnsExit => {
            let url = format!("https://api.dnsexit.com/dns/ud/?apikey={}&host={}&ip={}", enc(&e.password), enc(&fq), enc(ip));
            let (st, body) = http.send(Req::get(url))?;
            ok2xx(st, &body, "DNSExit")?;
            let v = parse_json(&body);
            let msg = api_msg(&body);
            if v["code"].as_i64() == Some(0) || msg.to_lowercase().contains("not changed") { Ok(msg) } else { bail!("DNSExit: {msg}") }
        }
        Kind::DnsMadeEasy => {
            let url = format!(
                "https://cp.dnsmadeeasy.com/servlet/updateip?username={}&password={}&id={}&ip={}",
                enc(&e.username),
                enc(&e.password),
                enc(e.extra.trim()),
                enc(ip)
            );
            let (st, body) = http.send(Req::get(url))?;
            ok2xx(st, &body, "DNS Made Easy")?;
            if body.trim() == "success" { Ok("success".into()) } else { bail!("DNS Made Easy: {}", short(&body)) }
        }
        Kind::ZoneEdit => {
            let url = format!("https://dynamic.zoneedit.com/auth/dynamic.html?host={}&dnsto={}", enc(&fq), enc(ip));
            let (st, body) = http.send(Req::get(url).basic(&e.username, &e.password))?;
            let text = body.split("TEXT=\"").nth(1).and_then(|s| s.split('"').next()).map(String::from).unwrap_or_else(|| short(&body));
            if body.contains("<SUCCESS") {
                Ok(text)
            } else if st == 401 {
                bail!("ZoneEdit: wrong username or token (HTTP 401)")
            } else {
                bail!("ZoneEdit: {text}")
            }
        }
        Kind::Glesys => {
            let id = e.extra.trim().parse::<u64>().map(Value::from).unwrap_or_else(|_| Value::from(e.extra.trim()));
            let r = Req::json("POST", "https://api.glesys.com/domain/updaterecord".into(), json!({"recordid": id, "data": ip}));
            let (st, body) = http.send(r.basic(&e.username, &e.password))?;
            ok2xx(st, &body, "GleSYS")?;
            Ok("updated".into())
        }
        Kind::Njalla => {
            let param = if e.v6() { "aaaa" } else { "a" };
            let url = format!("https://njal.la/update/?h={}&k={}&{param}={}", enc(&fq), enc(&e.password), enc(ip));
            let (st, body) = http.send(Req::get(url))?;
            ok2xx(st, &body, "Njalla")?;
            match parse_json(&body)["status"].as_i64() {
                Some(200) | None => Ok(api_msg(&body)),
                Some(c) => bail!("Njalla: {c} {}", api_msg(&body)),
            }
        }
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
            if !e.extra.is_empty() && !body.contains(&e.extra) {
                bail!("the reply does not contain '{}': {}", e.extra, short(&body));
            }
            Ok(short(&body))
        }
    }
}

fn namecheap_result(body: &str) -> Result<String> {
    let tag = |t: &str| xml_tag(body, t);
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


fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn sha256(b: &[u8]) -> Vec<u8> {
    ring::digest::digest(&ring::digest::SHA256, b).as_ref().to_vec()
}

fn hmac(k: &[u8], m: &[u8]) -> Vec<u8> {
    ring::hmac::sign(&ring::hmac::Key::new(ring::hmac::HMAC_SHA256, k), m).as_ref().to_vec()
}

/// UTC time as an AWS timestamp (20150830T123600Z).
fn amz_date(t: u64) -> String {
    let (days, s) = ((t / 86400) as i64, t % 86400);
    // Civil date from days since 1970-01-01 (H. Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z", s / 3600, s % 3600 / 60, s % 60)
}

/// AWS Signature Version 4: the Authorization header for a request. `headers`
/// (lowercase names) must include host and x-amz-date; all of them are signed.
#[allow(clippy::too_many_arguments)]
fn sigv4(method: &str, path: &str, query: &str, headers: &[(&str, &str)], body: &str, key_id: &str, secret: &str, region: &str, service: &str) -> String {
    let mut h = headers.to_vec();
    h.sort();
    let amz = h.iter().find(|(k, _)| *k == "x-amz-date").map(|x| x.1).unwrap_or("");
    let date = amz.get(..8).unwrap_or("");
    let canon: String = h.iter().map(|(k, v)| format!("{k}:{}\n", v.trim())).collect();
    let signed = h.iter().map(|(k, _)| *k).collect::<Vec<_>>().join(";");
    let creq = format!("{method}\n{path}\n{query}\n{canon}\n{signed}\n{}", hex(&sha256(body.as_bytes())));
    let scope = format!("{date}/{region}/{service}/aws4_request");
    let sts = format!("AWS4-HMAC-SHA256\n{amz}\n{scope}\n{}", hex(&sha256(creq.as_bytes())));
    let mut k = hmac(format!("AWS4{secret}").as_bytes(), date.as_bytes());
    for part in [region, service, "aws4_request"] {
        k = hmac(&k, part.as_bytes());
    }
    format!("AWS4-HMAC-SHA256 Credential={key_id}/{scope}, SignedHeaders={signed}, Signature={}", hex(&hmac(&k, sts.as_bytes())))
}

fn route53(http: &dyn Http, e: &Entry, rtype: &str, ip: &str, t: u64) -> Result<String> {
    const HOST: &str = "route53.amazonaws.com";
    let zone = e.secret.trim().trim_start_matches("/hostedzone/");
    let path = format!("/2013-04-01/hostedzone/{}/rrset/", enc(zone));
    let body = format!(
        concat!(
            r#"<?xml version="1.0" encoding="UTF-8"?>"#,
            r#"<ChangeResourceRecordSetsRequest xmlns="https://route53.amazonaws.com/doc/2013-04-01/"><ChangeBatch><Comment>vsfw</Comment>"#,
            r#"<Changes><Change><Action>UPSERT</Action><ResourceRecordSet><Name>{}</Name><Type>{}</Type><TTL>60</TTL>"#,
            r#"<ResourceRecords><ResourceRecord><Value>{}</Value></ResourceRecord></ResourceRecords></ResourceRecordSet></Change></Changes>"#,
            r#"</ChangeBatch></ChangeResourceRecordSetsRequest>"#
        ),
        xml_esc(&e.fqdn()),
        rtype,
        xml_esc(ip)
    );
    let amz = amz_date(t);
    let auth = sigv4("POST", &path, "", &[("content-type", "text/xml"), ("host", HOST), ("x-amz-date", &amz)], &body, &e.username, &e.password, "us-east-1", "route53");
    let r = Req {
        method: "POST",
        url: format!("https://{HOST}{path}"),
        headers: vec![("Content-Type".into(), "text/xml".into()), ("X-Amz-Date".into(), amz), ("Authorization".into(), auth)],
        body: Some(body),
    };
    let (st, body) = http.send(r)?;
    ok2xx(st, &body, "Route 53")?;
    Ok(format!("change {}", xml_tag(&body, "Status").unwrap_or("submitted")))
}

fn azure(http: &dyn Http, e: &Entry, rtype: &str, ip: &str) -> Result<String> {
    let rid = e.secret.trim().trim_end_matches('/');
    let sub = rid.strip_prefix("/subscriptions/").and_then(|r| r.split('/').next()).filter(|s| !s.is_empty());
    let sub = sub.ok_or_else(|| anyhow!("the resource ID must start with /subscriptions/"))?;
    let tenant = if e.extra.trim().is_empty() {
        // An unauthenticated request names the subscription's tenant:
        // WWW-Authenticate: Bearer authorization_uri="https://login.windows.net/<tenant>", ...
        let h = http.www_auth(format!("https://management.azure.com/subscriptions/{}?api-version=2022-12-01", enc(sub)))?;
        h.split("authorization_uri=\"")
            .nth(1)
            .and_then(|s| s.split('"').next())
            .and_then(|u| u.trim_end_matches('/').rsplit('/').next())
            .filter(|t| !t.is_empty())
            .map(String::from)
            .ok_or_else(|| anyhow!("Azure: no tenant found for subscription {sub}; enter the tenant ID"))?
    } else {
        e.extra.trim().to_string()
    };
    let form = format!(
        "grant_type=client_credentials&client_id={}&client_secret={}&scope={}",
        enc(&e.username),
        enc(&e.password),
        enc("https://management.azure.com/.default")
    );
    let r = Req {
        method: "POST",
        url: format!("https://login.microsoftonline.com/{}/oauth2/v2.0/token", enc(&tenant)),
        headers: vec![("Content-Type".into(), "application/x-www-form-urlencoded".into())],
        body: Some(form),
    };
    let (st, body) = http.send(r)?;
    let Some(token) = parse_json(&body)["access_token"].as_str().map(String::from) else {
        bail!("Azure sign-in: HTTP {st} {}", api_msg(&body));
    };
    let (list, field) = if rtype == "AAAA" { ("AAAARecords", "ipv6Address") } else { ("ARecords", "ipv4Address") };
    let mut rec = serde_json::Map::new();
    rec.insert(field.into(), json!(ip));
    let mut props = serde_json::Map::new();
    props.insert("TTL".into(), json!(60));
    props.insert(list.into(), json!([Value::Object(rec)]));
    let url = format!("https://management.azure.com{rid}/{rtype}/{}?api-version=2018-05-01", enc(rel(&e.host)));
    let (st, body) = http.send(Req::json("PUT", url, json!({"properties": Value::Object(props)})).with("Authorization", format!("Bearer {token}")))?;
    ok2xx(st, &body, "Azure DNS")?;
    Ok("updated".into())
}

fn dnsimple(http: &dyn Http, e: &Entry, rtype: &str, ip: &str) -> Result<String> {
    let base = format!("https://api.dnsimple.com/v2/{}/zones/{}/records", enc(&e.username), enc(&e.domain));
    let name = if e.host == "@" { "" } else { e.host.as_str() };
    let auth = |r: Req| r.with("Authorization", format!("Bearer {}", e.password));
    let (st, body) = http.send(auth(Req::get(format!("{base}?name={}&type={rtype}", enc(name)))))?;
    ok2xx(st, &body, "DNSimple")?;
    let (st, body) = match parse_json(&body)["data"][0]["id"].as_u64() {
        Some(id) => http.send(auth(Req::json("PATCH", format!("{base}/{id}"), json!({"content": ip}))))?,
        None => http.send(auth(Req::json("POST", base.clone(), json!({"name": name, "type": rtype, "content": ip, "ttl": 300}))))?,
    };
    ok2xx(st, &body, "DNSimple")?;
    Ok("updated".into())
}

fn cloudns(http: &dyn Http, e: &Entry, rtype: &str, ip: &str) -> Result<String> {
    const API: &str = "https://api.cloudns.net/dns";
    let who = match e.username.strip_prefix("sub-") {
        Some(id) => format!("sub-auth-id={}", enc(id)),
        None => format!("auth-id={}", enc(&e.username)),
    };
    let auth = format!("{who}&auth-password={}&domain-name={}", enc(&e.password), enc(&e.domain));
    let host = if e.host == "@" { "" } else { e.host.as_str() };
    let check = |st: u16, body: &str| -> Result<Value> {
        let v = parse_json(body);
        if v["status"] == "Failed" || !(200..300).contains(&st) {
            bail!("ClouDNS: {}", api_msg(body));
        }
        Ok(v)
    };
    let (st, body) = http.send(Req::get(format!("{API}/records.json?{auth}&host={}&type={rtype}", enc(host))))?;
    let v = check(st, &body)?;
    let id = v.as_object().and_then(|m| m.iter().find(|(_, r)| r["host"] == host && r["type"] == rtype).map(|(k, _)| k.clone()));
    let url = match id {
        Some(id) => format!("{API}/mod-record.json?{auth}&record-id={}&host={}&record={}&ttl=60", enc(&id), enc(host), enc(ip)),
        None => format!("{API}/add-record.json?{auth}&record-type={rtype}&host={}&record={}&ttl=60", enc(host), enc(ip)),
    };
    let (st, body) = http.send(Req::get(url))?;
    let v = check(st, &body)?;
    if v["status"] == "Success" { Ok(api_msg(&body)) } else { bail!("ClouDNS: {}", api_msg(&body)) }
}

fn namecom(http: &dyn Http, e: &Entry, rtype: &str, ip: &str) -> Result<String> {
    let base = format!("https://api.name.com/v4/domains/{}/records", enc(&e.domain));
    let host = if e.host == "@" { "" } else { e.host.as_str() };
    let (st, body) = http.send(Req::get(format!("{base}?perPage=1000")).basic(&e.username, &e.password))?;
    ok2xx(st, &body, "Name.com")?;
    let v = parse_json(&body);
    let id = v["records"].as_array().into_iter().flatten().find(|r| r["host"].as_str().unwrap_or("") == host && r["type"] == rtype).and_then(|r| r["id"].as_u64());
    let rec = json!({"host": host, "type": rtype, "answer": ip, "ttl": 300});
    let r = match id {
        Some(id) => Req::json("PUT", format!("{base}/{id}"), rec),
        None => Req::json("POST", base.clone(), rec),
    };
    let (st, body) = http.send(r.basic(&e.username, &e.password))?;
    ok2xx(st, &body, "Name.com")?;
    Ok("updated".into())
}


// ---------------------------------------------------------------- RFC 2136

pub const TSIG_ALGORITHMS: &[&str] = &["hmac-md5", "hmac-sha1", "hmac-sha224", "hmac-sha256", "hmac-sha384", "hmac-sha512"];

/// The decoded key secret (base64, as in a BIND key file).
pub fn tsig_secret(s: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    let t: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    base64::engine::general_purpose::STANDARD.decode(t).ok().filter(|k| !k.is_empty())
}

/// "ns.example.com", "192.0.2.1", "ns:5353", "[2001:db8::1]:5353" → (host, port).
pub fn server_addr(s: &str) -> Option<(String, u16)> {
    let s = s.trim();
    if s.is_empty() || s.contains(char::is_whitespace) {
        return None;
    }
    if let Ok(a) = s.parse::<std::net::SocketAddr>() {
        return Some((a.ip().to_string(), a.port()));
    }
    if s.parse::<std::net::IpAddr>().is_ok() {
        return Some((s.to_string(), 53));
    }
    let (h, port) = match s.rsplit_once(':') {
        Some((h, p)) => (h, p.parse().ok()?),
        None => (s, 53),
    };
    crate::model::is_hostname_or_ip(h).then(|| (h.to_string(), port))
}

/// MD5 (RFC 1321), for HMAC-MD5: still the default TSIG algorithm of many setups.
fn md5(data: &[u8]) -> [u8; 16] {
    const S: [u32; 16] = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];
    let k: Vec<u32> = (0..64).map(|i| ((i as f64 + 1.0).sin().abs() * 4294967296.0) as u32).collect();
    let mut st: [u32; 4] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];
    let mut m = data.to_vec();
    m.push(0x80);
    while m.len() % 64 != 56 {
        m.push(0);
    }
    m.extend_from_slice(&((data.len() as u64).wrapping_mul(8)).to_le_bytes());
    for chunk in m.chunks(64) {
        let w: Vec<u32> = chunk.chunks(4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])).collect();
        let [mut a, mut b, mut c, mut d] = st;
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let f = f.wrapping_add(a).wrapping_add(k[i]).wrapping_add(w[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f.rotate_left(S[(i / 16) * 4 + i % 4]));
        }
        for (x, y) in st.iter_mut().zip([a, b, c, d]) {
            *x = x.wrapping_add(y);
        }
    }
    let mut out = [0u8; 16];
    for (i, x) in st.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&x.to_le_bytes());
    }
    out
}

fn hmac_md5(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut k = if key.len() > 64 { md5(key).to_vec() } else { key.to_vec() };
    k.resize(64, 0);
    let mut inner: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
    inner.extend_from_slice(msg);
    let mut outer: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
    outer.extend_from_slice(&md5(&inner));
    md5(&outer).to_vec()
}

/// The SHA-256 compression over `data` from the initial value `iv` (FIPS 180-4).
/// SHA-224 is the same with its own initial value, cut to 28 bytes; ring has no SHA-224.
fn sha256_family(iv: [u32; 8], data: &[u8]) -> [u32; 8] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
        0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
        0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
        0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h = iv;
    let mut m = data.to_vec();
    m.push(0x80);
    while m.len() % 64 != 56 {
        m.push(0);
    }
    m.extend_from_slice(&((data.len() as u64).wrapping_mul(8)).to_be_bytes());
    for chunk in m.chunks(64) {
        let mut w = [0u32; 64];
        for (i, b) in chunk.chunks(4).enumerate() {
            w[i] = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *x = x.wrapping_add(y);
        }
    }
    h
}

fn sha224(data: &[u8]) -> Vec<u8> {
    const IV: [u32; 8] = [0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939, 0xffc00b31, 0x68581511, 0x64f98fa7, 0xbefa4fa4];
    sha256_family(IV, data).iter().take(7).flat_map(|x| x.to_be_bytes()).collect()
}

fn hmac_sha224(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut k = if key.len() > 64 { sha224(key) } else { key.to_vec() };
    k.resize(64, 0);
    let mut inner: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
    inner.extend_from_slice(msg);
    let mut outer: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
    outer.extend_from_slice(&sha224(&inner));
    sha224(&outer)
}

fn tsig_mac(alg: &str, key: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
    use ring::hmac;
    let a = match alg {
        "hmac-md5" => return Ok(hmac_md5(key, msg)),
        "hmac-sha224" => return Ok(hmac_sha224(key, msg)),
        "hmac-sha1" => hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
        "hmac-sha256" => hmac::HMAC_SHA256,
        "hmac-sha384" => hmac::HMAC_SHA384,
        "hmac-sha512" => hmac::HMAC_SHA512,
        _ => bail!("unsupported key algorithm '{alg}'"),
    };
    Ok(hmac::sign(&hmac::Key::new(a, key), msg).as_ref().to_vec())
}

pub(crate) fn put_name(b: &mut Vec<u8>, name: &str) -> Result<()> {
    for l in name.trim_end_matches('.').split('.').filter(|l| !l.is_empty()) {
        if l.len() > 63 {
            bail!("the name {name} has a label longer than 63 characters");
        }
        b.push(l.len() as u8);
        b.extend_from_slice(l.as_bytes());
    }
    b.push(0);
    Ok(())
}

pub(crate) fn u16_at(m: &[u8], i: usize) -> Result<u16> {
    m.get(i..i + 2).map(|b| u16::from_be_bytes([b[0], b[1]])).ok_or_else(|| anyhow!("short DNS reply"))
}

/// A (possibly compressed) name at `pos`: (name, position after it).
pub(crate) fn read_name(m: &[u8], mut pos: usize) -> Result<(String, usize)> {
    let mut labels = vec![];
    let mut end = None;
    for _ in 0..128 {
        let len = *m.get(pos).ok_or_else(|| anyhow!("short DNS reply"))? as usize;
        if len & 0xc0 == 0xc0 {
            end.get_or_insert(pos + 2);
            pos = (u16_at(m, pos)? & 0x3fff) as usize;
        } else if len == 0 {
            return Ok((labels.join("."), end.unwrap_or(pos + 1)));
        } else {
            let l = m.get(pos + 1..pos + 1 + len).ok_or_else(|| anyhow!("short DNS reply"))?;
            labels.push(String::from_utf8_lossy(l).into_owned());
            pos += 1 + len;
        }
    }
    bail!("bad name in DNS reply")
}

/// Resource records of a reply: (owner, type, rdata start, rdata length), from the answer section on.
pub(crate) fn records(m: &[u8]) -> Result<Vec<(String, u16, usize, usize)>> {
    let qd = u16_at(m, 4)?;
    let total = u16_at(m, 6)? as usize + u16_at(m, 8)? as usize + u16_at(m, 10)? as usize;
    let mut pos = 12;
    for _ in 0..qd {
        pos = read_name(m, pos)?.1 + 4;
    }
    let mut out = vec![];
    for _ in 0..total {
        let (name, p) = read_name(m, pos)?;
        let rtype = u16_at(m, p)?;
        let len = u16_at(m, p + 8)? as usize;
        out.push((name, rtype, p + 10, len));
        pos = p + 10 + len;
    }
    Ok(out)
}

pub(crate) fn header(id: u16, flags: u16, counts: [u16; 4]) -> Vec<u8> {
    let mut b = vec![];
    b.extend(id.to_be_bytes());
    b.extend(flags.to_be_bytes());
    for c in counts {
        b.extend(c.to_be_bytes());
    }
    b
}

/// An UPDATE replacing the A or AAAA RRset of `name` with `ip`.
fn update_msg(id: u16, zone: &str, name: &str, rtype: &str, ip: &str, ttl: u32) -> Result<Vec<u8>> {
    let (code, rdata): (u16, Vec<u8>) = match rtype {
        "AAAA" => (28, ip.parse::<std::net::Ipv6Addr>()?.octets().to_vec()),
        _ => (1, ip.parse::<std::net::Ipv4Addr>()?.octets().to_vec()),
    };
    // Opcode 5 (UPDATE); one zone, two updates.
    let mut m = header(id, 5 << 11, [1, 0, 2, 0]);
    put_name(&mut m, zone)?;
    m.extend(6u16.to_be_bytes()); // SOA
    m.extend(1u16.to_be_bytes()); // IN
    // Delete the RRset: class ANY, TTL 0, no data.
    put_name(&mut m, name)?;
    m.extend(code.to_be_bytes());
    m.extend(255u16.to_be_bytes());
    m.extend(0u32.to_be_bytes());
    m.extend(0u16.to_be_bytes());
    // Add the new record.
    put_name(&mut m, name)?;
    m.extend(code.to_be_bytes());
    m.extend(1u16.to_be_bytes());
    m.extend(ttl.to_be_bytes());
    m.extend((rdata.len() as u16).to_be_bytes());
    m.extend(rdata);
    Ok(m)
}

fn tsig_alg_name(alg: &str) -> &str {
    if alg == "hmac-md5" { "hmac-md5.sig-alg.reg.int" } else { alg }
}

/// Append a TSIG record (RFC 8945) signing `m`; returns the MAC, which the
/// server's signature on its reply covers.
fn tsig_sign(m: &mut Vec<u8>, key_name: &str, alg: &str, key: &[u8], t: u64) -> Result<Vec<u8>> {
    tsig_sign_after(m, key_name, alg, key, t, &[])
}

/// Sign `m`, as the reply to a request with MAC `prior` (empty for a request).
fn tsig_sign_after(m: &mut Vec<u8>, key_name: &str, alg: &str, key: &[u8], t: u64, prior: &[u8]) -> Result<Vec<u8>> {
    let key_name = key_name.trim_end_matches('.').to_lowercase();
    let alg_name = tsig_alg_name(alg);
    let time = &t.to_be_bytes()[2..];
    let mut vars = vec![];
    if !prior.is_empty() {
        vars.extend((prior.len() as u16).to_be_bytes());
        vars.extend_from_slice(prior);
    }
    vars.extend_from_slice(m);
    put_name(&mut vars, &key_name)?;
    vars.extend(255u16.to_be_bytes()); // class ANY
    vars.extend(0u32.to_be_bytes()); // TTL
    put_name(&mut vars, alg_name)?;
    vars.extend_from_slice(time);
    vars.extend(300u16.to_be_bytes()); // fudge
    vars.extend(0u16.to_be_bytes()); // error
    vars.extend(0u16.to_be_bytes()); // other length
    let mac = tsig_mac(alg, key, &vars)?;
    let mut rd = vec![];
    put_name(&mut rd, alg_name)?;
    rd.extend_from_slice(time);
    rd.extend(300u16.to_be_bytes());
    rd.extend((mac.len() as u16).to_be_bytes());
    rd.extend(&mac);
    rd.extend_from_slice(&m[0..2]); // original ID
    rd.extend(0u16.to_be_bytes());
    rd.extend(0u16.to_be_bytes());
    put_name(m, &key_name)?;
    m.extend(250u16.to_be_bytes()); // TSIG
    m.extend(255u16.to_be_bytes());
    m.extend(0u32.to_be_bytes());
    m.extend((rd.len() as u16).to_be_bytes());
    m.extend(rd);
    let ar = u16_at(m, 10)? + 1;
    m[10..12].copy_from_slice(&ar.to_be_bytes());
    Ok(mac)
}

/// Check the server's TSIG signature on reply `r` to a request signed with
/// MAC `req_mac` (RFC 8945 section 5.3), so a forged "updated" is not believed.
fn tsig_verify(r: &[u8], req_mac: &[u8], key_name: &str, alg: &str, key: &[u8], now: u64) -> Result<()> {
    // The TSIG record must be the last one.
    let counts: usize = [6, 8, 10].iter().map(|i| u16_at(r, *i).map(|n| n as usize)).sum::<Result<usize>>()?;
    if u16_at(r, 10)? == 0 {
        bail!("the reply is not signed");
    }
    let mut pos = 12;
    for _ in 0..u16_at(r, 4)? {
        pos = read_name(r, pos)?.1 + 4;
    }
    let mut start = pos;
    for _ in 0..counts {
        start = pos;
        let (_, p) = read_name(r, pos)?;
        pos = p + 10 + u16_at(r, p + 8)? as usize;
    }
    let (owner, p) = read_name(r, start)?;
    if u16_at(r, p)? != 250 {
        bail!("the reply is not signed");
    }
    let key_name = key_name.trim_end_matches('.').to_lowercase();
    let (ralg, q) = read_name(r, p + 10)?;
    if owner.to_lowercase() != key_name || ralg.to_lowercase() != tsig_alg_name(alg) {
        bail!("the reply is signed with another key ({owner}, {ralg})");
    }
    let field = |a: usize, b: usize| r.get(a..b).ok_or_else(|| anyhow!("short TSIG record"));
    let time = field(q, q + 6)?;
    let fudge = u16_at(r, q + 6)? as u64;
    let mac_len = u16_at(r, q + 8)? as usize;
    let mac = field(q + 10, q + 10 + mac_len)?;
    let o = q + 10 + mac_len;
    let orig_id = field(o, o + 2)?;
    let error = u16_at(r, o + 2)?;
    let other = field(o + 4, o + 6 + u16_at(r, o + 4)? as usize)?;
    if error != 0 {
        bail!("the server reports TSIG error {error}");
    }
    let mut digest = (req_mac.len() as u16).to_be_bytes().to_vec();
    digest.extend_from_slice(req_mac);
    let mut msg = r[..start].to_vec();
    msg[0..2].copy_from_slice(orig_id);
    let ar = u16_at(&msg, 10)? - 1;
    msg[10..12].copy_from_slice(&ar.to_be_bytes());
    digest.extend(msg);
    put_name(&mut digest, &key_name)?;
    digest.extend(255u16.to_be_bytes());
    digest.extend(0u32.to_be_bytes());
    put_name(&mut digest, tsig_alg_name(alg))?;
    digest.extend_from_slice(time);
    digest.extend((fudge as u16).to_be_bytes());
    digest.extend(error.to_be_bytes());
    digest.extend_from_slice(other);
    let full = tsig_mac(alg, key, &digest)?;
    // A MAC may be truncated (RFC 8945 5.2.2.1), to no less than half and 10 bytes.
    if mac_len < full.len().div_ceil(2).max(10) || mac_len > full.len() || full[..mac_len] != *mac {
        bail!("the server's signature on its reply does not match (BADSIG); the reply may be forged");
    }
    let signed = time.iter().fold(0u64, |a, b| a << 8 | *b as u64);
    if signed.abs_diff(now) > fudge {
        bail!("the server's reply was signed at another time (BADTIME): check NTP");
    }
    Ok(())
}

/// The first global address of `family` on a device (private ones included), from `ip -j addr`.
fn any_addr(json_text: &str, v6: bool) -> Option<std::net::IpAddr> {
    let v: Value = serde_json::from_str(json_text).ok()?;
    v.as_array()?.iter().flat_map(|l| l["addr_info"].as_array().into_iter().flatten()).find_map(|a| {
        let ok = a["scope"] == "global" && a["deprecated"] != true && a["tentative"] != true && a["family"] == if v6 { "inet6" } else { "inet" };
        if ok { a["local"].as_str()?.parse().ok() } else { None }
    })
}

/// The address to send from, on `dev`, in the family of `to`.
pub(crate) fn source_for(dev: &str, to: &std::net::SocketAddr) -> Result<std::net::IpAddr> {
    let fam = if to.is_ipv6() { "-6" } else { "-4" };
    let o = std::process::Command::new("ip").args(["-j", fam, "addr", "show", "dev", dev]).output()?;
    any_addr(&String::from_utf8_lossy(&o.stdout), to.is_ipv6())
        .ok_or_else(|| anyhow!("{dev} has no {} address to send the update from", if to.is_ipv6() { "IPv6" } else { "IPv4" }))
}

/// Send a DNS message: UDP, then TCP when the reply is truncated or UDP gets none.
pub(crate) fn exchange(server: &(String, u16), msg: &[u8]) -> Result<Vec<u8>> {
    exchange_from(server, msg, "")
}

/// As `exchange`, sent from the address of device `source` ("" = chosen by the routing table).
fn exchange_from(server: &(String, u16), msg: &[u8], source: &str) -> Result<Vec<u8>> {
    use std::io::{Read, Write};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
    let addrs: Vec<_> = (server.0.as_str(), server.1).to_socket_addrs().map_err(|e| anyhow!("server {}: {e}", server.0))?.collect();
    let addr = *addrs.first().ok_or_else(|| anyhow!("server {} has no address", server.0))?;
    let from = match source {
        "" if addr.is_ipv6() => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        "" => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        dev => source_for(dev, &addr)?,
    };
    let timeout = Some(Duration::from_secs(5));
    let udp = (|| -> std::io::Result<Vec<u8>> {
        let sock = std::net::UdpSocket::bind(SocketAddr::new(from, 0))?;
        sock.set_read_timeout(timeout)?;
        sock.connect(addr)?;
        let mut buf = vec![0u8; 4096];
        for _ in 0..2 {
            sock.send(msg)?;
            match sock.recv(&mut buf) {
                Ok(n) if n >= 12 && buf[0..2] == msg[0..2] => return Ok(buf[..n].to_vec()),
                Ok(_) => continue,
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => continue,
                Err(e) => return Err(e),
            }
        }
        Err(std::io::ErrorKind::TimedOut.into())
    })();
    match udp {
        Ok(r) if r[2] & 0x02 == 0 => return Ok(r),
        _ => {}
    }
    let mut tcp: std::net::TcpStream = (|| -> std::io::Result<_> {
        let s = socket2::Socket::new(socket2::Domain::for_address(addr), socket2::Type::STREAM, None)?;
        s.bind(&SocketAddr::new(from, 0).into())?;
        s.connect_timeout(&addr.into(), Duration::from_secs(5))?;
        Ok(s.into())
    })()
    .map_err(|e| anyhow!("server {addr}: {e}"))?;
    tcp.set_read_timeout(timeout)?;
    let mut out = (msg.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(msg);
    tcp.write_all(&out)?;
    let mut len = [0u8; 2];
    tcp.read_exact(&mut len).map_err(|e| anyhow!("server {addr}: no reply ({e})"))?;
    let mut r = vec![0u8; u16::from_be_bytes(len) as usize];
    tcp.read_exact(&mut r)?;
    Ok(r)
}

/// The zone containing `name`, from the SOA the server returns.
fn find_zone(server: &(String, u16), name: &str) -> Result<String> {
    let id = (now() as u16) ^ 0x5a5a;
    let mut q = header(id, 0, [1, 0, 0, 0]);
    put_name(&mut q, name)?;
    q.extend(6u16.to_be_bytes());
    q.extend(1u16.to_be_bytes());
    let r = exchange(server, &q)?;
    for (owner, rtype, _, _) in records(&r)? {
        if rtype == 6 {
            return Ok(owner);
        }
    }
    bail!("the server returned no zone (SOA) for {name}; enter the zone")
}

/// Why the server refused an update: its response code, and the TSIG error if any.
fn rcode_msg(r: &[u8]) -> String {
    let rcode = r[3] & 0x0f;
    let tsig_err = records(r).ok().and_then(|rr| {
        let (_, _, start, _) = rr.into_iter().rev().find(|x| x.1 == 250)?;
        let (_, p) = read_name(r, start).ok()?;
        let mac_len = u16_at(r, p + 8).ok()? as usize;
        u16_at(r, p + 10 + mac_len + 2).ok()
    });
    match (rcode, tsig_err) {
        (_, Some(16)) => "the server rejected the signature (BADSIG): wrong key secret or algorithm".into(),
        (_, Some(17)) => "the server does not know this key (BADKEY): check the key name and algorithm".into(),
        (_, Some(18)) => "the clocks differ by more than 5 minutes (BADTIME): check NTP".into(),
        (5, _) => "the server refused the update (REFUSED): the key is not allowed to update this name".into(),
        (9, _) => "the server is not authoritative for the zone, or the key is not accepted (NOTAUTH)".into(),
        (10, _) => "the name is not in the zone (NOTZONE)".into(),
        (2, _) => "server failure (SERVFAIL)".into(),
        (c, _) => format!("the server returned response code {c}"),
    }
}

fn rfc2136(e: &Entry, rtype: &str, ip: &str, t: u64) -> Result<String> {
    let server = server_addr(&e.secret).ok_or_else(|| anyhow!("invalid server '{}'", e.secret))?;
    let key = tsig_secret(&e.password).ok_or_else(|| anyhow!("the key secret is not base64"))?;
    let alg = if e.algorithm.is_empty() { "hmac-sha256" } else { e.algorithm.as_str() };
    let name = e.host.trim_end_matches('.');
    let zone = match e.extra.trim().trim_end_matches('.') {
        "" => find_zone(&server, name)?,
        z => z.to_string(),
    };
    let id = (t as u16) ^ (std::process::id() as u16);
    let mut m = update_msg(id, &zone, name, rtype, ip, if e.ttl == 0 { 60 } else { e.ttl })?;
    let mac = tsig_sign(&mut m, &e.username, alg, &key, t)?;
    let r = exchange_from(&server, &m, &e.source)?;
    if r[3] & 0x0f == 0 {
        // Only a reply signed with the key is believed.
        tsig_verify(&r, &mac, &e.username, alg, &key, now()).map_err(|x| anyhow!("{}: {x}", server.0))?;
        Ok(format!("updated in zone {zone}"))
    } else {
        bail!("{}: {}", server.0, rcode_msg(&r))
    }
}

/// Add (or delete) one TXT record by RFC 2136 with a TSIG key, as for an ACME DNS-01 challenge.
/// `server` "host[:port]", `zone` "" = found from the server's SOA.
#[allow(clippy::too_many_arguments)]
pub fn rfc2136_txt(server: &str, key_name: &str, alg: &str, secret: &str, zone: &str, name: &str, value: &str, add: bool) -> Result<()> {
    let server = server_addr(server).ok_or_else(|| anyhow!("invalid server '{server}'"))?;
    let key = tsig_secret(secret).ok_or_else(|| anyhow!("the key secret is not base64"))?;
    let alg = if alg.is_empty() { "hmac-sha256" } else { alg };
    let name = name.trim_end_matches('.');
    let zone = match zone.trim().trim_end_matches('.') {
        "" => find_zone(&server, name)?,
        z => z.to_string(),
    };
    let t = now();
    let id = (t as u16) ^ (std::process::id() as u16) ^ 0x7a7a;
    let mut m = header(id, 5 << 11, [1, 0, 1, 0]);
    put_name(&mut m, &zone)?;
    m.extend(6u16.to_be_bytes());
    m.extend(1u16.to_be_bytes());
    put_name(&mut m, name)?;
    m.extend(16u16.to_be_bytes()); // TXT
    // Add: class IN with a TTL; delete one record: class NONE, TTL 0 (RFC 2136 2.5.4).
    m.extend(if add { 1u16 } else { 254u16 }.to_be_bytes());
    m.extend(if add { 60u32 } else { 0 }.to_be_bytes());
    anyhow::ensure!(value.len() < 256, "TXT value too long");
    m.extend(((value.len() + 1) as u16).to_be_bytes());
    m.push(value.len() as u8);
    m.extend_from_slice(value.as_bytes());
    let mac = tsig_sign(&mut m, key_name, alg, &key, t)?;
    let r = exchange(&server, &m)?;
    if r[3] & 0x0f != 0 {
        bail!("{}: {}", server.0, rcode_msg(&r));
    }
    tsig_verify(&r, &mac, key_name, alg, &key, now()).map_err(|x| anyhow!("{}: {x}", server.0))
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
        let forced = Path::new(FORCE).symlink_metadata().is_ok();
        if forced {
            eprintln!("Dynamic DNS: update requested.");
            web_cache.clear();
        }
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
            // Update now: every record, except one tried in the last 30 seconds.
            let force_now = forced && t.saturating_sub(s.last_try) >= 30;
            if !force_now && (!due || t < next_try[i]) {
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
        if forced {
            let _ = std::fs::remove_file(FORCE);
        }
        if once {
            let failed = st.iter().filter(|s| !s.error.is_empty()).count();
            if failed > 0 {
                bail!("{failed} record(s) not updated");
            }
            return Ok(());
        }
        for _ in 0..CHECK_SECS {
            if Path::new(FORCE).symlink_metadata().is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_secs(1));
        }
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
        fn www_auth(&self, url: String) -> Result<String> {
            self.seen.borrow_mut().push(format!("AUTH {url}"));
            Ok(self.replies.borrow_mut().pop().expect("unexpected request").1)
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
    fn aws_signature() {
        // AWS Signature Version 4 test suite, get-vanilla.
        let a = sigv4("GET", "/", "", &[("host", "example.amazonaws.com"), ("x-amz-date", "20150830T123600Z")], "", "AKIDEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "us-east-1", "service");
        assert_eq!(a, "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31");
        assert_eq!(amz_date(1440938160), "20150830T123600Z");
        assert_eq!(amz_date(951782400), "20000229T000000Z");
        let f = Fake::new(&[(200, "<ChangeResourceRecordSetsResponse><ChangeInfo><Status>PENDING</Status></ChangeInfo></ChangeResourceRecordSetsResponse>")]);
        let mut r = e("route53", "home", "example.com");
        r.secret = "/hostedzone/Z0123ABC".into();
        assert_eq!(update(&f, &r, "203.0.113.5").unwrap(), "change PENDING");
        let s = &f.seen()[0];
        assert!(s.starts_with("POST https://route53.amazonaws.com/2013-04-01/hostedzone/Z0123ABC/rrset/ "), "{s}");
        assert!(s.contains("Authorization=AWS4-HMAC-SHA256 Credential=u/") && s.contains("SignedHeaders=content-type;host;x-amz-date"));
        assert!(s.contains("<Name>home.example.com</Name><Type>A</Type>") && s.contains("<Value>203.0.113.5</Value>"));
        let f = Fake::new(&[(403, "<ErrorResponse><Error><Code>SignatureDoesNotMatch</Code><Message>The signature does not match</Message></Error></ErrorResponse>")]);
        assert_eq!(update(&f, &r, "203.0.113.5").unwrap_err().to_string(), "Route 53: HTTP 403 The signature does not match");
    }

    #[test]
    fn azure_finds_tenant() {
        let f = Fake::new(&[
            (401, r#"Bearer authorization_uri="https://login.windows.net/tenant-1", error="invalid_token""#),
            (200, r#"{"access_token":"tok"}"#),
            (201, "{}"),
        ]);
        let mut a = e("azure", "home", "example.com");
        a.secret = "/subscriptions/sub-9/resourceGroups/rg/providers/Microsoft.Network/dnszones/example.com".into();
        a.record = "AAAA".into();
        update(&f, &a, "2001:db8::5").unwrap();
        let s = f.seen();
        assert_eq!(s[0], "AUTH https://management.azure.com/subscriptions/sub-9?api-version=2022-12-01");
        assert!(s[1].starts_with("POST https://login.microsoftonline.com/tenant-1/oauth2/v2.0/token [] grant_type=client_credentials&client_id=u&client_secret=p%20w&scope="));
        assert_eq!(s[2], r#"PUT https://management.azure.com/subscriptions/sub-9/resourceGroups/rg/providers/Microsoft.Network/dnszones/example.com/AAAA/home?api-version=2018-05-01 [Authorization=Bearer tok] {"properties":{"AAAARecords":[{"ipv6Address":"2001:db8::5"}],"TTL":60}}"#);
        let f = Fake::new(&[(400, r#"{"error":"invalid_client","error_description":"AADSTS7000215: Invalid client secret provided.\r\nTrace ID: x"}"#)]);
        a.extra = "tenant-2".into();
        let err = update(&f, &a, "2001:db8::5").unwrap_err().to_string();
        assert_eq!(err, "Azure sign-in: HTTP 400 AADSTS7000215: Invalid client secret provided.");
    }

    #[test]
    fn more_rest_apis() {
        let f = Fake::new(&[(200, r#"{"data":[]}"#), (201, "{}")]);
        update(&f, &e("dnsimple", "@", "example.com"), "203.0.113.5").unwrap();
        assert_eq!(f.seen()[0], "GET https://api.dnsimple.com/v2/u/zones/example.com/records?name=&type=A [Authorization=Bearer p w] ");
        assert!(f.seen()[1].ends_with(r#"{"content":"203.0.113.5","name":"","ttl":300,"type":"A"}"#));
        let f = Fake::new(&[(200, r#"{"7":{"id":"7","host":"home","type":"A","record":"1.1.1.1"}}"#), (200, r#"{"status":"Success","statusDescription":"The record was modified successfully."}"#)]);
        let mut c = e("cloudns", "home", "example.com");
        c.username = "sub-42".into();
        assert_eq!(update(&f, &c, "203.0.113.5").unwrap(), "The record was modified successfully.");
        assert_eq!(f.seen()[1], "GET https://api.cloudns.net/dns/mod-record.json?sub-auth-id=42&auth-password=p%20w&domain-name=example.com&record-id=7&host=home&record=203.0.113.5&ttl=60 [] ");
        let err = update(&Fake::new(&[(200, r#"{"status":"Failed","statusDescription":"Invalid authentication, incorrect auth-id or auth-password."}"#)]), &c, "1.2.3.4").unwrap_err();
        assert_eq!(err.to_string(), "ClouDNS: Invalid authentication, incorrect auth-id or auth-password.");
        let f = Fake::new(&[(200, r#"{"records":[{"id":3,"host":"home","type":"A"}]}"#), (200, "{}")]);
        update(&f, &e("namecom", "home", "example.com"), "203.0.113.5").unwrap();
        assert!(f.seen()[1].starts_with("PUT https://api.name.com/v4/domains/example.com/records/3 [Authorization=Basic"));
        let f = Fake::new(&[(200, r#"{"message":"1 record updated"}"#)]);
        assert_eq!(update(&f, &e("mythic", "@", "example.com"), "203.0.113.5").unwrap(), "1 record updated");
        assert!(f.seen()[0].starts_with("PUT https://api.mythic-beasts.com/dns/v2/zones/example.com/records/%40/A "));
    }

    #[test]
    fn more_update_urls() {
        let f = Fake::new(&[(200, r#"{"code":0,"message":"Success"}"#)]);
        update(&f, &e("dnsexit", "h.example.com", ""), "203.0.113.5").unwrap();
        assert_eq!(f.seen()[0], "GET https://api.dnsexit.com/dns/ud/?apikey=p%20w&host=h.example.com&ip=203.0.113.5 [] ");
        assert!(update(&Fake::new(&[(200, r#"{"code":2,"message":"Invalid API Key"}"#)]), &e("dnsexit", "h.example.com", ""), "1.2.3.4").is_err());
        let mut m = e("dnsmadeeasy", "h.example.com", "");
        m.extra = "12345".into();
        let f = Fake::new(&[(200, "success")]);
        update(&f, &m, "203.0.113.5").unwrap();
        assert!(f.seen()[0].contains("&id=12345&ip=203.0.113.5"));
        assert!(update(&Fake::new(&[(200, "error-auth")]), &m, "1.2.3.4").is_err());
        let f = Fake::new(&[(200, r#"<SUCCESS CODE="200" TEXT="Update succeeded." ZONE="example.com" IP="203.0.113.5">"#)]);
        assert_eq!(update(&f, &e("zoneedit", "h.example.com", ""), "203.0.113.5").unwrap(), "Update succeeded.");
        let err = update(&Fake::new(&[(200, r#"<ERROR CODE="708" TEXT="Failed Login: u" ZONE="example.com">"#)]), &e("zoneedit", "h.example.com", ""), "1.2.3.4").unwrap_err();
        assert_eq!(err.to_string(), "ZoneEdit: Failed Login: u");
        let mut g = e("glesys", "h.example.com", "");
        g.extra = "991".into();
        let f = Fake::new(&[(200, "{}")]);
        update(&f, &g, "203.0.113.5").unwrap();
        assert!(f.seen()[0].ends_with(r#"{"data":"203.0.113.5","recordid":991}"#));
        let f = Fake::new(&[(200, r#"{"status":200,"message":"record updated"}"#)]);
        update(&f, &e("njalla", "h.example.com", ""), "203.0.113.5").unwrap();
        assert_eq!(f.seen()[0], "GET https://njal.la/update/?h=h.example.com&k=p%20w&a=203.0.113.5 [] ");
        let f = Fake::new(&[(200, "good 203.0.113.5")]);
        update(&f, &e("loopia", "h.example.se", ""), "203.0.113.5").unwrap();
        assert!(f.seen()[0].starts_with("GET https://dyndns.loopia.se/?hostname=h.example.se&myip="));
    }

    #[test]
    fn rfc2136_message() {
        // RFC 1321 and RFC 2104 test values.
        assert_eq!(hex(&md5(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(hex(&md5(b"12345678901234567890123456789012345678901234567890123456789012345678901234567890")), "57edf4a22be3c955ac49da2e2107b67a");
        assert_eq!(hex(&hmac_md5(&[0x0b; 16], b"Hi There")), "9294727a3638bb1c13f48ef8158bfc9d");
        assert_eq!(server_addr("ns1.example.com"), Some(("ns1.example.com".into(), 53)));
        assert_eq!(server_addr("192.0.2.1:5353"), Some(("192.0.2.1".into(), 5353)));
        assert_eq!(server_addr("[2001:db8::1]:5353"), Some(("2001:db8::1".into(), 5353)));
        assert_eq!(server_addr("2001:db8::1"), Some(("2001:db8::1".into(), 53)));
        assert_eq!(server_addr("bad host"), None);
        let mut m = update_msg(0x1234, "example.com", "home.example.com", "A", "203.0.113.5", 60).unwrap();
        assert_eq!(&m[..12], &[0x12, 0x34, 0x28, 0, 0, 1, 0, 0, 0, 2, 0, 0]);
        tsig_sign(&mut m, "Key1.", "hmac-sha256", b"secret", 1_700_000_000).unwrap();
        let rr = records(&m).unwrap();
        let kinds: Vec<_> = rr.iter().map(|r| (r.0.as_str(), r.1)).collect();
        assert_eq!(kinds, [("home.example.com", 1), ("home.example.com", 1), ("key1", 250)]);
        assert_eq!(&m[rr[1].2..rr[1].2 + 4], &[203, 0, 113, 5]);
        // The MAC covers the message without the TSIG record, plus the TSIG variables.
        let (_, p) = read_name(&m, rr[2].2).unwrap();
        assert_eq!(u16_at(&m, p + 8).unwrap(), 32);
        assert_eq!(read_name(&m, rr[2].2).unwrap().0, "hmac-sha256");
        assert!(update_msg(1, "example.com", "h.example.com", "AAAA", "203.0.113.5", 60).is_err());
    }

    #[test]
    fn sha224_and_reply_signature() {
        // FIPS 180-4 and RFC 4231 test values; the SHA-256 core against ring's.
        assert_eq!(hex(&sha224(b"abc")), "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7");
        assert_eq!(hex(&hmac_sha224(&[0x0b; 20], b"Hi There")), "896fb1128abbdf196832107cd49df33f47b4b1169912ba4f53684b22");
        assert_eq!(hex(&hmac_sha224(&[0xaa; 131], b"Test Using Larger Than Block-Size Key - Hash Key First")), "95e9a0db962095adaebe9b2d6f0dbce2d499f112f2d2b7273fa6870e");
        const IV256: [u32; 8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
        for n in [0usize, 55, 56, 64, 1000] {
            let d: Vec<u8> = (0..n).map(|i| i as u8).collect();
            let mine: Vec<u8> = sha256_family(IV256, &d).iter().flat_map(|x| x.to_be_bytes()).collect();
            assert_eq!(mine, ring::digest::digest(&ring::digest::SHA256, &d).as_ref());
        }

        let t = 1_700_000_000;
        for alg in TSIG_ALGORITHMS {
            let mut m = update_msg(0x4321, "example.com", "home.example.com", "A", "203.0.113.5", 60).unwrap();
            let mac = tsig_sign(&mut m, "key1", alg, b"secret", t).unwrap();
            // The server's reply: the zone section, signed after the request's MAC.
            let mut r = header(0x4321, 0xa800, [1, 0, 0, 0]);
            put_name(&mut r, "example.com").unwrap();
            r.extend([0, 6, 0, 1]);
            tsig_sign_after(&mut r, "key1", alg, b"secret", t + 1, &mac).unwrap();
            assert!(tsig_verify(&r, &mac, "Key1.", alg, b"secret", t + 2).is_ok(), "{alg}");
            assert!(tsig_verify(&r, &mac, "key1", alg, b"other", t).is_err());
            assert!(tsig_verify(&r, &[0; 32], "key1", alg, b"secret", t).is_err(), "another request's reply");
            assert!(tsig_verify(&r, &mac, "key1", alg, b"secret", t + 1000).unwrap_err().to_string().contains("BADTIME"));
            let mut bad = r.clone();
            bad[3] ^= 0x05; // rcode
            assert!(tsig_verify(&bad, &mac, "key1", alg, b"secret", t).unwrap_err().to_string().contains("BADSIG"));
            let mut u = header(0x4321, 0xa800, [1, 0, 0, 0]);
            put_name(&mut u, "example.com").unwrap();
            u.extend([0, 6, 0, 1]);
            assert!(tsig_verify(&u, &mac, "key1", alg, b"secret", t).unwrap_err().to_string().contains("not signed"));
        }
        let ip = r#"[{"addr_info":[{"family":"inet6","local":"fe80::1","scope":"link"},{"family":"inet6","local":"fd00::5","scope":"global"}]}]"#;
        assert_eq!(any_addr(ip, true), Some("fd00::5".parse().unwrap()));
        assert_eq!(any_addr(ip, false), None);
    }

    #[test]
    fn custom_url() {
        let f = Fake::new(&[(200, "Updated ok")]);
        let mut c = e("custom", "home", "example.com");
        c.username.clear();
        c.secret = "https://x.example/up?h=%HOST%.%DOMAIN%&ip=%IP%&k=%PASS%".into();
        c.extra = "ok".into();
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
