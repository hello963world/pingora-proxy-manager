//! Panel stealth + bot protection (Wave L).
//!
//! Three mechanisms, all opt-in via the settings document:
//!
//! 1. **Secret panel path** (`panel_secret_path`): when set, the
//!    admin SPA and API exist only under `/<secret>/...` — on the
//!    direct :81 listener and through the panel domain alike. The
//!    prefix is stripped in the admin middleware (api.rs) before
//!    routing; everything outside it is a plain 404. On the
//!    panel-managed host the data plane instead answers outside
//!    paths with a 302 to `decoy_redirect_url` (default Google), so
//!    the panel domain root looks like nothing at all. Changing the
//!    secret goes through `PUT /api/settings`, which is already
//!    step-up gated for TOTP users. Recovery: the
//!    `PPM_PANEL_SECRET_PATH` environment variable, when present
//!    (even empty = forced off), overrides the stored setting, and
//!    the active path is logged at boot.
//!
//! 2. **Bot gate** (`bot_protection_enabled`, default off): on the
//!    panel-managed host always, and on proxy hosts with
//!    `bot_protection = true`, visitors from datacenter/hosting IPs
//!    must solve a challenge — SHA-256 proof-of-work (18 bits
//!    standard, 22 hard) plus, on hard, a server-issued arithmetic
//!    puzzle rendered as distorted SVG text. Passing sets an
//!    HMAC-signed, IP-bound `ppm_bot_pass` cookie for 24h.
//!    Datacenter detection uses DB-IP's free ASN-lite MMDB
//!    (auto-downloaded like geoip.rs, only while protection is on)
//!    classified by a known-hosting ASN set plus organization-name
//!    keywords — a heuristic, not ground truth: a small hoster
//!    whose org name carries no keyword and whose ASN is unlisted
//!    will read as residential. Obvious bot user-agents (headless
//!    browsers, scrapers, CLI HTTP clients) and missing UAs are
//!    challenged at standard difficulty even from residential IPs.
//!    Non-navigation requests (API/XHR) without a pass cookie get a
//!    403 JSON instead of the HTML challenge.
//!
//! 3. **Exemptions**: the configurable `ip_whitelist` (empty by
//!    default; a stored value is kept as-is) plus the DDoS
//!    whitelist, a valid pass cookie,
//!    and verified good bots — Googlebot/Bingbot by official IP
//!    ranges AND matching UA, Cloudflare by official ranges AND a
//!    Cloudflare-identifying UA (health checks). Ranges are fetched
//!    from the official sources, cached in `<data>/bot-ranges.json`,
//!    refreshed daily while protection is on. Amazon publishes no
//!    bot range list, so Amazon ASNs classify as datacenter like
//!    any other hoster; such an IP must be whitelisted explicitly
//!    in `ip_whitelist` to be exempt. When the peer is a Cloudflare
//!    edge IP and
//!    `CF-Connecting-IP` is present, that header is the effective
//!    client IP for the gate (the peer being inside Cloudflare's
//!    published ranges is what makes the header trustworthy), so a
//!    Cloudflare-proxied panel still recognizes a whitelisted
//!    visitor and binds cookies to the real visitor. Likewise
//!    `X-Forwarded-For` is trusted only from a loopback peer, the
//!    same rule as the login limiter (api.rs `client_ip`).
//!
//! Challenge endpoints live at `/__ppm_challenge/verify` on
//! protected proxy hosts and `/<secret>/__ppm_challenge/verify` on
//! the panel host when a secret path is set; the data plane
//! intercepts them before upstream routing (proxy.rs). ACME
//! HTTP-01 paths are never gated or decoyed (handled before this
//! module is consulted).
//!
//! Resource discipline mirrors ddos.rs/geoip.rs: bounded in-memory
//! state, settings re-read from SQLite behind a 5s gate, downloads
//! on one-shot threads from the existing 5s poller cadence, no new
//! always-on task. Everything fails open on missing data (no ASN
//! database = no datacenter verdicts) except the secret path,
//! which fails closed by design.

use base64::Engine;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::io::Read;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock, RwLock};

use crate::crypto::Crypto;
use crate::validate;

pub const OWNER_IP: &str = crate::ddos::OWNER_IP;
pub const SECRET_PATH_ENV: &str = "PPM_PANEL_SECRET_PATH";
pub const CHALLENGE_VERIFY_PATH: &str = "/__ppm_challenge/verify";
pub const BOT_COOKIE: &str = "ppm_bot_pass";
const ASN_DB_FILENAME: &str = "dbip-asn.mmdb";
const RANGES_FILENAME: &str = "bot-ranges.json";
const DEFAULT_DECOY: &str = "https://www.google.com";
const STANDARD_BITS: u32 = 18;
const HARD_BITS: u32 = 22;
const CHALLENGE_TTL_SECS: i64 = 600;
const PASS_TTL_SECS: i64 = 24 * 3600;
const EVENTS_CAP: usize = 2000;
const CONFIG_REFRESH_GATE_SECS: u64 = 5;
const MAX_ASN_DB_BYTES: u64 = 64 * 1024 * 1024;
const ASN_MAX_AGE_SECS: i64 = 32 * 24 * 3600;
const RANGES_MAX_AGE_SECS: i64 = 24 * 3600;
/// Verify-endpoint abuse limit: this many failures inside the
/// window locks the IP out of verifying for the lock duration
/// (and writes one audit row).
const VERIFY_MAX_FAILURES: u32 = 10;
const VERIFY_WINDOW_SECS: i64 = 600;
const VERIFY_LOCK_SECS: i64 = 600;

const GOOGLEBOT_RANGES_URL: &str =
    "https://developers.google.com/search/apis/ipranges/googlebot.json";
const BINGBOT_RANGES_URL: &str = "https://www.bing.com/toolbox/bingbot.json";
const CLOUDFLARE_IPS_V4_URL: &str = "https://www.cloudflare.com/ips-v4";
const CLOUDFLARE_IPS_V6_URL: &str = "https://www.cloudflare.com/ips-v6";

// ---------- configuration ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Difficulty {
    Standard,
    Hard,
}

impl Difficulty {
    pub fn as_str(&self) -> &'static str {
        match self {
            Difficulty::Standard => "standard",
            Difficulty::Hard => "hard",
        }
    }
    fn bits(&self) -> u32 {
        match self {
            Difficulty::Standard => STANDARD_BITS,
            Difficulty::Hard => HARD_BITS,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct StealthConfig {
    /// "" = secret path off.
    pub secret_path: String,
    pub decoy_redirect_url: String,
    pub bot_enabled: bool,
    pub difficulty: Difficulty,
    pub ip_whitelist: Vec<String>,
}

impl Default for StealthConfig {
    fn default() -> Self {
        StealthConfig {
            secret_path: String::new(),
            decoy_redirect_url: DEFAULT_DECOY.to_string(),
            bot_enabled: false,
            difficulty: Difficulty::Hard,
            // Fresh installs start with an empty whitelist; a
            // stored `ip_whitelist` value replaces this in
            // `from_settings` and is never wiped by the default.
            ip_whitelist: Vec::new(),
        }
    }
}

/// A secret path segment: 8–64 chars of `[a-z0-9-]`, not starting
/// or ending with a hyphen. Empty means "off" and is valid.
pub fn validate_secret_path(raw: &str) -> Result<(), String> {
    let s = raw.trim();
    if s.is_empty() {
        return Ok(());
    }
    if !(8..=64).contains(&s.len())
        || !s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        || s.starts_with('-')
        || s.ends_with('-')
    {
        return Err(
            "panel_secret_path must be 8-64 characters of a-z, 0-9 and hyphens \
             (not starting or ending with a hyphen), or empty to disable"
                .into(),
        );
    }
    Ok(())
}

fn validate_decoy_url(raw: &str) -> Result<(), String> {
    let s = raw.trim();
    let rest = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
        .ok_or("decoy_redirect_url must be an http(s) URL")?;
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    if host.is_empty() || host.contains('@') || s.chars().any(|c| c.is_whitespace() || c == '"') {
        return Err("decoy_redirect_url must be an http(s) URL with a host and no credentials".into());
    }
    Ok(())
}

fn validate_whitelist_entry(entry: &str) -> Result<(), String> {
    let s = entry.trim();
    if s.eq_ignore_ascii_case("all") {
        return Err("ip_whitelist: \"all\" is not allowed".into());
    }
    validate::ip_or_cidr(s).map_err(|e| format!("ip_whitelist: {e}"))
}

impl StealthConfig {
    pub fn from_settings(doc: &Value) -> StealthConfig {
        let mut cfg = StealthConfig::default();
        if let Some(s) = doc.get("panel_secret_path").and_then(|v| v.as_str()) {
            let s = s.trim().to_string();
            if validate_secret_path(&s).is_ok() {
                cfg.secret_path = s;
            }
        }
        if let Some(s) = doc.get("decoy_redirect_url").and_then(|v| v.as_str()) {
            let s = s.trim().to_string();
            if validate_decoy_url(&s).is_ok() {
                cfg.decoy_redirect_url = s;
            }
        }
        if let Some(b) = doc.get("bot_protection_enabled").and_then(|v| v.as_bool()) {
            cfg.bot_enabled = b;
        }
        match doc.get("bot_challenge_difficulty").and_then(|v| v.as_str()) {
            Some("standard") => cfg.difficulty = Difficulty::Standard,
            Some("hard") => cfg.difficulty = Difficulty::Hard,
            _ => {}
        }
        if let Some(list) = doc.get("ip_whitelist") {
            cfg.ip_whitelist = list
                .as_array()
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|i| i.as_str())
                        .map(|s| s.trim().to_string())
                        .filter(|s| validate_whitelist_entry(s).is_ok())
                        .collect()
                })
                .unwrap_or_default();
        }
        cfg
    }

    pub fn is_whitelisted(&self, ip: IpAddr) -> bool {
        self.ip_whitelist
            .iter()
            .any(|rule| validate::ip_matches(rule, ip))
    }
}

/// Settings-PUT normalization for the Wave L keys, mirroring the
/// ddos merge semantics: omitted keeps the stored value, explicit
/// null resets to the default, explicit values are validated and
/// rejected with 400 when malformed instead of stored.
pub fn normalize_settings_keys(
    obj: &mut serde_json::Map<String, Value>,
    existing_doc: &Value,
) -> Result<(), String> {
    // panel_secret_path: string, validated; "" disables.
    match obj.get("panel_secret_path").cloned() {
        None => {
            if let Some(v) = existing_doc.get("panel_secret_path") {
                obj.insert("panel_secret_path".into(), v.clone());
            }
        }
        Some(Value::Null) => {
            obj.remove("panel_secret_path");
        }
        Some(Value::String(s)) => {
            validate_secret_path(&s)?;
            obj.insert("panel_secret_path".into(), json!(s.trim()));
        }
        Some(_) => return Err("panel_secret_path must be a string".into()),
    }
    match obj.get("decoy_redirect_url").cloned() {
        None => {
            if let Some(v) = existing_doc.get("decoy_redirect_url") {
                obj.insert("decoy_redirect_url".into(), v.clone());
            }
        }
        Some(Value::Null) => {
            obj.remove("decoy_redirect_url");
        }
        Some(Value::String(s)) => {
            validate_decoy_url(&s)?;
            obj.insert("decoy_redirect_url".into(), json!(s.trim()));
        }
        Some(_) => return Err("decoy_redirect_url must be a string".into()),
    }
    match obj.get("bot_protection_enabled").cloned() {
        None => {
            if let Some(v) = existing_doc
                .get("bot_protection_enabled")
                .and_then(|v| v.as_bool())
            {
                obj.insert("bot_protection_enabled".into(), json!(v));
            }
        }
        Some(Value::Null) => {
            obj.remove("bot_protection_enabled");
        }
        Some(Value::Bool(_)) => {}
        Some(_) => return Err("bot_protection_enabled must be a boolean".into()),
    }
    match obj.get("bot_challenge_difficulty").cloned() {
        None => {
            if let Some(v) = existing_doc.get("bot_challenge_difficulty") {
                obj.insert("bot_challenge_difficulty".into(), v.clone());
            }
        }
        Some(Value::Null) => {
            obj.remove("bot_challenge_difficulty");
        }
        Some(Value::String(s)) if s == "standard" || s == "hard" => {}
        Some(_) => {
            return Err("bot_challenge_difficulty must be \"standard\" or \"hard\"".into())
        }
    }
    match obj.get("ip_whitelist").cloned() {
        None => {
            if let Some(list) = existing_doc.get("ip_whitelist") {
                obj.insert("ip_whitelist".into(), list.clone());
            }
        }
        Some(Value::Null) => {
            obj.remove("ip_whitelist");
        }
        Some(Value::Array(items)) => {
            if items.len() > 256 {
                return Err("ip_whitelist: at most 256 entries".into());
            }
            let mut cleaned = Vec::with_capacity(items.len());
            for item in &items {
                let Some(s) = item.as_str() else {
                    return Err("ip_whitelist: entries must be strings".into());
                };
                validate_whitelist_entry(s)?;
                cleaned.push(json!(s.trim()));
            }
            obj.insert("ip_whitelist".into(), json!(cleaned));
        }
        Some(_) => return Err("ip_whitelist must be an array of IPs/CIDRs".into()),
    }
    Ok(())
}

/// Strip the secret prefix from `path`. `None` = outside the secret
/// path (404/decoy territory); `Some("/")` for the bare prefix;
/// `Some(rest)` otherwise. A path that merely starts with the same
/// characters (`/<secret>xyz`) is outside.
pub fn strip_secret_prefix(path: &str, secret: &str) -> Option<String> {
    if secret.is_empty() {
        return Some(path.to_string());
    }
    let prefix = format!("/{secret}");
    if path == prefix {
        return Some("/".to_string());
    }
    path.strip_prefix(&format!("{prefix}/"))
        .map(|rest| format!("/{rest}"))
}

/// Whether `path` is the challenge-verify endpoint for this host:
/// plain form on protected proxy hosts, secret-prefixed form on the
/// panel host when a secret path is set (the plain form on the
/// panel host then falls to the decoy like everything else).
pub fn is_verify_path(path: &str, secret: &str, panel_managed: bool) -> bool {
    if panel_managed && !secret.is_empty() {
        path == format!("/{secret}{CHALLENGE_VERIFY_PATH}")
    } else {
        path == CHALLENGE_VERIFY_PATH
    }
}

fn verify_url(secret: &str, panel_managed: bool) -> String {
    if panel_managed && !secret.is_empty() {
        format!("/{secret}{CHALLENGE_VERIFY_PATH}")
    } else {
        CHALLENGE_VERIFY_PATH.to_string()
    }
}

// ---------- datacenter classification ----------

/// ASNs of well-known hosting/cloud/CDN operators. Not exhaustive —
/// the org-name keywords below catch the long tail, and an unlisted
/// hoster with a neutral name reads as residential (documented
/// heuristic limit).
const HOSTING_ASNS: &[u32] = &[
    16509, 14618, // Amazon
    15169, 396982, // Google
    8075, 8069, 8068, // Microsoft
    13335, // Cloudflare
    20940, 16625, 12222, // Akamai
    54113, // Fastly
    14061, // DigitalOcean
    63949, // Linode
    20473, // Vultr / Choopa
    24940, // Hetzner
    16276, // OVH
    31898, // Oracle Cloud
    45102, 37963, // Alibaba
    45090, 132203, // Tencent
    51167, // Contabo
    12876, // Scaleway
    202053, // UpCloud
    47583, // Hostinger
    26496, // GoDaddy
    9009, // M247
    60781, 28753, // LeaseWeb
    40676, // Psychz
    8100, // QuadraNet
    30058, // FDCservers
    53667, // BuyVM / PONYNET
    36352, // RackNerd
    23470, // Kamatera
    8560, // IONOS
    22612, // Namecheap
    46606, // Unified Layer (Bluehost/HostGator)
    19531, // GoDaddy / Host Europe
    212238, // Datacamp / CDN77
    60068, // CDN77
    200019, // AlexHost
];

const HOSTING_KEYWORDS: &[&str] = &[
    "hosting",
    "datacenter",
    "data center",
    "data-center",
    "cloud",
    "vps",
    "dedicated server",
    "colocation",
    "webhost",
    "web host",
    "server hosting",
    "hosting services",
    "cloud services",
    "cloud computing",
];

/// Classify an ASN record as datacenter/hosting. Pure function so
/// the heuristic is unit-testable with fixtures.
pub fn is_datacenter(asn: Option<u32>, org: Option<&str>) -> bool {
    if let Some(asn) = asn {
        if HOSTING_ASNS.contains(&asn) {
            return true;
        }
    }
    if let Some(org) = org {
        let lower = org.to_ascii_lowercase();
        if HOSTING_KEYWORDS.iter().any(|k| lower.contains(k)) {
            return true;
        }
    }
    false
}

/// User-agent fragments that identify automation outright. These
/// get a standard challenge even from residential IPs. Legitimate
/// crawlers are exempted earlier by the good-bot check.
const BOT_UA_FRAGMENTS: &[&str] = &[
    "headlesschrome",
    "phantomjs",
    "selenium",
    "puppeteer",
    "playwright",
    "scrapy",
    "python-requests",
    "python-urllib",
    "go-http-client",
    "curl/",
    "wget/",
    "libwww",
    "httpclient",
    "okhttp",
    "masscan",
    "zgrab",
    "nmap",
    "sqlmap",
    "nikto",
    "bot",
    "crawler",
    "spider",
];

pub fn obvious_bot_ua(ua: Option<&str>) -> bool {
    match ua {
        None => true,
        Some(ua) => {
            let ua = ua.trim();
            if ua.is_empty() {
                return true;
            }
            let lower = ua.to_ascii_lowercase();
            BOT_UA_FRAGMENTS.iter().any(|f| lower.contains(f))
        }
    }
}

// ---------- good-bot ranges ----------

#[derive(Debug, Clone, Default)]
pub struct BotRanges {
    pub google: Vec<String>,
    pub bing: Vec<String>,
    pub cloudflare: Vec<String>,
    pub updated_at: Option<i64>,
}

impl BotRanges {
    fn contains(rules: &[String], ip: IpAddr) -> bool {
        rules.iter().any(|r| validate::ip_matches(r, ip))
    }
    pub fn in_google(&self, ip: IpAddr) -> bool {
        Self::contains(&self.google, ip)
    }
    pub fn in_bing(&self, ip: IpAddr) -> bool {
        Self::contains(&self.bing, ip)
    }
    pub fn in_cloudflare(&self, ip: IpAddr) -> bool {
        Self::contains(&self.cloudflare, ip)
    }
    /// Verified good bot: official range AND identifying UA. A
    /// browser UA from a Google range is not Googlebot.
    pub fn is_good_bot(&self, ip: IpAddr, ua: Option<&str>) -> bool {
        let ua = ua.unwrap_or("").to_ascii_lowercase();
        (self.in_google(ip) && ua.contains("googlebot"))
            || (self.in_bing(ip) && ua.contains("bingbot"))
            || (self.in_cloudflare(ip) && ua.contains("cloudflare"))
    }
    fn to_json(&self) -> Value {
        json!({
            "google": self.google,
            "bing": self.bing,
            "cloudflare": self.cloudflare,
            "updated_at": self.updated_at,
        })
    }
    fn from_json(doc: &Value) -> BotRanges {
        let list = |key: &str| -> Vec<String> {
            doc.get(key)
                .and_then(|v| v.as_array())
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|i| i.as_str())
                        .map(|s| s.trim().to_string())
                        .filter(|s| validate::ip_or_cidr(s).is_ok())
                        .collect()
                })
                .unwrap_or_default()
        };
        BotRanges {
            google: list("google"),
            bing: list("bing"),
            cloudflare: list("cloudflare"),
            updated_at: doc.get("updated_at").and_then(|v| v.as_i64()),
        }
    }
}

/// Parse a Google/Bing crawler-range document
/// (`{"prefixes":[{"ipv4Prefix":...},{"ipv6Prefix":...}]}`).
fn parse_prefixes_json(body: &str) -> Result<Vec<String>, String> {
    let doc: Value = serde_json::from_str(body).map_err(|e| e.to_string())?;
    let prefixes = doc
        .get("prefixes")
        .and_then(|v| v.as_array())
        .ok_or("ranges document has no prefixes array")?;
    let mut out = Vec::new();
    for p in prefixes {
        for key in ["ipv4Prefix", "ipv6Prefix"] {
            if let Some(s) = p.get(key).and_then(|v| v.as_str()) {
                let s = s.trim().to_string();
                if validate::ip_or_cidr(&s).is_ok() {
                    out.push(s);
                }
            }
        }
    }
    if out.is_empty() {
        return Err("ranges document contained no valid prefixes".into());
    }
    Ok(out)
}

/// Parse Cloudflare's plain-text CIDR list (one per line).
fn parse_cidr_lines(body: &str) -> Vec<String> {
    body.lines()
        .map(|l| l.trim().to_string())
        .filter(|l| validate::ip_or_cidr(l).is_ok())
        .collect()
}

// ---------- ASN database ----------

#[derive(Deserialize)]
struct AsnRecord {
    autonomous_system_number: Option<u32>,
    autonomous_system_organization: Option<String>,
}

struct AsnState {
    reader: Option<maxminddb::Reader<maxminddb::Mmap>>,
    updated_at: Option<i64>,
}

fn asn_state() -> &'static RwLock<AsnState> {
    static STATE: OnceLock<RwLock<AsnState>> = OnceLock::new();
    STATE.get_or_init(|| {
        RwLock::new(AsnState {
            reader: None,
            updated_at: None,
        })
    })
}

fn load_asn_from_disk(data_dir: &Path) -> bool {
    let path = data_dir.join(ASN_DB_FILENAME);
    match maxminddb::Reader::open_mmap(&path) {
        Ok(reader) => {
            let updated_at = std::fs::metadata(&path)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64);
            let mut st = asn_state().write().unwrap();
            st.reader = Some(reader);
            st.updated_at = updated_at;
            log::info!("stealth: ASN database loaded from {}", path.display());
            true
        }
        Err(e) => {
            log::warn!("stealth: cannot load ASN database {}: {e}", path.display());
            false
        }
    }
}

/// (ASN, organization) for `ip`, or None when no database is loaded
/// or the address has no record. Fails open: no verdict, no gate.
pub fn asn_lookup(ip: IpAddr) -> Option<(Option<u32>, Option<String>)> {
    let st = asn_state().read().unwrap();
    let reader = st.reader.as_ref()?;
    let record: AsnRecord = reader.lookup(ip).ok()?;
    Some((
        record.autonomous_system_number,
        record.autonomous_system_organization,
    ))
}

pub fn ip_is_datacenter(ip: IpAddr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() {
        return false;
    }
    match asn_lookup(ip) {
        Some((asn, org)) => is_datacenter(asn, org.as_deref()),
        None => false,
    }
}

/// DB-IP ASN-lite candidate URLs, newest first (same monthly
/// pattern as geoip.rs).
fn asn_candidate_urls(now: i64) -> Vec<String> {
    let (y, m) = crate::geoip::year_month(now);
    let (py, pm) = if m == 1 { (y - 1, 12) } else { (y, m - 1) };
    [format!("{y:04}-{m:02}"), format!("{py:04}-{pm:02}")]
        .iter()
        .map(|ym| format!("https://download.db-ip.com/free/dbip-asn-lite-{ym}.mmdb.gz"))
        .collect()
}

async fn download_asn(data_dir: &Path) -> Result<(), String> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(120))
        .user_agent("PingoraProxyManager/0.1")
        .build()
        .map_err(|e| e.to_string())?;
    let mut last_err = String::new();
    for url in asn_candidate_urls(crate::auth::now_unix()) {
        match client.get(&url).send().await {
            Ok(resp) if resp.status().is_success() => {
                let gz = crate::geoip::read_capped_body(resp, MAX_ASN_DB_BYTES).await?;
                let mut decoder = flate2::read::GzDecoder::new(&gz[..]);
                let mut mmdb = Vec::new();
                decoder
                    .by_ref()
                    .take(MAX_ASN_DB_BYTES + 1)
                    .read_to_end(&mut mmdb)
                    .map_err(|e| format!("gunzip: {e}"))?;
                if mmdb.len() as u64 > MAX_ASN_DB_BYTES {
                    return Err("ASN database exceeds size cap".into());
                }
                return install_asn_bytes(data_dir, &mmdb);
            }
            Ok(resp) => last_err = format!("{url}: HTTP {}", resp.status()),
            Err(e) => last_err = format!("{url}: {e}"),
        }
    }
    Err(last_err)
}

fn install_asn_bytes(data_dir: &Path, mmdb: &[u8]) -> Result<(), String> {
    let probe = maxminddb::Reader::from_source(mmdb.to_vec())
        .map_err(|e| format!("invalid mmdb: {e}"))?;
    match probe.lookup::<AsnRecord>("8.8.8.8".parse().unwrap()) {
        Ok(_) => {}
        Err(maxminddb::MaxMindDBError::AddressNotFoundError(_)) => {}
        Err(e) => return Err(format!("invalid ASN database: {e}")),
    }
    drop(probe);
    std::fs::create_dir_all(data_dir).map_err(|e| e.to_string())?;
    let final_path = data_dir.join(ASN_DB_FILENAME);
    let tmp_path = data_dir.join(format!(".{ASN_DB_FILENAME}.tmp-{}", std::process::id()));
    std::fs::write(&tmp_path, mmdb).map_err(|e| e.to_string())?;
    if let Err(e) = std::fs::rename(&tmp_path, &final_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e.to_string());
    }
    if load_asn_from_disk(data_dir) {
        Ok(())
    } else {
        Err("installed ASN database failed to load".into())
    }
}

async fn fetch_bot_ranges(data_dir: &Path) -> Result<(), String> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .user_agent("PingoraProxyManager/0.1")
        .build()
        .map_err(|e| e.to_string())?;
    let get = |url: &'static str| {
        let client = client.clone();
        async move {
            let resp = client
                .get(url)
                .send()
                .await
                .map_err(|e| format!("{url}: {e}"))?;
            if !resp.status().is_success() {
                return Err(format!("{url}: HTTP {}", resp.status()));
            }
            let bytes = crate::geoip::read_capped_body(resp, 4 * 1024 * 1024)
                .await
                .map_err(|e| format!("{url}: {e}"))?;
            Ok(String::from_utf8_lossy(&bytes).into_owned())
        }
    };
    // Each source independently: one failing source keeps its
    // previous ranges instead of wiping the whole set.
    let mut ranges = bot_ranges();
    let mut errors = Vec::new();
    match get(GOOGLEBOT_RANGES_URL).await.and_then(|b| parse_prefixes_json(&b)) {
        Ok(v) => ranges.google = v,
        Err(e) => errors.push(e),
    }
    match get(BINGBOT_RANGES_URL).await.and_then(|b| parse_prefixes_json(&b)) {
        Ok(v) => ranges.bing = v,
        Err(e) => errors.push(e),
    }
    let mut cf = Vec::new();
    for url in [CLOUDFLARE_IPS_V4_URL, CLOUDFLARE_IPS_V6_URL] {
        match get(url).await {
            Ok(body) => cf.extend(parse_cidr_lines(&body)),
            Err(e) => errors.push(e),
        }
    }
    if !cf.is_empty() {
        ranges.cloudflare = cf;
    }
    if ranges.google.is_empty() && ranges.bing.is_empty() && ranges.cloudflare.is_empty() {
        return Err(format!("all bot-range sources failed: {}", errors.join("; ")));
    }
    ranges.updated_at = Some(crate::auth::now_unix());
    let path = data_dir.join(RANGES_FILENAME);
    let tmp = data_dir.join(format!(".{RANGES_FILENAME}.tmp-{}", std::process::id()));
    std::fs::write(&tmp, ranges.to_json().to_string()).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, &path).map_err(|e| e.to_string())?;
    *ranges_state().write().unwrap() = ranges;
    if errors.is_empty() {
        Ok(())
    } else {
        // Partial success is still success for the gate; surface
        // the failures in the log and the update response detail.
        log::warn!("stealth: bot ranges partially updated: {}", errors.join("; "));
        Ok(())
    }
}

// ---------- runtime state + config ----------

fn config_cell() -> &'static RwLock<StealthConfig> {
    static CONFIG: OnceLock<RwLock<StealthConfig>> = OnceLock::new();
    CONFIG.get_or_init(|| RwLock::new(StealthConfig::default()))
}

fn data_dir_cell() -> &'static RwLock<Option<PathBuf>> {
    static DIR: OnceLock<RwLock<Option<PathBuf>>> = OnceLock::new();
    DIR.get_or_init(|| RwLock::new(None))
}

fn ranges_state() -> &'static RwLock<BotRanges> {
    static RANGES: OnceLock<RwLock<BotRanges>> = OnceLock::new();
    RANGES.get_or_init(|| RwLock::new(BotRanges::default()))
}

pub fn bot_ranges() -> BotRanges {
    ranges_state().read().unwrap().clone()
}

fn crypto_cell() -> &'static RwLock<Option<Crypto>> {
    static CRYPTO: OnceLock<RwLock<Option<Crypto>>> = OnceLock::new();
    CRYPTO.get_or_init(|| RwLock::new(None))
}

fn crypto() -> Option<Crypto> {
    crypto_cell().read().unwrap().clone()
}

static LAST_CONFIG_REFRESH: AtomicU64 = AtomicU64::new(0);
static REFRESHING: AtomicBool = AtomicBool::new(false);
static LAST_MAINTENANCE: AtomicI64 = AtomicI64::new(0);
static DOWNLOADING: AtomicBool = AtomicBool::new(false);

fn now_unix() -> i64 {
    crate::auth::now_unix()
}

/// Effective config: stored settings with the env recovery override
/// applied to the secret path. `PPM_PANEL_SECRET_PATH` present
/// (even empty = forced off) wins over the stored value; an invalid
/// env value is ignored with a warning rather than locking the
/// owner out with a typo.
pub fn current_config() -> StealthConfig {
    maybe_refresh_config();
    let mut cfg = config_cell().read().unwrap().clone();
    if let Ok(raw) = std::env::var(SECRET_PATH_ENV) {
        let raw = raw.trim().to_string();
        if validate_secret_path(&raw).is_ok() {
            cfg.secret_path = raw;
        } else {
            log::warn!("stealth: ignoring invalid {SECRET_PATH_ENV} value");
        }
    }
    cfg
}

/// Boot hook (main.rs, after Store::open so the encryption key
/// exists): load settings, the ASN database and cached bot ranges;
/// log the active secret path so the owner can always find the
/// panel in the container log. Downloads happen from maintenance
/// only while bot protection is enabled.
pub fn init(data_dir: &Path) {
    *data_dir_cell().write().unwrap() = Some(data_dir.to_path_buf());
    if let Some(cfg) = read_config(data_dir) {
        *config_cell().write().unwrap() = cfg;
    }
    LAST_CONFIG_REFRESH.store(now_unix() as u64, Ordering::Relaxed);
    match Crypto::load_existing(data_dir) {
        Ok(c) => *crypto_cell().write().unwrap() = c,
        Err(e) => log::warn!("stealth: encryption key unavailable, bot cookies disabled: {e}"),
    }
    if data_dir.join(ASN_DB_FILENAME).exists() {
        load_asn_from_disk(data_dir);
    }
    if let Ok(raw) = std::fs::read_to_string(data_dir.join(RANGES_FILENAME)) {
        if let Ok(doc) = serde_json::from_str::<Value>(&raw) {
            *ranges_state().write().unwrap() = BotRanges::from_json(&doc);
        }
    }
    let cfg = current_config();
    if cfg.secret_path.is_empty() {
        log::info!("stealth: panel secret path is OFF (panel at /)");
    } else {
        log::info!(
            "stealth: panel secret path active: /{}/ (recovery: {SECRET_PATH_ENV})",
            cfg.secret_path
        );
    }
    if cfg.bot_enabled {
        log::info!(
            "stealth: bot protection ON (difficulty {})",
            cfg.difficulty.as_str()
        );
    }
}

/// Apply a settings document immediately (settings endpoint).
pub fn apply_settings(doc: &Value) {
    *config_cell().write().unwrap() = StealthConfig::from_settings(doc);
    LAST_CONFIG_REFRESH.store(now_unix() as u64, Ordering::Relaxed);
}

fn read_config(data_dir: &Path) -> Option<StealthConfig> {
    let conn = rusqlite::Connection::open_with_flags(
        data_dir.join("database.sqlite"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .ok()?;
    let raw: String = conn
        .query_row("SELECT value FROM settings WHERE key = 'main'", [], |r| {
            r.get(0)
        })
        .ok()?;
    let doc: Value = serde_json::from_str(&raw).ok()?;
    Some(StealthConfig::from_settings(&doc))
}

fn maybe_refresh_config() {
    let now = now_unix() as u64;
    let last = LAST_CONFIG_REFRESH.load(Ordering::Relaxed);
    if now.saturating_sub(last) < CONFIG_REFRESH_GATE_SECS {
        return;
    }
    if LAST_CONFIG_REFRESH
        .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
        .is_err()
    {
        return;
    }
    if REFRESHING.swap(true, Ordering::Relaxed) {
        return;
    }
    let dir = data_dir_cell().read().unwrap().clone();
    if let Some(dir) = dir {
        if let Some(cfg) = read_config(&dir) {
            *config_cell().write().unwrap() = cfg;
        }
        // The encryption key may have been created after init in
        // odd boot orders; pick it up lazily.
        if crypto().is_none() {
            if let Ok(Some(c)) = Crypto::load_existing(&dir) {
                *crypto_cell().write().unwrap() = Some(c);
            }
        }
    }
    REFRESHING.store(false, Ordering::Relaxed);
}

/// 5s poller cadence (main.rs): prune verify-attempt state and,
/// at most hourly, refresh the ASN database / bot ranges when bot
/// protection is on and they are missing or stale.
pub fn maintenance_tick() {
    let now = now_unix();
    verify_attempts()
        .lock()
        .unwrap()
        .retain(|_, a| now - a.window_start < VERIFY_WINDOW_SECS || a.locked_until > now);
    let last = LAST_MAINTENANCE.load(Ordering::Relaxed);
    if now - last < 3600 {
        return;
    }
    LAST_MAINTENANCE.store(now, Ordering::Relaxed);
    let cfg = current_config();
    if !cfg.bot_enabled {
        return;
    }
    let Some(dir) = data_dir_cell().read().unwrap().clone() else {
        return;
    };
    let asn_age = std::fs::metadata(dir.join(ASN_DB_FILENAME))
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| now - d.as_secs() as i64);
    let asn_needed = asn_age.map(|a| a > ASN_MAX_AGE_SECS).unwrap_or(true);
    let ranges_age = bot_ranges().updated_at.map(|t| now - t);
    let ranges_needed = ranges_age.map(|a| a > RANGES_MAX_AGE_SECS).unwrap_or(true);
    if asn_needed || ranges_needed {
        spawn_update(dir, asn_needed, ranges_needed);
    }
}

fn spawn_update(data_dir: PathBuf, asn: bool, ranges: bool) {
    if DOWNLOADING.swap(true, Ordering::SeqCst) {
        return;
    }
    std::thread::spawn(move || {
        let result = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| e.to_string())
            .and_then(|rt| {
                rt.block_on(async {
                    if asn {
                        download_asn(&data_dir).await?;
                    }
                    if ranges {
                        fetch_bot_ranges(&data_dir).await?;
                    }
                    Ok::<(), String>(())
                })
            });
        match result {
            Ok(()) => log::info!("stealth: bot data updated"),
            Err(e) => log::warn!("stealth: bot data update failed (gate fails open): {e}"),
        }
        DOWNLOADING.store(false, Ordering::SeqCst);
    });
}

// ---------- counters / events ring ----------

fn events() -> &'static Mutex<VecDeque<(i64, &'static str)>> {
    static EVENTS: OnceLock<Mutex<VecDeque<(i64, &'static str)>>> = OnceLock::new();
    EVENTS.get_or_init(|| Mutex::new(VecDeque::new()))
}

fn record_event(kind: &'static str) {
    let mut ring = events().lock().unwrap();
    ring.push_back((now_unix(), kind));
    while ring.len() > EVENTS_CAP {
        ring.pop_front();
    }
}

fn counter_24h(kind: &str) -> u64 {
    let since = now_unix() - 24 * 3600;
    events()
        .lock()
        .unwrap()
        .iter()
        .filter(|(at, k)| *at >= since && *k == kind)
        .count() as u64
}

struct VerifyAttempt {
    failures: u32,
    window_start: i64,
    locked_until: i64,
}

fn verify_attempts() -> &'static Mutex<HashMap<IpAddr, VerifyAttempt>> {
    static ATTEMPTS: OnceLock<Mutex<HashMap<IpAddr, VerifyAttempt>>> = OnceLock::new();
    ATTEMPTS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Challenge tokens already redeemed: SHA-256 of the token ->
/// token expiry. A token is single-use: once it has minted a pass
/// cookie it can never verify again inside its TTL, so a captured
/// token+proof cannot be replayed. Bounded like the other maps:
/// expired entries are pruned on every consume, and at the cap the
/// soonest-to-expire half is evicted (those tokens are nearest
/// their natural expiry anyway).
const CONSUMED_TOKENS_CAP: usize = 10_000;

fn consumed_tokens() -> &'static Mutex<HashMap<String, i64>> {
    static CONSUMED: OnceLock<Mutex<HashMap<String, i64>>> = OnceLock::new();
    CONSUMED.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Mark `token` (expiring at `exp`) as redeemed. Returns false when
/// it was already redeemed — the caller must refuse the verify.
fn consume_challenge_token(token: &str, exp: i64, now: i64) -> bool {
    let key = sha256_hex(token.as_bytes());
    let mut consumed = consumed_tokens().lock().unwrap();
    consumed.retain(|_, e| *e > now);
    if consumed.contains_key(&key) {
        return false;
    }
    if consumed.len() >= CONSUMED_TOKENS_CAP {
        let mut by_expiry: Vec<(i64, String)> =
            consumed.iter().map(|(k, e)| (*e, k.clone())).collect();
        by_expiry.sort();
        for (_, k) in by_expiry.iter().take(CONSUMED_TOKENS_CAP / 2) {
            consumed.remove(k);
        }
    }
    consumed.insert(key, exp);
    true
}

// ---------- signed tokens (challenge + pass cookie) ----------

fn b64url_encode(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s.trim())
        .ok()
}

/// Sign a JSON payload: `<b64url(payload)>.<b64url(hmac)>` with the
/// integrity subkey (crypto.rs), context-separated per use.
fn sign_payload(crypto: &Crypto, context: &str, payload: &Value) -> String {
    let raw = payload.to_string();
    let tag = crypto.hmac(context, &[raw.as_bytes()]);
    let tag_b64 = tag.strip_prefix(crate::crypto::HMAC_PREFIX).unwrap_or(&tag);
    let tag_bytes = base64::engine::general_purpose::STANDARD
        .decode(tag_b64)
        .unwrap_or_default();
    format!("{}.{}", b64url_encode(raw.as_bytes()), b64url_encode(&tag_bytes))
}

fn verify_payload(crypto: &Crypto, context: &str, token: &str) -> Option<Value> {
    let (payload_b64, tag_b64) = token.split_once('.')?;
    let raw = b64url_decode(payload_b64)?;
    let tag_bytes = b64url_decode(tag_b64)?;
    let stored = format!(
        "{}{}",
        crate::crypto::HMAC_PREFIX,
        base64::engine::general_purpose::STANDARD.encode(&tag_bytes)
    );
    if !crypto.verify_hmac(context, &[&raw], Some(&stored)) {
        return None;
    }
    serde_json::from_slice(&raw).ok()
}

fn random_u64() -> u64 {
    let mut buf = [0u8; 8];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        if f.read_exact(&mut buf).is_ok() {
            return u64::from_le_bytes(buf);
        }
    }
    // Fallback only if urandom is unavailable: time+pid mixing.
    (now_unix() as u64) ^ ((std::process::id() as u64) << 32) ^ 0x9e3779b97f4a7c15
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn leading_zero_bits(digest: &[u8]) -> u32 {
    let mut bits = 0;
    for byte in digest {
        if *byte == 0 {
            bits += 8;
        } else {
            bits += byte.leading_zeros();
            break;
        }
    }
    bits
}

/// Proof-of-work check: SHA-256(`token:pow`) must carry at least
/// `bits` leading zero bits. The token is server-signed, so the
/// work cannot be precomputed for a future challenge.
pub fn pow_valid(token: &str, pow: u64, bits: u32) -> bool {
    let digest = Sha256::digest(format!("{token}:{pow}").as_bytes());
    leading_zero_bits(&digest) >= bits
}

// ---------- puzzle ----------

pub struct Puzzle {
    /// Human-readable expression, e.g. "7 × 8 + 5".
    pub expression: String,
    pub answer: i64,
}

fn make_puzzle() -> Puzzle {
    let r = random_u64();
    let a = (r % 9 + 2) as i64; // 2..=10
    let b = ((r >> 8) % 9 + 2) as i64;
    let c = ((r >> 16) % 20 + 3) as i64; // 3..=22
    match (r >> 24) % 3 {
        0 => Puzzle {
            expression: format!("{a} × {b} + {c}"),
            answer: a * b + c,
        },
        1 => Puzzle {
            expression: format!("{a} × {b} − {c}"),
            answer: a * b - c,
        },
        _ => Puzzle {
            expression: format!("({a} + {b}) × {c}"),
            answer: (a + b) * c,
        },
    }
}

/// Render the puzzle as distorted SVG text: per-character rotation
/// and baseline jitter plus noise strokes, so naive OCR/scraping of
/// the HTML gets nothing (the answer never leaves the server; only
/// its salted hash rides in the signed token).
fn puzzle_svg(expression: &str) -> String {
    let mut out = String::from(
        "<svg viewBox=\"0 0 240 72\" width=\"240\" height=\"72\" role=\"img\" \
         aria-label=\"puzzle\" xmlns=\"http://www.w3.org/2000/svg\">",
    );
    let r = random_u64();
    for i in 0..5 {
        let x1 = ((r >> ((i * 7) % 56)) % 240) as i64;
        let y1 = ((r >> ((i * 11 + 3) % 56)) % 72) as i64;
        let x2 = ((r >> ((i * 13 + 5) % 56)) % 240) as i64;
        let y2 = ((r >> ((i * 17 + 7) % 56)) % 72) as i64;
        out.push_str(&format!(
            "<line x1=\"{x1}\" y1=\"{y1}\" x2=\"{x2}\" y2=\"{y2}\" \
             stroke=\"#ff5e1f\" stroke-opacity=\"0.35\" stroke-width=\"1.5\"/>"
        ));
    }
    let chars: Vec<char> = expression.chars().collect();
    let step = 220 / chars.len().max(1) as i64;
    for (i, ch) in chars.iter().enumerate() {
        let x = 14 + i as i64 * step;
        let jitter = ((r >> ((i * 5 + 1) % 56)) % 13) as i64 - 6;
        let rotate = ((r >> ((i * 3 + 2) % 56)) % 25) as i64 - 12;
        let esc = match ch {
            '&' => "&amp;".to_string(),
            '<' => "&lt;".to_string(),
            '>' => "&gt;".to_string(),
            c => c.to_string(),
        };
        out.push_str(&format!(
            "<text x=\"{x}\" y=\"{}\" font-family=\"monospace\" font-size=\"30\" \
             font-weight=\"700\" fill=\"currentColor\" \
             transform=\"rotate({rotate} {x} 44)\">{esc}</text>",
            44 + jitter
        ));
    }
    out.push_str("</svg>");
    out
}

// ---------- the gate ----------

pub struct GateInput<'a> {
    pub peer_ip: IpAddr,
    pub x_forwarded_for: Option<&'a str>,
    pub cf_connecting_ip: Option<&'a str>,
    pub user_agent: Option<&'a str>,
    pub cookie_header: Option<&'a str>,
    pub method: &'a str,
    /// Full request URI (path + query) for the post-challenge
    /// redirect target.
    pub uri: &'a str,
    pub path: &'a str,
    pub accept: Option<&'a str>,
    pub accept_language: Option<&'a str>,
    pub panel_managed: bool,
    pub host_bot_protection: bool,
    /// Routed hostname: challenge + pass cookie are bound to it, so
    /// solving on one protected host mints nothing for another.
    pub host: &'a str,
}

pub enum GateAction {
    Pass,
    /// Serve the HTML challenge (200).
    Challenge(String),
    /// 403 JSON for non-navigation requests.
    ForbiddenJson,
}

/// Effective client IP for the gate. Trust rules, in order:
/// Cloudflare edge peer + CF-Connecting-IP (peer verified inside
/// Cloudflare's published ranges), then loopback peer +
/// X-Forwarded-For (same rule as the login limiter), else the
/// socket peer. Direct clients cannot spoof either header.
pub fn effective_client_ip(
    peer: IpAddr,
    x_forwarded_for: Option<&str>,
    cf_connecting_ip: Option<&str>,
) -> IpAddr {
    if let Some(cf) = cf_connecting_ip {
        if bot_ranges().in_cloudflare(peer) {
            if let Ok(ip) = cf.trim().parse::<IpAddr>() {
                return ip;
            }
        }
    }
    if peer.is_loopback() {
        if let Some(ip) = x_forwarded_for
            .and_then(|v| v.split(',').next())
            .map(str::trim)
            .and_then(|v| v.parse::<IpAddr>().ok())
        {
            return ip;
        }
    }
    peer
}

fn normalize_bot_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Keyed puzzle-answer hash: HMAC under the server secret (context
/// separated, host+salt bound). The plain salted SHA-256 it replaces
/// let anyone holding the token brute-force the tiny answer space
/// offline; without the secret the hash is not checkable.
fn puzzle_hash(crypto: &Crypto, host: &str, salt: &str, answer: &str) -> String {
    crypto.hmac(
        "bot-puzzle",
        &[host.as_bytes(), salt.as_bytes(), answer.as_bytes()],
    )
}

fn pass_cookie_valid(
    crypto: &Crypto,
    cookie_header: Option<&str>,
    ip: IpAddr,
    host: &str,
) -> bool {
    let Some(header) = cookie_header else {
        return false;
    };
    for part in header.split(';') {
        let part = part.trim();
        if let Some(value) = part.strip_prefix(&format!("{BOT_COOKIE}=")) {
            if let Some(payload) = verify_payload(crypto, "bot-pass", value.trim()) {
                let ip_ok = payload["ip"].as_str() == Some(ip.to_string().as_str());
                let host_ok =
                    payload["host"].as_str() == Some(normalize_bot_host(host).as_str());
                let exp_ok = payload["exp"].as_i64().map(|e| e > now_unix()).unwrap_or(false);
                return ip_ok && host_ok && exp_ok;
            }
            return false;
        }
    }
    false
}

fn is_navigation(method: &str, path: &str, accept: Option<&str>) -> bool {
    if method != "GET" && method != "HEAD" {
        return false;
    }
    if path.contains("/api/") || path.ends_with("/api") {
        return false;
    }
    match accept {
        None => true,
        Some(a) => {
            let a = a.to_ascii_lowercase();
            a.contains("text/html") || a.contains("*/*")
        }
    }
}

/// The data-plane decision. Caller (proxy.rs) has already handled
/// ACME, the decoy redirect and the SSL-forced redirect.
pub fn gate(input: &GateInput) -> GateAction {
    let cfg = current_config();
    if !cfg.bot_enabled || !(input.panel_managed || input.host_bot_protection) {
        return GateAction::Pass;
    }
    let ip = effective_client_ip(input.peer_ip, input.x_forwarded_for, input.cf_connecting_ip);
    if ip.is_loopback()
        || cfg.is_whitelisted(ip)
        || crate::ddos::current_config().is_whitelisted(ip)
    {
        return GateAction::Pass;
    }
    let Some(crypto) = crypto() else {
        // No signing key: cannot issue verifiable challenges.
        // Fail open rather than lock everyone out (boot logs it).
        return GateAction::Pass;
    };
    if pass_cookie_valid(&crypto, input.cookie_header, ip, input.host) {
        return GateAction::Pass;
    }
    if bot_ranges().is_good_bot(ip, input.user_agent) {
        return GateAction::Pass;
    }
    let datacenter = ip_is_datacenter(ip);
    let bot_ua = obvious_bot_ua(input.user_agent);
    if !datacenter && !bot_ua {
        return GateAction::Pass;
    }
    // Datacenter visitors get the configured difficulty (hard by
    // default: PoW + puzzle); residential automation signals get
    // standard PoW only.
    let difficulty = if datacenter {
        cfg.difficulty
    } else {
        Difficulty::Standard
    };
    record_event("challenged");
    if !is_navigation(input.method, input.path, input.accept) {
        return GateAction::ForbiddenJson;
    }
    let puzzle = if difficulty == Difficulty::Hard {
        Some(make_puzzle())
    } else {
        None
    };
    let salt = format!("{:016x}", random_u64());
    let ret = safe_return_path(input.uri);
    let host = normalize_bot_host(input.host);
    let payload = json!({
        "ip": ip.to_string(),
        "host": host,
        "exp": now_unix() + CHALLENGE_TTL_SECS,
        "bits": difficulty.bits(),
        "ret": ret,
        "salt": salt,
        "ph": puzzle.as_ref().map(|p| puzzle_hash(&crypto, &host, &salt, &p.answer.to_string())),
    });
    let token = sign_payload(&crypto, "bot-challenge", &payload);
    GateAction::Challenge(render_challenge_page(
        &token,
        difficulty.bits(),
        puzzle.as_ref(),
        &verify_url(&cfg.secret_path, input.panel_managed),
        input.accept_language,
    ))
}

/// Only same-site absolute paths may be redirect targets.
fn safe_return_path(uri: &str) -> String {
    if uri.starts_with('/') && !uri.starts_with("//") && !uri.contains('\\') {
        uri.chars().take(512).collect()
    } else {
        "/".to_string()
    }
}

// ---------- challenge verification ----------

pub struct VerifyOutcome {
    pub status: u16,
    pub body: Value,
    pub set_cookie: Option<String>,
}

/// Verify a challenge submission `{token, pow, puzzle_answer}`.
/// Success mints the IP-bound pass cookie and consumes the token
/// (single-use; replays are refused). Failures are rate limited
/// per IP; crossing the limit audits once.
pub fn verify_challenge(ip: IpAddr, host: &str, body: &Value, https: bool) -> VerifyOutcome {
    let host = normalize_bot_host(host);
    let fail = |status: u16, msg: &str| VerifyOutcome {
        status,
        body: json!({ "ok": false, "error": msg }),
        set_cookie: None,
    };
    let now = now_unix();
    {
        let attempts = verify_attempts().lock().unwrap();
        if let Some(a) = attempts.get(&ip) {
            if a.locked_until > now {
                return fail(429, "too many failed attempts, try again later");
            }
        }
    }
    let Some(crypto) = crypto() else {
        return fail(503, "bot protection unavailable");
    };
    let token = body["token"].as_str().unwrap_or("");
    let Some(payload) = verify_payload(&crypto, "bot-challenge", token) else {
        return record_verify_failure(ip, fail(403, "invalid challenge"));
    };
    if payload["ip"].as_str() != Some(ip.to_string().as_str())
        || payload["host"].as_str() != Some(host.as_str())
        || payload["exp"].as_i64().map(|e| e <= now).unwrap_or(true)
    {
        return record_verify_failure(ip, fail(403, "challenge expired"));
    }
    let bits = payload["bits"].as_u64().unwrap_or(STANDARD_BITS as u64) as u32;
    let pow = body["pow"].as_u64().unwrap_or(u64::MAX);
    if !pow_valid(token, pow, bits) {
        return record_verify_failure(ip, fail(403, "proof of work invalid"));
    }
    if let Some(ph) = payload["ph"].as_str() {
        let salt = payload["salt"].as_str().unwrap_or("");
        let answer = body["puzzle_answer"]
            .as_i64()
            .map(|a| a.to_string())
            .or_else(|| {
                body["puzzle_answer"]
                    .as_str()
                    .map(|s| s.trim().to_string())
            })
            .unwrap_or_default();
        if puzzle_hash(&crypto, &host, salt, &answer) != ph {
            return record_verify_failure(ip, fail(403, "puzzle answer incorrect"));
        }
    }
    // Single-use: redeem the token before minting the pass cookie.
    // A replayed token+proof is refused here even inside its TTL.
    let exp = payload["exp"].as_i64().unwrap_or(now + CHALLENGE_TTL_SECS);
    if !consume_challenge_token(token, exp, now) {
        return record_verify_failure(ip, fail(403, "challenge already used"));
    }
    verify_attempts().lock().unwrap().remove(&ip);
    record_event("passed");
    let pass_payload = json!({
        "ip": ip.to_string(),
        "host": host,
        "exp": now + PASS_TTL_SECS,
    });
    let cookie_value = sign_payload(&crypto, "bot-pass", &pass_payload);
    let secure = if https { "; Secure" } else { "" };
    VerifyOutcome {
        status: 200,
        body: json!({
            "ok": true,
            "redirect": payload["ret"].as_str().unwrap_or("/"),
        }),
        set_cookie: Some(format!(
            "{BOT_COOKIE}={cookie_value}; Path=/; Max-Age={PASS_TTL_SECS}; HttpOnly; SameSite=Lax{secure}"
        )),
    }
}

fn record_verify_failure(ip: IpAddr, outcome: VerifyOutcome) -> VerifyOutcome {
    record_event("failed");
    let now = now_unix();
    let mut locked_now = false;
    {
        let mut attempts = verify_attempts().lock().unwrap();
        let entry = attempts.entry(ip).or_insert(VerifyAttempt {
            failures: 0,
            window_start: now,
            locked_until: 0,
        });
        if now - entry.window_start >= VERIFY_WINDOW_SECS {
            entry.failures = 0;
            entry.window_start = now;
        }
        entry.failures += 1;
        if entry.failures >= VERIFY_MAX_FAILURES && entry.locked_until <= now {
            entry.locked_until = now + VERIFY_LOCK_SECS;
            locked_now = true;
        }
    }
    if locked_now {
        audit_abuse(ip);
        return VerifyOutcome {
            status: 429,
            body: json!({ "ok": false, "error": "too many failed attempts, try again later" }),
            set_cookie: None,
        };
    }
    outcome
}

fn audit_abuse(ip: IpAddr) {
    let dir = data_dir_cell().read().unwrap().clone();
    if let Some(dir) = dir {
        if let Ok(conn) = rusqlite::Connection::open(dir.join("database.sqlite")) {
            let _ = conn.execute(
                "INSERT INTO audit_log (user_id, action, resource, resource_id, created_at)
                 VALUES (0, 'bot_challenge_abuse', 'bot', 0, ?1)",
                rusqlite::params![now_unix()],
            );
        }
    }
    log::warn!("stealth: bot challenge verify locked out {ip}");
}

// ---------- challenge page ----------

/// Self-contained bot-check page: panel palette (#ff5e1f on the
/// extracted Cloudflare neutrals), glyph-field canvas, fa/en by
/// Accept-Language, zero external requests. The JS solves the
/// proof-of-work with WebCrypto and posts the puzzle answer.
fn render_challenge_page(
    token: &str,
    bits: u32,
    puzzle: Option<&Puzzle>,
    verify_url: &str,
    accept_language: Option<&str>,
) -> String {
    let fa = accept_language
        .map(|l| l.to_ascii_lowercase().contains("fa"))
        .unwrap_or(false);
    let (dir, lang, title, checking, explain, puzzle_label, answer_ph, submit, working, failed) =
        if fa {
            (
                "rtl",
                "fa",
                "بررسی امنیتی",
                "در حال بررسی مرورگر شما…",
                "برای ادامه، بررسی خودکار را کامل کنید. این کار چند ثانیه طول می‌کشد.",
                "پاسخ عبارت زیر را وارد کنید:",
                "پاسخ",
                "تأیید و ادامه",
                "در حال محاسبه…",
                "بررسی ناموفق بود. صفحه را دوباره بارگذاری کنید.",
            )
        } else {
            (
                "ltr",
                "en",
                "Security check",
                "Checking your browser…",
                "Complete the automatic check to continue. This takes a few seconds.",
                "Enter the answer to the expression below:",
                "Answer",
                "Verify and continue",
                "Computing…",
                "Verification failed. Reload the page to try again.",
            )
        };
    let puzzle_html = match puzzle {
        Some(p) => format!(
            "<label class=\"puzzle-label\">{puzzle_label}</label>\
             <div class=\"puzzle\">{}</div>\
             <input id=\"answer\" inputmode=\"numeric\" autocomplete=\"off\" \
             placeholder=\"{answer_ph}\" aria-label=\"{answer_ph}\">",
            puzzle_svg(&p.expression)
        ),
        None => String::new(),
    };
    format!(
        r##"<!DOCTYPE html>
<html lang="{lang}" dir="{dir}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>{title}</title>
<style>
:root{{--bg:#f9f7f6;--card:#ffffff;--text:#262626;--muted:#707070;--border:#e5e5e5;--accent:#ff5e1f}}
@media (prefers-color-scheme:dark){{:root{{--bg:#151414;--card:#1a1a1a;--text:#f0e3de;--muted:#a3a3a3;--border:#262626}}}}
*{{box-sizing:border-box}}
body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:var(--bg);color:var(--text);font-family:system-ui,-apple-system,"Segoe UI",Tahoma,sans-serif;padding:18px}}
#bg{{position:fixed;inset:0;width:100%;height:100%;pointer-events:none}}
.card{{position:relative;background:var(--card);border:1px solid var(--border);border-radius:9px;padding:36px;max-width:432px;width:100%;text-align:center;box-shadow:0 18px 54px rgba(0,0,0,.12)}}
.logo{{width:54px;height:54px;margin:0 auto 18px;border-radius:9px;background:linear-gradient(135deg,#ff5e1f,#ff7038);display:flex;align-items:center;justify-content:center}}
h1{{font-size:21px;margin:0 0 9px}}
p{{color:var(--muted);font-size:14px;line-height:1.7;margin:0 0 18px}}
.bar{{height:9px;border-radius:9px;background:var(--border);overflow:hidden;margin:18px 0 9px}}
.bar>div{{height:100%;width:0;background:var(--accent);border-radius:9px;transition:width .18s}}
.pct{{font-size:13px;color:var(--muted);font-variant-numeric:tabular-nums}}
.puzzle-label{{display:block;font-size:14px;margin:18px 0 9px}}
.puzzle{{display:flex;justify-content:center;color:var(--text);margin-bottom:12px}}
input{{width:100%;padding:12px;border:1px solid var(--border);border-radius:9px;background:var(--bg);color:var(--text);font-size:16px;text-align:center;outline:none}}
input:focus{{border-color:var(--accent);box-shadow:0 0 0 3px rgba(255,94,31,.25)}}
button{{width:100%;margin-top:18px;padding:12px;border:0;border-radius:9px;background:var(--accent);color:#fff;font-size:15px;font-weight:600;cursor:pointer}}
button:disabled{{opacity:.55;cursor:wait}}
.err{{color:#d92d20;font-size:14px;margin-top:12px;display:none}}
</style>
</head>
<body>
<canvas id="bg" aria-hidden="true"></canvas>
<main class="card">
<div class="logo"><svg width="30" height="30" viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l7 3v5c0 4.5-3 8.5-7 10-4-1.5-7-5.5-7-10V6z"/><path d="M9 12l2 2 4-4"/></svg></div>
<h1>{checking}</h1>
<p>{explain}</p>
<div class="bar"><div id="fill"></div></div>
<div class="pct" id="pct">0%</div>
{puzzle_html}
<button id="go" disabled>{working}</button>
<div class="err" id="err">{failed}</div>
</main>
<script>
(function(){{
var TOKEN="{token}",BITS={bits},VERIFY="{verify_url}",HAS_PUZZLE={has_puzzle};
var fill=document.getElementById('fill'),pct=document.getElementById('pct'),
go=document.getElementById('go'),err=document.getElementById('err');
var expected=Math.pow(2,BITS),pow=null;
function zeros(buf){{var b=new Uint8Array(buf),n=0;for(var i=0;i<b.length;i++){{if(b[i]===0){{n+=8}}else{{var v=b[i];while((v&128)===0){{n++;v<<=1}}break}}}}return n}}
async function solve(){{
 var enc=new TextEncoder(),counter=0;
 while(true){{
  for(var batch=0;batch<256;batch++){{
   var digest=await crypto.subtle.digest('SHA-256',enc.encode(TOKEN+':'+counter));
   if(zeros(digest)>=BITS){{pow=counter;fill.style.width='100%';pct.textContent='100%';go.disabled=false;go.textContent='{submit}';if(!HAS_PUZZLE)submit();return}}
   counter++;
  }}
  var p=Math.min(99,Math.floor(counter/expected*100));
  fill.style.width=p+'%';pct.textContent=p+'%';
  await new Promise(function(r){{setTimeout(r,0)}});
 }}
}}
async function submit(){{
 go.disabled=true;err.style.display='none';
 var body={{token:TOKEN,pow:pow}};
 if(HAS_PUZZLE){{var a=document.getElementById('answer').value.trim();body.puzzle_answer=parseInt(a,10)}}
 try{{
  var res=await fetch(VERIFY,{{method:'POST',headers:{{'Content-Type':'application/json'}},body:JSON.stringify(body)}});
  var data=await res.json();
  if(res.ok&&data.ok){{location.replace(data.redirect||'/');return}}
  throw new Error(data.error||'failed');
 }}catch(e){{err.style.display='block';go.disabled=false}}
}}
go.addEventListener('click',submit);
var ans=document.getElementById('answer');
if(ans)ans.addEventListener('keydown',function(e){{if(e.key==='Enter'&&!go.disabled)submit()}});
solve();
// Glyph-field background, same pattern language as the panel.
var cv=document.getElementById('bg'),ctx=cv.getContext('2d');
var dark=window.matchMedia&&window.matchMedia('(prefers-color-scheme: dark)').matches;
var glyphs='01<>/\\|+=*xX#;:',cells=[];
function size(){{cv.width=innerWidth;cv.height=innerHeight;cells=[];
 for(var y=0;y<cv.height/14;y++)for(var x=0;x<cv.width/11;x++)
  cells.push({{x:x*11,y:y*14,g:glyphs[(x*7+y*13)%glyphs.length]}})}}
function draw(t){{ctx.clearRect(0,0,cv.width,cv.height);
 ctx.font='10px monospace';ctx.fillStyle='#FF500A';
 for(var i=0;i<cells.length;i++){{var c=cells[i];
  ctx.globalAlpha=(dark?0.055:0.09)*(0.6+0.4*Math.sin(t/900+c.x/90+c.y/70));
  ctx.fillText(c.g,c.x,c.y)}}
 ctx.globalAlpha=1;requestAnimationFrame(draw)}}
size();addEventListener('resize',size);
if(!window.matchMedia('(prefers-reduced-motion: reduce)').matches)requestAnimationFrame(draw);
else draw(0);
}})();
</script>
</body>
</html>"##,
        has_puzzle = puzzle.is_some(),
    )
}

// ---------- status + API handlers ----------

pub fn status() -> Value {
    let cfg = current_config();
    let ranges = bot_ranges();
    let asn = asn_state().read().unwrap();
    json!({
        "enabled": cfg.bot_enabled,
        "difficulty": cfg.difficulty.as_str(),
        "secret_path_active": !cfg.secret_path.is_empty(),
        "asn_db_loaded": asn.reader.is_some(),
        "asn_db_updated_at": asn.updated_at,
        "good_bot_ranges": {
            "google": ranges.google.len(),
            "bing": ranges.bing.len(),
            "cloudflare": ranges.cloudflare.len(),
            "updated_at": ranges.updated_at,
        },
        "counters": {
            "challenged_24h": counter_24h("challenged"),
            "passed_24h": counter_24h("passed"),
            "failed_24h": counter_24h("failed"),
        },
    })
}

use crate::api::{bad, err, require_admin, ApiResult, AppState, AuthUser};
use axum::{extract::State, http::StatusCode, Json};
use std::sync::Arc;

pub async fn status_h(State(_st): State<Arc<AppState>>, auth: AuthUser) -> ApiResult {
    require_admin(&auth)?;
    Ok(Json(status()))
}

/// Force-refresh the ASN database and good-bot ranges now
/// (admin, step-up gated like the GeoIP update).
pub async fn update_h(State(st): State<Arc<AppState>>, auth: AuthUser) -> ApiResult {
    require_admin(&auth)?;
    download_asn(&st.store.data_dir)
        .await
        .map_err(|e| err(StatusCode::BAD_GATEWAY, &format!("ASN database update failed: {e}")))?;
    fetch_bot_ranges(&st.store.data_dir)
        .await
        .map_err(|e| bad(&format!("bot ranges update failed: {e}")))?;
    st.store.audit(auth.id, "bot_data_update", "bot", 0);
    Ok(Json(status()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn secret_path_validation() {
        assert!(validate_secret_path("").is_ok());
        assert!(validate_secret_path("x7k2-panel").is_ok());
        assert!(validate_secret_path("abcdefgh").is_ok());
        assert!(validate_secret_path("short").is_err());
        assert!(validate_secret_path("HasUpper1").is_err());
        assert!(validate_secret_path("-leading1").is_err());
        assert!(validate_secret_path("trailing-").is_err());
        assert!(validate_secret_path("with/slash1").is_err());
        assert!(validate_secret_path("with space1").is_err());
        assert!(validate_secret_path(&"a".repeat(65)).is_err());
    }

    #[test]
    fn strip_secret_prefix_routing() {
        assert_eq!(strip_secret_prefix("/", ""), Some("/".into()));
        assert_eq!(strip_secret_prefix("/api/health", ""), Some("/api/health".into()));
        assert_eq!(strip_secret_prefix("/x7k2-panel", "x7k2-panel"), Some("/".into()));
        assert_eq!(strip_secret_prefix("/x7k2-panel/", "x7k2-panel"), Some("/".into()));
        assert_eq!(
            strip_secret_prefix("/x7k2-panel/api/health", "x7k2-panel"),
            Some("/api/health".into())
        );
        assert_eq!(strip_secret_prefix("/", "x7k2-panel"), None);
        assert_eq!(strip_secret_prefix("/api/health", "x7k2-panel"), None);
        assert_eq!(strip_secret_prefix("/x7k2-panelxyz", "x7k2-panel"), None);
        assert_eq!(strip_secret_prefix("/login", "x7k2-panel"), None);
    }

    #[test]
    fn verify_path_forms() {
        assert!(is_verify_path("/__ppm_challenge/verify", "", true));
        assert!(is_verify_path("/__ppm_challenge/verify", "x7k2-panel", false));
        assert!(is_verify_path(
            "/x7k2-panel/__ppm_challenge/verify",
            "x7k2-panel",
            true
        ));
        assert!(!is_verify_path("/__ppm_challenge/verify", "x7k2-panel", true));
        assert!(!is_verify_path("/x7k2-panel/__ppm_challenge/verify", "", true));
    }

    #[test]
    fn settings_normalize_merge_and_validation() {
        let existing = json!({
            "panel_secret_path": "x7k2-panel",
            "bot_protection_enabled": true,
            "ip_whitelist": ["3.15.4.254"],
        });
        // Omitted keys keep stored values.
        let mut obj = serde_json::Map::new();
        normalize_settings_keys(&mut obj, &existing).unwrap();
        assert_eq!(obj["panel_secret_path"], "x7k2-panel");
        assert_eq!(obj["bot_protection_enabled"], true);
        assert_eq!(obj["ip_whitelist"], json!(["3.15.4.254"]));
        // Explicit null resets.
        let mut obj = serde_json::Map::new();
        obj.insert("panel_secret_path".into(), Value::Null);
        normalize_settings_keys(&mut obj, &existing).unwrap();
        assert!(!obj.contains_key("panel_secret_path"));
        // Invalid values rejected.
        let mut obj = serde_json::Map::new();
        obj.insert("panel_secret_path".into(), json!("bad path!"));
        assert!(normalize_settings_keys(&mut obj, &existing).is_err());
        let mut obj = serde_json::Map::new();
        obj.insert("ip_whitelist".into(), json!(["all"]));
        assert!(normalize_settings_keys(&mut obj, &existing).is_err());
        let mut obj = serde_json::Map::new();
        obj.insert("decoy_redirect_url".into(), json!("javascript:alert(1)"));
        assert!(normalize_settings_keys(&mut obj, &existing).is_err());
        let mut obj = serde_json::Map::new();
        obj.insert("bot_challenge_difficulty".into(), json!("extreme"));
        assert!(normalize_settings_keys(&mut obj, &existing).is_err());
        // Defaults: bot off, hard, empty whitelist seed (no IP is
        // exempt on a fresh install), Google decoy.
        let cfg = StealthConfig::from_settings(&json!({}));
        assert!(!cfg.bot_enabled);
        assert_eq!(cfg.difficulty, Difficulty::Hard);
        assert!(cfg.ip_whitelist.is_empty());
        assert!(!cfg.is_whitelisted(ip(OWNER_IP)));
        assert_eq!(cfg.decoy_redirect_url, "https://www.google.com");
        // Existing installs keep their stored whitelist untouched.
        let cfg = StealthConfig::from_settings(&json!({
            "ip_whitelist": ["3.15.4.254"],
        }));
        assert_eq!(cfg.ip_whitelist, vec!["3.15.4.254".to_string()]);
        assert!(cfg.is_whitelisted(ip(OWNER_IP)));
        // Explicit empty whitelist means empty.
        let cfg = StealthConfig::from_settings(&json!({"ip_whitelist": []}));
        assert!(!cfg.is_whitelisted(ip(OWNER_IP)));
    }

    #[test]
    fn datacenter_classification_fixtures() {
        // Known hosting ASNs regardless of org name.
        assert!(is_datacenter(Some(16509), Some("Amazon.com, Inc.")));
        assert!(is_datacenter(Some(14061), Some("DigitalOcean, LLC")));
        assert!(is_datacenter(Some(24940), Some("Hetzner Online GmbH")));
        assert!(is_datacenter(Some(13335), Some("Cloudflare, Inc.")));
        // Keyword catch for unlisted ASNs.
        assert!(is_datacenter(Some(64500), Some("Example Web Hosting Ltd")));
        assert!(is_datacenter(Some(64501), Some("Foo Cloud Services")));
        assert!(is_datacenter(Some(64502), Some("Bar Datacenter BV")));
        // Residential ISPs pass.
        assert!(!is_datacenter(Some(7922), Some("Comcast Cable Communications")));
        assert!(!is_datacenter(Some(3320), Some("Deutsche Telekom AG")));
        assert!(!is_datacenter(None, None));
        assert!(!is_datacenter(Some(64503), Some("Regional Telecom Cooperative")));
    }

    #[test]
    fn bot_ua_detection() {
        assert!(obvious_bot_ua(None));
        assert!(obvious_bot_ua(Some("")));
        assert!(obvious_bot_ua(Some("curl/8.0.1")));
        assert!(obvious_bot_ua(Some(
            "Mozilla/5.0 HeadlessChrome/120.0 Safari/537.36"
        )));
        assert!(obvious_bot_ua(Some("python-requests/2.31")));
        assert!(!obvious_bot_ua(Some(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36"
        )));
    }

    #[test]
    fn good_bot_requires_range_and_ua() {
        let ranges = BotRanges {
            google: vec!["66.249.64.0/19".into()],
            bing: vec!["157.55.39.0/24".into()],
            cloudflare: vec!["173.245.48.0/20".into()],
            updated_at: None,
        };
        assert!(ranges.is_good_bot(
            ip("66.249.66.1"),
            Some("Mozilla/5.0 (compatible; Googlebot/2.1)")
        ));
        // Browser UA from a Google range is not Googlebot.
        assert!(!ranges.is_good_bot(ip("66.249.66.1"), Some("Mozilla/5.0 Chrome/120")));
        // Googlebot UA from elsewhere is a spoof.
        assert!(!ranges.is_good_bot(ip("8.8.8.8"), Some("Googlebot/2.1")));
        assert!(ranges.is_good_bot(ip("157.55.39.9"), Some("bingbot/2.0")));
        assert!(ranges.is_good_bot(ip("173.245.48.9"), Some("Cloudflare-Healthchecks")));
        assert!(!ranges.is_good_bot(ip("173.245.48.9"), Some("Mozilla/5.0 Chrome/120")));
    }

    #[test]
    fn ranges_parsing() {
        let doc = r#"{"prefixes":[{"ipv4Prefix":"66.249.64.0/19"},{"ipv6Prefix":"2001:4860:4801::/48"},{"ipv4Prefix":"bogus"}]}"#;
        let parsed = parse_prefixes_json(doc).unwrap();
        assert_eq!(parsed.len(), 2);
        assert!(parse_prefixes_json("{}").is_err());
        let lines = parse_cidr_lines("173.245.48.0/20\nnot-a-cidr\n103.21.244.0/22\n");
        assert_eq!(lines.len(), 2);
    }

    #[test]
    fn effective_ip_trust_rules() {
        // Loopback peer + XFF: trusted (login-limiter rule).
        assert_eq!(
            effective_client_ip(ip("127.0.0.1"), Some("3.15.4.253, 10.0.0.1"), None),
            ip("3.15.4.253")
        );
        // Remote peer cannot spoof XFF.
        assert_eq!(
            effective_client_ip(ip("8.8.8.8"), Some("3.15.4.254"), None),
            ip("8.8.8.8")
        );
        // CF-Connecting-IP ignored when peer is not a CF edge.
        assert_eq!(
            effective_client_ip(ip("8.8.8.8"), None, Some("3.15.4.254")),
            ip("8.8.8.8")
        );
    }

    fn test_crypto() -> Crypto {
        Crypto::from_master([7u8; 32])
    }

    #[test]
    fn signed_payload_roundtrip_and_tamper() {
        let crypto = test_crypto();
        let token = sign_payload(&crypto, "bot-pass", &json!({"ip": "1.2.3.4", "exp": 999}));
        let payload = verify_payload(&crypto, "bot-pass", &token).unwrap();
        assert_eq!(payload["ip"], "1.2.3.4");
        // Wrong context, tampered payload, tampered tag all fail.
        assert!(verify_payload(&crypto, "bot-challenge", &token).is_none());
        let (p, t) = token.split_once('.').unwrap();
        let forged = format!("{}.{}", b64url_encode(b"{\"ip\":\"5.6.7.8\",\"exp\":999}"), t);
        assert!(verify_payload(&crypto, "bot-pass", &forged).is_none());
        let forged = format!("{p}.{}", b64url_encode(&[0u8; 32]));
        assert!(verify_payload(&crypto, "bot-pass", &forged).is_none());
        assert!(verify_payload(&crypto, "bot-pass", "garbage").is_none());
    }

    #[test]
    fn pass_cookie_ip_bound_and_expiring() {
        let crypto = test_crypto();
        let payload =
            json!({"ip": "1.2.3.4", "host": "a.example.com", "exp": now_unix() + 3600});
        let value = sign_payload(&crypto, "bot-pass", &payload);
        let header = format!("other=x; {BOT_COOKIE}={value}; theme=dark");
        assert!(pass_cookie_valid(
            &crypto,
            Some(&header),
            ip("1.2.3.4"),
            "a.example.com"
        ));
        assert!(!pass_cookie_valid(
            &crypto,
            Some(&header),
            ip("5.6.7.8"),
            "a.example.com"
        ));
        // Host-bound: a pass minted for one host is worthless on another.
        assert!(!pass_cookie_valid(
            &crypto,
            Some(&header),
            ip("1.2.3.4"),
            "b.example.com"
        ));
        let expired = sign_payload(
            &crypto,
            "bot-pass",
            &json!({"ip": "1.2.3.4", "host": "a.example.com", "exp": now_unix() - 10}),
        );
        assert!(!pass_cookie_valid(
            &crypto,
            Some(&format!("{BOT_COOKIE}={expired}")),
            ip("1.2.3.4"),
            "a.example.com"
        ));
        assert!(!pass_cookie_valid(
            &crypto,
            None,
            ip("1.2.3.4"),
            "a.example.com"
        ));
    }

    #[test]
    fn challenge_token_is_single_use() {
        let now = now_unix();
        // Unique token per run of this test binary: the registry is
        // process-global and other tests run in parallel.
        let token = format!("single-use-test-{}", random_u64());
        assert!(consume_challenge_token(&token, now + 600, now));
        // Replay inside the TTL is refused, repeatedly.
        assert!(!consume_challenge_token(&token, now + 600, now));
        assert!(!consume_challenge_token(&token, now + 600, now + 599));
        // A different token is unaffected.
        let other = format!("single-use-test-{}", random_u64());
        assert!(consume_challenge_token(&other, now + 600, now));
        // After expiry the entry is pruned (the token itself is
        // rejected by the exp check in verify_challenge, so this
        // only proves the registry does not grow unboundedly).
        assert!(consume_challenge_token(&token, now + 1200, now + 601));
    }

    #[test]
    fn pow_check() {
        // Find a valid nonce at low difficulty, then verify the
        // checker accepts it and rejects a wrong one at high bits.
        let token = "test-token";
        let mut nonce = 0u64;
        while !pow_valid(token, nonce, 10) {
            nonce += 1;
        }
        assert!(pow_valid(token, nonce, 10));
        assert!(!pow_valid(token, nonce, 40));
        assert!(!pow_valid("other-token", nonce, 40));
    }

    #[test]
    fn puzzle_answer_hash_flow() {
        for _ in 0..50 {
            let p = make_puzzle();
            assert!(!p.expression.is_empty());
            let salt = "abcd1234";
            let crypto = test_crypto();
            let hash = puzzle_hash(&crypto, "a.example.com", salt, &p.answer.to_string());
            // Keyed + host-bound: wrong answer, wrong host, and the
            // old plain salted SHA-256 all differ.
            assert_ne!(
                hash,
                puzzle_hash(&crypto, "a.example.com", salt, &(p.answer + 1).to_string())
            );
            assert_ne!(
                hash,
                puzzle_hash(&crypto, "b.example.com", salt, &p.answer.to_string())
            );
            assert_ne!(
                hash,
                sha256_hex(format!("{salt}:{}", p.answer).as_bytes())
            );
            let svg = puzzle_svg(&p.expression);
            assert!(svg.starts_with("<svg"));
            assert!(svg.contains("<text"));
        }
    }

    #[test]
    fn asn_candidate_urls_monthly() {
        let urls = asn_candidate_urls(1_797_063_000); // 2026-12-12
        assert_eq!(
            urls[0],
            "https://download.db-ip.com/free/dbip-asn-lite-2026-12.mmdb.gz"
        );
        assert_eq!(
            urls[1],
            "https://download.db-ip.com/free/dbip-asn-lite-2026-11.mmdb.gz"
        );
    }

    #[test]
    fn asn_lookup_against_real_database_when_provided() {
        // Hermetic by default; set PPM_TEST_ASN_DB to a downloaded
        // dbip-asn-lite .mmdb to exercise the real record shape.
        let Ok(path) = std::env::var("PPM_TEST_ASN_DB") else {
            return;
        };
        let bytes = std::fs::read(&path).expect("read test asn db");
        let dir = std::env::temp_dir().join(format!("ppm-asn-real-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        install_asn_bytes(&dir, &bytes).expect("real DB-IP ASN file must install");
        // Owner's Amazon-range neighbour classifies datacenter;
        // loopback never does.
        assert!(ip_is_datacenter(ip("3.15.4.253")));
        assert!(!ip_is_datacenter(ip("127.0.0.1")));
        let (asn, org) = asn_lookup(ip("8.8.8.8")).expect("google dns has a record");
        assert_eq!(asn, Some(15169));
        assert!(org.is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
