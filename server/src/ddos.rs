//! DDoS protection (Wave I): per-IP and per-host token buckets,
//! per-IP in-flight connection caps, a violation ladder to temporary
//! IP bans, an IP/CIDR whitelist, and a recent-events ring the panel
//! polls for alerts (`GET /api/ddos/status`).
//!
//! Settings live in the settings JSON document (admin-editable via
//! the existing settings PUT; see `normalize_settings_keys`):
//!   ddos_enabled                    bool, default true
//!   ddos_rate_per_ip_per_minute     default 600
//!   ddos_burst_per_ip               default 120 (bucket capacity)
//!   ddos_rate_per_host_per_minute   default 6000
//!   ddos_max_connections_per_ip     default 100 (in-flight requests)
//!   ddos_ban_minutes                default 10
//!   ddos_whitelist                  [IP/CIDR], default [] (empty)
//!                                   when the key is absent; a stored
//!                                   value is kept as-is.
//!
//! Enforcement runs in the data plane (proxy.rs) after the proxy
//! host is resolved and before anything upstream — including the
//! SSL-forced redirect, so a plain-HTTP flood is counted too. ACME
//! challenges, redirection/dead/unknown hosts are not rate-limited
//! here (no upstream to protect). Exemptions, in order: protection
//! disabled globally, per-host `ddos_protection = false`, the
//! panel-managed host (FULLY exempt — the owner must never be
//! locked out of the panel by his own limiter; the login limiter
//! still guards the panel login itself), and whitelisted IPs.
//!
//! Violation ladder: every 100 rejected requests from one IP count
//! as one violation; 3 violations inside 10 minutes ban the IP for
//! `ddos_ban_minutes` (branded 403). Rejections before that are
//! branded 429 + Retry-After. A sustained hammer therefore bans
//! within ~300 rejected requests, while a brief legitimate burst
//! only ever sees 429s.
//!
//! Resource discipline: all state is in bounded in-memory maps
//! (per-IP and per-host buckets, bans, a 500-event ring), pruned on
//! the snapshot poller's existing 5s cadence (`maintenance_tick`
//! from main.rs) — no new always-on task, no per-request allocation
//! beyond counter updates. Settings are re-read from SQLite
//! (read-only, like errpage.rs) behind a 5s gate on the request
//! path, so changes made outside the settings endpoint (AI
//! assistant) apply within seconds; the settings endpoint also
//! applies them immediately (`apply_settings`).

use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::validate;

pub const OWNER_IP: &str = "3.15.4.254";
const EVENTS_CAP: usize = 500;
const REJECTS_PER_VIOLATION: u64 = 100;
const VIOLATIONS_TO_BAN: usize = 3;
const VIOLATION_WINDOW: Duration = Duration::from_secs(600);
const CONFIG_REFRESH_GATE_SECS: u64 = 5;
/// Hard cap on tracked per-IP states. A spoofed-source flood must
/// not grow this map without bound between prune ticks.
const MAX_IP_STATES: usize = 50_000;

// ---------- configuration ----------

#[derive(Debug, Clone, PartialEq)]
pub struct DdosConfig {
    pub enabled: bool,
    pub rate_per_ip_per_minute: u32,
    pub burst_per_ip: u32,
    pub rate_per_host_per_minute: u32,
    pub max_connections_per_ip: u32,
    pub ban_minutes: u32,
    pub whitelist: Vec<String>,
}

impl Default for DdosConfig {
    fn default() -> Self {
        DdosConfig {
            enabled: true,
            rate_per_ip_per_minute: 600,
            burst_per_ip: 120,
            rate_per_host_per_minute: 6000,
            max_connections_per_ip: 100,
            ban_minutes: 10,
            // Fresh installs start with an empty whitelist; a
            // stored `ddos_whitelist` value replaces this in
            // `from_settings` and is never wiped by the default.
            whitelist: Vec::new(),
        }
    }
}

/// (key, default, min, max) for the numeric settings.
const NUMERIC_KEYS: &[(&str, u32, u32, u32)] = &[
    ("ddos_rate_per_ip_per_minute", 600, 1, 10_000_000),
    ("ddos_burst_per_ip", 120, 1, 1_000_000),
    ("ddos_rate_per_host_per_minute", 6000, 1, 100_000_000),
    ("ddos_max_connections_per_ip", 100, 1, 100_000),
    ("ddos_ban_minutes", 10, 1, 10_080),
];

fn as_u32(value: &Value) -> Option<u32> {
    if let Some(n) = value.as_u64() {
        return u32::try_from(n).ok().or(Some(u32::MAX));
    }
    if let Some(n) = value.as_i64() {
        return u32::try_from(n).ok();
    }
    if let Some(s) = value.as_str() {
        return s.trim().parse::<u32>().ok();
    }
    None
}

impl DdosConfig {
    /// Read the effective config from a settings document: defaults
    /// for absent keys, clamps for out-of-range values, invalid
    /// whitelist entries dropped (the settings endpoint rejects them
    /// at write time; this is the belt-and-braces read path).
    pub fn from_settings(doc: &Value) -> DdosConfig {
        let mut cfg = DdosConfig::default();
        if let Some(v) = doc.get("ddos_enabled").and_then(|v| v.as_bool()) {
            cfg.enabled = v;
        }
        for (key, _default, min, max) in NUMERIC_KEYS {
            if let Some(v) = doc.get(*key).and_then(as_u32) {
                let clamped = v.clamp(*min, *max);
                match *key {
                    "ddos_rate_per_ip_per_minute" => cfg.rate_per_ip_per_minute = clamped,
                    "ddos_burst_per_ip" => cfg.burst_per_ip = clamped,
                    "ddos_rate_per_host_per_minute" => {
                        cfg.rate_per_host_per_minute = clamped
                    }
                    "ddos_max_connections_per_ip" => {
                        cfg.max_connections_per_ip = clamped
                    }
                    "ddos_ban_minutes" => cfg.ban_minutes = clamped,
                    _ => {}
                }
            }
        }
        if let Some(list) = doc.get("ddos_whitelist") {
            // Key present (even as an empty array) replaces the
            // seeded default entirely.
            cfg.whitelist = list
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
        self.whitelist.iter().any(|rule| validate::ip_matches(rule, ip))
    }

    pub fn summary(&self) -> Value {
        json!({
            "enabled": self.enabled,
            "rate_per_ip_per_minute": self.rate_per_ip_per_minute,
            "burst_per_ip": self.burst_per_ip,
            "rate_per_host_per_minute": self.rate_per_host_per_minute,
            "max_connections_per_ip": self.max_connections_per_ip,
            "ban_minutes": self.ban_minutes,
            "whitelist": self.whitelist,
        })
    }
}

/// One whitelist entry must be a plain IP or CIDR. "all" is rejected:
/// it would silently disable the protection for everyone.
pub fn validate_whitelist_entry(entry: &str) -> Result<(), String> {
    let s = entry.trim();
    if s.eq_ignore_ascii_case("all") {
        return Err("ddos_whitelist: \"all\" is not allowed".into());
    }
    validate::ip_or_cidr(s).map_err(|e| format!("ddos_whitelist: {e}"))
}

/// Settings-PUT normalization for the ddos_* keys, mirroring the
/// log-retention merge semantics in api.rs: a key omitted from the
/// PUT keeps its stored value, an explicit null removes it (back to
/// the default), explicit values are validated/clamped, and invalid
/// whitelist entries are rejected with 400 instead of stored.
pub fn normalize_settings_keys(
    obj: &mut serde_json::Map<String, Value>,
    existing_doc: &Value,
) -> Result<(), String> {
    // ddos_enabled: boolean only.
    match obj.get("ddos_enabled").cloned() {
        None => {
            if let Some(v) = existing_doc.get("ddos_enabled").and_then(|v| v.as_bool()) {
                obj.insert("ddos_enabled".into(), json!(v));
            }
        }
        Some(Value::Null) => {
            obj.remove("ddos_enabled");
        }
        Some(Value::Bool(_)) => {}
        Some(_) => return Err("ddos_enabled must be a boolean".into()),
    }
    for (key, _default, min, max) in NUMERIC_KEYS {
        match obj.get(*key).cloned() {
            None => {
                if let Some(v) = existing_doc.get(*key).and_then(as_u32) {
                    obj.insert(key.to_string(), json!(v.clamp(*min, *max)));
                }
            }
            Some(Value::Null) => {
                obj.remove(*key);
            }
            Some(value) => match as_u32(&value) {
                Some(v) => {
                    obj.insert(key.to_string(), json!(v.clamp(*min, *max)));
                }
                None => return Err(format!("{key} must be a positive integer")),
            },
        }
    }
    match obj.get("ddos_whitelist").cloned() {
        None => {
            if let Some(list) = existing_doc.get("ddos_whitelist") {
                obj.insert("ddos_whitelist".into(), list.clone());
            }
        }
        Some(Value::Null) => {
            obj.remove("ddos_whitelist");
        }
        Some(Value::Array(items)) => {
            if items.len() > 256 {
                return Err("ddos_whitelist: at most 256 entries".into());
            }
            let mut cleaned = Vec::with_capacity(items.len());
            for item in &items {
                let Some(s) = item.as_str() else {
                    return Err("ddos_whitelist: entries must be strings".into());
                };
                validate_whitelist_entry(s)?;
                cleaned.push(json!(s.trim()));
            }
            obj.insert("ddos_whitelist".into(), json!(cleaned));
        }
        Some(_) => return Err("ddos_whitelist must be an array of IPs/CIDRs".into()),
    }
    Ok(())
}

// ---------- runtime state ----------

#[derive(Debug, Clone, PartialEq)]
pub enum Decision {
    Allow,
    RateLimited { retry_after_secs: u64 },
    Banned { retry_after_secs: u64 },
}

struct Bucket {
    tokens: f64,
    last: Instant,
}

impl Bucket {
    fn new(capacity: f64, now: Instant) -> Self {
        Bucket { tokens: capacity, last: now }
    }

    /// Refill for the elapsed time, then try to spend one token.
    /// Returns Err(seconds until one token is available).
    fn take(&mut self, capacity: f64, refill_per_sec: f64, now: Instant) -> Result<(), u64> {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens = (self.tokens + elapsed * refill_per_sec).min(capacity);
        self.last = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            Ok(())
        } else if refill_per_sec > 0.0 {
            Err(((1.0 - self.tokens) / refill_per_sec).ceil().max(1.0) as u64)
        } else {
            Err(60)
        }
    }
}

struct IpState {
    bucket: Bucket,
    inflight: u32,
    rejects_since_violation: u64,
    violations: VecDeque<Instant>,
    banned_until: Option<Instant>,
    ban_reason: String,
    last_seen: Instant,
}

#[derive(Debug, Clone)]
pub struct DdosEvent {
    pub at: i64,
    pub ip: String,
    pub host: String,
    pub kind: &'static str, // "rate_limited" | "banned"
    pub count: u64,
}

pub struct DdosState {
    ips: HashMap<IpAddr, IpState>,
    hosts: HashMap<i64, Bucket>,
    events: VecDeque<DdosEvent>,
}

impl Default for DdosState {
    fn default() -> Self {
        DdosState {
            ips: HashMap::new(),
            hosts: HashMap::new(),
            events: VecDeque::new(),
        }
    }
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

impl DdosState {
    /// Record an event, aggregating consecutive rate-limit events
    /// for the same IP+host inside a minute into one counted entry
    /// so a flood cannot flush the whole ring with one attacker.
    fn record_event(&mut self, ip: IpAddr, host: &str, kind: &'static str, at: i64) {
        if kind == "rate_limited" {
            if let Some(last) = self.events.back_mut() {
                if last.kind == kind
                    && last.ip == ip.to_string()
                    && last.host == host
                    && at - last.at < 60
                {
                    last.count += 1;
                    return;
                }
            }
        }
        self.events.push_back(DdosEvent {
            at,
            ip: ip.to_string(),
            host: host.to_string(),
            kind,
            count: 1,
        });
        while self.events.len() > EVENTS_CAP {
            self.events.pop_front();
        }
    }

    /// One rejected request: advance the violation ladder. Returns
    /// true when this rejection triggered a fresh ban.
    fn record_reject(
        &mut self,
        cfg: &DdosConfig,
        ip: IpAddr,
        host: &str,
        now: Instant,
    ) -> bool {
        let at = now_unix();
        self.record_event(ip, host, "rate_limited", at);
        let Some(state) = self.ips.get_mut(&ip) else {
            return false;
        };
        state.rejects_since_violation += 1;
        if state.rejects_since_violation < REJECTS_PER_VIOLATION {
            return false;
        }
        state.rejects_since_violation = 0;
        state.violations.push_back(now);
        while let Some(front) = state.violations.front() {
            if now.saturating_duration_since(*front) > VIOLATION_WINDOW {
                state.violations.pop_front();
            } else {
                break;
            }
        }
        if state.violations.len() >= VIOLATIONS_TO_BAN
            && state.banned_until.map(|t| t <= now).unwrap_or(true)
        {
            state.banned_until =
                Some(now + Duration::from_secs(cfg.ban_minutes as u64 * 60));
            state.ban_reason = format!(
                "{VIOLATIONS_TO_BAN} rate-limit violations in {} minutes",
                VIOLATION_WINDOW.as_secs() / 60
            );
            state.violations.clear();
            self.record_event(ip, host, "banned", at);
            return true;
        }
        false
    }

    /// The enforcement decision for one request. On Allow the IP's
    /// in-flight count is charged; the caller MUST pair it with
    /// `release` at session end (proxy logging phase). The bool is
    /// true exactly on the request that transitions the IP into a
    /// ban (for one-shot audit/alerting).
    /// Make room for a new IP state under the cap by evicting the
    /// oldest idle, unbanned, no-inflight entries (batch eviction
    /// to 90% so a flood does not rescan per request). Active bans
    /// and in-flight accounting are never evicted. False = map is
    /// full of unevictable state; caller sheds the request without
    /// inserting (bounded memory beats tracking a new source).
    fn ensure_ip_capacity(&mut self, ip: IpAddr, now: Instant, cap: usize) -> bool {
        if self.ips.contains_key(&ip) || self.ips.len() < cap {
            return true;
        }
        let target = cap.saturating_mul(9) / 10;
        let mut evictable: Vec<(Instant, IpAddr)> = self
            .ips
            .iter()
            .filter(|(_, st)| {
                st.inflight == 0 && st.banned_until.map(|t| t <= now).unwrap_or(true)
            })
            .map(|(addr, st)| (st.last_seen, *addr))
            .collect();
        evictable.sort_by_key(|(seen, _)| *seen);
        for (_, addr) in evictable {
            if self.ips.len() <= target {
                break;
            }
            self.ips.remove(&addr);
        }
        self.ips.len() < cap
    }

    pub fn check(
        &mut self,
        cfg: &DdosConfig,
        ip: IpAddr,
        host_id: i64,
        host_name: &str,
        host_rate_override: Option<u32>,
        now: Instant,
    ) -> (Decision, bool) {
        if !cfg.enabled || cfg.is_whitelisted(ip) {
            return (Decision::Allow, false);
        }
        if !self.ensure_ip_capacity(ip, now, MAX_IP_STATES) {
            return (Decision::RateLimited { retry_after_secs: 1 }, false);
        }
        let burst = cfg.burst_per_ip.max(1) as f64;
        let state = self.ips.entry(ip).or_insert_with(|| IpState {
            bucket: Bucket::new(burst, now),
            inflight: 0,
            rejects_since_violation: 0,
            violations: VecDeque::new(),
            banned_until: None,
            ban_reason: String::new(),
            last_seen: now,
        });
        state.last_seen = now;

        // Active ban: hard 403 until it expires. Requests during a
        // ban do not extend it and do not feed the ladder.
        if let Some(until) = state.banned_until {
            if until > now {
                return (
                    Decision::Banned {
                        retry_after_secs: until
                            .saturating_duration_since(now)
                            .as_secs()
                            .max(1),
                    },
                    false,
                );
            }
            state.banned_until = None;
        }

        // In-flight connection cap.
        if state.inflight >= cfg.max_connections_per_ip {
            let banned_now = self.record_reject(cfg, ip, host_name, now);
            if banned_now {
                return (
                    Decision::Banned {
                        retry_after_secs: cfg.ban_minutes as u64 * 60,
                    },
                    true,
                );
            }
            return (Decision::RateLimited { retry_after_secs: 1 }, false);
        }

        // Per-IP token bucket.
        let refill = cfg.rate_per_ip_per_minute as f64 / 60.0;
        if let Err(retry) = state.bucket.take(burst, refill, now) {
            let banned_now = self.record_reject(cfg, ip, host_name, now);
            if banned_now {
                return (
                    Decision::Banned {
                        retry_after_secs: cfg.ban_minutes as u64 * 60,
                    },
                    true,
                );
            }
            return (Decision::RateLimited { retry_after_secs: retry }, false);
        }

        // Per-host token bucket (capacity = one minute of rate, so
        // a quiet host can absorb a short legitimate burst).
        let host_rate = host_rate_override
            .filter(|r| *r > 0)
            .unwrap_or(cfg.rate_per_host_per_minute)
            .max(1);
        let host_bucket = self
            .hosts
            .entry(host_id)
            .or_insert_with(|| Bucket::new(host_rate as f64, now));
        if let Err(retry) =
            host_bucket.take(host_rate as f64, host_rate as f64 / 60.0, now)
        {
            // Refund the per-IP token: the IP did nothing wrong.
            // A host-bucket rejection (other clients flooded the
            // host) must NOT advance this IP's violation ladder
            // toward a ban — only its own excess does that.
            if let Some(state) = self.ips.get_mut(&ip) {
                state.bucket.tokens = (state.bucket.tokens + 1.0).min(burst);
            }
            self.record_event(ip, host_name, "rate_limited", now_unix());
            return (Decision::RateLimited { retry_after_secs: retry }, false);
        }

        if let Some(state) = self.ips.get_mut(&ip) {
            state.inflight += 1;
        }
        (Decision::Allow, false)
    }

    pub fn release(&mut self, ip: IpAddr) {
        if let Some(state) = self.ips.get_mut(&ip) {
            state.inflight = state.inflight.saturating_sub(1);
        }
    }

    pub fn unban(&mut self, ip: IpAddr) -> bool {
        match self.ips.get_mut(&ip) {
            Some(state) if state.banned_until.is_some() => {
                state.banned_until = None;
                state.violations.clear();
                state.rejects_since_violation = 0;
                true
            }
            _ => false,
        }
    }

    /// Drop idle state: IPs unseen for 15 minutes with no in-flight
    /// requests and no active ban, and host buckets idle for an
    /// hour. Called from the 5s poller cadence in main.rs.
    pub fn prune(&mut self, now: Instant) {
        self.ips.retain(|_, s| {
            s.inflight > 0
                || s.banned_until.map(|t| t > now).unwrap_or(false)
                || now.saturating_duration_since(s.last_seen) < Duration::from_secs(900)
        });
        self.hosts
            .retain(|_, b| now.saturating_duration_since(b.last) < Duration::from_secs(3600));
    }

    pub fn status_json(&self, cfg: &DdosConfig, now: Instant) -> Value {
        let at = now_unix();
        let mut bans: Vec<Value> = self
            .ips
            .iter()
            .filter_map(|(ip, s)| {
                let until = s.banned_until.filter(|t| *t > now)?;
                Some(json!({
                    "ip": ip.to_string(),
                    "until": at + until.saturating_duration_since(now).as_secs() as i64,
                    "reason": s.ban_reason,
                }))
            })
            .collect();
        bans.sort_by(|a, b| a["ip"].as_str().cmp(&b["ip"].as_str()));
        let hour_ago = at - 3600;
        let (mut rate_limited_1h, mut banned_1h) = (0u64, 0u64);
        for e in &self.events {
            if e.at >= hour_ago {
                match e.kind {
                    "rate_limited" => rate_limited_1h += e.count,
                    "banned" => banned_1h += e.count,
                    _ => {}
                }
            }
        }
        json!({
            "enabled": cfg.enabled,
            "settings": cfg.summary(),
            "active_bans": bans,
            "events": self.events.iter().rev().take(100).map(|e| json!({
                "at": e.at, "ip": e.ip, "host": e.host,
                "kind": e.kind, "count": e.count,
            })).collect::<Vec<_>>(),
            "counters": {
                "rate_limited_1h": rate_limited_1h,
                "banned_1h": banned_1h,
            },
        })
    }
}

// ---------- process-wide state + config ----------

fn state() -> &'static Mutex<DdosState> {
    static STATE: OnceLock<Mutex<DdosState>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(DdosState::default()))
}

fn config() -> &'static RwLock<DdosConfig> {
    static CONFIG: OnceLock<RwLock<DdosConfig>> = OnceLock::new();
    CONFIG.get_or_init(|| RwLock::new(DdosConfig::default()))
}

fn data_dir_cell() -> &'static RwLock<Option<PathBuf>> {
    static DIR: OnceLock<RwLock<Option<PathBuf>>> = OnceLock::new();
    DIR.get_or_init(|| RwLock::new(None))
}

static LAST_CONFIG_REFRESH: AtomicU64 = AtomicU64::new(0);
static REFRESHING: AtomicBool = AtomicBool::new(false);

/// Boot: remember the data dir and load the stored settings once.
pub fn init(data_dir: &Path) {
    *data_dir_cell().write().unwrap() = Some(data_dir.to_path_buf());
    if let Some(cfg) = read_config(data_dir) {
        *config().write().unwrap() = cfg;
    }
    LAST_CONFIG_REFRESH.store(now_unix() as u64, Ordering::Relaxed);
}

/// Apply a settings document immediately (settings endpoint).
pub fn apply_settings(doc: &Value) {
    *config().write().unwrap() = DdosConfig::from_settings(doc);
    LAST_CONFIG_REFRESH.store(now_unix() as u64, Ordering::Relaxed);
}

/// Read the settings document straight from SQLite (read-only; the
/// data plane holds no Store handle — same pattern as errpage.rs).
fn read_config(data_dir: &Path) -> Option<DdosConfig> {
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
    Some(DdosConfig::from_settings(&doc))
}

/// Opportunistic config refresh behind a 5s gate, called from the
/// request path. One request per gate window pays a small SQLite
/// read; everyone else sees the cached config.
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
            *config().write().unwrap() = cfg;
        }
    }
    REFRESHING.store(false, Ordering::Relaxed);
}

/// Data-plane entry point (proxy.rs). Per-host opt-out and the
/// panel-managed exemption are decided by the caller, which knows
/// the routed host; whitelist/global-enable live here. The bool
/// reports whether an in-flight connection slot was charged (only
/// then must the caller pair the Allow with `release`).
pub fn check(
    ip: IpAddr,
    host_id: i64,
    host_name: &str,
    host_rate_override: Option<u32>,
) -> (Decision, bool) {
    maybe_refresh_config();
    let cfg = config().read().unwrap().clone();
    if !cfg.enabled || cfg.is_whitelisted(ip) {
        return (Decision::Allow, false);
    }
    let (decision, fresh_ban) = state().lock().unwrap().check(
        &cfg,
        ip,
        host_id,
        host_name,
        host_rate_override,
        Instant::now(),
    );
    if fresh_ban {
        // Audit the ban transition once (user_id 0 = system). The
        // audit table has no IP column; the IP lives in the events
        // ring/status API.
        audit_ban(ip);
    }
    let charged = decision == Decision::Allow;
    (decision, charged)
}

fn audit_ban(ip: IpAddr) {
    let dir = data_dir_cell().read().unwrap().clone();
    let Some(dir) = dir else { return };
    if let Ok(conn) = rusqlite::Connection::open(dir.join("database.sqlite")) {
        let _ = conn.execute(
            "INSERT INTO audit_log (user_id, action, resource, resource_id, created_at)
             VALUES (0, 'ddos_ban', 'ddos', 0, ?1)",
            rusqlite::params![now_unix()],
        );
    }
    log::warn!("ddos: banned {ip}");
}

pub fn release(ip: IpAddr) {
    state().lock().unwrap().release(ip);
}

/// True when `ip` is under an active ban right now (phase 5
/// pre-TLS filter, conn.rs). Mirrors `check`: protection disabled
/// or whitelisted means not banned, so the pre-TLS drop never
/// diverges from the L7 decision.
pub fn is_banned(ip: IpAddr) -> bool {
    maybe_refresh_config();
    let cfg = config().read().unwrap().clone();
    if !cfg.enabled || cfg.is_whitelisted(ip) {
        return false;
    }
    let now = Instant::now();
    state()
        .lock()
        .unwrap()
        .ips
        .get(&ip)
        .and_then(|s| s.banned_until)
        .map(|until| until > now)
        .unwrap_or(false)
}

/// 5s poller cadence (main.rs): prune idle state.
pub fn maintenance_tick() {
    state().lock().unwrap().prune(Instant::now());
}

pub fn current_config() -> DdosConfig {
    config().read().unwrap().clone()
}

pub fn status() -> Value {
    maybe_refresh_config();
    let cfg = current_config();
    state().lock().unwrap().status_json(&cfg, Instant::now())
}

pub fn unban(ip: IpAddr) -> bool {
    state().lock().unwrap().unban(ip)
}

// ---------- API handlers ----------

use crate::api::{bad, require_admin, ApiResult, AppState, AuthUser};
use axum::{extract::State, Json};
use std::sync::Arc;

pub async fn status_h(State(_st): State<Arc<AppState>>, auth: AuthUser) -> ApiResult {
    require_admin(&auth)?;
    Ok(Json(status()))
}

pub async fn unban_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
    Json(body): Json<Value>,
) -> ApiResult {
    require_admin(&auth)?;
    let raw = body["ip"].as_str().unwrap_or("").trim();
    let ip: IpAddr = raw
        .parse()
        .map_err(|_| bad("ip: not a valid IP address"))?;
    let was_banned = unban(ip);
    st.store.audit(auth.id, "ddos_unban", "ddos", 0);
    Ok(Json(json!({ "ip": ip.to_string(), "unbanned": was_banned })))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> DdosConfig {
        DdosConfig {
            enabled: true,
            rate_per_ip_per_minute: 60, // 1/sec refill
            burst_per_ip: 5,
            rate_per_host_per_minute: 6000,
            max_connections_per_ip: 100,
            ban_minutes: 10,
            whitelist: vec!["203.0.113.7".into(), "10.0.0.0/8".into()],
        }
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn token_bucket_burst_then_refill() {
        let cfg = cfg();
        let mut st = DdosState::default();
        let t0 = Instant::now();
        // Burst capacity 5: five pass, sixth is limited.
        for _ in 0..5 {
            assert_eq!(
                st.check(&cfg, ip("8.8.8.8"), 1, "a.example.com", None, t0).0,
                Decision::Allow
            );
            st.release(ip("8.8.8.8"));
        }
        match st.check(&cfg, ip("8.8.8.8"), 1, "a.example.com", None, t0).0 {
            Decision::RateLimited { retry_after_secs } => {
                assert_eq!(retry_after_secs, 1)
            }
            other => panic!("expected rate limited, got {other:?}"),
        }
        // 3 seconds later 3 tokens have refilled (1/sec).
        let t1 = t0 + Duration::from_secs(3);
        for _ in 0..3 {
            assert_eq!(
                st.check(&cfg, ip("8.8.8.8"), 1, "a.example.com", None, t1).0,
                Decision::Allow
            );
            st.release(ip("8.8.8.8"));
        }
        assert!(matches!(
            st.check(&cfg, ip("8.8.8.8"), 1, "a.example.com", None, t1).0,
            Decision::RateLimited { .. }
        ));
    }

    #[test]
    fn whitelist_ip_and_cidr_always_pass() {
        let cfg = cfg();
        let mut st = DdosState::default();
        let t0 = Instant::now();
        for _ in 0..50 {
            assert_eq!(
                st.check(&cfg, ip("203.0.113.7"), 1, "a.example.com", None, t0).0,
                Decision::Allow
            );
            assert_eq!(
                st.check(&cfg, ip("10.9.8.7"), 1, "a.example.com", None, t0).0,
                Decision::Allow
            );
        }
        // Whitelisted traffic is not even tracked.
        assert!(st.ips.is_empty());
        assert!(cfg.is_whitelisted(ip("10.255.0.1")));
        assert!(!cfg.is_whitelisted(ip("11.0.0.1")));
    }

    #[test]
    fn violation_ladder_bans_then_unban_and_expiry() {
        let mut cfg = cfg();
        cfg.burst_per_ip = 1;
        cfg.rate_per_ip_per_minute = 1; // negligible refill
        let mut st = DdosState::default();
        let t0 = Instant::now();
        assert_eq!(
            st.check(&cfg, ip("8.8.4.4"), 1, "a.example.com", None, t0).0,
            Decision::Allow
        );
        st.release(ip("8.8.4.4"));
        // 300 rejects = 3 violations = ban.
        let mut decision = Decision::Allow;
        for _ in 0..300 {
            decision = st.check(&cfg, ip("8.8.4.4"), 1, "a.example.com", None, t0).0;
        }
        match decision {
            Decision::Banned { retry_after_secs } => {
                assert_eq!(retry_after_secs, 600)
            }
            other => panic!("expected banned, got {other:?}"),
        }
        // Still banned a minute later; ban does not extend.
        assert!(matches!(
            st.check(
                &cfg,
                ip("8.8.4.4"),
                1,
                "a.example.com",
                None,
                t0 + Duration::from_secs(60)
            ).0,
            Decision::Banned { retry_after_secs: 540 }
        ));
        // Events + counters recorded.
        let status = st.status_json(&cfg, t0);
        assert_eq!(status["active_bans"].as_array().unwrap().len(), 1);
        assert_eq!(status["active_bans"][0]["ip"], json!("8.8.4.4"));
        assert_eq!(status["counters"]["banned_1h"], json!(1));
        assert!(status["counters"]["rate_limited_1h"].as_u64().unwrap() >= 300);
        // Unban restores access (bucket refilled by then / new burst
        // is not granted, so move time forward past a refill).
        assert!(st.unban(ip("8.8.4.4")));
        assert!(!st.unban(ip("8.8.4.4")));
        assert_eq!(
            st.check(
                &cfg,
                ip("8.8.4.4"),
                1,
                "a.example.com",
                None,
                t0 + Duration::from_secs(3600)
            ).0,
            Decision::Allow
        );
    }

    #[test]
    fn connection_cap() {
        let mut cfg = cfg();
        cfg.max_connections_per_ip = 2;
        cfg.burst_per_ip = 1000;
        let mut st = DdosState::default();
        let t0 = Instant::now();
        assert_eq!(st.check(&cfg, ip("8.8.8.8"), 1, "h", None, t0).0, Decision::Allow);
        assert_eq!(st.check(&cfg, ip("8.8.8.8"), 1, "h", None, t0).0, Decision::Allow);
        assert!(matches!(
            st.check(&cfg, ip("8.8.8.8"), 1, "h", None, t0).0,
            Decision::RateLimited { .. }
        ));
        st.release(ip("8.8.8.8"));
        assert_eq!(st.check(&cfg, ip("8.8.8.8"), 1, "h", None, t0).0, Decision::Allow);
    }

    #[test]
    fn per_host_bucket_and_override() {
        let mut cfg = cfg();
        cfg.burst_per_ip = 100_000;
        cfg.rate_per_ip_per_minute = 100_000;
        cfg.rate_per_host_per_minute = 3; // capacity 3
        let mut st = DdosState::default();
        let t0 = Instant::now();
        for i in 0..3 {
            let client = ip(&format!("8.8.8.{i}"));
            assert_eq!(st.check(&cfg, client, 7, "h", None, t0).0, Decision::Allow);
            st.release(client);
        }
        assert!(matches!(
            st.check(&cfg, ip("8.8.9.9"), 7, "h", None, t0).0,
            Decision::RateLimited { .. }
        ));
        // A different host has its own bucket.
        assert_eq!(
            st.check(&cfg, ip("8.8.9.9"), 8, "h2", None, t0).0,
            Decision::Allow
        );
        // Per-host override replaces the global host rate.
        let mut st2 = DdosState::default();
        for i in 0..10 {
            let client = ip(&format!("9.9.9.{i}"));
            assert_eq!(
                st2.check(&cfg, client, 7, "h", Some(1000), t0).0,
                Decision::Allow
            );
            st2.release(client);
        }
    }

    #[test]
    fn host_bucket_rejects_do_not_advance_ip_ban() {
        let mut cfg = cfg();
        cfg.burst_per_ip = 100_000;
        cfg.rate_per_ip_per_minute = 100_000;
        cfg.rate_per_host_per_minute = 1; // host bucket empty after 1
        let mut st = DdosState::default();
        let t0 = Instant::now();
        assert_eq!(
            st.check(&cfg, ip("8.8.8.1"), 7, "h", None, t0).0,
            Decision::Allow
        );
        st.release(ip("8.8.8.1"));
        // 350 host-bucket rejects for an innocent IP: never a ban,
        // violation ladder untouched.
        for _ in 0..350 {
            assert!(matches!(
                st.check(&cfg, ip("8.8.9.9"), 7, "h", None, t0).0,
                Decision::RateLimited { .. }
            ));
        }
        let state = &st.ips[&ip("8.8.9.9")];
        assert_eq!(state.rejects_since_violation, 0);
        assert!(state.violations.is_empty());
        assert!(state.banned_until.is_none());
    }

    #[test]
    fn ip_map_cap_evicts_oldest_idle_never_banned() {
        let mut st = DdosState::default();
        let t0 = Instant::now();
        let mk = |seen: Instant, banned: bool| IpState {
            bucket: Bucket::new(5.0, seen),
            inflight: 0,
            rejects_since_violation: 0,
            violations: VecDeque::new(),
            banned_until: banned.then(|| seen + Duration::from_secs(600)),
            ban_reason: String::new(),
            last_seen: seen,
        };
        for i in 0..10u8 {
            st.ips.insert(
                ip(&format!("8.8.8.{i}")),
                mk(t0 + Duration::from_secs(i as u64), i == 0),
            );
        }
        // Cap 10, new IP: oldest idle evicted, banned oldest kept.
        assert!(st.ensure_ip_capacity(ip("9.9.9.9"), t0, 10));
        assert!(st.ips.contains_key(&ip("8.8.8.0")), "active ban kept");
        assert!(!st.ips.contains_key(&ip("8.8.8.1")), "oldest idle evicted");
        assert!(st.ips.len() < 10);
        // All unevictable: refuse rather than grow.
        for state in st.ips.values_mut() {
            state.banned_until = Some(t0 + Duration::from_secs(600));
        }
        let len = st.ips.len();
        assert!(!st.ensure_ip_capacity(ip("9.9.9.9"), t0, len));
        assert_eq!(st.ips.len(), len);
    }

    #[test]
    fn disabled_protection_allows_everything() {
        let mut cfg = cfg();
        cfg.enabled = false;
        cfg.burst_per_ip = 1;
        let mut st = DdosState::default();
        let t0 = Instant::now();
        for _ in 0..20 {
            assert_eq!(
                st.check(&cfg, ip("8.8.8.8"), 1, "h", None, t0).0,
                Decision::Allow
            );
        }
    }

    #[test]
    fn settings_defaults_clamps_and_whitelist_seed() {
        // Absent keys: defaults, and the whitelist seed is empty —
        // no IP is exempt on a fresh install.
        let cfg = DdosConfig::from_settings(&json!({}));
        assert_eq!(cfg, DdosConfig::default());
        assert!(cfg.whitelist.is_empty());
        assert!(!cfg.is_whitelisted(ip(OWNER_IP)));

        // Existing installs keep their stored whitelist untouched.
        let cfg = DdosConfig::from_settings(&json!({
            "ddos_whitelist": ["3.15.4.254"],
        }));
        assert_eq!(cfg.whitelist, vec!["3.15.4.254".to_string()]);

        // Explicit empty whitelist stays empty; values clamp.
        let cfg = DdosConfig::from_settings(&json!({
            "ddos_enabled": false,
            "ddos_rate_per_ip_per_minute": 0,
            "ddos_ban_minutes": 999_999,
            "ddos_whitelist": [],
        }));
        assert!(!cfg.enabled);
        assert_eq!(cfg.rate_per_ip_per_minute, 1);
        assert_eq!(cfg.ban_minutes, 10_080);
        assert!(cfg.whitelist.is_empty());

        // Invalid entries dropped on read; numeric strings accepted.
        let cfg = DdosConfig::from_settings(&json!({
            "ddos_burst_per_ip": "42",
            "ddos_whitelist": ["10.0.0.0/8", "nonsense", "all", " 192.168.1.1 "],
        }));
        assert_eq!(cfg.burst_per_ip, 42);
        assert_eq!(cfg.whitelist, vec!["10.0.0.0/8", "192.168.1.1"]);
    }

    #[test]
    fn settings_normalize_merge_and_validation() {
        let existing = json!({
            "ddos_enabled": false,
            "ddos_rate_per_ip_per_minute": 300,
            "ddos_whitelist": ["10.0.0.0/8"],
        });
        // Omitted keys survive; explicit values clamp.
        let mut obj = json!({ "ddos_burst_per_ip": 0 })
            .as_object()
            .unwrap()
            .clone();
        normalize_settings_keys(&mut obj, &existing).unwrap();
        assert_eq!(obj["ddos_enabled"], json!(false));
        assert_eq!(obj["ddos_rate_per_ip_per_minute"], json!(300));
        assert_eq!(obj["ddos_burst_per_ip"], json!(1));
        assert_eq!(obj["ddos_whitelist"], json!(["10.0.0.0/8"]));

        // Explicit null removes (back to default).
        let mut obj = json!({ "ddos_whitelist": null })
            .as_object()
            .unwrap()
            .clone();
        normalize_settings_keys(&mut obj, &existing).unwrap();
        assert!(!obj.contains_key("ddos_whitelist"));

        // Invalid whitelist entries rejected.
        for bad_list in [
            json!(["999.1.1.1"]),
            json!(["all"]),
            json!(["10.0.0.0/33"]),
            json!([42]),
        ] {
            let mut obj = json!({ "ddos_whitelist": bad_list })
                .as_object()
                .unwrap()
                .clone();
            assert!(normalize_settings_keys(&mut obj, &existing).is_err());
        }
        // Non-boolean enabled / non-numeric rate rejected.
        let mut obj = json!({ "ddos_enabled": "yes" })
            .as_object()
            .unwrap()
            .clone();
        assert!(normalize_settings_keys(&mut obj, &existing).is_err());
        let mut obj = json!({ "ddos_ban_minutes": "soon" })
            .as_object()
            .unwrap()
            .clone();
        assert!(normalize_settings_keys(&mut obj, &existing).is_err());
    }

    #[test]
    fn prune_drops_idle_state() {
        let cfg = cfg();
        let mut st = DdosState::default();
        let t0 = Instant::now();
        assert_eq!(st.check(&cfg, ip("8.8.8.8"), 1, "h", None, t0).0, Decision::Allow);
        st.release(ip("8.8.8.8"));
        st.prune(t0 + Duration::from_secs(60));
        assert_eq!(st.ips.len(), 1);
        st.prune(t0 + Duration::from_secs(3600));
        assert!(st.ips.is_empty());
        assert!(st.hosts.is_empty());
    }
}
