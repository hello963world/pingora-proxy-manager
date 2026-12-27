//! Connection hardening (phase 5 part 1, 0.1.7): pre-TLS
//! connection filtering, downstream timeouts and downstream TCP
//! connection caps, on Pingora 0.9.1's `connection_filter` feature
//! (`pingora::listeners::ConnectionFilter`, invoked after TCP
//! accept and before the TLS handshake) and `HttpServerOptions` /
//! `ServerSession` timeout setters.
//!
//! Settings live in the settings JSON document (admin-editable via
//! the existing settings PUT, same merge semantics as ddos.rs):
//!   conn_pre_tls_reject_enabled      bool, default true
//!   conn_filter_access_list_deny     bool, default false
//!   conn_max_connections             default 0 (unlimited)
//!   conn_max_connections_per_ip      default 0 (unlimited)
//!   downstream_read_timeout_secs     default 60 (Pingora's own
//!                                    H1 default; 0 disables)
//!   downstream_write_timeout_secs    default 0 (none, as before)
//!   downstream_min_send_rate_bps     default 0 (none, as before)
//!   downstream_keepalive_request_limit  default 0 (none, as before)
//!   downstream_h2_idle_timeout_secs  default 0 (none, as before)
//!
//! Defaults preserve pre-0.1.7 behaviour exactly, except that an IP
//! under an active DDoS ban is now also dropped before the TLS
//! handshake instead of only receiving the branded 403 after it.
//! The DDoS whitelist exempts an IP from every pre-TLS rejection
//! and from the connection caps, so a whitelisted operator can
//! never be locked out of the panel by this layer.
//!
//! Access lists are per-host and the host is unknown before TLS
//! (no SNI/Host yet), so pre-TLS access-list rejection is
//! deliberately conservative:
//!   * Always: reject when every enabled proxy host carries an
//!     access list whose IP leg hard-fails this IP (no
//!     satisfy-any auth rescue) and no redirection/dead host is
//!     enabled — the connection could only ever receive 403.
//!   * Opt-in (`conn_filter_access_list_deny`): reject when an
//!     explicit "deny" client rule in any attached access list
//!     matches, even though that also blocks other hosts
//!     (including the panel) for that IP. Off by default.
//!
//! Connection caps are counted in the filter at accept time.
//! Pingora 0.9.1 has no connection-close callback, so entries are
//! reconciled from the session hooks (early_request_filter /
//! logging / persist_connection_context in proxy.rs) and swept:
//! a connection that never starts a session (failed handshake,
//! idle pre-header) is dropped from the count after 90s, an
//! H1 keepalive-idle connection after 90s (the server closes it
//! at the 60s keepalive timeout), and a finished non-reusable
//! session after a 10s grace. An idle HTTP/2 connection is
//! therefore counted while streams are active and for a short
//! grace after; `downstream_h2_idle_timeout_secs` bounds how
//! long it can sit idle at all.
//!
//! `downstream_keepalive_request_limit` and
//! `downstream_h2_idle_timeout_secs` ride in `HttpServerOptions`,
//! which Pingora takes per service at boot — changing them needs
//! a restart (the panel says so). Read/write/min-send-rate are
//! applied per session in `early_request_filter`, so they apply
//! hot; note the request-header read itself still uses Pingora's
//! built-in 60s H1 read timeout, because no hook runs before the
//! header is read in Pingora 0.9.1.

use async_trait::async_trait;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::access;
use crate::model::Snapshot;
use crate::proxy::SharedSnapshot;
use crate::validate;

const CONFIG_REFRESH_GATE_SECS: u64 = 5;
/// How long a counted connection with no session, or an idle
/// keepalive connection, stays in the cap count (see module docs).
const PENDING_SWEEP: Duration = Duration::from_secs(90);
const IDLE_SWEEP: Duration = Duration::from_secs(10);

// ---------- configuration ----------

#[derive(Debug, Clone, PartialEq)]
pub struct ConnConfig {
    pub pre_tls_reject_enabled: bool,
    pub access_list_deny: bool,
    pub max_connections: u32,
    pub max_connections_per_ip: u32,
    pub read_timeout_secs: u32,
    pub write_timeout_secs: u32,
    pub min_send_rate_bps: u32,
    pub keepalive_request_limit: u32,
    pub h2_idle_timeout_secs: u32,
}

impl Default for ConnConfig {
    fn default() -> Self {
        ConnConfig {
            pre_tls_reject_enabled: true,
            access_list_deny: false,
            max_connections: 0,
            max_connections_per_ip: 0,
            // Pingora's built-in H1 downstream read timeout.
            read_timeout_secs: 60,
            write_timeout_secs: 0,
            min_send_rate_bps: 0,
            keepalive_request_limit: 0,
            h2_idle_timeout_secs: 0,
        }
    }
}

impl ConnConfig {
    pub fn caps_enabled(&self) -> bool {
        self.max_connections > 0 || self.max_connections_per_ip > 0
    }

    pub fn from_settings(doc: &Value) -> ConnConfig {
        let mut cfg = ConnConfig::default();
        if let Some(v) = doc
            .get("conn_pre_tls_reject_enabled")
            .and_then(|v| v.as_bool())
        {
            cfg.pre_tls_reject_enabled = v;
        }
        if let Some(v) = doc
            .get("conn_filter_access_list_deny")
            .and_then(|v| v.as_bool())
        {
            cfg.access_list_deny = v;
        }
        for (key, _default, min, max) in NUMERIC_KEYS {
            if let Some(v) = doc.get(*key).and_then(as_u32) {
                let clamped = v.clamp(*min, *max);
                match *key {
                    "conn_max_connections" => cfg.max_connections = clamped,
                    "conn_max_connections_per_ip" => cfg.max_connections_per_ip = clamped,
                    "downstream_read_timeout_secs" => cfg.read_timeout_secs = clamped,
                    "downstream_write_timeout_secs" => cfg.write_timeout_secs = clamped,
                    "downstream_min_send_rate_bps" => cfg.min_send_rate_bps = clamped,
                    "downstream_keepalive_request_limit" => cfg.keepalive_request_limit = clamped,
                    "downstream_h2_idle_timeout_secs" => cfg.h2_idle_timeout_secs = clamped,
                    _ => {}
                }
            }
        }
        cfg
    }
}

/// (key, default, min, max) for the numeric settings. 0 always
/// means "off / unlimited / Pingora default" except the read
/// timeout, whose default is Pingora's 60s and whose 0 disables.
const NUMERIC_KEYS: &[(&str, u32, u32, u32)] = &[
    ("conn_max_connections", 0, 0, 1_000_000),
    ("conn_max_connections_per_ip", 0, 0, 100_000),
    ("downstream_read_timeout_secs", 60, 0, 86_400),
    ("downstream_write_timeout_secs", 0, 0, 86_400),
    ("downstream_min_send_rate_bps", 0, 0, 1_000_000_000),
    ("downstream_keepalive_request_limit", 0, 0, 1_000_000),
    ("downstream_h2_idle_timeout_secs", 0, 0, 86_400),
];

const BOOL_KEYS: &[&str] = &[
    "conn_pre_tls_reject_enabled",
    "conn_filter_access_list_deny",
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

/// Settings-PUT normalization, mirroring ddos.rs: omitted keeps
/// the stored value, explicit null resets to the default,
/// explicit values are validated/clamped.
pub fn normalize_settings_keys(
    obj: &mut serde_json::Map<String, Value>,
    existing_doc: &Value,
) -> Result<(), String> {
    for key in BOOL_KEYS {
        match obj.get(*key).cloned() {
            None => {
                if let Some(v) = existing_doc.get(*key).and_then(|v| v.as_bool()) {
                    obj.insert(key.to_string(), json!(v));
                }
            }
            Some(Value::Null) => {
                obj.remove(*key);
            }
            Some(Value::Bool(_)) => {}
            Some(_) => return Err(format!("{key} must be a boolean")),
        }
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
                None => return Err(format!("{key} must be a non-negative integer")),
            },
        }
    }
    Ok(())
}

// ---------- process-wide config (ddos.rs pattern) ----------

fn config() -> &'static RwLock<ConnConfig> {
    static CONFIG: OnceLock<RwLock<ConnConfig>> = OnceLock::new();
    CONFIG.get_or_init(|| RwLock::new(ConnConfig::default()))
}

fn data_dir_cell() -> &'static RwLock<Option<PathBuf>> {
    static DIR: OnceLock<RwLock<Option<PathBuf>>> = OnceLock::new();
    DIR.get_or_init(|| RwLock::new(None))
}

static LAST_CONFIG_REFRESH: AtomicU64 = AtomicU64::new(0);
static REFRESHING: AtomicBool = AtomicBool::new(false);

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn init(data_dir: &Path) {
    *data_dir_cell().write().unwrap() = Some(data_dir.to_path_buf());
    if let Some(cfg) = read_config(data_dir) {
        *config().write().unwrap() = cfg;
    }
    LAST_CONFIG_REFRESH.store(now_unix() as u64, Ordering::Relaxed);
}

pub fn apply_settings(doc: &Value) {
    *config().write().unwrap() = ConnConfig::from_settings(doc);
    LAST_CONFIG_REFRESH.store(now_unix() as u64, Ordering::Relaxed);
}

fn read_config(data_dir: &Path) -> Option<ConnConfig> {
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
    Some(ConnConfig::from_settings(&doc))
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
            *config().write().unwrap() = cfg;
        }
    }
    REFRESHING.store(false, Ordering::Relaxed);
}

pub fn current_config() -> ConnConfig {
    maybe_refresh_config();
    config().read().unwrap().clone()
}

/// Boot-time `HttpServerOptions` (keepalive request limit + h2
/// idle timeout). Everything else stays at Pingora's defaults:
/// no h2c, no CONNECT proxying — exactly the pre-0.1.7 behaviour
/// when the two new settings are 0.
pub fn boot_server_options() -> pingora::apps::HttpServerOptions {
    let cfg = current_config();
    let mut opts = pingora::apps::HttpServerOptions::default();
    // Pingora counts keepalive *reuses* remaining: a limit of N
    // serves the first request plus N reuses. The panel setting
    // is the maximum requests per connection, so map N -> N-1
    // reuses (verified by the 0.1.7 fixture: limit 2 closed the
    // connection after exactly 2 requests only with this mapping).
    opts.keepalive_request_limit = (cfg.keepalive_request_limit > 0)
        .then_some(cfg.keepalive_request_limit.saturating_sub(1));
    opts.h2_idle_timeout = (cfg.h2_idle_timeout_secs > 0)
        .then(|| Duration::from_secs(cfg.h2_idle_timeout_secs as u64));
    opts
}

// ---------- access-list pre-TLS decision ----------

/// True when the IP leg of `list` fails for `ip` and credentials
/// cannot rescue it (not satisfy-any with auth items), i.e. the
/// L7 answer for this host could only be 403.
fn ip_hard_fails(list: &crate::model::AccessList, ip: IpAddr) -> bool {
    if list.clients.is_empty() || access::ip_allowed(list, ip) {
        return false;
    }
    !(list.satisfy_any && !list.auth_items.is_empty())
}

/// True when an explicit "deny" client rule matches `ip` and
/// credentials cannot rescue it.
fn explicit_deny(list: &crate::model::AccessList, ip: IpAddr) -> bool {
    let ip = validate::normalize_mapped(ip);
    let denied = list
        .clients
        .iter()
        .any(|c| c.directive == "deny" && validate::ip_matches(&c.address, ip));
    denied && !(list.satisfy_any && !list.auth_items.is_empty())
}

/// The conservative pre-TLS access-list decision (module docs).
pub fn access_list_pre_tls_reject(snap: &Snapshot, ip: IpAddr, deny_toggle: bool) -> bool {
    let enabled: Vec<_> = snap.proxy_hosts.iter().filter(|h| h.enabled).collect();
    if deny_toggle {
        for host in &enabled {
            if let Some(list) = host.access_list_id.and_then(|id| snap.access_list(id)) {
                if explicit_deny(list, ip) {
                    return true;
                }
            }
        }
    }
    // All-hosts hard fail: no enabled redirection/dead host could
    // serve this connection either, and every enabled proxy host
    // hard-fails the IP leg. A host without a list, or with a
    // dangling list id, breaks the chain (accept; L7 decides).
    if enabled.is_empty()
        || snap.redirection_hosts.iter().any(|h| h.enabled)
        || snap.dead_hosts.iter().any(|h| h.enabled)
    {
        return false;
    }
    enabled.iter().all(|host| {
        host.access_list_id
            .and_then(|id| snap.access_list(id))
            .map(|list| ip_hard_fails(list, ip))
            .unwrap_or(false)
    })
}

// ---------- connection registry (caps) ----------

#[derive(Debug, Clone, Copy, PartialEq)]
enum EntryState {
    /// Accepted, no session yet (handshake / header phase).
    Pending,
    /// At least one session (request/stream) is running.
    Active,
    /// Session(s) finished; waiting out the sweep grace.
    Idle,
}

#[derive(Debug, Clone)]
struct Entry {
    ip: IpAddr,
    refs: u32,
    state: EntryState,
    reusable: bool,
    last: Instant,
}

#[derive(Debug, Default)]
pub struct Registry {
    entries: HashMap<SocketAddr, Entry>,
    per_ip: HashMap<IpAddr, u32>,
    last_sweep: Option<Instant>,
}

impl Registry {
    fn remove(&mut self, addr: &SocketAddr) {
        if let Some(entry) = self.entries.remove(addr) {
            if let Some(count) = self.per_ip.get_mut(&entry.ip) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    self.per_ip.remove(&entry.ip);
                }
            }
        }
    }

    fn insert(&mut self, addr: SocketAddr, entry: Entry) {
        *self.per_ip.entry(entry.ip).or_insert(0) += 1;
        self.entries.insert(addr, entry);
    }

    /// Drop entries whose connection must be gone by now (module
    /// docs). Throttled to once a second by the caller-facing
    /// methods so a flood cannot turn every accept into a scan.
    fn sweep(&mut self, now: Instant) {
        if let Some(last) = self.last_sweep {
            if now.saturating_duration_since(last) < Duration::from_secs(1) {
                return;
            }
        }
        self.last_sweep = Some(now);
        let stale: Vec<SocketAddr> = self
            .entries
            .iter()
            .filter(|(_, e)| {
                if e.refs > 0 {
                    return false;
                }
                let age = now.saturating_duration_since(e.last);
                match e.state {
                    EntryState::Pending => age >= PENDING_SWEEP,
                    EntryState::Active => false,
                    EntryState::Idle => {
                        age >= if e.reusable {
                            PENDING_SWEEP
                        } else {
                            IDLE_SWEEP
                        }
                    }
                }
            })
            .map(|(addr, _)| *addr)
            .collect();
        for addr in stale {
            self.remove(&addr);
        }
    }

    /// Cap check + count a freshly accepted connection. Returns
    /// false when a cap is full (caller drops the connection).
    pub fn try_accept(&mut self, addr: SocketAddr, cfg: &ConnConfig, now: Instant) -> bool {
        self.sweep(now);
        let ip = addr.ip().to_canonical();
        if cfg.max_connections > 0 && self.entries.len() as u32 >= cfg.max_connections {
            return false;
        }
        if cfg.max_connections_per_ip > 0
            && self.per_ip.get(&ip).copied().unwrap_or(0) >= cfg.max_connections_per_ip
        {
            return false;
        }
        // A reused ephemeral port could collide with a stale
        // entry; replace it rather than double-count.
        self.remove(&addr);
        self.insert(
            addr,
            Entry {
                ip,
                refs: 0,
                state: EntryState::Pending,
                reusable: false,
                last: now,
            },
        );
        true
    }

    pub fn session_started(&mut self, addr: SocketAddr, now: Instant) {
        self.sweep(now);
        match self.entries.get_mut(&addr) {
            Some(entry) => {
                entry.refs += 1;
                entry.state = EntryState::Active;
                entry.reusable = false;
                entry.last = now;
            }
            None => {
                // Connection predates the cap being enabled (or
                // was swept while idle): count it from now. No
                // cap check — it is already accepted and serving.
                self.insert(
                    addr,
                    Entry {
                        ip: addr.ip().to_canonical(),
                        refs: 1,
                        state: EntryState::Active,
                        reusable: false,
                        last: now,
                    },
                );
            }
        }
    }

    pub fn session_ended(&mut self, addr: SocketAddr, now: Instant) {
        if let Some(entry) = self.entries.get_mut(&addr) {
            entry.refs = entry.refs.saturating_sub(1);
            entry.last = now;
            if entry.refs == 0 {
                entry.state = EntryState::Idle;
                entry.reusable = false;
            }
        }
    }

    /// H1 keepalive: Pingora will reuse this connection, so it
    /// stays counted for the keepalive window (module docs).
    pub fn mark_reusable(&mut self, addr: SocketAddr, now: Instant) {
        if let Some(entry) = self.entries.get_mut(&addr) {
            if entry.refs == 0 {
                entry.reusable = true;
                entry.last = now;
            }
        }
    }

    pub fn active(&self) -> usize {
        self.entries.len()
    }
}

fn registry() -> &'static Mutex<Registry> {
    static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(Registry::default()))
}

static REJECTED_TOTAL: AtomicU64 = AtomicU64::new(0);

pub fn rejected_total() -> u64 {
    REJECTED_TOTAL.load(Ordering::Relaxed)
}

pub fn active_connections() -> usize {
    registry().lock().unwrap().active()
}

/// Session hooks from proxy.rs. All no-ops while both caps are 0
/// (the default), so the hot path pays one config read only.
pub fn session_started(addr: Option<SocketAddr>) {
    if let Some(addr) = addr {
        if current_config().caps_enabled() {
            registry()
                .lock()
                .unwrap()
                .session_started(addr, Instant::now());
        }
    }
}

pub fn session_ended(addr: Option<SocketAddr>) {
    if let Some(addr) = addr {
        if current_config().caps_enabled() {
            registry()
                .lock()
                .unwrap()
                .session_ended(addr, Instant::now());
        }
    }
}

pub fn mark_reusable(addr: Option<SocketAddr>) {
    if let Some(addr) = addr {
        if current_config().caps_enabled() {
            registry()
                .lock()
                .unwrap()
                .mark_reusable(addr, Instant::now());
        }
    }
}

/// 5s poller cadence (main.rs): sweep stale cap entries even
/// when no new connection arrives to trigger it.
pub fn maintenance_tick() {
    if current_config().caps_enabled() {
        registry().lock().unwrap().sweep(Instant::now());
    }
}

// ---------- the Pingora connection filter ----------

/// Pre-TLS filter shared by the HTTP and HTTPS services.
pub struct PreTlsFilter {
    snapshot: SharedSnapshot,
}

impl PreTlsFilter {
    pub fn new(snapshot: SharedSnapshot) -> Self {
        PreTlsFilter { snapshot }
    }
}

impl std::fmt::Debug for PreTlsFilter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreTlsFilter").finish_non_exhaustive()
    }
}

#[async_trait]
impl pingora::listeners::ConnectionFilter for PreTlsFilter {
    async fn should_accept(&self, addr: Option<&SocketAddr>) -> bool {
        let Some(addr) = addr else {
            return true;
        };
        let ip = addr.ip().to_canonical();
        let cfg = current_config();
        // Whitelist first: a whitelisted IP is exempt from bans,
        // access-list rejection and caps alike (lockout guard).
        // is_banned refreshes the ddos config behind its 5s gate.
        let banned = crate::ddos::is_banned(ip);
        if crate::ddos::current_config().is_whitelisted(ip) {
            return true;
        }
        if cfg.pre_tls_reject_enabled {
            if banned {
                REJECTED_TOTAL.fetch_add(1, Ordering::Relaxed);
                log::debug!("conn filter: dropped banned {ip} before TLS");
                return false;
            }
            let reject = {
                let snap = self.snapshot.read().unwrap();
                access_list_pre_tls_reject(&snap, ip, cfg.access_list_deny)
            };
            if reject {
                REJECTED_TOTAL.fetch_add(1, Ordering::Relaxed);
                log::debug!("conn filter: dropped access-list-denied {ip} before TLS");
                return false;
            }
        }
        if cfg.caps_enabled()
            && !registry()
                .lock()
                .unwrap()
                .try_accept(*addr, &cfg, Instant::now())
        {
            REJECTED_TOTAL.fetch_add(1, Ordering::Relaxed);
            log::debug!("conn filter: dropped {ip}, connection cap reached");
            return false;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AccessClient, AccessList, ProxyHost};

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn defaults_preserve_previous_behaviour() {
        let cfg = ConnConfig::from_settings(&json!({}));
        assert_eq!(cfg, ConnConfig::default());
        assert!(cfg.pre_tls_reject_enabled);
        assert!(!cfg.access_list_deny);
        assert!(!cfg.caps_enabled());
        assert_eq!(cfg.read_timeout_secs, 60);
        assert_eq!(cfg.write_timeout_secs, 0);
        assert_eq!(cfg.min_send_rate_bps, 0);
        assert_eq!(cfg.keepalive_request_limit, 0);
        assert_eq!(cfg.h2_idle_timeout_secs, 0);
    }

    #[test]
    fn settings_clamp_and_normalize_merge() {
        let cfg = ConnConfig::from_settings(&json!({
            "conn_max_connections": 999_999_999u64,
            "downstream_read_timeout_secs": 0,
            "conn_pre_tls_reject_enabled": false,
        }));
        assert_eq!(cfg.max_connections, 1_000_000);
        assert_eq!(cfg.read_timeout_secs, 0);
        assert!(!cfg.pre_tls_reject_enabled);

        // Omitted keeps stored, null resets, junk is rejected.
        let existing = json!({ "conn_max_connections": 500, "conn_filter_access_list_deny": true });
        let mut obj = serde_json::Map::new();
        normalize_settings_keys(&mut obj, &existing).unwrap();
        assert_eq!(obj["conn_max_connections"], json!(500));
        assert_eq!(obj["conn_filter_access_list_deny"], json!(true));

        let mut obj = serde_json::Map::new();
        obj.insert("conn_max_connections".into(), Value::Null);
        normalize_settings_keys(&mut obj, &existing).unwrap();
        assert!(!obj.contains_key("conn_max_connections"));

        let mut obj = serde_json::Map::new();
        obj.insert("downstream_write_timeout_secs".into(), json!("soon"));
        assert!(normalize_settings_keys(&mut obj, &existing).is_err());
        let mut obj = serde_json::Map::new();
        obj.insert("conn_pre_tls_reject_enabled".into(), json!("yes"));
        assert!(normalize_settings_keys(&mut obj, &existing).is_err());
    }

    fn list(id: i64, clients: Vec<(&str, &str)>, satisfy_any: bool, auth: bool) -> AccessList {
        AccessList {
            id,
            name: "t".into(),
            satisfy_any,
            pass_auth: false,
            clients: clients
                .into_iter()
                .map(|(a, d)| AccessClient {
                    address: a.into(),
                    directive: d.into(),
                })
                .collect(),
            auth_items: if auth {
                vec![crate::model::AccessAuthItem {
                    username: "u".into(),
                    password: "x".into(),
                }]
            } else {
                vec![]
            },
            created_at: 0,
            updated_at: 0,
        }
    }

    fn host(id: i64, access_list_id: Option<i64>) -> ProxyHost {
        serde_json::from_value(json!({
            "id": id,
            "domain_names": [format!("h{id}.example.com")],
            "forward_scheme": "http",
            "forward_host": "127.0.0.1",
            "forward_port": 3000,
            "certificate_id": null,
            "access_list_id": access_list_id,
            "enabled": true
        }))
        .unwrap()
    }

    #[test]
    fn access_list_pre_tls_decision_is_conservative() {
        let deny = list(1, vec![("10.0.0.0/8", "deny")], false, false);
        // Single host with a deny list: outside IP passes, denied
        // IP hard-fails every host -> reject even without toggle.
        let snap = Snapshot {
            proxy_hosts: vec![host(1, Some(1))],
            access_lists: vec![deny.clone()],
            ..Default::default()
        };
        assert!(access_list_pre_tls_reject(&snap, ip("10.1.2.3"), false));
        assert!(!access_list_pre_tls_reject(&snap, ip("8.8.8.8"), false));

        // A second host without a list (e.g. the panel) breaks
        // the all-hosts chain: accept unless the deny toggle is on.
        let snap = Snapshot {
            proxy_hosts: vec![host(1, Some(1)), host(2, None)],
            access_lists: vec![deny.clone()],
            ..Default::default()
        };
        assert!(!access_list_pre_tls_reject(&snap, ip("10.1.2.3"), false));
        assert!(access_list_pre_tls_reject(&snap, ip("10.1.2.3"), true));
        assert!(!access_list_pre_tls_reject(&snap, ip("8.8.8.8"), true));

        // Allow-only list: outside the allow range hard-fails.
        let allow = list(1, vec![("10.0.0.0/8", "allow")], false, false);
        let snap = Snapshot {
            proxy_hosts: vec![host(1, Some(1))],
            access_lists: vec![allow],
            ..Default::default()
        };
        assert!(access_list_pre_tls_reject(&snap, ip("8.8.8.8"), false));
        assert!(!access_list_pre_tls_reject(&snap, ip("10.1.2.3"), false));

        // Satisfy-any with auth: credentials could rescue, so
        // never reject pre-TLS, toggle or not.
        let rescue = list(1, vec![("10.0.0.0/8", "deny")], true, true);
        let snap = Snapshot {
            proxy_hosts: vec![host(1, Some(1))],
            access_lists: vec![rescue],
            ..Default::default()
        };
        assert!(!access_list_pre_tls_reject(&snap, ip("10.1.2.3"), false));
        assert!(!access_list_pre_tls_reject(&snap, ip("10.1.2.3"), true));

        // No hosts at all: accept (L7 answers 404 as before).
        assert!(!access_list_pre_tls_reject(
            &Snapshot::default(),
            ip("10.1.2.3"),
            true
        ));
    }

    #[test]
    fn registry_caps_global_and_per_ip() {
        let cfg = ConnConfig {
            max_connections: 3,
            max_connections_per_ip: 2,
            ..Default::default()
        };
        let mut reg = Registry::default();
        let t0 = Instant::now();
        assert!(reg.try_accept(addr("1.2.3.4:1001"), &cfg, t0));
        assert!(reg.try_accept(addr("1.2.3.4:1002"), &cfg, t0));
        // Per-IP cap full for 1.2.3.4, another IP still fits.
        assert!(!reg.try_accept(addr("1.2.3.4:1003"), &cfg, t0));
        assert!(reg.try_accept(addr("5.6.7.8:1001"), &cfg, t0));
        // Global cap full now.
        assert!(!reg.try_accept(addr("9.9.9.9:1001"), &cfg, t0));
        assert_eq!(reg.active(), 3);
    }

    #[test]
    fn registry_sweeps_pending_idle_and_keeps_active() {
        let cfg = ConnConfig {
            max_connections_per_ip: 1,
            ..Default::default()
        };
        let mut reg = Registry::default();
        let t0 = Instant::now();
        // Pending (never starts a session): swept after 90s.
        assert!(reg.try_accept(addr("1.2.3.4:1001"), &cfg, t0));
        assert!(!reg.try_accept(addr("1.2.3.4:1002"), &cfg, t0));
        let t1 = t0 + Duration::from_secs(91);
        assert!(reg.try_accept(addr("1.2.3.4:1002"), &cfg, t1));

        // Active session: never swept, however long it runs.
        reg.session_started(addr("1.2.3.4:1002"), t1);
        let t2 = t1 + Duration::from_secs(3600);
        assert!(!reg.try_accept(addr("1.2.3.4:1003"), &cfg, t2));

        // Finished, not reusable: 10s grace, then swept.
        reg.session_ended(addr("1.2.3.4:1002"), t2);
        assert!(!reg.try_accept(addr("1.2.3.4:1003"), &cfg, t2 + Duration::from_secs(5)));
        assert!(reg.try_accept(addr("1.2.3.4:1003"), &cfg, t2 + Duration::from_secs(11)));

        // Finished but keepalive-reusable: counted for 90s.
        reg.session_started(addr("1.2.3.4:1003"), t2 + Duration::from_secs(11));
        reg.session_ended(addr("1.2.3.4:1003"), t2 + Duration::from_secs(12));
        reg.mark_reusable(addr("1.2.3.4:1003"), t2 + Duration::from_secs(12));
        assert!(!reg.try_accept(addr("1.2.3.4:1004"), &cfg, t2 + Duration::from_secs(60)));
        assert!(reg.try_accept(addr("1.2.3.4:1004"), &cfg, t2 + Duration::from_secs(103)));
    }

    #[test]
    fn registry_h2_streams_share_one_connection_entry() {
        let cfg = ConnConfig {
            max_connections_per_ip: 1,
            ..Default::default()
        };
        let mut reg = Registry::default();
        let t0 = Instant::now();
        assert!(reg.try_accept(addr("1.2.3.4:1001"), &cfg, t0));
        // Two concurrent h2 streams on the same connection.
        reg.session_started(addr("1.2.3.4:1001"), t0);
        reg.session_started(addr("1.2.3.4:1001"), t0);
        reg.session_ended(addr("1.2.3.4:1001"), t0);
        // Still active (one stream left): not swept, cap full.
        let t1 = t0 + Duration::from_secs(3600);
        assert!(!reg.try_accept(addr("1.2.3.4:1002"), &cfg, t1));
        reg.session_ended(addr("1.2.3.4:1001"), t1);
        assert!(reg.try_accept(addr("1.2.3.4:1002"), &cfg, t1 + Duration::from_secs(11)));
    }
}
