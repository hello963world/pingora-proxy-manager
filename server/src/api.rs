//! Control-plane REST API (axum, port 81). Contract: see KICKOFF.md and
//! the shared cross-track API contract. Bearer JWT on everything except
//! POST /api/setup and POST /api/auth/login. Passwords are never logged
//! and never returned.

use crate::auth::{
    hash_password, issue_challenge, issue_token, now_unix, verify_challenge, verify_dummy_password,
    verify_password, verify_token,
};
#[cfg(test)]
pub(crate) use crate::certs::asn1_print_to_unix;
#[allow(unused_imports)]
pub use crate::certs::{civil_from_days, days_from_civil};
pub(crate) use crate::certs::{inspect_certificate, iso_from_unix};
use crate::model::*;
use crate::store::{write_file_0600, Kind, Store};
use crate::totp;
use crate::validate;
use axum::{
    body::{to_bytes, Body},
    extract::{ConnectInfo, DefaultBodyLimit, FromRequestParts, Path, Query, Request, State},
    http::{header, request::Parts, HeaderMap, HeaderValue, Method, StatusCode, Uri},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post, put},
    Json, Router,
};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub struct AppState {
    pub store: Arc<Store>,
    pub jwt_secret: String,
    pub login_limiter: LoginLimiter,
    pub totp_limiter: TotpLimiter,
    pub step_up: crate::stepup::StepUpState,
}

// ---------- login rate limiting (SECURITY-REVIEW #8) ----------

/// In-memory failed-login limiter, keyed by client IP + email, plus a
/// coarser per-IP counter across accounts (credential stuffing rotates
/// emails, so the per-account key alone never trips).
/// Policy (3-6-9 numbers): per account, failures are counted in a
/// 6-minute window and the 9th locks the key for 9 minutes (HTTP
/// 429); per IP, 27 failures across accounts in 9 minutes ban the IP
/// from the login endpoint for 27 minutes. Loopback, the owner's IP
/// and DDoS-whitelisted IPs are never IP-banned (the per-account lock
/// still applies to them). Failed attempts also earn a progressive
/// response delay (see `failure_delay`).
pub struct LoginLimiter {
    attempts: Mutex<HashMap<String, LoginAttempt>>,
    ip_attempts: Mutex<HashMap<String, LoginAttempt>>,
    /// Per-account failures across ALL IPs (audit S4: rotating IPs
    /// bypassed the IP+email lock completely). Keyed by normalized
    /// email. Design (anti-DoS): the budget never hard-denies a
    /// correct password from a whitelisted/loopback IP; from other
    /// IPs, >=30 failures in 15 minutes soft-locks the account for
    /// 15 minutes (429 even for the correct password), and failures
    /// past 15 earn a growing response delay. An attacker can thus
    /// delay, but never permanently lock out, the owner — and the
    /// owner's whitelisted IP is never affected at all.
    account_attempts: Mutex<HashMap<String, LoginAttempt>>,
}

#[derive(Clone, Copy)]
struct LoginAttempt {
    count: u32,
    window_start: i64,
    locked_until: i64,
}

impl LoginLimiter {
    const MAX_FAILURES: u32 = 9;
    const WINDOW_SECS: i64 = 6 * 60;
    const LOCK_SECS: i64 = 9 * 60;
    const IP_MAX_FAILURES: u32 = 27;
    const IP_WINDOW_SECS: i64 = 9 * 60;
    const IP_BAN_SECS: i64 = 27 * 60;
    const ACCOUNT_MAX_FAILURES: u32 = 30;
    const ACCOUNT_WINDOW_SECS: i64 = 15 * 60;
    const ACCOUNT_LOCK_SECS: i64 = 15 * 60;

    pub fn new() -> Self {
        LoginLimiter {
            attempts: Mutex::new(HashMap::new()),
            ip_attempts: Mutex::new(HashMap::new()),
            account_attempts: Mutex::new(HashMap::new()),
        }
    }

    pub fn is_locked(&self, key: &str, now: i64) -> bool {
        self.attempts
            .lock()
            .unwrap()
            .get(key)
            .map(|a| a.locked_until > now)
            .unwrap_or(false)
    }

    /// Record one failure; returns the in-window failure count (the
    /// caller turns it into a progressive response delay).
    pub fn record_failure(&self, key: &str, now: i64) -> u32 {
        Self::bump(
            &self.attempts,
            key,
            now,
            Self::WINDOW_SECS,
            Self::MAX_FAILURES,
            Self::LOCK_SECS,
        )
    }

    pub fn record_success(&self, key: &str) {
        self.attempts.lock().unwrap().remove(key);
    }

    /// Account soft-locked by distributed failures? Exempt
    /// (whitelisted/loopback) IPs are never soft-locked.
    pub fn is_account_locked(&self, email: &str, exempt: bool, now: i64) -> bool {
        if exempt {
            return false;
        }
        self.account_attempts
            .lock()
            .unwrap()
            .get(email)
            .map(|a| a.locked_until > now)
            .unwrap_or(false)
    }

    /// Record one failure against the account budget (all IPs).
    /// Returns the in-window account failure count for delay shaping.
    pub fn record_account_failure(&self, email: &str, now: i64) -> u32 {
        Self::bump(
            &self.account_attempts,
            email,
            now,
            Self::ACCOUNT_WINDOW_SECS,
            Self::ACCOUNT_MAX_FAILURES,
            Self::ACCOUNT_LOCK_SECS,
        )
    }

    pub fn record_account_success(&self, email: &str) {
        self.account_attempts.lock().unwrap().remove(email);
    }

    /// Per-IP ban across accounts. `exempt` (loopback / owner /
    /// whitelisted) IPs are never banned and never counted.
    pub fn is_ip_banned(&self, ip: IpAddr, exempt: bool, now: i64) -> bool {
        if exempt {
            return false;
        }
        self.ip_attempts
            .lock()
            .unwrap()
            .get(&ip.to_string())
            .map(|a| a.locked_until > now)
            .unwrap_or(false)
    }

    pub fn record_ip_failure(&self, ip: IpAddr, exempt: bool, now: i64) {
        if exempt {
            return;
        }
        Self::bump(
            &self.ip_attempts,
            &ip.to_string(),
            now,
            Self::IP_WINDOW_SECS,
            Self::IP_MAX_FAILURES,
            Self::IP_BAN_SECS,
        );
    }

    fn bump(
        map: &Mutex<HashMap<String, LoginAttempt>>,
        key: &str,
        now: i64,
        window_secs: i64,
        max_failures: u32,
        lock_secs: i64,
    ) -> u32 {
        let mut map = map.lock().unwrap();
        // Bound memory: stale unlocked entries are pruned when the
        // map grows past a generous ceiling.
        if map.len() > 8192 {
            map.retain(|_, a| a.locked_until > now || now - a.window_start <= window_secs);
        }
        let entry = map.entry(key.to_string()).or_insert(LoginAttempt {
            count: 0,
            window_start: now,
            locked_until: 0,
        });
        if entry.locked_until > now {
            return entry.count; // already locked; do not extend on every probe
        }
        if now - entry.window_start > window_secs {
            entry.count = 0;
            entry.window_start = now;
            entry.locked_until = 0;
        }
        entry.count += 1;
        if entry.count >= max_failures {
            entry.locked_until = now + lock_secs;
        }
        entry.count
    }
}

/// Progressive delay after a failed login: 100ms per in-window
/// failure, capped at 2s. Slows online guessing without punishing a
/// single typo (bcrypt already costs ~250ms).
pub fn login_failure_delay(failures: u32) -> Duration {
    Duration::from_millis((u64::from(failures) * 100).min(2_000))
}

/// Extra delay from the per-account budget: failures past 15 in the
/// window add 500ms each, capped at 10s, so distributed guessing
/// slows to a crawl long before the soft-lock threshold.
pub fn account_failure_delay(account_failures: u32) -> Duration {
    let extra = account_failures.saturating_sub(15);
    Duration::from_millis((u64::from(extra) * 500).min(10_000))
}

/// Real client IP for the admin API. Behind the panel domain the
/// data plane proxies to 127.0.0.1:81 and overwrites
/// X-Forwarded-For with the real peer (client-supplied forwarding
/// headers are stripped in proxy.rs), so the header is trusted ONLY
/// when the direct peer is loopback. Direct :81 access uses the
/// socket peer and cannot spoof it.
///
/// When several hops are present, the FIRST entry is the most
/// client-controlled (any client can prepend entries) and must not
/// be trusted blindly. Trusted handling: walk from the RIGHT —
/// entries appended by our own loopback proxy chain — skipping
/// loopback hops; the first non-loopback entry from the right is
/// the peer our proxy actually saw. Everything left of it is
/// client-claimed history and is ignored for rate limiting/audit.
/// An unparseable rightmost entry fails closed to the socket peer.
pub fn client_ip(peer: SocketAddr, headers: &HeaderMap) -> IpAddr {
    if peer.ip().is_loopback() {
        if let Some(value) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            let entries: Vec<&str> = value.split(',').map(str::trim).collect();
            for entry in entries.iter().rev() {
                match entry.parse::<IpAddr>() {
                    Ok(ip) if ip.is_loopback() => continue,
                    Ok(ip) => return ip,
                    Err(_) => return peer.ip(),
                }
            }
        }
    }
    peer.ip()
}

/// IPs that must never be login-banned: loopback and anything on the
/// operator-configured DDoS whitelist (no hardcoded addresses; fresh
/// installs start with an empty whitelist).
fn login_ban_exempt(st: &AppState, ip: IpAddr) -> bool {
    if ip.is_loopback() {
        return true;
    }
    let doc = st.store.settings_get().unwrap_or_else(|_| json!({}));
    crate::ddos::DdosConfig::from_settings(&doc).is_whitelisted(ip)
}

impl Default for LoginLimiter {
    fn default() -> Self {
        Self::new()
    }
}

// ---------- 2FA challenge attempt limiting ----------

/// In-memory failed-attempt limiter for the 2FA login step, keyed by
/// user id (the challenge JWT already authenticated the password, so the
/// account is known). Policy: 5 failed attempts inside a 5-minute window
/// lock the account's 2FA step for 5 minutes (HTTP 429). Same mechanics
/// as the login limiter; a successful verification clears the entry.
pub struct TotpLimiter {
    attempts: Mutex<HashMap<String, LoginAttempt>>,
    /// Consumed 2FA challenge ids (jti -> expiry), audit S5.
    consumed_challenges: Mutex<HashMap<String, i64>>,
    /// Last accepted TOTP counter per user; codes at or below it are
    /// replays and rejected (audit S5).
    last_totp_counter: Mutex<HashMap<i64, i64>>,
}

impl TotpLimiter {
    const MAX_FAILURES: u32 = 5;
    const WINDOW_SECS: i64 = 5 * 60;
    const LOCK_SECS: i64 = 5 * 60;

    pub fn new() -> Self {
        TotpLimiter {
            attempts: Mutex::new(HashMap::new()),
            consumed_challenges: Mutex::new(HashMap::new()),
            last_totp_counter: Mutex::new(HashMap::new()),
        }
    }

    fn key(user_id: i64) -> String {
        format!("2fa|{user_id}")
    }

    pub fn is_locked(&self, user_id: i64, now: i64) -> bool {
        self.attempts
            .lock()
            .unwrap()
            .get(&Self::key(user_id))
            .map(|a| a.locked_until > now)
            .unwrap_or(false)
    }

    pub fn record_failure(&self, user_id: i64, now: i64) {
        let mut map = self.attempts.lock().unwrap();
        let entry = map.entry(Self::key(user_id)).or_insert(LoginAttempt {
            count: 0,
            window_start: now,
            locked_until: 0,
        });
        if entry.locked_until > now {
            return;
        }
        if now - entry.window_start > Self::WINDOW_SECS {
            entry.count = 0;
            entry.window_start = now;
            entry.locked_until = 0;
        }
        entry.count += 1;
        if entry.count >= Self::MAX_FAILURES {
            entry.locked_until = now + Self::LOCK_SECS;
        }
    }

    pub fn record_success(&self, user_id: i64) {
        self.attempts.lock().unwrap().remove(&Self::key(user_id));
    }

    // Generic keyed budget for other verify endpoints (current
    // password, 2FA enable/disable/regenerate — audit S8), same
    // policy constants as the 2FA step.
    pub fn is_locked_key(&self, key: &str, now: i64) -> bool {
        self.attempts
            .lock()
            .unwrap()
            .get(key)
            .map(|a| a.locked_until > now)
            .unwrap_or(false)
    }

    pub fn record_failure_key(&self, key: &str, now: i64) {
        let mut map = self.attempts.lock().unwrap();
        if map.len() > 8192 {
            map.retain(|_, a| a.locked_until > now || now - a.window_start <= Self::WINDOW_SECS);
        }
        let entry = map.entry(key.to_string()).or_insert(LoginAttempt {
            count: 0,
            window_start: now,
            locked_until: 0,
        });
        if entry.locked_until > now {
            return;
        }
        if now - entry.window_start > Self::WINDOW_SECS {
            entry.count = 0;
            entry.window_start = now;
            entry.locked_until = 0;
        }
        entry.count += 1;
        if entry.count >= Self::MAX_FAILURES {
            entry.locked_until = now + Self::LOCK_SECS;
        }
    }

    pub fn record_success_key(&self, key: &str) {
        self.attempts.lock().unwrap().remove(key);
    }

    /// Consume a 2FA challenge id exactly once. Returns false when it
    /// was already consumed (replay). Empty jti (pre-fix tokens) is
    /// accepted once per process via a sentinel key per user+exp —
    /// callers pass a synthetic id in that case.
    pub fn challenge_consumed(&self, jti: &str, now: i64) -> bool {
        self.consumed_challenges
            .lock()
            .unwrap()
            .get(jti)
            .map(|e| *e > now)
            .unwrap_or(false)
    }

    pub fn consume_challenge(&self, jti: &str, exp: i64, now: i64) -> bool {
        let mut map = self.consumed_challenges.lock().unwrap();
        map.retain(|_, e| *e > now);
        if map.contains_key(jti) {
            return false;
        }
        map.insert(jti.to_string(), exp);
        true
    }

    /// Record an accepted TOTP counter; false when it is a replay
    /// (at or below the last accepted counter for this user).
    pub fn check_and_record_totp_counter(&self, user_id: i64, counter: i64) -> bool {
        let mut map = self.last_totp_counter.lock().unwrap();
        match map.get(&user_id) {
            Some(&last) if counter <= last => false,
            _ => {
                map.insert(user_id, counter);
                true
            }
        }
    }
}

impl Default for TotpLimiter {
    fn default() -> Self {
        Self::new()
    }
}

pub(crate) type ApiResult = Result<Json<Value>, (StatusCode, Json<Value>)>;

pub(crate) fn err(status: StatusCode, msg: &str) -> (StatusCode, Json<Value>) {
    (status, Json(json!({ "error": msg })))
}

pub(crate) fn bad(msg: &str) -> (StatusCode, Json<Value>) {
    err(StatusCode::BAD_REQUEST, msg)
}

pub(crate) fn not_found() -> (StatusCode, Json<Value>) {
    err(StatusCode::NOT_FOUND, "not found")
}

// ---------- auth extractor ----------

#[derive(Debug, Clone)]
pub struct AuthUser {
    pub id: i64,
    pub email: String,
    /// Roles as currently stored in the DB (never trusted from the token
    /// or the request body) — SECURITY-REVIEW #1/#2.
    pub roles: Vec<String>,
}

impl AuthUser {
    pub fn is_admin(&self) -> bool {
        self.roles.iter().any(|r| r == "admin")
    }
}

/// Role model (audit S1/S9): admin = full control; user and viewer are
/// read-only outside their own profile (name/email/password/2FA).
/// Every resource mutation, certificate action, log/audit/system read
/// is admin-only; dashboard counts and resource list/get stay readable
/// so viewer/user can see state without changing it.
///
/// Gate for admin-only handlers. Role comes from the DB row loaded by
/// the extractor.
pub(crate) fn require_admin(auth: &AuthUser) -> Result<(), (StatusCode, Json<Value>)> {
    if auth.is_admin() {
        Ok(())
    } else {
        Err(err(StatusCode::FORBIDDEN, "admin role required"))
    }
}

impl FromRequestParts<Arc<AppState>> for AuthUser {
    type Rejection = (StatusCode, Json<Value>);

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        let token = parts
            .headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "missing bearer token"))?;
        let claims = verify_token(&state.jwt_secret, token)
            .map_err(|_| err(StatusCode::UNAUTHORIZED, "invalid token"))?;
        // Live account check on every request (SECURITY-REVIEW #3): a
        // deleted or disabled user's token dies immediately, not at JWT
        // expiry. Roles are likewise read fresh from the DB (#1).
        let user = state
            .store
            .user_by_id(claims.sub)
            .ok()
            .flatten()
            .filter(|u| u.enabled)
            .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "user gone or disabled"))?;
        // Session revocation: a password change/reset bumps the
        // user's token version; older tokens die here even though
        // their JWT signature and expiry are still fine.
        if claims.ver != crate::stepup::session_version(&state.store, user.id) {
            return Err(err(StatusCode::UNAUTHORIZED, "session revoked"));
        }
        Ok(AuthUser {
            id: user.id,
            email: user.email,
            roles: user.roles,
        })
    }
}

// ---------- validation / normalization per kind ----------

/// Mask substituted for access-list auth passwords in every API response
/// (SECURITY-REVIEW #4). The stored document keeps the bcrypt hash — the
/// data plane needs it — but a hash must never leave through the API.
pub const PASSWORD_MASK: &str = "********";

/// Copy of a document safe to return from the API: for access lists, all
/// stored auth hashes are replaced by the fixed mask.
pub(crate) fn sanitize_for_output(kind: Kind, mut doc: Value) -> Value {
    if kind == Kind::AccessLists {
        if let Some(items) = doc["auth_items"].as_array_mut() {
            for item in items {
                if item.get("password").is_some() {
                    item["password"] = json!(PASSWORD_MASK);
                }
            }
        }
    }
    doc
}

pub(crate) fn prepare(
    kind: Kind,
    mut doc: Value,
    existing: Option<&Value>,
    allow_private: bool,
) -> Result<Value, String> {
    let now = now_unix();
    if existing.is_none() && doc.get("id").is_none() {
        // Create payloads from the panel carry no id (observed first on
        // streams, then on certificates): default it to 0 for every
        // entity kind; insert() + patch_id() replace it with the real
        // row id before anything is persisted.
        doc["id"] = json!(0);
    }
    doc["created_at"] = match existing {
        Some(e) => e["created_at"].clone(),
        None => json!(now),
    };
    doc["updated_at"] = json!(now);
    if doc.get("enabled").is_none() {
        doc["enabled"] = json!(true);
    }
    // Normalize "no reference" foreign keys: API clients may send 0 where
    // the panel sends null; the data-plane model reads Option<i64>, where a
    // stored 0 would deserialize as Some(0) — e.g. a proxy host with
    // certificate_id 0 was treated as certificated and force-redirected to
    // HTTPS on port 80 (found live on the test server, 2026-12-11).
    for key in ["certificate_id", "access_list_id", "upstream_client_cert_id", "client_cert_ca_id", "upstream_ca_cert_id"] {
        match doc.get(key).and_then(|v| v.as_i64()) {
            Some(0) => doc[key] = Value::Null,
            Some(n) if n < 0 => return Err(format!("{key}: must not be negative")),
            _ => {}
        }
        // A non-integer reference (string/float) is refused rather
        // than silently dropped by deserialization defaults.
        if let Some(v) = doc.get(key) {
            if !v.is_null() && v.as_i64().is_none() {
                return Err(format!("{key}: must be an integer id or null"));
            }
        }
    }
    match kind {
        Kind::ProxyHosts => {
            let mut h: ProxyHost = serde_json::from_value(doc).map_err(|e| e.to_string())?;
            h.domain_names = validate::normalize_domains(&h.domain_names);
            h.forward_host = validate::normalize_forward_host(&h.forward_host);
            validate::domain_names(&h.domain_names)?;
            validate::scheme(&h.forward_scheme)?;
            validate::forward_host(&h.forward_host)?;
            validate::port(h.forward_port as u32)?;
            // SSRF guard (SECURITY-REVIEW #6): literal or DNS-resolved
            // loopback/private/link-local targets are refused unless the
            // operator enabled allow_private_upstreams in settings.
            if let Some(e) = validate::forward_target_error(&h.forward_host, allow_private) {
                return Err(e);
            }
            if h.locations.len() > 64 {
                return Err("locations: at most 64".into());
            }
            for loc in h.locations.iter_mut() {
                loc.forward_host = validate::normalize_forward_host(&loc.forward_host);
                validate::http_path(&loc.path).map_err(|e| format!("location {e}"))?;
                validate::scheme(&loc.forward_scheme)?;
                validate::forward_host(&loc.forward_host)?;
                validate::port(loc.forward_port as u32)?;
                if let Some(e) = validate::forward_target_error(&loc.forward_host, allow_private) {
                    return Err(e);
                }
            }
            // Load-balancer pool + geo rules (Wave G): every member
            // and rule target gets exactly the forward-target
            // validation and SSRF guard the legacy target gets.
            if h.upstreams.len() > 32 {
                return Err("upstreams: at most 32 members".into());
            }
            for u in h.upstreams.iter_mut() {
                u.host = validate::normalize_forward_host(&u.host);
                validate::forward_host(&u.host)?;
                validate::port(u.port as u32)?;
                if !(1..=1000).contains(&u.weight) {
                    return Err("upstreams: weight must be 1-1000".into());
                }
                if let Some(e) = validate::forward_target_error(&u.host, allow_private) {
                    return Err(e);
                }
            }
            if !["round_robin", "least_connections", "weighted", "ip_hash", "ketama", "random", "fnv_hash"]
                .contains(&h.lb_algorithm.as_str())
            {
                return Err(
                    "lb_algorithm: must be round_robin/least_connections/weighted/ip_hash/ketama/random/fnv_hash"
                        .into(),
                );
            }
            // Phase 4 identity toggles: each enabled toggle must
            // name its certificate, so a stored host can never be
            // "on but unconfigured" through the API (the data
            // plane still fails closed if one slips through).
            if h.upstream_mtls_enabled {
                if h.upstream_client_cert_id.is_none() {
                    return Err(
                        "upstream_client_cert_id: required when upstream mTLS is enabled".into(),
                    );
                }
                if h.forward_scheme != "https" {
                    return Err(
                        "upstream_mtls_enabled: requires forward_scheme https".into(),
                    );
                }
            }
            if h.client_cert_verify_enabled && h.client_cert_ca_id.is_none() {
                return Err(
                    "client_cert_ca_id: required when client certificate verification is enabled"
                        .into(),
                );
            }
            h.health_check.interval_seconds = h.health_check.interval_seconds.clamp(5, 600);
            if h.health_check.path.is_empty() {
                h.health_check.path = "/".to_string();
            }
            validate::http_path(&h.health_check.path).map_err(|e| format!("health_check.{e}"))?;
            if h.health_check.expected_status != 0
                && !(100..=599).contains(&h.health_check.expected_status)
            {
                return Err("health_check.expected_status: must be 0 or 100-599".into());
            }
            // Phase 5 part 2 LB correctness fields: clamp to the
            // documented ranges instead of rejecting, like the
            // interval above.
            h.health_check.timeout_seconds = h.health_check.timeout_seconds.clamp(1, 60);
            h.health_check.healthy_threshold = h.health_check.healthy_threshold.clamp(1, 100);
            h.health_check.unhealthy_threshold =
                h.health_check.unhealthy_threshold.clamp(1, 100);
            if h.health_check.expected_body.len() > 256
                || h.health_check.expected_body.chars().any(|c| c.is_control())
            {
                return Err(
                    "health_check.expected_body: at most 256 chars, no control characters".into(),
                );
            }
            h.lb_passive_max_fails = h.lb_passive_max_fails.clamp(1, 100);
            // Pending one-click SSL intent is server-managed: keep
            // the stored value, ignore whatever the client sent.
            match existing {
                Some(e) => {
                    h.pending_certificate_id = e["pending_certificate_id"].as_i64();
                    h.pending_ssl_forced = e["pending_ssl_forced"].as_bool();
                    h.pending_ssl_error = e["pending_ssl_error"].as_str().map(str::to_string);
                }
                None => {
                    h.pending_certificate_id = None;
                    h.pending_ssl_forced = None;
                    h.pending_ssl_error = None;
                }
            }
            // Branding titles are plain text injected into <title>:
            // bounded, no markup.
            for (field, value) in [
                ("branding_title_from", &h.branding_title_from),
                ("branding_title_to", &h.branding_title_to),
            ] {
                if value.chars().count() > 200
                    || value
                        .chars()
                        .any(|c| c == '<' || c == '>' || c.is_control())
                {
                    return Err(format!(
                        "{field}: at most 200 chars of plain text (no markup)"
                    ));
                }
            }
            // Per-host DDoS rate override (Wave I): 0/absent = the
            // global per-host rate; clamp absurd values.
            if let Some(rate) = h.ddos_rate_per_minute {
                h.ddos_rate_per_minute = if rate == 0 {
                    None
                } else {
                    Some(rate.min(100_000_000))
                };
            }
            // HTTP cache TTL: 1s..=1day.
            h.http_cache_ttl_secs = h.http_cache_ttl_secs.clamp(1, 86400);
            // Phase 5 part 3 cache depth: same TTL bounds;
            // caps 0 = unlimited; admission is an enum; the
            // strip list is plain parameter names/wildcards.
            h.http_cache_negative_ttl_secs = h.http_cache_negative_ttl_secs.clamp(1, 86400);
            h.http_cache_swr_secs = h.http_cache_swr_secs.clamp(1, 86400);
            if h.http_cache_max_mb > 8192 {
                return Err("http_cache_max_mb: must be 0 (unlimited) or 1-8192".into());
            }
            if h.http_cache_max_entries > 10_000_000 {
                return Err(
                    "http_cache_max_entries: must be 0 (unlimited) or at most 10000000".into(),
                );
            }
            if !matches!(
                h.http_cache_admission.as_str(),
                "always" | "min_uses_2" | "min_uses_3"
            ) {
                return Err(
                    "http_cache_admission: must be always, min_uses_2 or min_uses_3".into(),
                );
            }
            if h.http_cache_strip_query_params.len() > 512
                || h.http_cache_strip_query_params
                    .chars()
                    .any(|c| !(c.is_ascii_alphanumeric() || "_,-* ".contains(c)))
            {
                return Err(
                    "http_cache_strip_query_params: comma-separated parameter names (trailing * wildcard), at most 512 chars"
                        .into(),
                );
            }
            // Phase 3 upstream pool tuning: 0 = built-in default;
            // absurd values are refused, not silently clamped, so
            // the panel shows the operator their mistake.
            for (field, value, max) in [
                ("upstream_connect_timeout_secs", h.upstream_connect_timeout_secs, 120),
                ("upstream_read_timeout_secs", h.upstream_read_timeout_secs, 86_400),
                ("upstream_idle_timeout_secs", h.upstream_idle_timeout_secs, 86_400),
                ("upstream_tcp_keepalive_secs", h.upstream_tcp_keepalive_secs, 86_400),
                ("upstream_pool_size", h.upstream_pool_size, 10_000),
            ] {
                if value > max {
                    return Err(format!("{field}: must be 0 (default) or 1-{max}"));
                }
            }
            // Phase 5 part 1 request size caps: 0 = unlimited;
            // absurd values are refused like the pool tuning.
            if h.max_request_body_bytes > (1 << 40) {
                return Err(
                    "max_request_body_bytes: must be 0 (unlimited) or at most 1099511627776"
                        .into(),
                );
            }
            if h.max_request_header_bytes > (16 << 20) {
                return Err(
                    "max_request_header_bytes: must be 0 (unlimited) or at most 16777216"
                        .into(),
                );
            }
            if h.geo_rules.len() > 32 {
                return Err("geo_rules: at most 32 rules".into());
            }
            for rule in h.geo_rules.iter_mut() {
                if rule.countries.is_empty() {
                    return Err("geo_rules: countries must not be empty".into());
                }
                for c in rule.countries.iter_mut() {
                    *c = c.trim().to_uppercase();
                    if c.len() != 2 || !c.chars().all(|ch| ch.is_ascii_alphabetic()) {
                        return Err("geo_rules: countries must be ISO alpha-2 codes".into());
                    }
                }
                rule.host = validate::normalize_forward_host(&rule.host);
                validate::forward_host(&rule.host)?;
                validate::port(rule.port as u32)?;
                if let Some(e) = validate::forward_target_error(&rule.host, allow_private) {
                    return Err(e);
                }
            }

            // ---- Phase 5 parts 5-14 validation ----
            for (field, value) in [
                ("tls_min_version", &h.tls_min_version), ("tls_max_version", &h.tls_max_version),
            ] {
                if !value.is_empty() && !["1.0","1.1","1.2","1.3"].contains(&value.as_str()) {
                    return Err(format!("{field}: must be empty, 1.0, 1.1, 1.2 or 1.3"));
                }
            }
            if !h.upstream_alpn_mode.is_empty() && !["h1","h2","h2h1"].contains(&h.upstream_alpn_mode.as_str()) {
                return Err("upstream_alpn_mode: must be empty, h1, h2 or h2h1".into());
            }
            if !h.lb_hash_key_source.is_empty() && !["ip","header","cookie","query"].contains(&h.lb_hash_key_source.as_str()) {
                return Err("lb_hash_key_source: must be empty, ip, header, cookie or query".into());
            }
            if matches!(h.lb_hash_key_source.as_str(), "header"|"cookie"|"query") && h.lb_hash_key_name.trim().is_empty() {
                return Err("lb_hash_key_name: required for header/cookie/query hash keys".into());
            }
            for (field, value, max) in [
                ("custom_request_headers", &h.custom_request_headers, 8192usize),
                ("custom_response_headers", &h.custom_response_headers, 8192),
                ("security_headers", &h.security_headers, 8192),
                ("upstream_extra_proxy_headers", &h.upstream_extra_proxy_headers, 4096),
                ("redirect_rules", &h.redirect_rules, 8192),
                ("tls_ciphers", &h.tls_ciphers, 2048),
                ("tls_curves", &h.tls_curves, 1024),
                ("upstream_curves", &h.upstream_curves, 1024),
            ] {
                if value.len() > max || value.chars().any(|c| c.is_control() && c != '\n' && c != '\t') {
                    return Err(format!("{field}: at most {max} chars, no control characters"));
                }
            }
            crate::advanced::validate_waf_rules(&h.waf_rules)?;
            for (field, value) in [("rewrite_from",&h.rewrite_from),("rewrite_to",&h.rewrite_to),("strip_prefix",&h.strip_prefix)] {
                if !value.is_empty() { validate::http_path(value).map_err(|e| format!("{field}: {e}"))?; }
            }
            if !h.host_override.trim().is_empty() {
                validate::forward_host(h.host_override.trim())?;
            }
            if !h.upstream_sni_override.trim().is_empty() {
                validate::forward_host(h.upstream_sni_override.trim())?;
            }
            if !h.forward_auth_url.trim().is_empty() {
                let url = reqwest::Url::parse(h.forward_auth_url.trim()).map_err(|_| "forward_auth_url: invalid URL".to_string())?;
                if !matches!(url.scheme(), "http"|"https") || url.host_str().is_none() {
                    return Err("forward_auth_url: must be http(s) URL with host".into());
                }
                if let Some(host) = url.host_str() {
                    if let Some(e) = validate::forward_target_error(host, allow_private) { return Err(format!("forward_auth_url: {e}")); }
                }
            }
            for (field, value) in [("geo_block_countries",&h.geo_block_countries),("geo_allow_countries",&h.geo_allow_countries)] {
                for c in value.split(',').map(str::trim).filter(|c| !c.is_empty()) {
                    if c.len()!=2 || !c.chars().all(|ch| ch.is_ascii_alphabetic()) {
                        return Err(format!("{field}: ISO alpha-2 codes, comma separated"));
                    }
                }
            }
            if h.service_discovery_enabled {
                validate::forward_host(h.service_discovery_name.trim())?;
                if let Some(e)=validate::forward_target_error(h.service_discovery_name.trim(), allow_private) { return Err(e); }
            }
            if h.mirror_enabled {
                validate::forward_host(h.mirror_host.trim())?;
                validate::port(h.mirror_port as u32)?;
                if h.mirror_percent>100 { return Err("mirror_percent: 0-100".into()); }
                if let Some(e)=validate::forward_target_error(h.mirror_host.trim(), allow_private) { return Err(e); }
            }
            if h.tls_passthrough_enabled {
                validate::forward_host(h.tls_passthrough_host.trim())?;
                if h.tls_passthrough_port!=0 { validate::port(h.tls_passthrough_port as u32)?; }
                if let Some(e)=validate::forward_target_error(h.tls_passthrough_host.trim(), allow_private) { return Err(e); }
            }
            if !h.upstream_connect_proxy_host.trim().is_empty() {
                validate::forward_host(h.upstream_connect_proxy_host.trim())?;
                validate::port(h.upstream_connect_proxy_port as u32)?;
                if let Some(e)=validate::forward_target_error(h.upstream_connect_proxy_host.trim(), allow_private) { return Err(e); }
            }
            if !h.upstream_bind_to.trim().is_empty() && h.upstream_bind_to.trim().parse::<std::net::IpAddr>().is_err() {
                return Err("upstream_bind_to: must be an IP address".into());
            }
            if h.upstream_dscp>63 { return Err("upstream_dscp: 0-63".into()); }
            if h.proxy_protocol_outbound_version>2 { return Err("proxy_protocol_outbound_version: 0, 1 or 2".into()); }
            for (field,value,max) in [
                ("upstream_write_timeout_secs",h.upstream_write_timeout_secs,86400),
                ("upstream_total_connect_timeout_secs",h.upstream_total_connect_timeout_secs,3600),
                ("forward_auth_timeout_secs",h.forward_auth_timeout_secs,60),
                ("websocket_ping_interval_secs",h.websocket_ping_interval_secs,3600),
                ("websocket_timeout_secs",h.websocket_timeout_secs,86400),
                ("service_discovery_interval_secs",h.service_discovery_interval_secs,86400),
                ("circuit_breaker_threshold",h.circuit_breaker_threshold,10000),
                ("circuit_breaker_cooldown_secs",h.circuit_breaker_cooldown_secs,86400),
                ("max_inflight_requests",h.max_inflight_requests,1000000),
                ("dns_cache_ttl_secs",h.dns_cache_ttl_secs,86400),
                ("cors_max_age_secs",h.cors_max_age_secs,86400),
                ("hsts_max_age_secs",h.hsts_max_age_secs,63072000),
            ] {
                if value>max { return Err(format!("{field}: must be 0 or 1-{max}")); }
            }
            serde_json::to_value(h).map_err(|e| e.to_string())
        }
        Kind::RedirectionHosts => {
            let mut h: RedirectionHost = serde_json::from_value(doc).map_err(|e| e.to_string())?;
            h.domain_names = validate::normalize_domains(&h.domain_names);
            h.forward_domain = validate::normalize_domain(&h.forward_domain);
            validate::domain_names(&h.domain_names)?;
            validate::scheme(&h.forward_scheme)?;
            validate::domain_name(&h.forward_domain)?;
            if ![301, 302, 307, 308].contains(&h.status_code) {
                return Err("status_code: must be 301/302/307/308".into());
            }
            serde_json::to_value(h).map_err(|e| e.to_string())
        }
        Kind::DeadHosts => {
            let mut h: DeadHost = serde_json::from_value(doc).map_err(|e| e.to_string())?;
            h.domain_names = validate::normalize_domains(&h.domain_names);
            validate::domain_names(&h.domain_names)?;
            serde_json::to_value(h).map_err(|e| e.to_string())
        }
        Kind::Streams => {
            let mut h: Stream = serde_json::from_value(doc).map_err(|e| e.to_string())?;
            h.forward_host = validate::normalize_forward_host(&h.forward_host);
            validate::port(h.incoming_port as u32)?;
            validate::forward_host(&h.forward_host)?;
            if let Some(e) = validate::forward_target_error(&h.forward_host, allow_private) {
                return Err(e);
            }
            validate::port(h.forward_port as u32)?;
            // Phase 3: TCP and UDP streams both run; TLS-terminating
            // streams are still not implemented and are rejected at
            // create/update instead of accepting a dead stream.
            h.protocol = h.protocol.trim().to_ascii_lowercase();
            if !["tcp", "udp"].contains(&h.protocol.as_str()) {
                return Err("protocol: must be tcp or udp".into());
            }
            if h.ssl_enabled && h.certificate_id.is_none() {
                return Err("certificate_id: required when stream TLS termination is enabled".into());
            }
            if h.dscp>63 { return Err("dscp: 0-63".into()); }
            if !h.upstream_sni.trim().is_empty() { validate::forward_host(h.upstream_sni.trim())?; }
            serde_json::to_value(h).map_err(|e| e.to_string())
        }
        Kind::Certificates => {
            let mut c: Certificate = serde_json::from_value(doc).map_err(|e| e.to_string())?;
            c.domain_names = validate::normalize_domains(&c.domain_names);
            validate::domain_names(&c.domain_names)?;
            if !["letsencrypt", "custom"].contains(&c.provider.as_str()) {
                return Err("provider: must be letsencrypt/custom".into());
            }
            if !c.acme_challenge_type.is_empty() && !["http-01","dns-01"].contains(&c.acme_challenge_type.as_str()) {
                return Err("acme_challenge_type: must be empty, http-01 or dns-01".into());
            }
            if !c.acme_dns_provider.is_empty() && c.acme_dns_provider!="cloudflare" {
                return Err("acme_dns_provider: only cloudflare is supported".into());
            }
            // A custom upload's expiry is known the moment the PEM is
            // parsed: populate expires_at at create/update time from the
            // leaf's NotAfter, via the same inspection the validate
            // endpoint uses, instead of leaving it null until someone
            // runs validate. An unparseable PEM is ignored here —
            // the certificate write plan reports the precise error.
            if c.provider == "custom" {
                if let Some(pem) = c.cert_pem.as_deref().filter(|p| !p.is_empty()) {
                    if let Ok(report) = inspect_certificate(pem, None) {
                        if let Some(exp) = report["expires_at"].as_str() {
                            c.expires_at = Some(exp.to_string());
                        }
                    }
                }
            }
            // cert_pem/key_pem are stripped by serialization (skip_serializing).
            serde_json::to_value(c).map_err(|e| e.to_string())
        }
        Kind::AccessLists => {
            let mut l: AccessList = serde_json::from_value(doc).map_err(|e| e.to_string())?;
            l.name = l.name.trim().to_string();
            validate::display_name(&l.name)?;
            if l.clients.len() > 500 {
                return Err("clients: at most 500".into());
            }
            // Cap auth items: each new/changed password is a bcrypt
            // hash, so an unbounded list is a CPU-amplification knob.
            if l.auth_items.len() > 64 {
                return Err("auth_items: at most 64".into());
            }
            for c in &l.clients {
                validate::ip_or_cidr(&c.address)?;
                if !["allow", "deny"].contains(&c.directive.as_str()) {
                    return Err("client directive: must be allow/deny".into());
                }
            }
            // Stored hashes of the previous version of this list, keyed by
            // username, for update round-trips (see below).
            let existing_hashes: HashMap<String, String> = existing
                .and_then(|e| e["auth_items"].as_array())
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|i| {
                            Some((
                                i["username"].as_str()?.to_string(),
                                i["password"].as_str()?.to_string(),
                            ))
                        })
                        .collect()
                })
                .unwrap_or_default();
            let mut seen_usernames: Vec<String> = Vec::new();
            for item in l.auth_items.iter_mut() {
                item.username = item.username.trim().to_string();
                validate::username(&item.username).map_err(|e| format!("auth item {e}"))?;
                let folded = item.username.to_ascii_lowercase();
                if seen_usernames.contains(&folded) {
                    return Err(format!("auth item {}: duplicate username", item.username));
                }
                seen_usernames.push(folded);
                if item.password == PASSWORD_MASK {
                    // Update round-trip of the masked GET output: keep the
                    // stored hash for this username (SECURITY-REVIEW #4).
                    match existing_hashes.get(&item.username) {
                        Some(h) => item.password = h.clone(),
                        None => {
                            return Err(format!("auth item {}: password required", item.username))
                        }
                    }
                } else if item.password.starts_with("$2") {
                    // A raw hash is only ever accepted when it is byte-equal
                    // to the one already stored for this username; anything
                    // else would bypass the password policy with an
                    // attacker-chosen hash (SECURITY-REVIEW #16).
                    match existing_hashes.get(&item.username) {
                        Some(h) if h == &item.password => {}
                        _ => {
                            return Err(
                                "auth item password: submit the plaintext password, not a hash"
                                    .into(),
                            )
                        }
                    }
                } else {
                    validate::password(&item.password)?;
                    item.password = hash_password(&item.password)?;
                }
            }
            serde_json::to_value(l).map_err(|e| e.to_string())
        }
    }
}

/// Referential check `prepare` cannot do alone (it has no store):
/// a certificate/access-list id that is present must name an existing
/// record. Negative ids are already refused in `prepare`; this
/// refuses dangling positive ids at create/update time (REST + AI),
/// instead of persisting a host whose TLS/auth silently breaks.
pub(crate) fn validate_entity_refs(st: &AppState, kind: Kind, doc: &Value) -> Result<(), String> {
    if matches!(
        kind,
        Kind::ProxyHosts | Kind::RedirectionHosts | Kind::DeadHosts | Kind::Streams
    ) {
        if let Some(id) = doc["certificate_id"].as_i64() {
            if st.store.get(Kind::Certificates, id)?.is_none() {
                return Err(format!("certificate_id: certificate #{id} does not exist"));
            }
        }
    }
    if kind == Kind::ProxyHosts {
        if let Some(id) = doc["access_list_id"].as_i64() {
            if st.store.get(Kind::AccessLists, id)?.is_none() {
                return Err(format!("access_list_id: access list #{id} does not exist"));
            }
        }
        // Phase 4 identity references name Certificate records too.
        for field in ["upstream_client_cert_id", "client_cert_ca_id", "upstream_ca_cert_id"] {
            if let Some(id) = doc[field].as_i64() {
                if st.store.get(Kind::Certificates, id)?.is_none() {
                    return Err(format!("{field}: certificate #{id} does not exist"));
                }
            }
        }
    }
    Ok(())
}

/// After a proxy-host edit: a pending one-click intent whose
/// certificate no longer covers the (edited) domains is terminally
/// cancelled with a visible error, instead of sitting "pending"
/// until an issuance that can never attach completes. A pending
/// certificate that vanished is cancelled the same way.
pub(crate) fn reconcile_pending_after_host_edit(st: &AppState, doc: &mut Value) {
    let Some(cert_id) = doc["pending_certificate_id"].as_i64() else {
        return;
    };
    let domains: Vec<String> = doc["domain_names"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|d| d.as_str().map(|d| d.to_ascii_lowercase()))
                .collect()
        })
        .unwrap_or_default();
    let covers = st
        .store
        .get(Kind::Certificates, cert_id)
        .ok()
        .flatten()
        .is_some_and(|cert| {
            let have: Vec<String> = cert["domain_names"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|d| d.as_str().map(|d| d.to_ascii_lowercase()))
                        .collect()
                })
                .unwrap_or_default();
            !domains.is_empty() && domains.iter().all(|d| have.contains(d))
        });
    if covers {
        return;
    }
    if let Some(obj) = doc.as_object_mut() {
        obj.remove("pending_certificate_id");
        obj.remove("pending_ssl_forced");
        obj.insert(
            "pending_ssl_error".to_string(),
            json!("domains changed while SSL issuance was pending; request SSL again"),
        );
    }
    if doc["certificate_id"].is_null() {
        doc["ssl_forced"] = json!(false);
    }
}

// ---------- generic CRUD handlers ----------

/// The SSRF opt-in from settings (`allow_private_upstreams`, default
/// false). Read per request so a settings change takes effect at once.
pub(crate) fn allow_private_upstreams(st: &AppState) -> bool {
    st.store
        .settings_get()
        .ok()
        .and_then(|s| s["allow_private_upstreams"].as_bool())
        .unwrap_or(false)
}

async fn list_h(State(st): State<Arc<AppState>>, _auth: AuthUser, kind: Kind) -> ApiResult {
    let items = st.store.list(kind).map_err(|e| bad(&e))?;
    let items: Vec<Value> = items
        .into_iter()
        .map(|d| sanitize_for_output(kind, d))
        .collect();
    Ok(Json(json!(items)))
}

async fn get_h(
    State(st): State<Arc<AppState>>,
    _auth: AuthUser,
    kind: Kind,
    Path(id): Path<i64>,
) -> ApiResult {
    match st.store.get(kind, id).map_err(|e| bad(&e))? {
        Some(doc) => Ok(Json(sanitize_for_output(kind, doc))),
        None => Err(not_found()),
    }
}

async fn create_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
    kind: Kind,
    Json(body): Json<Value>,
) -> ApiResult {
    require_admin(&auth)?;
    let allow_private = allow_private_upstreams(&st);
    let mut doc = prepare(kind, body.clone(), None, allow_private).map_err(|e| bad(&e))?;
    validate_entity_refs(&st, kind, &doc).map_err(|e| bad(&e))?;
    // Validate certificate side effects (PEM pair / ACME contact)
    // before anything is created.
    let cert_plan = if kind == Kind::Certificates {
        Some(
            plan_certificate_write(&st, None, None, &doc, &body)
                .map_err(|e| err(StatusCode::UNPROCESSABLE_ENTITY, &e))?,
        )
    } else {
        None
    };
    if kind == Kind::ProxyHosts {
        reconcile_pending_after_host_edit(&st, &mut doc);
    }
    let enabled = doc["enabled"].as_bool().unwrap_or(true);
    // Compound mutation under the mutation lock: insert + side
    // effects + snapshot are one cut; a side-effect failure rolls
    // the created record (and any files) back instead of leaving a
    // half-created certificate behind.
    let _guard = st.store.lock_mutations();
    let id = st
        .store
        .insert_with_id(kind, &doc, enabled)
        .map_err(|e| bad(&e))?;
    let mut extra = json!({});
    if let Some(plan) = &cert_plan {
        match apply_certificate_write(&st, id, plan, "initial issuance requested from admin panel")
        {
            Ok(queued) => {
                if let Some((req_id, created)) = queued {
                    extra["acme_request_id"] = json!(req_id);
                    extra["acme_queued"] = json!(created);
                }
                if let Some(warning) = &plan.renewal_warning {
                    extra["renewal_warning"] = json!(warning);
                }
            }
            Err(e) => {
                let _ = st.store.delete(kind, id);
                let _ = std::fs::remove_file(st.store.data_dir.join(format!("certs/{id}.crt")));
                let _ = std::fs::remove_file(st.store.data_dir.join(format!("certs/{id}.key")));
                let _ = st.store.write_snapshot();
                return Err(bad(&e));
            }
        }
    }
    st.store.write_snapshot().map_err(|e| bad(&e))?;
    st.store.audit(auth.id, "create", kind.name(), id);
    let saved = st.store.get(kind, id).map_err(|e| bad(&e))?;
    let mut out = sanitize_for_output(kind, saved.unwrap_or(Value::Null));
    if let (Some(obj), Some(extra_obj)) = (out.as_object_mut(), extra.as_object()) {
        for (k, v) in extra_obj {
            obj.insert(k.clone(), v.clone());
        }
    }
    Ok(Json(out))
}

async fn update_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
    kind: Kind,
    Path(id): Path<i64>,
    Json(body): Json<Value>,
) -> ApiResult {
    require_admin(&auth)?;
    // CAS loop: prepare (which may resolve DNS / hash passwords)
    // runs outside the mutation lock; the write itself only lands
    // when the stored document is still the one the edit was based
    // on. A concurrent one-click/publish/toggle therefore triggers
    // a re-read + re-prepare instead of being silently overwritten.
    for _attempt in 0..4 {
        let existing = st
            .store
            .get(kind, id)
            .map_err(|e| bad(&e))?
            .ok_or_else(not_found)?;
        let mut body = body.clone();
        body["id"] = json!(id);
        let allow_private = allow_private_upstreams(&st);
        let mut doc =
            prepare(kind, body.clone(), Some(&existing), allow_private).map_err(|e| bad(&e))?;
        validate_entity_refs(&st, kind, &doc).map_err(|e| bad(&e))?;
        if kind == Kind::ProxyHosts {
            reconcile_pending_after_host_edit(&st, &mut doc);
        }
        let cert_plan = if kind == Kind::Certificates {
            Some(
                plan_certificate_write(&st, Some(id), Some(&existing), &doc, &body)
                    .map_err(|e| err(StatusCode::UNPROCESSABLE_ENTITY, &e))?,
            )
        } else {
            None
        };
        let enabled = doc["enabled"].as_bool().unwrap_or(true);
        let _guard = st.store.lock_mutations();
        let swapped = st
            .store
            .update_cas(kind, id, &existing, &doc, enabled)
            .map_err(|e| bad(&e))?;
        if !swapped {
            continue; // concurrent change: re-read and retry
        }
        let mut extra = json!({});
        if let Some(plan) = &cert_plan {
            match apply_certificate_write(
                &st,
                id,
                plan,
                "issuance requested from admin panel (certificate updated)",
            ) {
                Ok(queued) => {
                    if let Some((req_id, created)) = queued {
                        extra["acme_request_id"] = json!(req_id);
                        extra["acme_queued"] = json!(created);
                    }
                    if let Some(warning) = &plan.renewal_warning {
                        extra["renewal_warning"] = json!(warning);
                    }
                }
                Err(e) => {
                    // Roll the record back to the pre-edit document;
                    // the file pair was already restored atomically
                    // by write_cert_pair_atomic on its own failure.
                    let old_enabled = existing["enabled"].as_bool().unwrap_or(true);
                    let _ = st.store.update(kind, id, &existing, old_enabled);
                    let _ = st.store.write_snapshot();
                    return Err(bad(&e));
                }
            }
        }
        st.store.write_snapshot().map_err(|e| bad(&e))?;
        st.store.audit(auth.id, "update", kind.name(), id);
        let saved = st.store.get(kind, id).map_err(|e| bad(&e))?;
        let mut out = sanitize_for_output(kind, saved.unwrap_or(Value::Null));
        if let (Some(obj), Some(extra_obj)) = (out.as_object_mut(), extra.as_object()) {
            for (k, v) in extra_obj {
                obj.insert(k.clone(), v.clone());
            }
        }
        return Ok(Json(out));
    }
    Err(err(
        StatusCode::CONFLICT,
        "resource changed concurrently; reload and retry",
    ))
}

async fn delete_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
    kind: Kind,
    Path(id): Path<i64>,
) -> ApiResult {
    require_admin(&auth)?;
    // Reference checks + delete + files + snapshot under one lock:
    // a host cannot attach the certificate between check and delete.
    let _guard = st.store.lock_mutations();
    if kind == Kind::Certificates {
        // Guard (live find, 2026-12-11): a certificate was deleted from the
        // panel while a proxy host still referenced it; the host kept
        // pointing at the dead cert and its TLS handshake failed for every
        // visitor. Refuse to delete a certificate that is still in use.
        for host_kind in [Kind::ProxyHosts, Kind::RedirectionHosts, Kind::DeadHosts] {
            let in_use = st
                .store
                .list(host_kind)
                .map_err(|e| bad(&e))?
                .iter()
                .any(|h| {
                    h["certificate_id"].as_i64() == Some(id)
                        || h["pending_certificate_id"].as_i64() == Some(id)
                });
            if in_use {
                return Err(err(
                    StatusCode::CONFLICT,
                    "certificate is in use by a host; detach it first",
                ));
            }
        }
        // The panel-managed certificate is likewise in use.
        let panel = crate::panel::read_panel_settings(&st.store);
        if panel.certificate_id == Some(id) {
            return Err(err(
                StatusCode::CONFLICT,
                "certificate is the panel-domain certificate; remove the panel domain first",
            ));
        }
    }
    if kind == Kind::AccessLists {
        // Same dangling-reference hazard for access lists on proxy hosts.
        let in_use = st
            .store
            .list(Kind::ProxyHosts)
            .map_err(|e| bad(&e))?
            .iter()
            .any(|h| h["access_list_id"].as_i64() == Some(id));
        if in_use {
            return Err(err(
                StatusCode::CONFLICT,
                "access list is in use by a host; detach it first",
            ));
        }
    }
    if !st.store.delete(kind, id).map_err(|e| bad(&e))? {
        return Err(not_found());
    }
    if kind == Kind::Certificates {
        let _ = std::fs::remove_file(st.store.data_dir.join(format!("certs/{id}.crt")));
        let _ = std::fs::remove_file(st.store.data_dir.join(format!("certs/{id}.key")));
    }
    st.store.write_snapshot().map_err(|e| bad(&e))?;
    st.store.audit(auth.id, "delete", kind.name(), id);
    Ok(Json(json!({ "deleted": true })))
}

async fn toggle_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
    kind: Kind,
    Path(id): Path<i64>,
) -> ApiResult {
    require_admin(&auth)?;
    // Per-resource guard: access lists and certificates have no enabled
    // state; refuse instead of letting Store::toggle write a bogus
    // `enabled` field into their stored documents (found live,
    // 2026-12-11). Users toggle through user_toggle_h, not here.
    if !kind.toggleable() {
        return Err(bad("this resource cannot be toggled"));
    }
    let _guard = st.store.lock_mutations();
    match st.store.toggle(kind, id).map_err(|e| bad(&e))? {
        Some(enabled) => {
            st.store.write_snapshot().map_err(|e| bad(&e))?;
            st.store.audit(auth.id, "toggle", kind.name(), id);
            Ok(Json(json!({ "id": id, "enabled": enabled })))
        }
        None => Err(not_found()),
    }
}

/// Atomically publish a certificate/key pair: both files are first
/// written to unique tmp names in the certs directory (key 0600,
/// fsynced), the previous pair is moved aside as backup, then the
/// new pair is renamed into place. Any failure restores the backup
/// pair (or removes the half-published new one), so the data plane
/// can never observe a new certificate with the old key (or the
/// reverse) as the settled state.
pub(crate) fn write_cert_pair_atomic(
    data_dir: &std::path::Path,
    id: i64,
    cert_pem: &str,
    key_pem: &str,
) -> Result<(), String> {
    use std::io::Write;
    let dir = data_dir.join("certs");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let suffix = crate::store::unique_tmp_suffix();
    let crt = dir.join(format!("{id}.crt"));
    let key = dir.join(format!("{id}.key"));
    let tmp_crt = dir.join(format!("{id}.crt.tmp-{suffix}"));
    let tmp_key = dir.join(format!("{id}.key.tmp-{suffix}"));
    let bak_crt = dir.join(format!("{id}.crt.bak-{suffix}"));
    let bak_key = dir.join(format!("{id}.key.bak-{suffix}"));
    let write_crt = |path: &std::path::Path| -> Result<(), String> {
        let mut f = std::fs::File::create(path).map_err(|e| e.to_string())?;
        f.write_all(cert_pem.as_bytes())
            .map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644));
        }
        Ok(())
    };
    let cleanup_tmp = |tmp_crt: &std::path::Path, tmp_key: &std::path::Path| {
        let _ = std::fs::remove_file(tmp_crt);
        let _ = std::fs::remove_file(tmp_key);
    };
    if let Err(e) = write_crt(&tmp_crt).and_then(|()| write_file_0600(&tmp_key, key_pem.as_bytes()))
    {
        cleanup_tmp(&tmp_crt, &tmp_key);
        return Err(e);
    }
    // Move the old pair aside (each may be absent on first publish).
    let had_crt = crt.exists();
    let had_key = key.exists();
    let mut backed_up = false;
    let publish = (|| -> Result<(), String> {
        if had_crt {
            std::fs::rename(&crt, &bak_crt).map_err(|e| e.to_string())?;
        }
        if had_key {
            std::fs::rename(&key, &bak_key).map_err(|e| e.to_string())?;
        }
        backed_up = true;
        std::fs::rename(&tmp_crt, &crt).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp_key, &key).map_err(|e| e.to_string())?;
        crate::store::sync_dir(&dir);
        Ok(())
    })();
    match publish {
        Ok(()) => {
            let _ = std::fs::remove_file(&bak_crt);
            let _ = std::fs::remove_file(&bak_key);
            crate::store::sync_dir(&dir);
            Ok(())
        }
        Err(e) => {
            // Roll back to the previous pair exactly.
            cleanup_tmp(&tmp_crt, &tmp_key);
            let _ = std::fs::remove_file(&crt);
            let _ = std::fs::remove_file(&key);
            if backed_up || had_crt {
                let _ = std::fs::rename(&bak_crt, &crt);
            }
            if backed_up || had_key {
                let _ = std::fs::rename(&bak_key, &key);
            }
            crate::store::sync_dir(&dir);
            Err(e)
        }
    }
}

/// Publish a CA certificate uploaded without its key (phase 4):
/// the .crt is replaced atomically and any previous .key is
/// removed, so a stale key can never pair with the new CA cert.
pub(crate) fn write_ca_cert_atomic(
    data_dir: &std::path::Path,
    id: i64,
    cert_pem: &str,
) -> Result<(), String> {
    use std::io::Write;
    let dir = data_dir.join("certs");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let suffix = crate::store::unique_tmp_suffix();
    let tmp_crt = dir.join(format!("{id}.crt.tmp-{suffix}"));
    let write = (|| -> Result<(), String> {
        let mut f = std::fs::File::create(&tmp_crt).map_err(|e| e.to_string())?;
        f.write_all(cert_pem.as_bytes())
            .map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp_crt, std::fs::Permissions::from_mode(0o644));
        }
        std::fs::rename(&tmp_crt, dir.join(format!("{id}.crt"))).map_err(|e| e.to_string())?;
        let _ = std::fs::remove_file(dir.join(format!("{id}.key")));
        crate::store::sync_dir(&dir);
        Ok(())
    })();
    if write.is_err() {
        let _ = std::fs::remove_file(&tmp_crt);
    }
    write
}

/// Validate a custom PEM pair from a request body. `Ok(None)` = no
/// PEMs supplied and existing files may be kept (update path);
/// an error when PEMs are required but missing/invalid/mismatched.
/// PEM bodies never enter the DB doc and are never logged.
fn validate_custom_pem(
    st: &AppState,
    id: Option<i64>,
    body: &Value,
) -> Result<Option<(String, Option<String>)>, String> {
    let cert_pem = body["cert_pem"].as_str().unwrap_or("");
    let key_pem = body["key_pem"].as_str().unwrap_or("");
    if cert_pem.is_empty() && key_pem.is_empty() {
        if let Some(id) = id {
            // Keep existing files: a pair, or a CA certificate
            // stored without a key (phase 4).
            if st.store.data_dir.join(format!("certs/{id}.crt")).exists() {
                return Ok(None);
            }
        }
        return Err("custom certificate requires cert_pem and key_pem".into());
    }
    if cert_pem.is_empty() {
        return Err("custom certificate requires both cert_pem and key_pem".into());
    }
    // Full inspection: parse, validity window is reported but an
    // expired upload is still stored (the operator may be staging
    // it; readiness gates attachment/Force SSL). Chain signatures,
    // purpose and key match must hold.
    let report = inspect_certificate(
        cert_pem,
        if key_pem.is_empty() { None } else { Some(key_pem) },
    )
    .map_err(|e| format!("cert_pem/key_pem: {e}"))?;
    if report["checks"]["chain_signatures"].as_bool() != Some(true) {
        return Err("cert_pem: certificate chain signatures do not verify".into());
    }
    // Phase 4: a CA certificate (basic-constraints CA:TRUE) may be
    // uploaded without its private key — downstream client-cert
    // verification needs only the CA certificate, and the CA key
    // must never have to be handed to the panel. Every other
    // certificate still requires its matching key.
    let is_ca = report["checks"]["is_ca"].as_bool() == Some(true);
    if key_pem.is_empty() {
        if !is_ca {
            return Err("custom certificate requires both cert_pem and key_pem".into());
        }
        return Ok(Some((cert_pem.to_string(), None)));
    }
    if report["checks"]["key_match"].as_bool() != Some(true) {
        return Err("key_pem: private key does not match cert_pem".into());
    }
    // Server certificates, client certificates (upstream mTLS,
    // phase 4) and CA certificates may all be stored; readiness()
    // alone decides what may terminate TLS as a server cert, so a
    // clientAuth-only leaf can never be attached as one.
    if report["checks"]["server_purpose"].as_bool() != Some(true)
        && report["checks"]["client_purpose"].as_bool() != Some(true)
        && !is_ca
    {
        return Err(
            "cert_pem: leaf extended-key-usage allows neither server nor client authentication"
                .into(),
        );
    }
    Ok(Some((cert_pem.to_string(), Some(key_pem.to_string()))))
}

/// Side-effect plan for a certificate create/update, validated
/// BEFORE the record is mutated so a refusal leaves state untouched.
pub(crate) struct CertWritePlan {
    /// (cert_pem, key_pem); key is None only for a CA certificate
    /// uploaded without its private key (phase 4).
    pem_pair: Option<(String, Option<String>)>,
    queue_issuance: bool,
    /// Valid-but-due certificate whose renewal could not be queued
    /// (no ACME contact): the write succeeds, this explains why no
    /// renewal is in flight.
    pub renewal_warning: Option<String>,
}

pub(crate) fn plan_certificate_write(
    st: &AppState,
    id: Option<i64>,
    existing: Option<&Value>,
    doc: &Value,
    body: &Value,
) -> Result<CertWritePlan, String> {
    match doc["provider"].as_str().unwrap_or("") {
        "custom" => Ok(CertWritePlan {
            pem_pair: validate_custom_pem(st, id, body)?,
            queue_issuance: false,
            renewal_warning: None,
        }),
        "letsencrypt" => {
            let domains: Vec<String> = doc["domain_names"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|d| d.as_str().map(|d| d.to_ascii_lowercase()))
                        .collect()
                })
                .unwrap_or_default();
            let readiness = id.map(|cid| {
                crate::certs::readiness(
                    &st.store.data_dir,
                    cid,
                    &domains,
                    crate::acme::RENEWAL_WINDOW_SECS,
                )
            });
            let provider_changed =
                existing.is_some_and(|e| e["provider"].as_str() != Some("letsencrypt"));
            let domains_changed = existing.is_some_and(|e| {
                let old: Vec<String> = e["domain_names"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|d| d.as_str().map(|d| d.to_ascii_lowercase()))
                            .collect()
                    })
                    .unwrap_or_default();
                old != domains
            });
            let queue = existing.is_none()
                || provider_changed
                || domains_changed
                || matches!(
                    readiness,
                    Some(
                        crate::certs::CertReadiness::NotValid
                            | crate::certs::CertReadiness::ValidDue { .. }
                    )
                );
            let mut renewal_warning = None;
            if queue {
                match crate::acme::configured_email(&st.store) {
                    Ok(_) => {}
                    Err(e) => {
                        // A certificate that is valid today (inside
                        // the renewal window) must not make the
                        // whole write fail for a missing contact:
                        // keep it, skip the renewal, say so.
                        if matches!(
                            readiness,
                            Some(crate::certs::CertReadiness::ValidDue { .. })
                        ) {
                            renewal_warning = Some(format!(
                                "certificate is valid but inside the renewal window; \
                                 renewal was not queued: {e}"
                            ));
                        } else {
                            return Err(e);
                        }
                    }
                }
            }
            Ok(CertWritePlan {
                pem_pair: None,
                queue_issuance: queue && renewal_warning.is_none(),
                renewal_warning,
            })
        }
        _ => Err("unknown certificate provider".into()),
    }
}

/// Execute a validated certificate write plan after the record has
/// been inserted/updated. Returns (acme_request_id, created) when
/// issuance was queued/deduped.
pub(crate) fn apply_certificate_write(
    st: &AppState,
    id: i64,
    plan: &CertWritePlan,
    detail: &str,
) -> Result<Option<(i64, bool)>, String> {
    if let Some((cert_pem, key_pem)) = &plan.pem_pair {
        match key_pem {
            Some(key_pem) => {
                write_cert_pair_atomic(&st.store.data_dir, id, cert_pem, key_pem)?
            }
            None => write_ca_cert_atomic(&st.store.data_dir, id, cert_pem)?,
        }
    }
    if plan.queue_issuance {
        let queued = st.store.acme_enqueue_unique(id, "renew", detail)?;
        return Ok(Some(queued));
    }
    Ok(None)
}

// ---------- auth / setup / dashboard ----------

/// Setup status for the panel's route gate: `{"setup": true}` once the
/// first admin exists. The frontend polls this on navigation; until this
/// handler existed it got 405 on every page (only POST was registered).
/// One-time setup token from the installer (PPM_SETUP_TOKEN). When
/// set, POST /api/setup requires it until the first admin exists —
/// closing the exposed-:81 race where the first scanner to reach an
/// unconfigured panel would claim admin.
fn setup_token_required() -> Option<String> {
    std::env::var("PPM_SETUP_TOKEN")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// Constant-time equality for the setup token (lengths are not
/// secret; content comparison does not short-circuit).
fn constant_time_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

async fn setup_status_h(State(st): State<Arc<AppState>>) -> ApiResult {
    let count = st.store.user_count().map_err(|e| bad(&e))?;
    Ok(Json(json!({
        "setup": count > 0,
        "setup_token_required": count == 0 && setup_token_required().is_some(),
    })))
}

async fn setup_h(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult {
    // Already set up: the token is dead either way (409, same as the
    // atomic insert below would produce).
    if st.store.user_count().map_err(|e| bad(&e))? > 0 {
        return Err(err(StatusCode::CONFLICT, "already set up"));
    }
    // Setup-token guessing is rate-limited per client IP (same
    // 5-failures/5-minutes budget as the verify endpoints) and every
    // failure is audited: an unconfigured panel exposed on :81 must
    // not be an unlimited token oracle.
    let ip = client_ip(addr, &headers);
    let budget_key = format!("setup|{ip}");
    verify_budget_check(&st, &budget_key)?;
    if let Some(expected) = setup_token_required() {
        let given = body["setup_token"].as_str().unwrap_or("");
        if given.len() > 512 || !constant_time_eq(given, &expected) {
            st.totp_limiter.record_failure_key(&budget_key, now_unix());
            st.store.audit(0, "setup_failed", "users", 0);
            tokio::time::sleep(Duration::from_millis(500)).await;
            return Err(err(StatusCode::FORBIDDEN, "setup_token_required"));
        }
    }
    let email_owned = crate::store::normalize_email(body["email"].as_str().unwrap_or(""));
    let email = email_owned.as_str();
    let name = body["name"].as_str().unwrap_or("").trim();
    let password = body["password"].as_str().unwrap_or("");
    if let Err(e) = validate::display_name(name)
        .and_then(|()| validate::email(email))
        .and_then(|()| validate::password(password))
    {
        st.totp_limiter.record_failure_key(&budget_key, now_unix());
        st.store.audit(0, "setup_failed", "users", 0);
        return Err(bad(&e));
    }
    st.totp_limiter.record_success_key(&budget_key);
    let hash = hash_password(password).map_err(|e| bad(&e))?;
    // Atomic check-and-insert (SECURITY-REVIEW #7): two concurrent setup
    // calls can no longer both create an admin.
    let id = st
        .store
        .create_first_user(email, name, &hash, &["admin".to_string()])
        .map_err(|e| bad(&e))?
        .ok_or_else(|| err(StatusCode::CONFLICT, "already set up"))?;
    st.store.audit(id, "setup", "users", id);
    let token = issue_token(&st.jwt_secret, id, email, 0).map_err(|e| bad(&e))?;
    let user = st.store.user_by_id(id).map_err(|e| bad(&e))?;
    Ok(Json(
        json!({ "token": token, "user": user.map(|u| u.to_json()) }),
    ))
}

async fn login_h(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult {
    let email_owned = crate::store::normalize_email(body["email"].as_str().unwrap_or(""));
    let email = email_owned.as_str();
    let password = body["password"].as_str().unwrap_or("");
    // Rate limit (SECURITY-REVIEW #8, audit S4): per client IP +
    // account, per-IP ban across accounts, and a per-account budget
    // across all IPs so rotating IPs cannot stuff credentials
    // forever. The client IP is the real peer (via the data plane's
    // X-Forwarded-For when proxied locally).
    let ip = client_ip(addr, &headers);
    let exempt = login_ban_exempt(&st, ip);
    let limit_key = format!("{}|{}", ip, email);
    // Exempt (loopback / whitelisted) sources are never hard-locked
    // by any of the three budgets — progressive delay still applies
    // — so credential stuffing cannot DoS the owner out of his own
    // panel (audit S4 anti-DoS design).
    if st.login_limiter.is_ip_banned(ip, exempt, now_unix())
        || (!exempt && st.login_limiter.is_locked(&limit_key, now_unix()))
        || st
            .login_limiter
            .is_account_locked(email, exempt, now_unix())
    {
        return Err(err(
            StatusCode::TOO_MANY_REQUESTS,
            "too many failed login attempts; try again later",
        ));
    }
    let user = st.store.user_by_email(email).map_err(|e| bad(&e))?;
    // Timing (audit M1): unknown and disabled accounts burn the same
    // full bcrypt verification as a wrong password.
    let ok = match &user {
        Some(u) if u.enabled => verify_password(password, &u.password_hash),
        Some(u) => {
            let _ = verify_password(password, &u.password_hash);
            false
        }
        None => {
            verify_dummy_password(password);
            false
        }
    };
    if !ok {
        let failures = st.login_limiter.record_failure(&limit_key, now_unix());
        st.login_limiter.record_ip_failure(ip, exempt, now_unix());
        let account_failures = st.login_limiter.record_account_failure(email, now_unix());
        // Progressive delay: online guessing gets slower with every
        // failure; a single typo costs 100ms on top of bcrypt.
        tokio::time::sleep(login_failure_delay(failures) + account_failure_delay(account_failures))
            .await;
        return Err(err(StatusCode::UNAUTHORIZED, "invalid credentials"));
    }
    st.login_limiter.record_success(&limit_key);
    st.login_limiter.record_account_success(email);
    let user = user.unwrap();
    // 2FA gate: the password is proven, but no session token is issued
    // until the second factor completes at POST /api/auth/login/2fa.
    // The client gets a short-lived, purpose-bound challenge JWT instead.
    if user.totp_enabled {
        let version = crate::stepup::session_version(&st.store, user.id);
        let challenge = issue_challenge(&st.jwt_secret, user.id, version).map_err(|e| bad(&e))?;
        return Ok(Json(
            json!({ "requires_2fa": true, "challenge": challenge }),
        ));
    }
    let version = crate::stepup::session_version(&st.store, user.id);
    let token = issue_token(&st.jwt_secret, user.id, &user.email, version).map_err(|e| bad(&e))?;
    Ok(Json(json!({ "token": token, "user": user.to_json() })))
}

/// Second login step for TOTP-enabled users: exchanges a valid challenge
/// JWT + a TOTP code (or an unused recovery code, which is consumed) for
/// the normal session-token response.
async fn login_2fa_h(State(st): State<Arc<AppState>>, Json(body): Json<Value>) -> ApiResult {
    let challenge = body["challenge"].as_str().unwrap_or("");
    let code = body["code"].as_str().unwrap_or("");
    let claims = verify_challenge(&st.jwt_secret, challenge).map_err(|e| {
        if e == "expired" {
            err(StatusCode::UNAUTHORIZED, "challenge_expired")
        } else {
            err(StatusCode::UNAUTHORIZED, "invalid_challenge")
        }
    })?;
    let user_id = claims.sub;
    if st.totp_limiter.is_locked(user_id, now_unix()) {
        return Err(err(
            StatusCode::TOO_MANY_REQUESTS,
            "too many failed 2fa attempts; try again later",
        ));
    }
    // No such (enabled, 2FA-on) user: fail exactly like a bad code.
    let user = match st
        .store
        .user_by_id(user_id)
        .map_err(|e| bad(&e))?
        .filter(|u| u.enabled && u.totp_enabled)
    {
        Some(u) => u,
        None => return Err(err(StatusCode::UNAUTHORIZED, "invalid_code")),
    };
    // Challenge binding: minted at a session version; any password/
    // role/2FA change since (all bump the version via
    // revoke_sessions) invalidates it before a code is burned.
    if claims.ver != crate::stepup::session_version(&st.store, user_id) {
        st.store
            .audit(user_id, "login_2fa_failed", "users", user_id);
        return Err(err(StatusCode::UNAUTHORIZED, "invalid_challenge"));
    }
    // Single-use challenge (audit S5): check consumption before
    // burning the TOTP counter, consume only on success.
    let jti = if claims.jti.is_empty() {
        format!("legacy|{}|{}", claims.sub, claims.exp)
    } else {
        claims.jti.clone()
    };
    if st.totp_limiter.challenge_consumed(&jti, now_unix()) {
        st.store
            .audit(user_id, "login_2fa_failed", "users", user_id);
        return Err(err(StatusCode::UNAUTHORIZED, "invalid_challenge"));
    }
    let ok = verify_second_factor(&st, &user, code)?;
    if !ok {
        st.totp_limiter.record_failure(user_id, now_unix());
        st.store
            .audit(user_id, "login_2fa_failed", "users", user_id);
        return Err(err(StatusCode::UNAUTHORIZED, "invalid_code"));
    }
    if !st
        .totp_limiter
        .consume_challenge(&jti, claims.exp, now_unix())
    {
        st.store
            .audit(user_id, "login_2fa_failed", "users", user_id);
        return Err(err(StatusCode::UNAUTHORIZED, "invalid_challenge"));
    }
    st.totp_limiter.record_success(user_id);
    st.store.audit(user_id, "login", "users", user_id);
    let version = crate::stepup::session_version(&st.store, user.id);
    let token = issue_token(&st.jwt_secret, user.id, &user.email, version).map_err(|e| bad(&e))?;
    Ok(Json(json!({ "token": token, "user": user.to_json() })))
}

/// Accept a TOTP code against the user's ACTIVE secret, or an unused
/// recovery code (consumed on use). Returns Ok(false) for a bad code.
/// The pending secret of an unfinished setup is never consulted here —
/// callers gate on `totp_enabled` before calling.
fn verify_second_factor(
    st: &AppState,
    user: &crate::store::UserRow,
    code: &str,
) -> Result<bool, (StatusCode, Json<Value>)> {
    if let Some(secret) = &user.totp_secret {
        if let Some(counter) = totp::verify_counter(secret, code, now_unix()) {
            // Replay rejection (audit S5): each time-step code works
            // once per user, across login/step-up/disable alike.
            return Ok(st
                .totp_limiter
                .check_and_record_totp_counter(user.id, counter));
        }
    }
    // Atomic consume in the store (lock + CAS on the stored list):
    // the same recovery code presented concurrently can succeed
    // exactly once; a stale user snapshot cannot resurrect it.
    st.store
        .user_consume_recovery_code(user.id, code)
        .map_err(|e| bad(&e))
}

/// GET /api/auth/step-up — whether this account must step up for
/// sensitive operations (TOTP enabled) and until when the current
/// step-up window runs.
async fn step_up_status_h(State(st): State<Arc<AppState>>, auth: AuthUser) -> ApiResult {
    let user = st
        .store
        .user_by_id(auth.id)
        .map_err(|e| bad(&e))?
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "user gone or disabled"))?;
    let active_until = st.step_up.active_until(auth.id, now_unix());
    Ok(Json(json!({
        "required": user.totp_enabled,
        "active_until": active_until,
    })))
}

/// POST /api/auth/step-up — prove the second factor (TOTP or an
/// unused recovery code, consumed) to unlock sensitive operations
/// for five minutes. Rate-limited exactly like the 2FA login step;
/// success and failure are audited.
async fn step_up_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
    Json(body): Json<Value>,
) -> ApiResult {
    let code = body["code"].as_str().unwrap_or("");
    let user = st
        .store
        .user_by_id(auth.id)
        .map_err(|e| bad(&e))?
        .filter(|u| u.enabled)
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "user gone or disabled"))?;
    if !user.totp_enabled {
        return Err(bad("two-factor authentication is not enabled"));
    }
    if st.totp_limiter.is_locked(auth.id, now_unix()) {
        return Err(err(
            StatusCode::TOO_MANY_REQUESTS,
            "too many failed 2fa attempts; try again later",
        ));
    }
    if !verify_second_factor(&st, &user, code)? {
        st.totp_limiter.record_failure(auth.id, now_unix());
        st.store.audit(auth.id, "step_up_failed", "users", auth.id);
        return Err(err(StatusCode::UNAUTHORIZED, "invalid_code"));
    }
    st.totp_limiter.record_success(auth.id);
    let until = st.step_up.mark(auth.id, now_unix());
    st.store.audit(auth.id, "step_up", "users", auth.id);
    Ok(Json(json!({
        "ok": true,
        "required": true,
        "expires_at": until,
        "active_until": until,
    })))
}

async fn me_h(State(st): State<Arc<AppState>>, auth: AuthUser) -> ApiResult {
    match st.store.user_by_id(auth.id).map_err(|e| bad(&e))? {
        Some(u) if u.enabled => Ok(Json(u.to_json())),
        _ => Err(err(StatusCode::UNAUTHORIZED, "user gone or disabled")),
    }
}

// ---------- profile + security (self-service) ----------

/// PUT /api/auth/profile — the current user edits their own name/email.
async fn profile_update_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
    Json(body): Json<Value>,
) -> ApiResult {
    let name = body["name"].as_str().unwrap_or("").trim();
    let email_owned = crate::store::normalize_email(body["email"].as_str().unwrap_or(""));
    let email = email_owned.as_str();
    if name.is_empty() || name.chars().count() > 120 {
        return Err(bad("name: required, at most 120 characters"));
    }
    validate::email(email).map_err(|e| bad(&e))?;
    // Email change is a credential change: step-up gated when the
    // account has TOTP (audit S6). Name-only edits stay free.
    if email != crate::store::normalize_email(&auth.email) {
        let totp_enabled = st
            .store
            .user_by_id(auth.id)
            .ok()
            .flatten()
            .map(|u| u.totp_enabled)
            .unwrap_or(false);
        if totp_enabled && !st.step_up.is_active(auth.id, now_unix()) {
            return Err(err(StatusCode::FORBIDDEN, "step_up_required"));
        }
    }
    // Uniqueness: another account already owning this email is a 409
    // (the UNIQUE constraint is the backstop for the race).
    if email != auth.email {
        if let Some(other) = st.store.user_by_email(email).map_err(|e| bad(&e))? {
            if other.id != auth.id {
                return Err(err(StatusCode::CONFLICT, "email already in use"));
            }
        }
    }
    st.store.update_profile(auth.id, name, email).map_err(|e| {
        if e.contains("UNIQUE constraint") {
            err(StatusCode::CONFLICT, "email already in use")
        } else {
            bad(&e)
        }
    })?;
    st.store
        .audit(auth.id, "user.profile_update", "users", auth.id);
    let user = st.store.user_by_id(auth.id).map_err(|e| bad(&e))?;
    Ok(Json(user.map(|u| u.to_json()).unwrap_or(Value::Null)))
}

/// Revoke all existing sessions for a user and mint a fresh token
/// for the current one (password / 2FA changes).
fn revoke_and_reissue(
    st: &AppState,
    user: &crate::store::UserRow,
) -> Result<String, (StatusCode, Json<Value>)> {
    let version = crate::stepup::revoke_sessions(&st.store, user.id).map_err(|e| bad(&e))?;
    st.step_up.clear(user.id);
    issue_token(&st.jwt_secret, user.id, &user.email, version).map_err(|e| bad(&e))
}

/// Shared verify-endpoint budget (audit S8): 5 failures / 5 minutes
/// per user+purpose, then 429. Returns Err when locked.
fn verify_budget_check(st: &AppState, key: &str) -> Result<(), (StatusCode, Json<Value>)> {
    if st.totp_limiter.is_locked_key(key, now_unix()) {
        return Err(err(
            StatusCode::TOO_MANY_REQUESTS,
            "too many failed verification attempts; try again later",
        ));
    }
    Ok(())
}

/// PUT /api/auth/password — change own password, proving the current one.
async fn password_change_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
    Json(body): Json<Value>,
) -> ApiResult {
    let current = body["current_password"].as_str().unwrap_or("");
    let new = body["new_password"].as_str().unwrap_or("");
    let user = st
        .store
        .user_by_id(auth.id)
        .map_err(|e| bad(&e))?
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "user gone or disabled"))?;
    let budget_key = format!("pw|{}", auth.id);
    verify_budget_check(&st, &budget_key)?;
    if !verify_password(current, &user.password_hash) {
        st.totp_limiter.record_failure_key(&budget_key, now_unix());
        // Distinct machine-readable text: the frontend maps it to the
        // "current password is wrong" field error.
        return Err(bad("current_password_incorrect"));
    }
    st.totp_limiter.record_success_key(&budget_key);
    validate::password(new).map_err(|e| bad(&e))?;
    let hash = hash_password(new).map_err(|e| bad(&e))?;
    st.store
        .update_password_hash(auth.id, &hash)
        .map_err(|e| bad(&e))?;
    // Revoke every previously issued session token (a stolen token
    // must not survive the password change that was meant to kill
    // it) and any live step-up window. A fresh token at the new
    // version is returned so the current session can continue.
    let token = revoke_and_reissue(&st, &user)?;
    st.store
        .audit(auth.id, "user.password_change", "users", auth.id);
    Ok(Json(json!({ "ok": true, "token": token })))
}

/// POST /api/auth/2fa/setup — start enrollment: a fresh secret is stored
/// as PENDING (totp_enabled unchanged) and returned with its otpauth URL
/// and QR SVG. Nothing about the login flow changes until enable.
async fn twofa_setup_h(State(st): State<Arc<AppState>>, auth: AuthUser) -> ApiResult {
    let user = st
        .store
        .user_by_id(auth.id)
        .map_err(|e| bad(&e))?
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "user gone or disabled"))?;
    if user.totp_enabled {
        return Err(err(
            StatusCode::CONFLICT,
            "two-factor authentication is already enabled",
        ));
    }
    let secret = totp::generate_secret().map_err(|e| bad(&e))?;
    st.store
        .user_set_totp_pending(auth.id, &secret)
        .map_err(|e| bad(&e))?;
    let url = totp::otpauth_url(totp::ISSUER, &user.email, &secret);
    let qr = totp::qr_svg(&url).map_err(|e| bad(&e))?;
    Ok(Json(
        json!({ "secret": secret, "otpauth_url": url, "qr_svg": qr }),
    ))
}

/// POST /api/auth/2fa/enable — prove possession of the pending secret,
/// activate 2FA and mint the one-time-displayed recovery codes.
async fn twofa_enable_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
    Json(body): Json<Value>,
) -> ApiResult {
    let code = body["code"].as_str().unwrap_or("");
    // Enabling 2FA is a credential change: a stolen session alone
    // must not be able to enroll an attacker's authenticator (and
    // harvest the recovery codes). Current password required, same
    // budget/error as the password-change endpoint.
    let current_password = body["current_password"]
        .as_str()
        .or_else(|| body["password"].as_str())
        .unwrap_or("");
    let user = st
        .store
        .user_by_id(auth.id)
        .map_err(|e| bad(&e))?
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "user gone or disabled"))?;
    if user.totp_enabled {
        return Err(err(
            StatusCode::CONFLICT,
            "two-factor authentication is already enabled",
        ));
    }
    let secret = match &user.totp_secret {
        Some(s) => s.clone(),
        None => return Err(bad("no 2fa setup in progress")),
    };
    let budget_key = format!("2fa-enable|{}", auth.id);
    verify_budget_check(&st, &budget_key)?;
    if !verify_password(current_password, &user.password_hash) {
        st.totp_limiter.record_failure_key(&budget_key, now_unix());
        st.store
            .audit(auth.id, "user.2fa_enable_failed", "users", auth.id);
        return Err(bad("current_password_incorrect"));
    }
    let counter = totp::verify_counter(&secret, code, now_unix());
    if counter.is_none() {
        st.totp_limiter.record_failure_key(&budget_key, now_unix());
        return Err(bad("invalid_code"));
    }
    st.totp_limiter.record_success_key(&budget_key);
    // Note: the enrollment proof does not consume the counter —
    // sessions are revoked/reissued here, and the same code may
    // immediately complete a login or step-up. Every authentication
    // use after enrollment is single-use per counter (S5).
    let _ = counter;
    let codes = totp::generate_recovery_codes().map_err(|e| bad(&e))?;
    let hashes: Vec<String> = codes
        .iter()
        .map(|c| totp::hash_recovery_code(c))
        .collect::<Result<_, _>>()
        .map_err(|e| bad(&e))?;
    st.store
        .user_enable_totp(auth.id, &serde_json::to_string(&hashes).unwrap())
        .map_err(|e| bad(&e))?;
    st.store.audit(auth.id, "user.2fa_enable", "users", auth.id);
    // Sessions minted before 2FA existed must not bypass it.
    let token = revoke_and_reissue(&st, &user)?;
    // The only place plaintext recovery codes ever leave the server.
    Ok(Json(json!({ "recovery_codes": codes, "token": token })))
}

/// POST /api/auth/2fa/disable — proof required (TOTP or a recovery code);
/// a bare session is never enough to strip the second factor.
async fn twofa_disable_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
    Json(body): Json<Value>,
) -> ApiResult {
    let code = body["code"].as_str().unwrap_or("");
    let user = st
        .store
        .user_by_id(auth.id)
        .map_err(|e| bad(&e))?
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "user gone or disabled"))?;
    if !user.totp_enabled {
        return Err(bad("two-factor authentication is not enabled"));
    }
    let budget_key = format!("2fa-disable|{}", auth.id);
    verify_budget_check(&st, &budget_key)?;
    if !verify_second_factor(&st, &user, code)? {
        st.totp_limiter.record_failure_key(&budget_key, now_unix());
        return Err(bad("invalid_code"));
    }
    st.totp_limiter.record_success_key(&budget_key);
    st.store.user_disable_totp(auth.id).map_err(|e| bad(&e))?;
    st.store
        .audit(auth.id, "user.2fa_disable", "users", auth.id);
    let token = revoke_and_reissue(&st, &user)?;
    Ok(Json(json!({ "ok": true, "token": token })))
}

/// POST /api/auth/2fa/recovery/regenerate — replace all recovery codes.
/// Requires a TOTP code (a recovery code may not mint more of itself).
async fn twofa_recovery_regenerate_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
    Json(body): Json<Value>,
) -> ApiResult {
    let code = body["code"].as_str().unwrap_or("");
    let user = st
        .store
        .user_by_id(auth.id)
        .map_err(|e| bad(&e))?
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "user gone or disabled"))?;
    if !user.totp_enabled {
        return Err(bad("two-factor authentication is not enabled"));
    }
    let budget_key = format!("2fa-regen|{}", auth.id);
    verify_budget_check(&st, &budget_key)?;
    let counter = match &user.totp_secret {
        Some(s) => totp::verify_counter(s, code, now_unix()),
        None => None,
    };
    let totp_ok = counter
        .map(|c| st.totp_limiter.check_and_record_totp_counter(auth.id, c))
        .unwrap_or(false);
    if !totp_ok {
        st.totp_limiter.record_failure_key(&budget_key, now_unix());
        return Err(bad("invalid_code"));
    }
    st.totp_limiter.record_success_key(&budget_key);
    let codes = totp::generate_recovery_codes().map_err(|e| bad(&e))?;
    let hashes: Vec<String> = codes
        .iter()
        .map(|c| totp::hash_recovery_code(c))
        .collect::<Result<_, _>>()
        .map_err(|e| bad(&e))?;
    st.store
        .user_set_recovery_codes(auth.id, &serde_json::to_string(&hashes).unwrap())
        .map_err(|e| bad(&e))?;
    st.store
        .audit(auth.id, "user.2fa_recovery_regenerate", "users", auth.id);
    let token = revoke_and_reissue(&st, &user)?;
    Ok(Json(json!({ "recovery_codes": codes, "token": token })))
}

async fn health_h(State(st): State<Arc<AppState>>) -> ApiResult {
    // ACME health is reported alongside the core status (ACME.md §9:
    // module state only, never sensitive detail). A broken ACME module
    // must not fail the health of the data plane / API themselves.
    let mut acme = crate::acme::status_snapshot();
    if let Ok(counts) = st.store.acme_status_counts() {
        let map: serde_json::Map<String, Value> =
            counts.into_iter().map(|(s, n)| (s, json!(n))).collect();
        acme["requests"] = Value::Object(map);
    }
    if !st.store.health_check() {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "status": "degraded",
                "db": "locked",
                "version": env!("CARGO_PKG_VERSION"),
                "acme": acme,
            })),
        ));
    }
    Ok(Json(json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "acme": acme,
    })))
}

/// Days since the unix epoch for today (UTC).
fn today_days() -> i64 {
    now_unix() / 86400
}

fn iso_date_days(s: &str) -> Option<i64> {
    let date = s.get(0..10)?;
    let mut it = date.split('-');
    let y: i64 = it.next()?.parse().ok()?;
    let m: i64 = it.next()?.parse().ok()?;
    let d: i64 = it.next()?.parse().ok()?;
    Some(days_from_civil(y, m, d))
}

async fn dashboard_h(State(st): State<Arc<AppState>>, _auth: AuthUser) -> ApiResult {
    let s = &st.store;
    let certs = s.list(Kind::Certificates).map_err(|e| bad(&e))?;
    let today = today_days();
    let expiring = certs
        .iter()
        .filter(|c| {
            c["expires_at"]
                .as_str()
                .and_then(iso_date_days)
                .map(|d| d >= today && d - today <= 30)
                .unwrap_or(false)
        })
        .count();
    Ok(Json(json!({
        "proxy_hosts": s.count(Kind::ProxyHosts).map_err(|e| bad(&e))?,
        "redirection_hosts": s.count(Kind::RedirectionHosts).map_err(|e| bad(&e))?,
        "dead_hosts": s.count(Kind::DeadHosts).map_err(|e| bad(&e))?,
        "streams": s.count(Kind::Streams).map_err(|e| bad(&e))?,
        "certificates": s.count(Kind::Certificates).map_err(|e| bad(&e))?,
        "certificates_expiring_soon": expiring,
        "access_lists": s.count(Kind::AccessLists).map_err(|e| bad(&e))?,
        "users": s.user_count().map_err(|e| bad(&e))?,
        "version": env!("CARGO_PKG_VERSION"),
    })))
}

// ---------- system / container resource usage ----------

async fn system_h(State(_st): State<Arc<AppState>>, auth: AuthUser) -> ApiResult {
    require_admin(&auth)?;
    Ok(Json(
        serde_json::to_value(sysstat::sample()).unwrap_or(Value::Null),
    ))
}

/// Resource history for the Monitoring page: samples persisted by the
/// background sampler (see main.rs), averaged into time buckets for
/// longer ranges so the payload stays small.
/// Bucket width for `GET /api/system/history`: raw 10s samples for the
/// 1m/5m chart ranges, 1-minute averages up to an hour, 5-minute up to
/// a day, hourly averages for the 1-week range (168 points).
fn history_bucket_seconds(minutes: i64) -> i64 {
    if minutes <= 5 {
        0
    } else if minutes <= 60 {
        60
    } else if minutes <= 1440 {
        300
    } else {
        3600
    }
}

async fn system_history_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult {
    require_admin(&auth)?;
    let minutes: i64 = q
        .get("minutes")
        .and_then(|v| v.parse().ok())
        .unwrap_or(30)
        .clamp(1, 10_080);
    let bucket_seconds = history_bucket_seconds(minutes);
    let since = now_unix() - minutes * 60;
    let rows = st
        .store
        .system_samples_query(since, bucket_seconds)
        .map_err(|e| bad(&e))?;
    let samples: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({
                "ts": r.ts,
                "host_cpu": r.host_cpu,
                "host_mem_pct": r.host_mem_pct,
                "disk_pct": r.disk_pct,
                "load1": r.load1,
                "cont_cpu": r.cont_cpu,
                "cont_rss_mb": (r.cont_rss as f64 / 1_048_576.0 * 10.0).round() / 10.0,
                "cont_mem_pct": r.cont_mem_pct,
                "net_in_bps": r.net_in_bps,
                "net_out_bps": r.net_out_bps,
            })
        })
        .collect();
    Ok(Json(json!({
        "samples": samples,
        "bucket_seconds": bucket_seconds,
    })))
}

/// Resource-usage sampling for `GET /api/system` (dashboard widgets),
/// the background sampler in main.rs and `GET /api/system/history`
/// (Monitoring page). Everything is read from /proc and the cgroup
/// filesystem at sample time; CPU percentages are deltas against the
/// previous sample, kept in `CPU_PREV` (a module-level Mutex because
/// `AppState` is constructed in main.rs and cannot grow a field from
/// here). Every reader is total: a missing/unparsable source degrades
/// to zeros/nulls, never a panic and never an error response.
pub(crate) mod sysstat {
    use serde::Serialize;
    use std::sync::Mutex;

    /// Host-wide resource usage in one sample.
    #[derive(Debug, Clone, Copy, Serialize)]
    pub struct HostStats {
        pub cpu_percent: f64,
        pub cores: u32,
        pub mem_total_bytes: u64,
        pub mem_used_bytes: u64,
        pub mem_percent: f64,
        pub swap_total_bytes: u64,
        pub swap_used_bytes: u64,
        pub disk_total_bytes: u64,
        pub disk_used_bytes: u64,
        pub disk_percent: f64,
        pub load: [f64; 3],
        pub uptime_seconds: u64,
    }

    /// This process's (the container's) resource usage in one sample.
    #[derive(Debug, Clone, Copy, Serialize)]
    pub struct ContainerStats {
        pub cpu_percent: f64,
        pub mem_rss_bytes: u64,
        pub mem_limit_bytes: Option<u64>,
        pub mem_percent: Option<f64>,
        /// cgroup memory.current (whole panel stack), fallback RSS.
        pub mem_current_bytes: u64,
        /// Stack usage as % of host RAM (shown and persisted when
        /// there is no limit).
        pub mem_host_percent: Option<f64>,
        pub uptime_seconds: u64,
    }

    impl ContainerStats {
        /// The container-memory % persisted into `system_samples`
        /// for the Monitoring history: % of the cgroup limit when
        /// one exists, otherwise % of host RAM. Persisting only
        /// `mem_percent` left the series permanently empty on
        /// limit-less containers (the common deployment).
        pub fn persisted_mem_percent(&self) -> Option<f64> {
            self.mem_percent.or(self.mem_host_percent)
        }
    }

    /// One full resource sample — the `GET /api/system` payload; the
    /// background sampler also persists it (see store::SystemSample).
    #[derive(Debug, Clone, Copy, Serialize)]
    pub struct SystemInfo {
        pub host: HostStats,
        pub container: ContainerStats,
        pub version: &'static str,
    }

    /// One combined CPU observation: host jiffies from /proc/stat and
    /// this process's jiffies from /proc/self/stat, read together so
    /// both percentages share the same delta window.
    #[derive(Clone, Copy)]
    struct CpuSample {
        host_total: u64,
        host_busy: u64,
        proc_ticks: u64,
    }

    static CPU_PREV: Mutex<Option<CpuSample>> = Mutex::new(None);

    /// USER_HZ for the starttime field of /proc/self/stat (100 on all
    /// mainstream Linux architectures/distributions).
    const HERTZ: u64 = 100;

    fn read(path: &str) -> Option<String> {
        std::fs::read_to_string(path).ok()
    }

    fn pct1(x: f64) -> f64 {
        (x * 10.0).round() / 10.0
    }

    /// Parse the aggregate `cpu` line of /proc/stat into
    /// (total, busy) jiffies. busy = total - idle - iowait.
    pub fn parse_proc_stat_cpu(content: &str) -> Option<(u64, u64)> {
        let line = content.lines().next()?;
        let mut it = line.split_whitespace();
        if it.next()? != "cpu" {
            return None;
        }
        let fields: Vec<u64> = it.map(|f| f.parse().ok()).collect::<Option<Vec<_>>>()?;
        if fields.len() < 5 {
            return None;
        }
        let total: u64 = fields.iter().sum();
        let idle_all = fields[3] + fields[4]; // idle + iowait
        Some((total, total.saturating_sub(idle_all)))
    }

    /// Parse /proc/self/stat into (utime, stime, starttime) in clock
    /// ticks. The comm field (in parentheses) may itself contain
    /// spaces and parens, so fields are counted from the LAST ')'.
    pub fn parse_self_stat(content: &str) -> Option<(u64, u64, u64)> {
        let after = &content[content.rfind(')')? + 1..];
        // tokens[0] is field 3 (state); utime/stime/starttime are
        // fields 14/15/22, i.e. token indices 11/12/19.
        let t: Vec<&str> = after.split_whitespace().collect();
        if t.len() < 20 {
            return None;
        }
        Some((
            t[11].parse().ok()?,
            t[12].parse().ok()?,
            t[19].parse().ok()?,
        ))
    }

    #[derive(Default, Clone, Copy)]
    pub struct MemInfo {
        pub total: u64,
        pub available: u64,
        pub swap_total: u64,
        pub swap_free: u64,
    }

    /// Parse /proc/meminfo (values are kB) into byte counts.
    pub fn parse_meminfo(content: &str) -> MemInfo {
        let mut m = MemInfo::default();
        for line in content.lines() {
            let mut parts = line.split_whitespace();
            let (key, val) = match (parts.next(), parts.next()) {
                (Some(k), Some(v)) => (k, v),
                _ => continue,
            };
            let kb: u64 = match val.parse() {
                Ok(v) => v,
                Err(_) => continue,
            };
            match key {
                "MemTotal:" => m.total = kb * 1024,
                "MemAvailable:" => m.available = kb * 1024,
                "SwapTotal:" => m.swap_total = kb * 1024,
                "SwapFree:" => m.swap_free = kb * 1024,
                _ => {}
            }
        }
        m
    }

    /// Parse /proc/loadavg into [1, 5, 15] minute load averages.
    pub fn parse_loadavg(content: &str) -> [f64; 3] {
        let mut out = [0.0; 3];
        for (i, tok) in content.split_whitespace().take(3).enumerate() {
            out[i] = tok.parse().unwrap_or(0.0);
        }
        out
    }

    /// Parse the first field of /proc/uptime (seconds since boot).
    pub fn parse_uptime(content: &str) -> f64 {
        content
            .split_whitespace()
            .next()
            .and_then(|t| t.parse().ok())
            .unwrap_or(0.0)
    }

    /// Parse VmRSS (kB → bytes) from /proc/self/status content.
    pub fn parse_status_rss(content: &str) -> u64 {
        for line in content.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                if let Some(kb) = rest.split_whitespace().next() {
                    return kb.parse::<u64>().unwrap_or(0) * 1024;
                }
            }
        }
        0
    }

    /// Parse a cgroup memory limit: the literal `max` (v2) and the
    /// v1 "effectively unlimited" sentinel both mean no limit.
    pub fn parse_cgroup_limit(content: &str) -> Option<u64> {
        let v: u64 = content.trim().parse().ok()?;
        // v1 reports unlimited as a page-aligned value near i64::MAX.
        if v >= (1 << 60) {
            return None;
        }
        Some(v)
    }

    fn cgroup_limit() -> Option<u64> {
        if let Some(c) = read("/sys/fs/cgroup/memory.max") {
            return parse_cgroup_limit(&c);
        }
        read("/sys/fs/cgroup/memory/memory.limit_in_bytes").and_then(|c| parse_cgroup_limit(&c))
    }

    /// (total, used) bytes of the filesystem mounted at `/` via statvfs.
    fn disk_usage() -> (u64, u64) {
        let path = match std::ffi::CString::new("/") {
            Ok(p) => p,
            Err(_) => return (0, 0),
        };
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(path.as_ptr(), &mut st) } != 0 {
            return (0, 0);
        }
        let frsize = st.f_frsize as u64;
        let total = st.f_blocks as u64 * frsize;
        let free = st.f_bfree as u64 * frsize;
        (total, total.saturating_sub(free))
    }

    /// Take one resource sample now. CPU percentages are deltas
    /// against the previous call (0.0 on the first call).
    pub fn sample() -> SystemInfo {
        // --- CPU: host + this process, delta against previous call ---
        let host_cpu = read("/proc/stat").and_then(|c| parse_proc_stat_cpu(&c));
        let self_stat = read("/proc/self/stat").and_then(|c| parse_self_stat(&c));
        let cores = std::thread::available_parallelism()
            .map(|n| n.get() as u32)
            .unwrap_or(1);
        let (mut host_cpu_percent, mut proc_cpu_percent) = (0.0, 0.0);
        if let (Some((total, busy)), Some((utime, stime, _))) = (host_cpu, self_stat) {
            let cur = CpuSample {
                host_total: total,
                host_busy: busy,
                proc_ticks: utime + stime,
            };
            // Poison-tolerant: a panicked earlier call must not wedge
            // every later one.
            let mut guard = CPU_PREV.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(prev) = *guard {
                let dt = cur.host_total.saturating_sub(prev.host_total) as f64;
                if dt > 0.0 {
                    host_cpu_percent =
                        (cur.host_busy.saturating_sub(prev.host_busy) as f64) / dt * 100.0;
                    // Docker-stats semantics: 100% = one full core.
                    proc_cpu_percent = (cur.proc_ticks.saturating_sub(prev.proc_ticks) as f64) / dt
                        * cores as f64
                        * 100.0;
                }
            }
            *guard = Some(cur);
        }

        // --- memory / swap ---
        let mem = read("/proc/meminfo")
            .map(|c| parse_meminfo(&c))
            .unwrap_or_default();
        let mem_used = mem.total.saturating_sub(mem.available);
        let mem_percent = if mem.total > 0 {
            mem_used as f64 / mem.total as f64 * 100.0
        } else {
            0.0
        };
        let swap_used = mem.swap_total.saturating_sub(mem.swap_free);

        // --- uptimes ---
        let host_uptime = read("/proc/uptime")
            .map(|c| parse_uptime(&c))
            .unwrap_or(0.0);
        let proc_uptime = self_stat
            .map(|(_, _, start)| (host_uptime - (start as f64 / HERTZ as f64)).max(0.0) as u64)
            .unwrap_or(0);

        // --- container memory ---
        let rss = read("/proc/self/status")
            .map(|c| parse_status_rss(&c))
            .unwrap_or(0);
        let limit = cgroup_limit();
        let current = read("/sys/fs/cgroup/memory.current")
            .and_then(|c| c.trim().parse::<u64>().ok())
            .or_else(|| read("/sys/fs/cgroup/memory/memory.usage_in_bytes").and_then(|c| c.trim().parse::<u64>().ok()))
            .unwrap_or(rss);
        let mem_percent_c = limit
            .filter(|&l| l > 0)
            .map(|l| pct1(current as f64 / l as f64 * 100.0));
        let mem_host_percent = if mem.total > 0 {
            Some(pct1(current as f64 / mem.total as f64 * 100.0))
        } else { None };

        // --- disk / load ---
        let (disk_total, disk_used) = disk_usage();
        let disk_percent = if disk_total > 0 {
            disk_used as f64 / disk_total as f64 * 100.0
        } else {
            0.0
        };
        let load = read("/proc/loadavg")
            .map(|c| parse_loadavg(&c))
            .unwrap_or([0.0; 3]);

        SystemInfo {
            host: HostStats {
                cpu_percent: pct1(host_cpu_percent),
                cores,
                mem_total_bytes: mem.total,
                mem_used_bytes: mem_used,
                mem_percent: pct1(mem_percent),
                swap_total_bytes: mem.swap_total,
                swap_used_bytes: swap_used,
                disk_total_bytes: disk_total,
                disk_used_bytes: disk_used,
                disk_percent: pct1(disk_percent),
                load,
                uptime_seconds: host_uptime as u64,
            },
            container: ContainerStats {
                cpu_percent: pct1(proc_cpu_percent),
                mem_rss_bytes: rss,
                mem_limit_bytes: limit,
                mem_percent: mem_percent_c,
                mem_current_bytes: current,
                mem_host_percent,
                uptime_seconds: proc_uptime,
            },
            version: env!("CARGO_PKG_VERSION"),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn proc_stat_cpu_parses_total_and_busy() {
            let content = "cpu  100 0 100 600 100 0 50 50 0 0\ncpu0 50 0 50 300 50 0 25 25 0 0\n";
            // total = 1000, idle+iowait = 700 -> busy 300.
            assert_eq!(parse_proc_stat_cpu(content), Some((1000, 300)));
            assert_eq!(parse_proc_stat_cpu("intr 1 2 3"), None);
            assert_eq!(parse_proc_stat_cpu("cpu 1 2"), None);
        }

        #[test]
        fn self_stat_fields_survive_parens_and_spaces_in_comm() {
            // comm contains a space and a ')': fields must still be
            // counted from the last ')'.
            let content = "4242 (ppm (test) proc) S 1 4242 4242 0 -1 4194304 100 0 0 0 111 222 0 0 20 0 1 0 33333 1000000 500";
            assert_eq!(parse_self_stat(content), Some((111, 222, 33333)));
            assert_eq!(parse_self_stat("no parens here"), None);
        }

        #[test]
        fn meminfo_parses_kb_to_bytes() {
            let content = "MemTotal:       16384000 kB\nMemFree:         1024000 kB\nMemAvailable:    8192000 kB\nSwapTotal:       2097152 kB\nSwapFree:        1048576 kB\n";
            let m = parse_meminfo(content);
            assert_eq!(m.total, 16384000 * 1024);
            assert_eq!(m.available, 8192000 * 1024);
            assert_eq!(m.swap_total, 2097152 * 1024);
            assert_eq!(m.swap_free, 1048576 * 1024);
            let empty = parse_meminfo("garbage line\n");
            assert_eq!(empty.total, 0);
        }

        #[test]
        fn loadavg_and_uptime_parse() {
            assert_eq!(parse_loadavg("0.50 1.25 2.00 1/234 5678"), [0.5, 1.25, 2.0]);
            assert_eq!(parse_loadavg(""), [0.0; 3]);
            assert_eq!(parse_uptime("12345.67 8901.23"), 12345.67);
            assert_eq!(parse_uptime("junk"), 0.0);
        }

        #[test]
        fn status_rss_parses() {
            let content = "Name:\tppm\nVmRSS:\t  123456 kB\nThreads:\t4\n";
            assert_eq!(parse_status_rss(content), 123456 * 1024);
            assert_eq!(parse_status_rss("Name:\tppm\n"), 0);
        }

        #[test]
        fn cgroup_limit_parses_max_and_sentinel() {
            assert_eq!(parse_cgroup_limit("max\n"), None);
            assert_eq!(parse_cgroup_limit("536870912\n"), Some(536870912));
            assert_eq!(parse_cgroup_limit("9223372036854771712\n"), None);
            assert_eq!(parse_cgroup_limit("not-a-number"), None);
        }

        #[test]
        fn persisted_mem_percent_falls_back_to_host_share_without_limit() {
            let base = ContainerStats {
                cpu_percent: 0.0,
                mem_rss_bytes: 0,
                mem_limit_bytes: None,
                mem_percent: None,
                mem_current_bytes: 0,
                mem_host_percent: None,
                uptime_seconds: 0,
            };
            // No cgroup limit: the Monitoring series gets the
            // host-RAM share instead of a permanent NULL.
            let no_limit = ContainerStats {
                mem_host_percent: Some(12.5),
                ..base
            };
            assert_eq!(no_limit.persisted_mem_percent(), Some(12.5));
            // With a limit, the limit percentage wins.
            let limited = ContainerStats {
                mem_limit_bytes: Some(536_870_912),
                mem_percent: Some(80.0),
                mem_host_percent: Some(12.5),
                ..base
            };
            assert_eq!(limited.persisted_mem_percent(), Some(80.0));
            // Neither known: stays None.
            assert_eq!(base.persisted_mem_percent(), None);
        }
    }
}

async fn users_list_h(State(st): State<Arc<AppState>>, auth: AuthUser) -> ApiResult {
    require_admin(&auth)?;
    let users = st.store.list_users().map_err(|e| bad(&e))?;
    Ok(Json(json!(users
        .iter()
        .map(|u| u.to_json())
        .collect::<Vec<_>>())))
}

async fn user_get_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
    Path(id): Path<i64>,
) -> ApiResult {
    require_admin(&auth)?;
    match st.store.user_by_id(id).map_err(|e| bad(&e))? {
        Some(u) => Ok(Json(u.to_json())),
        None => Err(not_found()),
    }
}

async fn user_create_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
    Json(body): Json<Value>,
) -> ApiResult {
    // User management is admin-only, and the admin role can only be
    // granted by an admin (this gate) — SECURITY-REVIEW #1/#2.
    require_admin(&auth)?;
    let email_owned = crate::store::normalize_email(body["email"].as_str().unwrap_or(""));
    let email = email_owned.as_str();
    let name = body["name"].as_str().unwrap_or("").trim();
    let password = body["password"].as_str().unwrap_or("");
    validate::display_name(name).map_err(|e| bad(&e))?;
    validate::email(email).map_err(|e| bad(&e))?;
    validate::password(password).map_err(|e| bad(&e))?;
    let roles = parse_roles(&body).map_err(|e| bad(&e))?;
    let hash = hash_password(password).map_err(|e| bad(&e))?;
    let id = st
        .store
        .create_user(email, name, &hash, &roles)
        .map_err(|_| err(StatusCode::CONFLICT, "email already exists"))?;
    st.store.audit(auth.id, "create", "users", id);
    let u = st.store.user_by_id(id).map_err(|e| bad(&e))?;
    Ok(Json(u.map(|u| u.to_json()).unwrap_or(Value::Null)))
}

/// The only roles the system knows. Anything else is rejected, and the
/// default for a missing/empty roles field is the least-privilege role —
/// never admin (SECURITY-REVIEW #2).
pub const KNOWN_ROLES: &[&str] = &["admin", "user", "viewer"];

pub(crate) fn parse_roles(body: &Value) -> Result<Vec<String>, String> {
    let Some(arr) = body["roles"].as_array() else {
        return Ok(vec!["user".to_string()]);
    };
    let mut roles: Vec<String> = Vec::new();
    for v in arr {
        let r = v
            .as_str()
            .ok_or_else(|| "roles: entries must be strings".to_string())?;
        if !KNOWN_ROLES.contains(&r) {
            return Err(format!("roles: unknown role '{r}'"));
        }
        if !roles.iter().any(|x| x == r) {
            roles.push(r.to_string());
        }
    }
    if roles.is_empty() {
        roles.push("user".to_string());
    }
    Ok(roles)
}


/// Owner/admin protection (owner order): an admin may not change the
/// owner's password, nor another admin's password; the owner also
/// cannot be demoted by someone else. Self-service is unaffected.
pub(crate) fn check_user_update_allowed(
    actor_id: i64,
    existing: &crate::store::UserRow,
    password_reset: bool,
    roles: &[String],
) -> Result<(), String> {
    if actor_id != existing.id {
        if password_reset && existing.is_owner {
            return Err("cannot change the owner's password".to_string());
        }
        if password_reset && existing.roles.iter().any(|r| r == "admin") {
            return Err("cannot change another admin's password".to_string());
        }
        if existing.is_owner && !roles.iter().any(|r| r == "admin") {
            return Err("cannot demote the owner".to_string());
        }
    }
    Ok(())
}

fn enabled_admin_count(st: &AppState) -> Result<usize, (StatusCode, Json<Value>)> {
    Ok(st
        .store
        .list_users()
        .map_err(|e| bad(&e))?
        .iter()
        .filter(|u| u.enabled && u.roles.iter().any(|r| r == "admin"))
        .count())
}

async fn user_update_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
    Path(id): Path<i64>,
    Json(body): Json<Value>,
) -> ApiResult {
    require_admin(&auth)?;
    // Last-admin check + write atomic vs concurrent demote/delete/
    // toggle (REST or AI).
    let _guard = st.store.lock_mutations();
    let existing = st
        .store
        .user_by_id(id)
        .map_err(|e| bad(&e))?
        .ok_or_else(not_found)?;
    let name = body["name"].as_str().unwrap_or(&existing.name).trim();
    validate::display_name(name).map_err(|e| bad(&e))?;
    let roles = if body.get("roles").is_some() {
        parse_roles(&body).map_err(|e| bad(&e))?
    } else {
        existing.roles.clone()
    };
    let hash = match body["password"].as_str() {
        Some(p) if !p.is_empty() => {
            validate::password(p).map_err(|e| bad(&e))?;
            Some(hash_password(p).map_err(|e| bad(&e))?)
        }
        _ => None,
    };
    let password_reset = hash.is_some();
    check_user_update_allowed(auth.id, &existing, password_reset, &roles)
        .map_err(|e| err(StatusCode::FORBIDDEN, &e))?;
    let roles_changed = roles != existing.roles;
    // Last-admin guard (audit M22): demoting the final enabled admin
    // would lock everyone out of administration.
    if existing.enabled
        && existing.roles.iter().any(|r| r == "admin")
        && !roles.iter().any(|r| r == "admin")
        && enabled_admin_count(&st)? <= 1
    {
        return Err(err(
            StatusCode::CONFLICT,
            "cannot demote the last enabled admin",
        ));
    }
    st.store
        .update_user(id, name, &roles, hash.as_deref())
        .map_err(|e| bad(&e))?;
    if roles_changed {
        // Role change revokes existing sessions (stale-privilege JWTs
        // must not survive a demotion).
        crate::stepup::revoke_sessions(&st.store, id).map_err(|e| bad(&e))?;
        st.step_up.clear(id);
    }
    if password_reset {
        // An admin password reset revokes the target's sessions and
        // any live step-up window.
        crate::stepup::revoke_sessions(&st.store, id).map_err(|e| bad(&e))?;
        st.step_up.clear(id);
    }
    st.store.audit(auth.id, "update", "users", id);
    let u = st.store.user_by_id(id).map_err(|e| bad(&e))?;
    Ok(Json(u.map(|u| u.to_json()).unwrap_or(Value::Null)))
}

async fn user_delete_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
    Path(id): Path<i64>,
) -> ApiResult {
    require_admin(&auth)?;
    if id == auth.id {
        return Err(bad("cannot delete yourself"));
    }
    let _guard = st.store.lock_mutations();
    if let Some(target) = st.store.user_by_id(id).map_err(|e| bad(&e))? {
        if target.is_owner {
            return Err(err(StatusCode::FORBIDDEN, "cannot delete the owner"));
        }
        if target.enabled
            && target.roles.iter().any(|r| r == "admin")
            && enabled_admin_count(&st)? <= 1
        {
            return Err(err(
                StatusCode::CONFLICT,
                "cannot delete the last enabled admin",
            ));
        }
    }
    if !st.store.delete_user(id).map_err(|e| bad(&e))? {
        return Err(not_found());
    }
    // Invalidate outstanding tokens/step-up for the deleted id
    // (rowids can be reused by a later account).
    crate::stepup::revoke_sessions(&st.store, id).map_err(|e| bad(&e))?;
    st.step_up.clear(id);
    st.store.audit(auth.id, "delete", "users", id);
    Ok(Json(json!({ "deleted": true })))
}

async fn user_toggle_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
    Path(id): Path<i64>,
) -> ApiResult {
    require_admin(&auth)?;
    let _guard = st.store.lock_mutations();
    if let Some(target) = st.store.user_by_id(id).map_err(|e| bad(&e))? {
        if target.is_owner && target.enabled && id != auth.id {
            return Err(err(StatusCode::FORBIDDEN, "cannot disable the owner"));
        }
        if target.enabled
            && target.roles.iter().any(|r| r == "admin")
            && enabled_admin_count(&st)? <= 1
        {
            return Err(err(
                StatusCode::CONFLICT,
                "cannot disable the last enabled admin",
            ));
        }
    }
    match st.store.toggle_user(id).map_err(|e| bad(&e))? {
        Some(enabled) => {
            // Revoke sessions on disable AND re-enable: a token minted
            // before disabling must not revive when re-enabled.
            crate::stepup::revoke_sessions(&st.store, id).map_err(|e| bad(&e))?;
            st.step_up.clear(id);
            st.store.audit(auth.id, "toggle", "users", id);
            Ok(Json(json!({ "id": id, "enabled": enabled })))
        }
        None => Err(not_found()),
    }
}

// ---------- certificate actions ----------

fn cert_doc(st: &AppState, id: i64) -> Result<Value, (StatusCode, Json<Value>)> {
    st.store
        .get(Kind::Certificates, id)
        .map_err(|e| bad(&e))?
        .ok_or_else(not_found)
}

async fn cert_validate_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
    Path(id): Path<i64>,
) -> ApiResult {
    require_admin(&auth)?;
    let _guard = st.store.lock_mutations();
    let doc = cert_doc(&st, id)?;
    let crt_path = st.store.data_dir.join(format!("certs/{id}.crt"));
    let cert_pem = std::fs::read_to_string(&crt_path).map_err(|_| {
        err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "no certificate file on disk (not issued or not uploaded yet)",
        )
    })?;
    let key_pem = std::fs::read_to_string(st.store.data_dir.join(format!("certs/{id}.key"))).ok();
    let report = inspect_certificate(&cert_pem, key_pem.as_deref()).map_err(|e| bad(&e))?;
    // expires_at comes from the certificate itself, not client
    // input. Persist it when it changed (CAS against the read doc).
    if let Some(exp) = report["expires_at"].as_str() {
        if doc["expires_at"].as_str() != Some(exp) {
            let mut updated = doc.clone();
            updated["expires_at"] = json!(exp);
            let enabled = updated["enabled"].as_bool().unwrap_or(true);
            if st
                .store
                .update_cas(Kind::Certificates, id, &doc, &updated, enabled)
                .map_err(|e| bad(&e))?
            {
                st.store.write_snapshot().map_err(|e| bad(&e))?;
            }
        }
    }
    st.store.audit(auth.id, "validate", "certificates", id);
    Ok(Json(report))
}

async fn cert_renew_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
    Path(id): Path<i64>,
) -> ApiResult {
    require_admin(&auth)?;
    let _guard = st.store.lock_mutations();
    let doc = cert_doc(&st, id)?;
    match doc["provider"].as_str().unwrap_or("") {
        "custom" => Err(err(
            StatusCode::CONFLICT,
            "custom certificates cannot be renewed automatically; upload a replacement certificate instead",
        )),
        "letsencrypt" => {
            // Fail before queueing when no valid ACME contact exists.
            crate::acme::configured_email(&st.store)
                .map_err(|e| err(StatusCode::UNPROCESSABLE_ENTITY, &e))?;
            // Deduped: a second renew click joins the in-flight
            // request instead of stacking a duplicate issuance.
            let (req_id, created) = st
                .store
                .acme_enqueue_unique(id, "renew", "manual renew requested from admin panel")
                .map_err(|e| bad(&e))?;
            st.store.audit(auth.id, "renew", "certificates", id);
            let latest = st.store.acme_latest(id).map_err(|e| bad(&e))?;
            Ok(Json(json!({
                "id": id,
                "status": if created { "queued" } else { "already-queued" },
                "acme_request_id": req_id,
                "request": latest,
                "detail": "renewal request queued; the ACME worker (see ACME.md) processes the queue in the background and updates this request's status as it goes",
            })))
        }
        _ => Err(bad("unknown certificate provider")),
    }
}

/// ACME queue status for one certificate: the latest issuance/renewal
/// request (queued/processing/retry/done/failed + error detail) plus the
/// module's own configuration state. Additive endpoint — the panel's
/// existing contract is untouched.
async fn cert_acme_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
    Path(id): Path<i64>,
) -> ApiResult {
    require_admin(&auth)?;
    let _doc = cert_doc(&st, id)?;
    let latest = st.store.acme_latest(id).map_err(|e| bad(&e))?;
    Ok(Json(json!({
        "id": id,
        "acme": crate::acme::status_snapshot(),
        "request": latest,
    })))
}

use crate::certs::CertReadiness;

fn cert_readiness(st: &AppState, cert_id: i64, domains: &[String]) -> CertReadiness {
    crate::certs::readiness(
        &st.store.data_dir,
        cert_id,
        domains,
        crate::acme::RENEWAL_WINDOW_SECS,
    )
}

/// One-click SSL for a proxy host (NPM-style), fail-safe:
///
/// - A covering Let's Encrypt certificate that is already valid
///   and outside the renewal window is attached immediately and
///   NO renewal is queued (`status: "active"`).
/// - Valid but inside the renewal window: attached now (it works
///   today) and a renewal is queued when an ACME contact exists;
///   without one it still attaches and the response carries a
///   clear `renewal_warning` instead of failing.
/// - Missing/expired/broken certificate: the host is NOT attached
///   and Force SSL is NOT enabled before issuance succeeds. The
///   intent is stored as pending_certificate_id/pending_ssl_forced
///   and the ACME publish hook attaches it after a successful
///   issuance; HTTP keeps serving meanwhile. `force_ssl: false`
///   is applied to the live host immediately in every branch.
/// - The ACME contact email is validated before anything is
///   created, queued or mutated when issuance is actually needed;
///   without a valid one the request fails with 422 and the host
///   is untouched.
/// - The whole operation runs under the mutation lock with a
///   deduped queue insert; if queueing fails after the pending
///   intent was written, the host (and any created certificate)
///   is rolled back, so a pending intent without a queue entry
///   can never be left behind. Two simultaneous clicks produce
///   exactly one certificate and one issuance.
///
/// Body: `{"force_ssl": bool}` (default true). Wildcard domains
/// are refused: HTTP-01 cannot validate them. Poll
/// GET /api/certificates/{certificate_id}/acme for issuance state.
pub(crate) fn request_proxy_host_ssl(
    st: &AppState,
    auth_id: i64,
    id: i64,
    force_ssl: bool,
) -> Result<Value, (StatusCode, Json<Value>)> {
    let _guard = st.store.lock_mutations();
    let original_host = st
        .store
        .get(Kind::ProxyHosts, id)
        .map_err(|e| bad(&e))?
        .ok_or_else(not_found)?;
    let mut host = original_host.clone();
    let domains: Vec<String> = host["domain_names"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|d| d.as_str().map(|d| d.to_ascii_lowercase()))
                .collect()
        })
        .unwrap_or_default();
    if domains.is_empty() {
        return Err(bad("host has no domain names"));
    }
    if domains.iter().any(|d| d.starts_with("*.")) {
        return Err(err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "wildcard domains cannot be validated over HTTP-01; use a custom certificate",
        ));
    }
    // Reuse: the pending cert, else the attached cert, else any LE
    // cert covering every domain (record-level coverage; file-level
    // readiness is checked separately below). Among covering
    // records prefer one whose files are actually valid.
    let covers = |doc: &Value| {
        doc["provider"].as_str() == Some("letsencrypt")
            && doc["domain_names"].as_array().is_some_and(|a| {
                let have: Vec<String> = a
                    .iter()
                    .filter_map(|d| d.as_str().map(|d| d.to_ascii_lowercase()))
                    .collect();
                domains.iter().all(|d| have.contains(d))
            })
    };
    let mut candidates: Vec<i64> = Vec::new();
    for cid in [
        host["pending_certificate_id"].as_i64(),
        host["certificate_id"].as_i64(),
    ]
    .into_iter()
    .flatten()
    {
        if !candidates.contains(&cid)
            && st
                .store
                .get(Kind::Certificates, cid)
                .ok()
                .flatten()
                .is_some_and(|doc| covers(&doc))
        {
            candidates.push(cid);
        }
    }
    for doc in st.store.list(Kind::Certificates).map_err(|e| bad(&e))? {
        if covers(&doc) {
            if let Some(cid) = doc["id"].as_i64() {
                if !candidates.contains(&cid) {
                    candidates.push(cid);
                }
            }
        }
    }
    let mut cert_id = None;
    let mut readiness = None;
    for cid in &candidates {
        let r = cert_readiness(st, *cid, &domains);
        let better = match (&readiness, &r) {
            (None, _) => true,
            (Some(CertReadiness::NotValid), r) => r.is_valid_now(),
            (Some(CertReadiness::ValidDue { .. }), CertReadiness::Ready { .. }) => true,
            _ => false,
        };
        if better {
            cert_id = Some(*cid);
            readiness = Some(r);
            if matches!(readiness, Some(CertReadiness::Ready { .. })) {
                break;
            }
        }
    }
    let valid_due = matches!(readiness, Some(CertReadiness::ValidDue { .. }));
    let not_valid = !matches!(
        readiness,
        Some(CertReadiness::Ready { .. }) | Some(CertReadiness::ValidDue { .. })
    );
    // Email gate: issuance from scratch requires a contact, checked
    // before creating/queueing/mutating anything. A valid-but-due
    // certificate attaches regardless; only its renewal is skipped
    // (with a clear warning) when no contact exists.
    let mut renewal_warning: Option<String> = None;
    if not_valid {
        crate::acme::configured_email(&st.store)
            .map_err(|e| err(StatusCode::UNPROCESSABLE_ENTITY, &e))?;
    } else if valid_due {
        if let Err(e) = crate::acme::configured_email(&st.store) {
            renewal_warning = Some(format!(
                "certificate is valid and attached, but inside the renewal window; \
                 renewal was not queued: {e}"
            ));
        }
    }
    let created = cert_id.is_none();
    let cert_id = match cert_id {
        Some(cid) => cid,
        None => {
            let now = now_unix();
            let doc = json!({
                "id": 0,
                "domain_names": domains,
                "provider": "letsencrypt",
                "expires_at": null,
                "auto_renew": true,
                "created_at": now,
                "updated_at": now,
            });
            st.store
                .insert_with_id(Kind::Certificates, &doc, true)
                .map_err(|e| bad(&e))?
        }
    };
    // A fresh request supersedes any recorded terminal failure.
    if let Some(obj) = host.as_object_mut() {
        obj.remove("pending_ssl_error");
    }
    let (mut status, attached, expires_at) = match readiness {
        Some(CertReadiness::Ready { expires_at }) => {
            host["certificate_id"] = json!(cert_id);
            host["ssl_forced"] = json!(force_ssl);
            if let Some(obj) = host.as_object_mut() {
                obj.remove("pending_certificate_id");
                obj.remove("pending_ssl_forced");
            }
            ("active", true, expires_at)
        }
        Some(CertReadiness::ValidDue { expires_at }) => {
            host["certificate_id"] = json!(cert_id);
            host["ssl_forced"] = json!(force_ssl);
            if let Some(obj) = host.as_object_mut() {
                obj.remove("pending_certificate_id");
                obj.remove("pending_ssl_forced");
            }
            (
                if renewal_warning.is_some() {
                    "active"
                } else {
                    "queued"
                },
                true,
                expires_at,
            )
        }
        _ => {
            // Not valid yet: record intent only. If this same
            // broken certificate was attached, detach it and drop
            // Force SSL so plain HTTP serves again until issuance
            // succeeds. A different attached certificate stays (the
            // data plane additionally refuses to force-redirect
            // onto a certificate that is not really usable).
            if host["certificate_id"].as_i64() == Some(cert_id) {
                host["certificate_id"] = Value::Null;
                host["ssl_forced"] = json!(false);
            } else if host["certificate_id"].is_null() {
                host["ssl_forced"] = json!(false);
            }
            if !force_ssl {
                host["ssl_forced"] = json!(false);
            }
            host["pending_certificate_id"] = json!(cert_id);
            host["pending_ssl_forced"] = json!(force_ssl);
            ("queued", false, None)
        }
    };
    host["updated_at"] = json!(now_unix());
    let enabled = host["enabled"].as_bool().unwrap_or(true);
    let rollback = |st: &AppState| {
        let old_enabled = original_host["enabled"].as_bool().unwrap_or(true);
        let _ = st
            .store
            .update(Kind::ProxyHosts, id, &original_host, old_enabled);
        if created {
            let _ = st.store.delete(Kind::Certificates, cert_id);
        }
        let _ = st.store.write_snapshot();
    };
    match st
        .store
        .update_cas(Kind::ProxyHosts, id, &original_host, &host, enabled)
    {
        Ok(true) => {}
        Ok(false) => {
            if created {
                let _ = st.store.delete(Kind::Certificates, cert_id);
            }
            return Err(err(
                StatusCode::CONFLICT,
                "host changed concurrently; reload and retry",
            ));
        }
        Err(e) => {
            if created {
                let _ = st.store.delete(Kind::Certificates, cert_id);
            }
            return Err(bad(&e));
        }
    }
    // Queue issuance/renewal (deduped) unless already valid-and-fresh
    // or the renewal was skipped for a missing contact. On queue
    // failure, compensate: no pending-without-queue state survives.
    let needs_queue = not_valid || (valid_due && renewal_warning.is_none());
    if needs_queue {
        match st.store.acme_enqueue_unique(
            cert_id,
            "renew",
            "one-click SSL requested from admin panel",
        ) {
            Ok((_req_id, created_req)) => {
                if !created_req {
                    status = "already-queued";
                }
            }
            Err(e) => {
                rollback(st);
                return Err(bad(&format!(
                    "could not queue certificate issuance ({e}); host left unchanged"
                )));
            }
        }
    }
    st.store.write_snapshot().map_err(|e| bad(&e))?;
    st.store.audit(auth_id, "ssl", "proxy-hosts", id);
    let latest = st.store.acme_latest(cert_id).map_err(|e| bad(&e))?;
    let saved = st
        .store
        .get(Kind::ProxyHosts, id)
        .map_err(|e| bad(&e))?
        .unwrap_or(Value::Null);
    Ok(json!({
        "id": id,
        "certificate_id": cert_id,
        "certificate_created": created,
        "attached": attached,
        "ssl_forced": saved["ssl_forced"].as_bool().unwrap_or(false),
        "pending_certificate_id": saved["pending_certificate_id"],
        "pending_ssl_forced": saved["pending_ssl_forced"],
        "pending_ssl_error": saved["pending_ssl_error"],
        "expires_at": expires_at,
        "status": status,
        "request": latest,
        "renewal_warning": renewal_warning,
        "acme": crate::acme::status_snapshot(),
        "detail": match status {
            "active" if renewal_warning.is_some() => "certificate is valid and attached; renewal was not queued (see renewal_warning)",
            "active" => "certificate is already valid; attached without queueing a renewal",
            _ if attached => "certificate is valid and attached; renewal queued",
            _ => "issuance queued; the certificate attaches and Force SSL applies only after successful issuance, HTTP keeps serving meanwhile",
        },
    }))
}

async fn proxy_host_ssl_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
    Path(id): Path<i64>,
    body: Option<Json<Value>>,
) -> ApiResult {
    require_admin(&auth)?;
    let force_ssl = body
        .as_ref()
        .and_then(|Json(b)| b["force_ssl"].as_bool())
        .unwrap_or(true);
    Ok(Json(request_proxy_host_ssl(&st, auth.id, id, force_ssl)?))
}

/// One plain-HTTP reachability probe for a domain (port 80, 6s timeout).
/// SSRF guard (SECURITY-REVIEW #6): when `allow_private` is false, a name
/// resolving to any loopback/private/link-local address is not probed.
async fn http_probe(domain: &str, allow_private: bool) -> Value {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let host = domain.strip_prefix("*.").unwrap_or(domain);
    let result = async {
        // Resolve first and try addresses IPv4-first: a single happy-eyeballs
        // race is overkill for a probe, but a dead address family must not
        // fail the whole check.
        let mut addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host, 80))
            .await
            .map_err(|e| format!("dns lookup failed: {e}"))?
            .collect();
        if addrs.is_empty() {
            return Err("dns lookup returned no addresses".to_string());
        }
        if !allow_private && addrs.iter().any(|a| validate::ip_is_blocked(a.ip())) {
            return Err("blocked: resolves to a loopback/private/link-local address".to_string());
        }
        addrs.sort_by_key(|a| !a.is_ipv4());
        let mut last_err = String::new();
        let mut connected = None;
        for addr in addrs {
            match tokio::time::timeout(
                std::time::Duration::from_secs(3),
                tokio::net::TcpStream::connect(addr),
            )
            .await
            {
                Ok(Ok(s)) => {
                    connected = Some(s);
                    break;
                }
                Ok(Err(e)) => last_err = format!("connect failed: {e}"),
                Err(_) => last_err = "connect timed out".to_string(),
            }
        }
        let mut stream = connected.ok_or(last_err)?;
        let req = format!(
            "GET / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: pingora-proxy-manager-probe\r\n\r\n"
        );
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| format!("write failed: {e}"))?;
        let mut buf = [0u8; 512];
        let n = tokio::time::timeout(std::time::Duration::from_secs(6), stream.read(&mut buf))
            .await
            .map_err(|_| "read timed out".to_string())?
            .map_err(|e| format!("read failed: {e}"))?;
        let text = String::from_utf8_lossy(&buf[..n]).into_owned();
        let status: Option<u16> = text.split_whitespace().nth(1).and_then(|s| s.parse().ok());
        Ok::<(bool, Option<u16>), String>((text.starts_with("HTTP/"), status))
    }
    .await;
    match result {
        Ok((is_http, status)) => json!({
            "domain": domain,
            "reachable": is_http,
            "http_status": status,
            "error": if is_http { Value::Null } else { json!("response was not HTTP") },
        }),
        Err(e) => json!({
            "domain": domain,
            "reachable": false,
            "http_status": Value::Null,
            "error": e,
        }),
    }
}

async fn cert_test_http_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
    Path(id): Path<i64>,
) -> ApiResult {
    require_admin(&auth)?;
    let doc = cert_doc(&st, id)?;
    let domains: Vec<String> =
        serde_json::from_value(doc["domain_names"].clone()).unwrap_or_default();
    let allow_private = allow_private_upstreams(&st);
    let mut results = Vec::new();
    for d in domains.iter().take(9) {
        results.push(http_probe(d, allow_private).await);
    }
    let ok = !results.is_empty()
        && results
            .iter()
            .all(|r| r["reachable"].as_bool().unwrap_or(false));
    Ok(Json(json!({ "id": id, "ok": ok, "results": results })))
}

async fn cert_download_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
    Path(id): Path<i64>,
) -> ApiResult {
    // Returns the private key: admin-only (SECURITY-REVIEW #5). The
    // download is recorded in the audit log below.
    require_admin(&auth)?;
    let doc = cert_doc(&st, id)?;
    let cert_pem = std::fs::read_to_string(st.store.data_dir.join(format!("certs/{id}.crt")))
        .map_err(|_| err(StatusCode::NOT_FOUND, "certificate file not found"))?;
    let key_pem = std::fs::read_to_string(st.store.data_dir.join(format!("certs/{id}.key"))).ok();
    st.store.audit(auth.id, "download", "certificates", id);
    Ok(Json(json!({
        "id": id,
        "provider": doc["provider"],
        "domain_names": doc["domain_names"],
        "expires_at": doc["expires_at"],
        "auto_renew": doc["auto_renew"],
        "certificate": cert_pem,
        "certificate_key": key_pem,
    })))
}

// ---------- access logs ----------

/// Tail of the data-plane access log (/data/logs/access.log, written by
/// proxy.rs). Missing file -> empty list. When `hosts` is given, only
/// lines whose host= token matches one of them are kept.
fn read_access_log(st: &AppState, hosts: Option<&[String]>, limit: usize) -> Vec<String> {
    let path = st.store.data_dir.join("logs/access.log");
    let body = match std::fs::read_to_string(&path) {
        Ok(b) => b,
        Err(_) => return Vec::new(),
    };
    let mut lines: Vec<String> = body
        .lines()
        .filter(|l| match hosts {
            None => true,
            Some(hs) => {
                let line_host = l
                    .split_whitespace()
                    .find_map(|t| t.strip_prefix("host="))
                    .unwrap_or("");
                hs.iter().any(|h| h == line_host)
            }
        })
        .map(|s| s.to_string())
        .collect();
    if lines.len() > limit {
        lines = lines.split_off(lines.len() - limit);
    }
    lines
}

fn log_limit(q: &HashMap<String, String>) -> usize {
    q.get("limit")
        .and_then(|v| v.parse().ok())
        .unwrap_or(300usize)
        .clamp(1, 1000)
}

async fn proxy_host_log_lines(
    st: &AppState,
    id: i64,
    limit: usize,
) -> Result<Vec<String>, (StatusCode, Json<Value>)> {
    let host = st
        .store
        .get(Kind::ProxyHosts, id)
        .map_err(|e| bad(&e))?
        .ok_or_else(not_found)?;
    let domains: Vec<String> =
        serde_json::from_value(host["domain_names"].clone()).unwrap_or_default();
    Ok(read_access_log(st, Some(&domains), limit))
}

async fn logs_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult {
    require_admin(&auth)?;
    let source = q.get("source").map(|s| s.as_str()).unwrap_or("global");
    let limit = log_limit(&q);
    if source.is_empty() || source == "global" {
        return Ok(Json(json!({ "lines": read_access_log(&st, None, limit) })));
    }
    let id: i64 = source
        .parse()
        .map_err(|_| bad("source must be 'global' or a proxy host id"))?;
    let lines = proxy_host_log_lines(&st, id, limit).await?;
    Ok(Json(json!({ "lines": lines })))
}

async fn proxy_host_logs_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
    Path(id): Path<i64>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult {
    require_admin(&auth)?;
    let lines = proxy_host_log_lines(&st, id, log_limit(&q)).await?;
    Ok(Json(json!({ "lines": lines })))
}

// ---------- request logs (advanced monitoring, see reqlog.rs) ----------

async fn request_logs_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult {
    require_admin(&auth)?;
    let query = crate::reqlog::RequestLogQuery::from_params(&q);
    let (items, total) = st.store.request_logs_query(&query).map_err(|e| bad(&e))?;
    Ok(Json(json!({
        "items": items,
        "total": total,
        "page": query.page,
        "page_size": query.page_size,
    })))
}

async fn request_logs_stats_h(State(st): State<Arc<AppState>>, auth: AuthUser) -> ApiResult {
    require_admin(&auth)?;
    // "today" = since the current UTC day boundary (unix midnight).
    let now = now_unix();
    let day_start = now - now.rem_euclid(86_400);
    let stats = st
        .store
        .request_logs_stats(day_start)
        .map_err(|e| bad(&e))?;
    Ok(Json(stats))
}


// ---------- notifications / backup / log clear (phase 5) ----------

async fn notifications_h(State(st): State<Arc<AppState>>, auth: AuthUser, Query(q): Query<HashMap<String, String>>) -> ApiResult {
    let include = q.get("include_dismissed").map(|v| v == "1" || v == "true").unwrap_or(false);
    let items = crate::notifications::list_for_user(&st.store, auth.id, now_unix(), include);
    let unread = items.iter().filter(|n| n["read"].as_bool() != Some(true)).count();
    Ok(Json(json!({ "items": items, "unread": unread })))
}

async fn notifications_state_h(State(st): State<Arc<AppState>>, auth: AuthUser, Json(body): Json<Value>) -> ApiResult {
    let sig = body["sig"].as_str().unwrap_or("").to_string();
    let value = body["state"].as_str().unwrap_or("read").to_string();
    if sig.is_empty() || !matches!(value.as_str(), "read" | "dismissed" | "") {
        return Err(bad("sig and state (read|dismissed|'') are required"));
    }
    let n = crate::notifications::set_state(&st.store, auth.id, &sig, &value, now_unix()).map_err(|e| bad(&e))?;
    st.store.audit(auth.id, "notifications.state", "notifications", 0);
    Ok(Json(json!({ "ok": true, "affected": n })))
}

async fn backup_download_h(State(st): State<Arc<AppState>>, auth: AuthUser) -> Result<Response, (StatusCode, Json<Value>)> {
    require_admin(&auth)?;
    let snap = st.store.data_dir.join(".backup-snapshot.db");
    st.store.backup_snapshot(&snap).map_err(|e| bad(&e))?;
    let bytes = crate::ops::create_backup(&st.store.data_dir, &snap).map_err(|e| bad(&e))?;
    let _ = std::fs::remove_file(&snap);
    st.store.audit(auth.id, "backup.download", "settings", 0);
    Ok(([(header::CONTENT_TYPE, "application/gzip"),
         (header::CONTENT_DISPOSITION, "attachment; filename=\"ppm-backup.ppmbak\"")], bytes).into_response())
}

async fn backup_restore_h(State(st): State<Arc<AppState>>, auth: AuthUser, body: Body) -> ApiResult {
    require_admin(&auth)?;
    let bytes = to_bytes(body, 256 * 1024 * 1024).await.map_err(|_| bad("backup body too large or unreadable"))?;
    let staged = crate::ops::stage_restore(&st.store.data_dir, &bytes).map_err(|e| bad(&e))?;
    st.store.audit(auth.id, "backup.restore_stage", "settings", 0);
    Ok(Json(json!({ "ok": true, "staged_entries": staged, "restart_required": true })))
}

async fn logs_clear_h(State(st): State<Arc<AppState>>, auth: AuthUser, Json(body): Json<Value>) -> ApiResult {
    require_admin(&auth)?;
    let scope = body["scope"].as_str().unwrap_or("all");
    if !matches!(scope, "access" | "request" | "all") {
        return Err(bad("scope must be access, request or all"));
    }
    let mut cleared = json!({});
    if scope == "access" || scope == "all" {
        let mut n = 0u64;
        for name in ["logs/access.log", "logs/access.log.1"] {
            let path = st.store.data_dir.join(name);
            if let Ok(meta) = std::fs::metadata(&path) {
                n += meta.len();
                std::fs::write(&path, b"").map_err(|e| bad(&e.to_string()))?;
            }
        }
        cleared["access_bytes"] = json!(n);
    }
    if scope == "request" || scope == "all" {
        cleared["request_rows"] = json!(st.store.request_logs_clear().map_err(|e| bad(&e))?);
    }
    // Audit log itself is never cleared here; the clear is recorded in it.
    st.store.audit(auth.id, "logs.clear", "logs", 0);
    Ok(Json(json!({ "ok": true, "scope": scope, "cleared": cleared })))
}

// ---------- audit + settings ----------

async fn audit_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult {
    require_admin(&auth)?;
    let limit: i64 = q
        .get("limit")
        .and_then(|v| v.parse().ok())
        .unwrap_or(96)
        .clamp(1, 900);
    let items = st.store.audit_list(limit).map_err(|e| bad(&e))?;
    Ok(Json(json!(items)))
}

async fn settings_get_h(State(st): State<Arc<AppState>>, auth: AuthUser) -> ApiResult {
    require_admin(&auth)?;
    let mut doc = st.store.settings_get().map_err(|e| bad(&e))?;
    // The Cloudflare API token lives in this document but must never
    // leave through the API (see cloudflare.rs); it is managed only
    // via the dedicated /api/cloudflare/token endpoint.
    crate::outbound::refresh_from_settings(&doc);
    let redacted = crate::outbound::parse(&doc).ok().map(|cfg| json!(cfg.proxies.iter().map(|p| p.redacted()).collect::<Vec<_>>()));
    if let Some(obj) = doc.as_object_mut() {
        obj.remove(crate::cloudflare::TOKEN_KEY);
        if let Some(r) = redacted { obj.insert("outbound_proxies".into(), r); }
        // Internal session-revocation state is not a user setting.
        obj.remove(crate::stepup::SESSION_VERSIONS_KEY);
        obj.remove("cf_api_token_hmac");
        let sentry_set = obj.get("sentry_dsn").and_then(|v| v.as_str()).map(|v| !v.trim().is_empty()).unwrap_or(false);
        obj.remove("sentry_dsn");
        obj.insert("sentry_configured".into(), json!(sentry_set));
        obj.remove(crate::notifications::STATE_KEY);
        obj.remove("__encryption_key_check");
    }
    Ok(Json(doc))
}

async fn settings_put_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
    Json(mut body): Json<Value>,
) -> ApiResult {
    require_admin(&auth)?;
    if !body.is_object() {
        return Err(bad("settings must be a JSON object"));
    }
    // Whole merge under the mutation lock: a concurrent panel-domain
    // setup / token store / session revocation cannot be lost.
    let _guard = st.store.lock_mutations();
    // Preserve the stored Cloudflare token across settings saves and
    // ignore any token sent here — it is set only via
    // /api/cloudflare/token after live verification.
    // Fail closed: a corrupt/unreadable settings document must not
    // be treated as {} — merging over {} and writing back would
    // destroy the stored token, session versions and all other keys.
    let existing_doc = st.store.settings_get().map_err(|e| bad(&e))?;
    // Outbound proxies: validate; blank password preserves stored one.
    if body.get("outbound_proxies").is_some() {
        let mut merged = body.clone();
        if let (Some(new), Ok(old)) = (merged["outbound_proxies"].as_array_mut(), crate::outbound::parse(&existing_doc)) {
            for p in new.iter_mut() {
                if p["password"].as_str().unwrap_or("").is_empty() {
                    if let Some(prev) = old.proxies.iter().find(|o| o.id == p["id"].as_str().unwrap_or("")) {
                        p["password"] = json!(prev.password);
                    }
                }
            }
        }
        crate::outbound::parse(&merged).map_err(|e| bad(&e))?;
        // write merged proxies back into body below via explicit_nulls path
        if let Some(obj) = body.as_object_mut() { obj.insert("outbound_proxies".into(), merged["outbound_proxies"].clone()); }
    }
    let existing = existing_doc
        .get(crate::cloudflare::TOKEN_KEY)
        .and_then(|v| v.as_str())
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty());
    // D1 merge semantics for ALL keys: a partial PUT updates only the
    // keys it carries; omitted keys keep stored values; an explicit
    // null deletes/resets that key. Remember explicit nulls before
    // the normalizers below refill omitted keys from the stored doc.
    let mut explicit_nulls: Vec<String> = body
        .as_object()
        .expect("checked object above")
        .iter()
        .filter(|(_, v)| v.is_null())
        .map(|(k, _)| k.clone())
        .collect();
    let mut body = body;
    let obj = body.as_object_mut().expect("checked object above");
    obj.remove(crate::cloudflare::TOKEN_KEY);
    if let Some(token) = &existing {
        obj.insert(crate::cloudflare::TOKEN_KEY.to_string(), json!(token));
    }
    // Session-token versions are server-owned: ignore any submitted
    // value and preserve the stored one across settings saves.
    obj.remove(crate::stepup::SESSION_VERSIONS_KEY);
    if let Some(versions) = existing_doc.get(crate::stepup::SESSION_VERSIONS_KEY) {
        obj.insert(
            crate::stepup::SESSION_VERSIONS_KEY.to_string(),
            versions.clone(),
        );
    }
    // Log-retention keys survive a PUT that does not mention them
    // (merge semantics for these two keys, like the token above): a
    // settings save from a form that does not carry them must not
    // silently reset retention to the defaults. An explicit value is
    // normalized/clamped to whole days in 0..=3650; an explicit null
    // removes the key (back to the default); anything non-numeric is
    // rejected instead of being stored to fail later.
    for key in [
        crate::store::REQUEST_LOG_RETENTION_KEY,
        crate::store::AUDIT_LOG_RETENTION_KEY,
    ] {
        match obj.get(key).cloned() {
            None => {
                if let Some(days) = existing_doc
                    .get(key)
                    .and_then(crate::store::normalize_retention_days)
                {
                    obj.insert(key.to_string(), json!(days));
                }
            }
            Some(Value::Null) => {
                obj.remove(key);
            }
            Some(value) => match crate::store::normalize_retention_days(&value) {
                Some(days) => {
                    obj.insert(key.to_string(), json!(days));
                }
                None => {
                    return Err(bad(&format!("{key} must be an integer number of days")));
                }
            },
        }
    }
    // DDoS keys (Wave I): same merge semantics — omitted keeps the
    // stored value, explicit null resets to the default, explicit
    // values validated/clamped (whitelist entries must be IP/CIDR).
    crate::ddos::normalize_settings_keys(obj, &existing_doc).map_err(|e| bad(&e))?;
    // Connection-hardening keys (phase 5 part 1): same merge
    // semantics (conn.rs).
    crate::conn::normalize_settings_keys(obj, &existing_doc).map_err(|e| bad(&e))?;
    // Wave L stealth/bot keys: same merge semantics. Note this
    // whole PUT is step-up gated (stepup.rs), which is what makes
    // changing panel_secret_path a step-up operation.
    crate::stealth::normalize_settings_keys(obj, &existing_doc).map_err(|e| bad(&e))?;
    crate::ops::normalize_settings_keys(obj, &existing_doc).map_err(|e| bad(&e))?;
    // Sentry DSN is write-only: blank/absent preserves, explicit
    // null clears (handled by explicit_nulls), value never returned.
    match obj.get("sentry_dsn").cloned() {
        None | Some(Value::Null) => {
            if let Some(prev) = existing_doc.get("sentry_dsn") { obj.insert("sentry_dsn".into(), prev.clone()); }
        }
        Some(Value::String(v)) if v.trim().is_empty() => {
            if let Some(prev) = existing_doc.get("sentry_dsn") { obj.insert("sentry_dsn".into(), prev.clone()); } else { obj.remove("sentry_dsn"); }
        }
        Some(Value::String(_)) => {}
        Some(_) => return Err(bad("sentry_dsn must be a string")),
    }
    obj.remove("sentry_configured");
    obj.remove(crate::notifications::STATE_KEY);
    if let Some(prev) = existing_doc.get(crate::notifications::STATE_KEY) {
        obj.insert(crate::notifications::STATE_KEY.into(), prev.clone());
    }
    // ACME contact email (wizard/Settings): validated when present;
    // empty string or explicit null clears it. PPM_ACME_EMAIL env
    // overrides at issuance time (acme::effective_email).
    match obj.get(crate::acme::ACME_EMAIL_KEY).cloned() {
        None | Some(Value::Null) => {}
        Some(Value::String(v)) => {
            let v = v.trim().to_string();
            if v.is_empty() {
                obj.remove(crate::acme::ACME_EMAIL_KEY);
                explicit_nulls.push(crate::acme::ACME_EMAIL_KEY.to_string());
            } else {
                validate::email(&v).map_err(|_| bad("acme_email: invalid email"))?;
                obj.insert(crate::acme::ACME_EMAIL_KEY.to_string(), json!(v));
            }
        }
        Some(_) => return Err(bad("acme_email must be a string")),
    }
    // Merge the normalized partial body over the stored document.
    let mut merged = if existing_doc.is_object() {
        existing_doc.clone()
    } else {
        json!({})
    };
    {
        let merged_obj = merged.as_object_mut().expect("object above");
        for (k, v) in body.as_object().expect("checked object above") {
            merged_obj.insert(k.clone(), v.clone());
        }
        for k in &explicit_nulls {
            merged_obj.remove(k);
        }
        // Server-owned keys always come from the stored document,
        // never from the request (explicit null cannot delete them).
        match &existing {
            Some(token) => {
                merged_obj.insert(crate::cloudflare::TOKEN_KEY.to_string(), json!(token));
            }
            None => {
                merged_obj.remove(crate::cloudflare::TOKEN_KEY);
            }
        }
        match existing_doc.get(crate::stepup::SESSION_VERSIONS_KEY) {
            Some(versions) => {
                merged_obj.insert(
                    crate::stepup::SESSION_VERSIONS_KEY.to_string(),
                    versions.clone(),
                );
            }
            None => {
                merged_obj.remove(crate::stepup::SESSION_VERSIONS_KEY);
            }
        }
        // Panel-domain keys are server-owned (managed by
        // panel.rs): a settings save can neither forge nor delete
        // them.
        for k in [
            "panel_domain",
            "panel_proxy_host_id",
            "panel_certificate_id",
            "panel_previous_domain",
            "panel_previous_proxy_host_id",
            "panel_previous_certificate_id",
        ] {
            match existing_doc.get(k) {
                Some(v) => {
                    merged_obj.insert(k.to_string(), v.clone());
                }
                None => {
                    merged_obj.remove(k);
                }
            }
        }
        // Internal companion keys are preserved untouched.
        for k in ["cf_api_token_hmac", "__encryption_key_check", crate::notifications::STATE_KEY] {
            if let Some(v) = existing_doc.get(k) {
                merged_obj.insert(k.to_string(), v.clone());
            }
        }
    }
    st.store.settings_put(&merged).map_err(|e| bad(&e))?;
    // Rewrite the data-plane snapshot too: settings-derived fields
    // (e.g. allow_private_upstreams) ride in snapshot.json, which
    // the proxy polls — without this they lag until the next
    // resource mutation.
    st.store.write_snapshot().map_err(|e| bad(&e))?;
    // Apply to the data plane immediately (it also re-reads the
    // settings document behind a 5s gate for out-of-band changes).
    crate::ddos::apply_settings(&merged);
    crate::conn::apply_settings(&merged);
    crate::stealth::apply_settings(&merged);
    st.store.audit(auth.id, "update", "settings", 0);
    // Return the document as the client sees it: without the token
    // or internal session-revocation state.
    if let Some(obj) = merged.as_object_mut() {
        obj.remove(crate::cloudflare::TOKEN_KEY);
        obj.remove(crate::stepup::SESSION_VERSIONS_KEY);
        obj.remove("cf_api_token_hmac");
        obj.remove("__encryption_key_check");
        let sentry_set = obj.get("sentry_dsn").and_then(|v| v.as_str()).map(|v| !v.trim().is_empty()).unwrap_or(false);
        obj.remove("sentry_dsn");
        obj.insert("sentry_configured".into(), json!(sentry_set));
        obj.remove(crate::notifications::STATE_KEY);
    }
    Ok(Json(merged))
}

// ---------- panel domain ----------

async fn panel_domain_get_h(State(st): State<Arc<AppState>>, auth: AuthUser) -> ApiResult {
    require_admin(&auth)?;
    Ok(Json(crate::panel::panel_domain_status(&st.store)))
}

async fn panel_domain_put_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
    Json(body): Json<Value>,
) -> ApiResult {
    require_admin(&auth)?;
    let domain = body["domain"].as_str().unwrap_or("");
    match crate::panel::setup_panel_domain(&st.store, domain) {
        Ok(_) => {
            st.store
                .audit(auth.id, "panel_domain.set", "panel_domain", 0);
            Ok(Json(crate::panel::panel_domain_status(&st.store)))
        }
        Err(crate::panel::SetupError::InvalidDomain) => {
            Err(err(StatusCode::BAD_REQUEST, "invalid_domain"))
        }
        Err(crate::panel::SetupError::DomainInUse) => {
            Err(err(StatusCode::CONFLICT, "domain_in_use"))
        }
        Err(crate::panel::SetupError::AcmeEmail(e)) => {
            Err(err(StatusCode::UNPROCESSABLE_ENTITY, &e))
        }
        Err(crate::panel::SetupError::Store(e)) => Err(bad(&e)),
    }
}

async fn panel_domain_delete_h(State(st): State<Arc<AppState>>, auth: AuthUser) -> ApiResult {
    require_admin(&auth)?;
    crate::panel::remove_panel_domain(&st.store).map_err(|e| bad(&e))?;
    st.store
        .audit(auth.id, "panel_domain.remove", "panel_domain", 0);
    Ok(Json(json!({ "ok": true })))
}

// ---------- security checks ----------

/// Live security posture report for `GET /api/security/checks`.
///
/// Every value is computed at request time from the store, settings,
/// process environment, or filesystem. The only code-level guarantees
/// are the login/2FA limiters, whose exact policy constants are read
/// from the limiter types and stated in the check detail. Secrets are
/// never included: the Cloudflare token is represented only by the
/// existing masked form and the JWT secret only by its file mode.
///
/// One check (`security_headers`) additionally probes the operator's
/// own certificated proxy hosts over HTTPS (HEAD, 3s timeout, at most
/// 8 hosts, in parallel); probe failures degrade that check to
/// info/warn and never fail the endpoint.
pub(crate) mod security_checks {
    use super::*;
    use serde::de::DeserializeOwned;
    use std::path::Path;

    #[derive(Clone)]
    struct UserSnapshot {
        email: String,
        roles: Vec<String>,
        enabled: bool,
        totp_enabled: bool,
        created_at: i64,
    }

    #[derive(Clone)]
    struct KeyFile {
        name: String,
        mode: Option<u32>,
        error: Option<String>,
    }

    /// What the stored certificate file on disk actually contains:
    /// chain length and leaf key algorithm/strength, parsed live.
    #[derive(Clone)]
    struct CertFileInfo {
        label: String,
        provider: String,
        chain_len: Option<usize>,
        key_kind: Option<String>,
        key_bits: Option<u32>,
        error: Option<String>,
    }

    /// One bounded HTTPS HEAD probe of a configured proxy host.
    #[derive(Clone)]
    struct HeaderProbe {
        domain: String,
        missing: Vec<&'static str>,
        error: Option<String>,
    }

    struct Inputs {
        users: Vec<UserSnapshot>,
        settings: Value,
        panel: Value,
        proxy_hosts: Vec<ProxyHost>,
        certificates: Vec<Certificate>,
        streams: Vec<Stream>,
        access_lists: Vec<AccessList>,
        malformed_docs: usize,
        jwt_secret_mode: Option<u32>,
        jwt_secret_error: Option<String>,
        key_files: Vec<KeyFile>,
        acme_email_configured: bool,
        acme_state: Option<String>,
        acme_directory: Option<String>,
        cloudflare_token_masked: Option<String>,
        cert_files: Vec<CertFileInfo>,
        header_probes: Vec<HeaderProbe>,
        disk_percent: f64,
        disk_total_bytes: u64,
        container_mem_percent: Option<f64>,
        container_rss_bytes: u64,
        container_mem_limit_bytes: Option<u64>,
        requests_24h: i64,
        errors_5xx_24h: i64,
        failed_logins_24h: i64,
        version: &'static str,
        now: i64,
        /// Data dir for judging certificate readiness from the real
        /// files; None only in unit tests of unrelated checks.
        data_dir: Option<std::path::PathBuf>,
    }

    fn check(
        id: &str,
        status: &str,
        title: &str,
        detail: String,
        remediation: Option<String>,
    ) -> Value {
        json!({
            "id": id,
            "status": status,
            "title": title,
            "detail": detail,
            "remediation": remediation,
        })
    }

    fn host_label(host: &ProxyHost) -> String {
        if host.domain_names.is_empty() {
            format!("proxy host #{}", host.id)
        } else {
            host.domain_names.join(", ")
        }
    }

    fn cert_label(cert: &Certificate) -> String {
        if cert.domain_names.is_empty() {
            format!("certificate #{}", cert.id)
        } else {
            cert.domain_names.join(", ")
        }
    }

    fn parse_docs<T: DeserializeOwned>(docs: Vec<Value>, malformed: &mut usize) -> Vec<T> {
        let mut parsed = Vec::with_capacity(docs.len());
        for doc in docs {
            match serde_json::from_value(doc) {
                Ok(value) => parsed.push(value),
                Err(_) => *malformed += 1,
            }
        }
        parsed
    }

    fn file_mode(path: &Path) -> Result<u32, String> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::metadata(path)
                .map(|m| m.permissions().mode() & 0o777)
                .map_err(|e| e.to_string())
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            Err("Unix permission bits are unavailable on this platform".to_string())
        }
    }

    fn key_files(data_dir: &Path) -> Vec<KeyFile> {
        let certs_dir = data_dir.join("certs");
        let entries = match std::fs::read_dir(&certs_dir) {
            Ok(entries) => entries,
            Err(e) => {
                return vec![KeyFile {
                    name: "certs/".to_string(),
                    mode: None,
                    error: Some(e.to_string()),
                }];
            }
        };
        let mut files = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("key") {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            match file_mode(&path) {
                Ok(mode) => files.push(KeyFile {
                    name,
                    mode: Some(mode),
                    error: None,
                }),
                Err(error) => files.push(KeyFile {
                    name,
                    mode: None,
                    error: Some(error),
                }),
            }
        }
        files.sort_by(|a, b| a.name.cmp(&b.name));
        files
    }

    /// Parse every stored certificate file: chain length plus leaf
    /// key algorithm and bit strength. A missing/unparseable file is
    /// recorded as an error entry, never a hard failure.
    fn cert_files(data_dir: &Path, certificates: &[Certificate]) -> Vec<CertFileInfo> {
        use pingora::tls::{pkey::Id, x509::X509};
        certificates
            .iter()
            .map(|cert| {
                let mut info = CertFileInfo {
                    label: cert_label(cert),
                    provider: cert.provider.clone(),
                    chain_len: None,
                    key_kind: None,
                    key_bits: None,
                    error: None,
                };
                let path = data_dir.join(format!("certs/{}.crt", cert.id));
                let pem = match std::fs::read(&path) {
                    Ok(pem) => pem,
                    Err(e) => {
                        info.error = Some(format!("certificate file unreadable: {e}"));
                        return info;
                    }
                };
                match X509::stack_from_pem(&pem) {
                    Ok(chain) if !chain.is_empty() => {
                        info.chain_len = Some(chain.len());
                        match chain[0].public_key() {
                            Ok(pkey) => {
                                info.key_kind = Some(
                                    match pkey.id() {
                                        Id::RSA | Id::RSAPSS => "RSA",
                                        Id::EC => "EC",
                                        Id::ED25519 => "Ed25519",
                                        Id::ED448 => "Ed448",
                                        Id::DSA => "DSA",
                                        _ => "unknown",
                                    }
                                    .to_string(),
                                );
                                info.key_bits = Some(pkey.bits());
                            }
                            Err(_) => {
                                info.error = Some("leaf public key unreadable".into());
                            }
                        }
                    }
                    Ok(_) => info.error = Some("certificate file holds an empty chain".into()),
                    Err(_) => info.error = Some("certificate file is not valid PEM".into()),
                }
                info
            })
            .collect()
    }

    /// Bounded live probe of the operator's own certificated proxy
    /// hosts: HEAD https://<first non-wildcard domain>/, at most 8
    /// hosts, 3s timeout each, all in parallel. Any failure is
    /// captured per host; this never errors the checks endpoint.
    async fn probe_security_headers(proxy_hosts: &[ProxyHost]) -> Vec<HeaderProbe> {
        let mut domains: Vec<String> = Vec::new();
        for host in proxy_hosts
            .iter()
            .filter(|h| h.enabled && h.certificate_id.is_some())
        {
            if let Some(domain) = host.domain_names.iter().find(|d| !d.starts_with("*.")) {
                let domain = domain.to_ascii_lowercase();
                if !domains.contains(&domain) {
                    domains.push(domain);
                }
            }
            if domains.len() >= 8 {
                break;
            }
        }
        if domains.is_empty() {
            return Vec::new();
        }
        let client = match reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(3))
            .redirect(reqwest::redirect::Policy::limited(3))
            .user_agent("PingoraProxyManager security-check")
            .build()
        {
            Ok(client) => client,
            Err(e) => {
                return domains
                    .into_iter()
                    .map(|domain| HeaderProbe {
                        domain,
                        missing: Vec::new(),
                        error: Some(format!("probe client unavailable: {e}")),
                    })
                    .collect();
            }
        };
        let mut set = tokio::task::JoinSet::new();
        for domain in domains {
            let client = client.clone();
            set.spawn(async move {
                let url = format!("https://{domain}/");
                match client.head(&url).send().await {
                    Ok(resp) => {
                        let headers = resp.headers();
                        let mut missing = Vec::new();
                        if !headers.contains_key("x-content-type-options") {
                            missing.push("X-Content-Type-Options");
                        }
                        let frame_protected = headers.contains_key("x-frame-options")
                            || headers
                                .get("content-security-policy")
                                .and_then(|v| v.to_str().ok())
                                .map(|csp| csp.to_ascii_lowercase().contains("frame-ancestors"))
                                .unwrap_or(false);
                        if !frame_protected {
                            missing
                                .push("frame protection (X-Frame-Options or CSP frame-ancestors)");
                        }
                        if !headers.contains_key("referrer-policy") {
                            missing.push("Referrer-Policy");
                        }
                        HeaderProbe {
                            domain,
                            missing,
                            error: None,
                        }
                    }
                    Err(e) => HeaderProbe {
                        domain,
                        missing: Vec::new(),
                        error: Some(e.to_string()),
                    },
                }
            });
        }
        let mut probes = Vec::new();
        while let Some(joined) = set.join_next().await {
            if let Ok(probe) = joined {
                probes.push(probe);
            }
        }
        probes.sort_by(|a, b| a.domain.cmp(&b.domain));
        probes
    }

    pub(crate) async fn collect(st: &AppState) -> Result<Value, String> {
        let users = st
            .store
            .list_users()?
            .into_iter()
            .map(|u| UserSnapshot {
                email: u.email,
                roles: u.roles,
                enabled: u.enabled,
                totp_enabled: u.totp_enabled,
                created_at: u.created_at,
            })
            .collect();
        let mut malformed_docs = 0;
        // A corrupt stored document (list() now fails closed on it)
        // is reported as malformed here rather than failing the
        // whole security report — surfacing it is the point.
        fn list_or_malformed(st: &AppState, kind: Kind, malformed: &mut usize) -> Vec<Value> {
            match st.store.list(kind) {
                Ok(docs) => docs,
                Err(_) => {
                    *malformed += 1;
                    Vec::new()
                }
            }
        }
        let proxy_hosts = parse_docs(
            list_or_malformed(st, Kind::ProxyHosts, &mut malformed_docs),
            &mut malformed_docs,
        );
        let certificates = parse_docs(
            list_or_malformed(st, Kind::Certificates, &mut malformed_docs),
            &mut malformed_docs,
        );
        let streams = parse_docs(
            list_or_malformed(st, Kind::Streams, &mut malformed_docs),
            &mut malformed_docs,
        );
        let access_lists = parse_docs(
            list_or_malformed(st, Kind::AccessLists, &mut malformed_docs),
            &mut malformed_docs,
        );

        let jwt_path = st.store.data_dir.join("jwt.secret");
        let (jwt_secret_mode, jwt_secret_error) = match file_mode(&jwt_path) {
            Ok(mode) => (Some(mode), None),
            Err(error) => (None, Some(error)),
        };

        let acme = crate::acme::status_snapshot();
        let cloudflare_token_masked = crate::cloudflare::stored_token(&st.store)
            .map(|token| crate::cloudflare::mask_token(&token));

        let now = now_unix();
        let cert_file_infos = cert_files(&st.store.data_dir, &certificates);
        let header_probes = probe_security_headers(&proxy_hosts).await;
        let system = sysstat::sample();
        // Windowed counters degrade to zero rather than failing the
        // whole report if the log tables are unreadable.
        let (requests_24h, errors_5xx_24h) = st
            .store
            .request_logs_window_stats(now - 86400)
            .unwrap_or((0, 0));
        let failed_logins_24h = st
            .store
            .audit_action_count_since("login_2fa_failed", now - 86400)
            .unwrap_or(0);

        Ok(evaluate(Inputs {
            users,
            settings: st.store.settings_get()?,
            panel: crate::panel::panel_domain_status(&st.store),
            proxy_hosts,
            certificates,
            streams,
            access_lists,
            malformed_docs,
            jwt_secret_mode,
            jwt_secret_error,
            key_files: key_files(&st.store.data_dir),
            acme_email_configured: crate::acme::email_configured(&st.store),
            acme_state: acme["state"].as_str().map(str::to_string),
            acme_directory: acme["directory"].as_str().map(str::to_string),
            cloudflare_token_masked,
            cert_files: cert_file_infos,
            header_probes,
            disk_percent: system.host.disk_percent,
            disk_total_bytes: system.host.disk_total_bytes,
            container_mem_percent: system.container.mem_percent,
            container_rss_bytes: system.container.mem_rss_bytes,
            container_mem_limit_bytes: system.container.mem_limit_bytes,
            requests_24h,
            errors_5xx_24h,
            failed_logins_24h,
            version: env!("CARGO_PKG_VERSION"),
            now,
            data_dir: Some(st.store.data_dir.clone()),
        }))
    }

    fn evaluate(input: Inputs) -> Value {
        let mut checks = Vec::new();
        let enabled_admins: Vec<&UserSnapshot> = input
            .users
            .iter()
            .filter(|u| u.enabled && u.roles.iter().any(|r| r == "admin"))
            .collect();
        let enabled_hosts: Vec<&ProxyHost> =
            input.proxy_hosts.iter().filter(|h| h.enabled).collect();

        // 1. Administrator two-factor authentication.
        {
            let protected = enabled_admins.iter().filter(|u| u.totp_enabled).count();
            let unprotected: Vec<String> = enabled_admins
                .iter()
                .filter(|u| !u.totp_enabled)
                .map(|u| u.email.clone())
                .collect();
            let (status, detail, remediation) = if enabled_admins.is_empty() {
                (
                    "fail",
                    "No enabled administrator account exists.".to_string(),
                    Some("Restore or create an enabled administrator account and enable TOTP for it.".into()),
                )
            } else if unprotected.is_empty() {
                (
                    "pass",
                    format!(
                        "All {} enabled administrator account(s) have TOTP enabled.",
                        enabled_admins.len()
                    ),
                    None,
                )
            } else if protected == 0 {
                (
                    "fail",
                    format!(
                        "None of the {} enabled administrator account(s) has TOTP enabled: {}.",
                        enabled_admins.len(),
                        unprotected.join(", ")
                    ),
                    Some(
                        "Enable TOTP two-factor authentication for every administrator account."
                            .into(),
                    ),
                )
            } else {
                (
                    "warn",
                    format!(
                        "{protected} of {} enabled administrator account(s) have TOTP enabled; missing for: {}.",
                        enabled_admins.len(),
                        unprotected.join(", ")
                    ),
                    Some("Enable TOTP two-factor authentication for the remaining administrator accounts.".into()),
                )
            };
            checks.push(check(
                "admin_2fa",
                status,
                "Administrator two-factor authentication",
                detail,
                remediation,
            ));
        }

        // 2. Panel HTTPS / panel domain.
        {
            let status = input.panel["status"].as_str().unwrap_or("unknown");
            let domain = input.panel["domain"].as_str();
            let error = input.panel["error"].as_str();
            let (check_status, detail, remediation) = match status {
                "active" => {
                    let expiry = input.panel["expires_at"]
                        .as_i64()
                        .map(|ts| format!(" Certificate expires {}.", iso_from_unix(ts)))
                        .unwrap_or_default();
                    (
                        "pass",
                        format!(
                            "Panel domain {} is active with HTTPS and Force SSL.{expiry}",
                            domain.unwrap_or("(unknown domain)")
                        ),
                        None,
                    )
                }
                "pending" => (
                    "warn",
                    format!(
                        "Panel domain {} is pending certificate issuance or attachment.",
                        domain.unwrap_or("(unknown domain)")
                    ),
                    Some("Check DNS for the panel domain and the ACME request state.".into()),
                ),
                "failed" => (
                    "fail",
                    format!(
                        "Panel domain {} is in failed state{}.",
                        domain.unwrap_or("(unknown domain)"),
                        error.map(|e| format!(": {e}")).unwrap_or_default()
                    ),
                    Some("Fix the panel-domain DNS/ACME failure or remove the failed panel domain.".into()),
                ),
                "unset" => (
                    "warn",
                    "No panel domain is configured; the panel is reachable over plain HTTP on port 81 unless an external HTTPS proxy protects it.".to_string(),
                    Some("Configure a panel domain so the panel is served over HTTPS, and restrict direct access to port 81.".into()),
                ),
                other => (
                    "warn",
                    format!("Panel domain status is unrecognized: {other}."),
                    Some("Inspect the panel-domain settings and certificate state.".into()),
                ),
            };
            checks.push(check(
                "panel_https",
                check_status,
                "Panel HTTPS",
                detail,
                remediation,
            ));
        }

        // 3. Private upstream SSRF opt-in.
        {
            let allowed = input.settings["allow_private_upstreams"]
                .as_bool()
                .unwrap_or(false);
            checks.push(if allowed {
                check(
                    "private_upstreams",
                    "warn",
                    "Private upstream access",
                    "allow_private_upstreams is enabled, bypassing the SSRF guard for loopback, private, link-local, and other blocked upstream addresses.".into(),
                    Some("Disable allow_private_upstreams unless a trusted upstream genuinely requires a private address.".into()),
                )
            } else {
                check(
                    "private_upstreams",
                    "pass",
                    "Private upstream access",
                    "allow_private_upstreams is disabled; the SSRF guard blocks private and other reserved upstream addresses.".into(),
                    None,
                )
            });
        }

        // 4. Explicit Force SSL on hosts whose attached certificate
        // is really usable (files parse, valid, key matches, SAN
        // covers, purpose allows server auth). A host with
        // ssl_forced on but a broken/expired certificate is a fail:
        // the data plane refuses to redirect onto broken TLS, so
        // the setting is not actually in effect.
        let host_cert_usable = |h: &ProxyHost| -> bool {
            match &input.data_dir {
                Some(dir) => h
                    .domain_names
                    .iter()
                    .any(|d| crate::certs::usable_for(dir, h.certificate_id, d)),
                None => h.certificate_id.is_some(),
            }
        };
        {
            let broken_forced: Vec<String> = enabled_hosts
                .iter()
                .filter(|h| h.ssl_forced && !host_cert_usable(h))
                .map(|h| host_label(h))
                .collect();
            let affected: Vec<String> = enabled_hosts
                .iter()
                .filter(|h| host_cert_usable(h) && !h.ssl_forced)
                .map(|h| host_label(h))
                .collect();
            checks.push(if !broken_forced.is_empty() {
                check(
                    "ssl_forced",
                    "fail",
                    "Force SSL",
                    format!(
                        "{} enabled proxy host(s) have Force SSL on but no usable certificate (missing, expired or broken): {}. HTTP is not redirected onto broken TLS; fix or re-issue the certificate.",
                        broken_forced.len(),
                        broken_forced.join("; ")
                    ),
                    Some("Request one-click SSL or upload a valid certificate for each listed host.".into()),
                )
            } else if affected.is_empty() {
                check(
                    "ssl_forced",
                    "pass",
                    "Force SSL",
                    "Every enabled proxy host with a usable certificate has Force SSL enabled.".into(),
                    None,
                )
            } else {
                check(
                    "ssl_forced",
                    "warn",
                    "Force SSL",
                    format!(
                        "{} enabled proxy host(s) with a usable certificate have Force SSL disabled: {}.",
                        affected.len(),
                        affected.join("; ")
                    ),
                    Some("Enable Force SSL on each listed proxy host.".into()),
                )
            });
        }

        // 5. HSTS on hosts with a usable certificate.
        {
            let affected: Vec<String> = enabled_hosts
                .iter()
                .filter(|h| host_cert_usable(h) && !h.hsts_enabled)
                .map(|h| host_label(h))
                .collect();
            checks.push(if affected.is_empty() {
                check(
                    "hsts",
                    "pass",
                    "HSTS",
                    "Every enabled proxy host with a usable certificate has HSTS enabled.".into(),
                    None,
                )
            } else {
                check(
                    "hsts",
                    "warn",
                    "HSTS",
                    format!(
                        "{} enabled proxy host(s) with a usable certificate have HSTS disabled: {}.",
                        affected.len(),
                        affected.join("; ")
                    ),
                    Some("Enable HSTS after confirming each listed host works correctly over HTTPS.".into()),
                )
            });
        }

        // 6. Certificate expiry.
        {
            let mut expired = Vec::new();
            let mut expiring = Vec::new();
            let mut unknown = Vec::new();
            let mut parsed: Vec<(&Certificate, i64)> = Vec::new();
            for cert in &input.certificates {
                match cert
                    .expires_at
                    .as_deref()
                    .and_then(crate::acme::iso_to_unix)
                {
                    Some(expires) => {
                        parsed.push((cert, expires));
                        if expires <= input.now {
                            expired.push(format!(
                                "{} (expired {})",
                                cert_label(cert),
                                iso_from_unix(expires)
                            ));
                        } else if expires - input.now <= 30 * 86400 {
                            expiring.push(format!(
                                "{} (expires {})",
                                cert_label(cert),
                                iso_from_unix(expires)
                            ));
                        }
                    }
                    None => unknown.push(cert_label(cert)),
                }
            }
            let nearest = parsed
                .iter()
                .filter(|(_, expires)| *expires > input.now)
                .min_by_key(|(_, expires)| *expires)
                .map(|(cert, expires)| {
                    let days = (*expires - input.now).div_euclid(86400);
                    format!(
                        "Nearest upcoming expiry is {} for {} ({days} day(s) remaining).",
                        iso_from_unix(*expires),
                        cert_label(cert)
                    )
                });
            let (status, detail, remediation) = if !expired.is_empty() {
                (
                    "fail",
                    format!(
                        "{} certificate(s) are expired: {}. {} expiring within 30 days; {} without a parseable expiry. {}",
                        expired.len(),
                        expired.join("; "),
                        expiring.len(),
                        unknown.len(),
                        nearest.unwrap_or_else(|| "No upcoming certificate expiry is recorded.".into())
                    ),
                    Some("Renew or replace every expired certificate immediately.".into()),
                )
            } else if !expiring.is_empty() || !unknown.is_empty() {
                (
                    "warn",
                    format!(
                        "{} certificate(s) expire within 30 days: {}. {} certificate(s) have no parseable expiry: {}. {}",
                        expiring.len(),
                        if expiring.is_empty() { "none".into() } else { expiring.join("; ") },
                        unknown.len(),
                        if unknown.is_empty() { "none".into() } else { unknown.join("; ") },
                        nearest.unwrap_or_else(|| "No upcoming certificate expiry is recorded.".into())
                    ),
                    Some("Renew certificates expiring within 30 days and investigate certificates without a recorded expiry.".into()),
                )
            } else if input.certificates.is_empty() {
                (
                    "pass",
                    "No certificates are stored, so none are expired or expiring.".into(),
                    None,
                )
            } else {
                (
                    "pass",
                    format!(
                        "All {} certificate(s) have a recorded expiry more than 30 days away. {}",
                        input.certificates.len(),
                        nearest.unwrap_or_default()
                    ),
                    None,
                )
            };
            checks.push(check(
                "cert_expiry",
                status,
                "Certificate expiry",
                detail,
                remediation,
            ));
        }

        // 7. Configured session timeout. The issued JWT lifetime is
        // currently fixed in auth.rs; state both values rather than
        // implying the setting alone is the effective lifetime.
        {
            let effective_minutes = crate::auth::TOKEN_TTL_SECS / 60;
            let configured = input.settings.get("session_timeout_minutes");
            let (status, detail, remediation) = match configured {
                None | Some(Value::Null) => (
                    "pass",
                    format!(
                        "session_timeout_minutes is not configured; issued session tokens have a fixed {effective_minutes}-minute lifetime."
                    ),
                    None,
                ),
                Some(value) => match value.as_i64().or_else(|| {
                    value
                        .as_f64()
                        .filter(|v| v.fract() == 0.0)
                        .map(|v| v as i64)
                }) {
                    Some(minutes) if minutes > 1440 => (
                        "warn",
                        format!(
                            "session_timeout_minutes is configured to {minutes} minutes, above the 1440-minute threshold; issued session tokens currently have a fixed {effective_minutes}-minute lifetime."
                        ),
                        Some("Set session_timeout_minutes to 1440 minutes or less.".into()),
                    ),
                    Some(minutes) if minutes > 0 => (
                        "pass",
                        format!(
                            "session_timeout_minutes is configured to {minutes} minutes; issued session tokens currently have a fixed {effective_minutes}-minute lifetime."
                        ),
                        None,
                    ),
                    _ => (
                        "warn",
                        format!(
                            "session_timeout_minutes has an invalid value ({value}); issued session tokens currently have a fixed {effective_minutes}-minute lifetime."
                        ),
                        Some("Set session_timeout_minutes to a positive whole number of minutes, at most 1440.".into()),
                    ),
                },
            };
            checks.push(check(
                "session_timeout",
                status,
                "Session timeout",
                detail,
                remediation,
            ));
        }

        // 8. JWT secret file permissions.
        {
            let (status, detail, remediation) = match input.jwt_secret_mode {
                Some(0o600) => (
                    "pass",
                    "jwt.secret has mode 0600 (owner read/write only).".into(),
                    None,
                ),
                Some(mode) => (
                    "fail",
                    format!("jwt.secret has mode {mode:04o}; expected 0600."),
                    Some("Restrict jwt.secret to mode 0600 and investigate how its permissions changed.".into()),
                ),
                None => (
                    "fail",
                    format!(
                        "jwt.secret permissions could not be verified{}.",
                        input
                            .jwt_secret_error
                            .as_ref()
                            .map(|e| format!(": {e}"))
                            .unwrap_or_default()
                    ),
                    Some("Ensure jwt.secret exists in the data directory with mode 0600.".into()),
                ),
            };
            checks.push(check(
                "secret_file_perms",
                status,
                "JWT secret file permissions",
                detail,
                remediation,
            ));
        }

        // 9. ACME configuration.
        {
            let directory = input.acme_directory.as_deref().unwrap_or("not reported");
            let state = input.acme_state.as_deref().unwrap_or("not reported");
            let staging = directory.to_ascii_lowercase().contains("staging");
            let (status, detail, remediation) = if !input.acme_email_configured {
                (
                    "warn",
                    format!(
                        "No ACME email is configured, so ACME issuance is disabled (module state: {state}; directory: {directory})."
                    ),
                    Some("Set the ACME email in Settings (or PPM_ACME_EMAIL) to enable Let's Encrypt issuance and renewal.".into()),
                )
            } else if staging {
                (
                    "warn",
                    format!(
                        "ACME email is configured, but the directory is staging ({directory}; module state: {state}); staging certificates are not publicly trusted."
                    ),
                    Some("Use the production ACME directory for publicly trusted certificates.".into()),
                )
            } else {
                (
                    "pass",
                    format!(
                        "ACME email is configured (module state: {state}; directory: {directory})."
                    ),
                    None,
                )
            };
            checks.push(check(
                "acme_configured",
                status,
                "ACME configuration",
                detail,
                remediation,
            ));
        }

        // 10. Login and 2FA rate limiting (code-level mechanism).
        checks.push(check(
            "login_limiter",
            "pass",
            "Login rate limiting",
            format!(
                "Failed password logins are limited per client IP and email: {} failures in {} minutes lock the key for {} minutes, with a progressive response delay. Across accounts, {} failures from one IP in {} minutes ban that IP from login for {} minutes (loopback, owner and whitelisted IPs exempt). Failed 2FA and step-up attempts are limited per user: {} failures in {} minutes lock the 2FA step for {} minutes. Sensitive operations additionally require a TOTP step-up for 2FA-enabled accounts.",
                LoginLimiter::MAX_FAILURES,
                LoginLimiter::WINDOW_SECS / 60,
                LoginLimiter::LOCK_SECS / 60,
                LoginLimiter::IP_MAX_FAILURES,
                LoginLimiter::IP_WINDOW_SECS / 60,
                LoginLimiter::IP_BAN_SECS / 60,
                TotpLimiter::MAX_FAILURES,
                TotpLimiter::WINDOW_SECS / 60,
                TotpLimiter::LOCK_SECS / 60,
            ),
            None,
        ));

        // 11. Administrator count.
        {
            let count = enabled_admins.len();
            let (status, detail, remediation) = if count > 1 {
                (
                    "info",
                    format!("{count} enabled administrator accounts exist."),
                    Some("Review administrator accounts regularly and remove any that are no longer needed.".into()),
                )
            } else if count == 1 {
                (
                    "pass",
                    "Exactly one enabled administrator account exists.".into(),
                    None,
                )
            } else {
                (
                    "fail",
                    "No enabled administrator account exists.".into(),
                    Some("Restore or create an enabled administrator account.".into()),
                )
            };
            checks.push(check(
                "admin_count",
                status,
                "Administrator count",
                detail,
                remediation,
            ));
        }

        // 12. Cloudflare token presence (masked only; no outbound call).
        checks.push(match &input.cloudflare_token_masked {
            Some(masked) => check(
                "cloudflare_token",
                "info",
                "Cloudflare API token",
                format!(
                    "A Cloudflare API token is stored ({masked}). This check does not contact Cloudflare or verify the token live."
                ),
                None,
            ),
            None => check(
                "cloudflare_token",
                "info",
                "Cloudflare API token",
                "No Cloudflare API token is stored.".into(),
                None,
            ),
        });

        // 13. Exploit blocking.
        {
            let affected: Vec<String> = enabled_hosts
                .iter()
                .filter(|h| !h.block_exploits)
                .map(|h| host_label(h))
                .collect();
            checks.push(if affected.is_empty() {
                check(
                    "block_exploits",
                    "pass",
                    "Exploit blocking",
                    "Every enabled proxy host has exploit blocking enabled.".into(),
                    None,
                )
            } else {
                check(
                    "block_exploits",
                    "warn",
                    "Exploit blocking",
                    format!(
                        "{} enabled proxy host(s) have exploit blocking disabled: {}.",
                        affected.len(),
                        affected.join("; ")
                    ),
                    Some("Enable exploit blocking on each listed proxy host unless it breaks a required application path.".into()),
                )
            });
        }

        // 14. Stream exposure.
        {
            let enabled: Vec<String> = input
                .streams
                .iter()
                .filter(|s| s.enabled)
                .map(|s| {
                    format!(
                        "{}/{} -> {}:{}{}",
                        s.incoming_port,
                        s.protocol,
                        s.forward_host,
                        s.forward_port,
                        if s.ssl_enabled { " (SSL)" } else { "" }
                    )
                })
                .collect();
            let disabled = input.streams.iter().filter(|s| !s.enabled).count();
            checks.push(check(
                "streams_exposure",
                "info",
                "Stream exposure",
                if enabled.is_empty() {
                    format!("No streams are enabled ({disabled} disabled stream(s) stored).")
                } else {
                    format!(
                        "{} enabled stream(s) listen for traffic: {}. {disabled} disabled stream(s) are stored.",
                        enabled.len(),
                        enabled.join("; ")
                    )
                },
                if enabled.is_empty() {
                    None
                } else {
                    Some("Confirm firewall rules expose only the listed stream ports that are intended to be reachable.".into())
                },
            ));
        }

        // 15. Access-list protection. A dangling reference or an empty
        // assigned list fails open in the data plane, so those are
        // reported separately from ordinary public (unassigned) hosts.
        {
            let mut protected = 0usize;
            let mut unassigned = Vec::new();
            let mut dangling = Vec::new();
            let mut empty = Vec::new();
            for host in &enabled_hosts {
                match host.access_list_id {
                    None => unassigned.push(host_label(host)),
                    Some(list_id) => match input.access_lists.iter().find(|l| l.id == list_id) {
                        None => {
                            dangling.push(format!("{} (missing list #{list_id})", host_label(host)))
                        }
                        Some(list) if list.clients.is_empty() && list.auth_items.is_empty() => {
                            empty.push(format!("{} (empty list '{}')", host_label(host), list.name))
                        }
                        Some(_) => protected += 1,
                    },
                }
            }
            let (status, detail, remediation) = if !dangling.is_empty() {
                (
                    "fail",
                    format!(
                        "{} enabled proxy host(s) reference a missing access list and are not protected by it: {}. {protected} of {} enabled proxy host(s) are effectively protected.",
                        dangling.len(),
                        dangling.join("; "),
                        enabled_hosts.len()
                    ),
                    Some("Assign an existing access list or remove the dangling access-list reference.".into()),
                )
            } else if !empty.is_empty() {
                (
                    "warn",
                    format!(
                        "{} enabled proxy host(s) are assigned an empty access list, which allows everyone: {}. {protected} of {} enabled proxy host(s) are effectively protected.",
                        empty.len(),
                        empty.join("; "),
                        enabled_hosts.len()
                    ),
                    Some("Add IP rules or Basic Auth users to each empty access list, or unassign it if the host is intentionally public.".into()),
                )
            } else {
                (
                    "info",
                    format!(
                        "{protected} of {} enabled proxy host(s) are protected by a non-empty access list; {} have no access list assigned{}.",
                        enabled_hosts.len(),
                        unassigned.len(),
                        if unassigned.is_empty() {
                            String::new()
                        } else {
                            format!(": {}", unassigned.join("; "))
                        }
                    ),
                    None,
                )
            };
            checks.push(check(
                "access_list_protection",
                status,
                "Access-list protection",
                detail,
                remediation,
            ));
        }

        // 16. Certificate private-key file permissions.
        {
            let bad: Vec<String> = input
                .key_files
                .iter()
                .filter(|f| f.mode != Some(0o600))
                .map(|f| match (&f.mode, &f.error) {
                    (Some(mode), _) => format!("{} (mode {mode:04o})", f.name),
                    (None, Some(error)) => format!("{} ({error})", f.name),
                    (None, None) => format!("{} (mode unavailable)", f.name),
                })
                .collect();
            let (status, detail, remediation) = if !bad.is_empty() {
                (
                    "fail",
                    format!(
                        "{} certificate private-key file(s) do not have verified mode 0600: {}.",
                        bad.len(),
                        bad.join("; ")
                    ),
                    Some("Restrict every certificate private-key file to mode 0600 and investigate any unexpected permission changes.".into()),
                )
            } else if input.key_files.is_empty() {
                (
                    "info",
                    "No certificate private-key files were found in the data directory.".into(),
                    None,
                )
            } else {
                (
                    "pass",
                    format!(
                        "All {} certificate private-key file(s) have mode 0600.",
                        input.key_files.len()
                    ),
                    None,
                )
            };
            checks.push(check(
                "certificate_key_perms",
                status,
                "Certificate private-key permissions",
                detail,
                remediation,
            ));
        }

        // 17. Stored configuration integrity.
        checks.push(if input.malformed_docs == 0 {
            check(
                "data_integrity",
                "pass",
                "Stored configuration integrity",
                "All stored proxy-host, certificate, stream, and access-list documents parse successfully.".into(),
                None,
            )
        } else {
            check(
                "data_integrity",
                "fail",
                "Stored configuration integrity",
                format!(
                    "{} stored proxy-host, certificate, stream, or access-list document(s) could not be parsed and were excluded from the related checks.",
                    input.malformed_docs
                ),
                Some("Inspect and repair the malformed stored configuration documents, or restore them from backup.".into()),
            )
        });

        // 18. Security response headers (bounded live probe of the
        // operator's own certificated hosts; see probe_security_headers).
        {
            let probed: Vec<&HeaderProbe> = input
                .header_probes
                .iter()
                .filter(|p| p.error.is_none())
                .collect();
            let failed: Vec<String> = input
                .header_probes
                .iter()
                .filter(|p| p.error.is_some())
                .map(|p| p.domain.clone())
                .collect();
            let incomplete: Vec<String> = probed
                .iter()
                .filter(|p| !p.missing.is_empty())
                .map(|p| format!("{} (missing {})", p.domain, p.missing.join(", ")))
                .collect();
            let (status, detail, remediation) = if input.header_probes.is_empty() {
                (
                    "info",
                    "No enabled proxy host with a certificate and a non-wildcard domain exists to probe.".into(),
                    None,
                )
            } else if probed.is_empty() {
                (
                    "info",
                    format!(
                        "Security headers could not be probed: every HTTPS HEAD request failed ({}).",
                        failed.join(", ")
                    ),
                    Some("Check that the listed domains resolve and answer HTTPS from this server, then re-run the checks.".into()),
                )
            } else if incomplete.is_empty() {
                (
                    "pass",
                    format!(
                        "All {} probed host(s) send X-Content-Type-Options, frame protection, and Referrer-Policy.{}",
                        probed.len(),
                        if failed.is_empty() {
                            String::new()
                        } else {
                            format!(" {} host(s) could not be probed: {}.", failed.len(), failed.join(", "))
                        }
                    ),
                    None,
                )
            } else {
                (
                    "warn",
                    format!(
                        "{} of {} probed host(s) miss security headers: {}.{}",
                        incomplete.len(),
                        probed.len(),
                        incomplete.join("; "),
                        if failed.is_empty() {
                            String::new()
                        } else {
                            format!(" {} host(s) could not be probed: {}.", failed.len(), failed.join(", "))
                        }
                    ),
                    Some("Add the missing headers at the origin application (or a fronting CDN) for each listed host.".into()),
                )
            };
            checks.push(check(
                "security_headers",
                status,
                "Security response headers",
                detail,
                remediation,
            ));
        }

        // 19. Certificate key strength, parsed from the stored files.
        {
            let mut weak = Vec::new();
            let mut baseline = Vec::new();
            let mut unreadable = Vec::new();
            let mut weakest: Option<String> = None;
            let mut weakest_rank = u32::MAX;
            for info in &input.cert_files {
                match (&info.key_kind, info.key_bits) {
                    (Some(kind), Some(bits)) => {
                        // Rank RSA and EC on one rough scale so the
                        // weakest stored key can be named.
                        let rank = if kind == "EC" { bits * 8 } else { bits };
                        if rank < weakest_rank {
                            weakest_rank = rank;
                            weakest = Some(format!("{} ({kind} {bits}-bit)", info.label));
                        }
                        if (kind == "RSA" && bits < 2048) || (kind == "EC" && bits < 224) {
                            weak.push(format!("{} ({kind} {bits}-bit)", info.label));
                        } else if kind == "RSA" && bits == 2048 {
                            baseline.push(info.label.clone());
                        }
                    }
                    _ => unreadable.push(format!(
                        "{}{}",
                        info.label,
                        info.error
                            .as_ref()
                            .map(|e| format!(" ({e})"))
                            .unwrap_or_default()
                    )),
                }
            }
            let (status, detail, remediation) = if !weak.is_empty() {
                (
                    "fail",
                    format!(
                        "{} certificate(s) use a weak key: {}.",
                        weak.len(),
                        weak.join("; ")
                    ),
                    Some("Replace weak-key certificates with RSA 3072-bit or EC P-256 (or stronger) keys.".into()),
                )
            } else if input.cert_files.is_empty() {
                (
                    "info",
                    "No certificates are stored, so no key strength can be assessed.".into(),
                    None,
                )
            } else if !unreadable.is_empty() {
                (
                    "warn",
                    format!(
                        "Key strength could not be verified for {} certificate(s): {}. Weakest verified key: {}.",
                        unreadable.len(),
                        unreadable.join("; "),
                        weakest.unwrap_or_else(|| "none".into())
                    ),
                    Some("Restore or re-upload the listed certificate files so their keys can be verified.".into()),
                )
            } else if !baseline.is_empty() {
                (
                    "info",
                    format!(
                        "All {} certificate key(s) meet the minimum strength; {} use RSA 2048-bit ({}), which is acceptable but below current preference. Weakest key: {}.",
                        input.cert_files.len(),
                        baseline.len(),
                        baseline.join("; "),
                        weakest.unwrap_or_else(|| "none".into())
                    ),
                    Some("Prefer RSA 3072-bit or EC P-256 keys at the next renewal.".into()),
                )
            } else {
                (
                    "pass",
                    format!(
                        "All {} certificate key(s) are RSA 3072-bit or EC P-256 or stronger. Weakest key: {}.",
                        input.cert_files.len(),
                        weakest.unwrap_or_else(|| "none".into())
                    ),
                    None,
                )
            };
            checks.push(check(
                "cert_key_strength",
                status,
                "Certificate key strength",
                detail,
                remediation,
            ));
        }

        // 20. Wildcard certificates (broader blast radius if a key leaks).
        {
            let wildcards: Vec<String> = input
                .certificates
                .iter()
                .filter(|c| c.domain_names.iter().any(|d| d.starts_with("*.")))
                .map(cert_label)
                .collect();
            checks.push(if wildcards.is_empty() {
                check(
                    "wildcard_certs",
                    "pass",
                    "Wildcard certificates",
                    "No wildcard certificates are stored.".into(),
                    None,
                )
            } else {
                check(
                    "wildcard_certs",
                    "info",
                    "Wildcard certificates",
                    format!(
                        "{} wildcard certificate(s) are stored: {}. A leaked wildcard key impersonates every subdomain it covers.",
                        wildcards.len(),
                        wildcards.join("; ")
                    ),
                    Some("Keep wildcard keys restricted to this server and prefer per-host certificates where practical.".into()),
                )
            });
        }

        // 21. Custom certificate chain completeness. A single-cert PEM
        // (leaf only, no intermediate) breaks clients that cannot
        // fetch the chain themselves.
        {
            let mut leaf_only = Vec::new();
            let mut unreadable = Vec::new();
            let mut custom = 0usize;
            for info in input.cert_files.iter().filter(|i| i.provider == "custom") {
                custom += 1;
                match info.chain_len {
                    Some(1) => leaf_only.push(info.label.clone()),
                    Some(_) => {}
                    None => unreadable.push(format!(
                        "{}{}",
                        info.label,
                        info.error
                            .as_ref()
                            .map(|e| format!(" ({e})"))
                            .unwrap_or_default()
                    )),
                }
            }
            let (status, detail, remediation) = if custom == 0 {
                ("pass", "No custom certificates are stored.".into(), None)
            } else if !leaf_only.is_empty() || !unreadable.is_empty() {
                (
                    "warn",
                    format!(
                        "{} of {} custom certificate(s) ship a leaf-only PEM without intermediates: {}. {} custom certificate file(s) could not be parsed: {}.",
                        leaf_only.len(),
                        custom,
                        if leaf_only.is_empty() { "none".into() } else { leaf_only.join("; ") },
                        unreadable.len(),
                        if unreadable.is_empty() { "none".into() } else { unreadable.join("; ") }
                    ),
                    Some("Re-upload each listed certificate as a full chain (leaf + intermediates) so all clients can build the trust path.".into()),
                )
            } else {
                (
                    "pass",
                    format!("All {custom} custom certificate(s) include an intermediate chain."),
                    None,
                )
            };
            checks.push(check(
                "cert_chain",
                status,
                "Custom certificate chain",
                detail,
                remediation,
            ));
        }

        // 22. Password age. The user model records no
        // password_changed_at, so account creation is the proxy and
        // the detail says so.
        {
            let threshold = input.now - 180 * 86400;
            let stale: Vec<String> = input
                .users
                .iter()
                .filter(|u| u.enabled && u.created_at > 0 && u.created_at < threshold)
                .map(|u| {
                    format!(
                        "{} (account created {} days ago)",
                        u.email,
                        (input.now - u.created_at) / 86400
                    )
                })
                .collect();
            let unknown = input
                .users
                .iter()
                .filter(|u| u.enabled && u.created_at <= 0)
                .count();
            let (status, detail, remediation) = if !stale.is_empty() {
                (
                    "warn",
                    format!(
                        "{} enabled account(s) are older than 180 days: {}. Password-change time is not tracked, so account creation is used as the proxy; an account whose password was rotated recently may be listed in error.",
                        stale.len(),
                        stale.join("; ")
                    ),
                    Some("Rotate passwords for the listed accounts, or confirm they were rotated within the last 180 days.".into()),
                )
            } else {
                (
                    "pass",
                    format!(
                        "No enabled account is older than 180 days (account creation is the proxy; password-change time is not tracked).{}",
                        if unknown > 0 {
                            format!(" {unknown} enabled account(s) have no recorded creation time.")
                        } else {
                            String::new()
                        }
                    ),
                    None,
                )
            };
            checks.push(check(
                "password_age",
                status,
                "Password age",
                detail,
                remediation,
            ));
        }

        // 23. Disk usage of the root filesystem.
        {
            let (status, detail, remediation) = if input.disk_total_bytes == 0 {
                (
                    "info",
                    "Disk usage could not be measured on this host.".into(),
                    None,
                )
            } else if input.disk_percent > 95.0 {
                (
                    "fail",
                    format!(
                        "Root filesystem is {:.1}% full; certificate renewal, logs, and the database are at risk.",
                        input.disk_percent
                    ),
                    Some("Free disk space immediately and review log retention settings.".into()),
                )
            } else if input.disk_percent > 85.0 {
                (
                    "warn",
                    format!("Root filesystem is {:.1}% full.", input.disk_percent),
                    Some(
                        "Free disk space and review log retention settings before the disk fills."
                            .into(),
                    ),
                )
            } else {
                (
                    "pass",
                    format!("Root filesystem is {:.1}% full.", input.disk_percent),
                    None,
                )
            };
            checks.push(check(
                "disk_usage",
                status,
                "Disk usage",
                detail,
                remediation,
            ));
        }

        // 24. Container memory pressure against its cgroup limit.
        {
            let rss_mb = input.container_rss_bytes as f64 / 1_048_576.0;
            let (status, detail, remediation) = match input.container_mem_percent {
                None => (
                    "info",
                    format!(
                        "The panel process uses {rss_mb:.1} MiB RSS and has no container memory limit to measure against."
                    ),
                    None,
                ),
                Some(pct) if pct > 85.0 => (
                    "warn",
                    format!(
                        "The panel process uses {rss_mb:.1} MiB RSS, {pct:.1}% of its {} MiB container memory limit; an OOM kill would take the panel and proxy down together.",
                        input.container_mem_limit_bytes.unwrap_or(0) / 1_048_576
                    ),
                    Some("Raise the container memory limit or investigate memory growth.".into()),
                ),
                Some(pct) => (
                    "pass",
                    format!(
                        "The panel process uses {rss_mb:.1} MiB RSS, {pct:.1}% of its container memory limit."
                    ),
                    None,
                ),
            };
            checks.push(check(
                "memory_pressure",
                status,
                "Memory pressure",
                detail,
                remediation,
            ));
        }

        // 25. Backup status. Honest warning: no backup mechanism
        // exists in the panel yet.
        checks.push(check(
            "backup_status",
            "warn",
            "Configuration backup",
            "The panel has no built-in backup mechanism; configuration, certificates, and keys exist only in the data directory on this server.".into(),
            Some("Back up the data directory (database, certs/, jwt.secret, acme/) with your own tooling until a built-in backup exists.".into()),
        ));

        // 26. Upstream error rate over the last 24 hours.
        {
            let (status, detail, remediation) = if input.requests_24h == 0 {
                (
                    "info",
                    "No requests were logged in the last 24 hours.".into(),
                    None,
                )
            } else {
                let share = input.errors_5xx_24h as f64 / input.requests_24h as f64 * 100.0;
                if share > 20.0 {
                    (
                        "fail",
                        format!(
                            "{} of {} requests in the last 24 hours returned 5xx ({share:.1}%).",
                            input.errors_5xx_24h, input.requests_24h
                        ),
                        Some("Inspect the request log and upstream health; most visitors are seeing errors.".into()),
                    )
                } else if share > 5.0 {
                    (
                        "warn",
                        format!(
                            "{} of {} requests in the last 24 hours returned 5xx ({share:.1}%).",
                            input.errors_5xx_24h, input.requests_24h
                        ),
                        Some("Inspect the request log for the failing hosts and upstreams.".into()),
                    )
                } else {
                    (
                        "pass",
                        format!(
                            "{} of {} requests in the last 24 hours returned 5xx ({share:.1}%).",
                            input.errors_5xx_24h, input.requests_24h
                        ),
                        None,
                    )
                }
            };
            checks.push(check(
                "error_rate",
                status,
                "Upstream error rate (24h)",
                detail,
                remediation,
            ));
        }

        // 27. Failed 2FA login attempts in the last 24 hours.
        {
            let (status, detail, remediation) = if input.failed_logins_24h >= 10 {
                (
                    "warn",
                    format!(
                        "{} failed two-factor login attempts were recorded in the last 24 hours.",
                        input.failed_logins_24h
                    ),
                    Some("Review the audit log; repeated 2FA failures can mean a stolen password is being tested against the second factor.".into()),
                )
            } else if input.failed_logins_24h > 0 {
                (
                    "info",
                    format!(
                        "{} failed two-factor login attempt(s) were recorded in the last 24 hours.",
                        input.failed_logins_24h
                    ),
                    None,
                )
            } else {
                (
                    "pass",
                    "No failed two-factor login attempts in the last 24 hours.".into(),
                    None,
                )
            };
            checks.push(check(
                "failed_logins",
                status,
                "Failed 2FA logins (24h)",
                detail,
                remediation,
            ));
        }

        // 28. Access-list coverage across enabled proxy hosts.
        {
            let uncovered: Vec<String> = enabled_hosts
                .iter()
                .filter(|h| h.access_list_id.is_none())
                .map(|h| host_label(h))
                .collect();
            checks.push(if uncovered.is_empty() {
                check(
                    "access_list_coverage",
                    "pass",
                    "Access-list coverage",
                    format!(
                        "All {} enabled proxy host(s) have an access list assigned.",
                        enabled_hosts.len()
                    ),
                    None,
                )
            } else {
                check(
                    "access_list_coverage",
                    "info",
                    "Access-list coverage",
                    format!(
                        "{} of {} enabled proxy host(s) have no access list and are reachable by anyone: {}.",
                        uncovered.len(),
                        enabled_hosts.len(),
                        uncovered.join("; ")
                    ),
                    Some("Assign an access list to any listed host that is not intentionally public.".into()),
                )
            });
        }

        // 29. Direct admin-port exposure. Firewall state cannot be
        // verified from inside the process, and the detail says so.
        checks.push(check(
            "panel_direct_port",
            "info",
            "Direct admin port exposure",
            "The admin API listens on port 81 in addition to any panel domain. Whether port 81 is reachable from untrusted networks depends on the host firewall, which cannot be verified from inside the panel.".into(),
            Some("Restrict port 81 to trusted networks at the firewall and use the HTTPS panel domain for administration.".into()),
        ));

        // 30. Panel version.
        checks.push(check(
            "version_info",
            "info",
            "Panel version",
            format!("Pingora Proxy Manager version {}.", input.version),
            None,
        ));

        let mut summary = json!({ "pass": 0, "warn": 0, "fail": 0, "info": 0 });
        for item in &checks {
            if let Some(status) = item["status"].as_str() {
                if let Some(count) = summary[status].as_i64() {
                    summary[status] = json!(count + 1);
                }
            }
        }
        json!({ "summary": summary, "checks": checks })
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn host() -> ProxyHost {
            ProxyHost {
                id: 1,
                domain_names: vec!["secure.example.com".into()],
                forward_scheme: "http".into(),
                forward_host: "127.0.0.1".into(),
                forward_port: 8080,
                certificate_id: Some(1),
                ssl_forced: true,
                pending_certificate_id: None,
                pending_ssl_forced: None,
                pending_ssl_error: None,
                exploit_block_strict: false,
                branding_enabled: false,
                branding_title_from: String::new(),
                branding_title_to: String::new(),
                http2_support: true,
                hsts_enabled: true,
                block_exploits: true,
                websocket_support: false,
                access_list_id: None,
                locations: Vec::new(),
                error_pages: true,
                upstreams: Vec::new(),
                lb_algorithm: "round_robin".into(),
                health_check: Default::default(),
                lb_sticky_cookie: false,
                lb_passive_max_fails: 1,
                geo_rules: Vec::new(),
                ddos_protection: true,
                ddos_rate_per_minute: None,
                bot_protection: false,
                compression_enabled: true,
                cache_headers_enabled: true,
                http_cache_enabled: false,
                http_cache_ttl_secs: 300,
                http_cache_negative_enabled: false,
                http_cache_negative_ttl_secs: 60,
                http_cache_max_mb: 0,
                http_cache_max_entries: 0,
                http_cache_admission: "always".into(),
                http_cache_strip_query_params: String::new(),
                http_cache_background_revalidate: false,
                http_cache_swr_secs: 60,
                upstream_http2: false,
                upstream_grpc: false,
                upstream_connect_timeout_secs: 0,
                upstream_read_timeout_secs: 0,
                upstream_idle_timeout_secs: 0,
                upstream_tcp_keepalive_secs: 0,
                upstream_pool_size: 0,
                upstream_mtls_enabled: false,
                upstream_client_cert_id: None,
                client_cert_verify_enabled: false,
                client_cert_ca_id: None,
                max_request_body_bytes: 0,
                max_request_header_bytes: 0,
                enabled: true,
                created_at: 0,
                updated_at: 0,
                ..Default::default()
            }
        }

        fn cert(expires_at: Option<String>) -> Certificate {
            Certificate {
                id: 1,
                domain_names: vec!["secure.example.com".into()],
                provider: "letsencrypt".into(),
                cert_pem: None,
                key_pem: None,
                expires_at,
                auto_renew: true,
                acme_challenge_type: String::new(),
                acme_dns_provider: String::new(),
                created_at: 0,
                updated_at: 0
            }
        }

        fn base_inputs() -> Inputs {
            let now = 1_800_000_000;
            Inputs {
                users: vec![UserSnapshot {
                    email: "admin@example.com".into(),
                    roles: vec!["admin".into()],
                    enabled: true,
                    totp_enabled: true,
                    created_at: now - 10 * 86400,
                }],
                settings: json!({}),
                panel: json!({
                    "domain": "ppm.example.com",
                    "status": "active",
                    "expires_at": now + 90 * 86400,
                    "error": null,
                }),
                proxy_hosts: vec![host()],
                certificates: vec![cert(Some(iso_from_unix(now + 90 * 86400)))],
                streams: Vec::new(),
                access_lists: Vec::new(),
                malformed_docs: 0,
                jwt_secret_mode: Some(0o600),
                jwt_secret_error: None,
                key_files: vec![KeyFile {
                    name: "1.key".into(),
                    mode: Some(0o600),
                    error: None,
                }],
                acme_email_configured: true,
                acme_state: Some("running".into()),
                acme_directory: Some("https://acme-v02.api.letsencrypt.org/directory".into()),
                cloudflare_token_masked: None,
                cert_files: vec![CertFileInfo {
                    label: "secure.example.com".into(),
                    provider: "letsencrypt".into(),
                    chain_len: Some(2),
                    key_kind: Some("EC".into()),
                    key_bits: Some(256),
                    error: None,
                }],
                header_probes: vec![HeaderProbe {
                    domain: "secure.example.com".into(),
                    missing: Vec::new(),
                    error: None,
                }],
                disk_percent: 40.0,
                disk_total_bytes: 100_000_000_000,
                container_mem_percent: Some(30.0),
                container_rss_bytes: 150 * 1_048_576,
                container_mem_limit_bytes: Some(512 * 1_048_576),
                requests_24h: 1000,
                errors_5xx_24h: 10,
                failed_logins_24h: 0,
                version: "0.1.1",
                now,
                data_dir: None,
            }
        }

        fn status_of<'a>(report: &'a Value, id: &str) -> &'a str {
            report["checks"]
                .as_array()
                .unwrap()
                .iter()
                .find(|c| c["id"] == id)
                .unwrap_or_else(|| panic!("missing check {id}"))["status"]
                .as_str()
                .unwrap()
        }

        #[test]
        fn secure_baseline_shape_and_summary() {
            let report = evaluate(base_inputs());
            let checks = report["checks"].as_array().unwrap();
            assert_eq!(checks.len(), 30);
            for item in checks {
                assert!(item["id"].is_string());
                assert!(matches!(
                    item["status"].as_str(),
                    Some("pass" | "warn" | "fail" | "info")
                ));
                assert!(item["title"].is_string());
                assert!(item["detail"].is_string());
                assert!(item["remediation"].is_string() || item["remediation"].is_null());
            }
            assert_eq!(report["summary"]["fail"], json!(0));
            // The one standing warning on an otherwise secure
            // baseline: no built-in backup mechanism exists yet.
            assert_eq!(report["summary"]["warn"], json!(1));
            assert_eq!(status_of(&report, "backup_status"), "warn");
            let total: i64 = ["pass", "warn", "fail", "info"]
                .iter()
                .map(|k| report["summary"][*k].as_i64().unwrap())
                .sum();
            assert_eq!(total, checks.len() as i64);
        }

        #[test]
        fn admin_panel_session_secret_and_acme_decisions() {
            let mut input = base_inputs();
            input.users[0].totp_enabled = false;
            input.panel = json!({"domain": null, "status": "unset", "error": null});
            input.settings = json!({"session_timeout_minutes": 1441});
            input.jwt_secret_mode = Some(0o644);
            input.acme_directory =
                Some("https://acme-staging-v02.api.letsencrypt.org/directory".into());
            let report = evaluate(input);
            assert_eq!(status_of(&report, "admin_2fa"), "fail");
            assert_eq!(status_of(&report, "panel_https"), "warn");
            assert_eq!(status_of(&report, "session_timeout"), "warn");
            assert_eq!(status_of(&report, "secret_file_perms"), "fail");
            assert_eq!(status_of(&report, "acme_configured"), "warn");

            let mut input = base_inputs();
            input.users.push(UserSnapshot {
                email: "second@example.com".into(),
                roles: vec!["admin".into()],
                enabled: true,
                totp_enabled: false,
                created_at: input.now - 10 * 86400,
            });
            input.panel = json!({
                "domain": "ppm.example.com",
                "status": "failed",
                "error": "DNS validation failed",
            });
            input.acme_email_configured = false;
            let report = evaluate(input);
            assert_eq!(status_of(&report, "admin_2fa"), "warn");
            assert_eq!(status_of(&report, "admin_count"), "info");
            assert_eq!(status_of(&report, "panel_https"), "fail");
            assert_eq!(status_of(&report, "acme_configured"), "warn");
        }

        #[test]
        fn certificate_expiry_decisions() {
            let mut input = base_inputs();
            let now = input.now;
            input.certificates = vec![cert(Some(iso_from_unix(now - 1)))];
            assert_eq!(status_of(&evaluate(input), "cert_expiry"), "fail");

            let mut input = base_inputs();
            input.certificates = vec![cert(Some(iso_from_unix(now + 30 * 86400)))];
            assert_eq!(status_of(&evaluate(input), "cert_expiry"), "warn");

            let mut input = base_inputs();
            input.certificates = vec![cert(None)];
            assert_eq!(status_of(&evaluate(input), "cert_expiry"), "warn");

            let mut input = base_inputs();
            input.certificates = Vec::new();
            assert_eq!(status_of(&evaluate(input), "cert_expiry"), "pass");
        }

        #[test]
        fn host_protection_decisions() {
            let mut input = base_inputs();
            input.proxy_hosts[0].ssl_forced = false;
            input.proxy_hosts[0].hsts_enabled = false;
            input.proxy_hosts[0].block_exploits = false;
            input.proxy_hosts[0].access_list_id = Some(99);
            let report = evaluate(input);
            assert_eq!(status_of(&report, "ssl_forced"), "warn");
            assert_eq!(status_of(&report, "hsts"), "warn");
            assert_eq!(status_of(&report, "block_exploits"), "warn");
            assert_eq!(status_of(&report, "access_list_protection"), "fail");

            let mut input = base_inputs();
            input.proxy_hosts[0].access_list_id = Some(7);
            input.access_lists = vec![AccessList {
                id: 7,
                name: "empty".into(),
                satisfy_any: false,
                pass_auth: false,
                clients: Vec::new(),
                auth_items: Vec::new(),
                created_at: 0,
                updated_at: 0
            }];
            assert_eq!(
                status_of(&evaluate(input), "access_list_protection"),
                "warn"
            );
        }

        #[test]
        fn expanded_check_decisions() {
            // Baseline passes for the new checks that can pass.
            let report = evaluate(base_inputs());
            for id in [
                "security_headers",
                "cert_key_strength",
                "wildcard_certs",
                "cert_chain",
                "password_age",
                "disk_usage",
                "memory_pressure",
                "error_rate",
                "failed_logins",
            ] {
                assert_eq!(status_of(&report, id), "pass", "{id}");
            }
            // Baseline host has no access list: coverage is info.
            assert_eq!(status_of(&report, "access_list_coverage"), "info");
            assert_eq!(status_of(&report, "panel_direct_port"), "info");
            assert_eq!(status_of(&report, "version_info"), "info");

            // Headers: missing -> warn; all probes failed -> info;
            // nothing to probe -> info.
            let mut input = base_inputs();
            input.header_probes[0].missing = vec!["Referrer-Policy"];
            assert_eq!(status_of(&evaluate(input), "security_headers"), "warn");
            let mut input = base_inputs();
            input.header_probes[0].error = Some("connect failed".into());
            assert_eq!(status_of(&evaluate(input), "security_headers"), "info");
            let mut input = base_inputs();
            input.header_probes.clear();
            assert_eq!(status_of(&evaluate(input), "security_headers"), "info");

            // Key strength: RSA 1024 fails, RSA 2048 is info,
            // unreadable file warns.
            let mut input = base_inputs();
            input.cert_files[0].key_kind = Some("RSA".into());
            input.cert_files[0].key_bits = Some(1024);
            assert_eq!(status_of(&evaluate(input), "cert_key_strength"), "fail");
            let mut input = base_inputs();
            input.cert_files[0].key_kind = Some("RSA".into());
            input.cert_files[0].key_bits = Some(2048);
            assert_eq!(status_of(&evaluate(input), "cert_key_strength"), "info");
            let mut input = base_inputs();
            input.cert_files[0].key_kind = None;
            input.cert_files[0].key_bits = None;
            input.cert_files[0].error = Some("unreadable".into());
            assert_eq!(status_of(&evaluate(input), "cert_key_strength"), "warn");

            // Wildcard + leaf-only custom chain.
            let mut input = base_inputs();
            input.certificates[0].domain_names = vec!["*.example.com".into()];
            input.cert_files[0].provider = "custom".into();
            input.cert_files[0].chain_len = Some(1);
            let report = evaluate(input);
            assert_eq!(status_of(&report, "wildcard_certs"), "info");
            assert_eq!(status_of(&report, "cert_chain"), "warn");

            // Password age, disk, memory thresholds.
            let mut input = base_inputs();
            input.users[0].created_at = input.now - 200 * 86400;
            input.disk_percent = 96.0;
            input.container_mem_percent = Some(90.0);
            let report = evaluate(input);
            assert_eq!(status_of(&report, "password_age"), "warn");
            assert_eq!(status_of(&report, "disk_usage"), "fail");
            assert_eq!(status_of(&report, "memory_pressure"), "warn");

            let mut input = base_inputs();
            input.disk_percent = 90.0;
            input.container_mem_percent = None;
            let report = evaluate(input);
            assert_eq!(status_of(&report, "disk_usage"), "warn");
            assert_eq!(status_of(&report, "memory_pressure"), "info");

            // Error rate bands and failed-login bands.
            let mut input = base_inputs();
            input.requests_24h = 100;
            input.errors_5xx_24h = 30;
            input.failed_logins_24h = 12;
            let report = evaluate(input);
            assert_eq!(status_of(&report, "error_rate"), "fail");
            assert_eq!(status_of(&report, "failed_logins"), "warn");

            let mut input = base_inputs();
            input.requests_24h = 100;
            input.errors_5xx_24h = 10;
            input.failed_logins_24h = 3;
            let report = evaluate(input);
            assert_eq!(status_of(&report, "error_rate"), "warn");
            assert_eq!(status_of(&report, "failed_logins"), "info");

            let mut input = base_inputs();
            input.requests_24h = 0;
            input.errors_5xx_24h = 0;
            assert_eq!(status_of(&evaluate(input), "error_rate"), "info");
        }
    }
}

async fn security_checks_h(State(st): State<Arc<AppState>>, auth: AuthUser) -> ApiResult {
    require_admin(&auth)?;
    Ok(Json(
        security_checks::collect(&st).await.map_err(|e| bad(&e))?,
    ))
}

// ---------- hardening middleware ----------

/// Admin-API request-body ceiling. The largest legitimate body is a
/// custom certificate PEM pair in JSON; 2 MiB is generous for that
/// and stops memory-exhaustion uploads cold.
pub const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Content-Security-Policy for the panel. Scripts are same-origin
/// only: the theme/lang pre-paint boot code is an external file
/// (web/public/boot.js), so no inline-script hash is needed and
/// none is granted. Styles need 'unsafe-inline': the boot
/// <style> is rewritten by the CSS build (hash unstable) and React
/// components use inline style attributes throughout. Everything
/// else is same-origin; framing and plugins are denied outright.
pub const CONTENT_SECURITY_POLICY: &str = "default-src 'self'; \
    base-uri 'self'; object-src 'none'; frame-ancestors 'none'; \
    form-action 'self'; \
    script-src 'self'; \
    style-src 'self' 'unsafe-inline'; \
    img-src 'self' data: blob:; font-src 'self' data:; \
    connect-src 'self'; media-src 'self' data: blob:; \
    worker-src 'self' blob:; manifest-src 'self'";

fn add_security_headers(resp: &mut Response, is_api: bool, https: bool) {
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CONTENT_SECURITY_POLICY),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        "permissions-policy",
        HeaderValue::from_static(
            "accelerometer=(), camera=(), geolocation=(), gyroscope=(), \
             magnetometer=(), microphone=(), payment=(), usb=()"
        ),
    );
    h.insert(
        "cross-origin-opener-policy",
        HeaderValue::from_static("same-origin"),
    );
    h.insert(
        "cross-origin-resource-policy",
        HeaderValue::from_static("same-origin"),
    );
    h.insert(
        "x-permitted-cross-domain-policies",
        HeaderValue::from_static("none"),
    );
    if https {
        h.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
    if is_api {
        // API payloads carry account/config data: never store them
        // in a browser or intermediary cache.
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
}

/// Same-origin check for API mutations. There is deliberately no
/// CORS layer (no Access-Control-Allow-Origin is ever emitted, so
/// browsers cannot read cross-origin responses); this additionally
/// rejects cross-origin mutation attempts outright, closing the
/// simple-request/CSRF shape even though auth is a Bearer token,
/// not a cookie. Non-browser clients send no Origin and pass.
fn origin_allowed(req: &Request) -> bool {
    if matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS) {
        return true;
    }
    let Some(origin) = req.headers().get(header::ORIGIN) else {
        return true;
    };
    let Ok(origin) = origin.to_str() else {
        return false;
    };
    let Some(authority) = origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"))
    else {
        return false; // includes the opaque "null" origin
    };
    let authority = authority.trim_end_matches('/');
    match req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
    {
        Some(host) => authority.eq_ignore_ascii_case(host),
        None => false,
    }
}

/// Per-route request timeout. Long-running legitimate work (AI chat
/// tool rounds, perf bursts, GeoIP download, Cloudflare calls) gets
/// a sized budget; everything else is 30s.
fn request_timeout(path: &str) -> Duration {
    match path {
        "/api/ai/chat" | "/api/ai/chat/stream" | "/api/ai/chat/confirm" => Duration::from_secs(600),
        "/api/perf/test" => Duration::from_secs(45),
        "/api/geoip/update" | "/api/bot/update" => Duration::from_secs(120),
        _ if path.starts_with("/api/cloudflare/") => Duration::from_secs(60),
        // Checklist evaluation carries its own 10s budget; apply may
        // patch several Cloudflare settings in sequence.
        _ if path.starts_with("/api/checklists/") => Duration::from_secs(60),
        _ if path.ends_with("/test-http") => Duration::from_secs(60),
        _ => Duration::from_secs(30),
    }
}

/// Internal-detail markers that must never reach a client in an
/// error body (SQLite/OS/path leakage from `bad(&e)` call sites).
fn error_leaks_internal(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    msg.len() > 500
        || [
            "sqlite",
            "rusqlite",
            "no such table",
            "database is locked",
            "readonly database",
            "unique constraint",
            "foreign key constraint",
            "os error",
            "permission denied",
            "panicked",
            "stack backtrace",
            "/data/",
            "database.sqlite",
        ]
        .iter()
        .any(|marker| lower.contains(marker))
}

/// Replace an error body that leaks internal detail with a generic
/// 500. Validation errors (short, user-facing) pass through.
async fn sanitize_error_response(resp: Response) -> Response {
    if resp.status().is_success() || resp.status().is_redirection() {
        return resp;
    }
    if resp.status() == StatusCode::PAYLOAD_TOO_LARGE {
        // Normalize the body-limit extractor's plain-text rejection
        // to the API's JSON error shape.
        return err(StatusCode::PAYLOAD_TOO_LARGE, "request body too large").into_response();
    }
    let (parts, body) = resp.into_parts();
    let Ok(bytes) = to_bytes(body, 64 * 1024).await else {
        return err(StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response();
    };
    let leaks = serde_json::from_slice::<Value>(&bytes)
        .ok()
        .and_then(|v| v["error"].as_str().map(error_leaks_internal))
        .unwrap_or(false);
    if leaks {
        return err(StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response();
    }
    Response::from_parts(parts, Body::from(bytes))
}

/// Step-up gate: for sensitive routes, a TOTP-enabled user without a
/// live step-up window gets 403 step_up_required before the handler
/// runs. Invalid/absent tokens pass through so the handler's own
/// 401 stays authoritative; users without TOTP are never gated
/// (they cannot be locked out — the security check flags them).
async fn step_up_gate(st: &Arc<AppState>, req: Request) -> Result<Request, Response> {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let ai_confirm = crate::stepup::is_ai_confirm_route(&method, &path);
    if !ai_confirm && !crate::stepup::is_gated_route(&method, &path) {
        return Ok(req);
    }
    // AI confirm is gated only on approve; peek at the (bounded)
    // body and reconstruct the request either way.
    let req = if ai_confirm {
        let (parts, body) = req.into_parts();
        let bytes = match to_bytes(body, MAX_BODY_BYTES).await {
            Ok(b) => b,
            Err(_) => {
                return Err(
                    err(StatusCode::PAYLOAD_TOO_LARGE, "request body too large").into_response()
                )
            }
        };
        if !crate::stepup::ai_confirm_approves(&bytes) {
            return Ok(Request::from_parts(parts, Body::from(bytes)));
        }
        Request::from_parts(parts, Body::from(bytes))
    } else {
        req
    };
    let Some(user_id) = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .and_then(|t| verify_token(&st.jwt_secret, t).ok())
        .filter(|claims| claims.ver == crate::stepup::session_version(&st.store, claims.sub))
        .map(|claims| claims.sub)
    else {
        return Ok(req); // handler will 401
    };
    let totp_enabled = st
        .store
        .user_by_id(user_id)
        .ok()
        .flatten()
        .filter(|u| u.enabled)
        .map(|u| u.totp_enabled)
        .unwrap_or(false);
    if totp_enabled && !st.step_up.is_active(user_id, now_unix()) {
        return Err(err(StatusCode::FORBIDDEN, "step_up_required").into_response());
    }
    Ok(req)
}

/// One middleware for the whole admin surface: cross-origin
/// mutation rejection, step-up gate, per-route timeout, internal
/// error sanitization, and security headers on every response
/// (including errors and timeouts).
async fn security_middleware(
    State(st): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path().to_string();
    let is_api = path.starts_with("/api/");
    let https = req
        .headers()
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.eq_ignore_ascii_case("https"))
        .unwrap_or(false);
    let mut resp = if is_api && !origin_allowed(&req) {
        err(StatusCode::FORBIDDEN, "cross-origin request refused").into_response()
    } else {
        match step_up_gate(&st, req).await {
            Err(resp) => resp,
            Ok(req) => match tokio::time::timeout(request_timeout(&path), next.run(req)).await {
                Ok(resp) => sanitize_error_response(resp).await,
                Err(_) => err(StatusCode::GATEWAY_TIMEOUT, "request timed out").into_response(),
            },
        }
    };
    add_security_headers(&mut resp, is_api, https);
    resp
}

// ---------- router ----------

fn resource(router: Router<Arc<AppState>>, base: &str, kind: Kind) -> Router<Arc<AppState>> {
    router
        .route(
            base,
            get({
                let k = kind;
                move |st, a| list_h(st, a, k)
            })
            .post({
                let k = kind;
                move |st, a, b| create_h(st, a, k, b)
            }),
        )
        .route(
            &format!("{base}/{{id}}"),
            get({
                let k = kind;
                move |st, a, p| get_h(st, a, k, p)
            })
            .put({
                let k = kind;
                move |st, a, p, b| update_h(st, a, k, p, b)
            })
            .delete({
                let k = kind;
                move |st, a, p| delete_h(st, a, k, p)
            }),
        )
        .route(
            &format!("{base}/{{id}}/toggle"),
            post({
                let k = kind;
                move |st, a, p| toggle_h(st, a, k, p)
            }),
        )
}

pub fn router(state: Arc<AppState>) -> Router {
    let mut r = Router::new()
        .route("/api/health", get(health_h))
        .route("/api/setup", get(setup_status_h).post(setup_h))
        .route("/api/auth/login", post(login_h))
        .route("/api/auth/login/2fa", post(login_2fa_h))
        .route("/api/auth/step-up", get(step_up_status_h).post(step_up_h))
        .route("/api/auth/me", get(me_h))
        .route("/api/auth/profile", put(profile_update_h))
        .route("/api/auth/password", put(password_change_h))
        .route("/api/auth/2fa/setup", post(twofa_setup_h))
        .route("/api/auth/2fa/enable", post(twofa_enable_h))
        .route("/api/auth/2fa/disable", post(twofa_disable_h))
        .route(
            "/api/auth/2fa/recovery/regenerate",
            post(twofa_recovery_regenerate_h),
        )
        .route("/api/dashboard", get(dashboard_h))
        .route("/api/system", get(system_h))
        .route("/api/system/history", get(system_history_h))
        .route("/api/users", get(users_list_h).post(user_create_h))
        .route(
            "/api/users/{id}",
            get(user_get_h).put(user_update_h).delete(user_delete_h),
        )
        .route("/api/users/{id}/toggle", post(user_toggle_h))
        .route("/api/audit-log", get(audit_h))
        .route("/api/security/checks", get(security_checks_h))
        .route("/api/checklists", get(crate::checklists::list_h))
        .route(
            "/api/checklists/{category}",
            get(crate::checklists::evaluate_h),
        )
        .route(
            "/api/checklists/{category}/apply",
            post(crate::checklists::apply_h),
        )
        .route("/api/perf/test", post(crate::perf::perf_test_h))
        .route("/api/perf/runs", get(crate::perf::perf_runs_h))
        .route("/api/cache/clear", post(crate::perf::cache_clear_h))
        .route("/api/cache/stats", get(crate::perf::http_cache_stats_h))
        .route("/api/metrics", get(crate::metrics::metrics_h))
        .route("/api/metrics/summary", get(crate::metrics::metrics_summary_h))
        .route("/api/cache/purge", post(crate::perf::http_cache_purge_h))
        .route(
            "/api/cache/purge-url",
            post(crate::perf::http_cache_purge_url_h),
        )
        .route(
            "/api/cache/purge-pattern",
            post(crate::perf::http_cache_purge_pattern_h),
        )
        .route(
            "/api/cache/purge-tag",
            post(crate::perf::http_cache_purge_tag_h),
        )
        .route(
            "/api/proxy-hosts/{id}/cache/purge",
            post(crate::perf::http_cache_purge_host_h),
        )
        .route("/api/geoip/status", get(crate::geoip::status_h))
        .route("/api/geoip/update", post(crate::geoip::update_h))
        .route("/api/bot/status", get(crate::stealth::status_h))
        .route("/api/bot/update", post(crate::stealth::update_h))
        .route("/api/ddos/status", get(crate::ddos::status_h))
        .route("/api/ddos/unban", post(crate::ddos::unban_h))
        .route(
            "/api/ai/providers",
            get(crate::ai::providers_list_h).post(crate::ai::providers_create_h),
        )
        .route(
            "/api/ai/providers/{id}",
            put(crate::ai::providers_update_h).delete(crate::ai::providers_delete_h),
        )
        .route(
            "/api/ai/providers/{id}/test",
            post(crate::ai::providers_test_h),
        )
        .route(
            "/api/ai/conversations",
            get(crate::ai::conversations_list_h),
        )
        .route(
            "/api/ai/conversations/{id}",
            get(crate::ai::conversation_get_h).delete(crate::ai::conversation_delete_h),
        )
        .route("/api/ai/chat", post(crate::ai::chat_h).layer(DefaultBodyLimit::max(28 * 1024 * 1024)))
        .route("/api/ai/chat/stream", post(crate::ai::chat_stream_h).layer(DefaultBodyLimit::max(28 * 1024 * 1024)))
        .route("/api/ai/chat/confirm", post(crate::ai::chat_confirm_h))
        .route("/api/settings", get(settings_get_h).put(settings_put_h))
        .route("/api/notifications", get(notifications_h))
        .route("/api/notifications/state", post(notifications_state_h))
        .route("/api/backup", get(backup_download_h))
        .route("/api/backup/restore", post(backup_restore_h).layer(DefaultBodyLimit::max(256 * 1024 * 1024)))
        .route("/api/logs/clear", post(logs_clear_h))
        .route(
            "/api/panel-domain",
            get(panel_domain_get_h)
                .put(panel_domain_put_h)
                .delete(panel_domain_delete_h),
        )
        .route("/api/certificates/{id}/renew", post(cert_renew_h))
        .route("/api/certificates/{id}/acme", get(cert_acme_h))
        .route("/api/certificates/{id}/validate", post(cert_validate_h))
        .route("/api/certificates/{id}/test-http", post(cert_test_http_h))
        .route(
            "/api/certificates/{id}/download",
            get(cert_download_h).post(cert_download_h),
        )
        .route("/api/logs", get(logs_h))
        .route("/api/proxy-hosts/{id}/logs", get(proxy_host_logs_h))
        .route("/api/proxy-hosts/{id}/ssl", post(proxy_host_ssl_h))
        .route("/api/request-logs", get(request_logs_h))
        .route("/api/request-logs/stats", get(request_logs_stats_h))
        .route("/api/cloudflare/status", get(crate::cloudflare::status_h))
        .route(
            "/api/cloudflare/token",
            put(crate::cloudflare::token_put_h).delete(crate::cloudflare::token_delete_h),
        )
        .route("/api/cloudflare/zones", get(crate::cloudflare::zones_h))
        .route(
            "/api/cloudflare/zones/{zid}/dns",
            get(crate::cloudflare::dns_list_h).post(crate::cloudflare::dns_create_h),
        )
        .route(
            "/api/cloudflare/zones/{zid}/dns/{rid}",
            put(crate::cloudflare::dns_update_h).delete(crate::cloudflare::dns_delete_h),
        )
        .route(
            "/api/cloudflare/zones/{zid}/settings",
            get(crate::cloudflare::settings_get_h),
        )
        .route(
            "/api/cloudflare/zones/{zid}/settings/{key}",
            axum::routing::patch(crate::cloudflare::settings_patch_h),
        )
        .route(
            "/api/cloudflare/zones/{zid}/purge",
            post(crate::cloudflare::purge_h),
        )
        .route(
            "/api/cloudflare/zones/{zid}/cache-settings",
            get(crate::cloudflare::cache_settings_get_h)
                .patch(crate::cloudflare::cache_settings_patch_h),
        )
        .route(
            "/api/cloudflare/zones/{zid}/origin-certificates",
            get(crate::cloudflare::origin_certs_list_h)
                .post(crate::cloudflare::origin_certs_create_h),
        )
        .route(
            "/api/cloudflare/origin-certificates/{id}",
            axum::routing::delete(crate::cloudflare::origin_certs_delete_h),
        );
    r = resource(r, "/api/proxy-hosts", Kind::ProxyHosts);
    r = resource(r, "/api/redirection-hosts", Kind::RedirectionHosts);
    r = resource(r, "/api/dead-hosts", Kind::DeadHosts);
    r = resource(r, "/api/streams", Kind::Streams);
    r = resource(r, "/api/certificates", Kind::Certificates);
    r = resource(r, "/api/access-lists", Kind::AccessLists);
    r.fallback(static_fallback)
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_middleware,
        ))
        .with_state(state)
}

/// Extensions whose payloads compress well and may have precompressed
/// `.br`/`.gz` siblings on disk (generated at image-build time, see
/// deploy/build-image.sh). Fonts (woff2/woff) are already compressed
/// and are deliberately excluded.
fn static_compressible(ext: Option<&str>) -> bool {
    matches!(ext, Some("js" | "css" | "html" | "svg" | "json" | "txt"))
}

/// Choose a precompressed variant for a static file from the request's
/// `Accept-Encoding`. Brotli wins over gzip; a coding listed with
/// `q=0` is refused, and a `*` entry covers codings not listed
/// explicitly. Returns the `Content-Encoding` value to send, or `None`
/// to serve the plain file.
fn pick_content_encoding(
    accept_encoding: Option<&str>,
    has_br: bool,
    has_gz: bool,
) -> Option<&'static str> {
    let value = accept_encoding?;
    // Parse "coding[;q=x]" entries once.
    let mut parsed: Vec<(String, f32)> = Vec::new();
    for part in value.split(',') {
        let mut it = part.split(';');
        let coding = it.next().unwrap_or("").trim().to_ascii_lowercase();
        if coding.is_empty() {
            continue;
        }
        let mut q = 1.0f32;
        for param in it {
            if let Some(v) = param.trim().strip_prefix("q=") {
                q = v.parse().unwrap_or(1.0);
            }
        }
        parsed.push((coding, q));
    }
    let acceptable = |name: &str| -> bool {
        let mut star = false;
        for (coding, q) in &parsed {
            if coding == name {
                return *q > 0.0;
            }
            if coding == "*" {
                star = *q > 0.0;
            }
        }
        star
    };
    if has_br && acceptable("br") {
        return Some("br");
    }
    if has_gz && acceptable("gzip") {
        return Some("gzip");
    }
    None
}

/// Cache policy for static responses. `index.html` — requested
/// directly, at `/`, or served as the SPA fallback — must always be
/// revalidated so a new deploy takes effect immediately; fingerprinted
/// bundles under `/assets/` (Vite) and `/_astro/` (Astro) are immutable
/// for a year; everything else (fonts, flags, logos) gets a week.
fn static_cache_control(request_path: &str, served_index: bool) -> &'static str {
    if served_index || request_path == "/boot.js" {
        // boot.js is unfingerprinted and must never go stale: it sets
        // theme/lang before first paint on every load.
        "no-cache"
    } else if request_path.starts_with("/assets/") || request_path.starts_with("/_astro/") {
        "public, max-age=31536000, immutable"
    } else {
        "public, max-age=604800"
    }
}

/// `<file>` + suffix (`.br`/`.gz`) as a sibling path.
fn static_variant_path(file: &std::path::Path, suffix: &str) -> std::path::PathBuf {
    let mut os = file.as_os_str().to_os_string();
    os.push(suffix);
    std::path::PathBuf::from(os)
}

/// Inline script injected into index.html when a secret panel path
/// is active: tells the SPA its URL prefix (client.ts PPM_BASE,
/// router basename). The secret charset is validated to
/// [a-z0-9-] (stealth::validate_secret_path), so interpolation is
/// injection-safe. Its CSP hash is added per-secret by
/// secret_path_middleware.
fn ppm_base_script(secret: &str) -> String {
    format!("window.__PPM_BASE__=\"/{secret}\";")
}

fn ppm_base_script_csp_hash(secret: &str) -> String {
    use base64::Engine;
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(ppm_base_script(secret).as_bytes());
    format!(
        "'sha256-{}'",
        base64::engine::general_purpose::STANDARD.encode(digest)
    )
}

/// Rewrite index.html for serving under /<secret>/: prefix every
/// absolute src/href (assets, font preloads, favicon) and inject
/// the __PPM_BASE__ script before </head> (ahead of the module
/// bundle). Only called when a secret path is active; with none,
/// index.html is served byte-identical to disk.
fn rewrite_index_for_secret(html: &str, secret: &str) -> String {
    let prefixed = html
        .replace("src=\"/", &format!("src=\"/{secret}/"))
        .replace("href=\"/", &format!("href=\"/{secret}/"));
    let inject = format!("<script>{}</script>", ppm_base_script(secret));
    match prefixed.find("</head>") {
        Some(at) => format!("{}{}{}", &prefixed[..at], inject, &prefixed[at..]),
        None => format!("{inject}{prefixed}"),
    }
}

/// Rewrite a stylesheet for serving under /<secret>/: @font-face
/// srcs are absolute url("/fonts/...") in the bundle; prefix them
/// (quoted and unquoted forms). The CSS URL itself already carries
/// the secret prefix, so the immutable cache entry is per-secret.
/// Rewrite a JS bundle for serving under /<secret>/: Vite's lazy
/// chunk preload table holds "assets/<chunk>.js" strings and the
/// preload helper prefixes "/" — rewriting to "<secret>/assets/..."
/// lands the preload under the secret (the dynamic import() itself
/// is relative and already resolves correctly). Without this the
/// preloads 404 outside the secret (console noise, wasted bytes).
fn rewrite_js_for_secret(js: &str, secret: &str) -> String {
    js.replace("\"assets/", &format!("\"{secret}/assets/"))
}

fn rewrite_css_for_secret(css: &str, secret: &str) -> String {
    css.replace("url(\"/", &format!("url(\"/{secret}/"))
        .replace("url('/", &format!("url('/{secret}/"))
        .replace("url(/", &format!("url(/{secret}/"))
}

/// Static panel UI (the built frontend in `PPM_WEB_DIR`, default
/// `/app/frontend`). Everything not under `/api/` is served from disk;
/// unknown paths fall back to `index.html` so SPA routes work. This was
/// missing entirely until the live deploy exposed it (panel root
/// returned 404 while /api/health was 200, 2026-12-11).
async fn static_fallback(uri: Uri, headers: HeaderMap) -> Response {
    let path = uri.path();
    if path.starts_with("/api/") {
        return err(StatusCode::NOT_FOUND, "not found").into_response();
    }
    let web_dir = std::env::var("PPM_WEB_DIR").unwrap_or_else(|_| "/app/frontend".to_string());
    let root = std::path::Path::new(&web_dir);
    let rel = path.trim_start_matches('/');
    let rel = if rel.is_empty() { "index.html" } else { rel };
    // Traversal defense in depth: reject dot segments and backslash
    // tricks textually, then canonicalize and require the resolved
    // file to stay under the web root (symlink escape included).
    let lower = rel.to_ascii_lowercase();
    if rel.split('/').any(|seg| seg == ".." || seg == ".")
        || rel.contains('\\')
        || rel.contains('\0')
        || lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
    {
        return err(StatusCode::NOT_FOUND, "not found").into_response();
    }
    let Ok(root_canon) = root.canonicalize() else {
        return err(StatusCode::NOT_FOUND, "not found").into_response();
    };
    let within_root = |p: &std::path::Path| {
        p.canonicalize()
            .map(|c| c.starts_with(&root_canon))
            .unwrap_or(false)
    };
    let file = root.join(rel);
    let target = if file.is_file() {
        if !within_root(&file) {
            return err(StatusCode::NOT_FOUND, "not found").into_response();
        }
        file
    } else {
        root.join("index.html")
    };
    let ext = target.extension().and_then(|e| e.to_str());
    let content_type = match ext {
        Some("html") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js") => "text/javascript; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg") | Some("jpeg") => "image/jpeg",
        Some("ico") => "image/x-icon",
        Some("woff2") => "font/woff2",
        Some("woff") => "font/woff",
        Some("json") | Some("map") => "application/json",
        _ => "application/octet-stream",
    };
    let compressible = static_compressible(ext);
    let served_index = target.file_name().and_then(|n| n.to_str()) == Some("index.html");
    // Secret panel path: index.html and stylesheets are rewritten
    // to carry the /<secret> prefix (see rewrite_*_for_secret), so
    // they must be read plain — a precompressed sibling holds the
    // unprefixed bytes. Everything else serves as before.
    let secret = crate::stealth::current_config().secret_path;
    let rewrite_secret = if secret.is_empty() {
        None
    } else if served_index {
        Some("index")
    } else if ext == Some("css") {
        Some("css")
    } else if ext == Some("js") {
        Some("js")
    } else {
        None
    };
    // Negotiate a precompressed sibling when one exists and the client
    // accepts it. The Content-Type stays the ORIGINAL file's; only the
    // transfer encoding changes.
    let mut served = target.clone();
    let mut content_encoding: Option<&'static str> = None;
    if compressible && rewrite_secret.is_none() {
        let accept = headers
            .get(header::ACCEPT_ENCODING)
            .and_then(|v| v.to_str().ok());
        let br = static_variant_path(&target, ".br");
        let gz = static_variant_path(&target, ".gz");
        if let Some(enc) = pick_content_encoding(accept, br.is_file(), gz.is_file()) {
            content_encoding = Some(enc);
            served = if enc == "br" { br } else { gz };
        }
    }
    // A precompressed sibling that resolves outside the web root
    // (symlink) is never served; fall back to the plain file.
    if served != target && !within_root(&served) {
        served = target.clone();
        content_encoding = None;
    }
    // A variant that vanishes between the existence check and the read
    // falls back to the plain file rather than failing the request.
    let (read, served_encoding) = match content_encoding {
        Some(enc) => match std::fs::read(&served) {
            Ok(bytes) => (Ok(bytes), Some(enc)),
            Err(_) => (std::fs::read(&target), None),
        },
        None => (std::fs::read(&target), None),
    };
    match read {
        Ok(bytes) => {
            let bytes = match rewrite_secret {
                Some(kind) => {
                    let text = String::from_utf8_lossy(&bytes);
                    let rewritten = if kind == "index" {
                        rewrite_index_for_secret(&text, &secret)
                    } else if kind == "css" {
                        rewrite_css_for_secret(&text, &secret)
                    } else {
                        rewrite_js_for_secret(&text, &secret)
                    };
                    rewritten.into_bytes()
                }
                None => bytes,
            };
            let mut resp_headers = HeaderMap::new();
            resp_headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
            resp_headers.insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static(static_cache_control(path, served_index)),
            );
            if compressible {
                resp_headers.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
            }
            if let Some(enc) = served_encoding {
                resp_headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static(enc));
            }
            (StatusCode::OK, resp_headers, bytes).into_response()
        }
        Err(_) => err(StatusCode::NOT_FOUND, "not found").into_response(),
    }
}

/// Secret panel path (Wave L, stealth.rs): when set, the SPA and
/// API exist only under /<secret>/... — direct :81 and the panel
/// domain (which proxies here) alike. The prefix is stripped
/// before routing; outside paths are a plain 404 that reveals
/// nothing (the panel-domain decoy redirect lives in the data
/// plane, proxy.rs). The bare prefix redirects to the slashed
/// form so relative asset/API resolution has a base.
///
/// This wraps the Router from OUTSIDE (serve()): axum matches
/// routes before Router::layer middleware runs, so a rewrite
/// inside the router would fall through to the static fallback
/// instead of re-routing (verified live, Wave L).
async fn secret_path_middleware(req: Request, next: Next) -> Response {
    let secret = crate::stealth::current_config().secret_path;
    if secret.is_empty() {
        return next.run(req).await;
    }
    let raw_path = req.uri().path().to_string();
    let https = req
        .headers()
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.eq_ignore_ascii_case("https"))
        .unwrap_or(false);
    match crate::stealth::strip_secret_prefix(&raw_path, &secret) {
        None => {
            let mut resp = err(StatusCode::NOT_FOUND, "not found").into_response();
            add_security_headers(&mut resp, raw_path.starts_with("/api/"), https);
            resp
        }
        Some(stripped) => {
            if raw_path == format!("/{secret}") {
                let query = req
                    .uri()
                    .query()
                    .map(|q| format!("?{q}"))
                    .unwrap_or_default();
                let mut resp = (
                    StatusCode::FOUND,
                    [(header::LOCATION, format!("/{secret}/{query}"))],
                )
                    .into_response();
                add_security_headers(&mut resp, false, https);
                return resp;
            }
            let mut req = req;
            let new_uri = match req.uri().query() {
                Some(q) => format!("{stripped}?{q}"),
                None => stripped,
            };
            if let Ok(uri) = new_uri.parse::<Uri>() {
                *req.uri_mut() = uri;
            }
            let mut resp = next.run(req).await;
            // The index.html served under the secret carries the
            // injected __PPM_BASE__ inline script; allow exactly it
            // via its per-secret hash.
            if let Some(csp) = resp
                .headers()
                .get(header::CONTENT_SECURITY_POLICY)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
            {
                let amended = csp.replacen(
                    "script-src 'self'",
                    &format!("script-src 'self' {}", ppm_base_script_csp_hash(&secret)),
                    1,
                );
                if let Ok(value) = HeaderValue::from_str(&amended) {
                    resp.headers_mut()
                        .insert(header::CONTENT_SECURITY_POLICY, value);
                }
            }
            resp
        }
    }
}

pub async fn serve(state: Arc<AppState>, addr: &str) -> Result<(), String> {
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| e.to_string())?;
    log::info!("admin api listening on {addr}");
    // Secret-path strip wraps the router (see above). The make
    // service inserts ConnectInfo (client address for the login
    // rate limiter) the way Router::into_make_service_with_connect_info
    // would, since that constructor is Router-only.
    let app = tower::ServiceBuilder::new()
        .layer(middleware::from_fn(secret_path_middleware))
        .service(router(state));
    let make_service = tower::service_fn(
        move |stream: axum::serve::IncomingStream<'_, tokio::net::TcpListener>| {
            let app = app.clone();
            let addr = *stream.remote_addr();
            async move {
                Ok::<_, std::convert::Infallible>(
                    tower::ServiceBuilder::new()
                        .layer(middleware::from_fn(
                            move |mut req: Request, next: Next| async move {
                                req.extensions_mut().insert(ConnectInfo(addr));
                                next.run(req).await
                            },
                        ))
                        .service(app),
                )
            }
        },
    );
    axum::serve(listener, make_service)
        .await
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_bucket_widths_match_chart_ranges() {
        assert_eq!(history_bucket_seconds(1), 0);
        assert_eq!(history_bucket_seconds(5), 0);
        assert_eq!(history_bucket_seconds(60), 60);
        assert_eq!(history_bucket_seconds(1440), 300);
        assert_eq!(history_bucket_seconds(10_080), 3600);
    }

    // ---------- static asset serving (perf: precompression + caching) ----------

    #[test]
    fn secret_path_index_and_css_rewrite() {
        let html = "<head><link rel=\"icon\" href=\"/favicon.ico\">\
            <link rel=\"preload\" href=\"/fonts/x.woff2\"></head>\
            <body><script type=\"module\" src=\"/assets/index-abc.js\"></script></body>";
        let out = rewrite_index_for_secret(html, "x7k2-panel");
        assert!(out.contains("href=\"/x7k2-panel/favicon.ico\""));
        assert!(out.contains("href=\"/x7k2-panel/fonts/x.woff2\""));
        assert!(out.contains("src=\"/x7k2-panel/assets/index-abc.js\""));
        assert!(out.contains("<script>window.__PPM_BASE__=\"/x7k2-panel\";</script></head>"));
        assert!(!out.contains("src=\"/assets/"));
        // CSP hash is over the exact injected script body.
        use base64::Engine;
        use sha2::{Digest, Sha256};
        let expect = format!(
            "'sha256-{}'",
            base64::engine::general_purpose::STANDARD
                .encode(Sha256::digest(b"window.__PPM_BASE__=\"/x7k2-panel\";"))
        );
        assert_eq!(ppm_base_script_csp_hash("x7k2-panel"), expect);
        let css = "@font-face{src:url(/fonts/a.woff2)}b{src:url(\"/fonts/b.woff2\")}";
        let out = rewrite_css_for_secret(css, "x7k2-panel");
        assert!(out.contains("url(/x7k2-panel/fonts/a.woff2)"));
        assert!(out.contains("url(\"/x7k2-panel/fonts/b.woff2\")"));
        let js = "m.f=[\"assets/Hosts-abc.js\",\"assets/table-def.js\"]";
        assert_eq!(
            rewrite_js_for_secret(js, "x7k2-panel"),
            "m.f=[\"x7k2-panel/assets/Hosts-abc.js\",\"x7k2-panel/assets/table-def.js\"]"
        );
    }

    #[test]
    fn static_cache_policy() {
        // Fingerprinted bundles: immutable for a year.
        assert_eq!(
            static_cache_control("/assets/index-CI56HU1o.js", false),
            "public, max-age=31536000, immutable"
        );
        assert_eq!(
            static_cache_control("/_astro/Panel.abc123.js", false),
            "public, max-age=31536000, immutable"
        );
        // index.html direct, at root, and as SPA fallback: revalidate.
        assert_eq!(static_cache_control("/index.html", true), "no-cache");
        assert_eq!(static_cache_control("/", true), "no-cache");
        assert_eq!(static_cache_control("/hosts/proxy", true), "no-cache");
        // Everything else static: one week.
        assert_eq!(
            static_cache_control("/fonts/iransans/IRANSans.woff2", false),
            "public, max-age=604800"
        );
        assert_eq!(
            static_cache_control("/logo.svg", false),
            "public, max-age=604800"
        );
        assert_eq!(
            static_cache_control("/flags/1x1/ir.svg", false),
            "public, max-age=604800"
        );
        assert_eq!(
            static_cache_control("/favicon.svg", false),
            "public, max-age=604800"
        );
        // Unfingerprinted boot script: always revalidate.
        assert_eq!(static_cache_control("/boot.js", false), "no-cache");
    }

    #[test]
    fn csp_scripts_same_origin_only_no_inline_hash() {
        // Boot code is external (/boot.js); no inline script exists in
        // the panel, so CSP grants no hash and no unsafe-inline.
        assert!(CONTENT_SECURITY_POLICY.contains("script-src 'self';"));
        assert!(!CONTENT_SECURITY_POLICY.contains("sha256-"));
        assert!(!CONTENT_SECURITY_POLICY.contains("script-src 'self' 'unsafe-inline'"));
    }

    #[test]
    fn static_encoding_negotiation() {
        // Brotli preferred when offered and present on disk.
        assert_eq!(
            pick_content_encoding(Some("gzip, deflate, br"), true, true),
            Some("br")
        );
        assert_eq!(
            pick_content_encoding(Some("gzip, deflate, br"), false, true),
            Some("gzip")
        );
        assert_eq!(
            pick_content_encoding(Some("gzip"), true, true),
            Some("gzip")
        );
        assert_eq!(pick_content_encoding(Some("br"), true, false), Some("br"));
        // q=0 refuses a coding; the next acceptable one wins.
        assert_eq!(
            pick_content_encoding(Some("br;q=0, gzip;q=0.5"), true, true),
            Some("gzip")
        );
        assert_eq!(pick_content_encoding(Some("gzip;q=0"), false, true), None);
        // Wildcard covers unlisted codings.
        assert_eq!(pick_content_encoding(Some("*"), true, true), Some("br"));
        assert_eq!(pick_content_encoding(Some("*;q=0"), true, true), None);
        // No header, identity only, or no variants on disk: plain file.
        assert_eq!(pick_content_encoding(None, true, true), None);
        assert_eq!(pick_content_encoding(Some("identity"), true, true), None);
        assert_eq!(pick_content_encoding(Some("br, gzip"), false, false), None);
    }

    #[test]
    fn static_compressible_types() {
        for ext in ["js", "css", "html", "svg", "json", "txt"] {
            assert!(static_compressible(Some(ext)), "{ext} should compress");
        }
        for ext in ["woff2", "woff", "png", "jpg", "jpeg", "ico", "map"] {
            assert!(!static_compressible(Some(ext)), "{ext} must not compress");
        }
        assert!(!static_compressible(None));
    }

    #[test]
    fn civil_days() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 1, 1), 10957);
        assert_eq!(
            iso_date_days("2027-03-09T00:00:00Z"),
            Some(days_from_civil(2027, 3, 9))
        );
        assert_eq!(iso_date_days("garbage"), None);
    }

    #[test]
    fn civil_roundtrip_and_iso() {
        for (y, m, d) in [(1970, 1, 1), (2000, 2, 29), (2027, 3, 9), (2038, 1, 19)] {
            assert_eq!(civil_from_days(days_from_civil(y, m, d)), (y, m, d));
        }
        assert_eq!(iso_from_unix(0), "1970-01-01T00:00:00Z");
        assert_eq!(
            iso_from_unix(days_from_civil(2027, 3, 9) * 86400 + 3661),
            "2027-03-09T01:01:01Z"
        );
    }

    #[test]
    fn asn1_print_parse() {
        let expected = days_from_civil(2027, 3, 9) * 86400;
        assert_eq!(
            asn1_print_to_unix("Mar  9 00:00:00 2027 GMT"),
            Some(expected)
        );
        assert_eq!(
            asn1_print_to_unix("Dec 25 23:59:59 2026 GMT"),
            Some(days_from_civil(2026, 12, 25) * 86400 + 86399)
        );
        assert_eq!(asn1_print_to_unix("garbage"), None);
    }

    #[test]
    fn inspect_rejects_garbage() {
        assert!(inspect_certificate("not a pem", None).is_err());
        assert!(inspect_certificate("", None).is_err());
    }

    // ---------- security track (SECURITY-REVIEW fixes) ----------

    fn test_state(tag: &str) -> (Arc<AppState>, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("ppm-api-test-{}-{}", tag, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = Arc::new(Store::open(&dir).unwrap());
        (
            Arc::new(AppState {
                store,
                jwt_secret: "test-secret-for-unit-tests-only".to_string(),
                login_limiter: LoginLimiter::new(),
                totp_limiter: TotpLimiter::new(),
                step_up: crate::stepup::StepUpState::new(),
            }),
            dir,
        )
    }

    fn make_user(st: &AppState, email: &str, roles: &[&str]) -> i64 {
        let hash = hash_password("password-9-chars").unwrap();
        let roles: Vec<String> = roles.iter().map(|s| s.to_string()).collect();
        st.store.create_user(email, "T", &hash, &roles).unwrap()
    }

    fn auth_of(st: &AppState, id: i64) -> AuthUser {
        let u = st.store.user_by_id(id).unwrap().unwrap();
        AuthUser {
            id: u.id,
            email: u.email,
            roles: u.roles,
        }
    }

    async fn extract(st: &Arc<AppState>, token: &str) -> Result<AuthUser, StatusCode> {
        let req = axum::http::Request::builder()
            .header(axum::http::header::AUTHORIZATION, format!("Bearer {token}"))
            .body(())
            .unwrap();
        let (mut parts, _) = req.into_parts();
        AuthUser::from_request_parts(&mut parts, st)
            .await
            .map_err(|(s, _)| s)
    }

    #[tokio::test]
    async fn one_click_ssl_pends_until_issuance_and_validates_email_first() {
        let (st, dir) = test_state("one-click-ssl");
        let admin_id = make_user(&st, "admin@x.com", &["admin"]);
        let admin = auth_of(&st, admin_id);
        let host_doc = json!({
            "id": 0, "domain_names": ["mail.example.com"],
            "forward_scheme": "http", "forward_host": "127.0.0.1",
            "forward_port": 8080, "certificate_id": null,
            "ssl_forced": true, "enabled": true
        });
        let host_id = st.store.insert(Kind::ProxyHosts, &host_doc, true).unwrap();
        st.store.patch_id(Kind::ProxyHosts, host_id).unwrap();

        // No valid ACME email: refused before anything is created,
        // queued or mutated (skip when the env provides one).
        if std::env::var("PPM_ACME_EMAIL").is_ok_and(|v| !v.trim().is_empty()) {
            st.store
                .settings_put(&json!({"acme_email": "ops@example.com"}))
                .unwrap();
        } else {
            let e = proxy_host_ssl_h(
                State(st.clone()),
                admin.clone(),
                Path(host_id),
                Some(Json(json!({"force_ssl": true}))),
            )
            .await
            .unwrap_err();
            assert_eq!(e.0, StatusCode::UNPROCESSABLE_ENTITY);
            assert_eq!(st.store.list(Kind::Certificates).unwrap().len(), 0);
            let host = st.store.get(Kind::ProxyHosts, host_id).unwrap().unwrap();
            assert_eq!(host["ssl_forced"], true, "host untouched on email failure");
            st.store
                .settings_put(&json!({"acme_email": "ops@example.com"}))
                .unwrap();
        }

        // With an email: issuance queues, but the certificate is
        // NOT attached and Force SSL is NOT enabled yet — HTTP
        // keeps serving until the ACME publish hook activates it.
        let out = proxy_host_ssl_h(
            State(st.clone()),
            admin.clone(),
            Path(host_id),
            Some(Json(json!({"force_ssl": true}))),
        )
        .await
        .unwrap();
        assert_eq!(out.0["status"], "queued");
        assert_eq!(out.0["certificate_created"], true);
        assert_eq!(out.0["attached"], false);
        assert_eq!(out.0["ssl_forced"], false);
        assert_eq!(out.0["pending_ssl_forced"], true);
        let cert_id = out.0["certificate_id"].as_i64().unwrap();
        let host = st.store.get(Kind::ProxyHosts, host_id).unwrap().unwrap();
        assert_eq!(host["certificate_id"], Value::Null);
        assert_eq!(host["ssl_forced"], false);
        assert_eq!(host["pending_certificate_id"], cert_id);
        assert_eq!(host["pending_ssl_forced"], true);
        assert!(st.store.acme_has_active(cert_id).unwrap());

        // Second click with force_ssl=false: same cert, no double
        // queue, pending intent updated, live host stays unforced.
        let out = proxy_host_ssl_h(
            State(st.clone()),
            admin.clone(),
            Path(host_id),
            Some(Json(json!({"force_ssl": false}))),
        )
        .await
        .unwrap();
        assert_eq!(out.0["certificate_id"], cert_id);
        assert_eq!(out.0["certificate_created"], false);
        assert_eq!(out.0["status"], "already-queued");
        assert_eq!(out.0["pending_ssl_forced"], false);
        assert_eq!(out.0["ssl_forced"], false);
        assert_eq!(st.store.list(Kind::Certificates).unwrap().len(), 1);

        // Wildcard hosts are refused (HTTP-01 cannot validate them).
        let wild_doc = json!({
            "id": 0, "domain_names": ["*.example.com"],
            "forward_scheme": "http", "forward_host": "127.0.0.1",
            "forward_port": 8080, "certificate_id": null, "enabled": true
        });
        let wild_id = st.store.insert(Kind::ProxyHosts, &wild_doc, true).unwrap();
        st.store.patch_id(Kind::ProxyHosts, wild_id).unwrap();
        let e = proxy_host_ssl_h(State(st.clone()), admin, Path(wild_id), None)
            .await
            .unwrap_err();
        assert_eq!(e.0, StatusCode::UNPROCESSABLE_ENTITY);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn one_click_ssl_valid_cert_attaches_without_queueing_renewal() {
        let (st, dir) = test_state("one-click-valid");
        let admin_id = make_user(&st, "admin@x.com", &["admin"]);
        let admin = auth_of(&st, admin_id);
        // A valid, far-from-expiry LE certificate on disk
        // (fixture A: a.example.com, 2026-2036).
        let cert_doc = json!({
            "id": 0, "domain_names": ["a.example.com"],
            "provider": "letsencrypt", "expires_at": "2036-12-08T06:52:42Z",
            "auto_renew": true, "enabled": true
        });
        let cert_id = st
            .store
            .insert(Kind::Certificates, &cert_doc, true)
            .unwrap();
        st.store.patch_id(Kind::Certificates, cert_id).unwrap();
        std::fs::create_dir_all(dir.join("certs")).unwrap();
        std::fs::write(
            dir.join(format!("certs/{cert_id}.crt")),
            crate::fixtures::CERT_A,
        )
        .unwrap();
        std::fs::write(
            dir.join(format!("certs/{cert_id}.key")),
            crate::fixtures::KEY_A,
        )
        .unwrap();
        let host_doc = json!({
            "id": 0, "domain_names": ["a.example.com"],
            "forward_scheme": "http", "forward_host": "127.0.0.1",
            "forward_port": 8080, "certificate_id": null,
            "ssl_forced": false, "enabled": true
        });
        let host_id = st.store.insert(Kind::ProxyHosts, &host_doc, true).unwrap();
        st.store.patch_id(Kind::ProxyHosts, host_id).unwrap();

        // No ACME email needed: nothing will be issued.
        let out = proxy_host_ssl_h(
            State(st.clone()),
            admin.clone(),
            Path(host_id),
            Some(Json(json!({"force_ssl": true}))),
        )
        .await
        .unwrap();
        assert_eq!(out.0["status"], "active");
        assert_eq!(out.0["attached"], true);
        assert_eq!(out.0["ssl_forced"], true);
        assert!(
            !st.store.acme_has_active(cert_id).unwrap(),
            "no renewal queued"
        );
        let host = st.store.get(Kind::ProxyHosts, host_id).unwrap().unwrap();
        assert_eq!(host["certificate_id"], cert_id);
        assert_eq!(host["ssl_forced"], true);

        // force_ssl=false really applies on the attached host.
        let out = proxy_host_ssl_h(
            State(st.clone()),
            admin,
            Path(host_id),
            Some(Json(json!({"force_ssl": false}))),
        )
        .await
        .unwrap();
        assert_eq!(out.0["status"], "active");
        assert_eq!(out.0["ssl_forced"], false);
        let host = st.store.get(Kind::ProxyHosts, host_id).unwrap().unwrap();
        assert_eq!(host["certificate_id"], cert_id);
        assert_eq!(host["ssl_forced"], false);
        assert!(!st.store.acme_has_active(cert_id).unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn setup_token_gate() {
        // Wave D: PPM_SETUP_TOKEN required until first admin exists.
        let (st, dir) = test_state("setup-token");
        std::env::set_var("PPM_SETUP_TOKEN", "tok-1234567890abcdef");
        let body = |token: Option<&str>| {
            let mut b = json!({"name":"A","email":"a@x.com","password":"password-10"});
            if let Some(t) = token {
                b["setup_token"] = json!(t);
            }
            Json(b)
        };
        // Status advertises the requirement before setup.
        let status = setup_status_h(State(st.clone())).await.unwrap();
        assert_eq!(status.0["setup"], false);
        assert_eq!(status.0["setup_token_required"], true);
        // Missing and wrong tokens are refused; no admin is created.
        let peer: SocketAddr = "198.51.100.9:5000".parse().unwrap();
        for bad_token in [None, Some("wrong-token-000000")] {
            let e = setup_h(
                State(st.clone()),
                ConnectInfo(peer),
                HeaderMap::new(),
                body(bad_token),
            )
            .await
            .unwrap_err();
            assert_eq!(e.0, StatusCode::FORBIDDEN);
            assert_eq!(e.1 .0["error"], "setup_token_required");
        }
        assert_eq!(st.store.user_count().unwrap(), 0);
        // Correct token creates the admin.
        let ok = setup_h(
            State(st.clone()),
            ConnectInfo(peer),
            HeaderMap::new(),
            body(Some("tok-1234567890abcdef")),
        )
        .await
        .unwrap();
        assert!(ok.0["token"].as_str().is_some());
        // After setup the token is dead: 409 with or without it, and
        // status no longer advertises a requirement.
        let e = setup_h(
            State(st.clone()),
            ConnectInfo(peer),
            HeaderMap::new(),
            body(Some("tok-1234567890abcdef")),
        )
        .await
        .unwrap_err();
        assert_eq!(e.0, StatusCode::CONFLICT);
        let status = setup_status_h(State(st.clone())).await.unwrap();
        assert_eq!(status.0["setup"], true);
        assert_eq!(status.0["setup_token_required"], false);
        std::env::remove_var("PPM_SETUP_TOKEN");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn acme_email_setting_validation() {
        let (st, dir) = test_state("acme-email");
        let admin_id = make_user(&st, "admin@x.com", &["admin"]);
        let admin = auth_of(&st, admin_id);
        // Invalid email rejected; valid stored trimmed; empty clears.
        let e = settings_put_h(
            State(st.clone()),
            admin.clone(),
            Json(json!({"acme_email": "not-an-email"})),
        )
        .await
        .unwrap_err();
        assert_eq!(e.0, StatusCode::BAD_REQUEST);
        let out = settings_put_h(
            State(st.clone()),
            admin.clone(),
            Json(json!({"acme_email": "  ops@x.com  "})),
        )
        .await
        .unwrap();
        assert_eq!(out.0["acme_email"], "ops@x.com");
        assert!(crate::acme::email_configured(&st.store));
        let out = settings_put_h(
            State(st.clone()),
            admin.clone(),
            Json(json!({"acme_email": ""})),
        )
        .await
        .unwrap();
        assert!(out.0.get("acme_email").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn non_admin_cannot_manage_users_or_settings_or_download() {
        // SECURITY-REVIEW #1/#2/#5.
        let (st, dir) = test_state("roles");
        let admin_id = make_user(&st, "admin@x.com", &["admin"]);
        let viewer_id = make_user(&st, "view@x.com", &["viewer"]);
        let admin = auth_of(&st, admin_id);
        let viewer = auth_of(&st, viewer_id);

        // Non-admin: every user-management handler refuses with 403.
        let r = user_create_h(
            State(st.clone()),
            viewer.clone(),
            Json(json!({"email":"n@x.com","name":"N","password":"password-9"})),
        )
        .await;
        assert_eq!(r.unwrap_err().0, StatusCode::FORBIDDEN);
        let r = users_list_h(State(st.clone()), viewer.clone()).await;
        assert_eq!(r.unwrap_err().0, StatusCode::FORBIDDEN);
        let r = user_delete_h(State(st.clone()), viewer.clone(), Path(viewer_id)).await;
        assert_eq!(r.unwrap_err().0, StatusCode::FORBIDDEN);
        let r = settings_put_h(State(st.clone()), viewer.clone(), Json(json!({"x": 1}))).await;
        assert_eq!(r.unwrap_err().0, StatusCode::FORBIDDEN);
        // Non-admin: private-key download refuses with 403 (gate runs
        // before any file access, so a nonexistent cert still yields 403).
        let r = cert_download_h(State(st.clone()), viewer.clone(), Path(1)).await;
        assert_eq!(r.unwrap_err().0, StatusCode::FORBIDDEN);

        // Admin passes the gates.
        assert!(users_list_h(State(st.clone()), admin.clone()).await.is_ok());
        assert!(
            settings_put_h(State(st.clone()), admin.clone(), Json(json!({"x": 1})),)
                .await
                .is_ok()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn security_checks_are_admin_only() {
        let (st, dir) = test_state("security-checks");
        let admin_id = make_user(&st, "admin@x.com", &["admin"]);
        let viewer_id = make_user(&st, "view@x.com", &["viewer"]);
        let admin = auth_of(&st, admin_id);
        let viewer = auth_of(&st, viewer_id);

        let denied = security_checks_h(State(st.clone()), viewer).await;
        assert_eq!(denied.unwrap_err().0, StatusCode::FORBIDDEN);

        let report = security_checks_h(State(st.clone()), admin).await.unwrap();
        assert!(report.0["summary"].is_object());
        assert_eq!(report.0["checks"].as_array().unwrap().len(), 30);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn settings_retention_keys_survive_put_and_are_clamped() {
        let (st, dir) = test_state("retention-settings");
        let admin_id = make_user(&st, "admin@x.com", &["admin"]);
        let admin = auth_of(&st, admin_id);

        // Set both retention keys (one absurd, clamped to 3650).
        let r = settings_put_h(
            State(st.clone()),
            admin.clone(),
            Json(json!({
                "request_log_retention_days": 14,
                "audit_log_retention_days": 999_999,
            })),
        )
        .await
        .unwrap();
        assert_eq!(r.0["request_log_retention_days"], json!(14));
        assert_eq!(r.0["audit_log_retention_days"], json!(3650));

        // A later PUT that does not mention them must not reset them.
        let r = settings_put_h(
            State(st.clone()),
            admin.clone(),
            Json(json!({"allow_private_upstreams": true})),
        )
        .await
        .unwrap();
        assert_eq!(r.0["request_log_retention_days"], json!(14));
        assert_eq!(r.0["audit_log_retention_days"], json!(3650));
        let stored = st.store.settings_get().unwrap();
        assert_eq!(stored["request_log_retention_days"], json!(14));
        assert_eq!(stored["audit_log_retention_days"], json!(3650));

        // Negative clamps to 0 (keep forever); explicit null removes
        // the key (back to the default); non-numeric is rejected.
        let r = settings_put_h(
            State(st.clone()),
            admin.clone(),
            Json(json!({"request_log_retention_days": -3})),
        )
        .await
        .unwrap();
        assert_eq!(r.0["request_log_retention_days"], json!(0));
        let r = settings_put_h(
            State(st.clone()),
            admin.clone(),
            Json(json!({"request_log_retention_days": null})),
        )
        .await
        .unwrap();
        assert!(r.0.get("request_log_retention_days").is_none());
        let r = settings_put_h(
            State(st.clone()),
            admin.clone(),
            Json(json!({"audit_log_retention_days": "soon"})),
        )
        .await;
        assert_eq!(r.unwrap_err().0, StatusCode::BAD_REQUEST);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn created_user_defaults_to_non_admin_and_roles_are_whitelisted() {
        // SECURITY-REVIEW #2.
        let (st, dir) = test_state("defaults");
        let admin_id = make_user(&st, "admin@x.com", &["admin"]);
        let admin = auth_of(&st, admin_id);

        // No roles field -> least privilege, never admin.
        let r = user_create_h(
            State(st.clone()),
            admin.clone(),
            Json(json!({"email":"a@x.com","name":"A","password":"password-9"})),
        )
        .await
        .unwrap();
        assert_eq!(r.0["roles"], json!(["user"]));

        // Unknown role -> 400.
        let r = user_create_h(
            State(st.clone()),
            admin.clone(),
            Json(
                json!({"email":"b@x.com","name":"B","password":"password-9","roles":["superuser"]}),
            ),
        )
        .await;
        assert_eq!(r.unwrap_err().0, StatusCode::BAD_REQUEST);

        // An admin may explicitly grant admin.
        let r = user_create_h(
            State(st.clone()),
            admin.clone(),
            Json(json!({"email":"c@x.com","name":"C","password":"password-9","roles":["admin"]})),
        )
        .await
        .unwrap();
        assert_eq!(r.0["roles"], json!(["admin"]));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn token_dies_when_user_disabled_or_deleted() {
        // SECURITY-REVIEW #3: the extractor re-checks the DB row.
        let (st, dir) = test_state("revocation");
        let uid = make_user(&st, "u@x.com", &["user"]);
        let token = issue_token(&st.jwt_secret, uid, "u@x.com", 0).unwrap();
        assert!(extract(&st, &token).await.is_ok());

        st.store.toggle_user(uid).unwrap(); // disable
        let r = extract(&st, &token).await;
        assert_eq!(r.unwrap_err(), StatusCode::UNAUTHORIZED);

        st.store.toggle_user(uid).unwrap(); // re-enable
        assert!(extract(&st, &token).await.is_ok());

        st.store.delete_user(uid).unwrap();
        let r = extract(&st, &token).await;
        assert_eq!(r.unwrap_err(), StatusCode::UNAUTHORIZED);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn access_list_hashes_never_leave_the_api() {
        // SECURITY-REVIEW #4 (+ #16 raw-hash rejection).
        let (st, dir) = test_state("masking");
        let uid = make_user(&st, "admin@x.com", &["admin"]);
        let admin = auth_of(&st, uid);
        let body = json!({
            "id": 0,
            "name": "office",
            "satisfy_any": false,
            "pass_auth": true,
            "clients": [{"address": "10.0.0.0/8", "directive": "allow"}],
            "auth_items": [{"username": "bob", "password": "bobs-password-9"}]
        });
        let created = create_h(
            State(st.clone()),
            admin.clone(),
            Kind::AccessLists,
            Json(body.clone()),
        )
        .await
        .unwrap();
        assert_eq!(created.0["auth_items"][0]["password"], json!(PASSWORD_MASK));
        let id = created.0["id"].as_i64().unwrap();

        // The stored document still carries the real bcrypt hash (the
        // data plane needs it); only API output is masked.
        let stored = st.store.get(Kind::AccessLists, id).unwrap().unwrap();
        let stored_pw = stored["auth_items"][0]["password"].as_str().unwrap();
        assert!(stored_pw.starts_with("$2"), "stored value must stay a hash");

        // List and get are masked too.
        let listed = list_h(State(st.clone()), admin.clone(), Kind::AccessLists)
            .await
            .unwrap();
        assert_eq!(
            listed.0[0]["auth_items"][0]["password"],
            json!(PASSWORD_MASK)
        );
        let got = get_h(
            State(st.clone()),
            admin.clone(),
            Kind::AccessLists,
            Path(id),
        )
        .await
        .unwrap();
        assert_eq!(got.0["auth_items"][0]["password"], json!(PASSWORD_MASK));

        // Update round-trip with the mask keeps the stored hash.
        let mut roundtrip = body.clone();
        roundtrip["auth_items"][0]["password"] = json!(PASSWORD_MASK);
        let updated = update_h(
            State(st.clone()),
            admin.clone(),
            Kind::AccessLists,
            Path(id),
            Json(roundtrip),
        )
        .await
        .unwrap();
        assert_eq!(updated.0["auth_items"][0]["password"], json!(PASSWORD_MASK));
        let stored2 = st.store.get(Kind::AccessLists, id).unwrap().unwrap();
        assert_eq!(stored2["auth_items"][0]["password"], json!(stored_pw));

        // A foreign raw hash is rejected (no policy bypass).
        let mut evil = body.clone();
        evil["auth_items"][0]["password"] =
            json!("$2b$12$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234");
        let r = update_h(
            State(st.clone()),
            admin.clone(),
            Kind::AccessLists,
            Path(id),
            Json(evil),
        )
        .await;
        assert!(r.is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn ssrf_guard_blocks_private_forward_targets_by_default() {
        // SECURITY-REVIEW #6 at validation time.
        let (st, dir) = test_state("ssrf");
        let uid = make_user(&st, "admin@x.com", &["admin"]);
        let admin = auth_of(&st, uid);
        let host_body = |fh: &str| {
            json!({
                "id": 0,
                "domain_names": ["app.example.com"],
                "forward_scheme": "http",
                "forward_host": fh,
                "forward_port": 8080,
                "certificate_id": null,
                "ssl_forced": false,
                "http2_support": false,
                "hsts_enabled": false,
                "block_exploits": false,
                "websocket_support": false,
                "access_list_id": null,
                "locations": [],
                "enabled": true
            })
        };
        for target in ["169.254.169.254", "127.0.0.1", "10.0.0.9", "localhost"] {
            let r = create_h(
                State(st.clone()),
                admin.clone(),
                Kind::ProxyHosts,
                Json(host_body(target)),
            )
            .await;
            assert!(r.is_err(), "target {target} must be refused by default");
        }
        // With the explicit opt-in the same target is accepted.
        st.store
            .settings_put(&json!({ "allow_private_upstreams": true }))
            .unwrap();
        let r = create_h(
            State(st.clone()),
            admin.clone(),
            Kind::ProxyHosts,
            Json(host_body("127.0.0.1")),
        )
        .await;
        assert!(r.is_ok(), "opt-in must allow local upstreams: {r:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn cert_upload_requires_matching_key_and_writes_key_0600() {
        // SECURITY-REVIEW #15 (key match) + #9 (key file mode).
        use crate::fixtures::{CERT_A, KEY_A, KEY_B};
        let (st, dir) = test_state("certmatch");
        let uid = make_user(&st, "admin@x.com", &["admin"]);
        let admin = auth_of(&st, uid);
        let body = |cert: &str, key: &str| {
            json!({
                "id": 0,
                "domain_names": ["a.example.com"],
                "provider": "custom",
                "cert_pem": cert,
                "key_pem": key,
                "expires_at": null,
                "auto_renew": false,
                "enabled": true
            })
        };
        // Mismatched pair (cert A + key B) is refused.
        let r = create_h(
            State(st.clone()),
            admin.clone(),
            Kind::Certificates,
            Json(body(CERT_A, KEY_B)),
        )
        .await;
        assert!(r.is_err(), "mismatched cert/key must be refused");
        // Matching pair is accepted; the key file lands with mode 600.
        let ok = create_h(
            State(st.clone()),
            admin.clone(),
            Kind::Certificates,
            Json(body(CERT_A, KEY_A)),
        )
        .await
        .unwrap();
        let id = ok.0["id"].as_i64().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join(format!("certs/{id}.key")))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "cert key mode was {mode:o}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn toggle_rejected_for_access_lists_and_certificates() {
        // F2 fix (live find, 2026-12-11): access lists and certificates
        // have no enabled state. The toggle endpoint must refuse with
        // 400 and the stored documents must not gain a bogus `enabled`
        // field; toggleable resources keep working.
        use crate::fixtures::{CERT_A, KEY_A};
        let (st, dir) = test_state("toggleguard");
        let uid = make_user(&st, "admin@x.com", &["admin"]);
        let admin = auth_of(&st, uid);

        // Access list.
        let created = create_h(
            State(st.clone()),
            admin.clone(),
            Kind::AccessLists,
            Json(json!({
                "id": 0, "name": "office", "satisfy_any": false,
                "pass_auth": false, "clients": [], "auth_items": []
            })),
        )
        .await
        .unwrap();
        let al_id = created.0["id"].as_i64().unwrap();
        let (status, body) = toggle_h(
            State(st.clone()),
            admin.clone(),
            Kind::AccessLists,
            Path(al_id),
        )
        .await
        .unwrap_err();
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body.0["error"], json!("this resource cannot be toggled"));
        let stored = st.store.get(Kind::AccessLists, al_id).unwrap().unwrap();
        assert!(
            stored.get("enabled").is_none(),
            "access list gained an enabled field: {stored}"
        );

        // Certificate.
        let created = create_h(
            State(st.clone()),
            admin.clone(),
            Kind::Certificates,
            Json(json!({
                "id": 0, "domain_names": ["a.example.com"], "provider": "custom",
                "cert_pem": CERT_A, "key_pem": KEY_A, "expires_at": null,
                "auto_renew": false
            })),
        )
        .await
        .unwrap();
        let cert_id = created.0["id"].as_i64().unwrap();
        let (status, _) = toggle_h(
            State(st.clone()),
            admin.clone(),
            Kind::Certificates,
            Path(cert_id),
        )
        .await
        .unwrap_err();
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let stored = st.store.get(Kind::Certificates, cert_id).unwrap().unwrap();
        assert!(
            stored.get("enabled").is_none(),
            "certificate gained an enabled field: {stored}"
        );

        // Proxy host toggle still flips (doc inserted directly: the
        // toggle operates on stored documents).
        let doc = json!({
            "id": 0, "domain_names": ["h.example.com"],
            "forward_scheme": "http", "forward_host": "example.com",
            "forward_port": 8080, "certificate_id": null,
            "access_list_id": null, "enabled": true
        });
        let ph_id = st.store.insert(Kind::ProxyHosts, &doc, true).unwrap();
        st.store.patch_id(Kind::ProxyHosts, ph_id).unwrap();
        let r = toggle_h(
            State(st.clone()),
            admin.clone(),
            Kind::ProxyHosts,
            Path(ph_id),
        )
        .await
        .unwrap();
        assert_eq!(r.0["enabled"], json!(false));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn custom_cert_expires_at_populated_at_create_and_update() {
        // F2 fix: a custom upload's expires_at is the leaf's NotAfter,
        // populated at create time (fixture A: 2036-12-08T06:52:42Z) —
        // not null until a later validate. Same on update with a new PEM.
        use crate::fixtures::{CERT_A, KEY_A};
        let (st, dir) = test_state("certexpiry");
        let uid = make_user(&st, "admin@x.com", &["admin"]);
        let admin = auth_of(&st, uid);

        let created = create_h(
            State(st.clone()),
            admin.clone(),
            Kind::Certificates,
            Json(json!({
                "id": 0, "domain_names": ["a.example.com"], "provider": "custom",
                "cert_pem": CERT_A, "key_pem": KEY_A, "expires_at": null,
                "auto_renew": false
            })),
        )
        .await
        .unwrap();
        assert_eq!(created.0["expires_at"], json!("2036-12-08T06:52:42Z"));
        let cert_id = created.0["id"].as_i64().unwrap();
        let stored = st.store.get(Kind::Certificates, cert_id).unwrap().unwrap();
        assert_eq!(stored["expires_at"], json!("2036-12-08T06:52:42Z"));

        // A letsencrypt record queues issuance at create: without a
        // valid ACME email it is refused before anything is stored
        // (skip the refusal half when the env provides the email).
        if !std::env::var("PPM_ACME_EMAIL").is_ok_and(|v| !v.trim().is_empty()) {
            let refused = create_h(
                State(st.clone()),
                admin.clone(),
                Kind::Certificates,
                Json(json!({
                    "id": 0, "domain_names": ["b.example.com"],
                    "provider": "letsencrypt", "expires_at": null,
                    "auto_renew": true
                })),
            )
            .await;
            assert_eq!(refused.unwrap_err().0, StatusCode::UNPROCESSABLE_ENTITY);
            assert_eq!(st.store.list(Kind::Certificates).unwrap().len(), 1);
        }
        st.store
            .settings_put(&json!({"acme_email": "ops@example.com"}))
            .unwrap();

        // Update path: a letsencrypt record (expires_at null) switched
        // to a custom upload gains the expiry from the new PEM.
        let le = create_h(
            State(st.clone()),
            admin.clone(),
            Kind::Certificates,
            Json(json!({
                "id": 0, "domain_names": ["b.example.com"],
                "provider": "letsencrypt", "expires_at": null,
                "auto_renew": true
            })),
        )
        .await
        .unwrap();
        let le_id = le.0["id"].as_i64().unwrap();
        assert_eq!(le.0["expires_at"], Value::Null);
        let updated = update_h(
            State(st.clone()),
            admin.clone(),
            Kind::Certificates,
            Path(le_id),
            Json(json!({
                "id": le_id, "domain_names": ["b.example.com"],
                "provider": "custom", "cert_pem": CERT_A, "key_pem": KEY_A,
                "expires_at": null, "auto_renew": false
            })),
        )
        .await
        .unwrap();
        assert_eq!(updated.0["expires_at"], json!("2036-12-08T06:52:42Z"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn login_limiter_locks_after_nine_failures() {
        // SECURITY-REVIEW #8.
        let lim = LoginLimiter::new();
        let key = "1.2.3.4|u@x.com";
        let t0 = 1_000_000;
        for i in 0..8 {
            lim.record_failure(key, t0 + i);
            assert!(!lim.is_locked(key, t0 + i));
        }
        lim.record_failure(key, t0 + 9);
        assert!(lim.is_locked(key, t0 + 9));
        // Lock lasts 9 minutes.
        assert!(lim.is_locked(key, t0 + 9 + 539));
        assert!(!lim.is_locked(key, t0 + 9 + 541));
        // Success clears the slate.
        lim.record_failure(key, t0);
        lim.record_success(key);
        assert!(!lim.is_locked(key, t0));
        // A fresh window resets the counter.
        for i in 0..8 {
            lim.record_failure(key, t0 + 10_000 + i);
        }
        assert!(!lim.is_locked(key, t0 + 10_010));
    }

    // ---------- profile + 2FA track ----------

    fn current_totp(secret_b32: &str) -> String {
        let bytes = totp::decode_secret(secret_b32).unwrap();
        format!("{:06}", totp::totp(&bytes, now_unix(), 6))
    }

    /// Code for the next time step (accepted via the +1 window);
    /// needed when the current counter was already consumed (S5).
    fn next_totp(secret_b32: &str) -> String {
        let bytes = totp::decode_secret(secret_b32).unwrap();
        format!("{:06}", totp::totp(&bytes, now_unix() + 30, 6))
    }

    #[tokio::test]
    async fn profile_update_and_password_change() {
        let (st, dir) = test_state("profile");
        let id = make_user(&st, "self@x.com", &["user"]);
        let auth = auth_of(&st, id);

        // Happy path: rename + new email.
        let r = profile_update_h(
            State(st.clone()),
            auth.clone(),
            Json(json!({"name": "New Name", "email": "new@x.com"})),
        )
        .await
        .unwrap();
        assert_eq!(r.0["name"], json!("New Name"));
        assert_eq!(r.0["email"], json!("new@x.com"));
        assert_eq!(r.0["totp_enabled"], json!(false));
        assert!(r.0["created_at"].as_i64().unwrap() > 0);

        // Email owned by someone else -> 409.
        let other = make_user(&st, "taken@x.com", &["user"]);
        let _ = other;
        let e = profile_update_h(
            State(st.clone()),
            auth_of(&st, id),
            Json(json!({"name": "N", "email": "taken@x.com"})),
        )
        .await
        .unwrap_err();
        assert_eq!(e.0, StatusCode::CONFLICT);

        // Empty name -> 400.
        assert!(profile_update_h(
            State(st.clone()),
            auth_of(&st, id),
            Json(json!({"name": "  ", "email": "new@x.com"})),
        )
        .await
        .is_err());

        // Password change: wrong current -> the distinct 400 text.
        let e = password_change_h(
            State(st.clone()),
            auth.clone(),
            Json(json!({"current_password": "nope-nope", "new_password": "brand-new-9"})),
        )
        .await
        .unwrap_err();
        assert_eq!(e.0, StatusCode::BAD_REQUEST);
        assert_eq!(e.1 .0["error"], json!("current_password_incorrect"));

        // Right current, too-short new -> 400.
        assert!(password_change_h(
            State(st.clone()),
            auth.clone(),
            Json(json!({"current_password": "password-9-chars", "new_password": "short"})),
        )
        .await
        .is_err());

        // Right current + valid new -> ok, and the hash actually changed.
        assert!(password_change_h(
            State(st.clone()),
            auth.clone(),
            Json(json!({"current_password": "password-9-chars", "new_password": "brand-new-9"})),
        )
        .await
        .is_ok());
        let row = st.store.user_by_id(id).unwrap().unwrap();
        assert!(verify_password("brand-new-9", &row.password_hash));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn twofa_full_flow() {
        let (st, dir) = test_state("twofa");
        let id = make_user(&st, "otp@x.com", &["admin"]);
        let auth = auth_of(&st, id);
        let addr: SocketAddr = "127.0.0.1:5000".parse().unwrap();

        // Setup: secret is pending, login still issues a session token.
        let r = twofa_setup_h(State(st.clone()), auth.clone())
            .await
            .unwrap();
        let secret = r.0["secret"].as_str().unwrap().to_string();
        assert_eq!(secret.len(), 32);
        assert!(r.0["otpauth_url"]
            .as_str()
            .unwrap()
            .starts_with("otpauth://totp/"));
        assert!(r.0["qr_svg"].as_str().unwrap().contains("<svg"));
        let login = login_h(
            State(st.clone()),
            ConnectInfo(addr),
            HeaderMap::new(),
            Json(json!({"email": "otp@x.com", "password": "password-9-chars"})),
        )
        .await
        .unwrap();
        assert!(
            login.0.get("token").is_some(),
            "pending secret must not gate login"
        );

        // Wrong code cannot enable.
        assert!(twofa_enable_h(
            State(st.clone()),
            auth.clone(),
            Json(json!({"code": "000000", "current_password": "password-9-chars"})),
        )
        .await
        .is_err());
        // Correct code without the current password cannot enable:
        // a stolen session must not enroll its own authenticator.
        let e = twofa_enable_h(
            State(st.clone()),
            auth.clone(),
            Json(json!({"code": current_totp(&secret)})),
        )
        .await
        .unwrap_err();
        assert_eq!(e.1 .0["error"], json!("current_password_incorrect"));

        // Enable with the live code -> 8 recovery codes, exactly once.
        let r = twofa_enable_h(
            State(st.clone()),
            auth.clone(),
            Json(json!({"code": current_totp(&secret), "current_password": "password-9-chars"})),
        )
        .await
        .unwrap();
        let codes: Vec<String> = serde_json::from_value(r.0["recovery_codes"].clone()).unwrap();
        assert_eq!(codes.len(), 8);
        // Second enable / second setup -> 409.
        let e = twofa_setup_h(State(st.clone()), auth.clone())
            .await
            .unwrap_err();
        assert_eq!(e.0, StatusCode::CONFLICT);

        // Login now returns a challenge, never a session token.
        let login = login_h(
            State(st.clone()),
            ConnectInfo(addr),
            HeaderMap::new(),
            Json(json!({"email": "otp@x.com", "password": "password-9-chars"})),
        )
        .await
        .unwrap();
        assert_eq!(login.0["requires_2fa"], json!(true));
        assert!(login.0.get("token").is_none());
        let challenge = login.0["challenge"].as_str().unwrap().to_string();

        // A session token is not a challenge and vice versa.
        let session = issue_token(&st.jwt_secret, id, "otp@x.com", 0).unwrap();
        assert!(login_2fa_h(
            State(st.clone()),
            Json(json!({"challenge": session, "code": current_totp(&secret)})),
        )
        .await
        .is_err());

        // Bad TOTP -> 401 invalid_code.
        let e = login_2fa_h(
            State(st.clone()),
            Json(json!({"challenge": challenge, "code": "000000"})),
        )
        .await
        .unwrap_err();
        assert_eq!(e.0, StatusCode::UNAUTHORIZED);
        assert_eq!(e.1 .0["error"], json!("invalid_code"));

        // Recovery code completes the login — and is single-use.
        let r = login_2fa_h(
            State(st.clone()),
            Json(json!({"challenge": challenge, "code": codes[0]})),
        )
        .await
        .unwrap();
        assert!(r.0.get("token").is_some());
        // Same challenge + same recovery code again: challenge is
        // consumed (and the code is spent) — rejected either way.
        let e = login_2fa_h(
            State(st.clone()),
            Json(json!({"challenge": challenge, "code": codes[0]})),
        )
        .await
        .unwrap_err();
        assert_eq!(e.1 .0["error"], json!("invalid_challenge"));

        // The consumed challenge cannot be replayed, even with a
        // valid TOTP code (audit S5).
        let e = login_2fa_h(
            State(st.clone()),
            Json(json!({"challenge": challenge, "code": current_totp(&secret)})),
        )
        .await
        .unwrap_err();
        assert_eq!(e.1 .0["error"], json!("invalid_challenge"));

        // TOTP completes the login on a fresh challenge.
        let login = login_h(
            State(st.clone()),
            ConnectInfo(addr),
            HeaderMap::new(),
            Json(json!({"email": "otp@x.com", "password": "password-9-chars"})),
        )
        .await
        .unwrap();
        let challenge = login.0["challenge"].as_str().unwrap().to_string();
        let r = login_2fa_h(
            State(st.clone()),
            Json(json!({"challenge": challenge, "code": current_totp(&secret)})),
        )
        .await
        .unwrap();
        assert!(r.0.get("token").is_some());
        assert_eq!(r.0["user"]["totp_enabled"], json!(true));

        // Regenerate requires TOTP (a recovery code is refused) and
        // invalidates the old set.
        assert!(twofa_recovery_regenerate_h(
            State(st.clone()),
            auth.clone(),
            Json(json!({"code": codes[1]})),
        )
        .await
        .is_err());
        let r = twofa_recovery_regenerate_h(
            State(st.clone()),
            auth.clone(),
            Json(json!({"code": next_totp(&secret)})),
        )
        .await
        .unwrap();
        let new_codes: Vec<String> = serde_json::from_value(r.0["recovery_codes"].clone()).unwrap();
        assert_eq!(new_codes.len(), 8);
        assert_ne!(new_codes, codes);

        // Disable demands proof: bad code fails, TOTP succeeds.
        assert!(twofa_disable_h(
            State(st.clone()),
            auth.clone(),
            Json(json!({"code": "000000"})),
        )
        .await
        .is_err());
        // Disable with a fresh recovery code (TOTP counters for this
        // window are spent — replay protection, audit S5).
        assert!(twofa_disable_h(
            State(st.clone()),
            auth.clone(),
            Json(json!({"code": new_codes[0]})),
        )
        .await
        .is_ok());
        let row = st.store.user_by_id(id).unwrap().unwrap();
        assert!(!row.totp_enabled);
        assert!(row.totp_secret.is_none());
        assert_eq!(row.recovery_code_hashes().len(), 0);

        // Login is back to a direct session token.
        let login = login_h(
            State(st.clone()),
            ConnectInfo(addr),
            HeaderMap::new(),
            Json(json!({"email": "otp@x.com", "password": "password-9-chars"})),
        )
        .await
        .unwrap();
        assert!(login.0.get("token").is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn viewer_and_user_are_read_only_for_resources_and_logs() {
        // Audit S1/S9: viewer/user cannot mutate resources or read
        // logs/audit/system; reads of resources + dashboard stay open.
        let (st, dir) = test_state("readonly");
        let _admin_id = make_user(&st, "admin@x.com", &["admin"]);
        let viewer_id = make_user(&st, "view@x.com", &["viewer"]);
        let user_id = make_user(&st, "user@x.com", &["user"]);
        for id in [viewer_id, user_id] {
            let a = auth_of(&st, id);
            let body = json!({"domain_names": ["x.example.com"]});
            let r = create_h(
                State(st.clone()),
                a.clone(),
                Kind::DeadHosts,
                Json(body.clone()),
            )
            .await;
            assert_eq!(r.unwrap_err().0, StatusCode::FORBIDDEN);
            let r = update_h(
                State(st.clone()),
                a.clone(),
                Kind::DeadHosts,
                Path(1),
                Json(body),
            )
            .await;
            assert_eq!(r.unwrap_err().0, StatusCode::FORBIDDEN);
            let r = delete_h(State(st.clone()), a.clone(), Kind::DeadHosts, Path(1)).await;
            assert_eq!(r.unwrap_err().0, StatusCode::FORBIDDEN);
            let r = toggle_h(State(st.clone()), a.clone(), Kind::ProxyHosts, Path(1)).await;
            assert_eq!(r.unwrap_err().0, StatusCode::FORBIDDEN);
            let r = cert_validate_h(State(st.clone()), a.clone(), Path(1)).await;
            assert_eq!(r.unwrap_err().0, StatusCode::FORBIDDEN);
            let r = cert_renew_h(State(st.clone()), a.clone(), Path(1)).await;
            assert_eq!(r.unwrap_err().0, StatusCode::FORBIDDEN);
            let r = cert_acme_h(State(st.clone()), a.clone(), Path(1)).await;
            assert_eq!(r.unwrap_err().0, StatusCode::FORBIDDEN);
            let r = cert_test_http_h(State(st.clone()), a.clone(), Path(1)).await;
            assert_eq!(r.unwrap_err().0, StatusCode::FORBIDDEN);
            let r = audit_h(State(st.clone()), a.clone(), Query(HashMap::new())).await;
            assert_eq!(r.unwrap_err().0, StatusCode::FORBIDDEN);
            let r = request_logs_h(State(st.clone()), a.clone(), Query(HashMap::new())).await;
            assert_eq!(r.unwrap_err().0, StatusCode::FORBIDDEN);
            let r = logs_h(State(st.clone()), a.clone(), Query(HashMap::new())).await;
            assert_eq!(r.unwrap_err().0, StatusCode::FORBIDDEN);
            let r = system_h(State(st.clone()), a.clone()).await;
            assert_eq!(r.unwrap_err().0, StatusCode::FORBIDDEN);
            // Reads still work.
            assert!(list_h(State(st.clone()), a.clone(), Kind::ProxyHosts)
                .await
                .is_ok());
            assert!(dashboard_h(State(st.clone()), a).await.is_ok());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn settings_partial_put_merges_and_null_deletes() {
        // Audit D1.
        let (st, dir) = test_state("settings-merge");
        let admin_id = make_user(&st, "admin@x.com", &["admin"]);
        let admin = auth_of(&st, admin_id);
        settings_put_h(
            State(st.clone()),
            admin.clone(),
            Json(json!({"allow_private_upstreams": true, "session_timeout_hours": 9})),
        )
        .await
        .unwrap();
        let out = settings_put_h(
            State(st.clone()),
            admin.clone(),
            Json(json!({"session_timeout_hours": 3})),
        )
        .await
        .unwrap();
        assert_eq!(
            out.0["allow_private_upstreams"],
            json!(true),
            "partial PUT must not delete other keys"
        );
        assert_eq!(out.0["session_timeout_hours"], json!(3));
        let out = settings_put_h(
            State(st.clone()),
            admin.clone(),
            Json(json!({"allow_private_upstreams": null})),
        )
        .await
        .unwrap();
        assert!(
            out.0.get("allow_private_upstreams").is_none(),
            "explicit null deletes"
        );
        assert_eq!(out.0["session_timeout_hours"], json!(3));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn last_admin_and_email_normalization_and_revocation() {
        let (st, dir) = test_state("last-admin");
        let admin_id = make_user(&st, "Admin@X.com", &["admin"]);
        // Stored normalized; lookup case-insensitive.
        assert!(st.store.user_by_email("ADMIN@x.COM").unwrap().is_some());
        assert_eq!(
            st.store.user_by_id(admin_id).unwrap().unwrap().email,
            "admin@x.com"
        );
        let admin = auth_of(&st, admin_id);
        // Demote last admin -> 409. Disable last admin -> 409.
        let r = user_update_h(
            State(st.clone()),
            admin.clone(),
            Path(admin_id),
            Json(json!({"name": "A", "roles": ["user"]})),
        )
        .await;
        assert_eq!(r.unwrap_err().0, StatusCode::CONFLICT);
        let r = user_toggle_h(State(st.clone()), admin.clone(), Path(admin_id)).await;
        assert_eq!(r.unwrap_err().0, StatusCode::CONFLICT);
        // Second admin: demotion works and revokes the target's sessions.
        let admin2 = make_user(&st, "admin2@x.com", &["admin"]);
        let token = issue_token(
            &st.jwt_secret,
            admin2,
            "admin2@x.com",
            crate::stepup::session_version(&st.store, admin2),
        )
        .unwrap();
        assert!(extract(&st, &token).await.is_ok());
        user_update_h(
            State(st.clone()),
            admin.clone(),
            Path(admin2),
            Json(json!({"name": "B", "roles": ["viewer"]})),
        )
        .await
        .unwrap();
        assert_eq!(
            extract(&st, &token).await.unwrap_err(),
            StatusCode::UNAUTHORIZED
        );
        // Toggle disable+enable does not revive old tokens.
        let user_id = make_user(&st, "u@x.com", &["user"]);
        let token = issue_token(
            &st.jwt_secret,
            user_id,
            "u@x.com",
            crate::stepup::session_version(&st.store, user_id),
        )
        .unwrap();
        user_toggle_h(State(st.clone()), admin.clone(), Path(user_id))
            .await
            .unwrap();
        user_toggle_h(State(st.clone()), admin.clone(), Path(user_id))
            .await
            .unwrap();
        assert_eq!(
            extract(&st, &token).await.unwrap_err(),
            StatusCode::UNAUTHORIZED
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn account_budget_and_totp_replay_and_challenge_consumption() {
        // S4: distributed failures soft-lock the account; exempt IPs bypass.
        let lim = LoginLimiter::new();
        let t0 = 3_000_000;
        for i in 0..29 {
            lim.record_account_failure("a@x.com", t0 + i);
            assert!(!lim.is_account_locked("a@x.com", false, t0 + i));
        }
        lim.record_account_failure("a@x.com", t0 + 30);
        assert!(lim.is_account_locked("a@x.com", false, t0 + 30));
        assert!(
            !lim.is_account_locked("a@x.com", true, t0 + 30),
            "whitelisted IP never soft-locked"
        );
        assert!(!lim.is_account_locked("a@x.com", false, t0 + 30 + 15 * 60 + 1));
        assert_eq!(account_failure_delay(15), Duration::from_millis(0));
        assert_eq!(account_failure_delay(17), Duration::from_millis(1000));
        // S5: TOTP counter replay + challenge single-use.
        let tl = TotpLimiter::new();
        assert!(tl.check_and_record_totp_counter(7, 100));
        assert!(
            !tl.check_and_record_totp_counter(7, 100),
            "same code replay"
        );
        assert!(
            !tl.check_and_record_totp_counter(7, 99),
            "older window replay"
        );
        assert!(tl.check_and_record_totp_counter(7, 101));
        assert!(tl.consume_challenge("jti-1", t0 + 300, t0));
        assert!(
            !tl.consume_challenge("jti-1", t0 + 300, t0),
            "challenge replay"
        );
        // S8 generic verify budget.
        for _ in 0..5 {
            tl.record_failure_key("pw|7", t0);
        }
        assert!(tl.is_locked_key("pw|7", t0));
        tl.record_success_key("pw|7");
        assert!(!tl.is_locked_key("pw|7", t0));
    }

    #[tokio::test]
    async fn streams_udp_accepted_tls_and_bad_protocol_rejected() {
        let (st, dir) = test_state("streams-d2");
        let admin_id = make_user(&st, "admin@x.com", &["admin"]);
        let admin = auth_of(&st, admin_id);
        // Phase 3: UDP streams are real and accepted (case-folded).
        let r = create_h(
            State(st.clone()),
            admin.clone(),
            Kind::Streams,
            Json(json!({"incoming_port": 9001, "protocol": "UDP", "forward_host": "8.8.8.8", "forward_port": 53})),
        )
        .await;
        assert!(r.is_ok(), "udp stream must be accepted: {:?}", r.err());
        for body in [
            json!({"incoming_port": 9002, "protocol": "tcp", "ssl_enabled": true, "forward_host": "example.com", "forward_port": 443}),
            json!({"incoming_port": 9003, "protocol": "sctp", "forward_host": "example.com", "forward_port": 53}),
        ] {
            let r = create_h(State(st.clone()), admin.clone(), Kind::Streams, Json(body)).await;
            assert_eq!(r.unwrap_err().0, StatusCode::BAD_REQUEST);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn login_ip_ban_across_accounts_and_exemptions() {
        let lim = LoginLimiter::new();
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        let t0 = 2_000_000;
        for i in 0..26 {
            lim.record_ip_failure(ip, false, t0 + i);
            assert!(!lim.is_ip_banned(ip, false, t0 + i));
        }
        lim.record_ip_failure(ip, false, t0 + 27);
        assert!(lim.is_ip_banned(ip, false, t0 + 27));
        assert!(lim.is_ip_banned(ip, false, t0 + 27 + 27 * 60 - 1));
        assert!(!lim.is_ip_banned(ip, false, t0 + 27 + 27 * 60 + 1));
        // Exempt IPs are never counted or banned.
        let owner: IpAddr = "203.0.113.7".parse().unwrap();
        for i in 0..40 {
            lim.record_ip_failure(owner, true, t0 + i);
        }
        assert!(!lim.is_ip_banned(owner, true, t0 + 40));
        // Progressive delay: 100ms per failure, capped at 2s.
        assert_eq!(login_failure_delay(1), Duration::from_millis(100));
        assert_eq!(login_failure_delay(9), Duration::from_millis(900));
        assert_eq!(login_failure_delay(99), Duration::from_millis(2_000));
    }

    #[test]
    fn client_ip_trusts_forwarded_for_only_from_loopback() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.7"));
        let loopback: SocketAddr = "127.0.0.1:5000".parse().unwrap();
        let direct: SocketAddr = "198.51.100.4:5000".parse().unwrap();
        assert_eq!(
            client_ip(loopback, &headers).to_string(),
            "203.0.113.7",
            "panel-domain proxy hop: real peer from XFF"
        );
        assert_eq!(
            client_ip(direct, &headers).to_string(),
            "198.51.100.4",
            "direct access cannot spoof XFF"
        );
        // Multi-hop: the leftmost entry is client-claimed and ignored;
        // the rightmost non-loopback entry (appended by our proxy) is
        // the real peer. Loopback hops on the right are skipped.
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("1.2.3.4, 203.0.113.7, 127.0.0.1"),
        );
        assert_eq!(client_ip(loopback, &headers).to_string(), "203.0.113.7");
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("203.0.113.7, garbage"),
        );
        assert_eq!(
            client_ip(loopback, &headers).to_string(),
            "127.0.0.1",
            "unparseable rightmost hop fails closed to the peer"
        );
    }

    #[test]
    fn origin_check_and_error_sanitization_and_headers() {
        let req = |method: Method, origin: Option<&str>| {
            let mut b = axum::http::Request::builder()
                .method(method)
                .uri("/api/settings")
                .header(header::HOST, "ppm.example.com");
            if let Some(o) = origin {
                b = b.header(header::ORIGIN, o);
            }
            b.body(Body::empty()).unwrap()
        };
        assert!(origin_allowed(&req(Method::PUT, None)), "CLI: no Origin");
        assert!(origin_allowed(&req(
            Method::PUT,
            Some("https://ppm.example.com")
        )));
        assert!(!origin_allowed(&req(
            Method::PUT,
            Some("https://evil.example.com")
        )));
        assert!(!origin_allowed(&req(Method::PUT, Some("null"))));
        assert!(origin_allowed(&req(
            Method::GET,
            Some("https://evil.example.com")
        )));

        assert!(error_leaks_internal("database is locked"));
        assert!(error_leaks_internal(
            "UNIQUE constraint failed: users.email"
        ));
        assert!(error_leaks_internal(
            "open /data/database.sqlite: os error 13"
        ));
        assert!(!error_leaks_internal("email already in use"));
        assert!(!error_leaks_internal("step_up_required"));

        let mut resp = err(StatusCode::FORBIDDEN, "step_up_required").into_response();
        add_security_headers(&mut resp, true, true);
        let h = resp.headers();
        assert_eq!(h[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(h[header::X_FRAME_OPTIONS], "DENY");
        assert_eq!(h[header::REFERRER_POLICY], "no-referrer");
        assert!(h[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap()
            .contains("frame-ancestors 'none'"));
        assert!(h.contains_key(header::STRICT_TRANSPORT_SECURITY));
        assert_eq!(h[header::CACHE_CONTROL], "no-store");
        assert!(!h.contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN));
    }

    async fn gate_status(
        st: &Arc<AppState>,
        method: Method,
        path: &str,
        token: &str,
        body: Body,
    ) -> Result<(), StatusCode> {
        let req = axum::http::Request::builder()
            .method(method)
            .uri(path)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(body)
            .unwrap();
        step_up_gate(st, req)
            .await
            .map(|_| ())
            .map_err(|r| r.status())
    }

    #[tokio::test]
    async fn step_up_gate_matrix_and_session_revocation() {
        let (st, dir) = test_state("stepup");
        let admin_id = make_user(&st, "gate@x.com", &["admin"]);
        let admin = auth_of(&st, admin_id);
        let plain_id = make_user(&st, "plain@x.com", &["admin"]);

        // No TOTP: never gated (cannot lock out).
        let plain_token = issue_token(&st.jwt_secret, plain_id, "plain@x.com", 0).unwrap();
        assert!(gate_status(
            &st,
            Method::DELETE,
            "/api/proxy-hosts/1",
            &plain_token,
            Body::empty()
        )
        .await
        .is_ok());

        // Enable TOTP for the admin (revokes pre-2FA sessions; the
        // enable response carries the fresh token).
        let setup = twofa_setup_h(State(st.clone()), admin.clone())
            .await
            .unwrap();
        let secret = setup.0["secret"].as_str().unwrap().to_string();
        let enabled = twofa_enable_h(
            State(st.clone()),
            admin.clone(),
            Json(json!({ "code": current_totp(&secret), "current_password": "password-9-chars" })),
        )
        .await
        .unwrap();
        let token = enabled.0["token"].as_str().unwrap().to_string();
        assert!(extract(&st, &token).await.is_ok());

        // Status: required, no live window yet.
        let status = step_up_status_h(State(st.clone()), admin.clone())
            .await
            .unwrap();
        assert_eq!(status.0["required"], json!(true));
        assert_eq!(status.0["active_until"], Value::Null);

        // Gated delete refused; reads and AI reject pass; AI approve gated.
        assert_eq!(
            gate_status(
                &st,
                Method::DELETE,
                "/api/proxy-hosts/1",
                &token,
                Body::empty()
            )
            .await,
            Err(StatusCode::FORBIDDEN)
        );
        assert!(
            gate_status(&st, Method::GET, "/api/proxy-hosts", &token, Body::empty())
                .await
                .is_ok()
        );
        assert!(gate_status(
            &st,
            Method::POST,
            "/api/ai/chat/confirm",
            &token,
            Body::from(r#"{"approve":false}"#)
        )
        .await
        .is_ok());
        assert_eq!(
            gate_status(
                &st,
                Method::POST,
                "/api/ai/chat/confirm",
                &token,
                Body::from(r#"{"approve":true}"#)
            )
            .await,
            Err(StatusCode::FORBIDDEN)
        );

        // Wrong code: 401 + audit; right code opens the window.
        let e = step_up_h(
            State(st.clone()),
            admin.clone(),
            Json(json!({ "code": "000000" })),
        )
        .await
        .unwrap_err();
        assert_eq!(e.0, StatusCode::UNAUTHORIZED);
        let ok = step_up_h(
            State(st.clone()),
            admin.clone(),
            Json(json!({ "code": current_totp(&secret) })),
        )
        .await
        .unwrap();
        assert_eq!(ok.0["ok"], json!(true));
        assert!(ok.0["active_until"].as_i64().unwrap() > now_unix());
        assert!(gate_status(
            &st,
            Method::DELETE,
            "/api/proxy-hosts/1",
            &token,
            Body::empty()
        )
        .await
        .is_ok());
        let actions: Vec<String> = st
            .store
            .audit_list(20)
            .unwrap()
            .iter()
            .filter_map(|a| a["action"].as_str().map(str::to_string))
            .collect();
        assert!(actions.iter().any(|a| a == "step_up"));
        assert!(actions.iter().any(|a| a == "step_up_failed"));

        // Expired window gates again.
        st.step_up
            .mark(admin_id, now_unix() - crate::stepup::STEP_UP_TTL_SECS - 1);
        assert_eq!(
            gate_status(
                &st,
                Method::DELETE,
                "/api/proxy-hosts/1",
                &token,
                Body::empty()
            )
            .await,
            Err(StatusCode::FORBIDDEN)
        );

        // Password change revokes the old token; fresh token works;
        // session versions never leak through settings and cannot be
        // forged via a settings PUT.
        let changed = password_change_h(
            State(st.clone()),
            admin.clone(),
            Json(json!({
                "current_password": "password-9-chars",
                "new_password": "brand-new-9"
            })),
        )
        .await
        .unwrap();
        let fresh = changed.0["token"].as_str().unwrap().to_string();
        assert_eq!(
            extract(&st, &token).await.unwrap_err(),
            StatusCode::UNAUTHORIZED
        );
        assert!(extract(&st, &fresh).await.is_ok());
        let settings = settings_get_h(State(st.clone()), admin.clone())
            .await
            .unwrap();
        assert!(settings
            .0
            .get(crate::stepup::SESSION_VERSIONS_KEY)
            .is_none());
        let version_before = crate::stepup::session_version(&st.store, admin_id);
        let _ = settings_put_h(
            State(st.clone()),
            admin.clone(),
            Json(json!({ crate::stepup::SESSION_VERSIONS_KEY: { admin_id.to_string(): 0 } })),
        )
        .await
        .unwrap();
        assert_eq!(
            crate::stepup::session_version(&st.store, admin_id),
            version_before,
            "settings PUT must not forge session versions"
        );
        assert!(extract(&st, &fresh).await.is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn roles_parsing_defaults_and_whitelist() {
        assert_eq!(parse_roles(&json!({})).unwrap(), vec!["user".to_string()]);
        assert_eq!(
            parse_roles(&json!({"roles": []})).unwrap(),
            vec!["user".to_string()]
        );
        assert_eq!(
            parse_roles(&json!({"roles": ["viewer", "viewer"]})).unwrap(),
            vec!["viewer".to_string()]
        );
        assert!(parse_roles(&json!({"roles": ["root"]})).is_err());
    }

    #[test]
    fn prepare_validates_lb_and_geo_fields() {
        let base = json!({
            "domain_names": ["lb.example.com"],
            "forward_scheme": "http",
            "forward_host": "8.8.8.8",
            "forward_port": 8080,
            "certificate_id": null,
            "access_list_id": null,
            "enabled": true
        });
        // Valid pool + geo rule; interval clamps, country uppercases.
        let mut doc = base.clone();
        doc["upstreams"] = json!([
            {"host": "8.8.4.4", "port": 8080, "weight": 3},
            {"host": "1.1.1.1", "port": 8080}
        ]);
        doc["lb_algorithm"] = json!("weighted");
        doc["health_check"] = json!({"enabled": true, "path": "/healthz", "interval_seconds": 9999, "expected_status": 0});
        doc["geo_rules"] = json!([{"countries": ["ir"], "host": "9.9.9.9", "port": 9000}]);
        let out = prepare(Kind::ProxyHosts, doc, None, false).expect("valid LB host");
        assert_eq!(out["upstreams"][1]["weight"], 1);
        assert_eq!(out["health_check"]["interval_seconds"], 600);
        assert_eq!(out["geo_rules"][0]["countries"][0], "IR");

        // Each invalid shape is rejected.
        let mut bad_doc = base.clone();
        bad_doc["lb_algorithm"] = json!("bogus");
        assert!(prepare(Kind::ProxyHosts, bad_doc, None, false).is_err());

        let mut bad_doc = base.clone();
        bad_doc["upstreams"] = json!([{"host": "8.8.4.4", "port": 8080, "weight": 0}]);
        assert!(prepare(Kind::ProxyHosts, bad_doc, None, false).is_err());

        let mut bad_doc = base.clone();
        bad_doc["upstreams"] = json!([{"host": "8.8.4.4", "port": 0}]);
        assert!(prepare(Kind::ProxyHosts, bad_doc, None, false).is_err());

        // SSRF guard applies to pool members and geo targets alike.
        let mut bad_doc = base.clone();
        bad_doc["upstreams"] = json!([{"host": "169.254.169.254", "port": 80}]);
        assert!(prepare(Kind::ProxyHosts, bad_doc.clone(), None, false).is_err());
        assert!(prepare(Kind::ProxyHosts, bad_doc, None, true).is_ok());

        let mut bad_doc = base.clone();
        bad_doc["geo_rules"] = json!([{"countries": ["IRN"], "host": "9.9.9.9", "port": 9000}]);
        assert!(prepare(Kind::ProxyHosts, bad_doc, None, false).is_err());

        let mut bad_doc = base.clone();
        bad_doc["geo_rules"] = json!([{"countries": [], "host": "9.9.9.9", "port": 9000}]);
        assert!(prepare(Kind::ProxyHosts, bad_doc, None, false).is_err());

        let mut bad_doc = base.clone();
        bad_doc["geo_rules"] = json!([{"countries": ["IR"], "host": "127.0.0.1", "port": 9000}]);
        assert!(prepare(Kind::ProxyHosts, bad_doc, None, false).is_err());

        let mut bad_doc = base.clone();
        bad_doc["health_check"] = json!({"enabled": true, "path": "healthz"});
        assert!(prepare(Kind::ProxyHosts, bad_doc, None, false).is_err());

        // Pool size cap.
        let mut bad_doc = base;
        bad_doc["upstreams"] = json!((0..33)
            .map(|i| json!({"host": format!("8.8.4.{i}"), "port": 8080}))
            .collect::<Vec<_>>());
        assert!(prepare(Kind::ProxyHosts, bad_doc, None, false).is_err());
    }

    #[test]
    fn prepare_validates_phase4_identity_fields() {
        let base = json!({
            "domain_names": ["mtls.example.com"],
            "forward_scheme": "https",
            "forward_host": "8.8.8.8",
            "forward_port": 8443,
            "certificate_id": null,
            "access_list_id": null,
            "enabled": true
        });
        // ketama is a valid LB algorithm now.
        let mut doc = base.clone();
        doc["lb_algorithm"] = json!("ketama");
        assert!(prepare(Kind::ProxyHosts, doc, None, false).is_ok());

        // Upstream mTLS on + client cert + https: valid, round-trips.
        let mut doc = base.clone();
        doc["upstream_mtls_enabled"] = json!(true);
        doc["upstream_client_cert_id"] = json!(5);
        let out = prepare(Kind::ProxyHosts, doc, None, false).expect("valid mTLS host");
        assert_eq!(out["upstream_mtls_enabled"], true);
        assert_eq!(out["upstream_client_cert_id"], 5);

        // mTLS on without a client certificate: refused.
        let mut doc = base.clone();
        doc["upstream_mtls_enabled"] = json!(true);
        assert!(prepare(Kind::ProxyHosts, doc, None, false).is_err());

        // mTLS on a plaintext upstream: refused.
        let mut doc = base.clone();
        doc["forward_scheme"] = json!("http");
        doc["upstream_mtls_enabled"] = json!(true);
        doc["upstream_client_cert_id"] = json!(5);
        assert!(prepare(Kind::ProxyHosts, doc, None, false).is_err());

        // Client-cert verification on + CA: valid; without CA: refused.
        let mut doc = base.clone();
        doc["client_cert_verify_enabled"] = json!(true);
        doc["client_cert_ca_id"] = json!(7);
        let out = prepare(Kind::ProxyHosts, doc, None, false).expect("valid verify host");
        assert_eq!(out["client_cert_ca_id"], 7);
        let mut doc = base.clone();
        doc["client_cert_verify_enabled"] = json!(true);
        assert!(prepare(Kind::ProxyHosts, doc, None, false).is_err());

        // 0 means "no reference" for the new ids too, and a
        // negative id is refused (same normalization as
        // certificate_id).
        let mut doc = base.clone();
        doc["upstream_client_cert_id"] = json!(0);
        doc["client_cert_ca_id"] = json!(0);
        let out = prepare(Kind::ProxyHosts, doc, None, false).expect("zero ids normalize");
        assert!(out["upstream_client_cert_id"].is_null());
        assert!(out["client_cert_ca_id"].is_null());
        let mut doc = base;
        doc["client_cert_ca_id"] = json!(-1);
        assert!(prepare(Kind::ProxyHosts, doc, None, false).is_err());
    }

    #[test]
    fn prepare_normalizes_and_rejects_smuggling_shapes() {
        // Domains/forward host trimmed + lowercased for storage.
        let doc = json!({
            "domain_names": ["  App.Example.COM. "],
            "forward_scheme": "http",
            "forward_host": " Backend.Example.COM. ",
            "forward_port": 8080,
            "certificate_id": null,
            "access_list_id": null,
            "enabled": true
        });
        // Backend.Example.COM may resolve or not; allow_private=true
        // keeps this test off the network guard.
        let out = prepare(Kind::ProxyHosts, doc, None, true).unwrap();
        assert_eq!(out["domain_names"][0], "app.example.com");
        assert_eq!(out["forward_host"], "backend.example.com");

        let base = json!({
            "domain_names": ["app.example.com"],
            "forward_scheme": "http",
            "forward_host": "8.8.8.8",
            "forward_port": 8080,
            "certificate_id": null,
            "access_list_id": null,
            "enabled": true
        });
        // Negative / non-integer references refused.
        for (key, val) in [
            ("certificate_id", json!(-1)),
            ("access_list_id", json!(-5)),
            ("certificate_id", json!("3")),
        ] {
            let mut d = base.clone();
            d[key] = val;
            assert!(prepare(Kind::ProxyHosts, d, None, false).is_err(), "{key}");
        }
        // CRLF/control in location and health paths refused.
        let mut d = base.clone();
        d["locations"] = json!([{
            "path": "/a\r\nInjected: 1", "forward_scheme": "http",
            "forward_host": "8.8.4.4", "forward_port": 80
        }]);
        assert!(prepare(Kind::ProxyHosts, d, None, false).is_err());
        let mut d = base.clone();
        d["health_check"] = json!({"enabled": true, "path": "/h\nX: y"});
        assert!(prepare(Kind::ProxyHosts, d, None, false).is_err());
        let mut d = base.clone();
        d["locations"] = json!([{
            "path": "/ok", "forward_scheme": "http",
            "forward_host": " UP.Example.COM ", "forward_port": 80
        }]);
        let out = prepare(Kind::ProxyHosts, d, None, true).unwrap();
        assert_eq!(out["locations"][0]["forward_host"], "up.example.com");

        // Access lists: name/username caps, duplicates, item cap.
        let list = |items: Value| json!({"name": " Team ", "clients": [], "auth_items": items});
        let out = prepare(
            Kind::AccessLists,
            list(json!([{"username": " bob ", "password": "bobs-password-9"}])),
            None,
            false,
        )
        .unwrap();
        assert_eq!(out["name"], "Team");
        assert_eq!(out["auth_items"][0]["username"], "bob");
        assert!(prepare(
            Kind::AccessLists,
            list(json!([
                {"username": "bob", "password": "bobs-password-9"},
                {"username": "BOB", "password": "bobs-password-9"}
            ])),
            None,
            false,
        )
        .is_err());
        assert!(prepare(
            Kind::AccessLists,
            list(json!([{"username": "x".repeat(65), "password": "bobs-password-9"}])),
            None,
            false,
        )
        .is_err());
        let many: Vec<Value> = (0..65)
            .map(|i| json!({"username": format!("u{i}"), "password": "bobs-password-9"}))
            .collect();
        assert!(prepare(Kind::AccessLists, list(json!(many)), None, false).is_err());
    }
}
