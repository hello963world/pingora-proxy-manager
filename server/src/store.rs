//! SQLite storage (rusqlite, bundled). One connection behind a Mutex;
//! entity bodies are stored as JSON docs, users get real columns because
//! login needs indexed lookup by email.

use crate::auth::now_unix;
use crate::crypto::Crypto;
use crate::model::Snapshot;
use rusqlite::{params, Connection};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex};
use std::thread::ThreadId;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    ProxyHosts,
    RedirectionHosts,
    DeadHosts,
    Streams,
    Certificates,
    AccessLists,
}

impl Kind {
    pub fn table(self) -> &'static str {
        match self {
            Kind::ProxyHosts => "proxy_hosts",
            Kind::RedirectionHosts => "redirection_hosts",
            Kind::DeadHosts => "dead_hosts",
            Kind::Streams => "streams",
            Kind::Certificates => "certificates",
            Kind::AccessLists => "access_lists",
        }
    }
    pub fn name(self) -> &'static str {
        self.table()
    }

    /// Whether this resource carries an `enabled` state the toggle
    /// endpoint may flip. Access lists and certificates have no enabled
    /// flag in their models; toggling them would write a bogus
    /// `enabled` field into the stored document (found live, 2026-12-11).
    pub fn toggleable(self) -> bool {
        matches!(
            self,
            Kind::ProxyHosts | Kind::RedirectionHosts | Kind::DeadHosts | Kind::Streams
        )
    }
}

pub struct Store {
    conn: Mutex<Connection>,
    pub data_dir: PathBuf,
    crypto: Crypto,
    /// Serializes compound read-modify-write mutations (host edit vs
    /// one-click SSL vs ACME publish vs settings merge). Reentrant
    /// per thread: helpers such as `write_snapshot` re-acquire it
    /// while a caller already holds it. The SQLite connection mutex
    /// alone only serializes single statements, which is exactly how
    /// whole-document updates used to lose each other's changes.
    mutation: (Mutex<MutationState>, Condvar),
    /// Serializes snapshot file writes (unique tmp + rename below).
    snapshot_lock: Mutex<()>,
}

#[derive(Default)]
struct MutationState {
    owner: Option<ThreadId>,
    depth: usize,
}

/// RAII guard for `Store::lock_mutations`.
pub struct MutationGuard<'a> {
    store: &'a Store,
}

impl Drop for MutationGuard<'_> {
    fn drop(&mut self) {
        let (lock, cvar) = &self.store.mutation;
        let mut state = lock.lock().unwrap();
        debug_assert_eq!(state.owner, Some(std::thread::current().id()));
        state.depth = state.depth.saturating_sub(1);
        if state.depth == 0 {
            state.owner = None;
            cvar.notify_all();
        }
    }
}

/// Unique tmp-file suffix for atomic writes: pid + a process-wide
/// counter + wall-clock nanos, so concurrent writers never share a
/// tmp path (a shared `snapshot.json.tmp` let two writers rename
/// each other's half-written file).
pub fn unique_tmp_suffix() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{}-{n}-{nanos}", std::process::id())
}

/// fsync a directory so a rename inside it is durable.
pub fn sync_dir(dir: &Path) {
    if let Ok(f) = std::fs::File::open(dir) {
        let _ = f.sync_all();
    }
}

/// Settings-document keys for day-based log retention (the settings UI
/// writes these; see `Store::logs_retention_prune`). `0` means "keep
/// forever" for both; the request-log row cap in reqlog.rs still
/// applies regardless of the age setting.
pub const REQUEST_LOG_RETENTION_KEY: &str = "request_log_retention_days";
pub const AUDIT_LOG_RETENTION_KEY: &str = "audit_log_retention_days";
pub const DEFAULT_REQUEST_LOG_RETENTION_DAYS: i64 = 30;
pub const DEFAULT_AUDIT_LOG_RETENTION_DAYS: i64 = 0;
/// Retention values are clamped into this range wherever they are
/// read, so a negative or absurd stored value can never turn into a
/// delete-everything (or overflow) cutoff.
pub const MAX_RETENTION_DAYS: i64 = 3650;
/// Age pruning deletes in chunks of this many rows and at most this
/// many chunks per run, releasing the connection lock between chunks:
/// a huge backlog drains over successive runs instead of holding the
/// DB (and every panel query behind it) hostage in one DELETE.
const RETENTION_CHUNK_ROWS: i64 = 1000;
const RETENTION_MAX_CHUNKS_PER_RUN: usize = 10;

/// Normalize one raw retention value (from the settings document or a
/// settings PUT body) to whole days clamped to `0..=MAX_RETENTION_DAYS`.
/// Accepts JSON numbers and numeric strings (the UI may send either);
/// anything else is `None` (caller falls back to the default, or the
/// PUT handler rejects it).
pub fn normalize_retention_days(value: &Value) -> Option<i64> {
    let days = match value {
        Value::Number(n) => n
            .as_i64()
            .or_else(|| n.as_u64().map(|u| u.min(i64::MAX as u64) as i64))
            .or_else(|| n.as_f64().filter(|f| f.is_finite()).map(|f| f as i64))?,
        Value::String(s) => s.trim().parse::<i64>().ok().or_else(|| {
            s.trim()
                .parse::<f64>()
                .ok()
                .filter(|f| f.is_finite())
                .map(|f| f as i64)
        })?,
        _ => return None,
    };
    Some(days.clamp(0, MAX_RETENTION_DAYS))
}

/// Effective retention in days for one settings key: the stored value
/// when usable, otherwise `default_days`.
pub fn retention_days(settings: &Value, key: &str, default_days: i64) -> i64 {
    settings
        .get(key)
        .and_then(normalize_retention_days)
        .unwrap_or_else(|| default_days.clamp(0, MAX_RETENTION_DAYS))
}

/// Age cutoff (unix seconds) for a retention in days: rows created
/// strictly before it are pruned. `0` days = keep forever = no cutoff.
pub fn retention_cutoff(days: i64, now: i64) -> Option<i64> {
    let days = days.clamp(0, MAX_RETENTION_DAYS);
    if days == 0 {
        None
    } else {
        Some(now.saturating_sub(days.saturating_mul(86_400)))
    }
}

/// (request-log cutoff, audit-log cutoff) for a settings document.
pub fn log_retention_cutoffs(settings: &Value, now: i64) -> (Option<i64>, Option<i64>) {
    (
        retention_cutoff(
            retention_days(
                settings,
                REQUEST_LOG_RETENTION_KEY,
                DEFAULT_REQUEST_LOG_RETENTION_DAYS,
            ),
            now,
        ),
        retention_cutoff(
            retention_days(
                settings,
                AUDIT_LOG_RETENTION_KEY,
                DEFAULT_AUDIT_LOG_RETENTION_DAYS,
            ),
            now,
        ),
    )
}

/// One row of the ACME work queue (issuance / renewal requests).
#[derive(Debug, Clone)]
pub struct AcmeRequest {
    pub id: i64,
    pub certificate_id: i64,
    pub action: String,
    /// queued | processing | retry | done | failed
    pub status: String,
    pub detail: String,
    pub attempts: i64,
    pub next_attempt_at: i64,
    pub created_at: i64,
    pub updated_at: i64,
}

impl AcmeRequest {
    pub fn to_json(&self) -> Value {
        serde_json::json!({
            "id": self.id,
            "certificate_id": self.certificate_id,
            "action": self.action,
            "status": self.status,
            "detail": self.detail,
            "attempts": self.attempts,
            "next_attempt_at": self.next_attempt_at,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        })
    }
}

/// One persisted resource sample (mirrors the `system_samples`
/// table; written by the sampler in main.rs from
/// `api::sysstat::sample()`).
#[derive(Debug, Clone, Copy)]
pub struct SystemSample {
    pub created_at: i64,
    pub host_cpu: f64,
    pub host_mem_pct: f64,
    pub disk_pct: f64,
    pub load1: f64,
    pub cont_cpu: f64,
    /// Container RSS in bytes.
    pub cont_rss: i64,
    /// Container memory as % of its cgroup limit, or as % of host
    /// RAM when the container has no memory limit (see
    /// `ContainerStats::persisted_mem_percent` in api.rs); None only
    /// when neither figure is known.
    pub cont_mem_pct: Option<f64>,
    /// Proxy traffic over the sample interval, bytes/sec inbound
    /// (client -> proxy) and outbound (proxy -> client); see
    /// reqlog::take_traffic_bps.
    pub net_in_bps: f64,
    pub net_out_bps: f64,
}

/// One row of `system_samples_query`: a raw sample, or a bucket
/// average when bucketing was requested (`ts` = bucket start).
#[derive(Debug, Clone, Copy)]
pub struct SystemSampleRow {
    pub ts: i64,
    pub host_cpu: f64,
    pub host_mem_pct: f64,
    pub disk_pct: f64,
    pub load1: f64,
    pub cont_cpu: f64,
    pub cont_rss: i64,
    pub cont_mem_pct: Option<f64>,
    pub net_in_bps: f64,
    pub net_out_bps: f64,
}

/// One persisted performance-test run (see perf.rs). Only the summary
/// figures are kept; per-request samples are not stored.
#[derive(Debug, Clone)]
pub struct PerfRun {
    /// Row id; 0 on insert (assigned by SQLite), read back via
    /// `perf_runs_list`'s SQL projection.
    #[allow(dead_code)]
    pub id: i64,
    pub target_label: String,
    pub requests: i64,
    pub concurrency: i64,
    pub duration_ms: f64,
    pub success: i64,
    pub failed: i64,
    pub avg_ms: f64,
    pub p95_ms: f64,
    pub created_at: i64,
}

pub struct UserRow {
    pub id: i64,
    pub email: String,
    pub name: String,
    pub password_hash: String,
    pub roles: Vec<String>,
    pub enabled: bool,
    pub created_at: i64,
    pub updated_at: i64,
    /// Base32 TOTP secret — pending (set by setup, not yet usable for
    /// login) while `totp_enabled` is false, active once enabled.
    /// Never serialized: `to_json` exposes only `totp_enabled`.
    pub totp_secret: Option<String>,
    pub totp_enabled: bool,
    /// JSON array of SHA-256 hex hashes of the recovery codes.
    pub recovery_codes: String,
    pub is_owner: bool,
}

impl UserRow {
    pub fn to_json(&self) -> Value {
        serde_json::json!({
            "id": self.id,
            "email": self.email,
            "name": self.name,
            "roles": self.roles,
            "enabled": self.enabled,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "totp_enabled": self.totp_enabled,
            "is_owner": self.is_owner,
        })
    }

    /// Parsed recovery-code hashes (empty when none are stored).
    pub fn recovery_code_hashes(&self) -> Vec<String> {
        serde_json::from_str(&self.recovery_codes).unwrap_or_default()
    }
}

/// One configured AI provider (see ai.rs). `api_key` is server-side
/// only: API responses expose just a masked form.
#[derive(Debug, Clone)]
pub struct AiProviderRow {
    pub id: i64,
    pub name: String,
    /// "openai" (OpenAI-compatible chat completions) | "anthropic"
    pub kind: String,
    pub base_url: String,
    pub model: String,
    /// Optional fast vision model for image attachments (empty =
    /// images go directly to the analysis/main model).
    pub vision_model: String,
    /// Optional strong analysis model (empty = `model` is used).
    pub analysis_model: String,
    pub api_key: String,
    pub enabled: bool,
    pub is_default: bool,
    pub builtin: bool,
    // Recorded for archive completeness; not part of the wire shape.
    #[allow(dead_code)]
    pub created_at: i64,
    #[allow(dead_code)]
    pub updated_at: i64,
}

#[derive(Debug, Clone)]
pub struct AiConversationRow {
    pub id: i64,
    pub title: String,
    pub title_integrity_ok: bool,
    pub provider_id: Option<i64>,
    pub provider_name: String,
    pub model: String,
    pub message_count: i64,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone)]
pub struct AiMessageRow {
    pub id: i64,
    #[allow(dead_code)]
    pub conversation_id: i64,
    /// "user" | "assistant" | "tool"
    pub role: String,
    pub content: String,
    /// JSON: assistant tool calls + pending write actions, or the
    /// tool-call id a tool result answers. Never contains API keys.
    pub meta: Option<Value>,
    pub created_at: i64,
    /// False when the stored ciphertext/HMAC failed verification.
    /// Content is then replaced with a placeholder and meta dropped,
    /// so tampered rows are flagged, never silently trusted.
    pub integrity_ok: bool,
}

const MIGRATION: &str = "
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL DEFAULT '',
    password_hash TEXT NOT NULL,
    roles TEXT NOT NULL DEFAULT '[\"user\"]',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS proxy_hosts       (id INTEGER PRIMARY KEY AUTOINCREMENT, doc TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS redirection_hosts (id INTEGER PRIMARY KEY AUTOINCREMENT, doc TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS dead_hosts        (id INTEGER PRIMARY KEY AUTOINCREMENT, doc TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS streams           (id INTEGER PRIMARY KEY AUTOINCREMENT, doc TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS certificates      (id INTEGER PRIMARY KEY AUTOINCREMENT, doc TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS access_lists      (id INTEGER PRIMARY KEY AUTOINCREMENT, doc TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL DEFAULT 0,
    action TEXT NOT NULL,
    resource TEXT NOT NULL DEFAULT '',
    resource_id INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_audit_log_created_at ON audit_log (created_at);
CREATE TABLE IF NOT EXISTS request_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at INTEGER NOT NULL DEFAULT 0,
    method TEXT NOT NULL DEFAULT '',
    host TEXT NOT NULL DEFAULT '',
    path TEXT NOT NULL DEFAULT '',
    status INTEGER NOT NULL DEFAULT 0,
    latency_ms INTEGER NOT NULL DEFAULT 0,
    response_bytes INTEGER NOT NULL DEFAULT 0,
    client_ip TEXT NOT NULL DEFAULT '',
    upstream TEXT NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL DEFAULT '',
    request_id TEXT NOT NULL DEFAULT '',
    upstream_ms INTEGER NOT NULL DEFAULT 0,
    timing TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_request_logs_created_at ON request_logs (created_at);
CREATE TABLE IF NOT EXISTS system_samples (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at INTEGER NOT NULL DEFAULT 0,
    host_cpu REAL NOT NULL DEFAULT 0,
    host_mem_pct REAL NOT NULL DEFAULT 0,
    disk_pct REAL NOT NULL DEFAULT 0,
    load1 REAL NOT NULL DEFAULT 0,
    cont_cpu REAL NOT NULL DEFAULT 0,
    cont_rss INTEGER NOT NULL DEFAULT 0,
    cont_mem_pct REAL,
    net_in_bps REAL NOT NULL DEFAULT 0,
    net_out_bps REAL NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_system_samples_created_at ON system_samples (created_at);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS acme_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    certificate_id INTEGER NOT NULL,
    action TEXT NOT NULL DEFAULT 'renew',
    status TEXT NOT NULL DEFAULT 'queued',
    detail TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS ai_providers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'openai',
    base_url TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '',
    vision_model TEXT NOT NULL DEFAULT '',
    analysis_model TEXT NOT NULL DEFAULT '',
    api_key TEXT NOT NULL DEFAULT '',
    api_key_hmac TEXT,
    enabled INTEGER NOT NULL DEFAULT 0,
    is_default INTEGER NOT NULL DEFAULT 0,
    builtin INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS ai_conversations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL DEFAULT '',
    title_hmac TEXT,
    provider_id INTEGER,
    provider_name TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS ai_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    conversation_id INTEGER NOT NULL,
    role TEXT NOT NULL,
    content TEXT NOT NULL DEFAULT '',
    meta TEXT,
    integrity_hmac TEXT,
    created_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_ai_messages_conversation ON ai_messages (conversation_id, id);
CREATE TABLE IF NOT EXISTS perf_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_label TEXT NOT NULL DEFAULT '',
    requests INTEGER NOT NULL DEFAULT 0,
    concurrency INTEGER NOT NULL DEFAULT 0,
    duration_ms REAL NOT NULL DEFAULT 0,
    success INTEGER NOT NULL DEFAULT 0,
    failed INTEGER NOT NULL DEFAULT 0,
    avg_ms REAL NOT NULL DEFAULT 0,
    p95_ms REAL NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL DEFAULT 0
);
";

// ---- Wave J at-rest encryption (see crypto.rs) ----

pub const SETTINGS_CF_TOKEN_KEY: &str = "cf_api_token";
const SETTINGS_CF_TOKEN_HMAC_KEY: &str = "cf_api_token_hmac";
const SETTINGS_KEY_CHECK_KEY: &str = "__encryption_key_check";

const CTX_TOTP_SECRET: &str = "users.totp_secret";
const CTX_PROVIDER_KEY: &str = "ai_providers.api_key";
const CTX_CONVERSATION_TITLE: &str = "ai_conversations.title";
const CTX_MESSAGE_CONTENT: &str = "ai_messages.content";
const CTX_MESSAGE_META: &str = "ai_messages.meta";
const CTX_CF_TOKEN: &str = "settings.cf_api_token";

fn id_part(id: i64) -> [u8; 8] {
    id.to_be_bytes()
}

/// Encrypt a secret field and compute its row-bound integrity tag.
/// Empty stays empty (no key configured) with no tag.
fn encrypt_secret(
    crypto: &Crypto,
    context: &str,
    id: i64,
    plaintext: &str,
) -> Result<(String, Option<String>), String> {
    if plaintext.is_empty() {
        return Ok((String::new(), None));
    }
    let cipher = crypto.encrypt(context, plaintext)?;
    let tag = crypto.hmac(context, &[&id_part(id), cipher.as_bytes()]);
    Ok((cipher, Some(tag)))
}

/// Verify + decrypt a secret field. Anything that is not a properly
/// tagged `enc:v1:` value is an error: after the boot migration there
/// is no legitimate plaintext left, and treating a tampered row as
/// plaintext would silently defeat both layers.
fn decrypt_secret(
    crypto: &Crypto,
    context: &str,
    id: i64,
    stored: &str,
    tag: Option<&str>,
) -> Result<String, String> {
    if stored.is_empty() {
        if tag.is_some() {
            return Err(format!(
                "integrity check failed for {context}: empty value carries a tag"
            ));
        }
        return Ok(String::new());
    }
    if !Crypto::is_encrypted(stored) {
        return Err(format!(
            "integrity check failed for {context}: stored value is not encrypted"
        ));
    }
    if !crypto.verify_hmac(context, &[&id_part(id), stored.as_bytes()], tag) {
        return Err(format!(
            "integrity check failed for {context}: HMAC mismatch (tampered row or wrong key)"
        ));
    }
    crypto.decrypt(context, stored)
}

fn message_hmac(
    crypto: &Crypto,
    id: i64,
    conversation_id: i64,
    role: &str,
    created_at: i64,
    content_cipher: &str,
    meta_cipher: Option<&str>,
) -> String {
    crypto.hmac(
        "ai_messages",
        &[
            &id_part(id),
            &id_part(conversation_id),
            role.as_bytes(),
            &created_at.to_be_bytes(),
            content_cipher.as_bytes(),
            meta_cipher.unwrap_or("").as_bytes(),
        ],
    )
}

#[allow(clippy::too_many_arguments)]
fn message_hmac_valid(
    crypto: &Crypto,
    id: i64,
    conversation_id: i64,
    role: &str,
    created_at: i64,
    content_cipher: &str,
    meta_cipher: Option<&str>,
    tag: Option<&str>,
) -> bool {
    crypto.verify_hmac(
        "ai_messages",
        &[
            &id_part(id),
            &id_part(conversation_id),
            role.as_bytes(),
            &created_at.to_be_bytes(),
            content_cipher.as_bytes(),
            meta_cipher.unwrap_or("").as_bytes(),
        ],
        tag,
    )
}

fn raw_settings_doc(conn: &Connection) -> Value {
    let raw: Option<String> = conn
        .query_row("SELECT value FROM settings WHERE key = 'main'", [], |r| {
            r.get(0)
        })
        .ok();
    raw.and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| serde_json::json!({}))
}

/// Fail-closed settings read for write paths: a present-but-corrupt
/// (unparseable or non-object) settings document is an error, never
/// silently treated as `{}` — treating it as empty and then writing
/// would destroy the stored Cloudflare token, session-revocation
/// versions and every other key in one save. Absent row = empty doc.
fn raw_settings_doc_checked(conn: &Connection) -> Result<Value, String> {
    let raw: Option<String> =
        match conn.query_row("SELECT value FROM settings WHERE key = 'main'", [], |r| {
            r.get(0)
        }) {
            Ok(v) => Some(v),
            Err(rusqlite::Error::QueryReturnedNoRows) => None,
            Err(e) => return Err(e.to_string()),
        };
    match raw {
        None => Ok(serde_json::json!({})),
        Some(s) => {
            let doc: Value = serde_json::from_str(&s).map_err(|e| {
                format!(
                    "settings document is corrupt (invalid JSON: {e}); refusing to overwrite it"
                )
            })?;
            if !doc.is_object() {
                return Err(
                    "settings document is corrupt (not a JSON object); refusing to overwrite it"
                        .to_string(),
                );
            }
            Ok(doc)
        }
    }
}

/// Parse a stored entity document, failing closed on corruption:
/// invalid JSON or a non-object document is an error naming the row,
/// so no read-modify-write path (toggle, CAS update, snapshot) can
/// silently replace the real document with a fabricated one.
fn parse_stored_doc(kind: Kind, id: i64, raw: &str) -> Result<Value, String> {
    let doc: Value = serde_json::from_str(raw).map_err(|e| {
        format!(
            "{} #{id}: stored document is corrupt (invalid JSON: {e}); refusing to use or overwrite it",
            kind.name()
        )
    })?;
    if !doc.is_object() {
        return Err(format!(
            "{} #{id}: stored document is corrupt (not a JSON object); refusing to use or overwrite it",
            kind.name()
        ));
    }
    Ok(doc)
}

/// True when any encrypted value (or the key-check proof) already
/// exists, in which case a missing key must never be regenerated.
fn database_has_encrypted_data(conn: &Connection) -> Result<bool, String> {
    let queries = [
        "SELECT COUNT(*) FROM users WHERE instr(COALESCE(totp_secret,''), 'enc:v1:') = 1",
        "SELECT COUNT(*) FROM ai_providers WHERE instr(api_key, 'enc:v1:') = 1",
        "SELECT COUNT(*) FROM ai_conversations WHERE instr(title, 'enc:v1:') = 1",
        "SELECT COUNT(*) FROM ai_messages WHERE instr(content, 'enc:v1:') = 1 \
         OR instr(COALESCE(meta,''), 'enc:v1:') = 1",
    ];
    for sql in queries {
        let n: i64 = conn
            .query_row(sql, [], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        if n > 0 {
            return Ok(true);
        }
    }
    let doc = raw_settings_doc(conn);
    Ok(doc.get(SETTINGS_KEY_CHECK_KEY).is_some()
        || doc
            .get(SETTINGS_CF_TOKEN_KEY)
            .and_then(|v| v.as_str())
            .map(Crypto::is_encrypted)
            .unwrap_or(false))
}

/// Boot migration: encrypt legacy plaintext in place and add missing
/// integrity tags. Idempotent — already-encrypted, validly tagged
/// rows are untouched. Secret rows that fail verification abort the
/// boot with a clear error; chat rows that fail are left as-is and
/// surface later with `integrity_ok: false` instead of being
/// "repaired" into trusted data.
fn migrate_encryption(conn: &mut Connection, crypto: &Crypto) -> Result<(), String> {
    // Key-check first: a wrong key fails here, before any writes.
    let doc = raw_settings_doc(conn);
    if let Some(check) = doc.get(SETTINGS_KEY_CHECK_KEY).and_then(|v| v.as_str()) {
        if !crypto.verify_key_check(check) {
            return Err(
                "encryption key does not match this database (key-check failed): \
                 restore the original encryption.key or correct PPM_ENCRYPTION_KEY"
                    .to_string(),
            );
        }
    }
    let tx = conn.transaction().map_err(|e| e.to_string())?;

    // Settings: Cloudflare token + key-check proof. A corrupt
    // settings document aborts the boot loudly instead of being
    // coerced to {} (which would silently drop the token and the
    // session-revocation versions on the write below).
    {
        let mut doc = raw_settings_doc_checked(&tx)?;
        let obj = doc.as_object_mut().expect("checked object above");
        let token = obj
            .get(SETTINGS_CF_TOKEN_KEY)
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        match token {
            Some(token) if !token.is_empty() => {
                if Crypto::is_encrypted(&token) {
                    let tag = obj
                        .get(SETTINGS_CF_TOKEN_HMAC_KEY)
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string());
                    match tag {
                        Some(tag) => {
                            // Full verification (HMAC + decrypt).
                            decrypt_secret(crypto, CTX_CF_TOKEN, 0, &token, Some(&tag))?;
                        }
                        None => {
                            crypto.decrypt(CTX_CF_TOKEN, &token)?;
                            let tag = crypto.hmac(CTX_CF_TOKEN, &[&id_part(0), token.as_bytes()]);
                            obj.insert(SETTINGS_CF_TOKEN_HMAC_KEY.to_string(), Value::String(tag));
                        }
                    }
                } else {
                    let (cipher, tag) = encrypt_secret(crypto, CTX_CF_TOKEN, 0, &token)?;
                    obj.insert(SETTINGS_CF_TOKEN_KEY.to_string(), Value::String(cipher));
                    obj.insert(
                        SETTINGS_CF_TOKEN_HMAC_KEY.to_string(),
                        Value::String(tag.expect("non-empty secret has a tag")),
                    );
                }
            }
            _ => {
                obj.remove(SETTINGS_CF_TOKEN_KEY);
                obj.remove(SETTINGS_CF_TOKEN_HMAC_KEY);
            }
        }
        obj.insert(
            SETTINGS_KEY_CHECK_KEY.to_string(),
            Value::String(crypto.key_check()),
        );
        tx.execute(
            "INSERT INTO settings (key, value) VALUES ('main', ?1) \
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![doc.to_string()],
        )
        .map_err(|e| e.to_string())?;
    }

    // Users: TOTP secrets.
    {
        let rows: Vec<(i64, Option<String>, Option<String>)> = {
            let mut stmt = tx
                .prepare("SELECT id, totp_secret, totp_secret_hmac FROM users")
                .map_err(|e| e.to_string())?;
            let mapped = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .map_err(|e| e.to_string())?;
            let mut out = Vec::new();
            for row in mapped {
                out.push(row.map_err(|e| e.to_string())?);
            }
            out
        };
        for (id, secret, tag) in rows {
            match secret {
                None => {
                    if tag.is_some() {
                        tx.execute(
                            "UPDATE users SET totp_secret_hmac = NULL WHERE id = ?1",
                            params![id],
                        )
                        .map_err(|e| e.to_string())?;
                    }
                }
                Some(secret) if secret.is_empty() => {
                    tx.execute(
                        "UPDATE users SET totp_secret = NULL, totp_secret_hmac = NULL \
                         WHERE id = ?1",
                        params![id],
                    )
                    .map_err(|e| e.to_string())?;
                }
                Some(secret) if Crypto::is_encrypted(&secret) => match tag {
                    Some(tag) => {
                        decrypt_secret(crypto, CTX_TOTP_SECRET, id, &secret, Some(&tag))?;
                    }
                    None => {
                        crypto.decrypt(CTX_TOTP_SECRET, &secret)?;
                        let tag = crypto.hmac(CTX_TOTP_SECRET, &[&id_part(id), secret.as_bytes()]);
                        tx.execute(
                            "UPDATE users SET totp_secret_hmac = ?1 WHERE id = ?2",
                            params![tag, id],
                        )
                        .map_err(|e| e.to_string())?;
                    }
                },
                Some(secret) => {
                    let (cipher, tag) = encrypt_secret(crypto, CTX_TOTP_SECRET, id, &secret)?;
                    tx.execute(
                        "UPDATE users SET totp_secret = ?1, totp_secret_hmac = ?2 \
                         WHERE id = ?3",
                        params![cipher, tag, id],
                    )
                    .map_err(|e| e.to_string())?;
                }
            }
        }
    }

    // AI providers: API keys.
    {
        let rows: Vec<(i64, String, Option<String>)> = {
            let mut stmt = tx
                .prepare("SELECT id, api_key, api_key_hmac FROM ai_providers")
                .map_err(|e| e.to_string())?;
            let mapped = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .map_err(|e| e.to_string())?;
            let mut out = Vec::new();
            for row in mapped {
                out.push(row.map_err(|e| e.to_string())?);
            }
            out
        };
        for (id, key, tag) in rows {
            if key.is_empty() {
                if tag.is_some() {
                    tx.execute(
                        "UPDATE ai_providers SET api_key_hmac = NULL WHERE id = ?1",
                        params![id],
                    )
                    .map_err(|e| e.to_string())?;
                }
            } else if Crypto::is_encrypted(&key) {
                match tag {
                    Some(tag) => {
                        decrypt_secret(crypto, CTX_PROVIDER_KEY, id, &key, Some(&tag))?;
                    }
                    None => {
                        crypto.decrypt(CTX_PROVIDER_KEY, &key)?;
                        let tag = crypto.hmac(CTX_PROVIDER_KEY, &[&id_part(id), key.as_bytes()]);
                        tx.execute(
                            "UPDATE ai_providers SET api_key_hmac = ?1 WHERE id = ?2",
                            params![tag, id],
                        )
                        .map_err(|e| e.to_string())?;
                    }
                }
            } else {
                let (cipher, tag) = encrypt_secret(crypto, CTX_PROVIDER_KEY, id, &key)?;
                tx.execute(
                    "UPDATE ai_providers SET api_key = ?1, api_key_hmac = ?2 WHERE id = ?3",
                    params![cipher, tag, id],
                )
                .map_err(|e| e.to_string())?;
            }
        }
    }

    // Conversations: titles are derived from the first user message,
    // so they are chat content and get the same treatment.
    {
        let rows: Vec<(i64, String, Option<String>)> = {
            let mut stmt = tx
                .prepare("SELECT id, title, title_hmac FROM ai_conversations")
                .map_err(|e| e.to_string())?;
            let mapped = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .map_err(|e| e.to_string())?;
            let mut out = Vec::new();
            for row in mapped {
                out.push(row.map_err(|e| e.to_string())?);
            }
            out
        };
        for (id, title, tag) in rows {
            if Crypto::is_encrypted(&title) {
                let valid = crypto.verify_hmac(
                    CTX_CONVERSATION_TITLE,
                    &[&id_part(id), title.as_bytes()],
                    tag.as_deref(),
                );
                if valid {
                    continue;
                }
                if tag.is_none() && crypto.decrypt(CTX_CONVERSATION_TITLE, &title).is_ok() {
                    let tag =
                        crypto.hmac(CTX_CONVERSATION_TITLE, &[&id_part(id), title.as_bytes()]);
                    tx.execute(
                        "UPDATE ai_conversations SET title_hmac = ?1 WHERE id = ?2",
                        params![tag, id],
                    )
                    .map_err(|e| e.to_string())?;
                } else {
                    log::warn!(
                        "ai conversation {id}: title integrity check failed; leaving row flagged"
                    );
                }
            } else {
                // Titles encrypt even when empty so "is it migrated?"
                // is never ambiguous.
                let cipher = crypto.encrypt(CTX_CONVERSATION_TITLE, &title)?;
                let tag = crypto.hmac(CTX_CONVERSATION_TITLE, &[&id_part(id), cipher.as_bytes()]);
                tx.execute(
                    "UPDATE ai_conversations SET title = ?1, title_hmac = ?2 WHERE id = ?3",
                    params![cipher, tag, id],
                )
                .map_err(|e| e.to_string())?;
            }
        }
    }

    // Messages: content + meta (meta carries pending-action args,
    // which can contain passwords and keys).
    {
        type Row = (
            i64,
            i64,
            String,
            String,
            Option<String>,
            i64,
            Option<String>,
        );
        let rows: Vec<Row> = {
            let mut stmt = tx
                .prepare(
                    "SELECT id, conversation_id, role, content, meta, created_at, \
                     integrity_hmac FROM ai_messages",
                )
                .map_err(|e| e.to_string())?;
            let mapped = stmt
                .query_map([], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                    ))
                })
                .map_err(|e| e.to_string())?;
            let mut out = Vec::new();
            for row in mapped {
                out.push(row.map_err(|e| e.to_string())?);
            }
            out
        };
        for (id, conversation_id, role, content, meta, created_at, tag) in rows {
            let content_enc = Crypto::is_encrypted(&content);
            let meta_enc = meta.as_deref().map(Crypto::is_encrypted).unwrap_or(true);
            if let Some(tag) = &tag {
                let valid = message_hmac_valid(
                    crypto,
                    id,
                    conversation_id,
                    &role,
                    created_at,
                    &content,
                    meta.as_deref(),
                    Some(tag),
                );
                if !valid {
                    log::warn!(
                        "ai message {id}: integrity check failed at boot; leaving row flagged"
                    );
                    continue;
                }
                if content_enc && meta_enc {
                    continue; // fully migrated and valid
                }
                // Tagged but partly plaintext cannot happen through the
                // store; treat as tampering rather than laundering it.
                log::warn!("ai message {id}: tagged row holds plaintext; leaving row flagged");
                continue;
            }
            if content_enc && meta_enc {
                // Encrypted but untagged (interrupted migration):
                // only add the tag after GCM proves the key is right.
                let ok = crypto.decrypt(CTX_MESSAGE_CONTENT, &content).is_ok()
                    && meta
                        .as_deref()
                        .map(|m| crypto.decrypt(CTX_MESSAGE_META, m).is_ok())
                        .unwrap_or(true);
                if ok {
                    let tag = message_hmac(
                        crypto,
                        id,
                        conversation_id,
                        &role,
                        created_at,
                        &content,
                        meta.as_deref(),
                    );
                    tx.execute(
                        "UPDATE ai_messages SET integrity_hmac = ?1 WHERE id = ?2",
                        params![tag, id],
                    )
                    .map_err(|e| e.to_string())?;
                } else {
                    log::warn!("ai message {id}: cannot decrypt at boot; leaving row flagged");
                }
                continue;
            }
            // Legacy plaintext (or mixed): decrypt any encrypted part
            // first so nothing is ever double-encrypted.
            let plain_content = match crypto.decrypt_or_legacy(CTX_MESSAGE_CONTENT, &content) {
                Ok(v) => v,
                Err(_) => {
                    log::warn!("ai message {id}: cannot decrypt at boot; leaving row flagged");
                    continue;
                }
            };
            let plain_meta = match &meta {
                None => None,
                Some(m) => match crypto.decrypt_or_legacy(CTX_MESSAGE_META, m) {
                    Ok(v) => Some(v),
                    Err(_) => {
                        log::warn!(
                            "ai message {id}: cannot decrypt meta at boot; leaving row flagged"
                        );
                        continue;
                    }
                },
            };
            let content_cipher = crypto.encrypt(CTX_MESSAGE_CONTENT, &plain_content)?;
            let meta_cipher = match &plain_meta {
                None => None,
                Some(m) => Some(crypto.encrypt(CTX_MESSAGE_META, m)?),
            };
            let tag = message_hmac(
                crypto,
                id,
                conversation_id,
                &role,
                created_at,
                &content_cipher,
                meta_cipher.as_deref(),
            );
            tx.execute(
                "UPDATE ai_messages SET content = ?1, meta = ?2, integrity_hmac = ?3 \
                 WHERE id = ?4",
                params![content_cipher, meta_cipher, tag, id],
            )
            .map_err(|e| e.to_string())?;
        }
    }

    tx.commit().map_err(|e| e.to_string())
}

/// Decrypt the Cloudflare token from a raw settings document for
/// readers that hold no Store handle (the data plane's error-page
/// suppression reads SQLite read-only). Returns `Ok(None)` when no
/// token is configured; any integrity/key problem is an error so the
/// caller keeps its last known state instead of trusting garbage.
pub fn decrypt_stored_cf_token(data_dir: &Path, doc: &Value) -> Result<Option<String>, String> {
    let Some(token) = doc
        .get(SETTINGS_CF_TOKEN_KEY)
        .and_then(|v| v.as_str())
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
    else {
        return Ok(None);
    };
    let crypto = Crypto::load_existing(data_dir)?.ok_or_else(|| {
        "encryption key is missing but a Cloudflare token is stored encrypted".to_string()
    })?;
    let tag = doc.get(SETTINGS_CF_TOKEN_HMAC_KEY).and_then(|v| v.as_str());
    Ok(Some(decrypt_secret(&crypto, CTX_CF_TOKEN, 0, &token, tag)?))
}

/// Canonical email form: trimmed + lowercased. Applied on every
/// write and lookup so case variants cannot become distinct accounts
/// (audit M24).
pub fn normalize_email(email: &str) -> String {
    email.trim().to_lowercase()
}

/// `PPM_OWNER_EMAIL` reconcile (run at store open, after the
/// first-account owner backfill): when `email` names an existing
/// user, that user becomes the sole owner (`is_owner = 1` for them,
/// `0` for everyone else) and the `admin` role is guaranteed for
/// them (appended to their roles when missing, other roles kept).
/// Returns the owner's id. When no user has that email (or the
/// value is blank), nothing changes and `Ok(None)` is returned, so
/// the backfilled owner stands. This is how an operator pins
/// ownership to a specific account regardless of creation order;
/// admins can never delete/demote/disable the owner (api.rs/ai.rs
/// guards), so the pinned account stays protected.
fn reconcile_owner_email(
    conn: &mut Connection,
    email: &str,
) -> Result<Option<i64>, String> {
    let email = normalize_email(email);
    if email.is_empty() {
        return Ok(None);
    }
    let found = conn.query_row(
        "SELECT id, roles, is_owner FROM users WHERE lower(email) = ?1 \
         ORDER BY id LIMIT 1",
        params![email],
        |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?)),
    );
    let (id, roles_s, is_owner) = match found {
        Ok(row) => row,
        Err(rusqlite::Error::QueryReturnedNoRows) => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    let mut roles: Vec<String> = serde_json::from_str(&roles_s).unwrap_or_default();
    let has_admin = roles.iter().any(|r| r == "admin");
    let owner_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM users WHERE is_owner = 1", [], |r| {
            r.get(0)
        })
        .map_err(|e| e.to_string())?;
    if is_owner != 0 && owner_count == 1 && has_admin {
        return Ok(Some(id)); // already the sole owner-admin: no writes
    }
    if !has_admin {
        roles.push("admin".to_string());
    }
    let tx = conn.transaction().map_err(|e| e.to_string())?;
    tx.execute(
        "UPDATE users SET is_owner = CASE WHEN id = ?1 THEN 1 ELSE 0 END",
        params![id],
    )
    .map_err(|e| e.to_string())?;
    if !has_admin {
        tx.execute(
            "UPDATE users SET roles = ?1, updated_at = ?2 WHERE id = ?3",
            params![serde_json::to_string(&roles).unwrap(), now_unix(), id],
        )
        .map_err(|e| e.to_string())?;
    }
    tx.commit().map_err(|e| e.to_string())?;
    Ok(Some(id))
}

impl Store {
    pub fn open(data_dir: &Path) -> Result<Store, String> {
        std::fs::create_dir_all(data_dir.join("certs")).map_err(|e| e.to_string())?;
        std::fs::create_dir_all(data_dir.join("logs")).map_err(|e| e.to_string())?;
        let mut conn =
            Connection::open(data_dir.join("database.sqlite")).map_err(|e| e.to_string())?;
        // WAL: readers (snapshot poller, CLI) never block the writer;
        // busy_timeout rides out brief external locks instead of
        // failing instantly; secure_delete zeroes freed pages so
        // deleted secrets/chats do not linger in the freelist (M18).
        conn.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000; \
             PRAGMA secure_delete=ON; PRAGMA synchronous=NORMAL;",
        )
        .map_err(|e| e.to_string())?;
        conn.execute_batch(MIGRATION).map_err(|e| e.to_string())?;
        // Columns added after the original acme_requests CREATE TABLE;
        // CREATE TABLE IF NOT EXISTS never alters an existing table, so
        // upgrade in place (idempotent via the pragma check).
        ensure_column(
            &conn,
            "acme_requests",
            "attempts",
            "ALTER TABLE acme_requests ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0",
        )?;
        ensure_column(
            &conn,
            "acme_requests",
            "next_attempt_at",
            "ALTER TABLE acme_requests ADD COLUMN next_attempt_at INTEGER NOT NULL DEFAULT 0",
        )?;
        // 2FA columns on users (added with the profile/2FA wave). The
        // users table has had created_at since the original migration,
        // so only these three need the in-place upgrade. totp_secret is
        // nullable: NULL means "no setup in progress, 2FA off".
        ensure_column(
            &conn,
            "users",
            "totp_secret",
            "ALTER TABLE users ADD COLUMN totp_secret TEXT",
        )?;
        ensure_column(
            &conn,
            "users",
            "totp_enabled",
            "ALTER TABLE users ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0",
        )?;
        ensure_column(
            &conn,
            "users",
            "recovery_codes",
            "ALTER TABLE users ADD COLUMN recovery_codes TEXT NOT NULL DEFAULT '[]'",
        )?;
        ensure_column(
            &conn,
            "users",
            "is_owner",
            "ALTER TABLE users ADD COLUMN is_owner INTEGER NOT NULL DEFAULT 0",
        )?;
        // Owner = first account ever created; backfill legacy DBs.
        conn.execute(
            "UPDATE users SET is_owner = 1 WHERE id = (SELECT MIN(id) FROM users) \
             AND NOT EXISTS (SELECT 1 FROM users WHERE is_owner = 1)",
            [],
        )
        .map_err(|e| e.to_string())?;
        // PPM_OWNER_EMAIL pins ownership to a named account (see
        // reconcile_owner_email); unset/blank/unknown email leaves
        // the backfilled owner untouched.
        if let Ok(owner_email) = std::env::var("PPM_OWNER_EMAIL") {
            match reconcile_owner_email(&mut conn, &owner_email)? {
                Some(id) => log::info!("PPM_OWNER_EMAIL: owner is user #{id}"),
                None if !normalize_email(&owner_email).is_empty() => {
                    log::warn!(
                        "PPM_OWNER_EMAIL: no user with that email; owner unchanged"
                    );
                }
                None => {}
            }
        }
        // Container memory % joined system_samples after the table
        // shipped; % of the cgroup limit, or % of host RAM when the
        // container has no memory limit (NULL only when neither is
        // known).
        ensure_column(&conn, "request_logs", "request_id",
            "ALTER TABLE request_logs ADD COLUMN request_id TEXT NOT NULL DEFAULT ''")?;
        ensure_column(&conn, "request_logs", "upstream_ms",
            "ALTER TABLE request_logs ADD COLUMN upstream_ms INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(&conn, "request_logs", "timing",
            "ALTER TABLE request_logs ADD COLUMN timing TEXT NOT NULL DEFAULT ''")?;
        ensure_column(
            &conn,
            "system_samples",
            "cont_mem_pct",
            "ALTER TABLE system_samples ADD COLUMN cont_mem_pct REAL",
        )?;
        // Proxy traffic rates joined system_samples with the
        // Monitoring network graphs; pre-existing tables upgrade in
        // place, old rows read as 0.
        ensure_column(
            &conn,
            "system_samples",
            "net_in_bps",
            "ALTER TABLE system_samples ADD COLUMN net_in_bps REAL NOT NULL DEFAULT 0",
        )?;
        ensure_column(
            &conn,
            "system_samples",
            "net_out_bps",
            "ALTER TABLE system_samples ADD COLUMN net_out_bps REAL NOT NULL DEFAULT 0",
        )?;
        // Wave J at-rest encryption: HMAC integrity columns beside
        // every encrypted field (see crypto.rs).
        ensure_column(
            &conn,
            "users",
            "totp_secret_hmac",
            "ALTER TABLE users ADD COLUMN totp_secret_hmac TEXT",
        )?;
        ensure_column(
            &conn,
            "ai_providers",
            "api_key_hmac",
            "ALTER TABLE ai_providers ADD COLUMN api_key_hmac TEXT",
        )?;
        // Dual-model assistant routing: optional vision/analysis
        // models beside the main model; old rows read as empty,
        // which preserves the previous single-model behaviour.
        ensure_column(
            &conn,
            "ai_providers",
            "vision_model",
            "ALTER TABLE ai_providers ADD COLUMN vision_model TEXT NOT NULL DEFAULT ''",
        )?;
        ensure_column(
            &conn,
            "ai_providers",
            "analysis_model",
            "ALTER TABLE ai_providers ADD COLUMN analysis_model TEXT NOT NULL DEFAULT ''",
        )?;
        ensure_column(
            &conn,
            "ai_conversations",
            "title_hmac",
            "ALTER TABLE ai_conversations ADD COLUMN title_hmac TEXT",
        )?;
        ensure_column(
            &conn,
            "ai_messages",
            "integrity_hmac",
            "ALTER TABLE ai_messages ADD COLUMN integrity_hmac TEXT",
        )?;
        // Load (or, only when nothing is encrypted yet, generate) the
        // at-rest key, then migrate legacy plaintext in place. A
        // missing/wrong key for an already-encrypted database is a
        // loud boot error, never a silent plaintext fallback.
        let has_encrypted = database_has_encrypted_data(&conn)?;
        let crypto = Crypto::load_or_create(data_dir, !has_encrypted)?;
        migrate_encryption(&mut conn, &crypto)?;
        // Purge freelist pages once at boot: legacy plaintext that the
        // encryption migration replaced in place must not remain
        // recoverable from the raw file (M18). secure_delete=ON keeps
        // future deletions clean; VACUUM handles the existing pages.
        let freelist: i64 = conn
            .query_row("PRAGMA freelist_count", [], |r| r.get(0))
            .unwrap_or(0);
        if freelist > 0 {
            if let Err(e) = conn.execute_batch("VACUUM") {
                log::warn!("boot VACUUM failed (freelist={freelist}): {e}");
            }
        }
        Ok(Store {
            conn: Mutex::new(conn),
            data_dir: data_dir.to_path_buf(),
            crypto,
            mutation: (Mutex::new(MutationState::default()), Condvar::new()),
            snapshot_lock: Mutex::new(()),
        })
    }

    /// Consistent SQLite snapshot for internal backup (VACUUM INTO
    /// under the connection lock; WAL-safe).
    pub fn backup_snapshot(&self, path: &Path) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        let _ = std::fs::remove_file(path);
        conn.execute("VACUUM INTO ?1", params![path.to_string_lossy()])
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    // ---- generic entity CRUD (JSON docs) ----

    /// All documents of a kind. A corrupt (unparseable / non-object)
    /// stored document is an error, not a `null` placeholder: callers
    /// that round-trip list output into writes must never be handed a
    /// fabricated empty document to overwrite the real one with.
    pub fn list(&self, kind: Kind) -> Result<Vec<Value>, String> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(&format!("SELECT id, doc FROM {} ORDER BY id", kind.table()))
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for row in rows {
            let (id, doc) = row.map_err(|e| e.to_string())?;
            out.push(parse_stored_doc(kind, id, &doc)?);
        }
        Ok(out)
    }

    pub fn get(&self, kind: Kind, id: i64) -> Result<Option<Value>, String> {
        let conn = self.conn.lock().unwrap();
        let doc: Option<String> = match conn.query_row(
            &format!("SELECT doc FROM {} WHERE id = ?1", kind.table()),
            params![id],
            |r| r.get(0),
        ) {
            Ok(d) => Some(d),
            Err(rusqlite::Error::QueryReturnedNoRows) => None,
            Err(e) => return Err(e.to_string()),
        };
        match doc {
            None => Ok(None),
            Some(d) => Ok(Some(parse_stored_doc(kind, id, &d)?)),
        }
    }

    /// Insert a doc whose "id" field is ignored; returns the new id with
    /// the stored doc (id/enabled/timestamps filled by the caller via
    /// `prepare_doc` before insert, id patched in afterwards).
    pub fn insert(&self, kind: Kind, doc: &Value, enabled: bool) -> Result<i64, String> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            &format!(
                "INSERT INTO {} (doc, enabled) VALUES (?1, ?2)",
                kind.table()
            ),
            params![doc.to_string(), enabled as i64],
        )
        .map_err(|e| e.to_string())?;
        Ok(conn.last_insert_rowid())
    }

    /// Hold across a compound read-modify-write so no other mutation
    /// (host edit, one-click SSL, ACME publish, settings merge) can
    /// interleave and be silently overwritten. Reentrant on the same
    /// thread. Never hold across an `.await` or a network call.
    pub fn lock_mutations(&self) -> MutationGuard<'_> {
        let (lock, cvar) = &self.mutation;
        let me = std::thread::current().id();
        let mut state = lock.lock().unwrap();
        loop {
            match state.owner {
                None => {
                    state.owner = Some(me);
                    state.depth = 1;
                    break;
                }
                Some(owner) if owner == me => {
                    state.depth += 1;
                    break;
                }
                Some(_) => {
                    state = cvar.wait(state).unwrap();
                }
            }
        }
        MutationGuard { store: self }
    }

    /// Insert and stamp the assigned id into the stored doc under one
    /// connection-lock hold: no reader can observe the placeholder
    /// id, and no concurrent update can be clobbered by `patch_id`.
    pub fn insert_with_id(&self, kind: Kind, doc: &Value, enabled: bool) -> Result<i64, String> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            &format!(
                "INSERT INTO {} (doc, enabled) VALUES (?1, ?2)",
                kind.table()
            ),
            params![doc.to_string(), enabled as i64],
        )
        .map_err(|e| e.to_string())?;
        let id = conn.last_insert_rowid();
        let mut stored = doc.clone();
        stored["id"] = Value::from(id);
        conn.execute(
            &format!("UPDATE {} SET doc = ?1 WHERE id = ?2", kind.table()),
            params![stored.to_string(), id],
        )
        .map_err(|e| e.to_string())?;
        Ok(id)
    }

    pub fn update(&self, kind: Kind, id: i64, doc: &Value, enabled: bool) -> Result<bool, String> {
        let conn = self.conn.lock().unwrap();
        let n = conn
            .execute(
                &format!(
                    "UPDATE {} SET doc = ?1, enabled = ?2 WHERE id = ?3",
                    kind.table()
                ),
                params![doc.to_string(), enabled as i64, id],
            )
            .map_err(|e| e.to_string())?;
        Ok(n > 0)
    }

    /// Compare-and-swap update: writes only when the stored document
    /// still equals `expected` (the value the caller read and based
    /// its edit on). Returns false on a concurrent change, so the
    /// caller can re-read and retry instead of losing that change.
    pub fn update_cas(
        &self,
        kind: Kind,
        id: i64,
        expected: &Value,
        doc: &Value,
        enabled: bool,
    ) -> Result<bool, String> {
        let conn = self.conn.lock().unwrap();
        let raw: Option<String> = conn
            .query_row(
                &format!("SELECT doc FROM {} WHERE id = ?1", kind.table()),
                params![id],
                |r| r.get(0),
            )
            .ok();
        let Some(raw) = raw else { return Ok(false) };
        // Corrupt stored doc: error, never a CAS "success" that
        // overwrites it with the caller's document.
        let current: Value = parse_stored_doc(kind, id, &raw)?;
        if &current != expected {
            return Ok(false);
        }
        let n = conn
            .execute(
                &format!(
                    "UPDATE {} SET doc = ?1, enabled = ?2 WHERE id = ?3",
                    kind.table()
                ),
                params![doc.to_string(), enabled as i64, id],
            )
            .map_err(|e| e.to_string())?;
        Ok(n > 0)
    }

    /// Patch the stored doc's "id" after insert (docs are inserted before
    /// the rowid exists).
    pub fn patch_id(&self, kind: Kind, id: i64) -> Result<(), String> {
        if let Some(mut doc) = self.get(kind, id)? {
            doc["id"] = Value::from(id);
            let enabled = doc["enabled"].as_bool().unwrap_or(true);
            self.update(kind, id, &doc, enabled)?;
        }
        Ok(())
    }

    pub fn delete(&self, kind: Kind, id: i64) -> Result<bool, String> {
        let conn = self.conn.lock().unwrap();
        let n = conn
            .execute(
                &format!("DELETE FROM {} WHERE id = ?1", kind.table()),
                params![id],
            )
            .map_err(|e| e.to_string())?;
        Ok(n > 0)
    }

    pub fn toggle(&self, kind: Kind, id: i64) -> Result<Option<bool>, String> {
        // Read-modify-write under one connection-lock hold: two
        // concurrent toggles flip twice, never read the same state.
        let conn = self.conn.lock().unwrap();
        let raw: Option<String> = conn
            .query_row(
                &format!("SELECT doc FROM {} WHERE id = ?1", kind.table()),
                params![id],
                |r| r.get(0),
            )
            .ok();
        let Some(raw) = raw else { return Ok(None) };
        // Corrupt stored doc: refuse — toggling must not replace the
        // real document with `{enabled, updated_at}`.
        let mut doc: Value = parse_stored_doc(kind, id, &raw)?;
        let new_state = !doc["enabled"].as_bool().unwrap_or(true);
        doc["enabled"] = Value::from(new_state);
        doc["updated_at"] = Value::from(now_unix());
        conn.execute(
            &format!(
                "UPDATE {} SET doc = ?1, enabled = ?2 WHERE id = ?3",
                kind.table()
            ),
            params![doc.to_string(), new_state as i64, id],
        )
        .map_err(|e| e.to_string())?;
        Ok(Some(new_state))
    }

    pub fn count(&self, kind: Kind) -> Result<i64, String> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(&format!("SELECT COUNT(*) FROM {}", kind.table()), [], |r| {
            r.get(0)
        })
        .map_err(|e| e.to_string())
    }

    // ---- users ----

    pub fn user_count(&self) -> Result<i64, String> {
        let conn = self.conn.lock().unwrap();
        conn.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))
            .map_err(|e| e.to_string())
    }

    /// Atomically create the very first user (setup). The emptiness check
    /// and the insert happen under a single lock acquisition, so two
    /// concurrent setup calls cannot both succeed (SECURITY-REVIEW #7).
    /// Returns Ok(None) when a user already exists.
    pub fn create_first_user(
        &self,
        email: &str,
        name: &str,
        password_hash: &str,
        roles: &[String],
    ) -> Result<Option<i64>, String> {
        let conn = self.conn.lock().unwrap();
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        if count > 0 {
            return Ok(None);
        }
        let now = now_unix();
        conn.execute(
            "INSERT INTO users (email, name, password_hash, roles, enabled, created_at, updated_at, is_owner)
             VALUES (?1, ?2, ?3, ?4, 1, ?5, ?5, 1)",
            params![
                normalize_email(email),
                name,
                password_hash,
                serde_json::to_string(roles).unwrap(),
                now
            ],
        )
        .map_err(|e| e.to_string())?;
        Ok(Some(conn.last_insert_rowid()))
    }

    pub fn create_user(
        &self,
        email: &str,
        name: &str,
        password_hash: &str,
        roles: &[String],
    ) -> Result<i64, String> {
        let conn = self.conn.lock().unwrap();
        let now = now_unix();
        conn.execute(
            "INSERT INTO users (email, name, password_hash, roles, enabled, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, 1, ?5, ?5)",
            params![
                normalize_email(email),
                name,
                password_hash,
                serde_json::to_string(roles).unwrap(),
                now
            ],
        )
        .map_err(|e| e.to_string())?;
        Ok(conn.last_insert_rowid())
    }

    #[allow(clippy::type_complexity)]
    fn row_to_raw_user(
        row: &rusqlite::Row,
    ) -> rusqlite::Result<(
        i64,
        String,
        String,
        String,
        String,
        i64,
        i64,
        i64,
        Option<String>,
        i64,
        String,
        Option<String>,
        i64,
    )> {
        Ok((
            row.get(0)?,
            row.get(1)?,
            row.get(2)?,
            row.get(3)?,
            row.get(4)?,
            row.get(5)?,
            row.get(6)?,
            row.get(7)?,
            row.get(8)?,
            row.get(9)?,
            row.get(10)?,
            row.get(11)?,
            row.get(12)?,
        ))
    }

    #[allow(clippy::type_complexity)]
    fn decode_user(
        &self,
        raw: (
            i64,
            String,
            String,
            String,
            String,
            i64,
            i64,
            i64,
            Option<String>,
            i64,
            String,
            Option<String>,
            i64,
        ),
    ) -> Result<UserRow, String> {
        let (
            id,
            email,
            name,
            roles_s,
            password_hash,
            enabled,
            created_at,
            updated_at,
            totp_secret,
            totp_enabled,
            recovery_codes,
            totp_secret_hmac,
            is_owner,
        ) = raw;
        // TOTP secret is encrypted at rest; a tampered/wrong-key row
        // is a clear error, never a plaintext fallback.
        let totp_secret = match totp_secret {
            None => None,
            Some(secret) if secret.is_empty() => None,
            Some(secret) => Some(decrypt_secret(
                &self.crypto,
                CTX_TOTP_SECRET,
                id,
                &secret,
                totp_secret_hmac.as_deref(),
            )?),
        };
        Ok(UserRow {
            id,
            email,
            name,
            password_hash,
            roles: serde_json::from_str(&roles_s).unwrap_or_default(),
            enabled: enabled != 0,
            created_at,
            updated_at,
            totp_secret,
            totp_enabled: totp_enabled != 0,
            recovery_codes,
            is_owner: is_owner != 0,
        })
    }

    const USER_COLS: &'static str =
        "id, email, name, roles, password_hash, enabled, created_at, updated_at, \
         totp_secret, totp_enabled, recovery_codes, totp_secret_hmac, is_owner";

    pub fn user_by_email(&self, email: &str) -> Result<Option<UserRow>, String> {
        let conn = self.conn.lock().unwrap();
        let r = conn.query_row(
            &format!(
                "SELECT {} FROM users WHERE lower(email) = ?1",
                Self::USER_COLS
            ),
            params![normalize_email(email)],
            Self::row_to_raw_user,
        );
        match r {
            Ok(raw) => Ok(Some(self.decode_user(raw)?)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }

    pub fn user_by_id(&self, id: i64) -> Result<Option<UserRow>, String> {
        let conn = self.conn.lock().unwrap();
        let r = conn.query_row(
            &format!("SELECT {} FROM users WHERE id = ?1", Self::USER_COLS),
            params![id],
            Self::row_to_raw_user,
        );
        match r {
            Ok(raw) => Ok(Some(self.decode_user(raw)?)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }

    pub fn list_users(&self) -> Result<Vec<UserRow>, String> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(&format!(
                "SELECT {} FROM users ORDER BY id",
                Self::USER_COLS
            ))
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], Self::row_to_raw_user)
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            out.push(self.decode_user(r.map_err(|e| e.to_string())?)?);
        }
        Ok(out)
    }

    pub fn update_user(
        &self,
        id: i64,
        name: &str,
        roles: &[String],
        password_hash: Option<&str>,
    ) -> Result<bool, String> {
        let conn = self.conn.lock().unwrap();
        let roles_s = serde_json::to_string(roles).unwrap();
        let n = match password_hash {
            Some(h) => conn.execute(
                "UPDATE users SET name = ?1, roles = ?2, password_hash = ?3, updated_at = ?4 WHERE id = ?5",
                params![name, roles_s, h, now_unix(), id],
            ),
            None => conn.execute(
                "UPDATE users SET name = ?1, roles = ?2, updated_at = ?3 WHERE id = ?4",
                params![name, roles_s, now_unix(), id],
            ),
        }
        .map_err(|e| e.to_string())?;
        Ok(n > 0)
    }

    pub fn delete_user(&self, id: i64) -> Result<bool, String> {
        let conn = self.conn.lock().unwrap();
        let n = conn
            .execute("DELETE FROM users WHERE id = ?1", params![id])
            .map_err(|e| e.to_string())?;
        Ok(n > 0)
    }

    pub fn toggle_user(&self, id: i64) -> Result<Option<bool>, String> {
        let conn = self.conn.lock().unwrap();
        let cur: Option<i64> = conn
            .query_row(
                "SELECT enabled FROM users WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .ok();
        match cur {
            None => Ok(None),
            Some(e) => {
                let new_state = e == 0;
                conn.execute(
                    "UPDATE users SET enabled = ?1, updated_at = ?2 WHERE id = ?3",
                    params![new_state as i64, now_unix(), id],
                )
                .map_err(|e| e.to_string())?;
                Ok(Some(new_state))
            }
        }
    }

    // ---- profile + 2FA (self-service, current user only) ----

    /// Update the user's own name/email. Email uniqueness is enforced by
    /// the UNIQUE column constraint; the API maps that error to 409.
    pub fn update_profile(&self, id: i64, name: &str, email: &str) -> Result<bool, String> {
        let conn = self.conn.lock().unwrap();
        let n = conn
            .execute(
                "UPDATE users SET name = ?1, email = ?2, updated_at = ?3 WHERE id = ?4",
                params![name, normalize_email(email), now_unix(), id],
            )
            .map_err(|e| e.to_string())?;
        Ok(n > 0)
    }

    pub fn update_password_hash(&self, id: i64, password_hash: &str) -> Result<bool, String> {
        let conn = self.conn.lock().unwrap();
        let n = conn
            .execute(
                "UPDATE users SET password_hash = ?1, updated_at = ?2 WHERE id = ?3",
                params![password_hash, now_unix(), id],
            )
            .map_err(|e| e.to_string())?;
        Ok(n > 0)
    }

    /// Store a pending TOTP secret (setup step). `totp_enabled` is left
    /// untouched: the secret cannot complete a login until enable.
    pub fn user_set_totp_pending(&self, id: i64, secret: &str) -> Result<bool, String> {
        let (cipher, tag) = encrypt_secret(&self.crypto, CTX_TOTP_SECRET, id, secret)?;
        let conn = self.conn.lock().unwrap();
        let n = conn
            .execute(
                "UPDATE users SET totp_secret = ?1, totp_secret_hmac = ?2,                  updated_at = ?3 WHERE id = ?4",
                params![cipher, tag, now_unix(), id],
            )
            .map_err(|e| e.to_string())?;
        Ok(n > 0)
    }

    /// Activate 2FA and store the recovery-code hashes in one write.
    pub fn user_enable_totp(&self, id: i64, recovery_codes_json: &str) -> Result<bool, String> {
        let conn = self.conn.lock().unwrap();
        let n = conn
            .execute(
                "UPDATE users SET totp_enabled = 1, recovery_codes = ?1, updated_at = ?2
                 WHERE id = ?3",
                params![recovery_codes_json, now_unix(), id],
            )
            .map_err(|e| e.to_string())?;
        Ok(n > 0)
    }

    /// Disable 2FA completely: flag, secret and recovery codes cleared.
    pub fn user_disable_totp(&self, id: i64) -> Result<bool, String> {
        let conn = self.conn.lock().unwrap();
        let n = conn
            .execute(
                "UPDATE users SET totp_enabled = 0, totp_secret = NULL, \
                 totp_secret_hmac = NULL, recovery_codes = '[]', updated_at = ?1 \
                 WHERE id = ?2",
                params![now_unix(), id],
            )
            .map_err(|e| e.to_string())?;
        Ok(n > 0)
    }

    pub fn user_set_recovery_codes(
        &self,
        id: i64,
        recovery_codes_json: &str,
    ) -> Result<bool, String> {
        let conn = self.conn.lock().unwrap();
        let n = conn
            .execute(
                "UPDATE users SET recovery_codes = ?1, updated_at = ?2 WHERE id = ?3",
                params![recovery_codes_json, now_unix(), id],
            )
            .map_err(|e| e.to_string())?;
        Ok(n > 0)
    }

    /// Atomically consume one recovery code: read, match and removal
    /// happen under a single connection-lock hold, and the UPDATE is
    /// additionally CAS-guarded on the exact stored value read, so
    /// two concurrent logins presenting the same code cannot both
    /// succeed (the previous read-snapshot-then-write flow could).
    /// Returns Ok(true) exactly once per code. A corrupt stored
    /// recovery-code list is an error, never "no codes".
    pub fn user_consume_recovery_code(&self, id: i64, code: &str) -> Result<bool, String> {
        let conn = self.conn.lock().unwrap();
        let stored: Option<String> = match conn.query_row(
            "SELECT recovery_codes FROM users WHERE id = ?1",
            params![id],
            |r| r.get(0),
        ) {
            Ok(v) => Some(v),
            Err(rusqlite::Error::QueryReturnedNoRows) => None,
            Err(e) => return Err(e.to_string()),
        };
        let Some(stored) = stored else {
            return Ok(false);
        };
        let mut hashes: Vec<String> = serde_json::from_str(&stored).map_err(|e| {
            format!("user #{id}: stored recovery codes are corrupt ({e}); refusing to use them")
        })?;
        let Some(idx) = crate::totp::recovery_code_index(&hashes, code) else {
            return Ok(false);
        };
        hashes.remove(idx);
        let next = serde_json::to_string(&hashes).unwrap();
        let n = conn
            .execute(
                "UPDATE users SET recovery_codes = ?1, updated_at = ?2 \
                 WHERE id = ?3 AND recovery_codes = ?4",
                params![next, now_unix(), id, stored],
            )
            .map_err(|e| e.to_string())?;
        Ok(n == 1)
    }

    // ---- audit + settings ----

    pub fn audit(&self, user_id: i64, action: &str, resource: &str, resource_id: i64) {
        match self.conn.lock() {
            Ok(conn) => {
                if let Err(e) = conn.execute(
                    "INSERT INTO audit_log (user_id, action, resource, resource_id, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![user_id, action, resource, resource_id, now_unix()],
                ) {
                    log::warn!("audit write failed ({action}/{resource}/{resource_id}): {e}");
                }
            }
            Err(e) => log::warn!("audit lock poisoned ({action}/{resource}): {e}"),
        }
    }

    /// Non-blocking DB liveness probe for /api/health: false when the
    /// connection mutex is held (long write / external lock queue) or
    /// a trivial query fails, so health reflects a locked DB (M17)
    /// instead of reporting ok after a 15s queue.
    pub fn health_check(&self) -> bool {
        match self.conn.try_lock() {
            Ok(conn) => conn
                .query_row("SELECT 1", [], |r| r.get::<_, i64>(0))
                .is_ok(),
            Err(_) => false,
        }
    }

    pub fn audit_list(&self, limit: i64) -> Result<Vec<Value>, String> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT id, user_id, action, resource, resource_id, created_at
                 FROM audit_log ORDER BY id DESC LIMIT ?1",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![limit], |r| {
                Ok(serde_json::json!({
                    "id": r.get::<_, i64>(0)?,
                    "user_id": r.get::<_, i64>(1)?,
                    "action": r.get::<_, String>(2)?,
                    "resource": r.get::<_, String>(3)?,
                    "resource_id": r.get::<_, i64>(4)?,
                    "created_at": r.get::<_, i64>(5)?,
                }))
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    /// Count audit entries with one action since a unix timestamp
    /// (security checks: failed 2FA logins in the last 24h).
    pub fn audit_action_count_since(&self, action: &str, since: i64) -> Result<i64, String> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT COUNT(*) FROM audit_log WHERE action = ?1 AND created_at >= ?2",
            params![action, since],
            |r| r.get(0),
        )
        .map_err(|e| e.to_string())
    }

    /// (total, 5xx) request-log counts since a unix timestamp
    /// (security checks: 24h error rate).
    pub fn request_logs_window_stats(&self, since: i64) -> Result<(i64, i64), String> {
        let conn = self.conn.lock().unwrap();
        let total: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM request_logs WHERE created_at >= ?1",
                params![since],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        let s5xx: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM request_logs
                 WHERE created_at >= ?1 AND status >= 500 AND status <= 599",
                params![since],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        Ok((total, s5xx))
    }

    // ---- request logs (data-plane traffic, see reqlog.rs) ----

    /// Batch-insert captured requests in one transaction. Called only
    /// by the reqlog writer task.
    pub fn request_logs_insert(&self, rows: &[crate::reqlog::RequestLog]) -> Result<(), String> {
        if rows.is_empty() {
            return Ok(());
        }
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction().map_err(|e| e.to_string())?;
        {
            let mut stmt = tx
                .prepare(
                    "INSERT INTO request_logs
                     (created_at, method, host, path, status, latency_ms,
                      response_bytes, client_ip, upstream, user_agent, request_id, upstream_ms, timing)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                )
                .map_err(|e| e.to_string())?;
            for r in rows {
                stmt.execute(params![
                    r.created_at,
                    r.method,
                    r.host,
                    r.path,
                    r.status,
                    r.latency_ms,
                    r.response_bytes,
                    r.client_ip,
                    r.upstream,
                    r.user_agent,
                    r.request_id,
                    r.upstream_ms,
                    r.timing,
                ])
                .map_err(|e| e.to_string())?;
            }
        }
        tx.commit().map_err(|e| e.to_string())
    }

    /// Retention: delete the oldest rows (in chunks of 1000) until at
    /// most `max_rows` remain.
    pub fn request_logs_clear(&self) -> Result<i64, String> {
        let conn = self.conn.lock().unwrap();
        let n = conn.execute("DELETE FROM request_logs", []).map_err(|e| e.to_string())?;
        Ok(n as i64)
    }

    pub fn request_logs_prune(&self, max_rows: i64) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        let total: i64 = conn
            .query_row("SELECT COUNT(*) FROM request_logs", [], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        let mut excess = total - max_rows;
        while excess > 0 {
            let chunk = excess.min(1000);
            conn.execute(
                "DELETE FROM request_logs WHERE id IN
                 (SELECT id FROM request_logs ORDER BY id ASC LIMIT ?1)",
                params![chunk],
            )
            .map_err(|e| e.to_string())?;
            excess -= chunk;
        }
        Ok(())
    }

    /// One page of request logs (newest first) plus the total count for
    /// the same filter set.
    pub fn request_logs_query(
        &self,
        query: &crate::reqlog::RequestLogQuery,
    ) -> Result<(Vec<Value>, i64), String> {
        let (where_sql, values) = query.where_clause();
        let conn = self.conn.lock().unwrap();
        let total: i64 = conn
            .query_row(
                &format!("SELECT COUNT(*) FROM request_logs{where_sql}"),
                rusqlite::params_from_iter(values.iter()),
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        let offset = (query.page - 1) * query.page_size;
        let mut all_values: Vec<rusqlite::types::Value> = values;
        all_values.push(rusqlite::types::Value::Integer(query.page_size));
        all_values.push(rusqlite::types::Value::Integer(offset));
        let mut stmt = conn
            .prepare(&format!(
                "SELECT id, created_at, method, host, path, status, latency_ms,
                        response_bytes, client_ip, upstream, user_agent, request_id, upstream_ms, timing
                 FROM request_logs{where_sql}
                 ORDER BY id DESC LIMIT ? OFFSET ?"
            ))
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(rusqlite::params_from_iter(all_values.iter()), |r| {
                Ok(serde_json::json!({
                    "id": r.get::<_, i64>(0)?,
                    "created_at": r.get::<_, i64>(1)?,
                    "method": r.get::<_, String>(2)?,
                    "host": r.get::<_, String>(3)?,
                    "path": r.get::<_, String>(4)?,
                    "status": r.get::<_, i64>(5)?,
                    "latency_ms": r.get::<_, i64>(6)?,
                    "response_bytes": r.get::<_, i64>(7)?,
                    "client_ip": r.get::<_, String>(8)?,
                    "upstream": r.get::<_, String>(9)?,
                    "user_agent": r.get::<_, String>(10)?,
                    "request_id": r.get::<_, String>(11)?,
                    "upstream_ms": r.get::<_, i64>(12)?,
                    "timing": r.get::<_, String>(13)?,
                }))
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| e.to_string())?);
        }
        Ok((out, total))
    }

    /// Aggregate counters over the retained rows. `today` counts rows
    /// since the UTC day boundary `day_start` (unix seconds).
    pub fn request_logs_stats(&self, day_start: i64) -> Result<Value, String> {
        let conn = self.conn.lock().unwrap();
        let one = |sql: &str, p: &[&dyn rusqlite::ToSql]| -> Result<i64, String> {
            conn.query_row(sql, p, |r| r.get(0))
                .map_err(|e| e.to_string())
        };
        let total = one("SELECT COUNT(*) FROM request_logs", &[])?;
        let today = one(
            "SELECT COUNT(*) FROM request_logs WHERE created_at >= ?1",
            &[&day_start],
        )?;
        let class = |lo: i64, hi: i64| -> Result<i64, String> {
            one(
                "SELECT COUNT(*) FROM request_logs WHERE status >= ?1 AND status <= ?2",
                &[&lo, &hi],
            )
        };
        let avg: f64 = conn
            .query_row(
                "SELECT COALESCE(AVG(latency_ms), 0) FROM request_logs",
                [],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        Ok(serde_json::json!({
            "total": total,
            "today": today,
            "s2xx": class(200, 299)?,
            "s3xx": class(300, 399)?,
            "s4xx": class(400, 499)?,
            "s5xx": class(500, 599)?,
            "avg_latency_ms": avg,
        }))
    }

    // ---- system samples (resource history, see api::sysstat) ----

    /// Persist one resource sample. Called only by the sampler task
    /// in main.rs (every 10 seconds).
    pub fn system_sample_insert(&self, s: &SystemSample) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO system_samples
             (created_at, host_cpu, host_mem_pct, disk_pct, load1, cont_cpu, cont_rss, cont_mem_pct,
              net_in_bps, net_out_bps)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                s.created_at,
                s.host_cpu,
                s.host_mem_pct,
                s.disk_pct,
                s.load1,
                s.cont_cpu,
                s.cont_rss,
                s.cont_mem_pct,
                s.net_in_bps,
                s.net_out_bps
            ],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Samples at or after `since_unix`, oldest first. When
    /// `bucket_seconds > 0`, samples are averaged into buckets aligned
    /// to unix-epoch multiples of the bucket size and `ts` is the
    /// bucket start; otherwise rows are the raw samples.
    pub fn system_samples_query(
        &self,
        since_unix: i64,
        bucket_seconds: i64,
    ) -> Result<Vec<SystemSampleRow>, String> {
        let conn = self.conn.lock().unwrap();
        let map = |r: &rusqlite::Row<'_>| {
            Ok(SystemSampleRow {
                ts: r.get(0)?,
                host_cpu: r.get(1)?,
                host_mem_pct: r.get(2)?,
                disk_pct: r.get(3)?,
                load1: r.get(4)?,
                cont_cpu: r.get(5)?,
                cont_rss: r.get(6)?,
                cont_mem_pct: r.get(7)?,
                net_in_bps: r.get(8)?,
                net_out_bps: r.get(9)?,
            })
        };
        let mut out = Vec::new();
        if bucket_seconds > 0 {
            let mut stmt = conn
                .prepare(
                    "SELECT (created_at / ?2) * ?2 AS ts,
                            AVG(host_cpu), AVG(host_mem_pct), AVG(disk_pct),
                            AVG(load1), AVG(cont_cpu),
                            CAST(AVG(cont_rss) AS INTEGER), AVG(cont_mem_pct),
                            AVG(net_in_bps), AVG(net_out_bps)
                     FROM system_samples
                     WHERE created_at >= ?1
                     GROUP BY created_at / ?2
                     ORDER BY ts ASC",
                )
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map(params![since_unix, bucket_seconds], map)
                .map_err(|e| e.to_string())?;
            for r in rows {
                out.push(r.map_err(|e| e.to_string())?);
            }
        } else {
            let mut stmt = conn
                .prepare(
                    "SELECT created_at, host_cpu, host_mem_pct, disk_pct,
                            load1, cont_cpu, cont_rss, cont_mem_pct,
                            net_in_bps, net_out_bps
                     FROM system_samples
                     WHERE created_at >= ?1
                     ORDER BY created_at ASC",
                )
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map(params![since_unix], map)
                .map_err(|e| e.to_string())?;
            for r in rows {
                out.push(r.map_err(|e| e.to_string())?);
            }
        }
        Ok(out)
    }

    /// Retention: drop samples older than `older_than` (unix seconds).
    pub fn system_samples_prune(&self, older_than: i64) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "DELETE FROM system_samples WHERE created_at < ?1",
            params![older_than],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    // ---- performance-test runs (see perf.rs) ----

    /// Persist one run summary; history is capped at the newest 200
    /// rows so the table cannot grow without bound.
    pub fn perf_run_insert(&self, run: &PerfRun) -> Result<i64, String> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO perf_runs (target_label, requests, concurrency, duration_ms,
                                    success, failed, avg_ms, p95_ms, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                run.target_label,
                run.requests,
                run.concurrency,
                run.duration_ms,
                run.success,
                run.failed,
                run.avg_ms,
                run.p95_ms,
                run.created_at
            ],
        )
        .map_err(|e| e.to_string())?;
        let id = conn.last_insert_rowid();
        conn.execute(
            "DELETE FROM perf_runs WHERE id NOT IN \
             (SELECT id FROM perf_runs ORDER BY id DESC LIMIT 200)",
            [],
        )
        .map_err(|e| e.to_string())?;
        Ok(id)
    }

    pub fn perf_runs_list(&self, limit: i64) -> Result<Vec<Value>, String> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT id, target_label, requests, concurrency, duration_ms,
                        success, failed, avg_ms, p95_ms, created_at
                 FROM perf_runs ORDER BY id DESC LIMIT ?1",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![limit], |r| {
                Ok(serde_json::json!({
                    "id": r.get::<_, i64>(0)?,
                    "target_label": r.get::<_, String>(1)?,
                    "requests": r.get::<_, i64>(2)?,
                    "concurrency": r.get::<_, i64>(3)?,
                    "duration_ms": r.get::<_, f64>(4)?,
                    "success": r.get::<_, i64>(5)?,
                    "failed": r.get::<_, i64>(6)?,
                    "avg_ms": r.get::<_, f64>(7)?,
                    "p95_ms": r.get::<_, f64>(8)?,
                    "created_at": r.get::<_, i64>(9)?,
                }))
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    /// Settings document with secrets decrypted for internal callers.
    /// The raw stored form holds the Cloudflare token as `enc:v1:`
    /// ciphertext plus its HMAC and the encryption key-check; both
    /// companion keys are stripped here and never leave the store.
    /// (The API layer additionally strips the token itself.)
    pub fn settings_get(&self) -> Result<Value, String> {
        let conn = self.conn.lock().unwrap();
        self.settings_get_locked(&conn)
    }

    fn settings_get_locked(&self, conn: &Connection) -> Result<Value, String> {
        // Corrupt settings fail closed (error), never {} / null:
        // every caller that merges and writes back would otherwise
        // destroy the stored token/session versions in one save.
        let mut doc = raw_settings_doc_checked(conn)?;
        if let Some(obj) = doc.as_object_mut() {
            let tag = obj
                .remove(SETTINGS_CF_TOKEN_HMAC_KEY)
                .and_then(|v| v.as_str().map(|s| s.to_string()));
            obj.remove(SETTINGS_KEY_CHECK_KEY);
            if let Some(token) = obj.get(SETTINGS_CF_TOKEN_KEY).cloned() {
                match token.as_str() {
                    Some(token) if !token.is_empty() => {
                        let plain =
                            decrypt_secret(&self.crypto, CTX_CF_TOKEN, 0, token, tag.as_deref())?;
                        obj.insert(SETTINGS_CF_TOKEN_KEY.to_string(), Value::String(plain));
                    }
                    Some(_) => {
                        obj.remove(SETTINGS_CF_TOKEN_KEY);
                    }
                    None => {
                        return Err(
                            "integrity check failed for settings.cf_api_token: not a string"
                                .to_string(),
                        );
                    }
                }
            }
        }
        Ok(doc)
    }

    /// Persist the settings document, encrypting the Cloudflare token
    /// (callers pass it in plaintext, as `settings_get` returned it)
    /// and preserving the encryption key-check across the
    /// get-modify-put cycle every caller uses.
    pub fn settings_put(&self, value: &Value) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        self.settings_put_locked(&conn, value)
    }

    /// Atomic settings read-modify-write: `f` edits the decrypted
    /// document and the result is persisted, all under one
    /// connection-lock hold, so concurrent merges (panel domain,
    /// Cloudflare token, session revocation, assistant) cannot lose
    /// each other's keys. `f` must only edit the document — calling
    /// other Store methods inside it would deadlock.
    pub fn settings_mutate<F>(&self, f: F) -> Result<Value, String>
    where
        F: FnOnce(&mut Value) -> Result<(), String>,
    {
        let conn = self.conn.lock().unwrap();
        // settings_get_locked already fails closed on a corrupt doc;
        // never coerce a non-object to {} here (destructive overwrite).
        let mut doc = self.settings_get_locked(&conn)?;
        f(&mut doc)?;
        self.settings_put_locked(&conn, &doc)?;
        self.settings_get_locked(&conn)
    }

    fn settings_put_locked(&self, conn: &Connection, value: &Value) -> Result<(), String> {
        let mut doc = value.clone();
        let obj = doc
            .as_object_mut()
            .ok_or_else(|| "settings document must be a JSON object".to_string())?;
        // Caller-supplied companion keys are never trusted.
        obj.remove(SETTINGS_CF_TOKEN_HMAC_KEY);
        obj.remove(SETTINGS_KEY_CHECK_KEY);
        match obj.get(SETTINGS_CF_TOKEN_KEY).cloned() {
            None => {}
            Some(Value::Null) => {
                obj.remove(SETTINGS_CF_TOKEN_KEY);
            }
            Some(Value::String(token)) if token.is_empty() => {
                obj.remove(SETTINGS_CF_TOKEN_KEY);
            }
            Some(Value::String(token)) => {
                let (cipher, tag) = encrypt_secret(&self.crypto, CTX_CF_TOKEN, 0, &token)?;
                obj.insert(SETTINGS_CF_TOKEN_KEY.to_string(), Value::String(cipher));
                obj.insert(
                    SETTINGS_CF_TOKEN_HMAC_KEY.to_string(),
                    Value::String(tag.expect("non-empty secret has a tag")),
                );
            }
            Some(_) => {
                return Err("settings cf_api_token must be a string".to_string());
            }
        }
        // Refuse to overwrite a corrupt existing document.
        let existing = raw_settings_doc_checked(conn)?;
        if let Some(check) = existing
            .get(SETTINGS_KEY_CHECK_KEY)
            .and_then(|v| v.as_str())
        {
            if !self.crypto.verify_key_check(check) {
                return Err(
                    "encryption key does not match this database (key-check failed)".to_string(),
                );
            }
        }
        if let Some(obj) = doc.as_object_mut() {
            obj.insert(
                SETTINGS_KEY_CHECK_KEY.to_string(),
                Value::String(self.crypto.key_check()),
            );
        }
        conn.execute(
            "INSERT INTO settings (key, value) VALUES ('main', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![doc.to_string()],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    // ---- AI assistant (providers / conversations / messages) ----

    #[allow(clippy::type_complexity)]
    fn row_to_raw_ai_provider(
        row: &rusqlite::Row,
    ) -> rusqlite::Result<(
        i64,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        i64,
        i64,
        i64,
        i64,
        i64,
        Option<String>,
    )> {
        Ok((
            row.get(0)?,
            row.get(1)?,
            row.get(2)?,
            row.get(3)?,
            row.get(4)?,
            row.get(5)?,
            row.get(6)?,
            row.get(7)?,
            row.get(8)?,
            row.get(9)?,
            row.get(10)?,
            row.get(11)?,
            row.get(12)?,
            row.get(13)?,
        ))
    }

    #[allow(clippy::type_complexity)]
    fn decode_ai_provider(
        &self,
        raw: (
            i64,
            String,
            String,
            String,
            String,
            String,
            String,
            String,
            i64,
            i64,
            i64,
            i64,
            i64,
            Option<String>,
        ),
    ) -> Result<AiProviderRow, String> {
        let (
            id,
            name,
            kind,
            base_url,
            model,
            vision_model,
            analysis_model,
            api_key,
            enabled,
            is_default,
            builtin,
            created_at,
            updated_at,
            api_key_hmac,
        ) = raw;
        Ok(AiProviderRow {
            id,
            name,
            kind,
            base_url,
            model,
            vision_model,
            analysis_model,
            api_key: decrypt_secret(
                &self.crypto,
                CTX_PROVIDER_KEY,
                id,
                &api_key,
                api_key_hmac.as_deref(),
            )?,
            enabled: enabled != 0,
            is_default: is_default != 0,
            builtin: builtin != 0,
            created_at,
            updated_at,
        })
    }

    const AI_PROVIDER_COLS: &'static str = "id, name, kind, base_url, model, vision_model, \
         analysis_model, api_key, enabled, is_default, builtin, created_at, updated_at, api_key_hmac";

    /// Seed the builtin provider presets on first use (no builtin rows
    /// yet). Presets start keyless and disabled; the admin adds a key
    /// and may edit base URL / model freely. Builtin rows are never
    /// deleted through the API (delete clears the key instead), so
    /// this runs at most once per database.
    pub fn ai_providers_seed(&self, presets: &[(&str, &str, &str, &str)]) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        let builtins: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM ai_providers WHERE builtin = 1",
                [],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        if builtins > 0 {
            return Ok(());
        }
        let now = now_unix();
        for (name, kind, base_url, model) in presets {
            conn.execute(
                "INSERT INTO ai_providers
                 (name, kind, base_url, model, api_key, enabled, is_default, builtin, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, '', 0, 0, 1, ?5, ?5)",
                params![name, kind, base_url, model, now],
            )
            .map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    pub fn ai_providers_list(&self) -> Result<Vec<AiProviderRow>, String> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(&format!(
                "SELECT {} FROM ai_providers ORDER BY builtin DESC, id",
                Self::AI_PROVIDER_COLS
            ))
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], Self::row_to_raw_ai_provider)
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            out.push(self.decode_ai_provider(r.map_err(|e| e.to_string())?)?);
        }
        Ok(out)
    }

    pub fn ai_provider_get(&self, id: i64) -> Result<Option<AiProviderRow>, String> {
        let conn = self.conn.lock().unwrap();
        let r = conn.query_row(
            &format!(
                "SELECT {} FROM ai_providers WHERE id = ?1",
                Self::AI_PROVIDER_COLS
            ),
            params![id],
            Self::row_to_raw_ai_provider,
        );
        match r {
            Ok(raw) => Ok(Some(self.decode_ai_provider(raw)?)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn ai_provider_insert(
        &self,
        name: &str,
        kind: &str,
        base_url: &str,
        model: &str,
        vision_model: &str,
        analysis_model: &str,
        api_key: &str,
        enabled: bool,
        builtin: bool,
    ) -> Result<i64, String> {
        let conn = self.conn.lock().unwrap();
        let now = now_unix();
        // Insert keyless first: the integrity tag binds the row id,
        // which only exists after the insert. Both writes happen
        // under the store lock, so no reader sees the interim state.
        conn.execute(
            "INSERT INTO ai_providers
             (name, kind, base_url, model, vision_model, analysis_model, api_key, enabled, is_default, builtin, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, '', ?7, 0, ?8, ?9, ?9)",
            params![
                name,
                kind,
                base_url,
                model,
                vision_model,
                analysis_model,
                enabled as i64,
                builtin as i64,
                now
            ],
        )
        .map_err(|e| e.to_string())?;
        let id = conn.last_insert_rowid();
        if !api_key.is_empty() {
            let (cipher, tag) = encrypt_secret(&self.crypto, CTX_PROVIDER_KEY, id, api_key)?;
            conn.execute(
                "UPDATE ai_providers SET api_key = ?1, api_key_hmac = ?2 WHERE id = ?3",
                params![cipher, tag, id],
            )
            .map_err(|e| e.to_string())?;
        }
        Ok(id)
    }

    /// Persist a whole provider row. When the row is marked default,
    /// every other row's default flag is cleared in the same lock, so
    /// there is never more than one default.
    pub fn ai_provider_update(&self, p: &AiProviderRow) -> Result<bool, String> {
        let (api_key_cipher, api_key_tag) =
            encrypt_secret(&self.crypto, CTX_PROVIDER_KEY, p.id, &p.api_key)?;
        let conn = self.conn.lock().unwrap();
        if p.is_default {
            conn.execute(
                "UPDATE ai_providers SET is_default = 0 WHERE id != ?1",
                params![p.id],
            )
            .map_err(|e| e.to_string())?;
        }
        let n = conn
            .execute(
                "UPDATE ai_providers SET name = ?1, kind = ?2, base_url = ?3, model = ?4,
                 vision_model = ?5, analysis_model = ?6, api_key = ?7, api_key_hmac = ?8,
                 enabled = ?9, is_default = ?10, updated_at = ?11 WHERE id = ?12",
                params![
                    p.name,
                    p.kind,
                    p.base_url,
                    p.model,
                    p.vision_model,
                    p.analysis_model,
                    api_key_cipher,
                    api_key_tag,
                    p.enabled as i64,
                    p.is_default as i64,
                    now_unix(),
                    p.id
                ],
            )
            .map_err(|e| e.to_string())?;
        Ok(n > 0)
    }

    pub fn ai_provider_delete(&self, id: i64) -> Result<bool, String> {
        let conn = self.conn.lock().unwrap();
        let n = conn
            .execute("DELETE FROM ai_providers WHERE id = ?1", params![id])
            .map_err(|e| e.to_string())?;
        Ok(n > 0)
    }

    pub fn ai_conversation_insert(
        &self,
        title: &str,
        provider_id: Option<i64>,
        provider_name: &str,
        model: &str,
    ) -> Result<i64, String> {
        let conn = self.conn.lock().unwrap();
        let now = now_unix();
        // Title is derived from the first user message: chat content,
        // encrypted like the messages. Insert first so the integrity
        // tag can bind the row id (same lock, no interim reader).
        let cipher = self.crypto.encrypt(CTX_CONVERSATION_TITLE, title)?;
        conn.execute(
            "INSERT INTO ai_conversations (title, provider_id, provider_name, model, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?5)",
            params![cipher, provider_id, provider_name, model, now],
        )
        .map_err(|e| e.to_string())?;
        let id = conn.last_insert_rowid();
        let tag = self
            .crypto
            .hmac(CTX_CONVERSATION_TITLE, &[&id_part(id), cipher.as_bytes()]);
        conn.execute(
            "UPDATE ai_conversations SET title_hmac = ?1 WHERE id = ?2",
            params![tag, id],
        )
        .map_err(|e| e.to_string())?;
        Ok(id)
    }

    #[allow(clippy::type_complexity)]
    fn row_to_raw_ai_conversation(
        row: &rusqlite::Row,
    ) -> rusqlite::Result<(
        i64,
        String,
        Option<i64>,
        String,
        String,
        i64,
        i64,
        i64,
        Option<String>,
    )> {
        Ok((
            row.get(0)?,
            row.get(1)?,
            row.get(2)?,
            row.get(3)?,
            row.get(4)?,
            row.get(5)?,
            row.get(6)?,
            row.get(7)?,
            row.get(8)?,
        ))
    }

    fn decode_ai_conversation(
        &self,
        raw: (
            i64,
            String,
            Option<i64>,
            String,
            String,
            i64,
            i64,
            i64,
            Option<String>,
        ),
    ) -> AiConversationRow {
        let (
            id,
            title_cipher,
            provider_id,
            provider_name,
            model,
            message_count,
            created_at,
            updated_at,
            title_hmac,
        ) = raw;
        let verified = self.crypto.verify_hmac(
            CTX_CONVERSATION_TITLE,
            &[&id_part(id), title_cipher.as_bytes()],
            title_hmac.as_deref(),
        );
        let (title, title_integrity_ok) = if verified {
            match self.crypto.decrypt(CTX_CONVERSATION_TITLE, &title_cipher) {
                Ok(title) => (title, true),
                Err(_) => {
                    log::warn!("ai conversation {id}: title decrypt failed");
                    ("[integrity check failed]".to_string(), false)
                }
            }
        } else {
            log::warn!("ai conversation {id}: title integrity check failed");
            ("[integrity check failed]".to_string(), false)
        };
        AiConversationRow {
            id,
            title,
            title_integrity_ok,
            provider_id,
            provider_name,
            model,
            message_count,
            created_at,
            updated_at,
        }
    }

    const AI_CONVERSATION_COLS: &'static str = "c.id, c.title, c.provider_id, c.provider_name, \
         c.model, (SELECT COUNT(*) FROM ai_messages m WHERE m.conversation_id = c.id), \
         c.created_at, c.updated_at, c.title_hmac";

    pub fn ai_conversations_list(&self) -> Result<Vec<AiConversationRow>, String> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(&format!(
                "SELECT {} FROM ai_conversations c ORDER BY c.updated_at DESC, c.id DESC",
                Self::AI_CONVERSATION_COLS
            ))
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], Self::row_to_raw_ai_conversation)
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            out.push(self.decode_ai_conversation(r.map_err(|e| e.to_string())?));
        }
        Ok(out)
    }

    pub fn ai_conversation_get(&self, id: i64) -> Result<Option<AiConversationRow>, String> {
        let conn = self.conn.lock().unwrap();
        let r = conn.query_row(
            &format!(
                "SELECT {} FROM ai_conversations c WHERE c.id = ?1",
                Self::AI_CONVERSATION_COLS
            ),
            params![id],
            Self::row_to_raw_ai_conversation,
        );
        match r {
            Ok(raw) => Ok(Some(self.decode_ai_conversation(raw))),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }

    /// Record which provider/model served the latest turn and bump
    /// `updated_at` (archive ordering is by last activity).
    pub fn ai_conversation_touch(
        &self,
        id: i64,
        provider_id: Option<i64>,
        provider_name: &str,
        model: &str,
    ) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE ai_conversations SET provider_id = ?1, provider_name = ?2,
             model = ?3, updated_at = ?4 WHERE id = ?5",
            params![provider_id, provider_name, model, now_unix(), id],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn ai_conversation_delete(&self, id: i64) -> Result<bool, String> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "DELETE FROM ai_messages WHERE conversation_id = ?1",
            params![id],
        )
        .map_err(|e| e.to_string())?;
        let n = conn
            .execute("DELETE FROM ai_conversations WHERE id = ?1", params![id])
            .map_err(|e| e.to_string())?;
        Ok(n > 0)
    }

    pub fn ai_message_insert(
        &self,
        conversation_id: i64,
        role: &str,
        content: &str,
        meta: Option<&Value>,
    ) -> Result<i64, String> {
        let content_cipher = self.crypto.encrypt(CTX_MESSAGE_CONTENT, content)?;
        let meta_cipher = match meta {
            None => None,
            Some(m) => Some(self.crypto.encrypt(CTX_MESSAGE_META, &m.to_string())?),
        };
        let created_at = now_unix();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO ai_messages (conversation_id, role, content, meta, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                conversation_id,
                role,
                content_cipher,
                meta_cipher,
                created_at
            ],
        )
        .map_err(|e| e.to_string())?;
        let id = conn.last_insert_rowid();
        let tag = message_hmac(
            &self.crypto,
            id,
            conversation_id,
            role,
            created_at,
            &content_cipher,
            meta_cipher.as_deref(),
        );
        conn.execute(
            "UPDATE ai_messages SET integrity_hmac = ?1 WHERE id = ?2",
            params![tag, id],
        )
        .map_err(|e| e.to_string())?;
        Ok(id)
    }

    #[allow(clippy::type_complexity)]
    fn row_to_raw_ai_message(
        row: &rusqlite::Row,
    ) -> rusqlite::Result<(
        i64,
        i64,
        String,
        String,
        Option<String>,
        i64,
        Option<String>,
    )> {
        Ok((
            row.get(0)?,
            row.get(1)?,
            row.get(2)?,
            row.get(3)?,
            row.get(4)?,
            row.get(5)?,
            row.get(6)?,
        ))
    }

    /// Verify HMAC, then decrypt. A row that fails either check is
    /// returned flagged (`integrity_ok: false`) with placeholder
    /// content and no meta, so tampered text is never fed back to
    /// the model and tampered pending actions can never execute.
    fn decode_ai_message(
        &self,
        raw: (
            i64,
            i64,
            String,
            String,
            Option<String>,
            i64,
            Option<String>,
        ),
    ) -> AiMessageRow {
        let (id, conversation_id, role, content_cipher, meta_cipher, created_at, tag) = raw;
        let verified = message_hmac_valid(
            &self.crypto,
            id,
            conversation_id,
            &role,
            created_at,
            &content_cipher,
            meta_cipher.as_deref(),
            tag.as_deref(),
        );
        let decoded = if verified {
            let content = self.crypto.decrypt(CTX_MESSAGE_CONTENT, &content_cipher);
            let meta = match &meta_cipher {
                None => Ok(None),
                Some(m) => self.crypto.decrypt(CTX_MESSAGE_META, m).and_then(|plain| {
                    serde_json::from_str(&plain)
                        .map(Some)
                        .map_err(|e| format!("ai message meta is not valid JSON: {e}"))
                }),
            };
            match (content, meta) {
                (Ok(content), Ok(meta)) => Some((content, meta)),
                _ => None,
            }
        } else {
            None
        };
        match decoded {
            Some((content, meta)) => AiMessageRow {
                id,
                conversation_id,
                role,
                content,
                meta,
                created_at,
                integrity_ok: true,
            },
            None => {
                log::warn!(
                    "ai message {id} (conversation {conversation_id}): integrity check failed"
                );
                AiMessageRow {
                    id,
                    conversation_id,
                    role,
                    content: "[message integrity check failed]".to_string(),
                    meta: None,
                    created_at,
                    integrity_ok: false,
                }
            }
        }
    }

    pub fn ai_messages_list(&self, conversation_id: i64) -> Result<Vec<AiMessageRow>, String> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT id, conversation_id, role, content, meta, created_at, integrity_hmac
                 FROM ai_messages WHERE conversation_id = ?1 ORDER BY id",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![conversation_id], Self::row_to_raw_ai_message)
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            out.push(self.decode_ai_message(r.map_err(|e| e.to_string())?));
        }
        Ok(out)
    }

    /// One newest-first page of a conversation, returned in ascending
    /// display order. `before` is an exclusive message-id cursor.
    /// Fetches one extra row so callers know whether older history
    /// remains without a second count query.
    pub fn ai_messages_page(
        &self,
        conversation_id: i64,
        limit: i64,
        before: Option<i64>,
    ) -> Result<(Vec<AiMessageRow>, bool), String> {
        let limit = limit.clamp(1, 100);
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT id, conversation_id, role, content, meta, created_at, integrity_hmac
                 FROM ai_messages
                 WHERE conversation_id = ?1 AND (?2 IS NULL OR id < ?2)
                 ORDER BY id DESC LIMIT ?3",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(
                params![conversation_id, before, limit + 1],
                Self::row_to_raw_ai_message,
            )
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            out.push(self.decode_ai_message(r.map_err(|e| e.to_string())?));
        }
        let has_more = out.len() > limit as usize;
        if has_more {
            out.truncate(limit as usize);
        }
        out.reverse();
        Ok((out, has_more))
    }

    /// Messages carrying unresolved confirmation actions. Kept
    /// separate from history pagination so a pending action remains
    /// confirmable even when its message is outside the loaded page.
    pub fn ai_messages_pending(&self, conversation_id: i64) -> Result<Vec<AiMessageRow>, String> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT id, conversation_id, role, content, meta, created_at, integrity_hmac
                 FROM ai_messages
                 WHERE conversation_id = ?1 AND meta IS NOT NULL
                 ORDER BY id",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![conversation_id], Self::row_to_raw_ai_message)
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            let message = self.decode_ai_message(r.map_err(|e| e.to_string())?);
            // Meta is ciphertext at rest, so the pending filter runs
            // here, after HMAC verification — a tampered meta decodes
            // to None and its actions can never surface as pending.
            let has_pending = message
                .meta
                .as_ref()
                .and_then(|m| m.get("pending_actions"))
                .and_then(|v| v.as_array())
                .map(|actions| {
                    actions
                        .iter()
                        .any(|a| a.get("status").and_then(|s| s.as_str()) == Some("pending"))
                })
                .unwrap_or(false);
            if has_pending {
                out.push(message);
            }
        }
        Ok(out)
    }

    /// Rewrite one message's meta JSON (pending-action status
    /// transitions: pending -> approved/rejected after confirmation).
    pub fn ai_message_update_meta(&self, id: i64, meta: &Value) -> Result<bool, String> {
        let conn = self.conn.lock().unwrap();
        let raw = conn.query_row(
            "SELECT id, conversation_id, role, content, meta, created_at, integrity_hmac
             FROM ai_messages WHERE id = ?1",
            params![id],
            Self::row_to_raw_ai_message,
        );
        let (id, conversation_id, role, content_cipher, meta_cipher, created_at, tag) = match raw {
            Ok(raw) => raw,
            Err(rusqlite::Error::QueryReturnedNoRows) => return Ok(false),
            Err(e) => return Err(e.to_string()),
        };
        // Never re-tag a row that does not verify: that would launder
        // tampering into trusted state.
        if !message_hmac_valid(
            &self.crypto,
            id,
            conversation_id,
            &role,
            created_at,
            &content_cipher,
            meta_cipher.as_deref(),
            tag.as_deref(),
        ) {
            return Err(format!(
                "ai message {id}: integrity check failed; refusing to update meta"
            ));
        }
        let new_meta_cipher = self.crypto.encrypt(CTX_MESSAGE_META, &meta.to_string())?;
        let new_tag = message_hmac(
            &self.crypto,
            id,
            conversation_id,
            &role,
            created_at,
            &content_cipher,
            Some(&new_meta_cipher),
        );
        let n = conn
            .execute(
                "UPDATE ai_messages SET meta = ?1, integrity_hmac = ?2 WHERE id = ?3",
                params![new_meta_cipher, new_tag, id],
            )
            .map_err(|e| e.to_string())?;
        Ok(n > 0)
    }

    /// Day-based log retention: delete request-log and audit-log rows
    /// older than the configured retention (settings keys
    /// `request_log_retention_days`, default 30, and
    /// `audit_log_retention_days`, default 0 = keep forever).
    /// Returns (request rows deleted, audit rows deleted) for this
    /// run; each table is bounded to
    /// `RETENTION_MAX_CHUNKS_PER_RUN` chunks per run. Called by the
    /// reqlog writer task (at startup, then once a minute) — no
    /// dedicated task. The 50,000-row request-log cap is separate
    /// and still applies on every flush.
    pub fn logs_retention_prune(&self, now: i64) -> Result<(u64, u64), String> {
        let settings = self.settings_get()?;
        let (request_cutoff, audit_cutoff) = log_retention_cutoffs(&settings, now);
        let request_deleted = match request_cutoff {
            Some(cutoff) => self.prune_table_older_than("request_logs", cutoff)?,
            None => 0,
        };
        let audit_deleted = match audit_cutoff {
            Some(cutoff) => self.prune_table_older_than("audit_log", cutoff)?,
            None => 0,
        };
        Ok((request_deleted, audit_deleted))
    }

    /// Chunked age delete for one log table. `table` is only ever one
    /// of the two internal literals above. The connection lock is
    /// released between chunks so panel queries interleave with a
    /// long backlog drain.
    fn prune_table_older_than(&self, table: &str, cutoff: i64) -> Result<u64, String> {
        debug_assert!(matches!(table, "request_logs" | "audit_log"));
        let mut deleted: u64 = 0;
        for _ in 0..RETENTION_MAX_CHUNKS_PER_RUN {
            let n = {
                let conn = self.conn.lock().unwrap();
                conn.execute(
                    &format!(
                        "DELETE FROM {table} WHERE id IN
                         (SELECT id FROM {table}
                          WHERE created_at < ?1 ORDER BY id ASC LIMIT ?2)"
                    ),
                    params![cutoff, RETENTION_CHUNK_ROWS],
                )
                .map_err(|e| e.to_string())?
            };
            deleted += n as u64;
            if (n as i64) < RETENTION_CHUNK_ROWS {
                break;
            }
        }
        Ok(deleted)
    }

    // ---- ACME request queue ----

    /// Record an ACME work request (e.g. a renewal) for immediate
    /// processing by the ACME worker (see acme.rs).
    pub fn acme_enqueue(
        &self,
        certificate_id: i64,
        action: &str,
        detail: &str,
    ) -> Result<i64, String> {
        self.acme_enqueue_at(certificate_id, action, detail, 0)
    }

    /// Same as `acme_enqueue`, but the request only becomes claimable at
    /// `next_attempt_at` (used by the renewal scheduler for its jitter).
    pub fn acme_enqueue_at(
        &self,
        certificate_id: i64,
        action: &str,
        detail: &str,
        next_attempt_at: i64,
    ) -> Result<i64, String> {
        let conn = self.conn.lock().unwrap();
        let now = now_unix();
        conn.execute(
            "INSERT INTO acme_requests (certificate_id, action, status, detail, attempts, next_attempt_at, created_at, updated_at)
             VALUES (?1, ?2, 'queued', ?3, 0, ?4, ?5, ?5)",
            params![certificate_id, action, detail, next_attempt_at, now],
        )
        .map_err(|e| e.to_string())?;
        Ok(conn.last_insert_rowid())
    }

    /// Enqueue unless a request for this certificate is already in
    /// flight — check and insert under one lock hold, so two
    /// simultaneous one-click/renew/panel clicks create exactly one
    /// issuance. Returns (request id, created).
    pub fn acme_enqueue_unique(
        &self,
        certificate_id: i64,
        action: &str,
        detail: &str,
    ) -> Result<(i64, bool), String> {
        self.acme_enqueue_at_unique(certificate_id, action, detail, 0)
    }

    pub fn acme_enqueue_at_unique(
        &self,
        certificate_id: i64,
        action: &str,
        detail: &str,
        next_attempt_at: i64,
    ) -> Result<(i64, bool), String> {
        let conn = self.conn.lock().unwrap();
        let active: Option<i64> = conn
            .query_row(
                "SELECT id FROM acme_requests
                 WHERE certificate_id = ?1
                   AND status IN ('queued', 'processing', 'retry')
                 ORDER BY id LIMIT 1",
                params![certificate_id],
                |r| r.get(0),
            )
            .ok();
        if let Some(id) = active {
            return Ok((id, false));
        }
        let now = now_unix();
        conn.execute(
            "INSERT INTO acme_requests (certificate_id, action, status, detail, attempts, next_attempt_at, created_at, updated_at)
             VALUES (?1, ?2, 'queued', ?3, 0, ?4, ?5, ?5)",
            params![certificate_id, action, detail, next_attempt_at, now],
        )
        .map_err(|e| e.to_string())?;
        Ok((conn.last_insert_rowid(), true))
    }

    /// Delete a still-queued request (compensation when the mutation
    /// that queued it is rolled back). Processing/retry/done/failed
    /// rows are never deleted here.
    pub fn acme_delete_queued(&self, id: i64) -> Result<bool, String> {
        let conn = self.conn.lock().unwrap();
        let n = conn
            .execute(
                "DELETE FROM acme_requests WHERE id = ?1 AND status = 'queued'",
                params![id],
            )
            .map_err(|e| e.to_string())?;
        Ok(n > 0)
    }

    /// Claim the oldest due request: a fresh `queued` row whose scheduled
    /// time has arrived, or a `retry` row whose backoff has elapsed. The
    /// row is flipped to `processing` and its attempt counter incremented
    /// in the same lock hold, so a second worker could never double-claim
    /// (there is exactly one worker by design; this keeps it that way).
    pub fn acme_claim_next(&self, now: i64) -> Result<Option<AcmeRequest>, String> {
        let conn = self.conn.lock().unwrap();
        let found = conn.query_row(
            "SELECT id FROM acme_requests
             WHERE (status = 'queued' OR status = 'retry') AND next_attempt_at <= ?1
             ORDER BY id LIMIT 1",
            params![now],
            |r| r.get::<_, i64>(0),
        );
        let id = match found {
            Ok(id) => id,
            Err(rusqlite::Error::QueryReturnedNoRows) => return Ok(None),
            Err(e) => return Err(e.to_string()),
        };
        let n = conn
            .execute(
                "UPDATE acme_requests
                 SET status = 'processing', attempts = attempts + 1, updated_at = ?2
                 WHERE id = ?1 AND status IN ('queued', 'retry')",
                params![id, now],
            )
            .map_err(|e| e.to_string())?;
        if n == 0 {
            return Ok(None);
        }
        self.acme_get_locked(&conn, id)
    }

    fn acme_get_locked(&self, conn: &Connection, id: i64) -> Result<Option<AcmeRequest>, String> {
        let r = conn.query_row(
            "SELECT id, certificate_id, action, status, detail, attempts, next_attempt_at, created_at, updated_at
             FROM acme_requests WHERE id = ?1",
            params![id],
            |r| {
                Ok(AcmeRequest {
                    id: r.get(0)?,
                    certificate_id: r.get(1)?,
                    action: r.get(2)?,
                    status: r.get(3)?,
                    detail: r.get(4)?,
                    attempts: r.get(5)?,
                    next_attempt_at: r.get(6)?,
                    created_at: r.get(7)?,
                    updated_at: r.get(8)?,
                })
            },
        );
        match r {
            Ok(v) => Ok(Some(v)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }

    pub fn acme_get(&self, id: i64) -> Result<Option<AcmeRequest>, String> {
        let conn = self.conn.lock().unwrap();
        self.acme_get_locked(&conn, id)
    }

    /// Set a request's status/detail and (for retries) its next due time.
    pub fn acme_set(
        &self,
        id: i64,
        status: &str,
        detail: &str,
        next_attempt_at: i64,
    ) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE acme_requests SET status = ?2, detail = ?3, next_attempt_at = ?4, updated_at = ?5
             WHERE id = ?1",
            params![id, status, detail, next_attempt_at, now_unix()],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Boot recovery: requests a previous process left in
    /// `processing` become due retries (attempt count preserved).
    pub fn acme_requeue_processing(&self) -> Result<usize, String> {
        let conn = self.conn.lock().unwrap();
        let n = conn
            .execute(
                "UPDATE acme_requests
                 SET status = 'retry', next_attempt_at = ?1, updated_at = ?1,
                     detail = 'interrupted by restart; requeued'
                 WHERE status = 'processing'",
                params![now_unix()],
            )
            .map_err(|e| e.to_string())?;
        Ok(n)
    }

    /// True while any request for this certificate is still in flight
    /// (queued, processing or awaiting retry) — the renewal scheduler
    /// uses this to avoid stacking duplicates.
    pub fn acme_has_active(&self, certificate_id: i64) -> Result<bool, String> {
        let conn = self.conn.lock().unwrap();
        let n: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM acme_requests
                 WHERE certificate_id = ?1 AND status IN ('queued', 'processing', 'retry')",
                params![certificate_id],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        Ok(n > 0)
    }

    /// Request counts grouped by status, for the health endpoint.
    pub fn acme_status_counts(&self) -> Result<Vec<(String, i64)>, String> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT status, COUNT(*) FROM acme_requests GROUP BY status")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    pub fn acme_latest(&self, certificate_id: i64) -> Result<Option<Value>, String> {
        match self.acme_latest_row(certificate_id)? {
            Some(r) => Ok(Some(r.to_json())),
            None => Ok(None),
        }
    }

    pub fn acme_latest_row(&self, certificate_id: i64) -> Result<Option<AcmeRequest>, String> {
        let conn = self.conn.lock().unwrap();
        let id = conn.query_row(
            "SELECT id FROM acme_requests WHERE certificate_id = ?1 ORDER BY id DESC LIMIT 1",
            params![certificate_id],
            |r| r.get::<_, i64>(0),
        );
        match id {
            Ok(id) => self.acme_get_locked(&conn, id),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }

    // ---- snapshot ----

    fn docs_as<T: serde::de::DeserializeOwned>(&self, kind: Kind) -> Vec<T> {
        self.list(kind)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|v| serde_json::from_value(v).ok())
            .collect()
    }

    fn docs_as_checked<T: serde::de::DeserializeOwned>(
        &self,
        kind: Kind,
    ) -> Result<Vec<T>, String> {
        let mut out = Vec::new();
        for doc in self.list(kind)? {
            let id = doc["id"].as_i64().unwrap_or(-1);
            out.push(serde_json::from_value(doc).map_err(|e| {
                format!(
                    "{} #{id}: stored document does not match its schema ({e}); \
                     refusing to overwrite the snapshot",
                    kind.name()
                )
            })?);
        }
        Ok(out)
    }

    pub fn build_snapshot(&self) -> Snapshot {
        // Consistent cut: no compound mutation may interleave with
        // the per-kind reads below (reentrant when already held).
        let _guard = self.lock_mutations();
        // The SSRF opt-in travels inside the snapshot so the data plane
        // (which only ever sees this document) enforces the same setting
        // as the API. Missing/invalid setting -> false (deny by default).
        let settings = self.settings_get().unwrap_or(Value::Null);
        let allow_private = settings["allow_private_upstreams"]
            .as_bool()
            .unwrap_or(false);
        // The panel-managed host id travels with the snapshot so the
        // data plane can exempt exactly that host's loopback upstream
        // from the connect-time SSRF guard (panel domain feature).
        let panel_proxy_host_id = settings["panel_proxy_host_id"].as_i64();
        // During a panel-domain change the previous managed host
        // keeps serving until the new certificate is attached, so
        // both ids get the loopback-upstream exemption.
        let mut panel_proxy_host_ids: Vec<i64> = Vec::new();
        for key in ["panel_proxy_host_id", "panel_previous_proxy_host_id"] {
            if let Some(id) = settings[key].as_i64() {
                if !panel_proxy_host_ids.contains(&id) {
                    panel_proxy_host_ids.push(id);
                }
            }
        }
        Snapshot {
            proxy_hosts: self.docs_as(Kind::ProxyHosts),
            redirection_hosts: self.docs_as(Kind::RedirectionHosts),
            dead_hosts: self.docs_as(Kind::DeadHosts),
            certificates: self.docs_as(Kind::Certificates),
            access_lists: self.docs_as(Kind::AccessLists),
            allow_private_upstreams: allow_private,
            panel_proxy_host_id,
            panel_proxy_host_ids,
        }
    }

    /// Regenerate /data/snapshot.json atomically (unique tmp file in
    /// the same directory + fsync + rename + directory fsync). The
    /// document carries access-list bcrypt hashes, so it is written
    /// with mode 600 (SECURITY-REVIEW #14). Serialized against other
    /// snapshot writes and compound mutations, so the file always
    /// holds one consistent, complete cut of the database.
    pub fn write_snapshot(&self) -> Result<(), String> {
        let _mutation = self.lock_mutations();
        let _snapshot = self.snapshot_lock.lock().unwrap();
        // Fail closed on corrupt stored state: build_snapshot drops
        // documents it cannot parse, so writing its output over the
        // last good snapshot would silently unpublish hosts. Validate
        // settings + every entity document (JSON and typed shape)
        // first; on corruption the previous snapshot stays in place
        // and the caller sees the error.
        self.settings_get()?;
        self.docs_as_checked::<crate::model::ProxyHost>(Kind::ProxyHosts)?;
        self.docs_as_checked::<crate::model::RedirectionHost>(Kind::RedirectionHosts)?;
        self.docs_as_checked::<crate::model::DeadHost>(Kind::DeadHosts)?;
        self.docs_as_checked::<crate::model::Certificate>(Kind::Certificates)?;
        self.docs_as_checked::<crate::model::AccessList>(Kind::AccessLists)?;
        let snap = self.build_snapshot();
        let body = serde_json::to_string_pretty(&snap).map_err(|e| e.to_string())?;
        let tmp = self
            .data_dir
            .join(format!("snapshot.json.tmp-{}", unique_tmp_suffix()));
        let result = (|| -> Result<(), String> {
            write_file_0600(&tmp, body.as_bytes())?;
            std::fs::rename(&tmp, self.data_dir.join("snapshot.json"))
                .map_err(|e| e.to_string())?;
            sync_dir(&self.data_dir);
            Ok(())
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        result
    }
}

/// Add `column` to `table` via `ddl` unless it already exists
/// (checked through PRAGMA table_info). Used for post-hoc schema growth
/// on tables created by earlier phases.
fn ensure_column(conn: &Connection, table: &str, column: &str, ddl: &str) -> Result<(), String> {
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info({table})"))
        .map_err(|e| e.to_string())?;
    let cols = stmt
        .query_map([], |r| r.get::<_, String>(1))
        .map_err(|e| e.to_string())?;
    for col in cols {
        if col.map_err(|e| e.to_string())? == column {
            return Ok(());
        }
    }
    conn.execute(ddl, []).map_err(|e| e.to_string())?;
    Ok(())
}

/// Write `bytes` to `path` with owner-only permissions from the moment of
/// creation (mode 0600 via OpenOptions, never create-then-chmod — the
/// create-first window would briefly expose secrets; SECURITY-REVIEW #9).
/// The mode is also re-asserted afterwards so a pre-existing file with
/// wider permissions gets normalized.
pub fn write_file_0600(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| e.to_string())?;
        f.write_all(bytes).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
        drop(f);
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, bytes).map_err(|e| e.to_string())
    }
}

/// Read the JWT secret from /data/jwt.secret, generating it on first boot
/// (36 random bytes from /dev/urandom, file mode 600). Never logged.
pub fn load_or_create_jwt_secret(data_dir: &Path) -> Result<String, String> {
    let path = data_dir.join("jwt.secret");
    if let Ok(s) = std::fs::read_to_string(&path) {
        let s = s.trim().to_string();
        if s.len() >= 36 {
            return Ok(s);
        }
    }
    let mut buf = vec![0u8; 36];
    {
        use std::io::Read;
        let mut f = std::fs::File::open("/dev/urandom").map_err(|e| e.to_string())?;
        f.read_exact(&mut buf).map_err(|e| e.to_string())?;
    }
    use base64::Engine;
    let secret = base64::engine::general_purpose::STANDARD.encode(&buf);
    // Created with mode 0600 from the start (SECURITY-REVIEW #9).
    write_file_0600(&path, secret.as_bytes())?;
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_store(tag: &str) -> (Store, PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("ppm-store-test-{}-{}", tag, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        (Store::open(&dir).unwrap(), dir)
    }

    #[test]
    fn ai_message_pagination_and_pending_lookup() {
        let (store, dir) = temp_store("ai-pagination");
        let conv = store
            .ai_conversation_insert("Long", None, "Mock", "mock")
            .unwrap();
        let mut ids = Vec::new();
        for i in 0..80 {
            let meta = if i == 2 {
                Some(serde_json::json!({
                    "pending_actions": [{
                        "action_id": "act_old",
                        "tool": "settings_set",
                        "summary": "Old pending",
                        "args": {},
                        "status": "pending"
                    }]
                }))
            } else {
                None
            };
            ids.push(
                store
                    .ai_message_insert(
                        conv,
                        if i % 2 == 0 { "user" } else { "assistant" },
                        &format!("message {i}"),
                        meta.as_ref(),
                    )
                    .unwrap(),
            );
        }

        let (latest, has_more) = store.ai_messages_page(conv, 30, None).unwrap();
        assert!(has_more);
        assert_eq!(latest.len(), 30);
        assert_eq!(latest.first().unwrap().id, ids[50]);
        assert_eq!(latest.last().unwrap().id, ids[79]);

        let (middle, has_more) = store
            .ai_messages_page(conv, 30, Some(latest.first().unwrap().id))
            .unwrap();
        assert!(has_more);
        assert_eq!(middle.first().unwrap().id, ids[20]);
        assert_eq!(middle.last().unwrap().id, ids[49]);

        let (oldest, has_more) = store
            .ai_messages_page(conv, 30, Some(middle.first().unwrap().id))
            .unwrap();
        assert!(!has_more);
        assert_eq!(oldest.len(), 20);
        assert_eq!(oldest.first().unwrap().id, ids[0]);
        assert_eq!(oldest.last().unwrap().id, ids[19]);

        // The pending action is outside the newest page but remains
        // independently discoverable for confirmation after reload.
        let pending = store.ai_messages_pending(conv).unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].id, ids[2]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_docs_and_settings_fail_closed() {
        let (store, dir) = temp_store("corrupt");
        let id = store
            .insert_with_id(
                Kind::ProxyHosts,
                &serde_json::json!({"domain_names": ["a.example.com"], "enabled": true}),
                true,
            )
            .unwrap();
        // Corrupt the stored document behind the store's back.
        {
            let conn = store.conn.lock().unwrap();
            conn.execute(
                "UPDATE proxy_hosts SET doc = 'not json' WHERE id = ?1",
                params![id],
            )
            .unwrap();
        }
        assert!(store.get(Kind::ProxyHosts, id).is_err(), "get must error");
        assert!(store.list(Kind::ProxyHosts).is_err(), "list must error");
        assert!(
            store.toggle(Kind::ProxyHosts, id).is_err(),
            "toggle must refuse, not overwrite the corrupt doc"
        );
        assert!(
            store
                .update_cas(
                    Kind::ProxyHosts,
                    id,
                    &serde_json::json!({}),
                    &serde_json::json!({"enabled": false}),
                    false,
                )
                .is_err(),
            "CAS must refuse on a corrupt doc"
        );
        // The corrupt bytes are still there, untouched.
        {
            let conn = store.conn.lock().unwrap();
            let raw: String = conn
                .query_row(
                    "SELECT doc FROM proxy_hosts WHERE id = ?1",
                    params![id],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(raw, "not json");
            // Corrupt settings likewise: get/mutate/put all refuse.
            conn.execute(
                "INSERT INTO settings (key, value) VALUES ('main', '[1,2]') \
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                [],
            )
            .unwrap();
        }
        assert!(store.settings_get().is_err());
        assert!(store.settings_mutate(|_| Ok(())).is_err());
        assert!(store.settings_put(&serde_json::json!({"x": 1})).is_err());
        assert!(store.write_snapshot().is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn recovery_code_consume_is_single_use() {
        let (store, dir) = temp_store("recovery-consume");
        let uid = store
            .create_user("a@b.com", "A", "hash", &["admin".to_string()])
            .unwrap();
        let codes = crate::totp::generate_recovery_codes().unwrap();
        let hashes: Vec<String> = codes
            .iter()
            .map(|c| crate::totp::hash_recovery_code(c).unwrap())
            .collect();
        store
            .user_set_recovery_codes(uid, &serde_json::to_string(&hashes).unwrap())
            .unwrap();
        assert!(store.user_consume_recovery_code(uid, &codes[0]).unwrap());
        assert!(
            !store.user_consume_recovery_code(uid, &codes[0]).unwrap(),
            "same code twice must fail"
        );
        assert!(store.user_consume_recovery_code(uid, &codes[1]).unwrap());
        assert!(!store
            .user_consume_recovery_code(uid, "0000-0000-0000-0000")
            .unwrap());
        assert_eq!(
            store
                .user_by_id(uid)
                .unwrap()
                .unwrap()
                .recovery_code_hashes()
                .len(),
            codes.len() - 2
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn first_user_creation_is_atomic() {
        // SECURITY-REVIEW #7: only the first setup call may succeed.
        let (store, dir) = temp_store("first-user");
        let first = store
            .create_first_user("a@b.com", "A", "hash", &["admin".to_string()])
            .unwrap();
        assert!(first.is_some());
        let second = store
            .create_first_user("c@d.com", "C", "hash", &["admin".to_string()])
            .unwrap();
        assert_eq!(second, None, "second setup must be refused");
        assert_eq!(store.user_count().unwrap(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn secret_files_are_created_0600() {
        // SECURITY-REVIEW #9: jwt.secret must be 0600 from creation.
        use std::os::unix::fs::PermissionsExt;
        let (_store, dir) = temp_store("secret-mode");
        let secret = load_or_create_jwt_secret(&dir).unwrap();
        assert!(secret.len() >= 36);
        let mode = std::fs::metadata(dir.join("jwt.secret"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "jwt.secret mode was {mode:o}");
        // write_file_0600 itself, on a fresh path.
        let p = dir.join("plain.secret");
        write_file_0600(&p, b"x").unwrap();
        let mode = std::fs::metadata(&p).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn request_logs_roundtrip_stats_and_prune() {
        use crate::reqlog::{RequestLog, RequestLogQuery};
        let (store, dir) = temp_store("reqlog");
        let row = |status: i64, path: &str| RequestLog {
            created_at: 1_700_000_000,
            method: "GET".into(),
            host: "example.com".into(),
            path: path.into(),
            status,
            latency_ms: 10,
            response_bytes: 123,
            client_ip: "203.0.113.7".into(),
            upstream: "127.0.0.1:3000".into(),
            user_agent: "test".into(),
            request_id: String::new(), upstream_ms: 0, timing: String::new(),
        };
        store
            .request_logs_insert(&[row(200, "/a"), row(404, "/b"), row(500, "/a/x")])
            .unwrap();

        let (items, total) = store
            .request_logs_query(&RequestLogQuery::default())
            .unwrap();
        assert_eq!(total, 3);
        assert_eq!(items.len(), 3);
        // Newest first.
        assert_eq!(items[0]["status"], 500);

        let mut p = std::collections::HashMap::new();
        p.insert("status".into(), "4xx".into());
        let (items, total) = store
            .request_logs_query(&RequestLogQuery::from_params(&p))
            .unwrap();
        assert_eq!(total, 1);
        assert_eq!(items[0]["status"], 404);

        let mut p = std::collections::HashMap::new();
        p.insert("q".into(), "/a".into());
        let (_, total) = store
            .request_logs_query(&RequestLogQuery::from_params(&p))
            .unwrap();
        assert_eq!(total, 2, "q matches path substring");

        let stats = store.request_logs_stats(0).unwrap();
        assert_eq!(stats["total"], 3);
        assert_eq!(stats["today"], 3);
        assert_eq!(stats["s2xx"], 1);
        assert_eq!(stats["s4xx"], 1);
        assert_eq!(stats["s5xx"], 1);
        assert_eq!(stats["avg_latency_ms"], 10.0);
        // Day boundary after all rows -> today is empty.
        let stats = store.request_logs_stats(1_800_000_000).unwrap();
        assert_eq!(stats["today"], 0);

        store.request_logs_prune(2).unwrap();
        let (_, total) = store
            .request_logs_query(&RequestLogQuery::default())
            .unwrap();
        assert_eq!(total, 2, "prune keeps the newest rows");
        let (items, _) = store
            .request_logs_query(&RequestLogQuery::default())
            .unwrap();
        assert_eq!(items[0]["status"], 500);
        assert_eq!(items[1]["status"], 404);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn memory_store() -> Store {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(MIGRATION).unwrap();
        Store {
            conn: Mutex::new(conn),
            data_dir: std::env::temp_dir(),
            crypto: Crypto::from_master([7u8; 32]),
            mutation: (
                Mutex::new(MutationState {
                    owner: None,
                    depth: 0,
                }),
                Condvar::new(),
            ),
            snapshot_lock: Mutex::new(()),
        }
    }

    #[test]
    fn system_samples_raw_bucketed_and_pruned() {
        let store = memory_store();
        // Divisible by both 60 and 300 so bucket starts are exact.
        let base: i64 = 1_700_000_100;
        let sample = |ts: i64, cpu: f64, rss: i64| SystemSample {
            created_at: ts,
            host_cpu: cpu,
            host_mem_pct: 50.0,
            disk_pct: 25.0,
            load1: 1.5,
            cont_cpu: cpu / 2.0,
            cont_rss: rss,
            cont_mem_pct: Some(cpu * 3.0),
            net_in_bps: cpu * 10.0,
            net_out_bps: cpu * 100.0,
        };
        // Three samples in bucket [base, base+60), one in the next
        // 60s bucket (same 300s bucket), one in the next 300s bucket,
        // and one with no container memory limit (NULL pct).
        store
            .system_sample_insert(&sample(base, 10.0, 100))
            .unwrap();
        store
            .system_sample_insert(&sample(base + 10, 20.0, 200))
            .unwrap();
        store
            .system_sample_insert(&sample(base + 20, 30.0, 300))
            .unwrap();
        store
            .system_sample_insert(&sample(base + 70, 40.0, 400))
            .unwrap();
        store
            .system_sample_insert(&sample(base + 310, 50.0, 500))
            .unwrap();
        let mut no_limit = sample(base + 620, 60.0, 600);
        no_limit.cont_mem_pct = None;
        store.system_sample_insert(&no_limit).unwrap();

        // Raw: every sample, oldest first, ts = created_at.
        let rows = store.system_samples_query(base, 0).unwrap();
        assert_eq!(rows.len(), 6);
        assert_eq!(rows[0].ts, base);
        assert_eq!(rows[4].ts, base + 310);
        assert!((rows[1].host_cpu - 20.0).abs() < 1e-9);
        assert!((rows[1].net_in_bps - 200.0).abs() < 1e-9);
        assert!((rows[1].net_out_bps - 2000.0).abs() < 1e-9);
        assert_eq!(rows[5].cont_mem_pct, None, "NULL pct round-trips");
        // `since` filter applies to raw rows too.
        assert_eq!(store.system_samples_query(base + 70, 0).unwrap().len(), 3);

        // 60s buckets: [10,20,30] -> 20, [40] -> 40, [50] -> 50,
        // [60 with NULL pct] -> 60 / None.
        let rows = store.system_samples_query(base, 60).unwrap();
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[0].ts, base);
        assert!((rows[0].host_cpu - 20.0).abs() < 1e-9);
        assert!((rows[0].cont_mem_pct.unwrap() - 60.0).abs() < 1e-9);
        assert_eq!(rows[0].cont_rss, 200);
        // Traffic rates average per bucket like the other rates:
        // in = avg(100, 200, 300), out = avg(1000, 2000, 3000).
        assert!((rows[0].net_in_bps - 200.0).abs() < 1e-9);
        assert!((rows[0].net_out_bps - 2000.0).abs() < 1e-9);
        assert_eq!(rows[1].ts, base + 60);
        assert!((rows[1].host_cpu - 40.0).abs() < 1e-9);
        assert_eq!(rows[2].ts, base + 300);
        assert!((rows[2].host_cpu - 50.0).abs() < 1e-9);
        assert_eq!(rows[3].ts, base + 600);
        assert_eq!(rows[3].cont_mem_pct, None, "all-NULL bucket stays NULL");

        // 300s buckets: [10,20,30,40] -> 25 (rss avg 250), [50] -> 50.
        let rows = store.system_samples_query(base, 300).unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].ts, base);
        assert!((rows[0].host_cpu - 25.0).abs() < 1e-9);
        assert!((rows[0].cont_cpu - 12.5).abs() < 1e-9);
        assert!((rows[0].cont_mem_pct.unwrap() - 75.0).abs() < 1e-9);
        assert_eq!(rows[0].cont_rss, 250);
        assert_eq!(rows[1].ts, base + 300);

        // Prune drops strictly-older rows.
        store.system_samples_prune(base + 60).unwrap();
        let rows = store.system_samples_query(0, 0).unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].ts, base + 70);
    }

    #[test]
    fn owner_email_reconcile_moves_ownership_and_guarantees_admin() {
        let (store, dir) = temp_store("owner-reconcile");
        let first_id = store
            .create_first_user("first@x.com", "F", "hash", &["admin".to_string()])
            .unwrap()
            .unwrap();
        let boss_id = store
            .create_user("boss@x.com", "B", "hash", &["user".to_string()])
            .unwrap();
        let third_id = store.create_user("third@x.com", "T", "hash", &[]).unwrap();
        assert!(store.user_by_id(first_id).unwrap().unwrap().is_owner);

        // Case/whitespace-insensitive match moves sole ownership to
        // boss and appends admin, keeping the existing role.
        let got = {
            let mut conn = store.conn.lock().unwrap();
            reconcile_owner_email(&mut conn, "  BOSS@x.com ").unwrap()
        };
        assert_eq!(got, Some(boss_id));
        let boss = store.user_by_id(boss_id).unwrap().unwrap();
        assert!(boss.is_owner);
        assert_eq!(boss.roles, vec!["user".to_string(), "admin".to_string()]);
        assert!(!store.user_by_id(first_id).unwrap().unwrap().is_owner);
        assert!(!store.user_by_id(third_id).unwrap().unwrap().is_owner);

        // Idempotent: reconciling the same owner again changes nothing.
        let got = {
            let mut conn = store.conn.lock().unwrap();
            reconcile_owner_email(&mut conn, "boss@x.com").unwrap()
        };
        assert_eq!(got, Some(boss_id));
        assert!(store.user_by_id(boss_id).unwrap().unwrap().is_owner);

        // Moving to a role-less user guarantees exactly admin.
        let got = {
            let mut conn = store.conn.lock().unwrap();
            reconcile_owner_email(&mut conn, "third@x.com").unwrap()
        };
        assert_eq!(got, Some(third_id));
        let third = store.user_by_id(third_id).unwrap().unwrap();
        assert!(third.is_owner);
        assert_eq!(third.roles, vec!["admin".to_string()]);
        assert!(!store.user_by_id(boss_id).unwrap().unwrap().is_owner);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn owner_email_reconcile_unknown_or_blank_is_noop() {
        let (store, dir) = temp_store("owner-reconcile-noop");
        let first_id = store
            .create_first_user("first@x.com", "F", "hash", &["admin".to_string()])
            .unwrap()
            .unwrap();
        let second_id = store
            .create_user("second@x.com", "S", "hash", &["user".to_string()])
            .unwrap();
        for email in ["ghost@x.com", "", "   "] {
            let got = {
                let mut conn = store.conn.lock().unwrap();
                reconcile_owner_email(&mut conn, email).unwrap()
            };
            assert_eq!(got, None, "{email:?} must not match");
            // Backfilled/first-account owner stands, roles untouched.
            assert!(store.user_by_id(first_id).unwrap().unwrap().is_owner);
            let second = store.user_by_id(second_id).unwrap().unwrap();
            assert!(!second.is_owner);
            assert_eq!(second.roles, vec!["user".to_string()]);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn log_retention_cutoff_logic() {
        let now: i64 = 1_800_000_000;
        // Absent keys: request logs default to 30 days, audit log to
        // keep-forever.
        let (req, audit) = log_retention_cutoffs(&serde_json::json!({}), now);
        assert_eq!(req, Some(now - 30 * 86_400));
        assert_eq!(audit, None);
        // Explicit values, including numeric strings.
        let doc = serde_json::json!({
            "request_log_retention_days": 1,
            "audit_log_retention_days": "7",
        });
        let (req, audit) = log_retention_cutoffs(&doc, now);
        assert_eq!(req, Some(now - 86_400));
        assert_eq!(audit, Some(now - 7 * 86_400));
        // 0 = keep forever for both.
        let doc = serde_json::json!({
            "request_log_retention_days": 0,
            "audit_log_retention_days": 0,
        });
        assert_eq!(log_retention_cutoffs(&doc, now), (None, None));
        // Negative clamps to 0 (keep forever, never delete-all);
        // absurd clamps to MAX_RETENTION_DAYS; garbage falls back to
        // the defaults.
        let doc = serde_json::json!({
            "request_log_retention_days": -5,
            "audit_log_retention_days": 999_999,
        });
        let (req, audit) = log_retention_cutoffs(&doc, now);
        assert_eq!(req, None);
        assert_eq!(audit, Some(now - MAX_RETENTION_DAYS * 86_400));
        let doc = serde_json::json!({
            "request_log_retention_days": "soon",
            "audit_log_retention_days": true,
        });
        let (req, audit) = log_retention_cutoffs(&doc, now);
        assert_eq!(req, Some(now - 30 * 86_400));
        assert_eq!(audit, None);
    }

    #[test]
    fn log_retention_prune_deletes_old_keeps_fresh_and_zero_disables() {
        use crate::reqlog::RequestLog;
        let store = memory_store();
        let now: i64 = 1_800_000_000;
        let old = now - 2 * 86_400;
        let fresh = now - 3600;
        let row = |created_at: i64| RequestLog {
            created_at,
            method: "GET".into(),
            host: "example.com".into(),
            path: "/".into(),
            status: 200,
            latency_ms: 1,
            response_bytes: 1,
            client_ip: "203.0.113.7".into(),
            upstream: "127.0.0.1:3000".into(),
            user_agent: "test".into(),
            request_id: String::new(), upstream_ms: 0, timing: String::new(),
        };
        // 2500 old request rows exercise the chunked delete (>2
        // chunks), plus one fresh row in each table.
        let mut rows: Vec<RequestLog> = (0..2500).map(|_| row(old)).collect();
        rows.push(row(fresh));
        store.request_logs_insert(&rows).unwrap();
        {
            let conn = store.conn.lock().unwrap();
            for ts in [old, old, fresh] {
                conn.execute(
                    "INSERT INTO audit_log (user_id, action, resource, resource_id, created_at)
                     VALUES (1, 'create', 'proxy_hosts', 1, ?1)",
                    params![ts],
                )
                .unwrap();
            }
        }
        store
            .settings_put(&serde_json::json!({
                "request_log_retention_days": 1,
                "audit_log_retention_days": 1,
            }))
            .unwrap();
        let (req_deleted, audit_deleted) = store.logs_retention_prune(now).unwrap();
        assert_eq!(req_deleted, 2500);
        assert_eq!(audit_deleted, 2);
        let (_, total) = store
            .request_logs_query(&crate::reqlog::RequestLogQuery::default())
            .unwrap();
        assert_eq!(total, 1, "only the fresh request row remains");
        assert_eq!(store.audit_list(10).unwrap().len(), 1);

        // 0 disables age pruning entirely, however old the rows are.
        store.request_logs_insert(&[row(old)]).unwrap();
        {
            let conn = store.conn.lock().unwrap();
            conn.execute(
                "INSERT INTO audit_log (user_id, action, resource, resource_id, created_at)
                 VALUES (1, 'create', 'proxy_hosts', 1, ?1)",
                params![old],
            )
            .unwrap();
        }
        store
            .settings_put(&serde_json::json!({
                "request_log_retention_days": 0,
                "audit_log_retention_days": 0,
            }))
            .unwrap();
        assert_eq!(store.logs_retention_prune(now).unwrap(), (0, 0));
        let (_, total) = store
            .request_logs_query(&crate::reqlog::RequestLogQuery::default())
            .unwrap();
        assert_eq!(total, 2);
        assert_eq!(store.audit_list(10).unwrap().len(), 2);
    }

    #[test]
    fn snapshot_carries_ssrf_opt_in() {
        let (store, dir) = temp_store("snapshot-flag");
        assert!(!store.build_snapshot().allow_private_upstreams);
        store
            .settings_put(&serde_json::json!({ "allow_private_upstreams": true }))
            .unwrap();
        assert!(store.build_snapshot().allow_private_upstreams);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn raw_column(dir: &Path, sql: &str) -> Option<String> {
        let conn = Connection::open(dir.join("database.sqlite")).unwrap();
        conn.query_row(sql, [], |r| r.get::<_, Option<String>>(0))
            .unwrap()
    }

    #[test]
    fn encryption_at_rest_round_trip_and_tamper_flag() {
        let (store, dir) = temp_store("enc-roundtrip");
        // Key file generated on boot, 32 raw bytes, mode 600.
        let key = std::fs::read(dir.join("encryption.key")).unwrap();
        assert_eq!(key.len(), 32);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join("encryption.key"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let user_id = store
            .create_user("a@example.com", "A", "hash", &["admin".to_string()])
            .unwrap();
        store
            .user_set_totp_pending(user_id, "JBSWY3DPEHPK3PXP")
            .unwrap();
        let provider_id = store
            .ai_provider_insert(
                "Mock",
                "openai",
                "http://127.0.0.1:9/v1",
                "m",
                "vision-fast",
                "analysis-strong",
                "sk-secret-key",
                true,
                false,
            )
            .unwrap();
        store
            .settings_put(&serde_json::json!({ "cf_api_token": "cf-secret-token" }))
            .unwrap();
        let conv_id = store
            .ai_conversation_insert("hello secret title", Some(provider_id), "Mock", "m")
            .unwrap();
        let msg_id = store
            .ai_message_insert(
                conv_id,
                "assistant",
                "secret chat content",
                Some(&serde_json::json!({
                    "pending_actions": [{
                        "action_id": "act_1",
                        "status": "pending",
                        "args": { "password": "hunter2-hunter2" }
                    }]
                })),
            )
            .unwrap();

        // Everything sensitive is ciphertext in the raw database.
        for (label, sql) in [
            ("totp", "SELECT totp_secret FROM users"),
            ("provider key", "SELECT api_key FROM ai_providers"),
            ("title", "SELECT title FROM ai_conversations"),
            ("content", "SELECT content FROM ai_messages"),
            ("meta", "SELECT meta FROM ai_messages"),
        ] {
            let raw = raw_column(&dir, sql).expect(label);
            assert!(raw.starts_with("enc:v1:"), "{label} not encrypted: {raw}");
            assert!(!raw.contains("secret"), "{label} leaks plaintext");
        }
        let settings_raw = raw_column(&dir, "SELECT value FROM settings WHERE key='main'").unwrap();
        assert!(settings_raw.contains("enc:v1:"), "cf token not encrypted");
        assert!(!settings_raw.contains("cf-secret-token"));

        // Reads decrypt transparently.
        assert_eq!(
            store
                .user_by_id(user_id)
                .unwrap()
                .unwrap()
                .totp_secret
                .as_deref(),
            Some("JBSWY3DPEHPK3PXP")
        );
        let stored_provider = store.ai_provider_get(provider_id).unwrap().unwrap();
        assert_eq!(stored_provider.api_key, "sk-secret-key");
        assert_eq!(stored_provider.vision_model, "vision-fast");
        assert_eq!(stored_provider.analysis_model, "analysis-strong");
        let settings = store.settings_get().unwrap();
        assert_eq!(settings["cf_api_token"], "cf-secret-token");
        assert!(settings.get("cf_api_token_hmac").is_none());
        assert!(settings.get("__encryption_key_check").is_none());
        let conv = store.ai_conversation_get(conv_id).unwrap().unwrap();
        assert_eq!(conv.title, "hello secret title");
        assert!(conv.title_integrity_ok);
        let messages = store.ai_messages_list(conv_id).unwrap();
        assert_eq!(messages[0].content, "secret chat content");
        assert!(messages[0].integrity_ok);
        assert_eq!(store.ai_messages_pending(conv_id).unwrap().len(), 1);

        // Tamper with the stored ciphertext: flagged, meta dropped,
        // pending action can no longer surface.
        {
            let conn = Connection::open(dir.join("database.sqlite")).unwrap();
            conn.execute(
                "UPDATE ai_messages SET content = 'enc:v1:AAAAAAAAAAAAAAAAAAAAAAAA' \
                 WHERE id = ?1",
                params![msg_id],
            )
            .unwrap();
        }
        let messages = store.ai_messages_list(conv_id).unwrap();
        assert!(!messages[0].integrity_ok);
        assert_eq!(messages[0].content, "[message integrity check failed]");
        assert!(messages[0].meta.is_none());
        assert!(store.ai_messages_pending(conv_id).unwrap().is_empty());
        // Re-tagging a tampered row through meta update is refused.
        assert!(store
            .ai_message_update_meta(msg_id, &serde_json::json!({}))
            .is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_plaintext_migration_is_idempotent() {
        let dir =
            std::env::temp_dir().join(format!("ppm-store-test-enc-legacy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Build a pre-Wave-J database: schema + plaintext rows, no key.
        {
            let conn = Connection::open(dir.join("database.sqlite")).unwrap();
            conn.execute_batch(MIGRATION).unwrap();
            ensure_column(
                &conn,
                "users",
                "totp_secret",
                "ALTER TABLE users ADD COLUMN totp_secret TEXT",
            )
            .unwrap();
            ensure_column(
                &conn,
                "users",
                "totp_enabled",
                "ALTER TABLE users ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0",
            )
            .unwrap();
            ensure_column(
                &conn,
                "users",
                "recovery_codes",
                "ALTER TABLE users ADD COLUMN recovery_codes TEXT NOT NULL DEFAULT '[]'",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO users (email, name, password_hash, roles, enabled, created_at, updated_at, totp_secret, totp_enabled) \
                 VALUES ('a@example.com', 'A', 'hash', '[\"admin\"]', 1, 1, 1, 'JBSWY3DPEHPK3PXP', 1)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO ai_providers (name, kind, base_url, model, api_key, enabled, is_default, builtin, created_at, updated_at) \
                 VALUES ('Mock', 'openai', 'http://x/v1', 'm', 'sk-legacy', 1, 1, 0, 1, 1)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO ai_conversations (title, provider_id, provider_name, model, created_at, updated_at) \
                 VALUES ('legacy title', 1, 'Mock', 'm', 1, 1)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO ai_messages (conversation_id, role, content, meta, created_at) \
                 VALUES (1, 'user', 'legacy chat', '{\"tool_calls\":[]}', 1)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO settings (key, value) VALUES ('main', '{\"cf_api_token\":\"cf-legacy\"}')",
                [],
            )
            .unwrap();
        }
        let store = Store::open(&dir).unwrap();
        assert_eq!(
            store
                .user_by_email("a@example.com")
                .unwrap()
                .unwrap()
                .totp_secret
                .as_deref(),
            Some("JBSWY3DPEHPK3PXP")
        );
        assert_eq!(store.ai_providers_list().unwrap()[0].api_key, "sk-legacy");
        assert_eq!(store.settings_get().unwrap()["cf_api_token"], "cf-legacy");
        assert_eq!(
            store.ai_conversation_get(1).unwrap().unwrap().title,
            "legacy title"
        );
        let messages = store.ai_messages_list(1).unwrap();
        assert_eq!(messages[0].content, "legacy chat");
        assert!(messages[0].integrity_ok);
        let raw_after_first = raw_column(&dir, "SELECT content FROM ai_messages").unwrap();
        assert!(raw_after_first.starts_with("enc:v1:"));
        drop(store);

        // Second boot: migration is a no-op, ciphertext unchanged.
        let store = Store::open(&dir).unwrap();
        assert_eq!(
            raw_column(&dir, "SELECT content FROM ai_messages").unwrap(),
            raw_after_first
        );
        assert_eq!(store.ai_messages_list(1).unwrap()[0].content, "legacy chat");
        drop(store);

        // Wrong key: loud boot error, never plaintext fallback.
        std::fs::write(dir.join("encryption.key"), [9u8; 32]).unwrap();
        let err = Store::open(&dir).err().expect("wrong key must fail");
        assert!(err.contains("key-check"), "unexpected error: {err}");

        // Missing key for an encrypted database: also a loud error,
        // and no replacement key is generated.
        std::fs::remove_file(dir.join("encryption.key")).unwrap();
        let err = Store::open(&dir).err().expect("missing key must fail");
        assert!(err.contains("missing"), "unexpected error: {err}");
        assert!(!dir.join("encryption.key").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_unique_enqueue_creates_one_issuance() {
        let (store, dir) = temp_store("unique-enqueue");
        let store = std::sync::Arc::new(store);
        let mut handles = Vec::new();
        for _ in 0..8 {
            let store = store.clone();
            handles.push(std::thread::spawn(move || {
                store
                    .acme_enqueue_unique(42, "renew", "double click")
                    .unwrap()
            }));
        }
        let results: Vec<(i64, bool)> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert_eq!(results.iter().filter(|(_, created)| *created).count(), 1);
        assert!(results.iter().all(|(id, _)| *id == results[0].0));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cas_rejects_stale_expected_and_keeps_concurrent_change() {
        let (store, dir) = temp_store("cas");
        let doc = serde_json::json!({"id": 0, "domain_names": ["a.example.com"], "enabled": true});
        let id = store.insert_with_id(Kind::ProxyHosts, &doc, true).unwrap();
        let read = store.get(Kind::ProxyHosts, id).unwrap().unwrap();
        // Concurrent publish/one-click change lands first.
        let mut concurrent = read.clone();
        concurrent["pending_certificate_id"] = serde_json::json!(7);
        assert!(store
            .update_cas(Kind::ProxyHosts, id, &read, &concurrent, true)
            .unwrap());
        // A host edit based on the stale read must not overwrite it.
        let mut stale_edit = read.clone();
        stale_edit["forward_port"] = serde_json::json!(9999);
        assert!(!store
            .update_cas(Kind::ProxyHosts, id, &read, &stale_edit, true)
            .unwrap());
        let saved = store.get(Kind::ProxyHosts, id).unwrap().unwrap();
        assert_eq!(saved["pending_certificate_id"], serde_json::json!(7));
        assert!(saved.get("forward_port").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
