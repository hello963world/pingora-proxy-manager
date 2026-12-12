//! SQLite storage (rusqlite, bundled). One connection behind a Mutex;
//! entity bodies are stored as JSON docs, users get real columns because
//! login needs indexed lookup by email.

use crate::auth::now_unix;
use crate::model::Snapshot;
use rusqlite::{params, Connection};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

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
    /// Container memory as % of its cgroup limit; None when the
    /// container has no memory limit.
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
    user_agent TEXT NOT NULL DEFAULT ''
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
    api_key TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 0,
    is_default INTEGER NOT NULL DEFAULT 0,
    builtin INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS ai_conversations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL DEFAULT '',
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

impl Store {
    pub fn open(data_dir: &Path) -> Result<Store, String> {
        std::fs::create_dir_all(data_dir.join("certs")).map_err(|e| e.to_string())?;
        std::fs::create_dir_all(data_dir.join("logs")).map_err(|e| e.to_string())?;
        let conn = Connection::open(data_dir.join("database.sqlite"))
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
        // Container memory % joined system_samples after the table
        // shipped; NULL when the container has no memory limit.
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
        Ok(Store {
            conn: Mutex::new(conn),
            data_dir: data_dir.to_path_buf(),
        })
    }

    // ---- generic entity CRUD (JSON docs) ----

    pub fn list(&self, kind: Kind) -> Result<Vec<Value>, String> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(&format!("SELECT doc FROM {} ORDER BY id", kind.table()))
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for row in rows {
            let doc = row.map_err(|e| e.to_string())?;
            out.push(serde_json::from_str(&doc).unwrap_or(Value::Null));
        }
        Ok(out)
    }

    pub fn get(&self, kind: Kind, id: i64) -> Result<Option<Value>, String> {
        let conn = self.conn.lock().unwrap();
        let doc: Option<String> = conn
            .query_row(
                &format!("SELECT doc FROM {} WHERE id = ?1", kind.table()),
                params![id],
                |r| r.get(0),
            )
            .ok();
        Ok(doc.map(|d| serde_json::from_str(&d).unwrap_or(Value::Null)))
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
        let mut doc = match self.get(kind, id)? {
            Some(d) => d,
            None => return Ok(None),
        };
        let new_state = !doc["enabled"].as_bool().unwrap_or(true);
        doc["enabled"] = Value::from(new_state);
        doc["updated_at"] = Value::from(now_unix());
        self.update(kind, id, &doc, new_state)?;
        Ok(Some(new_state))
    }

    pub fn count(&self, kind: Kind) -> Result<i64, String> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            &format!("SELECT COUNT(*) FROM {}", kind.table()),
            [],
            |r| r.get(0),
        )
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
            "INSERT INTO users (email, name, password_hash, roles, enabled, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, 1, ?5, ?5)",
            params![
                email,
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
                email,
                name,
                password_hash,
                serde_json::to_string(roles).unwrap(),
                now
            ],
        )
        .map_err(|e| e.to_string())?;
        Ok(conn.last_insert_rowid())
    }

    fn row_to_user(row: &rusqlite::Row) -> rusqlite::Result<UserRow> {
        let roles_s: String = row.get(3)?;
        Ok(UserRow {
            id: row.get(0)?,
            email: row.get(1)?,
            name: row.get(2)?,
            password_hash: row.get(4)?,
            roles: serde_json::from_str(&roles_s).unwrap_or_default(),
            enabled: row.get::<_, i64>(5)? != 0,
            created_at: row.get(6)?,
            updated_at: row.get(7)?,
            totp_secret: row.get(8)?,
            totp_enabled: row.get::<_, i64>(9)? != 0,
            recovery_codes: row.get(10)?,
        })
    }

    const USER_COLS: &'static str =
        "id, email, name, roles, password_hash, enabled, created_at, updated_at, \
         totp_secret, totp_enabled, recovery_codes";

    pub fn user_by_email(&self, email: &str) -> Result<Option<UserRow>, String> {
        let conn = self.conn.lock().unwrap();
        let r = conn.query_row(
            &format!("SELECT {} FROM users WHERE email = ?1", Self::USER_COLS),
            params![email],
            Self::row_to_user,
        );
        match r {
            Ok(u) => Ok(Some(u)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }

    pub fn user_by_id(&self, id: i64) -> Result<Option<UserRow>, String> {
        let conn = self.conn.lock().unwrap();
        let r = conn.query_row(
            &format!("SELECT {} FROM users WHERE id = ?1", Self::USER_COLS),
            params![id],
            Self::row_to_user,
        );
        match r {
            Ok(u) => Ok(Some(u)),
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
            .query_map([], Self::row_to_user)
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| e.to_string())?);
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
            .query_row("SELECT enabled FROM users WHERE id = ?1", params![id], |r| {
                r.get(0)
            })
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
    pub fn update_profile(
        &self,
        id: i64,
        name: &str,
        email: &str,
    ) -> Result<bool, String> {
        let conn = self.conn.lock().unwrap();
        let n = conn
            .execute(
                "UPDATE users SET name = ?1, email = ?2, updated_at = ?3 WHERE id = ?4",
                params![name, email, now_unix(), id],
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
        let conn = self.conn.lock().unwrap();
        let n = conn
            .execute(
                "UPDATE users SET totp_secret = ?1, updated_at = ?2 WHERE id = ?3",
                params![secret, now_unix(), id],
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
                "UPDATE users SET totp_enabled = 0, totp_secret = NULL, recovery_codes = '[]',
                 updated_at = ?1 WHERE id = ?2",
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

    // ---- audit + settings ----

    pub fn audit(&self, user_id: i64, action: &str, resource: &str, resource_id: i64) {
        if let Ok(conn) = self.conn.lock() {
            let _ = conn.execute(
                "INSERT INTO audit_log (user_id, action, resource, resource_id, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![user_id, action, resource, resource_id, now_unix()],
            );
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
    pub fn request_logs_insert(
        &self,
        rows: &[crate::reqlog::RequestLog],
    ) -> Result<(), String> {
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
                      response_bytes, client_ip, upstream, user_agent)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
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
                ])
                .map_err(|e| e.to_string())?;
            }
        }
        tx.commit().map_err(|e| e.to_string())
    }

    /// Retention: delete the oldest rows (in chunks of 1000) until at
    /// most `max_rows` remain.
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
                        response_bytes, client_ip, upstream, user_agent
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

    pub fn settings_get(&self) -> Result<Value, String> {
        let conn = self.conn.lock().unwrap();
        let v: Option<String> = conn
            .query_row(
                "SELECT value FROM settings WHERE key = 'main'",
                [],
                |r| r.get(0),
            )
            .ok();
        Ok(v.map(|s| serde_json::from_str(&s).unwrap_or(Value::Null))
            .unwrap_or_else(|| serde_json::json!({})))
    }

    pub fn settings_put(&self, value: &Value) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO settings (key, value) VALUES ('main', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![value.to_string()],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    // ---- AI assistant (providers / conversations / messages) ----

    fn row_to_ai_provider(row: &rusqlite::Row) -> rusqlite::Result<AiProviderRow> {
        Ok(AiProviderRow {
            id: row.get(0)?,
            name: row.get(1)?,
            kind: row.get(2)?,
            base_url: row.get(3)?,
            model: row.get(4)?,
            api_key: row.get(5)?,
            enabled: row.get::<_, i64>(6)? != 0,
            is_default: row.get::<_, i64>(7)? != 0,
            builtin: row.get::<_, i64>(8)? != 0,
            created_at: row.get(9)?,
            updated_at: row.get(10)?,
        })
    }

    const AI_PROVIDER_COLS: &'static str = "id, name, kind, base_url, model, api_key, \
         enabled, is_default, builtin, created_at, updated_at";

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
            .query_map([], Self::row_to_ai_provider)
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| e.to_string())?);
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
            Self::row_to_ai_provider,
        );
        match r {
            Ok(p) => Ok(Some(p)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }

    pub fn ai_provider_insert(
        &self,
        name: &str,
        kind: &str,
        base_url: &str,
        model: &str,
        api_key: &str,
        enabled: bool,
        builtin: bool,
    ) -> Result<i64, String> {
        let conn = self.conn.lock().unwrap();
        let now = now_unix();
        conn.execute(
            "INSERT INTO ai_providers
             (name, kind, base_url, model, api_key, enabled, is_default, builtin, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7, ?8, ?8)",
            params![
                name,
                kind,
                base_url,
                model,
                api_key,
                enabled as i64,
                builtin as i64,
                now
            ],
        )
        .map_err(|e| e.to_string())?;
        Ok(conn.last_insert_rowid())
    }

    /// Persist a whole provider row. When the row is marked default,
    /// every other row's default flag is cleared in the same lock, so
    /// there is never more than one default.
    pub fn ai_provider_update(&self, p: &AiProviderRow) -> Result<bool, String> {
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
                 api_key = ?5, enabled = ?6, is_default = ?7, updated_at = ?8
                 WHERE id = ?9",
                params![
                    p.name,
                    p.kind,
                    p.base_url,
                    p.model,
                    p.api_key,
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
        conn.execute(
            "INSERT INTO ai_conversations (title, provider_id, provider_name, model, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?5)",
            params![title, provider_id, provider_name, model, now],
        )
        .map_err(|e| e.to_string())?;
        Ok(conn.last_insert_rowid())
    }

    fn row_to_ai_conversation(row: &rusqlite::Row) -> rusqlite::Result<AiConversationRow> {
        Ok(AiConversationRow {
            id: row.get(0)?,
            title: row.get(1)?,
            provider_id: row.get(2)?,
            provider_name: row.get(3)?,
            model: row.get(4)?,
            message_count: row.get(5)?,
            created_at: row.get(6)?,
            updated_at: row.get(7)?,
        })
    }

    const AI_CONVERSATION_COLS: &'static str = "c.id, c.title, c.provider_id, c.provider_name, \
         c.model, (SELECT COUNT(*) FROM ai_messages m WHERE m.conversation_id = c.id), \
         c.created_at, c.updated_at";

    pub fn ai_conversations_list(&self) -> Result<Vec<AiConversationRow>, String> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(&format!(
                "SELECT {} FROM ai_conversations c ORDER BY c.updated_at DESC, c.id DESC",
                Self::AI_CONVERSATION_COLS
            ))
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], Self::row_to_ai_conversation)
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| e.to_string())?);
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
            Self::row_to_ai_conversation,
        );
        match r {
            Ok(c) => Ok(Some(c)),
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
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO ai_messages (conversation_id, role, content, meta, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                conversation_id,
                role,
                content,
                meta.map(|m| m.to_string()),
                now_unix()
            ],
        )
        .map_err(|e| e.to_string())?;
        Ok(conn.last_insert_rowid())
    }

    fn row_to_ai_message(row: &rusqlite::Row) -> rusqlite::Result<AiMessageRow> {
        let meta_s: Option<String> = row.get(4)?;
        Ok(AiMessageRow {
            id: row.get(0)?,
            conversation_id: row.get(1)?,
            role: row.get(2)?,
            content: row.get(3)?,
            meta: meta_s.and_then(|s| serde_json::from_str(&s).ok()),
            created_at: row.get(5)?,
        })
    }

    pub fn ai_messages_list(&self, conversation_id: i64) -> Result<Vec<AiMessageRow>, String> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT id, conversation_id, role, content, meta, created_at
                 FROM ai_messages WHERE conversation_id = ?1 ORDER BY id",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![conversation_id], Self::row_to_ai_message)
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| e.to_string())?);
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
                "SELECT id, conversation_id, role, content, meta, created_at
                 FROM ai_messages
                 WHERE conversation_id = ?1 AND (?2 IS NULL OR id < ?2)
                 ORDER BY id DESC LIMIT ?3",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(
                params![conversation_id, before, limit + 1],
                Self::row_to_ai_message,
            )
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| e.to_string())?);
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
    pub fn ai_messages_pending(
        &self,
        conversation_id: i64,
    ) -> Result<Vec<AiMessageRow>, String> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT id, conversation_id, role, content, meta, created_at
                 FROM ai_messages
                 WHERE conversation_id = ?1 AND meta IS NOT NULL
                   AND EXISTS (
                       SELECT 1
                       FROM json_each(json_extract(meta, '$.pending_actions'))
                       WHERE json_extract(value, '$.status') = 'pending'
                   )
                 ORDER BY id",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![conversation_id], Self::row_to_ai_message)
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    /// Rewrite one message's meta JSON (pending-action status
    /// transitions: pending -> approved/rejected after confirmation).
    pub fn ai_message_update_meta(&self, id: i64, meta: &Value) -> Result<bool, String> {
        let conn = self.conn.lock().unwrap();
        let n = conn
            .execute(
                "UPDATE ai_messages SET meta = ?1 WHERE id = ?2",
                params![meta.to_string(), id],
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
        conn.execute(
            "UPDATE acme_requests
             SET status = 'processing', attempts = attempts + 1, updated_at = ?2
             WHERE id = ?1",
            params![id, now],
        )
        .map_err(|e| e.to_string())?;
        self.acme_get_locked(&conn, id)
    }

    fn acme_get_locked(
        &self,
        conn: &Connection,
        id: i64,
    ) -> Result<Option<AcmeRequest>, String> {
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

    pub fn build_snapshot(&self) -> Snapshot {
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
        Snapshot {
            proxy_hosts: self.docs_as(Kind::ProxyHosts),
            redirection_hosts: self.docs_as(Kind::RedirectionHosts),
            dead_hosts: self.docs_as(Kind::DeadHosts),
            certificates: self.docs_as(Kind::Certificates),
            access_lists: self.docs_as(Kind::AccessLists),
            allow_private_upstreams: allow_private,
            panel_proxy_host_id,
        }
    }

    /// Regenerate /data/snapshot.json atomically (tmp file + rename).
    /// The document carries access-list bcrypt hashes, so it is written
    /// with mode 600 (SECURITY-REVIEW #14).
    pub fn write_snapshot(&self) -> Result<(), String> {
        let snap = self.build_snapshot();
        let body = serde_json::to_string_pretty(&snap).map_err(|e| e.to_string())?;
        let tmp = self.data_dir.join("snapshot.json.tmp");
        write_file_0600(&tmp, body.as_bytes())?;
        std::fs::rename(&tmp, self.data_dir.join("snapshot.json"))
            .map_err(|e| e.to_string())?;
        Ok(())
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
        let dir = std::env::temp_dir().join(format!(
            "ppm-store-test-{}-{}",
            tag,
            std::process::id()
        ));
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
        store.system_sample_insert(&sample(base, 10.0, 100)).unwrap();
        store.system_sample_insert(&sample(base + 10, 20.0, 200)).unwrap();
        store.system_sample_insert(&sample(base + 20, 30.0, 300)).unwrap();
        store.system_sample_insert(&sample(base + 70, 40.0, 400)).unwrap();
        store.system_sample_insert(&sample(base + 310, 50.0, 500)).unwrap();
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
}
