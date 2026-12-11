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
}

pub struct Store {
    conn: Mutex<Connection>,
    pub data_dir: PathBuf,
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
        })
    }
}

const MIGRATION: &str = "
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL DEFAULT '',
    password_hash TEXT NOT NULL,
    roles TEXT NOT NULL DEFAULT '[\"admin\"]',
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
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
";

impl Store {
    pub fn open(data_dir: &Path) -> Result<Store, String> {
        std::fs::create_dir_all(data_dir.join("certs")).map_err(|e| e.to_string())?;
        let conn = Connection::open(data_dir.join("database.sqlite"))
            .map_err(|e| e.to_string())?;
        conn.execute_batch(MIGRATION).map_err(|e| e.to_string())?;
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
        })
    }

    const USER_COLS: &'static str =
        "id, email, name, roles, password_hash, enabled, created_at, updated_at";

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

    // ---- snapshot ----

    fn docs_as<T: serde::de::DeserializeOwned>(&self, kind: Kind) -> Vec<T> {
        self.list(kind)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|v| serde_json::from_value(v).ok())
            .collect()
    }

    pub fn build_snapshot(&self) -> Snapshot {
        Snapshot {
            proxy_hosts: self.docs_as(Kind::ProxyHosts),
            redirection_hosts: self.docs_as(Kind::RedirectionHosts),
            dead_hosts: self.docs_as(Kind::DeadHosts),
            certificates: self.docs_as(Kind::Certificates),
            access_lists: self.docs_as(Kind::AccessLists),
        }
    }

    /// Regenerate /data/snapshot.json atomically (tmp file + rename).
    pub fn write_snapshot(&self) -> Result<(), String> {
        let snap = self.build_snapshot();
        let body = serde_json::to_string_pretty(&snap).map_err(|e| e.to_string())?;
        let tmp = self.data_dir.join("snapshot.json.tmp");
        std::fs::write(&tmp, body).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, self.data_dir.join("snapshot.json"))
            .map_err(|e| e.to_string())?;
        Ok(())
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
    std::fs::write(&path, &secret).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(secret)
}
