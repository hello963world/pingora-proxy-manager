//! Phase 5 part 4 + listener/telemetry settings (parts 10-14):
//! ServerConf from panel settings/env, internal backup/restore,
//! listener socket options and global protocol toggles.
//!
//! Boot-time values are read once in main.rs (Pingora takes
//! ServerConf/listener options at service construction); the panel
//! marks them restart-applied. Defaults reproduce 0.1.9 exactly:
//! `Server::new(None)` used ServerConf::default() (threads 1,
//! work-stealing on, pool 128, max_retries 16, grace None -> the
//! upstream 300s default).

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct OpsConfig {
    pub threads: usize,
    pub work_stealing: bool,
    pub listener_tasks_per_fd: usize,
    pub max_retries: usize,
    pub upstream_keepalive_pool_size: usize,
    pub grace_period_secs: u64,
    pub graceful_shutdown_timeout_secs: u64,
    pub upgrade_sock: String,
    pub pid_file: String,
    pub error_log: String,
    pub ca_file: String,
    pub client_bind_ipv4: String,
    pub client_bind_ipv6: String,
    pub upstream_connect_offload_pools: usize,
    pub upstream_connect_offload_threads: usize,
    pub downstream_tls_offload_pools: usize,
    pub downstream_tls_offload_threads: usize,
    pub max_blocking_threads: usize,
    pub blocking_threads_ttl_secs: u64,
    // Listener socket options (TcpSocketOptions).
    pub listener_reuseport: bool,
    pub listener_tcp_fastopen: usize,
    pub listener_dscp: u32,
    pub listener_snd_buf: usize,
    pub listener_recv_buf: usize,
    pub listener_ipv6_only: bool,
    // Global protocol toggles.
    pub h2c_enabled: bool,
    pub allow_connect_proxying: bool,
    pub downstream_h2_max_streams: u32,
    pub downstream_h2_initial_window: u32,
    pub downstream_h2_connection_window: u32,
    pub downstream_h2_max_frame_size: u32,
    pub downstream_h2_max_header_list_size: u32,
    pub proxy_protocol_inbound_enabled: bool,
    pub proxy_protocol_inbound_version: u32,
    pub proxy_protocol_trusted_cidrs: String,
    pub tls_passthrough_port: u16,
    pub sentry_dsn: String,
    pub sentry_environment: String,
    pub foundations_enabled: bool,
    pub foundations_port: u16,
    pub http3_enabled: bool,
}

impl Default for OpsConfig {
    fn default() -> Self {
        OpsConfig {
            threads: 1,
            work_stealing: true,
            listener_tasks_per_fd: 1,
            max_retries: 16,
            upstream_keepalive_pool_size: 128,
            grace_period_secs: 0,
            graceful_shutdown_timeout_secs: 0,
            upgrade_sock: String::new(),
            pid_file: String::new(),
            error_log: String::new(),
            ca_file: String::new(),
            client_bind_ipv4: String::new(),
            client_bind_ipv6: String::new(),
            upstream_connect_offload_pools: 0,
            upstream_connect_offload_threads: 0,
            downstream_tls_offload_pools: 0,
            downstream_tls_offload_threads: 0,
            max_blocking_threads: 0,
            blocking_threads_ttl_secs: 0,
            listener_reuseport: false,
            listener_tcp_fastopen: 0,
            listener_dscp: 0,
            listener_snd_buf: 0,
            listener_recv_buf: 0,
            listener_ipv6_only: false,
            h2c_enabled: false,
            allow_connect_proxying: false,
            downstream_h2_max_streams: 0,
            downstream_h2_initial_window: 0,
            downstream_h2_connection_window: 0,
            downstream_h2_max_frame_size: 0,
            downstream_h2_max_header_list_size: 0,
            proxy_protocol_inbound_enabled: false,
            proxy_protocol_inbound_version: 0,
            proxy_protocol_trusted_cidrs: String::new(),
            tls_passthrough_port: 0,
            sentry_dsn: String::new(),
            sentry_environment: String::new(),
            foundations_enabled: false,
            foundations_port: 0,
            http3_enabled: false,
        }
    }
}

fn get_u64(doc: &Value, key: &str) -> Option<u64> {
    doc.get(key).and_then(|v| {
        v.as_u64()
            .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
    })
}
fn get_bool(doc: &Value, key: &str) -> Option<bool> {
    doc.get(key).and_then(|v| v.as_bool())
}
fn get_str(doc: &Value, key: &str) -> Option<String> {
    doc.get(key)
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
}

impl OpsConfig {
    pub fn from_settings(doc: &Value) -> OpsConfig {
        let mut c = OpsConfig::default();
        macro_rules! num {
            ($field:ident, $key:expr, $max:expr) => {
                if let Some(v) = get_u64(doc, $key) {
                    c.$field = (v.min($max)) as _;
                }
            };
        }
        macro_rules! boolean {
            ($field:ident, $key:expr) => {
                if let Some(v) = get_bool(doc, $key) {
                    c.$field = v;
                }
            };
        }
        macro_rules! text {
            ($field:ident, $key:expr) => {
                if let Some(v) = get_str(doc, $key) {
                    c.$field = v;
                }
            };
        }
        num!(threads, "ops_threads", 256);
        if c.threads == 0 {
            c.threads = 1;
        }
        boolean!(work_stealing, "ops_work_stealing");
        num!(listener_tasks_per_fd, "ops_listener_tasks_per_fd", 64);
        if c.listener_tasks_per_fd == 0 {
            c.listener_tasks_per_fd = 1;
        }
        num!(max_retries, "ops_max_retries", 1024);
        num!(upstream_keepalive_pool_size, "ops_upstream_keepalive_pool_size", 100_000);
        num!(grace_period_secs, "ops_grace_period_secs", 86_400);
        num!(graceful_shutdown_timeout_secs, "ops_graceful_shutdown_timeout_secs", 86_400);
        text!(upgrade_sock, "ops_upgrade_sock");
        text!(pid_file, "ops_pid_file");
        text!(error_log, "ops_error_log");
        text!(ca_file, "ops_ca_file");
        text!(client_bind_ipv4, "ops_client_bind_ipv4");
        text!(client_bind_ipv6, "ops_client_bind_ipv6");
        num!(upstream_connect_offload_pools, "ops_upstream_connect_offload_pools", 64);
        num!(upstream_connect_offload_threads, "ops_upstream_connect_offload_threads", 64);
        num!(downstream_tls_offload_pools, "ops_downstream_tls_offload_pools", 64);
        num!(downstream_tls_offload_threads, "ops_downstream_tls_offload_threads", 64);
        num!(max_blocking_threads, "ops_max_blocking_threads", 4096);
        num!(blocking_threads_ttl_secs, "ops_blocking_threads_ttl_secs", 86_400);
        boolean!(listener_reuseport, "listener_reuseport");
        num!(listener_tcp_fastopen, "listener_tcp_fastopen", 4096);
        num!(listener_dscp, "listener_dscp", 63);
        num!(listener_snd_buf, "listener_snd_buf", 268_435_456);
        num!(listener_recv_buf, "listener_recv_buf", 268_435_456);
        boolean!(listener_ipv6_only, "listener_ipv6_only");
        boolean!(h2c_enabled, "h2c_enabled");
        boolean!(allow_connect_proxying, "allow_connect_proxying");
        num!(downstream_h2_max_streams, "downstream_h2_max_streams", 100_000);
        num!(downstream_h2_initial_window, "downstream_h2_initial_window", 2_147_483_647);
        num!(downstream_h2_connection_window, "downstream_h2_connection_window", 2_147_483_647);
        num!(downstream_h2_max_frame_size, "downstream_h2_max_frame_size", 16_777_215);
        num!(downstream_h2_max_header_list_size, "downstream_h2_max_header_list_size", 16_777_216);
        boolean!(proxy_protocol_inbound_enabled, "proxy_protocol_inbound_enabled");
        num!(proxy_protocol_inbound_version, "proxy_protocol_inbound_version", 2);
        text!(proxy_protocol_trusted_cidrs, "proxy_protocol_trusted_cidrs");
        num!(tls_passthrough_port, "tls_passthrough_port", 65_535);
        text!(sentry_dsn, "sentry_dsn");
        text!(sentry_environment, "sentry_environment");
        boolean!(foundations_enabled, "foundations_enabled");
        num!(foundations_port, "foundations_port", 65_535);
        boolean!(http3_enabled, "http3_enabled");
        c.apply_env();
        c
    }

    /// Environment overrides (PPM_OPS_*), for container deployments
    /// that cannot reach the panel before first boot.
    fn apply_env(&mut self) {
        let env_num = |key: &str| {
            std::env::var(key)
                .ok()
                .and_then(|v| v.trim().parse::<u64>().ok())
        };
        if let Some(v) = env_num("PPM_OPS_THREADS") {
            self.threads = (v.clamp(1, 256)) as usize;
        }
        if let Ok(v) = std::env::var("PPM_OPS_WORK_STEALING") {
            self.work_stealing = !matches!(v.trim(), "0" | "false" | "no");
        }
        if let Some(v) = env_num("PPM_OPS_MAX_RETRIES") {
            self.max_retries = v.min(1024) as usize;
        }
        if let Some(v) = env_num("PPM_OPS_UPSTREAM_KEEPALIVE_POOL_SIZE") {
            self.upstream_keepalive_pool_size = v.min(100_000) as usize;
        }
        if let Some(v) = env_num("PPM_OPS_GRACE_PERIOD_SECS") {
            self.grace_period_secs = v.min(86_400);
        }
        if let Ok(v) = std::env::var("PPM_SENTRY_DSN") {
            if !v.trim().is_empty() {
                self.sentry_dsn = v.trim().to_string();
            }
        }
    }

    /// Build the Pingora ServerConf. Grace `None` keeps Pingora's
    /// own 300s default; an explicit panel value overrides it.
    pub fn server_conf(&self, data_dir: &Path) -> pingora::server::configuration::ServerConf {
        let mut conf = pingora::server::configuration::ServerConf::default();
        conf.threads = self.threads;
        conf.work_stealing = self.work_stealing;
        conf.listener_tasks_per_fd = self.listener_tasks_per_fd;
        conf.max_retries = self.max_retries;
        conf.upstream_keepalive_pool_size = self.upstream_keepalive_pool_size;
        conf.grace_period_seconds = (self.grace_period_secs > 0).then_some(self.grace_period_secs);
        conf.graceful_shutdown_timeout_seconds =
            (self.graceful_shutdown_timeout_secs > 0).then_some(self.graceful_shutdown_timeout_secs);
        conf.upgrade_sock = if self.upgrade_sock.is_empty() {
            data_dir.join("upgrade.sock").to_string_lossy().into_owned()
        } else {
            self.upgrade_sock.clone()
        };
        conf.pid_file = if self.pid_file.is_empty() {
            data_dir.join("ppm.pid").to_string_lossy().into_owned()
        } else {
            self.pid_file.clone()
        };
        conf.error_log = (!self.error_log.is_empty()).then(|| self.error_log.clone());
        conf.ca_file = (!self.ca_file.is_empty()).then(|| self.ca_file.clone());
        conf.client_bind_to_ipv4 = split_csv(&self.client_bind_ipv4);
        conf.client_bind_to_ipv6 = split_csv(&self.client_bind_ipv6);
        conf.upstream_connect_offload_threadpools =
            (self.upstream_connect_offload_pools > 0).then_some(self.upstream_connect_offload_pools);
        conf.upstream_connect_offload_thread_per_pool =
            (self.upstream_connect_offload_threads > 0)
                .then_some(self.upstream_connect_offload_threads);
        conf.downstream_tls_offload_threadpools =
            (self.downstream_tls_offload_pools > 0).then_some(self.downstream_tls_offload_pools);
        conf.downstream_tls_offload_thread_per_pool =
            (self.downstream_tls_offload_threads > 0)
                .then_some(self.downstream_tls_offload_threads);
        conf.max_blocking_threads =
            (self.max_blocking_threads > 0).then_some(self.max_blocking_threads);
        conf.blocking_threads_ttl_seconds =
            (self.blocking_threads_ttl_secs > 0).then_some(self.blocking_threads_ttl_secs);
        conf
    }

    pub fn tcp_socket_options(&self) -> Option<pingora::listeners::TcpSocketOptions> {
        if !self.listener_reuseport
            && self.listener_tcp_fastopen == 0
            && self.listener_dscp == 0
            && self.listener_snd_buf == 0
            && self.listener_recv_buf == 0
            && !self.listener_ipv6_only
        {
            return None;
        }
        let mut options = pingora::listeners::TcpSocketOptions::default();
        options.ipv6_only = self.listener_ipv6_only.then_some(true);
        options.tcp_fastopen = (self.listener_tcp_fastopen > 0).then_some(self.listener_tcp_fastopen);
        options.dscp = (self.listener_dscp > 0).then_some(self.listener_dscp as u8);
        options.so_reuseport = self.listener_reuseport.then_some(true);
        options.tcp_snd_buf = (self.listener_snd_buf > 0).then_some(self.listener_snd_buf);
        options.tcp_recv_buf = (self.listener_recv_buf > 0).then_some(self.listener_recv_buf);
        Some(options)
    }
}

fn split_csv(text: &str) -> Vec<String> {
    text.split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// Settings keys owned by this module: (key, default JSON). The API
/// preserves them across partial settings saves like conn.rs keys.
pub const OPS_KEYS: &[&str] = &[
    "ops_threads", "ops_work_stealing", "ops_listener_tasks_per_fd",
    "ops_max_retries", "ops_upstream_keepalive_pool_size",
    "ops_grace_period_secs", "ops_graceful_shutdown_timeout_secs",
    "ops_upgrade_sock", "ops_pid_file", "ops_error_log", "ops_ca_file",
    "ops_client_bind_ipv4", "ops_client_bind_ipv6",
    "ops_upstream_connect_offload_pools", "ops_upstream_connect_offload_threads",
    "ops_downstream_tls_offload_pools", "ops_downstream_tls_offload_threads",
    "ops_max_blocking_threads", "ops_blocking_threads_ttl_secs",
    "listener_reuseport", "listener_tcp_fastopen", "listener_dscp",
    "listener_snd_buf", "listener_recv_buf", "listener_ipv6_only",
    "h2c_enabled", "allow_connect_proxying", "downstream_h2_max_streams",
    "downstream_h2_initial_window", "downstream_h2_connection_window",
    "downstream_h2_max_frame_size", "downstream_h2_max_header_list_size",
    "proxy_protocol_inbound_enabled", "proxy_protocol_inbound_version",
    "proxy_protocol_trusted_cidrs", "tls_passthrough_port",
    "sentry_dsn", "sentry_environment", "foundations_enabled",
    "foundations_port", "http3_enabled",
];

pub fn normalize_settings_keys(
    obj: &mut serde_json::Map<String, Value>,
    existing: &Value,
) -> Result<(), String> {
    for key in OPS_KEYS {
        match obj.get(*key) {
            None => {
                if let Some(v) = existing.get(*key) {
                    obj.insert(key.to_string(), v.clone());
                }
            }
            Some(Value::Null) => {
                obj.remove(*key);
            }
            Some(v) => {
                let ok = v.is_number() || v.is_boolean() || v.is_string();
                if !ok {
                    return Err(format!("{key}: must be a number, boolean or string"));
                }
                if let Some(s) = v.as_str() {
                    if s.len() > 2048 || s.chars().any(|c| c.is_control()) {
                        return Err(format!("{key}: at most 2048 chars, no control characters"));
                    }
                }
            }
        }
    }
    Ok(())
}

// ---------- internal backup / restore ----------
//
// Archive format (gzip-compressed): magic, then entries of
// name_len u32 | name | data_len u64 | sha256 | data. Restore is
// staged under <data>/restore-pending and applied at next boot
// before the store opens, so a live SQLite file is never swapped
// under a running process. The pre-restore state is kept under
// <data>/pre-restore-<ts> for manual rollback.

const MAGIC: &[u8; 8] = b"PPMBAK1\0";
const MAX_ARCHIVE_BYTES: usize = 512 * 1024 * 1024;
const MAX_ENTRY_BYTES: u64 = 256 * 1024 * 1024;

fn collect_files(data_dir: &Path, db_snapshot: &Path) -> Vec<(String, PathBuf)> {
    let mut out = vec![("database.sqlite".to_string(), db_snapshot.to_path_buf())];
    for name in ["jwt.secret", "snapshot.json"] {
        let p = data_dir.join(name);
        if p.exists() {
            out.push((name.to_string(), p));
        }
    }
    for sub in ["certs", "branding"] {
        let dir = data_dir.join(sub);
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file() {
                    out.push((format!("{sub}/{}", entry.file_name().to_string_lossy()), path));
                } else if path.is_dir() {
                    if let Ok(inner) = std::fs::read_dir(&path) {
                        for f in inner.flatten() {
                            if f.path().is_file() {
                                out.push((
                                    format!(
                                        "{sub}/{}/{}",
                                        entry.file_name().to_string_lossy(),
                                        f.file_name().to_string_lossy()
                                    ),
                                    f.path(),
                                ));
                            }
                        }
                    }
                }
            }
        }
    }
    out
}

pub fn create_backup(data_dir: &Path, db_snapshot: &Path) -> Result<Vec<u8>, String> {
    let mut raw = Vec::new();
    raw.extend_from_slice(MAGIC);
    for (name, path) in collect_files(data_dir, db_snapshot) {
        let data = std::fs::read(&path).map_err(|e| format!("backup read {name}: {e}"))?;
        if data.len() as u64 > MAX_ENTRY_BYTES {
            return Err(format!("backup entry {name} too large"));
        }
        raw.extend_from_slice(&(name.len() as u32).to_be_bytes());
        raw.extend_from_slice(name.as_bytes());
        raw.extend_from_slice(&(data.len() as u64).to_be_bytes());
        raw.extend_from_slice(&Sha256::digest(&data));
        raw.extend_from_slice(&data);
    }
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(&raw).map_err(|e| e.to_string())?;
    encoder.finish().map_err(|e| e.to_string())
}

fn safe_entry_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 256
        && !name.starts_with('/')
        && !name.split('/').any(|p| p == ".." || p.is_empty())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-/".contains(c))
        && (name == "database.sqlite"
            || name == "jwt.secret"
            || name == "snapshot.json"
            || name.starts_with("certs/")
            || name.starts_with("branding/"))
}

pub fn parse_backup(bytes: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    if bytes.len() > MAX_ARCHIVE_BYTES {
        return Err("backup archive too large".into());
    }
    let mut decoder = flate2::read::GzDecoder::new(bytes);
    let mut raw = Vec::new();
    decoder
        .by_ref()
        .take(MAX_ARCHIVE_BYTES as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|e| format!("backup decompress: {e}"))?;
    if raw.len() > MAX_ARCHIVE_BYTES || raw.len() < MAGIC.len() || &raw[..8] != MAGIC {
        return Err("not a PPM backup archive".into());
    }
    let mut pos = MAGIC.len();
    let mut out = Vec::new();
    while pos < raw.len() {
        if pos + 4 > raw.len() {
            return Err("truncated backup".into());
        }
        let name_len = u32::from_be_bytes(raw[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        if name_len == 0 || name_len > 256 || pos + name_len + 8 + 32 > raw.len() {
            return Err("truncated backup entry".into());
        }
        let name = String::from_utf8(raw[pos..pos + name_len].to_vec())
            .map_err(|_| "backup entry name not UTF-8".to_string())?;
        pos += name_len;
        if !safe_entry_name(&name) {
            return Err(format!("backup entry {name:?} not allowed"));
        }
        let data_len = u64::from_be_bytes(raw[pos..pos + 8].try_into().unwrap());
        pos += 8;
        if data_len > MAX_ENTRY_BYTES || pos + 32 + data_len as usize > raw.len() {
            return Err("truncated backup data".into());
        }
        let digest = &raw[pos..pos + 32];
        pos += 32;
        let data = raw[pos..pos + data_len as usize].to_vec();
        pos += data_len as usize;
        if Sha256::digest(&data).as_slice() != digest {
            return Err(format!("backup entry {name} checksum mismatch"));
        }
        out.push((name, data));
    }
    if !out.iter().any(|(n, _)| n == "database.sqlite") {
        return Err("backup has no database.sqlite".into());
    }
    Ok(out)
}

/// Stage a restore; applied by apply_pending_restore at boot.
pub fn stage_restore(data_dir: &Path, bytes: &[u8]) -> Result<usize, String> {
    let entries = parse_backup(bytes)?;
    let staging = data_dir.join("restore-pending");
    let _ = std::fs::remove_dir_all(&staging);
    std::fs::create_dir_all(&staging).map_err(|e| e.to_string())?;
    for (name, data) in &entries {
        let path = staging.join(name);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        std::fs::write(&path, data).map_err(|e| e.to_string())?;
    }
    Ok(entries.len())
}

/// Boot-time: if a restore is staged, move current state aside and
/// swap the staged files in. Returns true when a restore applied.
pub fn apply_pending_restore(data_dir: &Path) -> Result<bool, String> {
    let staging = data_dir.join("restore-pending");
    if !staging.join("database.sqlite").exists() {
        return Ok(false);
    }
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let aside = data_dir.join(format!("pre-restore-{ts}"));
    std::fs::create_dir_all(&aside).map_err(|e| e.to_string())?;
    for name in ["database.sqlite", "database.sqlite-wal", "database.sqlite-shm", "jwt.secret", "snapshot.json"] {
        let src = data_dir.join(name);
        if src.exists() {
            let _ = std::fs::rename(&src, aside.join(name));
        }
    }
    for sub in ["certs", "branding"] {
        let src = data_dir.join(sub);
        if src.exists() {
            let _ = std::fs::rename(&src, aside.join(sub));
        }
    }
    fn move_tree(src: &Path, dst: &Path) -> Result<(), String> {
        std::fs::create_dir_all(dst).map_err(|e| e.to_string())?;
        for entry in std::fs::read_dir(src).map_err(|e| e.to_string())?.flatten() {
            let target = dst.join(entry.file_name());
            if entry.path().is_dir() {
                move_tree(&entry.path(), &target)?;
            } else {
                std::fs::rename(entry.path(), &target).map_err(|e| e.to_string())?;
            }
        }
        Ok(())
    }
    move_tree(&staging, data_dir)?;
    let _ = std::fs::remove_dir_all(&staging);
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_pingora_defaults() {
        let c = OpsConfig::default();
        assert_eq!(c.threads, 1);
        assert!(c.work_stealing);
        assert_eq!(c.max_retries, 16);
        assert_eq!(c.upstream_keepalive_pool_size, 128);
        let conf = c.server_conf(Path::new("/data"));
        assert_eq!(conf.grace_period_seconds, None);
        assert!(c.tcp_socket_options().is_none());
    }

    #[test]
    fn settings_parse_and_clamp() {
        let doc = serde_json::json!({"ops_threads": 8, "ops_work_stealing": false, "ops_grace_period_secs": 30, "listener_reuseport": true});
        let c = OpsConfig::from_settings(&doc);
        assert_eq!(c.threads, 8);
        assert!(!c.work_stealing);
        assert_eq!(c.server_conf(Path::new("/data")).grace_period_seconds, Some(30));
        assert!(c.tcp_socket_options().unwrap().so_reuseport.unwrap());
    }

    #[test]
    fn backup_roundtrip_and_restore_stage() {
        let dir = std::env::temp_dir().join(format!("ppm-ops-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("certs")).unwrap();
        std::fs::write(dir.join("certs/1.crt"), b"cert").unwrap();
        let db = dir.join("db-copy.sqlite");
        std::fs::write(&db, b"sqlite-bytes").unwrap();
        let archive = create_backup(&dir, &db).unwrap();
        let entries = parse_backup(&archive).unwrap();
        assert!(entries.iter().any(|(n, d)| n == "database.sqlite" && d == b"sqlite-bytes"));
        assert_eq!(stage_restore(&dir, &archive).unwrap(), entries.len());
        std::fs::write(dir.join("database.sqlite"), b"old").unwrap();
        assert!(apply_pending_restore(&dir).unwrap());
        assert_eq!(std::fs::read(dir.join("database.sqlite")).unwrap(), b"sqlite-bytes");
        assert_eq!(std::fs::read(dir.join("certs/1.crt")).unwrap(), b"cert");
        // Tampered archive is rejected.
        let mut bad = archive.clone();
        let last = bad.len() - 20;
        bad[last] ^= 0xff;
        assert!(parse_backup(&bad).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
