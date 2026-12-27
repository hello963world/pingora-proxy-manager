//! HTTP response cache on Pingora's native cache stack
//! (`pingora-cache` 0.9: `HttpCache` state machine + official
//! `simple_lru` eviction manager + `CacheLock` stampede
//! protection + `predictor::Predictor` cacheability predictor).
//! The proxy hooks live in proxy.rs (`request_cache_filter` /
//! `cache_key_callback` / `response_cache_filter` /
//! `cache_hit_filter`); this module owns the shared backend
//! singletons, the key registry used for purge/stats, the
//! counters (global + per-host), and the cacheability policy.
//!
//! Opt-in per proxy host (`http_cache_enabled`, default off).
//! Only public GET/HEAD responses are stored: requests carrying
//! Authorization/Cookie or conditional/If-Range headers bypass,
//! and responses with Set-Cookie, `private`/`no-store`/`no-cache`,
//! a non-Accept-Encoding `Vary`, or a non-identity
//! Content-Encoding are never stored. Bodies are stored identity
//! (uncompressed); compression is applied per-hit by proxy.rs
//! through the normal `response_filter` path.
//!
//! Range: a `Range` request is cache-eligible. Pingora's
//! upstream filter strips `Range` on a miss so the full body is
//! stored, and its range filter serves `206`/`Content-Range`
//! from the hit (both storages seek). Compression never applies
//! to a range answer (`compress::should_compress` rejects range
//! requests and 206), so the slice is never re-encoded.
//!
//! Predictor: Pingora's `Predictor` remembers keys whose origin
//! answered uncacheable (`OriginNotCache`/`ResponseTooLarge`)
//! and bypasses lookup + cache lock for them next time. The
//! bypass is counted in `predictor_bypasses` (checked in
//! `request_cache_filter` before enabling, with the same key).
//!
//! Storage: in-memory `MemCache` by default. With
//! `PPM_HTTP_CACHE_DIR` set to a directory path, entries persist
//! as files there (`FileCache`, one file per entry, atomic
//! tmp+rename writes) and survive restarts: at startup the
//! directory is scanned, the purge registry and the LRU
//! eviction manager are rebuilt from the stored keys, and
//! corrupt/partial files are dropped.
//!
//! Bounds: global byte cap from `PPM_HTTP_CACHE_MAX_MB`
//! (default 256, 0 disables the cache), per-entry cap 8 MiB
//! (known Content-Length, plus Pingora's max-file-size tracker
//! for chunked bodies), official LRU eviction. TTL: upstream
//! `s-maxage`/`max-age` capped by the host TTL; without explicit
//! freshness only static-asset paths are stored, for the host
//! TTL. `stale-while-revalidate` / `stale-if-error` directives
//! are passed to Pingora's `CacheMeta` (capped at one day).

use async_trait::async_trait;
use bytes::Bytes;
use pingora_cache::eviction::simple_lru::Manager as LruManager;
use pingora_cache::eviction::{CacheEntryKey, EvictionManager};
use pingora_cache::key::{CacheHashKey, CompactCacheKey};
use pingora_cache::lock::CacheLock;
use pingora_cache::predictor::{CacheablePredictor, Predictor};
use pingora_cache::storage::{
    HandleHit, HandleMiss, HitHandler, MissFinishType, MissHandler, PurgeOutcome, PurgeTarget,
    PurgeType, Storage,
};
use pingora_cache::trace::{Span, SpanHandle};
use pingora_cache::{CacheKey, CacheMeta, MemCache};
use std::any::Any;
use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, SystemTime};

pub const MAX_ENTRY_BYTES: usize = 8 * 1024 * 1024;
const DEFAULT_MAX_MB: u64 = 256;

pub fn max_bytes() -> usize {
    static MAX: OnceLock<usize> = OnceLock::new();
    *MAX.get_or_init(|| {
        let mb = std::env::var("PPM_HTTP_CACHE_MAX_MB")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_MAX_MB)
            .min(8192);
        (mb as usize) * 1024 * 1024
    })
}

pub fn enabled() -> bool {
    max_bytes() > 0
}

/// File-backed storage directory from `PPM_HTTP_CACHE_DIR`;
/// unset/empty keeps the in-memory `MemCache`.
pub fn storage_dir() -> Option<PathBuf> {
    static DIR: OnceLock<Option<PathBuf>> = OnceLock::new();
    DIR.get_or_init(|| {
        std::env::var("PPM_HTTP_CACHE_DIR")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    })
    .clone()
}

pub fn persistent() -> bool {
    storage_dir().is_some()
}

fn mem_storage() -> &'static MemCache {
    static STORAGE: OnceLock<MemCache> = OnceLock::new();
    STORAGE.get_or_init(MemCache::new)
}

/// The file storage singleton. First touch scans the directory:
/// registry + eviction are rebuilt from what survived the
/// restart (oldest first, so LRU order is meaningful), entries
/// over the current cap are evicted and their files removed,
/// corrupt files are dropped by the scan itself.
fn file_storage() -> &'static FileCache {
    static STORAGE: OnceLock<FileCache> = OnceLock::new();
    STORAGE.get_or_init(|| {
        let dir = storage_dir().expect("file_storage only when PPM_HTTP_CACHE_DIR is set");
        let cache = FileCache::new(dir);
        let scanned = cache.scan();
        let mut evicted: Vec<String> = Vec::new();
        for entry in &scanned {
            for victim in eviction().admit(
                CacheEntryKey::key_only(entry.compact.clone()),
                entry.size,
                entry.fresh_until,
            ) {
                evicted.push(victim.key().combined());
            }
        }
        for entry in scanned {
            if evicted.contains(&entry.compact.combined()) {
                cache.remove_file(&entry.compact.combined());
            } else {
                registry()
                    .lock()
                    .unwrap()
                    .insert(entry.primary, (entry.host_id, entry.compact));
            }
        }
        cache
    })
}

fn storage() -> &'static (dyn Storage + Sync) {
    if persistent() {
        file_storage()
    } else {
        mem_storage()
    }
}

fn eviction() -> &'static LruManager {
    static EVICTION: OnceLock<LruManager> = OnceLock::new();
    EVICTION.get_or_init(|| LruManager::new(max_bytes()))
}

fn cache_lock() -> &'static CacheLock {
    static LOCK: OnceLock<Box<CacheLock>> = OnceLock::new();
    LOCK.get_or_init(|| CacheLock::new_boxed(Duration::from_secs(10)))
}

/// Cacheability predictor: remembers up to 16k keys whose origin
/// answered uncacheable, so repeat requests bypass lookup and
/// the cache lock instead of re-checking every time.
fn predictor() -> &'static Predictor<16> {
    static PREDICTOR: OnceLock<Predictor<16>> = OnceLock::new();
    PREDICTOR.get_or_init(|| Predictor::new(1024, None))
}

/// True when the predictor expects this key's origin answer to
/// be uncacheable again (Pingora will bypass the lookup).
pub fn predicted_uncacheable(key: &str, host_id: i64) -> bool {
    !predictor().cacheable_prediction(&CacheKey::new(key.to_string(), host_id.to_string()))
}

/// Enable Pingora's native cache on this session. Called from
/// `request_cache_filter` only for opt-in, eligible requests.
pub fn enable_session(session: &mut pingora::proxy::Session) {
    session.cache.enable(
        storage(),
        Some(eviction()),
        Some(predictor()),
        Some(cache_lock()),
        None,
    );
    // Per-entry cap for chunked bodies too (known lengths are
    // already rejected in response_ttl): Pingora stops storing
    // past the cap and marks the key ResponseTooLarge, which
    // the predictor then remembers.
    session.cache.set_max_file_size_bytes(MAX_ENTRY_BYTES);
}

#[derive(Default)]
struct Counters {
    hits: AtomicU64,
    misses: AtomicU64,
    stores: AtomicU64,
    bypasses: AtomicU64,
    range_hits: AtomicU64,
    predictor_bypasses: AtomicU64,
}

fn counters() -> &'static Counters {
    static C: OnceLock<Counters> = OnceLock::new();
    C.get_or_init(Counters::default)
}

fn host_counters(host_id: i64) -> Arc<Counters> {
    static MAP: OnceLock<RwLock<HashMap<i64, Arc<Counters>>>> = OnceLock::new();
    let map = MAP.get_or_init(|| RwLock::new(HashMap::new()));
    if let Some(c) = map.read().unwrap().get(&host_id) {
        return c.clone();
    }
    map.write()
        .unwrap()
        .entry(host_id)
        .or_insert_with(|| Arc::new(Counters::default()))
        .clone()
}

macro_rules! note {
    ($name:ident, $field:ident) => {
        pub fn $name(host_id: i64) {
            counters().$field.fetch_add(1, Ordering::Relaxed);
            host_counters(host_id).$field.fetch_add(1, Ordering::Relaxed);
        }
    };
}
note!(note_hit, hits);
note!(note_miss, misses);
note!(note_store, stores);
note!(note_bypass, bypasses);
note!(note_range_hit, range_hits);
note!(note_predictor_bypass, predictor_bypasses);

fn counters_json(c: &Counters) -> serde_json::Value {
    let hits = c.hits.load(Ordering::Relaxed);
    let misses = c.misses.load(Ordering::Relaxed);
    let lookups = hits + misses;
    serde_json::json!({
        "hits": hits,
        "misses": misses,
        "stores": c.stores.load(Ordering::Relaxed),
        "bypasses": c.bypasses.load(Ordering::Relaxed),
        "range_hits": c.range_hits.load(Ordering::Relaxed),
        "predictor_bypasses": c.predictor_bypasses.load(Ordering::Relaxed),
        "hit_ratio": if lookups > 0 { hits as f64 / lookups as f64 } else { 0.0 },
    })
}

/// Per-host counters + entry count for the panel/monitoring.
pub fn host_stats(host_id: i64) -> serde_json::Value {
    let mut value = counters_json(&host_counters(host_id));
    value["entries"] = serde_json::json!(host_entries(host_id));
    value
}

/// Registry of admitted keys (key string -> (host id, compact
/// key)) so the panel can purge all / per-host / per-URL and
/// report per-host entry counts. The response bodies and meta
/// live in Pingora's storage, never here. With file storage the
/// registry is rebuilt from disk at startup (see file_storage).
fn registry() -> &'static Mutex<HashMap<String, (i64, CompactCacheKey)>> {
    static REG: OnceLock<Mutex<HashMap<String, (i64, CompactCacheKey)>>> = OnceLock::new();
    REG.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn register(key: &str, host_id: i64) {
    let compact = CacheKey::new(key.to_string(), host_id.to_string()).to_compact();
    registry()
        .lock()
        .unwrap()
        .insert(key.to_string(), (host_id, compact));
}

pub fn host_entries(host_id: i64) -> usize {
    // Touch storage so a file-backed cache has scanned (and
    // rebuilt the registry) before the first traffic arrives.
    let _ = storage();
    registry()
        .lock()
        .unwrap()
        .values()
        .filter(|(id, _)| *id == host_id)
        .count()
}

/// Purge registered entries: all, one host's, or one exact key.
/// Returns how many entries storage actually removed.
pub async fn purge(host_id: Option<i64>, exact_key: Option<&str>) -> usize {
    let _ = storage(); // ensure the file scan ran (registry rebuilt)
    let targets: Vec<(String, CompactCacheKey)> = {
        let mut reg = registry().lock().unwrap();
        let keys: Vec<String> = reg
            .iter()
            .filter(|(k, (id, _))| match (host_id, exact_key) {
                (_, Some(exact)) => k.as_str() == exact,
                (Some(id_filter), None) => *id == id_filter,
                (None, None) => true,
            })
            .map(|(k, _)| k.clone())
            .collect();
        keys.into_iter()
            .filter_map(|k| reg.remove(&k).map(|(_, compact)| (k, compact)))
            .collect()
    };
    let mut removed = 0;
    for (_, compact) in &targets {
        let outcome = storage()
            .purge(
                PurgeTarget::Active(compact),
                PurgeType::Invalidation,
                &Span::inactive().handle(),
            )
            .await;
        if matches!(outcome, Ok(PurgeOutcome::Purged(_))) {
            removed += 1;
        }
        eviction().remove(pingora_cache::CacheEntryKeyRef::from_entry_id(compact, None));
    }
    removed
}

pub fn stats() -> serde_json::Value {
    let _ = storage(); // ensure the file scan ran before reporting
    let mut value = counters_json(counters());
    value["backend"] = serde_json::json!("pingora-cache");
    value["storage"] = serde_json::json!(if persistent() { "FileCache" } else { "MemCache" });
    value["storage_dir"] = match storage_dir() {
        Some(dir) => serde_json::json!(dir.to_string_lossy()),
        None => serde_json::Value::Null,
    };
    value["persistent"] = serde_json::json!(persistent());
    value["predictor"] = serde_json::json!("Predictor");
    value["eviction"] = serde_json::json!("simple_lru");
    value["enabled"] = serde_json::json!(enabled());
    value["entries"] = serde_json::json!(eviction().total_items());
    value["bytes"] = serde_json::json!(eviction().total_size());
    value["max_bytes"] = serde_json::json!(max_bytes());
    value["max_entry_bytes"] = serde_json::json!(MAX_ENTRY_BYTES);
    value["evictions"] = serde_json::json!(eviction().evicted_items());
    value["evicted_bytes"] = serde_json::json!(eviction().evicted_size());
    value["registered_keys"] = serde_json::json!(registry().lock().unwrap().len());
    value
}

pub fn make_key(host_id: i64, domain: &str, path_and_query: &str) -> String {
    format!("h{host_id}:{domain}{path_and_query}")
}

/// `stale-while-revalidate` / `stale-if-error` seconds from a
/// Cache-Control value, each capped at one day. Pingora's
/// CacheMeta serves stale inside these windows natively.
pub fn stale_windows(cache_control: Option<&str>) -> (u32, u32) {
    let (mut swr, mut sie) = (0u32, 0u32);
    if let Some(cc) = cache_control {
        for part in cc.split(',') {
            if let Some((name, value)) = part.trim().split_once('=') {
                let secs = value
                    .trim()
                    .trim_matches('"')
                    .parse::<u64>()
                    .unwrap_or(0)
                    .min(86_400) as u32;
                if name.trim().eq_ignore_ascii_case("stale-while-revalidate") {
                    swr = secs;
                } else if name.trim().eq_ignore_ascii_case("stale-if-error") {
                    sie = secs;
                }
            }
        }
    }
    (swr, sie)
}

/// Request-side eligibility. Credential/conditional/If-Range
/// signals bypass both lookup and storage. A plain `Range`
/// stays eligible: the full body is stored on a miss and the
/// slice is served from cache on a hit (206).
#[allow(clippy::too_many_arguments)]
pub fn request_eligible(
    method: &str,
    has_authorization: bool,
    has_cookie: bool,
    has_conditional: bool,
    has_if_range: bool,
    has_upgrade: bool,
    request_cache_control: Option<&str>,
) -> bool {
    if !(method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD")) {
        return false;
    }
    if has_authorization || has_cookie || has_conditional || has_if_range || has_upgrade {
        return false;
    }
    if let Some(cc) = request_cache_control {
        let bypass = cc.split(',').any(|d| {
            let d = d.trim().split('=').next().unwrap_or("").trim();
            d.eq_ignore_ascii_case("no-cache")
                || d.eq_ignore_ascii_case("no-store")
                || d.eq_ignore_ascii_case("max-age")
        });
        if bypass {
            return false;
        }
    }
    true
}

const STATIC_EXTS: &[&str] = &[
    "js", "mjs", "css", "wasm", "png", "jpg", "jpeg", "gif", "webp", "avif", "svg", "ico", "woff",
    "woff2", "ttf", "otf", "eot", "map", "txt", "xml", "json", "pdf", "mp4", "webm", "mp3", "ogg",
];

fn is_static_path(path: &str) -> bool {
    if crate::compress::is_immutable_asset(path) {
        return true;
    }
    let file = path.rsplit('/').next().unwrap_or("");
    match file.rsplit_once('.') {
        Some((_, ext)) => STATIC_EXTS.iter().any(|e| ext.eq_ignore_ascii_case(e)),
        None => false,
    }
}

/// Response-side decision: returns the TTL to store under, or
/// None when the response must not be stored. `host_ttl_secs`
/// caps explicit freshness and is the TTL for static assets
/// without explicit headers.
#[allow(clippy::too_many_arguments)]
pub fn response_ttl(
    method: &str,
    status: u16,
    path: &str,
    content_type: Option<&str>,
    cache_control: Option<&str>,
    vary: Option<&str>,
    content_encoding: Option<&str>,
    has_set_cookie: bool,
    has_www_authenticate: bool,
    content_length: Option<u64>,
    age_header: Option<u64>,
    host_ttl_secs: u32,
) -> Option<Duration> {
    if !method.eq_ignore_ascii_case("GET") {
        return None; // HEAD has no body to store
    }
    if !matches!(status, 200 | 203) {
        return None;
    }
    if has_set_cookie || has_www_authenticate {
        return None;
    }
    if content_encoding.is_some_and(|v| !v.trim().is_empty() && !v.eq_ignore_ascii_case("identity"))
    {
        return None;
    }
    if content_type.is_some_and(|ct| {
        ct.split(';')
            .next()
            .unwrap_or("")
            .trim()
            .eq_ignore_ascii_case("text/event-stream")
    }) {
        return None;
    }
    if content_length.is_some_and(|n| n > MAX_ENTRY_BYTES as u64) {
        return None;
    }
    if let Some(vary) = vary {
        let ok = vary
            .split(',')
            .all(|v| v.trim().eq_ignore_ascii_case("accept-encoding"));
        if !ok {
            return None;
        }
    }
    let mut explicit: Option<u64> = None;
    if let Some(cc) = cache_control {
        for part in cc.split(',') {
            let part = part.trim();
            let (name, value) = match part.split_once('=') {
                Some((n, v)) => (n.trim(), Some(v.trim().trim_matches('"'))),
                None => (part, None),
            };
            if name.eq_ignore_ascii_case("private")
                || name.eq_ignore_ascii_case("no-store")
                || name.eq_ignore_ascii_case("no-cache")
            {
                return None;
            }
            if name.eq_ignore_ascii_case("s-maxage") {
                explicit = value.and_then(|v| v.parse::<u64>().ok());
            } else if name.eq_ignore_ascii_case("max-age") && explicit.is_none() {
                explicit = value.and_then(|v| v.parse::<u64>().ok());
            }
        }
    }
    let cap = u64::from(host_ttl_secs.max(1));
    let ttl = match explicit {
        Some(0) => return None,
        Some(secs) => secs.min(cap),
        None => {
            // No explicit freshness: only static assets, and
            // never HTML/API answers.
            if crate::compress::is_api_path(path) || !is_static_path(path) {
                return None;
            }
            if content_type.is_some_and(|ct| ct.to_ascii_lowercase().contains("text/html")) {
                return None;
            }
            cap
        }
    };
    let ttl = ttl.saturating_sub(age_header.unwrap_or(0));
    if ttl == 0 {
        return None;
    }
    Some(Duration::from_secs(ttl))
}

/* ---------- file-backed storage (PPM_HTTP_CACHE_DIR) ---------- */

/// On-disk entry: magic + four length-prefixed sections
/// (primary key, user tag = host id, CacheMeta internal,
/// CacheMeta header) + body. One file per entry, named by the
/// key's combined hash. Bodies are capped at MAX_ENTRY_BYTES,
/// so a hit reads the file whole and seeks in memory — the
/// same shape as MemCache's CompleteHit.
const FILE_MAGIC: &[u8] = b"PPMCACHE1\n";
const MAX_SECTION_BYTES: usize = 1024 * 1024;

struct FileEntry {
    primary: String,
    user_tag: String,
    internal: Vec<u8>,
    header: Vec<u8>,
    body: Vec<u8>,
}

fn encode_entry(entry: &FileEntry) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        FILE_MAGIC.len() + 16 + entry.primary.len() + entry.user_tag.len()
            + entry.internal.len() + entry.header.len() + entry.body.len(),
    );
    out.extend_from_slice(FILE_MAGIC);
    for section in [
        entry.primary.as_bytes(),
        entry.user_tag.as_bytes(),
        &entry.internal,
        &entry.header,
    ] {
        out.extend_from_slice(&(section.len() as u32).to_le_bytes());
        out.extend_from_slice(section);
    }
    out.extend_from_slice(&entry.body);
    out
}

fn decode_entry(bytes: &[u8]) -> Option<FileEntry> {
    let mut rest = bytes.strip_prefix(FILE_MAGIC)?;
    let mut sections: Vec<&[u8]> = Vec::with_capacity(4);
    for _ in 0..4 {
        if rest.len() < 4 {
            return None;
        }
        let len = u32::from_le_bytes(rest[..4].try_into().ok()?) as usize;
        if len > MAX_SECTION_BYTES || rest.len() - 4 < len {
            return None;
        }
        sections.push(&rest[4..4 + len]);
        rest = &rest[4 + len..];
    }
    if rest.len() > MAX_ENTRY_BYTES {
        return None;
    }
    Some(FileEntry {
        primary: String::from_utf8(sections[0].to_vec()).ok()?,
        user_tag: String::from_utf8(sections[1].to_vec()).ok()?,
        internal: sections[2].to_vec(),
        header: sections[3].to_vec(),
        body: rest.to_vec(),
    })
}

/// One surviving entry found by the startup scan.
struct ScannedEntry {
    primary: String,
    host_id: i64,
    compact: CompactCacheKey,
    size: usize,
    fresh_until: SystemTime,
    modified: SystemTime,
}

pub struct FileCache {
    dir: PathBuf,
}

impl FileCache {
    fn new(dir: PathBuf) -> Self {
        if let Err(e) = std::fs::create_dir_all(&dir) {
            log::error!("http cache: cannot create {}: {e}", dir.display());
        }
        Self { dir }
    }

    fn path_for(&self, combined: &str) -> PathBuf {
        self.dir.join(format!("{combined}.cache"))
    }

    fn remove_file(&self, combined: &str) {
        let _ = std::fs::remove_file(self.path_for(combined));
    }

    /// Atomic write: tmp file in the same directory, fsync,
    /// rename over the target. A crash mid-write leaves a
    /// `.tmp-*` file the next scan drops, never a torn entry.
    fn write_atomic(&self, combined: &str, bytes: &[u8]) -> std::io::Result<()> {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let tmp = self.dir.join(format!(
            ".tmp-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let result = (|| {
            let mut file = std::fs::File::create(&tmp)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            drop(file);
            std::fs::rename(&tmp, self.path_for(combined))
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        result
    }

    fn read_entry(&self, combined: &str) -> Option<FileEntry> {
        let bytes = std::fs::read(self.path_for(combined)).ok()?;
        match decode_entry(&bytes) {
            Some(entry) => Some(entry),
            None => {
                // Corrupt/partial file: drop it, report a miss.
                self.remove_file(combined);
                None
            }
        }
    }

    /// Startup scan: every valid entry (oldest first), corrupt
    /// files and stale tmp files removed.
    fn scan(&self) -> Vec<ScannedEntry> {
        let mut out = Vec::new();
        let Ok(read_dir) = std::fs::read_dir(&self.dir) else {
            return out;
        };
        for item in read_dir.flatten() {
            let path = item.path();
            let name = item.file_name().to_string_lossy().into_owned();
            if name.starts_with(".tmp-") {
                let _ = std::fs::remove_file(&path);
                continue;
            }
            let Some(combined) = name.strip_suffix(".cache") else {
                continue;
            };
            let scanned = (|| {
                let entry = self.read_entry(combined)?;
                // The filename must be the hash of the stored
                // key, and the user tag must be a host id.
                let key = CacheKey::new(entry.primary.clone(), entry.user_tag.clone());
                if key.combined() != combined {
                    return None;
                }
                let host_id: i64 = entry.user_tag.parse().ok()?;
                let meta = CacheMeta::deserialize(&entry.internal, &entry.header).ok()?;
                Some(ScannedEntry {
                    primary: entry.primary,
                    host_id,
                    compact: key.to_compact(),
                    size: entry.body.len(),
                    fresh_until: meta.fresh_until(),
                    modified: item
                        .metadata()
                        .and_then(|m| m.modified())
                        .unwrap_or(SystemTime::UNIX_EPOCH),
                })
            })();
            match scanned {
                Some(entry) => out.push(entry),
                None => self.remove_file(combined),
            }
        }
        out.sort_by_key(|e| e.modified);
        out
    }
}

struct FileHit {
    body: Vec<u8>,
    start: usize,
    end: usize,
    done: bool,
}

#[async_trait]
impl HandleHit for FileHit {
    async fn read_body(&mut self) -> pingora::Result<Option<Bytes>> {
        if self.done {
            return Ok(None);
        }
        self.done = true;
        Ok(Some(Bytes::copy_from_slice(&self.body[self.start..self.end])))
    }

    async fn finish(
        self: Box<Self>,
        _storage: &'static (dyn Storage + Sync),
        _key: &CacheKey,
        _trace: &SpanHandle,
    ) -> pingora::Result<()> {
        Ok(())
    }

    fn can_seek(&self) -> bool {
        true
    }

    fn seek(&mut self, start: usize, end: Option<usize>) -> pingora::Result<()> {
        if start >= self.body.len() && !self.body.is_empty() {
            return pingora::Error::e_explain(
                pingora::ErrorType::InternalError,
                format!("seek start out of range {start} >= {}", self.body.len()),
            );
        }
        self.start = start.min(self.body.len());
        self.end = end.map_or(self.body.len(), |e| e.min(self.body.len()));
        if self.end < self.start {
            self.end = self.start;
        }
        // Seek resets the read so one handler serves many ranges.
        self.done = false;
        Ok(())
    }

    fn get_eviction_weight(&self) -> usize {
        self.body.len()
    }

    fn as_any(&self) -> &(dyn Any + Send + Sync) {
        self
    }

    fn as_any_mut(&mut self) -> &mut (dyn Any + Send + Sync) {
        self
    }
}

struct FileMiss {
    dir: PathBuf,
    combined: String,
    primary: String,
    user_tag: String,
    internal: Vec<u8>,
    header: Vec<u8>,
    body: Vec<u8>,
    overflow: bool,
}

#[async_trait]
impl HandleMiss for FileMiss {
    async fn write_body(&mut self, data: Bytes, _eof: bool) -> pingora::Result<()> {
        if self.overflow {
            return Ok(());
        }
        if self.body.len() + data.len() > MAX_ENTRY_BYTES {
            // Over the per-entry cap: keep the downstream
            // stream intact, just store nothing.
            self.overflow = true;
            self.body.clear();
            self.body.shrink_to_fit();
            return Ok(());
        }
        self.body.extend_from_slice(&data);
        Ok(())
    }

    async fn finish(self: Box<Self>) -> pingora::Result<MissFinishType> {
        if self.overflow {
            return Ok(MissFinishType::Created(0));
        }
        let size = self.body.len();
        let entry = FileEntry {
            primary: self.primary.clone(),
            user_tag: self.user_tag.clone(),
            internal: self.internal.clone(),
            header: self.header.clone(),
            body: self.body.clone(),
        };
        FileCache { dir: self.dir.clone() }
            .write_atomic(&self.combined, &encode_entry(&entry))
            .map_err(|e| {
                pingora::Error::explain(
                    pingora::ErrorType::InternalError,
                    format!("http cache file write: {e}"),
                )
            })?;
        Ok(MissFinishType::Created(size))
    }
}

#[async_trait]
impl Storage for FileCache {
    async fn lookup(
        &'static self,
        key: &CacheKey,
        _trace: &SpanHandle,
    ) -> pingora::Result<Option<(CacheMeta, HitHandler)>> {
        let Some(entry) = self.read_entry(&key.combined()) else {
            return Ok(None);
        };
        if entry.primary != key.primary_key_str().unwrap_or_default()
            || entry.user_tag != key.user_tag
        {
            self.remove_file(&key.combined());
            return Ok(None);
        }
        let meta = match CacheMeta::deserialize(&entry.internal, &entry.header) {
            Ok(meta) => meta,
            Err(_) => {
                self.remove_file(&key.combined());
                return Ok(None);
            }
        };
        let hit = FileHit {
            end: entry.body.len(),
            body: entry.body,
            start: 0,
            done: false,
        };
        Ok(Some((meta, Box::new(hit))))
    }

    async fn get_miss_handler(
        &'static self,
        key: &CacheKey,
        meta: &CacheMeta,
        _trace: &SpanHandle,
    ) -> pingora::Result<MissHandler> {
        let (internal, header) = meta.serialize()?;
        Ok(Box::new(FileMiss {
            dir: self.dir.clone(),
            combined: key.combined(),
            primary: key.primary_key_str().unwrap_or_default().to_string(),
            user_tag: key.user_tag.clone(),
            internal,
            header,
            body: Vec::new(),
            overflow: false,
        }))
    }

    async fn purge(
        &'static self,
        target: PurgeTarget<'_>,
        _purge_type: PurgeType,
        _trace: &SpanHandle,
    ) -> pingora::Result<PurgeOutcome> {
        // No entry IDs are assigned, so an identified exact
        // target can never match (same contract as MemCache).
        if matches!(target, PurgeTarget::Exact(CacheEntryKey::Identified { .. })) {
            return Ok(PurgeOutcome::NotFound);
        }
        match std::fs::remove_file(self.path_for(&target.key().combined())) {
            Ok(()) => Ok(PurgeOutcome::Purged(None)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(PurgeOutcome::NotFound),
            Err(e) => pingora::Error::e_explain(
                pingora::ErrorType::InternalError,
                format!("http cache file purge: {e}"),
            ),
        }
    }

    async fn expire(
        &'static self,
        target: PurgeTarget<'_>,
        _trace: &SpanHandle,
    ) -> pingora::Result<PurgeOutcome> {
        if matches!(target, PurgeTarget::Exact(CacheEntryKey::Identified { .. })) {
            return Ok(PurgeOutcome::NotFound);
        }
        let combined = target.key().combined();
        let Some(mut entry) = self.read_entry(&combined) else {
            return Ok(PurgeOutcome::NotFound);
        };
        let mut meta = CacheMeta::deserialize(&entry.internal, &entry.header)?;
        meta.expire_at(SystemTime::now());
        let (internal, header) = meta.serialize()?;
        entry.internal = internal;
        entry.header = header;
        self.write_atomic(&combined, &encode_entry(&entry))
            .map_err(|e| {
                pingora::Error::explain(
                    pingora::ErrorType::InternalError,
                    format!("http cache file expire: {e}"),
                )
            })?;
        Ok(PurgeOutcome::Expired)
    }

    async fn update_meta(
        &'static self,
        key: &CacheKey,
        meta: &CacheMeta,
        _trace: &SpanHandle,
    ) -> pingora::Result<bool> {
        let combined = key.combined();
        let Some(mut entry) = self.read_entry(&combined) else {
            return Ok(false);
        };
        let (internal, header) = meta.serialize()?;
        entry.internal = internal;
        entry.header = header;
        self.write_atomic(&combined, &encode_entry(&entry))
            .map_err(|e| {
                pingora::Error::explain(
                    pingora::ErrorType::InternalError,
                    format!("http cache file update_meta: {e}"),
                )
            })?;
        Ok(true)
    }

    fn as_any(&self) -> &(dyn Any + Send + Sync + 'static) {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ttl(cc: Option<&str>, path: &str) -> Option<Duration> {
        response_ttl(
            "GET",
            200,
            path,
            Some("text/css"),
            cc,
            None,
            None,
            false,
            false,
            Some(100),
            None,
            300,
        )
    }

    #[test]
    fn request_eligibility() {
        // (method, auth, cookie, conditional, if_range, upgrade, cc)
        assert!(request_eligible(
            "GET", false, false, false, false, false, None
        ));
        assert!(request_eligible(
            "HEAD", false, false, false, false, false, None
        ));
        assert!(!request_eligible(
            "POST", false, false, false, false, false, None
        ));
        assert!(!request_eligible(
            "GET", true, false, false, false, false, None
        ));
        assert!(!request_eligible(
            "GET", false, true, false, false, false, None
        ));
        assert!(!request_eligible(
            "GET", false, false, true, false, false, None
        ));
        // If-Range bypasses; a plain Range (no flag here) does not.
        assert!(!request_eligible(
            "GET", false, false, false, true, false, None
        ));
        assert!(!request_eligible(
            "GET", false, false, false, false, true, None
        ));
        assert!(!request_eligible(
            "GET",
            false,
            false,
            false,
            false,
            false,
            Some("no-cache"),
        ));
    }

    #[test]
    fn response_rules() {
        assert_eq!(
            ttl(Some("public, max-age=60"), "/a.css"),
            Some(Duration::from_secs(60))
        );
        // Host TTL caps explicit freshness.
        assert_eq!(
            ttl(Some("public, max-age=99999"), "/a.css"),
            Some(Duration::from_secs(300))
        );
        // s-maxage wins over max-age.
        assert_eq!(
            ttl(Some("max-age=9999, s-maxage=30"), "/a.css"),
            Some(Duration::from_secs(30))
        );
        assert_eq!(ttl(Some("private, max-age=60"), "/a.css"), None);
        assert_eq!(ttl(Some("no-store"), "/a.css"), None);
        assert_eq!(ttl(Some("no-cache"), "/a.css"), None);
        assert_eq!(ttl(Some("max-age=0"), "/a.css"), None);
        // No explicit freshness: static only.
        assert_eq!(ttl(None, "/app.js"), Some(Duration::from_secs(300)));
        assert_eq!(ttl(None, "/page"), None);
        assert_eq!(ttl(None, "/api/items.json"), None);
    }

    #[test]
    fn response_rejections() {
        let base = |vary, enc, cookie, status| {
            response_ttl(
                "GET",
                status,
                "/a.css",
                Some("text/css"),
                Some("public, max-age=60"),
                vary,
                enc,
                cookie,
                false,
                Some(10),
                None,
                300,
            )
        };
        assert!(base(Some("Accept-Encoding"), None, false, 200).is_some());
        assert_eq!(base(Some("*"), None, false, 200), None);
        assert_eq!(base(Some("Accept-Language"), None, false, 200), None);
        assert_eq!(base(None, Some("gzip"), false, 200), None);
        assert_eq!(base(None, None, true, 200), None);
        assert_eq!(base(None, None, false, 404), None);
        assert_eq!(base(None, None, false, 206), None);
    }

    #[test]
    fn stale_window_parsing() {
        assert_eq!(
            stale_windows(Some("public, max-age=60, stale-while-revalidate=30, stale-if-error=120")),
            (30, 120)
        );
        assert_eq!(stale_windows(Some("max-age=60")), (0, 0));
        assert_eq!(stale_windows(None), (0, 0));
        // Capped at one day.
        assert_eq!(
            stale_windows(Some("stale-if-error=99999999")),
            (0, 86_400)
        );
    }

    #[tokio::test]
    async fn registry_and_purge_without_entries() {
        register("h4242:example.test/a.css", 4242);
        assert_eq!(host_entries(4242), 1);
        // Nothing was admitted to storage, so purge removes 0
        // from storage but clears the registry entry.
        assert_eq!(purge(Some(4242), None).await, 0);
        assert_eq!(host_entries(4242), 0);
        let s = stats();
        assert_eq!(s["backend"], "pingora-cache");
        assert_eq!(s["max_entry_bytes"], MAX_ENTRY_BYTES);
        assert!(s["predictor_bypasses"].is_number());
        assert!(s["range_hits"].is_number());
        assert!(s["persistent"].is_boolean());
    }

    #[test]
    fn predictor_mark_and_predict() {
        let key = "h9871:example.test/private.css";
        assert!(!predicted_uncacheable(key, 9871));
        predictor().mark_uncacheable(
            &CacheKey::new(key.to_string(), "9871".to_string()),
            pingora_cache::NoCacheReason::OriginNotCache,
        );
        assert!(predicted_uncacheable(key, 9871));
        predictor().mark_cacheable(&CacheKey::new(key.to_string(), "9871".to_string()));
        assert!(!predicted_uncacheable(key, 9871));
    }

    #[test]
    fn per_host_counters() {
        note_hit(9872);
        note_hit(9872);
        note_miss(9872);
        note_range_hit(9872);
        note_predictor_bypass(9872);
        let s = host_stats(9872);
        assert_eq!(s["hits"], 2);
        assert_eq!(s["misses"], 1);
        assert_eq!(s["range_hits"], 1);
        assert_eq!(s["predictor_bypasses"], 1);
        assert!((s["hit_ratio"].as_f64().unwrap() - 2.0 / 3.0).abs() < 1e-9);
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ppm-httpcache-test-{}-{}-{tag}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn test_meta() -> CacheMeta {
        let mut header = pingora::http::ResponseHeader::build(200, None).unwrap();
        header
            .append_header("content-type", "text/css")
            .unwrap();
        let now = SystemTime::now();
        CacheMeta::new(now + Duration::from_secs(300), now, 0, 0, header)
    }

    async fn store(cache: &'static FileCache, key: &CacheKey, body: &[u8]) {
        let mut miss = cache
            .get_miss_handler(key, &test_meta(), &Span::inactive().handle())
            .await
            .unwrap();
        miss.write_body(Bytes::copy_from_slice(body), true)
            .await
            .unwrap();
        match miss.finish().await.unwrap() {
            MissFinishType::Created(size) => assert_eq!(size, body.len()),
            MissFinishType::Appended(..) => panic!("unexpected append"),
        }
    }

    #[tokio::test]
    async fn file_storage_roundtrip_seek_and_restart_scan() {
        let dir = temp_dir("roundtrip");
        let cache: &'static FileCache = Box::leak(Box::new(FileCache::new(dir.clone())));
        let key = CacheKey::new("h7:example.test/a.css".to_string(), "7".to_string());
        store(cache, &key, b"0123456789abcdef").await;

        // Lookup + range seek.
        let (meta, mut hit) = cache
            .lookup(&key, &Span::inactive().handle())
            .await
            .unwrap()
            .expect("hit");
        assert!(meta.is_fresh(SystemTime::now()));
        assert!(hit.can_seek());
        hit.seek(4, Some(10)).unwrap();
        assert_eq!(
            hit.read_body().await.unwrap().unwrap().as_ref(),
            b"456789"
        );
        // Seek again (multipart-style reuse) to the end.
        hit.seek(14, None).unwrap();
        assert_eq!(hit.read_body().await.unwrap().unwrap().as_ref(), b"ef");

        // Simulated restart: a fresh instance over the same
        // directory scans the surviving entry back.
        let restarted: &'static FileCache = Box::leak(Box::new(FileCache::new(dir.clone())));
        let scanned = restarted.scan();
        assert_eq!(scanned.len(), 1);
        assert_eq!(scanned[0].primary, "h7:example.test/a.css");
        assert_eq!(scanned[0].host_id, 7);
        assert_eq!(scanned[0].size, 16);
        let (_, mut hit) = restarted
            .lookup(&key, &Span::inactive().handle())
            .await
            .unwrap()
            .expect("hit after restart");
        assert_eq!(
            hit.read_body().await.unwrap().unwrap().as_ref(),
            b"0123456789abcdef"
        );

        // Purge after scan removes the file; next scan is empty.
        let outcome = restarted
            .purge(
                PurgeTarget::Active(&key.to_compact()),
                PurgeType::Invalidation,
                &Span::inactive().handle(),
            )
            .await
            .unwrap();
        assert_eq!(outcome, PurgeOutcome::Purged(None));
        assert!(restarted.scan().is_empty());
        assert!(restarted
            .lookup(&key, &Span::inactive().handle())
            .await
            .unwrap()
            .is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn file_storage_corrupt_files_dropped_and_update_meta() {
        let dir = temp_dir("corrupt");
        let cache: &'static FileCache = Box::leak(Box::new(FileCache::new(dir.clone())));
        let key = CacheKey::new("h8:example.test/b.css".to_string(), "8".to_string());
        store(cache, &key, b"body").await;
        // Corrupt file + stale tmp file alongside the good one.
        std::fs::write(dir.join("deadbeef.cache"), b"not an entry").unwrap();
        std::fs::write(dir.join(".tmp-1-1"), b"partial").unwrap();
        let scanned = cache.scan();
        assert_eq!(scanned.len(), 1);
        assert!(!dir.join("deadbeef.cache").exists());
        assert!(!dir.join(".tmp-1-1").exists());

        // update_meta rewrites freshness in place, body kept.
        let now = SystemTime::now();
        let mut header = pingora::http::ResponseHeader::build(200, None).unwrap();
        header.append_header("content-type", "text/css").unwrap();
        let meta = CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, header);
        assert!(cache
            .update_meta(&key, &meta, &Span::inactive().handle())
            .await
            .unwrap());
        let (meta, mut hit) = cache
            .lookup(&key, &Span::inactive().handle())
            .await
            .unwrap()
            .expect("hit");
        assert!(meta.fresh_until() <= now + Duration::from_secs(61));
        assert_eq!(hit.read_body().await.unwrap().unwrap().as_ref(), b"body");

        // expire marks stale but keeps the entry.
        let outcome = cache
            .expire(
                PurgeTarget::Active(&key.to_compact()),
                &Span::inactive().handle(),
            )
            .await
            .unwrap();
        assert_eq!(outcome, PurgeOutcome::Expired);
        let (meta, _) = cache
            .lookup(&key, &Span::inactive().handle())
            .await
            .unwrap()
            .expect("still stored");
        assert!(!meta.is_fresh(SystemTime::now()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn entry_codec_rejects_garbage() {
        assert!(decode_entry(b"").is_none());
        assert!(decode_entry(b"PPMCACHE1\n\xff\xff\xff\xff").is_none());
        let entry = FileEntry {
            primary: "h1:x/y".into(),
            user_tag: "1".into(),
            internal: vec![1, 2],
            header: vec![3],
            body: b"abc".to_vec(),
        };
        let decoded = decode_entry(&encode_entry(&entry)).unwrap();
        assert_eq!(decoded.primary, "h1:x/y");
        assert_eq!(decoded.body, b"abc");
    }
}
