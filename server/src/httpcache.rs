//! HTTP response cache on Pingora's native cache stack
//! (`pingora-cache` 0.9: `HttpCache` state machine + `MemCache`
//! storage + official `simple_lru` eviction manager + `CacheLock`
//! stampede protection). The proxy hooks live in proxy.rs
//! (`request_cache_filter` / `cache_key_callback` /
//! `response_cache_filter` / `cache_hit_filter`); this module owns
//! the shared backend singletons, the key registry used for
//! purge/stats, and the cacheability policy.
//!
//! Opt-in per proxy host (`http_cache_enabled`, default off).
//! Only public GET/HEAD responses are stored: requests carrying
//! Authorization/Cookie/Range or conditional headers bypass, and
//! responses with Set-Cookie, `private`/`no-store`/`no-cache`,
//! a non-Accept-Encoding `Vary`, or a non-identity
//! Content-Encoding are never stored. Bodies are stored identity
//! (uncompressed); compression is applied per-hit by proxy.rs
//! through the normal `response_filter` path.
//!
//! Bounds: global byte cap from `PPM_HTTP_CACHE_MAX_MB`
//! (default 256, 0 disables the cache), per-entry cap 8 MiB
//! (known Content-Length), official LRU eviction. TTL: upstream
//! `s-maxage`/`max-age` capped by the host TTL; without explicit
//! freshness only static-asset paths are stored, for the host
//! TTL. `stale-while-revalidate` / `stale-if-error` directives
//! are passed to Pingora's `CacheMeta` (capped at one day).

use pingora_cache::eviction::simple_lru::Manager as LruManager;
use pingora_cache::eviction::EvictionManager;
use pingora_cache::key::CompactCacheKey;
use pingora_cache::lock::CacheLock;
use pingora_cache::storage::{PurgeOutcome, PurgeTarget, PurgeType, Storage};
use pingora_cache::trace::Span;
use pingora_cache::{CacheKey, MemCache};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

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

fn storage() -> &'static MemCache {
    static STORAGE: OnceLock<MemCache> = OnceLock::new();
    STORAGE.get_or_init(MemCache::new)
}

fn eviction() -> &'static LruManager {
    static EVICTION: OnceLock<LruManager> = OnceLock::new();
    EVICTION.get_or_init(|| LruManager::new(max_bytes()))
}

fn cache_lock() -> &'static CacheLock {
    static LOCK: OnceLock<Box<CacheLock>> = OnceLock::new();
    LOCK.get_or_init(|| CacheLock::new_boxed(Duration::from_secs(10)))
}

/// Enable Pingora's native cache on this session. Called from
/// `request_cache_filter` only for opt-in, eligible requests.
pub fn enable_session(session: &mut pingora::proxy::Session) {
    session.cache.enable(
        storage(),
        Some(eviction()),
        None,
        Some(cache_lock()),
        None,
    );
}

#[derive(Default)]
struct Counters {
    hits: AtomicU64,
    misses: AtomicU64,
    stores: AtomicU64,
    bypasses: AtomicU64,
}

fn counters() -> &'static Counters {
    static C: OnceLock<Counters> = OnceLock::new();
    C.get_or_init(Counters::default)
}

pub fn note_hit() {
    counters().hits.fetch_add(1, Ordering::Relaxed);
}
pub fn note_miss() {
    counters().misses.fetch_add(1, Ordering::Relaxed);
}
pub fn note_store() {
    counters().stores.fetch_add(1, Ordering::Relaxed);
}
pub fn note_bypass() {
    counters().bypasses.fetch_add(1, Ordering::Relaxed);
}

/// Registry of admitted keys (key string -> (host id, compact
/// key)) so the panel can purge all / per-host / per-URL and
/// report per-host entry counts. The response bodies and meta
/// live in Pingora's storage, never here.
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
    let c = counters();
    let hits = c.hits.load(Ordering::Relaxed);
    let misses = c.misses.load(Ordering::Relaxed);
    let lookups = hits + misses;
    serde_json::json!({
        "backend": "pingora-cache",
        "storage": "MemCache",
        "eviction": "simple_lru",
        "enabled": enabled(),
        "entries": eviction().total_items(),
        "bytes": eviction().total_size(),
        "max_bytes": max_bytes(),
        "max_entry_bytes": MAX_ENTRY_BYTES,
        "hits": hits,
        "misses": misses,
        "stores": c.stores.load(Ordering::Relaxed),
        "bypasses": c.bypasses.load(Ordering::Relaxed),
        "evictions": eviction().evicted_items(),
        "evicted_bytes": eviction().evicted_size(),
        "hit_ratio": if lookups > 0 { hits as f64 / lookups as f64 } else { 0.0 },
        "registered_keys": registry().lock().unwrap().len(),
    })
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

/// Request-side eligibility. Any credential/conditional/range
/// signal bypasses both lookup and storage.
#[allow(clippy::too_many_arguments)]
pub fn request_eligible(
    method: &str,
    has_authorization: bool,
    has_cookie: bool,
    has_range: bool,
    has_conditional: bool,
    has_upgrade: bool,
    request_cache_control: Option<&str>,
) -> bool {
    if !(method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD")) {
        return false;
    }
    if has_authorization || has_cookie || has_range || has_conditional || has_upgrade {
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
        assert!(!request_eligible(
            "GET", false, false, false, true, false, None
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
    }
}
