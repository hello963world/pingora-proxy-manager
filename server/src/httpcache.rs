//! In-memory HTTP response cache (data plane).
//!
//! Opt-in per proxy host (`http_cache_enabled`, default off).
//! Only public GET/HEAD responses are stored: requests carrying
//! Authorization/Cookie/Range or conditional headers bypass, and
//! responses with Set-Cookie, `private`/`no-store`/`no-cache`,
//! a non-Accept-Encoding `Vary`, or a non-identity
//! Content-Encoding are never stored. Bodies are stored identity
//! (uncompressed); compression is applied per-hit by proxy.rs.
//!
//! Bounds: global byte cap from `PPM_HTTP_CACHE_MAX_MB`
//! (default 256, 0 disables storage), per-entry cap 8 MiB,
//! LRU eviction. TTL: upstream `s-maxage`/`max-age` capped by
//! the host TTL; without explicit freshness only static-asset
//! paths are stored, for the host TTL.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

pub const MAX_ENTRY_BYTES: usize = 8 * 1024 * 1024;
const DEFAULT_MAX_MB: u64 = 256;

#[derive(Clone)]
pub struct CachedResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    stored_at: Instant,
    ttl: Duration,
}

impl CachedResponse {
    pub fn age_secs(&self) -> u64 {
        self.stored_at.elapsed().as_secs()
    }
    fn fresh(&self) -> bool {
        self.stored_at.elapsed() < self.ttl
    }
    fn size(&self) -> usize {
        self.body.len()
            + self
                .headers
                .iter()
                .map(|(k, v)| k.len() + v.len() + 4)
                .sum::<usize>()
            + 128
    }
}

struct Inner {
    map: HashMap<String, CachedResponse>,
    /// LRU order, least-recently-used first.
    order: Vec<String>,
    bytes: usize,
}

pub struct HttpCache {
    inner: Mutex<Inner>,
    max_bytes: usize,
    hits: AtomicU64,
    misses: AtomicU64,
    stores: AtomicU64,
    evictions: AtomicU64,
}

impl HttpCache {
    fn new(max_bytes: usize) -> Self {
        Self {
            inner: Mutex::new(Inner {
                map: HashMap::new(),
                order: Vec::new(),
                bytes: 0,
            }),
            max_bytes,
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            stores: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
        }
    }

    pub fn get(&self, key: &str) -> Option<CachedResponse> {
        let mut inner = self.inner.lock().unwrap();
        let fresh = inner.map.get(key).map(|e| e.fresh());
        match fresh {
            Some(true) => {
                self.hits.fetch_add(1, Ordering::Relaxed);
                if let Some(pos) = inner.order.iter().position(|k| k == key) {
                    let k = inner.order.remove(pos);
                    inner.order.push(k);
                }
                inner.map.get(key).cloned()
            }
            Some(false) => {
                self.remove_locked(&mut inner, key);
                self.misses.fetch_add(1, Ordering::Relaxed);
                None
            }
            None => {
                self.misses.fetch_add(1, Ordering::Relaxed);
                None
            }
        }
    }

    pub fn put(&self, key: String, entry: CachedResponse) {
        if self.max_bytes == 0 || entry.body.len() > MAX_ENTRY_BYTES {
            return;
        }
        let size = entry.size();
        if size > self.max_bytes {
            return;
        }
        let mut inner = self.inner.lock().unwrap();
        self.remove_locked(&mut inner, &key);
        while inner.bytes + size > self.max_bytes {
            let Some(victim) = inner.order.first().cloned() else {
                break;
            };
            self.remove_locked(&mut inner, &victim);
            self.evictions.fetch_add(1, Ordering::Relaxed);
        }
        inner.bytes += size;
        inner.order.push(key.clone());
        inner.map.insert(key, entry);
        self.stores.fetch_add(1, Ordering::Relaxed);
    }

    fn remove_locked(&self, inner: &mut Inner, key: &str) {
        if let Some(old) = inner.map.remove(key) {
            inner.bytes = inner.bytes.saturating_sub(old.size());
            inner.order.retain(|k| k != key);
        }
    }

    /// Purge all entries, or only one host's (key prefix `h<id>:`).
    pub fn purge(&self, host_id: Option<i64>) -> usize {
        let mut inner = self.inner.lock().unwrap();
        let prefix = host_id.map(|id| format!("h{id}:"));
        let keys: Vec<String> = inner
            .map
            .keys()
            .filter(|k| prefix.as_deref().is_none_or(|p| k.starts_with(p)))
            .cloned()
            .collect();
        let n = keys.len();
        for k in &keys {
            self.remove_locked(&mut inner, k);
        }
        n
    }

    pub fn stats(&self) -> serde_json::Value {
        let inner = self.inner.lock().unwrap();
        serde_json::json!({
            "entries": inner.map.len(),
            "bytes": inner.bytes,
            "max_bytes": self.max_bytes,
            "hits": self.hits.load(Ordering::Relaxed),
            "misses": self.misses.load(Ordering::Relaxed),
            "stores": self.stores.load(Ordering::Relaxed),
            "evictions": self.evictions.load(Ordering::Relaxed),
        })
    }
}

pub fn global() -> &'static HttpCache {
    static CACHE: OnceLock<HttpCache> = OnceLock::new();
    CACHE.get_or_init(|| {
        let mb = std::env::var("PPM_HTTP_CACHE_MAX_MB")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_MAX_MB)
            .min(8192);
        HttpCache::new((mb as usize) * 1024 * 1024)
    })
}

pub fn make_key(host_id: i64, domain: &str, path_and_query: &str) -> String {
    format!("h{host_id}:{domain}{path_and_query}")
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

/// Headers safe to replay from cache.
pub fn storable_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
    const KEEP: &[&str] = &[
        "content-type",
        "cache-control",
        "etag",
        "last-modified",
        "expires",
        "content-language",
        "content-disposition",
        "vary",
        "x-content-type-options",
        "referrer-policy",
        "content-security-policy",
        "permissions-policy",
        "cross-origin-resource-policy",
        "cross-origin-opener-policy",
        "cross-origin-embedder-policy",
    ];
    headers
        .iter()
        .filter(|(k, _)| KEEP.iter().any(|h| k.eq_ignore_ascii_case(h)))
        .cloned()
        .collect()
}

pub fn new_entry(
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    ttl: Duration,
) -> CachedResponse {
    CachedResponse {
        status,
        headers,
        body,
        stored_at: Instant::now(),
        ttl,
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
    fn lru_eviction_and_purge() {
        let cache = HttpCache::new(1200);
        let entry = |n: usize| new_entry(200, vec![], vec![0u8; n], Duration::from_secs(60));
        cache.put("h1:a".into(), entry(400));
        cache.put("h1:b".into(), entry(400));
        assert!(cache.get("h1:a").is_some()); // a now MRU
        cache.put("h2:c".into(), entry(400)); // evicts b
        assert!(cache.get("h1:b").is_none());
        assert!(cache.get("h1:a").is_some());
        assert_eq!(cache.purge(Some(1)), 1);
        assert!(cache.get("h2:c").is_some());
        assert_eq!(cache.purge(None), 1);
        let s = cache.stats();
        assert_eq!(s["entries"], 0);
        assert!(s["hits"].as_u64().unwrap() >= 3);
    }

    #[test]
    fn expired_entry_misses() {
        let cache = HttpCache::new(1 << 20);
        cache.put(
            "h1:x".into(),
            new_entry(200, vec![], vec![1], Duration::from_millis(1)),
        );
        std::thread::sleep(Duration::from_millis(5));
        assert!(cache.get("h1:x").is_none());
    }
}
