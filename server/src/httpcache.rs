//! HTTP response cache on Pingora's native cache stack
//! (`pingora-cache` 0.9: `HttpCache` state machine + official
//! sharded `lru::Manager<16>` eviction + `CacheLock` stampede
//! protection + `predictor::Predictor` cacheability predictor +
//! `AdmissionPolicy` + `VarianceBuilder` variance keys).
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
//! `Vary: *` (or Vary on Cookie/Authorization), or a non-identity
//! Content-Encoding are never stored. Bodies are stored identity
//! (uncompressed); compression is applied per-hit by proxy.rs
//! through the normal `response_filter` path.
//!
//! Phase 5 part 3 (0.1.9) cache depth, all opt-in per host with
//! pre-0.1.9 defaults: real `Vary` variance (each named request
//! header selects its own variant under one primary key;
//! Accept-Encoding is not a variance axis because bodies are
//! stored identity), cache-key query-parameter stripping,
//! negative caching (404/410/405/414/501, separate TTL),
//! `Expires` freshness when no max-age is present, per-host
//! byte/entry caps enforced inside the eviction manager (the
//! CacheKey `user_tag` is the host id, which is how the manager
//! attributes entries), a configurable admission policy
//! (`HttpCache::set_admission_policy`: always / min-uses 2 / 3),
//! sharded LRU eviction, and background revalidation: with the
//! per-host toggle on, stale answers inside the SWR window are
//! served while Pingora refreshes the entry in a background
//! subrequest (`ServerSession::Subrequest` via pingora-proxy's
//! `spawn_background_subrequest`). Also in 0.1.9: purge by
//! path glob pattern and by cache tag (`Cache-Tag` /
//! `Surrogate-Key` response headers, persisted in the file
//! entry), HEAD served from the GET entry (a HEAD miss never
//! stores, so it cannot poison the entry with an empty body),
//! partial hits on both storages (MemCache natively; FileCache
//! mirrors its streaming-partial-write contract so readers
//! start on a body still being filled), and header-serde
//! meta encoding via `CacheMeta::serialize`.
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
//! for chunked bodies), official sharded LRU eviction, plus the
//! optional per-host caps above. TTL: upstream
//! `s-maxage`/`max-age` capped by the host TTL, else `Expires`
//! (against `Date` when present), else only static-asset paths
//! are stored for the host TTL (negative answers use the
//! negative TTL). `stale-while-revalidate` / `stale-if-error`
//! directives are passed to Pingora's `CacheMeta` (capped at
//! one day); the background-revalidation toggle raises the SWR
//! window to at least the host's configured seconds.

use async_trait::async_trait;
use bytes::Bytes;
use pingora_cache::admission::{AdmissionPolicy, Decision};
use pingora_cache::eviction::lru::Manager as LruManager;
use pingora_cache::eviction::{CacheEntryKey, EvictionManager};
use pingora_cache::key::{str2hex, CacheHashKey, CompactCacheKey, HashBinary};
use pingora_cache::lock::CacheLock;
use pingora_cache::predictor::{CacheablePredictor, Predictor};
use pingora_cache::storage::{
    HandleHit, HandleMiss, HitHandler, MissFinishType, MissHandler, PurgeOutcome, PurgeTarget,
    PurgeType, Storage,
};
use pingora_cache::trace::{Span, SpanHandle};
use pingora_cache::{CacheKey, CacheMeta, MemCache, VarianceBuilder};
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
                let mut reg = registry().lock().unwrap();
                let reg_entry = reg.entry(entry.primary).or_default();
                reg_entry.variants.push((entry.host_id, entry.compact));
                reg_entry.tags.extend(entry.tags);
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

/// Per-host cache policy captured from the host record at
/// routing time (proxy.rs calls `set_host_policy` for every
/// cache-eligible request; the eviction manager and the
/// admission policy read it by the CacheKey `user_tag`, which
/// is the host id). Defaults (absent entry) preserve the
/// pre-0.1.9 behaviour: no per-host cap, always admit.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct HostPolicy {
    max_bytes: usize,
    max_entries: usize,
    admission_min_uses: u32,
}

fn host_policies() -> &'static RwLock<HashMap<i64, HostPolicy>> {
    static MAP: OnceLock<RwLock<HashMap<i64, HostPolicy>>> = OnceLock::new();
    MAP.get_or_init(|| RwLock::new(HashMap::new()))
}

fn host_policy(host_id: i64) -> HostPolicy {
    host_policies()
        .read()
        .unwrap()
        .get(&host_id)
        .copied()
        .unwrap_or_default()
}

/// Record one host's cache caps + admission policy. Called at
/// routing; a no-op write when nothing changed.
pub fn set_host_policy(host_id: i64, max_mb: u32, max_entries: u32, admission: &str) {
    let policy = HostPolicy {
        max_bytes: (max_mb as usize).saturating_mul(1024 * 1024),
        max_entries: max_entries as usize,
        admission_min_uses: match admission {
            "min_uses_2" => 2,
            "min_uses_3" => 3,
            _ => 1,
        },
    };
    if host_policy(host_id) != policy {
        host_policies().write().unwrap().insert(host_id, policy);
    }
}

/// Sharded LRU eviction (official `lru::Manager<16>`, no global
/// lock) wrapped with per-host accounting: the wrapper tracks
/// each admitted entry's host (CacheKey user_tag) and size, and
/// when an admit pushes a host over its byte/entry cap it
/// evicts that host's least-recently-used entries (never another
/// host's) in addition to the global LRU victims. File storage
/// and purge/stats keep working through the same trait surface.
pub struct Eviction {
    inner: LruManager<16>,
    tracked: Mutex<Tracked>,
}

#[derive(Default)]
struct Tracked {
    /// combined key -> (host id, size, last-use sequence, compact)
    entries: HashMap<String, (i64, usize, u64, CompactCacheKey)>,
    seq: u64,
    host_bytes: HashMap<i64, usize>,
    host_entries: HashMap<i64, usize>,
    per_host_evictions: u64,
}

impl Tracked {
    fn untrack(&mut self, combined: &str) {
        if let Some((host_id, size, _, _)) = self.entries.remove(combined) {
            if let Some(bytes) = self.host_bytes.get_mut(&host_id) {
                *bytes = bytes.saturating_sub(size);
            }
            if let Some(count) = self.host_entries.get_mut(&host_id) {
                *count = count.saturating_sub(1);
            }
        }
    }

    fn track(&mut self, compact: &CompactCacheKey, size: usize) {
        let combined = compact.combined();
        let host_id: i64 = compact.user_tag.parse().unwrap_or(0);
        self.seq += 1;
        let seq = self.seq;
        if let Some((old_host, old_size, _, _)) =
            self.entries.insert(combined, (host_id, size, seq, compact.clone()))
        {
            if let Some(bytes) = self.host_bytes.get_mut(&old_host) {
                *bytes = bytes.saturating_sub(old_size);
            }
            if old_host != host_id {
                if let Some(count) = self.host_entries.get_mut(&old_host) {
                    *count = count.saturating_sub(1);
                }
                *self.host_entries.entry(host_id).or_default() += 1;
            }
        } else {
            *self.host_entries.entry(host_id).or_default() += 1;
        }
        *self.host_bytes.entry(host_id).or_default() += size;
    }

    fn host_over_cap(&self, host_id: i64) -> bool {
        let policy = host_policy(host_id);
        (policy.max_bytes > 0
            && self.host_bytes.get(&host_id).copied().unwrap_or(0) > policy.max_bytes)
            || (policy.max_entries > 0
                && self.host_entries.get(&host_id).copied().unwrap_or(0) > policy.max_entries)
    }
}

impl Eviction {
    fn new(limit: usize) -> Self {
        // Capacity hint only (preallocation per shard); the byte
        // limit is what eviction enforces.
        Self {
            inner: LruManager::with_capacity(limit, 1024),
            tracked: Mutex::new(Tracked::default()),
        }
    }

    pub fn shards(&self) -> usize {
        self.inner.shards()
    }

    pub fn host_bytes(&self, host_id: i64) -> usize {
        self.tracked
            .lock()
            .unwrap()
            .host_bytes
            .get(&host_id)
            .copied()
            .unwrap_or(0)
    }

    pub fn per_host_evictions(&self) -> u64 {
        self.tracked.lock().unwrap().per_host_evictions
    }

    /// After an admit: drop global victims from tracking, then
    /// enforce the admitting host's caps by evicting its own
    /// LRU entries. Returns every victim for storage removal.
    fn enforce(&self, admitted: &CompactCacheKey, mut victims: Vec<CacheEntryKey>) -> Vec<CacheEntryKey> {
        let host_id: i64 = admitted.user_tag.parse().unwrap_or(0);
        let mut tracked = self.tracked.lock().unwrap();
        for victim in &victims {
            tracked.untrack(&victim.key().combined());
        }
        while tracked.host_over_cap(host_id) {
            // Oldest entry of this host; the just-admitted entry
            // is the newest, so it is only chosen when it alone
            // exceeds the cap.
            let oldest = tracked
                .entries
                .iter()
                .filter(|(_, (id, _, _, _))| *id == host_id)
                .min_by_key(|(_, (_, _, seq, _))| *seq)
                .map(|(combined, (_, _, _, compact))| (combined.clone(), compact.clone()));
            let Some((combined, compact)) = oldest else {
                break;
            };
            tracked.untrack(&combined);
            tracked.per_host_evictions += 1;
            drop(tracked);
            self.inner
                .remove(pingora_cache::CacheEntryKeyRef::from_entry_id(&compact, None));
            victims.push(CacheEntryKey::key_only(compact));
            tracked = self.tracked.lock().unwrap();
        }
        victims
    }
}

#[async_trait]
impl EvictionManager for Eviction {
    fn total_size(&self) -> usize {
        self.inner.total_size()
    }
    fn total_items(&self) -> usize {
        self.inner.total_items()
    }
    fn evicted_size(&self) -> usize {
        self.inner.evicted_size()
    }
    fn evicted_items(&self) -> usize {
        self.inner.evicted_items()
    }

    fn admit(
        &self,
        item: CacheEntryKey,
        size: usize,
        fresh_until: SystemTime,
    ) -> Vec<CacheEntryKey> {
        let compact = item.key().clone();
        let victims = self.inner.admit(item, size, fresh_until);
        self.tracked.lock().unwrap().track(&compact, size);
        self.enforce(&compact, victims)
    }

    fn increment_weight(
        &self,
        item: &CacheEntryKey,
        delta: usize,
        max_weight: Option<usize>,
    ) -> Vec<CacheEntryKey> {
        let victims = self.inner.increment_weight(item, delta, max_weight);
        let compact = item.key().clone();
        {
            let mut tracked = self.tracked.lock().unwrap();
            let current = tracked
                .entries
                .get(&compact.combined())
                .map(|(_, size, _, _)| *size)
                .unwrap_or(0);
            tracked.track(&compact, current + delta);
        }
        self.enforce(&compact, victims)
    }

    fn remove(&self, item: pingora_cache::CacheEntryKeyRef<'_>) {
        self.inner.remove(item);
        self.tracked.lock().unwrap().untrack(&item.key().combined());
    }

    fn access(&self, item: &CacheEntryKey, size: usize, fresh_until: SystemTime) -> bool {
        let tracked_already = self.inner.access(item, size, fresh_until);
        // Refresh recency for per-host victim choice.
        self.tracked.lock().unwrap().track(item.key(), size);
        tracked_already
    }

    fn peek(&self, item: &CacheEntryKey) -> bool {
        self.inner.peek(item)
    }

    async fn save(&self, dir_path: &str) -> pingora::Result<()> {
        self.inner.save(dir_path).await
    }

    async fn load(&self, dir_path: &str) -> pingora::Result<()> {
        self.inner.load(dir_path).await
    }
}

fn eviction() -> &'static Eviction {
    static EVICTION: OnceLock<Eviction> = OnceLock::new();
    EVICTION.get_or_init(|| Eviction::new(max_bytes()))
}

/// Configurable admission (`HttpCache::set_admission_policy`):
/// one shared policy object; the per-host minimum-uses setting
/// is read from the host policy map by user_tag. "always"
/// (min 1) admits on first sight, exactly the pre-0.1.9
/// behaviour; min-uses 2/3 defer a key's fill until it has been
/// requested that many times, so one-hit wonders never occupy
/// the cache. Observations are bounded (the map resets past
/// 64k keys; counts are a heuristic, not accounting).
struct Admission {
    seen: Mutex<HashMap<String, u32>>,
}

fn admission() -> &'static Admission {
    static ADMISSION: OnceLock<Admission> = OnceLock::new();
    ADMISSION.get_or_init(|| Admission {
        seen: Mutex::new(HashMap::new()),
    })
}

impl AdmissionPolicy for Admission {
    fn observe(&self, key: &CacheKey) -> Decision {
        let host_id: i64 = key.user_tag.parse().unwrap_or(0);
        let min_uses = host_policy(host_id).admission_min_uses.max(1);
        if min_uses <= 1 {
            return Decision::Ready { observed: 1 };
        }
        let combined = key.combined();
        let observed = {
            let mut seen = self.seen.lock().unwrap();
            if seen.len() > 65_536 && !seen.contains_key(&combined) {
                seen.clear();
            }
            let count = seen.entry(combined).or_insert(0);
            *count = (*count + 1).min(min_uses);
            *count
        };
        if observed >= min_uses {
            Decision::Ready { observed }
        } else {
            note_admission_deferred(host_id);
            Decision::Defer { observed }
        }
    }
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
    // Configurable admission (per-host min-uses; default always).
    session.cache.set_admission_policy(admission());
}

#[derive(Default)]
struct Counters {
    hits: AtomicU64,
    misses: AtomicU64,
    stores: AtomicU64,
    bypasses: AtomicU64,
    range_hits: AtomicU64,
    predictor_bypasses: AtomicU64,
    negative_hits: AtomicU64,
    variance_hits: AtomicU64,
    admission_deferred: AtomicU64,
    background_revalidations: AtomicU64,
    head_hits: AtomicU64,
    partial_hits: AtomicU64,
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
note!(note_negative_hit, negative_hits);
note!(note_variance_hit, variance_hits);
note!(note_admission_deferred, admission_deferred);
note!(note_background_revalidation, background_revalidations);
note!(note_head_hit, head_hits);
note!(note_partial_hit, partial_hits);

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
        "negative_hits": c.negative_hits.load(Ordering::Relaxed),
        "variance_hits": c.variance_hits.load(Ordering::Relaxed),
        "admission_deferred": c.admission_deferred.load(Ordering::Relaxed),
        "background_revalidations": c.background_revalidations.load(Ordering::Relaxed),
        "head_hits": c.head_hits.load(Ordering::Relaxed),
        "partial_hits": c.partial_hits.load(Ordering::Relaxed),
        "hit_ratio": if lookups > 0 { hits as f64 / lookups as f64 } else { 0.0 },
    })
}

/// Per-host counters + entry count for the panel/monitoring.
pub fn host_stats(host_id: i64) -> serde_json::Value {
    let mut value = counters_json(&host_counters(host_id));
    value["entries"] = serde_json::json!(host_entries(host_id));
    value["bytes"] = serde_json::json!(eviction().host_bytes(host_id));
    value
}

/// Registry of admitted keys (primary key string -> every
/// variant's (host id, compact key) plus the entry's cache
/// tags) so the panel can purge all / per-host / per-URL
/// (a URL purge removes all its variants) / by path pattern /
/// by tag, and report per-host entry counts. The response
/// bodies and meta live in Pingora's storage, never here.
/// With file storage the registry (tags included) is rebuilt
/// from disk at startup (see file_storage).
#[derive(Default)]
struct RegEntry {
    variants: Vec<(i64, CompactCacheKey)>,
    tags: std::collections::HashSet<String>,
}

fn registry() -> &'static Mutex<HashMap<String, RegEntry>> {
    static REG: OnceLock<Mutex<HashMap<String, RegEntry>>> = OnceLock::new();
    REG.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Tags the miss handler must persist into the file entry.
/// `register` runs in response_cache_filter, before Pingora
/// asks storage for the miss handler, so the tags are parked
/// here keyed by the combined hash and consumed there.
fn pending_tags() -> &'static Mutex<HashMap<String, Vec<String>>> {
    static P: OnceLock<Mutex<HashMap<String, Vec<String>>>> = OnceLock::new();
    P.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Parse `Cache-Tag` / `Surrogate-Key` header values into
/// tags: comma- or whitespace-separated, trimmed, capped at
/// 32 tags of 128 chars. Case is preserved (tags are
/// case-sensitive in every CDN that defines them).
pub fn parse_cache_tags(values: &[&str]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for value in values {
        for tag in value.split(|c: char| c == ',' || c.is_whitespace()) {
            let tag = tag.trim();
            if tag.is_empty() || tag.len() > 128 {
                continue;
            }
            if !out.iter().any(|t| t == tag) {
                out.push(tag.to_string());
            }
            if out.len() >= 32 {
                return out;
            }
        }
    }
    out
}

pub fn register(key: &str, host_id: i64, variance: Option<HashBinary>, tags: &[String]) {
    let mut cache_key = CacheKey::new(key.to_string(), host_id.to_string());
    if let Some(variance) = variance {
        cache_key.set_variance_key(variance);
    }
    let compact = cache_key.to_compact();
    if !tags.is_empty() {
        pending_tags()
            .lock()
            .unwrap()
            .insert(compact.combined().to_string(), tags.to_vec());
    }
    let mut reg = registry().lock().unwrap();
    let entry = reg.entry(key.to_string()).or_default();
    if !entry
        .variants
        .iter()
        .any(|(_, existing)| existing.combined() == compact.combined())
    {
        entry.variants.push((host_id, compact));
    }
    entry.tags.extend(tags.iter().cloned());
}

pub fn host_entries(host_id: i64) -> usize {
    // Touch storage so a file-backed cache has scanned (and
    // rebuilt the registry) before the first traffic arrives.
    let _ = storage();
    registry()
        .lock()
        .unwrap()
        .values()
        .flat_map(|e| e.variants.iter())
        .filter(|(id, _)| *id == host_id)
        .count()
}

/// Glob match for purge patterns: `*` matches any run of
/// characters (including `/`), `?` one character. Iterative
/// two-pointer matcher, no regex dependency.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut mark) = (usize::MAX, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = pi;
            mark = ti;
            pi += 1;
        } else if star != usize::MAX {
            pi = star + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// The path+query part of a primary key `h{id}:{domain}{path}`.
fn key_path(key: &str) -> &str {
    match key.find('/') {
        Some(i) => &key[i..],
        None => "/",
    }
}

async fn purge_targets(targets: Vec<CompactCacheKey>) -> usize {
    let mut removed = 0;
    for compact in &targets {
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

/// Purge registered entries: all, one host's, or one exact
/// primary key (all variants). Returns how many entries
/// storage actually removed.
pub async fn purge(host_id: Option<i64>, exact_key: Option<&str>) -> usize {
    let _ = storage(); // ensure the file scan ran (registry rebuilt)
    let targets: Vec<CompactCacheKey> = {
        let mut reg = registry().lock().unwrap();
        let mut targets = Vec::new();
        reg.retain(|key, entry| {
            entry.variants.retain(|(id, compact)| {
                let targeted = match (host_id, exact_key) {
                    (_, Some(exact)) => key.as_str() == exact,
                    (Some(id_filter), None) => *id == id_filter,
                    (None, None) => true,
                };
                if targeted {
                    targets.push(compact.clone());
                }
                !targeted
            });
            !entry.variants.is_empty()
        });
        targets
    };
    purge_targets(targets).await
}

/// Purge every entry whose path+query matches a glob pattern
/// (`/assets/*`, `*.css`, `/api/v?/items*`), optionally only
/// one host's. All variants of a matched URL go.
pub async fn purge_pattern(host_id: Option<i64>, pattern: &str) -> usize {
    let _ = storage();
    let targets: Vec<CompactCacheKey> = {
        let mut reg = registry().lock().unwrap();
        let mut targets = Vec::new();
        reg.retain(|key, entry| {
            if !glob_match(pattern, key_path(key)) {
                return true;
            }
            entry.variants.retain(|(id, compact)| {
                let targeted = host_id.is_none_or(|f| *id == f);
                if targeted {
                    targets.push(compact.clone());
                }
                !targeted
            });
            !entry.variants.is_empty()
        });
        targets
    };
    purge_targets(targets).await
}

/// Purge every entry carrying a cache tag (from the origin's
/// `Cache-Tag` / `Surrogate-Key` response headers),
/// optionally only one host's.
pub async fn purge_tag(host_id: Option<i64>, tag: &str) -> usize {
    let _ = storage();
    let targets: Vec<CompactCacheKey> = {
        let mut reg = registry().lock().unwrap();
        let mut targets = Vec::new();
        reg.retain(|_key, entry| {
            if !entry.tags.contains(tag) {
                return true;
            }
            entry.variants.retain(|(id, compact)| {
                let targeted = host_id.is_none_or(|f| *id == f);
                if targeted {
                    targets.push(compact.clone());
                }
                !targeted
            });
            !entry.variants.is_empty()
        });
        targets
    };
    purge_targets(targets).await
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
    value["eviction"] = serde_json::json!("lru_sharded");
    value["eviction_shards"] = serde_json::json!(eviction().shards());
    value["admission"] = serde_json::json!("configurable");
    // CacheMeta::serialize/deserialize (used by the file
    // storage for every entry) encodes response headers with
    // pingora-header-serde (zstd dictionary) inside
    // pingora-cache's meta module.
    value["header_serde"] = serde_json::json!(true);
    value["partial_hit"] = serde_json::json!(true);
    value["registered_tags"] = serde_json::json!(
        registry()
            .lock()
            .unwrap()
            .values()
            .map(|e| e.tags.len())
            .sum::<usize>()
    );
    value["enabled"] = serde_json::json!(enabled());
    value["entries"] = serde_json::json!(eviction().total_items());
    value["bytes"] = serde_json::json!(eviction().total_size());
    value["max_bytes"] = serde_json::json!(max_bytes());
    value["max_entry_bytes"] = serde_json::json!(MAX_ENTRY_BYTES);
    value["evictions"] = serde_json::json!(eviction().evicted_items());
    value["evicted_bytes"] = serde_json::json!(eviction().evicted_size());
    value["per_host_evictions"] = serde_json::json!(eviction().per_host_evictions());
    value["registered_keys"] = serde_json::json!(registry().lock().unwrap().len());
    value
}

pub fn make_key(host_id: i64, domain: &str, path_and_query: &str) -> String {
    format!("h{host_id}:{domain}{path_and_query}")
}

/// Remove the configured query parameters from a path+query for
/// the cache key only (the upstream request is untouched).
/// `strip_list` is comma-separated names; a trailing `*` makes
/// the entry a prefix wildcard (`utm_*`). Matching is
/// case-insensitive on the parameter name. Empty list = the
/// input unchanged.
pub fn strip_query_params(path_and_query: &str, strip_list: &str) -> String {
    let patterns: Vec<String> = strip_list
        .split(',')
        .map(|p| p.trim().to_ascii_lowercase())
        .filter(|p| !p.is_empty())
        .collect();
    if patterns.is_empty() {
        return path_and_query.to_string();
    }
    let Some((path, query)) = path_and_query.split_once('?') else {
        return path_and_query.to_string();
    };
    let kept: Vec<&str> = query
        .split('&')
        .filter(|pair| {
            if pair.is_empty() {
                return false;
            }
            let name = pair.split('=').next().unwrap_or("").to_ascii_lowercase();
            !patterns.iter().any(|pattern| match pattern.strip_suffix('*') {
                Some(prefix) => name.starts_with(prefix),
                None => name == *pattern,
            })
        })
        .collect();
    if kept.is_empty() {
        path.to_string()
    } else {
        format!("{path}?{}", kept.join("&"))
    }
}

/// The `Vary` header names that select a variant, lowercased.
/// `None` = the response must not be stored (Vary: *, Vary on
/// Cookie/Authorization — credential axes never enter a shared
/// cache — more than 8 axes, or a malformed name).
/// Accept-Encoding is dropped: bodies are stored identity and
/// compression is applied per hit, so it is not a variant axis.
pub fn vary_names(vary: Option<&str>) -> Option<Vec<String>> {
    let mut names: Vec<String> = Vec::new();
    if let Some(vary) = vary {
        for part in vary.split(',') {
            let name = part.trim().to_ascii_lowercase();
            if name.is_empty() {
                continue;
            }
            if name == "*"
                || name == "cookie"
                || name == "authorization"
                || !name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c))
            {
                return None;
            }
            if name != "accept-encoding" && !names.contains(&name) {
                names.push(name);
            }
        }
    }
    if names.len() > 8 {
        return None;
    }
    Some(names)
}

/// Variance hash for one request under a stored `Vary`:
/// Pingora's `VarianceBuilder` over each named request header
/// value (absent = empty). `None` when the response has no
/// variance axes. The same function runs at store time
/// (response_cache_filter, from the response Vary) and at
/// lookup time (cache_vary_filter, from the stored meta Vary),
/// so both sides always agree.
pub fn variance_hash(
    vary: Option<&str>,
    header_value: impl Fn(&str) -> Option<String>,
) -> Option<HashBinary> {
    let names = vary_names(vary)?;
    if names.is_empty() {
        return None;
    }
    let mut builder = VarianceBuilder::new();
    for name in names {
        let value = header_value(&name).unwrap_or_default();
        builder.add_owned_name_value(name, value.trim().as_bytes().to_vec());
    }
    builder.finalize()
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

/// Statuses cached as negative answers when the per-host
/// negative-caching toggle is on (RFC 9111 §3 heuristically
/// cacheable negative statuses).
pub const NEGATIVE_STATUSES: &[u16] = &[404, 410, 405, 414, 501];

pub fn is_negative_status(status: u16) -> bool {
    NEGATIVE_STATUSES.contains(&status)
}

/// Parse an HTTP-date (IMF-fixdate, RFC 850, or asctime) to
/// epoch seconds. The weekday name is ignored, as recipients
/// are allowed to do; anything malformed returns None.
pub fn parse_http_date(value: &str) -> Option<i64> {
    fn month(name: &str) -> Option<i64> {
        Some(match name {
            "Jan" => 1, "Feb" => 2, "Mar" => 3, "Apr" => 4,
            "May" => 5, "Jun" => 6, "Jul" => 7, "Aug" => 8,
            "Sep" => 9, "Oct" => 10, "Nov" => 11, "Dec" => 12,
            _ => return None,
        })
    }
    fn epoch(year: i64, month: i64, day: i64, h: i64, m: i64, sec: i64) -> Option<i64> {
        if !(1..=31).contains(&day) || h > 23 || m > 59 || sec > 60 {
            return None;
        }
        // Days from civil (Howard Hinnant's algorithm).
        let y = if month <= 2 { year - 1 } else { year };
        let era = if y >= 0 { y } else { y - 399 } / 400;
        let yoe = y - era * 400;
        let mp = (month + 9) % 12;
        let doy = (153 * mp + 2) / 5 + day - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        let days = era * 146_097 + doe - 719_468;
        Some(days * 86_400 + h * 3600 + m * 60 + sec)
    }
    fn time(value: &str) -> Option<(i64, i64, i64)> {
        let mut parts = value.split(':');
        let h: i64 = parts.next()?.parse().ok()?;
        let m: i64 = parts.next()?.parse().ok()?;
        let sec: i64 = parts.next()?.parse().ok()?;
        if parts.next().is_some() {
            return None;
        }
        Some((h, m, sec))
    }
    let value = value.trim();
    // IMF-fixdate: Sun, 06 Nov 1994 08:49:37 GMT
    // RFC 850:     Sunday, 06-Nov-94 08:49:37 GMT
    if let Some((_, rest)) = value.split_once(", ") {
        let fields: Vec<&str> = rest.split_whitespace().collect();
        if fields.len() == 5 {
            let day: i64 = fields[0].parse().ok()?;
            let mon = month(fields[1])?;
            let year: i64 = fields[2].parse().ok()?;
            let (h, m, sec) = time(fields[3])?;
            return epoch(year, mon, day, h, m, sec);
        }
        if fields.len() == 3 {
            let mut dmy = fields[0].split('-');
            let day: i64 = dmy.next()?.parse().ok()?;
            let mon = month(dmy.next()?)?;
            let yy: i64 = dmy.next()?.parse().ok()?;
            let year = if yy >= 70 { 1900 + yy } else { 2000 + yy };
            let (h, m, sec) = time(fields[1])?;
            return epoch(year, mon, day, h, m, sec);
        }
        return None;
    }
    // asctime: Sun Nov  6 08:49:37 1994
    let fields: Vec<&str> = value.split_whitespace().collect();
    if fields.len() == 5 {
        let mon = month(fields[1])?;
        let day: i64 = fields[2].parse().ok()?;
        let (h, m, sec) = time(fields[3])?;
        let year: i64 = fields[4].parse().ok()?;
        return epoch(year, mon, day, h, m, sec);
    }
    None
}

/// Response-side decision: returns the TTL to store under, or
/// None when the response must not be stored. `host_ttl_secs`
/// caps explicit freshness and is the TTL for static assets
/// without explicit headers. Freshness order (RFC 9111):
/// s-maxage, max-age, then `Expires` against `Date` (or now);
/// an unparseable or past `Expires` with no max-age means
/// already stale, never stored. Negative statuses store only
/// with `negative_enabled`, capped by `negative_ttl_secs`
/// (their no-explicit-freshness TTL too). A `Vary` naming
/// request headers is stored as variance (see vary_names);
/// only `*`/Cookie/Authorization/malformed Vary rejects.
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
    expires: Option<&str>,
    date: Option<&str>,
    negative_enabled: bool,
    negative_ttl_secs: u32,
) -> Option<Duration> {
    if !method.eq_ignore_ascii_case("GET") {
        return None; // HEAD has no body to store
    }
    let negative = is_negative_status(status);
    if !matches!(status, 200 | 203) && !(negative && negative_enabled) {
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
    vary_names(vary)?;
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
    let cap = if negative {
        u64::from(negative_ttl_secs.max(1))
    } else {
        u64::from(host_ttl_secs.max(1))
    };
    let ttl = match explicit {
        Some(0) => return None,
        Some(secs) => secs.min(cap),
        None => match expires {
            // Expires without max-age: freshness lifetime is
            // Expires minus Date (now when Date is absent or
            // unparseable). Invalid/past Expires = stale.
            Some(expires) => {
                let expires_at = parse_http_date(expires)?;
                let base = date
                    .and_then(parse_http_date)
                    .unwrap_or_else(|| {
                        SystemTime::now()
                            .duration_since(SystemTime::UNIX_EPOCH)
                            .map(|d| d.as_secs() as i64)
                            .unwrap_or(0)
                    });
                let lifetime = expires_at - base;
                if lifetime <= 0 {
                    return None;
                }
                (lifetime as u64).min(cap)
            }
            None if negative => cap,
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
        },
    };
    let ttl = ttl.saturating_sub(age_header.unwrap_or(0));
    if ttl == 0 {
        return None;
    }
    Some(Duration::from_secs(ttl))
}

/* ---------- file-backed storage (PPM_HTTP_CACHE_DIR) ---------- */

/// On-disk entry: magic + length-prefixed sections (primary
/// key, user tag = host id, variance hex — v2+, empty for
/// the primary variant — cache tags, comma-joined — v3 only —
/// CacheMeta internal, CacheMeta header) + body. One file
/// per entry (per variant), named by the key's combined
/// hash. v1 (no variance) and v2 (no tags) files still
/// decode. The CacheMeta header section is pingora-cache's
/// own serialization, which encodes headers with
/// pingora-header-serde. Bodies are capped at
/// MAX_ENTRY_BYTES, so a hit reads the file whole and seeks in
/// memory — the same shape as MemCache's CompleteHit.
const FILE_MAGIC: &[u8] = b"PPMCACHE3\n";
const FILE_MAGIC_V2: &[u8] = b"PPMCACHE2\n";
const FILE_MAGIC_V1: &[u8] = b"PPMCACHE1\n";
const MAX_SECTION_BYTES: usize = 1024 * 1024;

struct FileEntry {
    primary: String,
    user_tag: String,
    /// Variance hash hex; empty = primary variant.
    variance: String,
    /// Cache tags (Cache-Tag / Surrogate-Key), v3+ only.
    tags: Vec<String>,
    internal: Vec<u8>,
    header: Vec<u8>,
    body: Vec<u8>,
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn encode_entry(entry: &FileEntry) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        FILE_MAGIC.len() + 24 + entry.primary.len() + entry.user_tag.len() + entry.variance.len()
            + entry.tags.join(",").len() + entry.internal.len() + entry.header.len()
            + entry.body.len(),
    );
    out.extend_from_slice(FILE_MAGIC);
    let tags_joined = entry.tags.join(",");
    for section in [
        entry.primary.as_bytes(),
        entry.user_tag.as_bytes(),
        entry.variance.as_bytes(),
        tags_joined.as_bytes(),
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
    let (mut rest, section_count) = match bytes.strip_prefix(FILE_MAGIC) {
        Some(rest) => (rest, 6),
        None => match bytes.strip_prefix(FILE_MAGIC_V2) {
            Some(rest) => (rest, 5),
            None => (bytes.strip_prefix(FILE_MAGIC_V1)?, 4),
        },
    };
    let mut sections: Vec<&[u8]> = Vec::with_capacity(section_count);
    for _ in 0..section_count {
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
    let (variance, tags, internal, header) = match section_count {
        6 => (
            String::from_utf8(sections[2].to_vec()).ok()?,
            parse_cache_tags(&[std::str::from_utf8(sections[3]).ok()?]),
            sections[4].to_vec(),
            sections[5].to_vec(),
        ),
        5 => (
            String::from_utf8(sections[2].to_vec()).ok()?,
            Vec::new(),
            sections[3].to_vec(),
            sections[4].to_vec(),
        ),
        _ => (String::new(), Vec::new(), sections[2].to_vec(), sections[3].to_vec()),
    };
    Some(FileEntry {
        primary: String::from_utf8(sections[0].to_vec()).ok()?,
        user_tag: String::from_utf8(sections[1].to_vec()).ok()?,
        variance,
        tags,
        internal,
        header,
        body: rest.to_vec(),
    })
}

/// One surviving entry found by the startup scan.
struct ScannedEntry {
    primary: String,
    tags: Vec<String>,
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
            if name.starts_with(".tmp-") || name.ends_with(".partial") {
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
                let mut key = CacheKey::new(entry.primary.clone(), entry.user_tag.clone());
                if !entry.variance.is_empty() {
                    key.set_variance_key(str2hex(&entry.variance)?);
                }
                if key.combined() != combined {
                    return None;
                }
                let host_id: i64 = entry.user_tag.parse().ok()?;
                let meta = CacheMeta::deserialize(&entry.internal, &entry.header).ok()?;
                Some(ScannedEntry {
                    primary: entry.primary,
                    tags: entry.tags,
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

/* ---------- streaming partial write (partial hit) ---------- */

/// Mirrors MemCache's partial-write contract for the file
/// storage: the miss handler publishes the body as it fills,
/// `lookup` prefers an in-progress fill over the stored file
/// (otherwise a fresh asset stays invisible behind the expired
/// one until the fill completes), and
/// `lookup_streaming_write` returns the reader for the exact
/// fill the writer is producing. The body buffer is bounded
/// by MAX_ENTRY_BYTES, same as the stored entry.
#[derive(Clone, Copy, PartialEq)]
enum PartialState {
    Partial(usize),
    Complete(usize),
    Failed,
}

struct PartialEntry {
    internal: Vec<u8>,
    header: Vec<u8>,
    body: Arc<RwLock<Vec<u8>>>,
    state: Arc<tokio::sync::watch::Sender<PartialState>>,
}

fn partial_writes() -> &'static RwLock<HashMap<String, HashMap<u64, Arc<PartialEntry>>>> {
    static P: OnceLock<RwLock<HashMap<String, HashMap<u64, Arc<PartialEntry>>>>> = OnceLock::new();
    P.get_or_init(|| RwLock::new(HashMap::new()))
}

struct FilePartialHit {
    body: Arc<RwLock<Vec<u8>>>,
    state: tokio::sync::watch::Receiver<PartialState>,
    bytes_read: usize,
}

impl FilePartialHit {
    async fn read(&mut self) -> Option<Bytes> {
        loop {
            let end = match *self.state.borrow() {
                PartialState::Partial(n) | PartialState::Complete(n) => n,
                PartialState::Failed => return None,
            };
            if end > self.bytes_read {
                let chunk =
                    Bytes::copy_from_slice(&self.body.read().unwrap()[self.bytes_read..end]);
                self.bytes_read = end;
                return Some(chunk);
            }
            if matches!(*self.state.borrow(), PartialState::Complete(_)) {
                return None;
            }
            if self.state.changed().await.is_err() {
                return None; // writer dropped: fill aborted
            }
        }
    }
}

#[async_trait]
impl HandleHit for FilePartialHit {
    async fn read_body(&mut self) -> pingora::Result<Option<Bytes>> {
        Ok(self.read().await)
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
        false // same as MemCache partial reads
    }
    fn seek(&mut self, _start: usize, _end: Option<usize>) -> pingora::Result<()> {
        pingora::Error::e_explain(
            pingora::ErrorType::InternalError,
            "seek not supported for partial cache",
        )
    }
    fn should_count_access(&self) -> bool {
        false
    }
    fn get_eviction_weight(&self) -> usize {
        0
    }
    fn as_any(&self) -> &(dyn Any + Send + Sync) {
        self
    }
    fn as_any_mut(&mut self) -> &mut (dyn Any + Send + Sync) {
        self
    }
}

fn hit_from_partial(entry: &PartialEntry) -> pingora::Result<Option<(CacheMeta, HitHandler)>> {
    let meta = CacheMeta::deserialize(&entry.internal, &entry.header)?;
    let hit = FilePartialHit {
        body: entry.body.clone(),
        state: entry.state.subscribe(),
        bytes_read: 0,
    };
    Ok(Some((meta, Box::new(hit))))
}

struct FileMiss {
    dir: PathBuf,
    combined: String,
    primary: String,
    user_tag: String,
    variance: String,
    tags: Vec<String>,
    internal: Vec<u8>,
    header: Vec<u8>,
    partial: Arc<PartialEntry>,
    write_id: u64,
    write_tag: [u8; 8],
    overflow: bool,
}

impl Drop for FileMiss {
    fn drop(&mut self) {
        if let Ok(mut map) = partial_writes().write() {
            if let Some(writers) = map.get_mut(&self.combined) {
                writers.remove(&self.write_id);
                if writers.is_empty() {
                    map.remove(&self.combined);
                }
            }
        }
    }
}

#[async_trait]
impl HandleMiss for FileMiss {
    async fn write_body(&mut self, data: Bytes, eof: bool) -> pingora::Result<()> {
        if self.overflow {
            return Ok(());
        }
        let written = {
            let mut body = self.partial.body.write().unwrap();
            if body.len() + data.len() > MAX_ENTRY_BYTES {
                // Over the per-entry cap: keep the downstream
                // stream intact, store nothing. Partial readers
                // already served get a truncated body — the
                // same failure shape as an aborted fill.
                self.overflow = true;
                body.clear();
                body.shrink_to_fit();
                self.partial.state.send_replace(PartialState::Failed);
                return Ok(());
            }
            body.extend_from_slice(&data);
            body.len()
        };
        self.partial.state.send_replace(if eof {
            PartialState::Complete(written)
        } else {
            PartialState::Partial(written)
        });
        Ok(())
    }

    async fn finish(self: Box<Self>) -> pingora::Result<MissFinishType> {
        if self.overflow {
            return Ok(MissFinishType::Created(0));
        }
        let body = self.partial.body.read().unwrap().clone();
        let size = body.len();
        // Readers waiting on the fill finish even if the last
        // write_body did not carry eof.
        self.partial.state.send_replace(PartialState::Complete(size));
        let entry = FileEntry {
            primary: self.primary.clone(),
            user_tag: self.user_tag.clone(),
            variance: self.variance.clone(),
            tags: self.tags.clone(),
            internal: self.internal.clone(),
            header: self.header.clone(),
            body,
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

    fn streaming_write_tag(&self) -> Option<&[u8]> {
        Some(&self.write_tag)
    }
}

#[async_trait]
impl Storage for FileCache {
    async fn lookup(
        &'static self,
        key: &CacheKey,
        _trace: &SpanHandle,
    ) -> pingora::Result<Option<(CacheMeta, HitHandler)>> {
        // Prefer an in-progress fill (partial hit) over the
        // stored file, mirroring MemCache.
        {
            let map = partial_writes().read().unwrap();
            if let Some(entry) = map
                .get(&key.combined())
                .and_then(|writers| writers.values().next())
            {
                if let Ok(host_id) = key.user_tag.parse::<i64>() {
                    note_partial_hit(host_id);
                }
                return hit_from_partial(entry);
            }
        }
        let Some(entry) = self.read_entry(&key.combined()) else {
            return Ok(None);
        };
        let want_variance = key
            .get_variance_key()
            .map(|v| hex_encode(v))
            .unwrap_or_default();
        if entry.primary != key.primary_key_str().unwrap_or_default()
            || entry.user_tag != key.user_tag
            || entry.variance != want_variance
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

    async fn lookup_streaming_write(
        &'static self,
        key: &CacheKey,
        streaming_write_tag: Option<&[u8]>,
        _trace: &SpanHandle,
    ) -> pingora::Result<Option<(CacheMeta, HitHandler)>> {
        let write_id = streaming_write_tag
            .and_then(|tag| tag.try_into().ok())
            .map(u64::from_le_bytes)
            .unwrap_or(0);
        let map = partial_writes().read().unwrap();
        match map
            .get(&key.combined())
            .and_then(|writers| writers.get(&write_id))
        {
            Some(entry) => hit_from_partial(entry),
            None => Ok(None),
        }
    }

    async fn get_miss_handler(
        &'static self,
        key: &CacheKey,
        meta: &CacheMeta,
        _trace: &SpanHandle,
    ) -> pingora::Result<MissHandler> {
        let (internal, header) = meta.serialize()?;
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let write_id = SEQ.fetch_add(1, Ordering::Relaxed);
        let partial = Arc::new(PartialEntry {
            internal: internal.clone(),
            header: header.clone(),
            body: Arc::new(RwLock::new(Vec::new())),
            state: Arc::new(tokio::sync::watch::channel(PartialState::Partial(0)).0),
        });
        partial_writes()
            .write()
            .unwrap()
            .entry(key.combined())
            .or_default()
            .insert(write_id, partial.clone());
        let tags = pending_tags()
            .lock()
            .unwrap()
            .remove(&key.combined())
            .unwrap_or_default();
        Ok(Box::new(FileMiss {
            dir: self.dir.clone(),
            combined: key.combined(),
            primary: key.primary_key_str().unwrap_or_default().to_string(),
            user_tag: key.user_tag.clone(),
            variance: key
                .get_variance_key()
                .map(|v| hex_encode(v))
                .unwrap_or_default(),
            tags,
            internal,
            header,
            partial,
            write_id,
            write_tag: write_id.to_le_bytes(),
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
        let partial_removed = partial_writes()
            .write()
            .unwrap()
            .remove(&target.key().combined())
            .is_some();
        match std::fs::remove_file(self.path_for(&target.key().combined())) {
            Ok(()) => Ok(PurgeOutcome::Purged(None)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if partial_removed {
                    Ok(PurgeOutcome::Purged(None))
                } else {
                    Ok(PurgeOutcome::NotFound)
                }
            }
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

    fn support_streaming_partial_write(&self) -> bool {
        true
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
            None,
            None,
            false,
            60,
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
                None,
                None,
                false,
                60,
            )
        };
        assert!(base(Some("Accept-Encoding"), None, false, 200).is_some());
        assert_eq!(base(Some("*"), None, false, 200), None);
        // Real variance: a named request header is stored as a
        // variant axis, not rejected (phase 5 part 3).
        assert!(base(Some("Accept-Language"), None, false, 200).is_some());
        assert!(base(Some("Accept-Encoding, X-Device"), None, false, 200).is_some());
        // Credential axes never enter a shared cache.
        assert_eq!(base(Some("Cookie"), None, false, 200), None);
        assert_eq!(base(Some("Authorization"), None, false, 200), None);
        assert_eq!(base(None, Some("gzip"), false, 200), None);
        assert_eq!(base(None, None, true, 200), None);
        assert_eq!(base(None, None, false, 404), None);
        assert_eq!(base(None, None, false, 206), None);
    }

    #[test]
    fn expires_and_negative_caching() {
        let call = |status, cc, expires, date, negative| {
            response_ttl(
                "GET",
                status,
                "/page",
                Some("text/html"),
                cc,
                None,
                None,
                false,
                false,
                Some(10),
                None,
                300,
                expires,
                date,
                negative,
                45,
            )
        };
        // Expires 120s after Date, no max-age: stored, capped
        // by the host TTL (300) so 120 stands.
        assert_eq!(
            call(
                200,
                None,
                Some("Sun, 06 Nov 1994 08:51:37 GMT"),
                Some("Sun, 06 Nov 1994 08:49:37 GMT"),
                false
            ),
            Some(Duration::from_secs(120))
        );
        // max-age wins over Expires.
        assert_eq!(
            call(
                200,
                Some("max-age=30"),
                Some("Sun, 06 Nov 1994 08:51:37 GMT"),
                Some("Sun, 06 Nov 1994 08:49:37 GMT"),
                false
            ),
            Some(Duration::from_secs(30))
        );
        // Past or invalid Expires without max-age: never stored,
        // even for a static path.
        assert_eq!(
            call(
                200,
                None,
                Some("Sun, 06 Nov 1994 08:49:37 GMT"),
                Some("Sun, 06 Nov 1994 08:49:37 GMT"),
                false
            ),
            None
        );
        assert_eq!(call(200, None, Some("0"), None, false), None);
        // Negative: off by default, on with the separate TTL.
        assert_eq!(call(404, None, None, None, false), None);
        assert_eq!(
            call(404, None, None, None, true),
            Some(Duration::from_secs(45))
        );
        assert_eq!(
            call(410, Some("max-age=9999"), None, None, true),
            Some(Duration::from_secs(45))
        );
        assert_eq!(call(500, None, None, None, true), None);
        assert_eq!(call(404, Some("no-store"), None, None, true), None);
        // HTTP-date formats agree.
        let imf = parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT").unwrap();
        assert_eq!(imf, 784_111_777);
        assert_eq!(
            parse_http_date("Sunday, 06-Nov-94 08:49:37 GMT"),
            Some(imf)
        );
        assert_eq!(parse_http_date("Sun Nov  6 08:49:37 1994"), Some(imf));
        assert_eq!(parse_http_date("tomorrow"), None);
    }

    #[test]
    fn strip_query_and_variance() {
        assert_eq!(
            strip_query_params("/a.css?utm_source=x&v=2&utm_medium=y", "utm_*"),
            "/a.css?v=2"
        );
        assert_eq!(
            strip_query_params("/a.css?fbclid=1&gclid=2", "fbclid, gclid"),
            "/a.css"
        );
        assert_eq!(strip_query_params("/a.css?v=2", ""), "/a.css?v=2");
        assert_eq!(strip_query_params("/a.css", "utm_*"), "/a.css");
        // Two Accept-Language values = two variants; the same
        // value (trimmed) = the same variant; no Vary = none.
        let en = variance_hash(Some("Accept-Language"), |_| Some("en".into()));
        let fa = variance_hash(Some("Accept-Language"), |_| Some("fa".into()));
        let en2 = variance_hash(Some("accept-language"), |_| Some(" en ".into()));
        assert!(en.is_some() && fa.is_some());
        assert_ne!(en, fa);
        assert_eq!(en, en2);
        assert_eq!(variance_hash(Some("Accept-Encoding"), |_| Some("gzip".into())), None);
        assert_eq!(variance_hash(None, |_| None), None);
        assert_eq!(variance_hash(Some("*"), |_| None), None);
        assert_eq!(vary_names(Some("Cookie")), None);
    }

    #[test]
    fn admission_min_uses() {
        set_host_policy(9873, 0, 0, "min_uses_2");
        let key = CacheKey::new("h9873:example.test/a.css".to_string(), "9873".to_string());
        assert!(admission().observe(&key).is_deferred());
        assert!(!admission().observe(&key).is_deferred());
        assert!(!admission().observe(&key).is_deferred());
        // Default host: always admit.
        let other = CacheKey::new("h9874:example.test/a.css".to_string(), "9874".to_string());
        assert!(!admission().observe(&other).is_deferred());
        set_host_policy(9873, 0, 0, "always");
    }

    #[test]
    fn per_host_cap_eviction() {
        // Host 9875 capped at 2 entries; host 9876 uncapped.
        set_host_policy(9875, 0, 2, "always");
        let ev = Eviction::new(1024 * 1024);
        let until = SystemTime::now() + Duration::from_secs(60);
        let admit = |host: i64, name: &str| {
            ev.admit(
                CacheEntryKey::key_only(
                    CacheKey::new(format!("h{host}:example.test/{name}"), host.to_string())
                        .to_compact(),
                ),
                100,
                until,
            )
        };
        assert!(admit(9875, "a.css").is_empty());
        assert!(admit(9876, "x.css").is_empty());
        assert!(admit(9875, "b.css").is_empty());
        // Third entry for the capped host evicts its own oldest,
        // never the other host's entry.
        let victims = admit(9875, "c.css");
        assert_eq!(victims.len(), 1);
        assert_eq!(ev.host_bytes(9875), 200);
        assert_eq!(ev.host_bytes(9876), 100);
        assert_eq!(ev.per_host_evictions(), 1);
        assert_eq!(ev.total_items(), 3);
        set_host_policy(9875, 0, 0, "always");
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
        register("h4242:example.test/a.css", 4242, None, &["t1".to_string()]);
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
            variance: String::new(),
            tags: vec!["alpha".into(), "beta".into()],
            internal: vec![1, 2],
            header: vec![3],
            body: b"abc".to_vec(),
        };
        let decoded = decode_entry(&encode_entry(&entry)).unwrap();
        assert_eq!(decoded.primary, "h1:x/y");
        assert_eq!(decoded.tags, vec!["alpha".to_string(), "beta".to_string()]);
        assert_eq!(decoded.body, b"abc");
    }
    #[test]
    fn glob_and_tag_parsing() {
        assert!(glob_match("/assets/*", "/assets/app.css"));
        assert!(glob_match("*.css", "/a/b.css"));
        assert!(glob_match("/api/v?/items*", "/api/v2/items?page=1"));
        assert!(!glob_match("/assets/*", "/img/app.css"));
        assert!(!glob_match("*.css", "/a/b.js"));
        assert!(glob_match("*", "/anything?x=1"));
        assert_eq!(
            parse_cache_tags(&["a, b  c", "b,d"]),
            vec!["a", "b", "c", "d"]
        );
        assert!(parse_cache_tags(&[""]).is_empty());
    }

    #[tokio::test]
    async fn purge_pattern_and_tag_registry() {
        register("h4243:example.test/assets/a.css", 4243, None, &["grp".into()]);
        register("h4243:example.test/assets/b.js", 4243, None, &[]);
        register("h4243:example.test/img/c.png", 4243, None, &["grp".into()]);
        assert_eq!(host_entries(4243), 3);
        // Pattern removes the two /assets/* registry entries
        // (storage holds nothing, so 0 actually removed).
        assert_eq!(purge_pattern(Some(4243), "/assets/*").await, 0);
        assert_eq!(host_entries(4243), 1);
        assert_eq!(purge_tag(Some(4243), "grp").await, 0);
        assert_eq!(host_entries(4243), 0);
    }
}
