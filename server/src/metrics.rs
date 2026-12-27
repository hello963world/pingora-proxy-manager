//! Prometheus metrics (phase 4): hand-rendered text exposition
//! format served admin-gated at `GET /api/metrics`, plus the JSON
//! summary behind the Monitoring page card
//! (`GET /api/metrics/summary`).
//!
//! The exposition is rendered by hand instead of pulling in the
//! `prometheus` crate: the metric set is small and fixed, every
//! counter already exists as a relaxed atomic in httpcache.rs /
//! this module, and a registry crate would add a dependency (and a
//! second counting path) for string formatting. See README.
//!
//! Request counters are the one new counting path: the data
//! plane's logging phase records every completed request here by
//! host + status class. The host map is capped so a flood of
//! distinct Host headers cannot grow it without bound; overflow
//! folds into the `_other` label.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{OnceLock, RwLock};
use std::time::Instant;

/// Status classes in exposition order; index 4 is everything else
/// (1xx, 0 = client vanished, branded 52x origin errors land in
/// 5xx by their first digit).
const STATUS_CLASSES: [&str; 5] = ["2xx", "3xx", "4xx", "5xx", "other"];

fn status_class_index(status: u16) -> usize {
    match status {
        200..=299 => 0,
        300..=399 => 1,
        400..=499 => 2,
        500..=599 => 3,
        _ => 4,
    }
}

/// Hard cap on distinct host labels kept in memory.
const MAX_HOST_LABELS: usize = 512;
const OTHER_HOST: &str = "_other";

#[derive(Default)]
struct HostRequests {
    by_class: [AtomicU64; 5],
}

fn request_counters() -> &'static RwLock<HashMap<String, HostRequests>> {
    static MAP: OnceLock<RwLock<HashMap<String, HostRequests>>> = OnceLock::new();
    MAP.get_or_init(|| RwLock::new(HashMap::new()))
}

fn process_start() -> &'static Instant {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now)
}

/// Anchor the uptime clock at process start (called from main).
pub fn init() {
    let _ = process_start();
}

pub fn uptime_seconds() -> u64 {
    process_start().elapsed().as_secs()
}

/// Record one completed data-plane request. Called from the
/// logging phase for every session, proxied or early-rejected.
pub fn record_request(host: &str, status: u16) {
    let class = status_class_index(status);
    let map = request_counters();
    {
        let read = map.read().unwrap();
        if let Some(entry) = read.get(host) {
            entry.by_class[class].fetch_add(1, Ordering::Relaxed);
            return;
        }
        if read.len() >= MAX_HOST_LABELS {
            if let Some(other) = read.get(OTHER_HOST) {
                other.by_class[class].fetch_add(1, Ordering::Relaxed);
                return;
            }
        }
    }
    let mut write = map.write().unwrap();
    // Re-check under the write lock: another thread may have
    // inserted this host (or filled the map) meanwhile.
    if !write.contains_key(host) && write.len() >= MAX_HOST_LABELS {
        write
            .entry(OTHER_HOST.to_string())
            .or_default()
            .by_class[class]
            .fetch_add(1, Ordering::Relaxed);
        return;
    }
    write
        .entry(host.to_string())
        .or_default()
        .by_class[class]
        .fetch_add(1, Ordering::Relaxed);
}

// ---- Phase 5 part 6: latency histogram + upstream/LB/connection ----
pub const LATENCY_BUCKETS: [f64; 11] = [0.005,0.01,0.025,0.05,0.1,0.25,0.5,1.0,2.5,5.0,10.0];
static LATENCY_COUNTS: [AtomicU64; 12] = [const { AtomicU64::new(0) }; 12];
static LATENCY_SUM_MS: AtomicU64 = AtomicU64::new(0);
static UPSTREAM_REQUESTS: AtomicU64 = AtomicU64::new(0);
static UPSTREAM_ERRORS: AtomicU64 = AtomicU64::new(0);
static UPSTREAM_CONNECT_ERRORS: AtomicU64 = AtomicU64::new(0);
static LB_RETRIES: AtomicU64 = AtomicU64::new(0);
static LB_EJECTIONS: AtomicU64 = AtomicU64::new(0);
static INFLIGHT: AtomicU64 = AtomicU64::new(0);
static TLS_REQUESTS: AtomicU64 = AtomicU64::new(0);
static BYTES_IN: AtomicU64 = AtomicU64::new(0);
static BYTES_OUT: AtomicU64 = AtomicU64::new(0);
static WAF_BLOCKS: AtomicU64 = AtomicU64::new(0);
static GEO_BLOCKS: AtomicU64 = AtomicU64::new(0);
static CIRCUIT_REJECTIONS: AtomicU64 = AtomicU64::new(0);
static MIRROR_REQUESTS: AtomicU64 = AtomicU64::new(0);

pub fn record_latency(duration: std::time::Duration) {
    let secs = duration.as_secs_f64();
    let idx = LATENCY_BUCKETS.iter().position(|b| secs <= *b).unwrap_or(11);
    LATENCY_COUNTS[idx].fetch_add(1, Ordering::Relaxed);
    LATENCY_SUM_MS.fetch_add(duration.as_millis() as u64, Ordering::Relaxed);
}
pub fn record_upstream(error: bool) { UPSTREAM_REQUESTS.fetch_add(1, Ordering::Relaxed); if error { UPSTREAM_ERRORS.fetch_add(1, Ordering::Relaxed); } }
pub fn record_upstream_connect_error() { UPSTREAM_CONNECT_ERRORS.fetch_add(1, Ordering::Relaxed); }
pub fn record_lb_retry() { LB_RETRIES.fetch_add(1, Ordering::Relaxed); }
pub fn record_lb_ejection() { LB_EJECTIONS.fetch_add(1, Ordering::Relaxed); }
pub fn inflight_inc() { INFLIGHT.fetch_add(1, Ordering::Relaxed); }
pub fn inflight_dec() { let _ = INFLIGHT.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| v.checked_sub(1)); }
pub fn record_tls_request() { TLS_REQUESTS.fetch_add(1, Ordering::Relaxed); }
pub fn record_bytes(input: u64, output: u64) { BYTES_IN.fetch_add(input, Ordering::Relaxed); BYTES_OUT.fetch_add(output, Ordering::Relaxed); }
pub fn record_waf_block() { WAF_BLOCKS.fetch_add(1, Ordering::Relaxed); }
pub fn record_geo_block() { GEO_BLOCKS.fetch_add(1, Ordering::Relaxed); }
pub fn record_circuit_rejection() { CIRCUIT_REJECTIONS.fetch_add(1, Ordering::Relaxed); }
pub fn record_mirror() { MIRROR_REQUESTS.fetch_add(1, Ordering::Relaxed); }

/// Total recorded requests across all hosts/classes.
pub fn requests_total() -> u64 {
    request_counters()
        .read()
        .unwrap()
        .values()
        .flat_map(|h| h.by_class.iter())
        .map(|c| c.load(Ordering::Relaxed))
        .sum()
}

/// Prometheus label-value escaping (backslash, quote, newline).
fn escape_label(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            _ => out.push(c),
        }
    }
    out
}

/// Everything the exposition needs from the control plane,
/// gathered by the API handler so this module stays store-free.
pub struct MetricsInput {
    pub version: &'static str,
    /// (primary domain label, cache counters JSON) per proxy host,
    /// in stored order. Counters come from httpcache::host_stats.
    pub host_cache: Vec<(String, serde_json::Value)>,
    pub proxy_hosts: usize,
    pub proxy_hosts_enabled: usize,
    pub redirection_hosts: usize,
    pub dead_hosts: usize,
    pub certificates: usize,
}

fn counter(out: &mut String, name: &str, help: &str, value: u64) {
    out.push_str(&format!("# HELP {name} {help}\n# TYPE {name} counter\n{name} {value}\n"));
}

fn gauge(out: &mut String, name: &str, help: &str, value: u64) {
    out.push_str(&format!("# HELP {name} {help}\n# TYPE {name} gauge\n{name} {value}\n"));
}

fn json_u64(value: &serde_json::Value, key: &str) -> u64 {
    value.get(key).and_then(|v| v.as_u64()).unwrap_or(0)
}

/// Cache counter families: (metric name, help, stats JSON key).
const CACHE_COUNTERS: [(&str, &str, &str); 13] = [
    ("ppm_cache_hits_total", "HTTP cache hits.", "hits"),
    ("ppm_cache_misses_total", "HTTP cache misses.", "misses"),
    ("ppm_cache_stores_total", "Responses stored in the HTTP cache.", "stores"),
    ("ppm_cache_bypasses_total", "Requests that bypassed the HTTP cache.", "bypasses"),
    ("ppm_cache_range_hits_total", "Range requests served from the HTTP cache.", "range_hits"),
    (
        "ppm_cache_predictor_bypasses_total",
        "Cache lookups bypassed by the uncacheable predictor.",
        "predictor_bypasses",
    ),
    ("ppm_cache_evictions_total", "Entries evicted from the HTTP cache.", "evictions"),
    ("ppm_cache_negative_hits_total", "Negative (404/410/...) answers served from the HTTP cache.", "negative_hits"),
    ("ppm_cache_variance_hits_total", "Vary-variant answers served from the HTTP cache.", "variance_hits"),
    ("ppm_cache_admission_deferred_total", "Cache fills deferred by the admission policy.", "admission_deferred"),
    ("ppm_cache_background_revalidations_total", "Stale answers served while revalidating in the background.", "background_revalidations"),
    ("ppm_cache_head_hits_total", "HEAD answers served from the GET cache entry.", "head_hits"),
    ("ppm_cache_partial_hits_total", "Answers served from a cache fill still in progress.", "partial_hits"),
];

/// Render the full exposition. `cache` is httpcache::stats().
pub fn render(input: &MetricsInput, cache: &serde_json::Value) -> String {
    let mut out = String::with_capacity(4096);
    out.push_str("# HELP ppm_build_info Build information.\n# TYPE ppm_build_info gauge\n");
    out.push_str(&format!(
        "ppm_build_info{{version=\"{}\"}} 1\n",
        escape_label(input.version)
    ));
    gauge(
        &mut out,
        "ppm_uptime_seconds",
        "Seconds since the process started.",
        uptime_seconds(),
    );
    gauge(&mut out, "ppm_proxy_hosts", "Configured proxy hosts.", input.proxy_hosts as u64);
    gauge(
        &mut out,
        "ppm_proxy_hosts_enabled",
        "Enabled proxy hosts.",
        input.proxy_hosts_enabled as u64,
    );
    gauge(
        &mut out,
        "ppm_redirection_hosts",
        "Configured redirection hosts.",
        input.redirection_hosts as u64,
    );
    gauge(&mut out, "ppm_dead_hosts", "Configured dead (404) hosts.", input.dead_hosts as u64);
    gauge(&mut out, "ppm_certificates", "Stored certificates.", input.certificates as u64);

    // Cache counters: global series first, then the same families
    // per host with a host label (evictions are global-only; the
    // eviction manager does not attribute them per host).
    for (name, help, key) in CACHE_COUNTERS {
        out.push_str(&format!("# HELP {name} {help}\n# TYPE {name} counter\n"));
        out.push_str(&format!("{name} {}\n", json_u64(cache, key)));
        if key != "evictions" {
            for (host, stats) in &input.host_cache {
                out.push_str(&format!(
                    "{name}{{host=\"{}\"}} {}\n",
                    escape_label(host),
                    json_u64(stats, key)
                ));
            }
        }
    }
    gauge(
        &mut out,
        "ppm_cache_entries",
        "Entries currently in the HTTP cache.",
        json_u64(cache, "entries"),
    );
    gauge(
        &mut out,
        "ppm_cache_bytes",
        "Bytes currently in the HTTP cache.",
        json_u64(cache, "bytes"),
    );
    gauge(
        &mut out,
        "ppm_cache_max_bytes",
        "Configured HTTP cache size cap in bytes.",
        json_u64(cache, "max_bytes"),
    );

    // Data-plane requests by host + status class. Hosts are
    // sorted so scrapes diff cleanly.
    out.push_str(
        "# HELP ppm_http_requests_total Completed data-plane requests by host and status class.\n\
         # TYPE ppm_http_requests_total counter\n",
    );
    let map = request_counters().read().unwrap();
    let mut hosts: Vec<&String> = map.keys().collect();
    hosts.sort();
    for host in hosts {
        let entry = &map[host];
        for (class, counter) in STATUS_CLASSES.iter().zip(entry.by_class.iter()) {
            out.push_str(&format!(
                "ppm_http_requests_total{{host=\"{}\",status_class=\"{}\"}} {}\n",
                escape_label(host),
                class,
                counter.load(Ordering::Relaxed)
            ));
        }
    }
    drop(map);
    // Connection hardening (phase 5 part 1): counted downstream
    // TCP connections (0 while both caps are off) and pre-TLS
    // rejections (ban / access-list / cap).
    gauge(
        &mut out,
        "ppm_downstream_connections",
        "Counted downstream TCP connections (connection caps).",
        crate::conn::active_connections() as u64,
    );
    counter(
        &mut out,
        "ppm_pre_tls_rejected_total",
        "Connections dropped before TLS by the connection filter.",
        crate::conn::rejected_total(),
    );
    counter(
        &mut out,
        "ppm_http_requests_all_total",
        "Completed data-plane requests, all hosts and status classes.",
        requests_total(),
    );
    // Latency histogram (cumulative buckets, Prometheus format).
    out.push_str("# HELP ppm_http_request_duration_seconds Data-plane request latency.\n# TYPE ppm_http_request_duration_seconds histogram\n");
    let mut cumulative = 0u64;
    for (i, bucket) in LATENCY_BUCKETS.iter().enumerate() {
        cumulative += LATENCY_COUNTS[i].load(Ordering::Relaxed);
        out.push_str(&format!("ppm_http_request_duration_seconds_bucket{{le=\"{bucket}\"}} {cumulative}\n"));
    }
    cumulative += LATENCY_COUNTS[11].load(Ordering::Relaxed);
    out.push_str(&format!("ppm_http_request_duration_seconds_bucket{{le=\"+Inf\"}} {cumulative}\n"));
    out.push_str(&format!("ppm_http_request_duration_seconds_sum {:.3}\n", LATENCY_SUM_MS.load(Ordering::Relaxed) as f64 / 1000.0));
    out.push_str(&format!("ppm_http_request_duration_seconds_count {cumulative}\n"));
    counter(&mut out, "ppm_upstream_requests_total", "Requests sent to an upstream.", UPSTREAM_REQUESTS.load(Ordering::Relaxed));
    counter(&mut out, "ppm_upstream_errors_total", "Upstream 5xx/error responses.", UPSTREAM_ERRORS.load(Ordering::Relaxed));
    counter(&mut out, "ppm_upstream_connect_errors_total", "Upstream connect failures.", UPSTREAM_CONNECT_ERRORS.load(Ordering::Relaxed));
    counter(&mut out, "ppm_lb_retries_total", "Load-balancer retries to another member.", LB_RETRIES.load(Ordering::Relaxed));
    counter(&mut out, "ppm_lb_ejections_total", "Passive-health member ejections.", LB_EJECTIONS.load(Ordering::Relaxed));
    gauge(&mut out, "ppm_inflight_requests", "Requests currently in flight.", INFLIGHT.load(Ordering::Relaxed));
    counter(&mut out, "ppm_tls_requests_total", "Requests over downstream TLS.", TLS_REQUESTS.load(Ordering::Relaxed));
    counter(&mut out, "ppm_bytes_in_total", "Estimated request bytes received.", BYTES_IN.load(Ordering::Relaxed));
    counter(&mut out, "ppm_bytes_out_total", "Response body bytes sent.", BYTES_OUT.load(Ordering::Relaxed));
    counter(&mut out, "ppm_waf_blocks_total", "Requests blocked by custom WAF rules.", WAF_BLOCKS.load(Ordering::Relaxed));
    counter(&mut out, "ppm_geo_blocks_total", "Requests blocked by geo policy.", GEO_BLOCKS.load(Ordering::Relaxed));
    counter(&mut out, "ppm_circuit_rejections_total", "Requests rejected by an open circuit breaker.", CIRCUIT_REJECTIONS.load(Ordering::Relaxed));
    counter(&mut out, "ppm_mirror_requests_total", "Mirrored requests sent.", MIRROR_REQUESTS.load(Ordering::Relaxed));
    out
}

/// JSON summary for the Monitoring card.
pub fn summary(input: &MetricsInput, cache: &serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "version": input.version,
        "uptime_seconds": uptime_seconds(),
        "proxy_hosts": input.proxy_hosts,
        "proxy_hosts_enabled": input.proxy_hosts_enabled,
        "redirection_hosts": input.redirection_hosts,
        "dead_hosts": input.dead_hosts,
        "certificates": input.certificates,
        "requests_total": requests_total(),
        "connections": {
            "active": crate::conn::active_connections(),
            "pre_tls_rejected_total": crate::conn::rejected_total(),
        },
        "cache": {
            "hits": json_u64(cache, "hits"),
            "misses": json_u64(cache, "misses"),
            "stores": json_u64(cache, "stores"),
            "bypasses": json_u64(cache, "bypasses"),
            "range_hits": json_u64(cache, "range_hits"),
            "predictor_bypasses": json_u64(cache, "predictor_bypasses"),
            "evictions": json_u64(cache, "evictions"),
            "negative_hits": json_u64(cache, "negative_hits"),
            "variance_hits": json_u64(cache, "variance_hits"),
            "admission_deferred": json_u64(cache, "admission_deferred"),
            "background_revalidations": json_u64(cache, "background_revalidations"),
            "head_hits": json_u64(cache, "head_hits"),
            "partial_hits": json_u64(cache, "partial_hits"),
            "per_host_evictions": json_u64(cache, "per_host_evictions"),
            "entries": json_u64(cache, "entries"),
            "bytes": json_u64(cache, "bytes"),
        },
        "latency": {
            "count": LATENCY_COUNTS.iter().map(|c| c.load(Ordering::Relaxed)).sum::<u64>(),
            "sum_ms": LATENCY_SUM_MS.load(Ordering::Relaxed),
        },
        "upstream": {
            "requests_total": UPSTREAM_REQUESTS.load(Ordering::Relaxed),
            "errors_total": UPSTREAM_ERRORS.load(Ordering::Relaxed),
            "connect_errors_total": UPSTREAM_CONNECT_ERRORS.load(Ordering::Relaxed),
            "lb_retries_total": LB_RETRIES.load(Ordering::Relaxed),
            "lb_ejections_total": LB_EJECTIONS.load(Ordering::Relaxed),
            "inflight": INFLIGHT.load(Ordering::Relaxed),
        },
        "scrape_path": "/api/metrics",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input() -> MetricsInput {
        MetricsInput {
            version: "0.1.9",
            host_cache: vec![(
                "app.example.com".to_string(),
                serde_json::json!({"hits": 7, "misses": 3, "stores": 3, "bypasses": 1,
                    "range_hits": 2, "predictor_bypasses": 1, "evictions": 0}),
            )],
            proxy_hosts: 2,
            proxy_hosts_enabled: 1,
            redirection_hosts: 1,
            dead_hosts: 0,
            certificates: 3,
        }
    }

    fn cache() -> serde_json::Value {
        serde_json::json!({"hits": 10, "misses": 4, "stores": 4, "bypasses": 2,
            "range_hits": 2, "predictor_bypasses": 1, "evictions": 5,
            "entries": 9, "bytes": 12345, "max_bytes": 67108864})
    }

    #[test]
    fn exposition_format_and_counters() {
        record_request("metrics-test.example.com", 200);
        record_request("metrics-test.example.com", 404);
        record_request("metrics-test.example.com", 503);
        let text = render(&input(), &cache());
        // HELP/TYPE precede every family; global + per-host cache
        // counters and host gauges are present with exact values.
        for expected in [
            "# TYPE ppm_cache_hits_total counter\nppm_cache_hits_total 10\n",
            "ppm_cache_hits_total{host=\"app.example.com\"} 7\n",
            "ppm_cache_misses_total{host=\"app.example.com\"} 3\n",
            "ppm_cache_range_hits_total 2\n",
            "ppm_cache_predictor_bypasses_total{host=\"app.example.com\"} 1\n",
            "ppm_cache_evictions_total 5\n",
            "ppm_cache_entries 9\n",
            "ppm_proxy_hosts 2\n",
            "ppm_proxy_hosts_enabled 1\n",
            "ppm_build_info{version=\"0.1.9\"} 1\n",
            "ppm_http_requests_total{host=\"metrics-test.example.com\",status_class=\"2xx\"} 1\n",
            "ppm_http_requests_total{host=\"metrics-test.example.com\",status_class=\"4xx\"} 1\n",
            "ppm_http_requests_total{host=\"metrics-test.example.com\",status_class=\"5xx\"} 1\n",
        ] {
            assert!(text.contains(expected), "missing {expected:?} in:\n{text}");
        }
        // Every sample line is `name[{labels}] <number>` and every
        // family has exactly one HELP and one TYPE line.
        let mut families = std::collections::HashSet::new();
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("# HELP ") {
                assert!(families.insert(rest.split(' ').next().unwrap().to_string()));
            } else if !line.starts_with('#') {
                let (series, value) = line.rsplit_once(' ').expect("sample has a value");
                assert!(value.parse::<f64>().is_ok(), "bad sample {line:?}");
                assert!(!series.is_empty());
            }
        }
        assert!(families.contains("ppm_uptime_seconds"));
        assert!(families.contains("ppm_http_requests_total"));
    }

    #[test]
    fn label_escaping_and_status_classes() {
        assert_eq!(escape_label("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
        assert_eq!(status_class_index(200), 0);
        assert_eq!(status_class_index(301), 1);
        assert_eq!(status_class_index(404), 2);
        assert_eq!(status_class_index(502), 3);
        assert_eq!(status_class_index(0), 4);
        assert_eq!(status_class_index(101), 4);
    }

    #[test]
    fn summary_shape() {
        let s = summary(&input(), &cache());
        assert_eq!(s["version"], "0.1.9");
        assert_eq!(s["proxy_hosts"], 2);
        assert_eq!(s["cache"]["hits"], 10);
        assert_eq!(s["cache"]["evictions"], 5);
        assert_eq!(s["scrape_path"], "/api/metrics");
    }
}

// ---------- HTTP handlers (admin-gated, like every other API) ----------

use crate::api::{bad, require_admin, AppState, AuthUser};
use crate::store::Kind;
use axum::{
    extract::State,
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde_json::Value;
use std::sync::Arc;

fn gather(st: &AppState) -> Result<(MetricsInput, Value), (StatusCode, Json<Value>)> {
    let hosts = st.store.list(Kind::ProxyHosts).map_err(|e| bad(&e))?;
    let host_cache = hosts
        .iter()
        .map(|h| {
            let id = h["id"].as_i64().unwrap_or(0);
            let label = h["domain_names"]
                .as_array()
                .and_then(|d| d.first())
                .and_then(|d| d.as_str())
                .map(str::to_string)
                .unwrap_or_else(|| format!("#{id}"));
            (label, crate::httpcache::host_stats(id))
        })
        .collect();
    let count = |kind: Kind| st.store.count(kind).map(|n| n.max(0) as usize).unwrap_or(0);
    let input = MetricsInput {
        version: env!("CARGO_PKG_VERSION"),
        host_cache,
        proxy_hosts: hosts.len(),
        proxy_hosts_enabled: hosts
            .iter()
            .filter(|h| h["enabled"].as_bool().unwrap_or(false))
            .count(),
        redirection_hosts: count(Kind::RedirectionHosts),
        dead_hosts: count(Kind::DeadHosts),
        certificates: count(Kind::Certificates),
    };
    Ok((input, crate::httpcache::stats()))
}

/// GET /api/metrics — Prometheus text exposition. Admin-only:
/// host names and traffic shape are operator data, so a scrape
/// needs the same bearer token as every other API call (no token
/// = 401 from the AuthUser extractor, non-admin = 403).
pub async fn metrics_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
) -> Result<Response, (StatusCode, Json<Value>)> {
    require_admin(&auth)?;
    let (input, cache) = gather(&st)?;
    Ok((
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")],
        render(&input, &cache),
    )
        .into_response())
}

/// GET /api/metrics/summary — the Monitoring card's JSON view of
/// the same counters. Admin-only.
pub async fn metrics_summary_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_admin(&auth)?;
    let (input, cache) = gather(&st)?;
    Ok(Json(summary(&input, &cache)))
}
