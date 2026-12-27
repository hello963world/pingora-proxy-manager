//! Panel performance test + panel cache clearing (Wave E).
//!
//! `POST /api/perf/test` (admin-only) fires a bounded burst of real
//! HTTP requests from the server itself — either at one of the panel's
//! own proxy hosts (full path: public DNS -> data plane -> upstream)
//! or at an arbitrary URL — and reports latency percentiles, TTFB,
//! status counts and transferred bytes. Runs are persisted
//! (`perf_runs`, newest 200 kept) and audit-logged.
//!
//! Safety caps, all enforced server-side regardless of the request:
//! 1..=200 requests, 1..=20 concurrency, 30s total wall clock, 10s
//! per request, at most 3 redirects followed (manually, so every
//! cross-host hop can be re-checked), at most 10 MiB of body read per
//! response. Arbitrary URLs pass the same SSRF guard as upstream
//! targets (`validate::ip_is_blocked` + the `allow_private_upstreams`
//! opt-in), and the validated address is pinned into the HTTP client
//! (`ClientBuilder::resolve`) so DNS cannot rebind between the check
//! and the connect. A proxy-host target is the operator's own
//! configured public name, so its first hop is not guard-checked;
//! redirect hops to a different host, port or scheme always are
//! (unless the opt-in is on) and are re-pinned.
//!
//! `POST /api/cache/clear` (admin-only) drops the panel's real
//! in-memory data caches: the Cloudflare zones list, the
//! Cloudflare-proxied hostname set used for error-page suppression,
//! and the data plane's upstream DNS cache. The per-SNI certificate
//! cache lives inside the Pingora TLS callback (no control-plane
//! handle) and is mtime-validated on every handshake, so replaced or
//! deleted certificates are picked up without a clear; it is
//! deliberately not listed as cleared.

use crate::api::{allow_private_upstreams, bad, err, require_admin, ApiResult, AppState, AuthUser};
use crate::auth::now_unix;
use crate::store::{Kind, PerfRun};
use crate::validate;
use axum::{
    extract::{Query, State},
    http::StatusCode,
    Json,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

const MAX_REQUESTS: u64 = 200;
const DEFAULT_REQUESTS: u64 = 20;
const MAX_CONCURRENCY: u64 = 20;
const DEFAULT_CONCURRENCY: u64 = 5;
const TOTAL_CAP: Duration = Duration::from_secs(30);
const PER_REQUEST_CAP: Duration = Duration::from_secs(10);
const MAX_REDIRECTS: usize = 3;
const MAX_BODY_BYTES: u64 = 10 * 1024 * 1024;
const USER_AGENT: &str = "Pingora-Proxy-Manager-Perf/0.1";

// ---------- statistics ----------

/// One measured request. `status: None` = transport failure/timeout
/// (no HTTP response was received).
#[derive(Debug, Clone)]
struct Sample {
    status: Option<u16>,
    latency_ms: f64,
    ttfb_ms: Option<f64>,
    bytes: u64,
}

impl Sample {
    fn failed(latency_ms: f64) -> Sample {
        Sample {
            status: None,
            latency_ms,
            ttfb_ms: None,
            bytes: 0,
        }
    }
    /// A request counts as success when a response arrived with a
    /// status below 400 (after redirects). 4xx/5xx responses and
    /// transport failures count as failed, but a received response
    /// still contributes its latency/TTFB to the percentiles.
    fn is_success(&self) -> bool {
        matches!(self.status, Some(s) if s < 400)
    }
}

/// Nearest-rank percentile over an ascending-sorted slice:
/// rank = ceil(p/100 * n), clamped into 1..=n. Empty input -> 0.
fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let rank = (p / 100.0 * sorted.len() as f64).ceil() as usize;
    sorted[rank.clamp(1, sorted.len()) - 1]
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

/// Aggregate samples into the response statistics. Latency and TTFB
/// percentiles cover completed responses only (any status); when no
/// response completed they are all zero.
fn summarize(samples: &[Sample]) -> Value {
    let success = samples.iter().filter(|s| s.is_success()).count();
    let failed = samples.len() - success;
    let mut status_counts: BTreeMap<String, u64> = BTreeMap::new();
    for s in samples {
        if let Some(code) = s.status {
            *status_counts.entry(code.to_string()).or_insert(0) += 1;
        }
    }
    let mut latencies: Vec<f64> = samples
        .iter()
        .filter(|s| s.status.is_some())
        .map(|s| s.latency_ms)
        .collect();
    latencies.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let mut ttfbs: Vec<f64> = samples.iter().filter_map(|s| s.ttfb_ms).collect();
    ttfbs.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let avg = |v: &[f64]| {
        if v.is_empty() {
            0.0
        } else {
            v.iter().sum::<f64>() / v.len() as f64
        }
    };
    json!({
        "success": success,
        "failed": failed,
        "status_counts": status_counts,
        "bytes_total": samples.iter().map(|s| s.bytes).sum::<u64>(),
        "latency_ms": {
            "min": round2(latencies.first().copied().unwrap_or(0.0)),
            "avg": round2(avg(&latencies)),
            "p50": round2(percentile(&latencies, 50.0)),
            "p95": round2(percentile(&latencies, 95.0)),
            "p99": round2(percentile(&latencies, 99.0)),
            "max": round2(latencies.last().copied().unwrap_or(0.0)),
        },
        "ttfb_ms": {
            "avg": round2(avg(&ttfbs)),
            "p95": round2(percentile(&ttfbs, 95.0)),
        },
    })
}

// ---------- SSRF guard + client construction ----------

/// Validate one URL the perf test is about to fetch and, when the
/// guard is on and the host is a DNS name, return the validated
/// address to pin into the client (closes the DNS-rebinding window
/// between check and connect). Mirrors the upstream guard: a name
/// resolving to *any* blocked address is rejected outright.
async fn guard_url(
    url: &reqwest::Url,
    allow_private: bool,
) -> Result<Option<(String, SocketAddr)>, String> {
    if !matches!(url.scheme(), "http" | "https") {
        return Err(format!(
            "url: scheme {:?} is not allowed; use http or https",
            url.scheme()
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("url: credentials in the URL are not allowed".to_string());
    }
    // host_str() brackets IPv6 literals ("[::1]"); strip them so the
    // IP-literal check below can parse the address.
    let host = url
        .host_str()
        .ok_or_else(|| "url: missing host".to_string())?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    if allow_private {
        return Ok(None);
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if validate::ip_is_blocked(ip) {
            return Err(format!(
                "blocked: {host} is a loopback/private/link-local address; \
                 enable allow_private_upstreams in settings to permit internal targets"
            ));
        }
        return Ok(None);
    }
    let port = url.port_or_known_default().unwrap_or(80);
    let mut addrs: Vec<SocketAddr> = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::lookup_host((host.as_str(), port)),
    )
    .await
    .map_err(|_| format!("dns lookup for {host} timed out"))?
    .map_err(|e| format!("dns lookup failed for {host}: {e}"))?
    .collect();
    if addrs.is_empty() {
        return Err(format!("dns lookup returned no addresses for {host}"));
    }
    if addrs.iter().any(|a| validate::ip_is_blocked(a.ip())) {
        return Err(format!(
            "blocked: {host} resolves to a loopback/private/link-local address; \
             enable allow_private_upstreams in settings to permit internal targets"
        ));
    }
    addrs.sort_by_key(|a| !a.is_ipv4());
    Ok(Some((host, addrs[0])))
}

/// A redirect hop needs a fresh SSRF guard + pin when it leaves
/// the initial host OR changes port or scheme: same-host
/// `http://host/` -> `http://host:2375/` (or :81 admin, or an
/// https downgrade/upgrade to a different service) is a new
/// target, not the trusted one. Reusing the old client would also
/// reuse its pin (old port) or resolve unpinned.
fn redirect_needs_reguard(
    current: &reqwest::Url,
    next: &reqwest::Url,
    initial_host: &str,
) -> bool {
    next.host_str().unwrap_or("") != initial_host
        || next.port_or_known_default() != current.port_or_known_default()
        || next.scheme() != current.scheme()
}

fn build_client(
    pin: Option<(String, SocketAddr)>,
    concurrency: usize,
) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        // Redirects are followed manually (max 3) so cross-host hops
        // can be SSRF-checked and re-pinned.
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .pool_max_idle_per_host(concurrency.max(1))
        .user_agent(USER_AGENT);
    if let Some((host, addr)) = pin {
        builder = builder.resolve(&host, addr);
    }
    builder.build().map_err(|e| format!("http client: {e}"))
}

/// Measure one request, following at most MAX_REDIRECTS redirects.
/// Latency covers the whole chain; TTFB is the final response's
/// headers-arrival time relative to the chain start.
async fn measure_once(
    client: reqwest::Client,
    mut url: reqwest::Url,
    initial_host: String,
    allow_private: bool,
    deadline: Instant,
) -> Sample {
    let started = Instant::now();
    let mut client = client;
    let mut hops = 0usize;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Sample::failed(started.elapsed().as_secs_f64() * 1000.0);
        }
        let send = client
            .get(url.clone())
            // Identity encoding: bytes_total is the real payload size,
            // and no decompression feature is compiled in.
            .header(reqwest::header::ACCEPT_ENCODING, "identity")
            .send();
        let mut resp = match tokio::time::timeout(remaining.min(PER_REQUEST_CAP), send).await {
            Ok(Ok(resp)) => resp,
            _ => return Sample::failed(started.elapsed().as_secs_f64() * 1000.0),
        };
        let status = resp.status().as_u16();
        if matches!(status, 301 | 302 | 303 | 307 | 308) && hops < MAX_REDIRECTS {
            if let Some(location) = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
            {
                if let Ok(next) = url.join(location) {
                    hops += 1;
                    if redirect_needs_reguard(&url, &next, &initial_host) {
                        // New origin/port/scheme: same SSRF rules
                        // as a fresh target, re-pinned.
                        match guard_url(&next, allow_private).await {
                            Ok(pin) => match build_client(pin, 1) {
                                Ok(c) => client = c,
                                Err(_) => {
                                    return Sample::failed(
                                        started.elapsed().as_secs_f64() * 1000.0,
                                    )
                                }
                            },
                            Err(_) => {
                                return Sample::failed(
                                    started.elapsed().as_secs_f64() * 1000.0,
                                )
                            }
                        }
                    }
                    url = next;
                    continue;
                }
            }
        }
        // Final response: headers are in (TTFB), now drain the body
        // up to the byte cap so latency covers the full transfer.
        let ttfb_ms = started.elapsed().as_secs_f64() * 1000.0;
        let mut bytes: u64 = 0;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() || bytes >= MAX_BODY_BYTES {
                break;
            }
            match tokio::time::timeout(remaining.min(PER_REQUEST_CAP), resp.chunk()).await {
                Ok(Ok(Some(chunk))) => bytes += chunk.len() as u64,
                Ok(Ok(None)) => break,
                _ => {
                    // Body stalled or broke mid-transfer: the response
                    // did not complete, count it as a failure.
                    return Sample::failed(started.elapsed().as_secs_f64() * 1000.0);
                }
            }
        }
        return Sample {
            status: Some(status),
            latency_ms: started.elapsed().as_secs_f64() * 1000.0,
            ttfb_ms: Some(ttfb_ms),
            bytes,
        };
    }
}

// ---------- handlers ----------

fn clamp_u64(body: &Value, key: &str, default: u64, max: u64) -> u64 {
    body[key]
        .as_u64()
        .unwrap_or(default)
        .clamp(1, max)
}

pub async fn perf_test_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
    Json(body): Json<Value>,
) -> ApiResult {
    require_admin(&auth)?;
    let requests = clamp_u64(&body, "requests", DEFAULT_REQUESTS, MAX_REQUESTS) as usize;
    let concurrency =
        clamp_u64(&body, "concurrency", DEFAULT_CONCURRENCY, MAX_CONCURRENCY) as usize;
    let target = &body["target"];
    let kind = target["kind"].as_str().unwrap_or("");
    let allow_private = allow_private_upstreams(&st);

    // Resolve the target URL. A proxy host is tested at its public
    // address (first domain; https when a certificate is attached,
    // plain http otherwise). An arbitrary URL is SSRF-guarded and
    // its validated address pinned.
    let (url, pin) = match kind {
        "host" => {
            let host_id = target["host_id"]
                .as_i64()
                .ok_or_else(|| bad("target.host_id is required"))?;
            let doc = st
                .store
                .get(Kind::ProxyHosts, host_id)
                .map_err(|e| bad(&e))?
                .ok_or_else(|| err(StatusCode::NOT_FOUND, "proxy host not found"))?;
            let domain = doc["domain_names"]
                .as_array()
                .and_then(|names| names.iter().filter_map(|n| n.as_str()).next())
                .map(|d| d.strip_prefix("*.").unwrap_or(d).to_string())
                .ok_or_else(|| bad("proxy host has no domain names"))?;
            let has_cert = doc["certificate_id"].as_i64().is_some_and(|id| id > 0);
            let scheme = if has_cert { "https" } else { "http" };
            let url = reqwest::Url::parse(&format!("{scheme}://{domain}/"))
                .map_err(|e| bad(&format!("proxy host domain is not a valid URL: {e}")))?;
            (url, None)
        }
        "url" => {
            let raw = target["url"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| bad("target.url is required"))?;
            let url =
                reqwest::Url::parse(raw).map_err(|e| bad(&format!("target.url: {e}")))?;
            let pin = guard_url(&url, allow_private)
                .await
                .map_err(|e| bad(&e))?;
            (url, pin)
        }
        _ => return Err(bad("target.kind must be \"host\" or \"url\"")),
    };
    let target_label = url.to_string();
    let initial_host = url.host_str().unwrap_or("").to_string();
    let client = build_client(pin, concurrency).map_err(|e| bad(&e))?;

    let started_at = now_unix();
    let started = Instant::now();
    let deadline = started + TOTAL_CAP;
    let semaphore = Arc::new(tokio::sync::Semaphore::new(concurrency));
    let mut join_set = tokio::task::JoinSet::new();
    for _ in 0..requests {
        let client = client.clone();
        let url = url.clone();
        let initial_host = initial_host.clone();
        let semaphore = semaphore.clone();
        join_set.spawn(async move {
            let _permit = semaphore.acquire().await.expect("semaphore open");
            measure_once(client, url, initial_host, allow_private, deadline).await
        });
    }
    let mut samples: Vec<Sample> = Vec::with_capacity(requests);
    loop {
        match tokio::time::timeout_at(deadline.into(), join_set.join_next()).await {
            Ok(Some(Ok(sample))) => samples.push(sample),
            Ok(Some(Err(_))) => samples.push(Sample::failed(
                started.elapsed().as_secs_f64() * 1000.0,
            )),
            Ok(None) => break,
            Err(_) => {
                // Total cap hit: unfinished requests count as failed.
                join_set.abort_all();
                while samples.len() < requests {
                    samples.push(Sample::failed(
                        started.elapsed().as_secs_f64() * 1000.0,
                    ));
                }
                break;
            }
        }
    }
    let duration_ms = started.elapsed().as_secs_f64() * 1000.0;
    let stats = summarize(&samples);

    let run = PerfRun {
        id: 0,
        target_label: target_label.clone(),
        requests: requests as i64,
        concurrency: concurrency as i64,
        duration_ms: round2(duration_ms),
        success: stats["success"].as_i64().unwrap_or(0),
        failed: stats["failed"].as_i64().unwrap_or(0),
        avg_ms: stats["latency_ms"]["avg"].as_f64().unwrap_or(0.0),
        p95_ms: stats["latency_ms"]["p95"].as_f64().unwrap_or(0.0),
        created_at: started_at,
    };
    let run_id = match st.store.perf_run_insert(&run) {
        Ok(id) => id,
        Err(e) => {
            log::warn!("perf: persisting run failed: {e}");
            0
        }
    };
    st.store.audit(auth.id, "perf_test", "perf", run_id);

    Ok(Json(json!({
        "id": run_id,
        "target_label": target_label,
        "requests": requests,
        "concurrency": concurrency,
        "duration_ms": round2(duration_ms),
        "success": stats["success"],
        "failed": stats["failed"],
        "status_counts": stats["status_counts"],
        "bytes_total": stats["bytes_total"],
        "latency_ms": stats["latency_ms"],
        "ttfb_ms": stats["ttfb_ms"],
        "started_at": started_at,
    })))
}

pub async fn perf_runs_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> ApiResult {
    require_admin(&auth)?;
    let limit: i64 = q
        .get("limit")
        .and_then(|v| v.parse().ok())
        .unwrap_or(20)
        .clamp(1, 100);
    let runs = st.store.perf_runs_list(limit).map_err(|e| bad(&e))?;
    Ok(Json(json!(runs)))
}

/// Clear the panel's in-memory data caches and instruct the caller's
/// browser to drop its HTTP cache for this origin
/// (`Clear-Site-Data: "cache"` — cache only, never storage/cookies,
/// so language, theme and the auth token survive). Browsers honor
/// the header on secure contexts (the HTTPS panel domain); on plain
/// HTTP it is ignored and the client's reload still refetches the
/// no-cache index. The certificate cache is intentionally absent:
/// it lives in the Pingora TLS callback with no control-plane handle
/// and self-invalidates on file mtime change.
pub async fn cache_clear_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
) -> Result<(axum::http::HeaderMap, Json<Value>), (StatusCode, Json<Value>)> {
    require_admin(&auth)?;
    crate::cloudflare::clear_zones_cache();
    crate::errpage::clear_proxied_cache();
    crate::proxy::clear_dns_cache();
    crate::httpcache::purge(None, None).await;
    st.store.audit(auth.id, "cache_clear", "cache", 0);
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(
        axum::http::header::HeaderName::from_static("clear-site-data"),
        axum::http::HeaderValue::from_static("\"cache\""),
    );
    Ok((
        headers,
        Json(json!({
            "cleared": [
                "cloudflare_zones",
                "cloudflare_proxied_hostnames",
                "upstream_dns",
                "http_response_cache",
                "browser_cache",
            ]
        })),
    ))
}

/// Native Pingora HTTP cache stats + per-host state. Admin-only.
pub async fn http_cache_stats_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_admin(&auth)?;
    let mut stats = crate::httpcache::stats();
    let hosts: Vec<Value> = st
        .store
        .list(Kind::ProxyHosts)
        .map_err(|e| bad(&e))?
        .iter()
        .map(|h| {
            let id = h["id"].as_i64().unwrap_or(0);
            let mut host = json!({
                "host_id": id,
                "domains": h["domain_names"].clone(),
                "enabled": h["http_cache_enabled"].as_bool().unwrap_or(false),
                "ttl_secs": h["http_cache_ttl_secs"].as_u64().unwrap_or(300),
                "negative_enabled": h["http_cache_negative_enabled"].as_bool().unwrap_or(false),
                "negative_ttl_secs": h["http_cache_negative_ttl_secs"].as_u64().unwrap_or(60),
                "max_mb": h["http_cache_max_mb"].as_u64().unwrap_or(0),
                "max_entries": h["http_cache_max_entries"].as_u64().unwrap_or(0),
                "admission": h["http_cache_admission"].as_str().unwrap_or("always"),
                "strip_query_params": h["http_cache_strip_query_params"].as_str().unwrap_or(""),
                "background_revalidate": h["http_cache_background_revalidate"].as_bool().unwrap_or(false),
                "swr_secs": h["http_cache_swr_secs"].as_u64().unwrap_or(60),
            });
            // Per-host counters: hits/misses/stores/bypasses/
            // range_hits/predictor_bypasses/hit_ratio/entries.
            if let (Some(host_obj), Some(counters)) = (
                host.as_object_mut(),
                crate::httpcache::host_stats(id).as_object(),
            ) {
                for (k, v) in counters {
                    host_obj.insert(k.clone(), v.clone());
                }
            }
            host
        })
        .collect();
    stats["hosts"] = json!(hosts);
    Ok(Json(stats))
}

/// Purge the whole native HTTP cache. Admin-only.
pub async fn http_cache_purge_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_admin(&auth)?;
    let purged = crate::httpcache::purge(None, None).await;
    st.store.audit(auth.id, "http_cache_purge", "cache", 0);
    Ok(Json(json!({ "purged": purged })))
}

/// Purge one proxy host's cache entries. Admin-only.
pub async fn http_cache_purge_host_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
    axum::extract::Path(id): axum::extract::Path<i64>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_admin(&auth)?;
    let purged = crate::httpcache::purge(Some(id), None).await;
    st.store
        .audit(auth.id, "http_cache_purge_host", "proxy_host", id);
    Ok(Json(json!({ "purged": purged, "host_id": id })))
}

/// Purge one URL (full URL or absolute path) of one host.
/// Admin-only.
pub async fn http_cache_purge_url_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
    Json(body): Json<Value>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_admin(&auth)?;
    let host_id = body["host_id"].as_i64().ok_or_else(|| bad("host_id required"))?;
    let url = body["url"].as_str().ok_or_else(|| bad("url required"))?.trim();
    let host = st
        .store
        .get(Kind::ProxyHosts, host_id)
        .map_err(|e| bad(&e))?
        .ok_or_else(|| bad("proxy host not found"))?;
    let domains: Vec<String> = host["domain_names"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|d| d.as_str().map(|s| s.to_ascii_lowercase()))
                .collect()
        })
        .unwrap_or_default();
    // Accept a full URL or an absolute path. The cache key uses
    // the request Host exactly as routed (lowercase hostname).
    let (domain, path) = if let Some(rest) = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
    {
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let domain = authority
            .split(':')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        (domain, path.to_string())
    } else if url.starts_with('/') {
        (
            domains.first().cloned().unwrap_or_default(),
            url.to_string(),
        )
    } else {
        return Err(bad("url must be a full URL or absolute path"));
    };
    if !domains.iter().any(|d| d == &domain) {
        return Err(bad("url host is not one of this proxy host's domains"));
    }
    // The stored key had the host's strip-list applied.
    let strip = host["http_cache_strip_query_params"]
        .as_str()
        .unwrap_or("");
    let key = crate::httpcache::make_key(
        host_id,
        &domain,
        &crate::httpcache::strip_query_params(&path, strip),
    );
    let purged = crate::httpcache::purge(None, Some(&key)).await;
    st.store
        .audit(auth.id, "http_cache_purge_url", "proxy_host", host_id);
    Ok(Json(json!({ "purged": purged, "host_id": host_id })))
}

/// Purge by path glob pattern (`/assets/*`, `*.css`),
/// optionally one host's entries only. Admin-only.
pub async fn http_cache_purge_pattern_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
    Json(body): Json<Value>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_admin(&auth)?;
    let pattern = body["pattern"]
        .as_str()
        .map(str::trim)
        .filter(|p| !p.is_empty() && p.len() <= 512)
        .ok_or_else(|| bad("pattern required (max 512 chars)"))?;
    let host_id = body["host_id"].as_i64();
    let purged = crate::httpcache::purge_pattern(host_id, pattern).await;
    st.store
        .audit(auth.id, "http_cache_purge_pattern", "cache", host_id.unwrap_or(0));
    Ok(Json(json!({ "purged": purged, "pattern": pattern })))
}

/// Purge by cache tag (origin `Cache-Tag` / `Surrogate-Key`),
/// optionally one host's entries only. Admin-only.
pub async fn http_cache_purge_tag_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
    Json(body): Json<Value>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_admin(&auth)?;
    let tag = body["tag"]
        .as_str()
        .map(str::trim)
        .filter(|t| !t.is_empty() && t.len() <= 128)
        .ok_or_else(|| bad("tag required (max 128 chars)"))?;
    let host_id = body["host_id"].as_i64();
    let purged = crate::httpcache::purge_tag(host_id, tag).await;
    st.store
        .audit(auth.id, "http_cache_purge_tag", "cache", host_id.unwrap_or(0));
    Ok(Json(json!({ "purged": purged, "tag": tag })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentile_nearest_rank() {
        let v: Vec<f64> = (1..=100).map(|n| n as f64).collect();
        assert_eq!(percentile(&v, 50.0), 50.0);
        assert_eq!(percentile(&v, 95.0), 95.0);
        assert_eq!(percentile(&v, 99.0), 99.0);
        assert_eq!(percentile(&v, 100.0), 100.0);
        assert_eq!(percentile(&[7.0], 50.0), 7.0);
        assert_eq!(percentile(&[7.0], 99.0), 7.0);
        assert_eq!(percentile(&[], 95.0), 0.0);
        // Small n: ceil(0.95 * 4) = 4 -> the max.
        assert_eq!(percentile(&[1.0, 2.0, 3.0, 4.0], 95.0), 4.0);
        assert_eq!(percentile(&[1.0, 2.0, 3.0, 4.0], 50.0), 2.0);
    }

    #[test]
    fn summarize_counts_and_stats() {
        let samples = vec![
            Sample { status: Some(200), latency_ms: 10.0, ttfb_ms: Some(4.0), bytes: 100 },
            Sample { status: Some(200), latency_ms: 20.0, ttfb_ms: Some(6.0), bytes: 100 },
            Sample { status: Some(404), latency_ms: 30.0, ttfb_ms: Some(8.0), bytes: 50 },
            Sample::failed(5000.0),
        ];
        let s = summarize(&samples);
        assert_eq!(s["success"], 2);
        assert_eq!(s["failed"], 2);
        assert_eq!(s["status_counts"]["200"], 2);
        assert_eq!(s["status_counts"]["404"], 1);
        assert_eq!(s["bytes_total"], 250);
        // Latency covers completed responses only (10/20/30), not the
        // 5s transport failure.
        assert_eq!(s["latency_ms"]["min"], 10.0);
        assert_eq!(s["latency_ms"]["avg"], 20.0);
        assert_eq!(s["latency_ms"]["max"], 30.0);
        assert_eq!(s["ttfb_ms"]["avg"], 6.0);
    }

    #[tokio::test]
    async fn guard_rejects_private_urls_when_guard_on() {
        for raw in [
            "http://127.0.0.1:81/",
            "http://10.0.0.5/",
            "http://192.168.1.1/admin",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::1]/",
            "http://[fd00::1]/",
        ] {
            let url = reqwest::Url::parse(raw).unwrap();
            let err = guard_url(&url, false).await.unwrap_err();
            assert!(err.contains("blocked"), "{raw}: {err}");
            // The operator opt-in lifts the guard entirely.
            assert!(guard_url(&url, true).await.unwrap().is_none());
        }
    }

    #[tokio::test]
    async fn guard_rejects_bad_schemes_and_credentials() {
        for raw in ["ftp://example.com/", "file:///etc/passwd", "gopher://example.com/"] {
            let url = reqwest::Url::parse(raw).unwrap();
            assert!(guard_url(&url, true).await.is_err(), "{raw}");
        }
        let url = reqwest::Url::parse("http://user:pass@example.com/").unwrap();
        assert!(guard_url(&url, true).await.is_err());
        // A public IP literal passes with no pin needed.
        let url = reqwest::Url::parse("http://93.184.216.34/").unwrap();
        assert!(guard_url(&url, false).await.unwrap().is_none());
    }

    #[test]
    fn redirect_reguard_on_host_port_scheme_change() {
        let u = |s: &str| reqwest::Url::parse(s).unwrap();
        let cur = u("http://example.com/a");
        assert!(!redirect_needs_reguard(&cur, &u("http://example.com/b"), "example.com"));
        assert!(redirect_needs_reguard(&cur, &u("http://other.com/b"), "example.com"));
        assert!(redirect_needs_reguard(&cur, &u("http://example.com:2375/"), "example.com"));
        assert!(redirect_needs_reguard(&cur, &u("http://example.com:81/"), "example.com"));
        assert!(redirect_needs_reguard(&cur, &u("https://example.com/"), "example.com"));
        let cur443 = u("https://example.com/a");
        assert!(redirect_needs_reguard(&cur443, &u("http://example.com/"), "example.com"));
        assert!(!redirect_needs_reguard(&cur443, &u("https://example.com:443/b"), "example.com"));
    }

    #[test]
    fn clamp_params() {
        let body = json!({ "requests": 9999, "concurrency": 0 });
        assert_eq!(clamp_u64(&body, "requests", DEFAULT_REQUESTS, MAX_REQUESTS), 200);
        assert_eq!(
            clamp_u64(&body, "concurrency", DEFAULT_CONCURRENCY, MAX_CONCURRENCY),
            1
        );
        let empty = json!({});
        assert_eq!(clamp_u64(&empty, "requests", DEFAULT_REQUESTS, MAX_REQUESTS), 20);
        assert_eq!(
            clamp_u64(&empty, "concurrency", DEFAULT_CONCURRENCY, MAX_CONCURRENCY),
            5
        );
    }
}
