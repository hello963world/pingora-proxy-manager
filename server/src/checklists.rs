//! General checklist engine (Wave K): complete checklists for
//! everything, not only security — domain security, performance,
//! certificates, DNS health, availability, Cloudflare optimization,
//! new-domain onboarding, panel hygiene, backup/recovery and
//! incident triage.
//!
//! Every item is evaluated live from the store, settings, process
//! state or a bounded probe (DNS, TCP connect, Cloudflare API).
//! Evaluation never hangs: probes carry short timeouts and the
//! whole evaluation is wrapped in a 10-second budget. Items with a
//! safe automated fix are `fixable`; applying one goes through the
//! same validated paths as the REST API (`api::prepare` for entity
//! writes, the curated Cloudflare settings patch) — never a raw
//! store write. DNS edits are deliberately never auto-fixed.
//!
//! Titles are frontend-side by item id (same convention as the
//! security checks page); `detail` strings are English technical.

use crate::api::{
    allow_private_upstreams, bad, err, prepare, reconcile_pending_after_host_edit, require_admin,
    ApiResult, AppState, AuthUser,
};
use crate::auth::now_unix;
use crate::model::{Certificate, ProxyHost};
use crate::store::Kind;
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::{IpAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

// ---------- category / item registry ----------

pub struct Category {
    pub id: &'static str,
    pub domain_scoped: bool,
    pub items: &'static [&'static str],
}

pub const CATEGORIES: &[Category] = &[
    Category {
        id: "security",
        domain_scoped: true,
        items: &[
            "ssl_forced",
            "hsts",
            "block_exploits",
            "access_list_attached",
            "cert_valid",
            "cf_ssl_strict",
            "cf_always_https",
            "cf_min_tls",
        ],
    },
    Category {
        id: "performance",
        domain_scoped: true,
        items: &[
            "http2",
            "websocket_if_needed",
            "cf_cache_level",
            "cf_rocket_loader",
            "perf_baseline_exists",
            "error_pages_on",
            "compression_on",
            "cache_headers_on",
        ],
    },
    Category {
        id: "ssl",
        domain_scoped: true,
        items: &[
            "cert_present",
            "cert_not_expiring_30d",
            "auto_renew_on",
            "chain_complete",
            "key_strength",
            "wildcard_coverage",
        ],
    },
    Category {
        id: "dns",
        domain_scoped: true,
        items: &[
            "resolves",
            "points_to_this_server",
            "cf_proxied_state",
            "spf_present",
            "dmarc_present",
            "caa_present",
        ],
    },
    Category {
        id: "availability",
        domain_scoped: true,
        items: &[
            "upstream_reachable",
            "lb_configured",
            "health_check_on",
            "error_rate_24h",
            "ddos_protection_on",
        ],
    },
    Category {
        id: "cloudflare",
        domain_scoped: true,
        items: &[
            "connected",
            "zone_found",
            "ssl_mode",
            "cache_settings",
            "always_online",
            "http3",
        ],
    },
    Category {
        id: "onboarding",
        domain_scoped: true,
        items: &[
            "dns_resolves",
            "host_exists",
            "cert_issued",
            "ssl_forced",
            "hsts",
            "monitoring_seen",
            "perf_test_done",
        ],
    },
    Category {
        id: "panel",
        domain_scoped: false,
        items: &[
            "admin_2fa",
            "panel_https",
            "session_timeout",
            "log_retention_set",
            "disk_ok",
            "memory_ok",
            "version_current",
            "encryption_key_present",
            "ddos_enabled",
            "step_up_active",
        ],
    },
    Category {
        id: "backup",
        domain_scoped: false,
        items: &[
            "data_volume_persistent",
            "encryption_key_backed_up",
            "config_export_available",
            "cert_backup",
        ],
    },
    Category {
        id: "incident",
        domain_scoped: false,
        items: &[
            "error_rate_spike",
            "active_ddos_bans",
            "cert_failures",
            "acme_failures",
            "disk_pressure",
            "recent_failed_logins",
        ],
    },
];

pub fn category(id: &str) -> Option<&'static Category> {
    CATEGORIES.iter().find(|c| c.id == id)
}

/// Items that have an automated fix in principle (applicability in
/// the current state is decided per evaluation).
fn fixable_in_principle(category: &str, item: &str) -> bool {
    matches!(
        (category, item),
        ("security", "ssl_forced" | "hsts" | "block_exploits")
            | (
                "security",
                "cf_ssl_strict" | "cf_always_https" | "cf_min_tls"
            )
            | (
                "performance",
                "http2"
                    | "error_pages_on"
                    | "cf_cache_level"
                    | "compression_on"
                    | "cache_headers_on"
            )
            | ("ssl", "auto_renew_on")
            | ("availability", "health_check_on" | "ddos_protection_on")
            | (
                "cloudflare",
                "ssl_mode" | "cache_settings" | "always_online" | "http3"
            )
            | ("onboarding", "ssl_forced" | "hsts")
            | ("panel", "ddos_enabled")
    )
}

pub fn categories_json() -> Value {
    json!({
        "categories": CATEGORIES.iter().map(|c| json!({
            "id": c.id,
            "domain_scoped": c.domain_scoped,
            "item_count": c.items.len(),
        })).collect::<Vec<_>>(),
    })
}

// ---------- evaluation context ----------

struct Item {
    id: &'static str,
    status: &'static str, // pass | warn | fail | info
    detail: String,
    fixable: bool,
}

fn item(id: &'static str, status: &'static str, detail: String, fixable: bool) -> Item {
    Item {
        id,
        status,
        detail,
        fixable,
    }
}

/// Cloudflare state for the domain's zone, fetched once per
/// evaluation when the category needs it. Every field degrades to
/// None on error — evaluation never fails because Cloudflare did.
#[derive(Default)]
struct CfCtx {
    connected: bool,
    zone_id: Option<String>,
    zone_name: Option<String>,
    settings: Option<Value>,
    tiered_cache: Option<Value>,
    cache_reserve: Option<Value>,
    /// Proxied state of the DNS record matching the domain.
    record_proxied: Option<bool>,
    error: Option<String>,
}

struct Ctx {
    now: i64,
    domain: Option<String>,
    host: Option<ProxyHost>,
    cert: Option<Certificate>,
    settings: Value,
    cf: CfCtx,
    /// Resolved IPs of the domain (dns/onboarding categories).
    resolved: Option<Vec<IpAddr>>,
}

/// Exact or single-label wildcard match, via the data plane's own
/// matcher. The previous hand-rolled `ends_with(parent)` accepted
/// `evilexample.com` for `*.example.com` (the label boundary dot was
/// never checked), so checklists could attribute a host/certificate
/// to a lookalike domain it does not serve.
fn host_matches(host: &ProxyHost, domain: &str) -> bool {
    let domain = domain.to_ascii_lowercase();
    host.domain_names
        .iter()
        .any(|d| crate::model::domain_matches(d, &domain))
}

fn cert_covers(cert: &Certificate, domain: &str) -> bool {
    let domain = domain.to_ascii_lowercase();
    cert.domain_names
        .iter()
        .any(|d| crate::model::domain_matches(d, &domain))
}

async fn build_ctx(st: &AppState, cat: &Category, domain: Option<String>) -> Ctx {
    let settings = st.store.settings_get().unwrap_or_else(|_| json!({}));
    let mut host = None;
    let mut cert = None;
    if let Some(domain) = &domain {
        let hosts: Vec<ProxyHost> = st
            .store
            .list(Kind::ProxyHosts)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|d| serde_json::from_value(d).ok())
            .collect();
        host = hosts.into_iter().find(|h| host_matches(h, domain));
        let certs: Vec<Certificate> = st
            .store
            .list(Kind::Certificates)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|d| serde_json::from_value(d).ok())
            .collect();
        cert = host
            .as_ref()
            .and_then(|h| h.certificate_id)
            .and_then(|id| certs.iter().find(|c| c.id == id).cloned())
            .or_else(|| certs.into_iter().find(|c| cert_covers(c, domain)));
    }
    let needs_cf =
        matches!(cat.id, "security" | "performance" | "dns" | "cloudflare") && domain.is_some();
    let cf = if needs_cf {
        fetch_cf_ctx(st, domain.as_deref().unwrap_or_default()).await
    } else {
        CfCtx::default()
    };
    let resolved = match (cat.id, &domain) {
        ("dns" | "onboarding", Some(d)) => Some(resolve_ips(d).await),
        _ => None,
    };
    Ctx {
        now: now_unix(),
        domain,
        host,
        cert,
        settings,
        cf,
        resolved,
    }
}

// ---------- bounded probes ----------

/// Resolve a hostname to IPs with a 3s budget (system resolver on a
/// blocking thread; empty vec on failure/timeout).
async fn resolve_ips(domain: &str) -> Vec<IpAddr> {
    let domain = domain.to_string();
    let task = tokio::task::spawn_blocking(move || {
        (domain.as_str(), 0u16)
            .to_socket_addrs()
            .map(|addrs| {
                let mut ips: Vec<IpAddr> = addrs.map(|a| a.ip()).collect();
                ips.sort();
                ips.dedup();
                ips
            })
            .unwrap_or_default()
    });
    match tokio::time::timeout(Duration::from_secs(3), task).await {
        Ok(Ok(ips)) => ips,
        _ => Vec::new(),
    }
}

/// Minimal DNS query (TXT/CAA) over UDP against the first resolver
/// in /etc/resolv.conf (fallback 1.1.1.1), 3s budget. Returns the
/// answer record payloads as strings. This exists because the
/// system resolver API cannot ask for TXT/CAA records.
fn dns_query(name: &str, qtype: u16) -> Result<Vec<String>, String> {
    let resolver = std::fs::read_to_string("/etc/resolv.conf")
        .ok()
        .and_then(|c| {
            c.lines()
                .filter_map(|l| l.trim().strip_prefix("nameserver"))
                .filter_map(|rest| rest.trim().parse::<IpAddr>().ok())
                .next()
        })
        .unwrap_or_else(|| IpAddr::from([1, 1, 1, 1]));
    let mut packet = Vec::with_capacity(64);
    packet.extend_from_slice(&[0x50, 0x50]); // id "PP"
    packet.extend_from_slice(&[0x01, 0x00]); // RD
    packet.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("invalid DNS name".into());
        }
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    packet.extend_from_slice(&qtype.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes()); // IN

    let bind: IpAddr = if resolver.is_ipv6() {
        "::".parse().unwrap()
    } else {
        "0.0.0.0".parse().unwrap()
    };
    let sock = UdpSocket::bind((bind, 0)).map_err(|e| e.to_string())?;
    sock.set_read_timeout(Some(Duration::from_secs(3)))
        .map_err(|e| e.to_string())?;
    sock.connect((resolver, 53)).map_err(|e| e.to_string())?;
    sock.send(&packet).map_err(|e| e.to_string())?;
    let mut buf = [0u8; 4096];
    let n = sock.recv(&mut buf).map_err(|e| e.to_string())?;
    parse_dns_answers(&buf[..n], qtype)
}

fn parse_dns_answers(buf: &[u8], qtype: u16) -> Result<Vec<String>, String> {
    if buf.len() < 12 {
        return Err("short DNS response".into());
    }
    let qd = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let an = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let mut pos = 12usize;
    let skip_name = |buf: &[u8], mut pos: usize| -> Result<usize, String> {
        loop {
            let len = *buf.get(pos).ok_or("truncated DNS name")? as usize;
            if len == 0 {
                return Ok(pos + 1);
            }
            if len & 0xC0 == 0xC0 {
                return Ok(pos + 2); // compression pointer ends the name
            }
            pos += 1 + len;
            if pos > buf.len() {
                return Err("truncated DNS name".into());
            }
        }
    };
    for _ in 0..qd {
        pos = skip_name(buf, pos)? + 4;
    }
    let mut out = Vec::new();
    for _ in 0..an {
        pos = skip_name(buf, pos)?;
        if pos + 10 > buf.len() {
            return Err("truncated DNS answer".into());
        }
        let rtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let rdlen = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
        let rdata = buf
            .get(pos + 10..pos + 10 + rdlen)
            .ok_or("truncated DNS rdata")?;
        if rtype == qtype {
            match qtype {
                16 => {
                    // TXT: sequence of length-prefixed strings.
                    let mut text = String::new();
                    let mut i = 0;
                    while i < rdata.len() {
                        let l = rdata[i] as usize;
                        i += 1;
                        let chunk = rdata.get(i..i + l).ok_or("truncated TXT")?;
                        text.push_str(&String::from_utf8_lossy(chunk));
                        i += l;
                    }
                    out.push(text);
                }
                257 => {
                    // CAA: flags, tag-length, tag, value.
                    if rdata.len() >= 2 {
                        let tag_len = rdata[1] as usize;
                        let tag = rdata.get(2..2 + tag_len).unwrap_or_default();
                        let value = rdata.get(2 + tag_len..).unwrap_or_default();
                        out.push(format!(
                            "{} \"{}\"",
                            String::from_utf8_lossy(tag),
                            String::from_utf8_lossy(value)
                        ));
                    }
                }
                _ => {}
            }
        }
        pos += 10 + rdlen;
    }
    Ok(out)
}

async fn dns_records(name: String, qtype: u16) -> Result<Vec<String>, String> {
    let task = tokio::task::spawn_blocking(move || dns_query(&name, qtype));
    match tokio::time::timeout(Duration::from_secs(4), task).await {
        Ok(Ok(r)) => r,
        _ => Err("DNS query timed out".into()),
    }
}

/// Registrable-domain guess (last two labels). Naive for multi-part
/// public suffixes (co.uk etc.) — used only to locate SPF/DMARC/CAA
/// records, and the detail string names the exact name queried.
fn apex_of(domain: &str) -> String {
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() <= 2 {
        domain.to_string()
    } else {
        labels[labels.len() - 2..].join(".")
    }
}

// ---------- Cloudflare access (bounded, read-mostly) ----------
//
// cloudflare.rs keeps its call plumbing private; the checklist
// engine needs zone lookup by domain + settings read/patch, so it
// carries a small client of its own against the same API base with
// the same stored token. Writes go through the curated-settings
// normalization from cloudflare.rs, exactly like the REST patch.

const CF_API_BASE: &str = "https://api.cloudflare.com/client/v4";

fn cf_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("reqwest client builds with rustls")
}

async fn cf_result(
    token: &str,
    method: reqwest::Method,
    path: &str,
    body: Option<Value>,
) -> Result<Value, String> {
    let mut req = cf_client()
        .request(method, format!("{CF_API_BASE}{path}"))
        .bearer_auth(token);
    if let Some(b) = body {
        req = req.json(&b);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("request failed: {e}"))?;
    let parsed: Value = resp
        .json()
        .await
        .map_err(|e| format!("invalid response: {e}"))?;
    if parsed["success"].as_bool() != Some(true) {
        return Err(parsed["errors"][0]["message"]
            .as_str()
            .unwrap_or("unknown error")
            .to_string());
    }
    Ok(parsed["result"].clone())
}

/// Zone id/name whose name is the domain or a parent of it.
async fn cf_find_zone(token: &str, domain: &str) -> Result<Option<(String, String)>, String> {
    let mut best: Option<(String, String)> = None;
    for page in 1..=5 {
        let result = cf_result(
            token,
            reqwest::Method::GET,
            &format!("/zones?per_page=50&page={page}"),
            None,
        )
        .await?;
        let Some(zones) = result.as_array() else {
            break;
        };
        let count = zones.len();
        for z in zones {
            let (Some(id), Some(name)) = (z["id"].as_str(), z["name"].as_str()) else {
                continue;
            };
            let name = name.to_ascii_lowercase();
            if domain == name || domain.ends_with(&format!(".{name}")) {
                if best
                    .as_ref()
                    .map(|(_, n)| name.len() > n.len())
                    .unwrap_or(true)
                {
                    best = Some((id.to_string(), name));
                }
            }
        }
        if count < 50 {
            break;
        }
    }
    Ok(best)
}

async fn cf_zone_settings(token: &str, zid: &str) -> Result<Value, String> {
    let result = cf_result(
        token,
        reqwest::Method::GET,
        &format!("/zones/{zid}/settings"),
        None,
    )
    .await?;
    let mut out = serde_json::Map::new();
    if let Some(items) = result.as_array() {
        for entry in items {
            if let Some(id) = entry["id"].as_str() {
                if let Some(v) = crate::cloudflare::normalize_setting(id, &entry["value"]) {
                    out.insert(id.to_string(), v);
                }
            }
        }
    }
    Ok(Value::Object(out))
}

async fn cf_patch_setting(token: &str, zid: &str, key: &str, value: Value) -> Result<(), String> {
    let wire = crate::cloudflare::denormalize_setting(key, &value)
        .ok_or_else(|| format!("invalid value for Cloudflare setting {key}"))?;
    cf_result(
        token,
        reqwest::Method::PATCH,
        &format!("/zones/{zid}/settings/{key}"),
        Some(json!({ "value": wire })),
    )
    .await?;
    Ok(())
}

async fn fetch_cf_ctx(st: &AppState, domain: &str) -> CfCtx {
    let Some(token) = crate::cloudflare::stored_token(&st.store) else {
        return CfCtx::default();
    };
    let mut ctx = CfCtx {
        connected: true,
        ..Default::default()
    };
    match cf_find_zone(&token, domain).await {
        Ok(Some((zid, zname))) => {
            ctx.zone_id = Some(zid.clone());
            ctx.zone_name = Some(zname);
            let tiered_path = format!("/zones/{zid}/cache/tiered_cache");
            let reserve_path = format!("/zones/{zid}/cache/cache_reserve");
            let records_path = format!("/zones/{zid}/dns_records?per_page=100&name={domain}");
            let (settings, tiered, reserve, records) = tokio::join!(
                cf_zone_settings(&token, &zid),
                cf_result(&token, reqwest::Method::GET, &tiered_path, None),
                cf_result(&token, reqwest::Method::GET, &reserve_path, None),
                cf_result(&token, reqwest::Method::GET, &records_path, None),
            );
            match settings {
                Ok(s) => ctx.settings = Some(s),
                Err(e) => ctx.error = Some(e),
            }
            ctx.tiered_cache = tiered.ok().and_then(|v| {
                if v["value"].is_null() {
                    None
                } else {
                    Some(v["value"].clone())
                }
            });
            ctx.cache_reserve = reserve.ok().and_then(|v| {
                if v["value"].is_null() {
                    None
                } else {
                    Some(v["value"].clone())
                }
            });
            if let Ok(records) = records {
                if let Some(rec) = records.as_array().and_then(|a| {
                    a.iter()
                        .find(|r| matches!(r["type"].as_str(), Some("A" | "AAAA" | "CNAME")))
                }) {
                    ctx.record_proxied = rec["proxied"].as_bool();
                }
            }
        }
        Ok(None) => {}
        Err(e) => ctx.error = Some(e),
    }
    ctx
}

// ---------- shared item helpers ----------

fn no_host(id: &'static str) -> Item {
    item(
        id,
        "info",
        "No proxy host serves this domain yet.".into(),
        false,
    )
}

fn host_flag_item(
    ctx: &Ctx,
    id: &'static str,
    on: bool,
    on_detail: &str,
    off_detail: &str,
) -> Item {
    match &ctx.host {
        None => no_host(id),
        Some(_) if on => item(id, "pass", on_detail.into(), false),
        Some(_) => item(id, "warn", off_detail.into(), true),
    }
}

fn cf_setting_item(
    ctx: &Ctx,
    id: &'static str,
    key: &str,
    good: impl Fn(&Value) -> bool,
    describe: impl Fn(&Value) -> String,
    missing_detail: &str,
) -> Item {
    if !ctx.cf.connected {
        return item(
            id,
            "info",
            "Cloudflare is not connected; connect it on the Cloudflare page to evaluate this."
                .into(),
            false,
        );
    }
    if ctx.cf.zone_id.is_none() {
        return item(
            id,
            "info",
            format!(
                "No Cloudflare zone matches this domain{}.",
                ctx.cf
                    .error
                    .as_ref()
                    .map(|e| format!(" ({e})"))
                    .unwrap_or_default()
            ),
            false,
        );
    }
    match ctx.cf.settings.as_ref().and_then(|s| s.get(key)) {
        Some(v) if good(v) => item(id, "pass", describe(v), false),
        Some(v) => item(id, "warn", describe(v), true),
        None => item(id, "info", missing_detail.into(), false),
    }
}

fn cert_expiry(cert: &Certificate) -> Option<i64> {
    cert.expires_at
        .as_deref()
        .and_then(crate::acme::iso_to_unix)
}

fn perf_runs_for(st: &AppState, domain: &str) -> Vec<Value> {
    st.store
        .perf_runs_list(200)
        .unwrap_or_default()
        .into_iter()
        .filter(|r| {
            r["target_label"]
                .as_str()
                .map(|l| l.to_ascii_lowercase().contains(domain))
                .unwrap_or(false)
        })
        .collect()
}

fn host_request_totals(st: &AppState, domain: &str) -> (i64, i64) {
    let query = |status: Option<&str>| {
        let mut params = HashMap::new();
        params.insert("host".to_string(), domain.to_string());
        if let Some(s) = status {
            params.insert("status".to_string(), s.to_string());
        }
        params.insert("page_size".to_string(), "1".to_string());
        let q = crate::reqlog::RequestLogQuery::from_params(&params);
        st.store
            .request_logs_query(&q)
            .map(|(_, total)| total)
            .unwrap_or(0)
    };
    (query(None), query(Some("5xx")))
}

// ---------- per-category evaluation ----------

fn eval_security(st: &AppState, ctx: &Ctx) -> Vec<Item> {
    let h = ctx.host.as_ref();
    vec![
        match h {
            Some(host) if host.ssl_forced => {
                let domain = ctx.domain.as_deref().unwrap_or_default();
                if crate::certs::usable_for(&st.store.data_dir, host.certificate_id, domain) {
                    item(
                        "ssl_forced",
                        "pass",
                        "HTTP requests are redirected to HTTPS (Force SSL on, certificate usable).".into(),
                        false,
                    )
                } else {
                    item(
                        "ssl_forced",
                        "fail",
                        "Force SSL is on but the attached certificate is not usable for this domain; HTTP is not redirected onto broken TLS. Fix or re-issue the certificate.".into(),
                        false,
                    )
                }
            }
            _ => host_flag_item(
                ctx,
                "ssl_forced",
                false,
                "HTTP requests are redirected to HTTPS (Force SSL on).",
                "Force SSL is off; plain HTTP is served instead of redirecting to HTTPS.",
            ),
        },
        host_flag_item(
            ctx,
            "hsts",
            h.map(|h| h.hsts_enabled).unwrap_or(false),
            "HSTS header is sent; browsers pin this domain to HTTPS.",
            "HSTS is off; browsers are not pinned to HTTPS for this domain.",
        ),
        host_flag_item(
            ctx,
            "block_exploits",
            h.map(|h| h.block_exploits).unwrap_or(false),
            "Common exploit patterns are blocked at the proxy.",
            "Block-exploits filtering is off for this host.",
        ),
        match h {
            None => no_host("access_list_attached"),
            Some(h) => match h.access_list_id {
                Some(id) => item(
                    "access_list_attached",
                    "pass",
                    format!("Access list #{id} restricts who can reach this host."),
                    false,
                ),
                None => item(
                    "access_list_attached",
                    "info",
                    "No access list attached; the host is reachable by anyone. Attach one if this should not be public.".into(),
                    false,
                ),
            },
        },
        match &ctx.cert {
            None => item(
                "cert_valid",
                "fail",
                "No certificate covers this domain; HTTPS cannot be served.".into(),
                false,
            ),
            Some(cert) => {
                let domain = ctx.domain.clone().unwrap_or_default();
                let readiness = crate::certs::readiness(
                    &st.store.data_dir,
                    cert.id,
                    &[domain],
                    crate::acme::RENEWAL_WINDOW_SECS,
                );
                match readiness {
                    crate::certs::CertReadiness::Ready { expires_at }
                    | crate::certs::CertReadiness::ValidDue { expires_at } => {
                        let exp = expires_at
                            .as_deref()
                            .and_then(crate::acme::iso_to_unix)
                            .unwrap_or(ctx.now);
                        item(
                            "cert_valid",
                            "pass",
                            format!(
                                "Certificate #{} ({}) is usable for this domain, valid for {} more day(s).",
                                cert.id,
                                cert.provider,
                                (exp - ctx.now) / 86400
                            ),
                            false,
                        )
                    }
                    crate::certs::CertReadiness::NotValid => item(
                        "cert_valid",
                        "fail",
                        format!(
                            "Certificate #{} is not usable for this domain (missing/expired/broken files, chain, key or SAN); HTTPS cannot be served with it.",
                            cert.id
                        ),
                        false,
                    ),
                }
            }
        },
        cf_setting_item(
            ctx,
            "cf_ssl_strict",
            "ssl",
            |v| v.as_str() == Some("strict"),
            |v| {
                format!(
                    "Cloudflare SSL mode is '{}'; 'strict' (Full Strict) validates the origin certificate.",
                    v.as_str().unwrap_or("?")
                )
            },
            "Cloudflare did not report an SSL mode for this zone.",
        ),
        cf_setting_item(
            ctx,
            "cf_always_https",
            "always_use_https",
            |v| v.as_bool() == Some(true),
            |v| {
                if v.as_bool() == Some(true) {
                    "Cloudflare Always Use HTTPS is on.".into()
                } else {
                    "Cloudflare Always Use HTTPS is off.".into()
                }
            },
            "Cloudflare did not report Always Use HTTPS for this zone.",
        ),
        cf_setting_item(
            ctx,
            "cf_min_tls",
            "min_tls_version",
            |v| matches!(v.as_str(), Some("1.2" | "1.3")),
            |v| {
                format!(
                    "Cloudflare minimum TLS version is {}; 1.2 or higher is recommended.",
                    v.as_str().unwrap_or("?")
                )
            },
            "Cloudflare did not report a minimum TLS version for this zone.",
        ),
    ]
}

fn eval_performance(st: &AppState, ctx: &Ctx) -> Vec<Item> {
    let h = ctx.host.as_ref();
    let domain = ctx.domain.as_deref().unwrap_or_default();
    let runs = perf_runs_for(st, domain);
    vec![
        host_flag_item(
            ctx,
            "http2",
            h.map(|h| h.http2_support).unwrap_or(false),
            "HTTP/2 support is enabled for this host.",
            "HTTP/2 support is off for this host.",
        ),
        match h {
            None => no_host("websocket_if_needed"),
            Some(h) if h.websocket_support => item(
                "websocket_if_needed",
                "pass",
                "WebSocket upgrade support is enabled.".into(),
                false,
            ),
            Some(_) => item(
                "websocket_if_needed",
                "info",
                "WebSocket support is off; enable it only if the upstream uses WebSockets.".into(),
                false,
            ),
        },
        cf_setting_item(
            ctx,
            "cf_cache_level",
            "cache_level",
            |v| v.as_str() == Some("aggressive"),
            |v| {
                format!(
                    "Cloudflare cache level is '{}'; 'aggressive' caches the most static content.",
                    v.as_str().unwrap_or("?")
                )
            },
            "Cloudflare did not report a cache level for this zone.",
        ),
        cf_setting_item(
            ctx,
            "cf_rocket_loader",
            "rocket_loader",
            |_| true, // informational either way; never warn/fix
            |v| {
                if v.as_bool() == Some(true) {
                    "Cloudflare Rocket Loader is on (can break some scripts; verify the site still works).".into()
                } else {
                    "Cloudflare Rocket Loader is off; it can speed up script-heavy pages but may break some scripts, so it is not auto-enabled.".into()
                }
            },
            "Cloudflare did not report Rocket Loader for this zone.",
        ),
        if runs.is_empty() {
            item(
                "perf_baseline_exists",
                "warn",
                "No performance test has been recorded for this domain; run one to set a baseline."
                    .into(),
                false,
            )
        } else {
            let latest = &runs[0];
            item(
                "perf_baseline_exists",
                "pass",
                format!(
                    "{} performance run(s) recorded; latest avg {:.1} ms, p95 {:.1} ms.",
                    runs.len(),
                    latest["avg_ms"].as_f64().unwrap_or(0.0),
                    latest["p95_ms"].as_f64().unwrap_or(0.0)
                ),
                false,
            )
        },
        host_flag_item(
            ctx,
            "error_pages_on",
            h.map(|h| h.error_pages).unwrap_or(false),
            "Branded error pages are served for this host.",
            "Branded error pages are off; visitors get plain error responses.",
        ),
        host_flag_item(
            ctx,
            "compression_on",
            h.map(|h| h.compression_enabled).unwrap_or(false),
            "Upstream responses are compressed (Brotli/gzip) for this host.",
            "Upstream compression is off; responses pass through uncompressed.",
        ),
        host_flag_item(
            ctx,
            "cache_headers_on",
            h.map(|h| h.cache_headers_enabled).unwrap_or(false),
            "Cache headers are injected for hashed assets/HTML when the upstream sends none.",
            "Cache-header injection is off; hashed assets and HTML keep upstream defaults.",
        ),
    ]
}

fn eval_ssl(st: &AppState, ctx: &Ctx) -> Vec<Item> {
    let domain = ctx.domain.as_deref().unwrap_or_default();
    let Some(cert) = &ctx.cert else {
        return vec![
            item(
                "cert_present",
                "fail",
                "No certificate covers this domain.".into(),
                false,
            ),
            item(
                "cert_not_expiring_30d",
                "info",
                "No certificate to check.".into(),
                false,
            ),
            item(
                "auto_renew_on",
                "info",
                "No certificate to renew.".into(),
                false,
            ),
            item(
                "chain_complete",
                "info",
                "No certificate file to inspect.".into(),
                false,
            ),
            item(
                "key_strength",
                "info",
                "No certificate file to inspect.".into(),
                false,
            ),
            item(
                "wildcard_coverage",
                "info",
                "No certificate; a wildcard certificate would cover all subdomains.".into(),
                false,
            ),
        ];
    };
    // Inspect the stored chain file the same way security checks do.
    let path = st.store.data_dir.join(format!("certs/{}.crt", cert.id));
    let (chain_len, key_desc, key_ok, file_error) = match std::fs::read(&path) {
        Ok(pem) => {
            use pingora::tls::{pkey::Id, x509::X509};
            match X509::stack_from_pem(&pem) {
                Ok(chain) if !chain.is_empty() => {
                    let (desc, ok) = match chain[0].public_key() {
                        Ok(pkey) => {
                            let bits = pkey.bits();
                            let (kind, ok) = match pkey.id() {
                                Id::RSA | Id::RSAPSS => ("RSA", bits >= 2048),
                                Id::EC => ("EC", bits >= 224),
                                Id::ED25519 => ("Ed25519", true),
                                Id::ED448 => ("Ed448", true),
                                _ => ("unknown", false),
                            };
                            (format!("{kind} {bits}-bit"), ok)
                        }
                        Err(_) => ("unreadable".to_string(), false),
                    };
                    (Some(chain.len()), desc, ok, None)
                }
                _ => (
                    None,
                    String::new(),
                    false,
                    Some("certificate file is not a valid PEM chain".to_string()),
                ),
            }
        }
        Err(e) => (
            None,
            String::new(),
            false,
            Some(format!("certificate file unreadable: {e}")),
        ),
    };
    let wildcard = cert.domain_names.iter().any(|d| d.starts_with("*."));
    vec![
        item(
            "cert_present",
            "pass",
            format!(
                "Certificate #{} ({}) covers {}.",
                cert.id,
                cert.provider,
                cert.domain_names.join(", ")
            ),
            false,
        ),
        match cert_expiry(cert) {
            Some(exp) => {
                let days = (exp - ctx.now) / 86400;
                if days < 0 {
                    item(
                        "cert_not_expiring_30d",
                        "fail",
                        format!("Certificate expired {} day(s) ago.", -days),
                        false,
                    )
                } else if days <= 30 {
                    item(
                        "cert_not_expiring_30d",
                        "warn",
                        format!("Certificate expires in {days} day(s)."),
                        false,
                    )
                } else {
                    item(
                        "cert_not_expiring_30d",
                        "pass",
                        format!("Certificate is valid for {days} more day(s)."),
                        false,
                    )
                }
            }
            None => item(
                "cert_not_expiring_30d",
                "warn",
                "Certificate has no recorded expiry (not issued yet?).".into(),
                false,
            ),
        },
        if cert.provider == "custom" {
            item(
                "auto_renew_on",
                "info",
                "Custom certificate; auto-renew does not apply — replace it before expiry.".into(),
                false,
            )
        } else if cert.auto_renew {
            item(
                "auto_renew_on",
                "pass",
                "Auto-renew is on; renewal runs before expiry.".into(),
                false,
            )
        } else {
            item(
                "auto_renew_on",
                "warn",
                "Auto-renew is off for this Let's Encrypt certificate.".into(),
                true,
            )
        },
        match (chain_len, &file_error) {
            (Some(n), _) if n >= 2 => item(
                "chain_complete",
                "pass",
                format!("Stored chain has {n} certificate(s) (leaf + intermediates)."),
                false,
            ),
            (Some(_), _) => item(
                "chain_complete",
                "warn",
                "Stored chain holds only the leaf certificate; some clients may fail to build the path.".into(),
                false,
            ),
            (None, Some(e)) => item("chain_complete", "warn", e.clone(), false),
            _ => item("chain_complete", "info", "Chain could not be inspected.".into(), false),
        },
        if key_desc.is_empty() {
            item(
                "key_strength",
                "warn",
                file_error.unwrap_or_else(|| "Key could not be inspected.".into()),
                false,
            )
        } else if key_ok {
            item(
                "key_strength",
                "pass",
                format!("Leaf key is {key_desc}."),
                false,
            )
        } else {
            item(
                "key_strength",
                "warn",
                format!("Leaf key is {key_desc}; RSA below 2048-bit (or EC below 224-bit) is weak."),
                false,
            )
        },
        if wildcard {
            item(
                "wildcard_coverage",
                "pass",
                format!("Wildcard certificate covers subdomains of {}.", apex_of(domain)),
                false,
            )
        } else {
            item(
                "wildcard_coverage",
                "info",
                "Certificate covers named hosts only, not all subdomains.".into(),
                false,
            )
        },
    ]
}

async fn eval_dns(st: &AppState, ctx: &Ctx) -> Vec<Item> {
    let domain = ctx.domain.as_deref().unwrap_or_default();
    let apex = apex_of(domain);
    let resolved = ctx.resolved.clone().unwrap_or_default();
    let (spf, dmarc, caa) = tokio::join!(
        dns_records(apex.clone(), 16),
        dns_records(format!("_dmarc.{apex}"), 16),
        dns_records(apex.clone(), 257),
    );
    let panel = crate::panel::panel_domain_status(&st.store);
    let panel_domain = panel["domain"].as_str().map(str::to_string);
    let points = if resolved.is_empty() {
        item(
            "points_to_this_server",
            "info",
            "Domain does not resolve, so its target cannot be compared.".into(),
            false,
        )
    } else if ctx.cf.record_proxied == Some(true) {
        item(
            "points_to_this_server",
            "info",
            "Domain is Cloudflare-proxied; public DNS shows Cloudflare addresses, not this server."
                .into(),
            false,
        )
    } else {
        match panel_domain {
            Some(pd) if pd != domain => {
                let panel_ips = resolve_ips(&pd).await;
                if panel_ips.is_empty() {
                    item(
                        "points_to_this_server",
                        "info",
                        format!("Panel domain {pd} does not resolve; cannot compare targets."),
                        false,
                    )
                } else if resolved.iter().any(|ip| panel_ips.contains(ip)) {
                    item(
                        "points_to_this_server",
                        "pass",
                        format!(
                            "Domain resolves to {} — same address as the panel domain {pd}.",
                            resolved
                                .iter()
                                .map(|i| i.to_string())
                                .collect::<Vec<_>>()
                                .join(", ")
                        ),
                        false,
                    )
                } else {
                    item(
                        "points_to_this_server",
                        "warn",
                        format!(
                            "Domain resolves to {}, which does not match the panel domain {pd} ({}).",
                            resolved
                                .iter()
                                .map(|i| i.to_string())
                                .collect::<Vec<_>>()
                                .join(", "),
                            panel_ips
                                .iter()
                                .map(|i| i.to_string())
                                .collect::<Vec<_>>()
                                .join(", ")
                        ),
                        false,
                    )
                }
            }
            _ => item(
                "points_to_this_server",
                "info",
                "No panel domain is configured to compare against; verify the A/AAAA record points at this server.".into(),
                false,
            ),
        }
    };
    let txt_item = |id: &'static str,
                    result: &Result<Vec<String>, String>,
                    prefix: &str,
                    queried: &str,
                    present_detail: &str,
                    absent_detail: String|
     -> Item {
        match result {
            Ok(records) => {
                if records
                    .iter()
                    .any(|r| r.to_ascii_lowercase().starts_with(prefix))
                {
                    item(id, "pass", present_detail.into(), false)
                } else {
                    item(id, "warn", absent_detail, false)
                }
            }
            Err(e) => item(
                id,
                "info",
                format!("Could not query TXT records for {queried}: {e}"),
                false,
            ),
        }
    };
    vec![
        if resolved.is_empty() {
            item(
                "resolves",
                "fail",
                format!("{domain} does not resolve to any address."),
                false,
            )
        } else {
            item(
                "resolves",
                "pass",
                format!(
                    "{domain} resolves to {}.",
                    resolved
                        .iter()
                        .map(|i| i.to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                false,
            )
        },
        points,
        match (ctx.cf.connected, ctx.cf.record_proxied) {
            (false, _) => item(
                "cf_proxied_state",
                "info",
                "Cloudflare is not connected; proxied state unknown.".into(),
                false,
            ),
            (true, Some(true)) => item(
                "cf_proxied_state",
                "pass",
                "DNS record is Cloudflare-proxied (orange cloud); Cloudflare serves its own error pages and cache.".into(),
                false,
            ),
            (true, Some(false)) => item(
                "cf_proxied_state",
                "info",
                "DNS record is DNS-only (grey cloud); traffic reaches this server directly.".into(),
                false,
            ),
            (true, None) => item(
                "cf_proxied_state",
                "info",
                "No A/AAAA/CNAME record for this domain was found in the matching Cloudflare zone.".into(),
                false,
            ),
        },
        txt_item(
            "spf_present",
            &spf,
            "v=spf1",
            &apex,
            "SPF record present; mail senders for this domain are declared.",
            format!("No SPF TXT record (v=spf1) found at {apex}; mail from this domain may be flagged as spoofed."),
        ),
        txt_item(
            "dmarc_present",
            &dmarc,
            "v=dmarc1",
            &format!("_dmarc.{apex}"),
            "DMARC record present; mail authentication policy is published.",
            format!("No DMARC TXT record (v=DMARC1) found at _dmarc.{apex}."),
        ),
        match &caa {
            Ok(records) if !records.is_empty() => item(
                "caa_present",
                "pass",
                format!("CAA record(s) present at {apex}: {}.", records.join("; ")),
                false,
            ),
            Ok(_) => item(
                "caa_present",
                "warn",
                format!("No CAA record at {apex}; any CA may issue certificates for this domain."),
                false,
            ),
            Err(e) => item(
                "caa_present",
                "info",
                format!("Could not query CAA records for {apex}: {e}"),
                false,
            ),
        },
    ]
}

async fn eval_availability(st: &AppState, ctx: &Ctx) -> Vec<Item> {
    let domain = ctx.domain.as_deref().unwrap_or_default();
    let h = ctx.host.as_ref();
    let upstream = match h {
        None => no_host("upstream_reachable"),
        Some(host) => {
            let (target_host, target_port) = host
                .upstreams
                .first()
                .map(|u| (u.host.clone(), u.port))
                .unwrap_or_else(|| (host.forward_host.clone(), host.forward_port));
            let allow_private = allow_private_upstreams(st);
            if let Some(e) = crate::validate::forward_target_error(&target_host, allow_private) {
                item(
                    "upstream_reachable",
                    "warn",
                    format!("Upstream probe skipped: {e}"),
                    false,
                )
            } else {
                let probe_host = target_host.clone();
                let task = tokio::task::spawn_blocking(move || {
                    let addrs: Vec<std::net::SocketAddr> = (probe_host.as_str(), target_port)
                        .to_socket_addrs()
                        .map(|a| a.collect())
                        .unwrap_or_default();
                    let mut last_err = "name does not resolve".to_string();
                    for addr in addrs {
                        // Re-check the resolved address at connect
                        // time (DNS-rebinding guard, same as the
                        // data plane).
                        if !allow_private && crate::validate::ip_is_blocked(addr.ip()) {
                            last_err = format!(
                                "{} resolves to a blocked address {}",
                                probe_host,
                                addr.ip()
                            );
                            continue;
                        }
                        match TcpStream::connect_timeout(&addr, Duration::from_secs(3)) {
                            Ok(_) => return Ok(addr),
                            Err(e) => last_err = e.to_string(),
                        }
                    }
                    Err(last_err)
                });
                match tokio::time::timeout(Duration::from_secs(4), task).await {
                    Ok(Ok(Ok(addr))) => item(
                        "upstream_reachable",
                        "pass",
                        format!("Upstream {target_host}:{target_port} accepts TCP connections ({addr})."),
                        false,
                    ),
                    Ok(Ok(Err(e))) => item(
                        "upstream_reachable",
                        "fail",
                        format!("Upstream {target_host}:{target_port} is not reachable: {e}"),
                        false,
                    ),
                    _ => item(
                        "upstream_reachable",
                        "fail",
                        format!("Upstream {target_host}:{target_port} probe timed out."),
                        false,
                    ),
                }
            }
        }
    };
    let (total, errors) = host_request_totals(st, domain);
    vec![
        upstream,
        match h {
            None => no_host("lb_configured"),
            Some(host) if host.upstreams.len() > 1 => item(
                "lb_configured",
                "pass",
                format!(
                    "Load balancer pool of {} upstreams ({}) with failover.",
                    host.upstreams.len(),
                    host.lb_algorithm
                ),
                false,
            ),
            Some(_) => item(
                "lb_configured",
                "info",
                "Single upstream; add pool members for load balancing and failover.".into(),
                false,
            ),
        },
        match h {
            None => no_host("health_check_on"),
            Some(host) if host.upstreams.len() <= 1 => item(
                "health_check_on",
                "info",
                "Active health checks apply to load-balancer pools (more than one upstream).".into(),
                false,
            ),
            Some(host) if host.health_check.enabled => item(
                "health_check_on",
                "pass",
                format!(
                    "Active health checks probe {} every {}s.",
                    host.health_check.path, host.health_check.interval_seconds
                ),
                false,
            ),
            Some(_) => item(
                "health_check_on",
                "warn",
                "Load-balancer pool has no active health checks; dead members are found only by failing requests.".into(),
                true,
            ),
        },
        if total == 0 {
            item(
                "error_rate_24h",
                "info",
                "No requests for this domain in the request log yet.".into(),
                false,
            )
        } else {
            let rate = errors as f64 / total as f64 * 100.0;
            let status = if rate < 5.0 { "pass" } else { "warn" };
            item(
                "error_rate_24h",
                status,
                format!(
                    "{errors} of {total} requests in the retained request log returned 5xx ({rate:.1}%)."
                ),
                false,
            )
        },
        host_flag_item(
            ctx,
            "ddos_protection_on",
            h.map(|h| h.ddos_protection).unwrap_or(false),
            "Per-host DDoS rate limiting is on for this host.",
            "Per-host DDoS protection is off for this host.",
        ),
    ]
}

fn eval_cloudflare(ctx: &Ctx) -> Vec<Item> {
    let connected = if ctx.cf.connected {
        item(
            "connected",
            "pass",
            "Cloudflare API token is configured.".into(),
            false,
        )
    } else {
        item(
            "connected",
            "warn",
            "Cloudflare is not connected; add an API token on the Cloudflare page.".into(),
            false,
        )
    };
    let zone = match (&ctx.cf.zone_id, &ctx.cf.zone_name) {
        (Some(_), Some(name)) => item(
            "zone_found",
            "pass",
            format!("Domain belongs to Cloudflare zone {name}."),
            false,
        ),
        _ if !ctx.cf.connected => item(
            "zone_found",
            "info",
            "Cloudflare is not connected; zone lookup skipped.".into(),
            false,
        ),
        _ => item(
            "zone_found",
            "warn",
            format!(
                "No Cloudflare zone matches this domain{}.",
                ctx.cf
                    .error
                    .as_ref()
                    .map(|e| format!(" ({e})"))
                    .unwrap_or_default()
            ),
            false,
        ),
    };
    let cache = if ctx.cf.zone_id.is_none() {
        item(
            "cache_settings",
            "info",
            "No matching Cloudflare zone; cache settings unknown.".into(),
            false,
        )
    } else {
        let tiered_on = ctx.cf.tiered_cache.as_ref().and_then(|v| v.as_str()) == Some("on");
        let reserve_on = ctx.cf.cache_reserve.as_ref().and_then(|v| v.as_str()) == Some("on");
        if tiered_on {
            item(
                "cache_settings",
                "pass",
                format!(
                    "Tiered Cache is on; Cache Reserve is {}.",
                    if reserve_on { "on" } else { "off" }
                ),
                false,
            )
        } else if ctx.cf.tiered_cache.is_none() && ctx.cf.cache_reserve.is_none() {
            item(
                "cache_settings",
                "info",
                "Cloudflare did not report cache settings for this zone (plan-gated?).".into(),
                false,
            )
        } else {
            item(
                "cache_settings",
                "warn",
                "Tiered Cache is off; enabling it improves cache hit ratio.".into(),
                true,
            )
        }
    };
    vec![
        connected,
        zone,
        cf_setting_item(
            ctx,
            "ssl_mode",
            "ssl",
            |v| matches!(v.as_str(), Some("full" | "strict")),
            |v| {
                format!(
                    "Cloudflare SSL mode is '{}'; 'full' or 'strict' encrypts the origin leg.",
                    v.as_str().unwrap_or("?")
                )
            },
            "Cloudflare did not report an SSL mode for this zone.",
        ),
        cache,
        cf_setting_item(
            ctx,
            "always_online",
            "always_online",
            |v| v.as_bool() == Some(true),
            |v| {
                if v.as_bool() == Some(true) {
                    "Always Online is on; Cloudflare serves a cached copy if the origin is down."
                        .into()
                } else {
                    "Always Online is off.".into()
                }
            },
            "Cloudflare did not report Always Online for this zone.",
        ),
        cf_setting_item(
            ctx,
            "http3",
            "http3",
            |v| v.as_bool() == Some(true),
            |v| {
                if v.as_bool() == Some(true) {
                    "HTTP/3 (QUIC) is enabled at the Cloudflare edge.".into()
                } else {
                    "HTTP/3 (QUIC) is off at the Cloudflare edge.".into()
                }
            },
            "Cloudflare did not report HTTP/3 for this zone.",
        ),
    ]
}

fn eval_onboarding(st: &AppState, ctx: &Ctx) -> Vec<Item> {
    let domain = ctx.domain.as_deref().unwrap_or_default();
    let resolved = ctx.resolved.clone().unwrap_or_default();
    let (total, _) = host_request_totals(st, domain);
    let runs = perf_runs_for(st, domain);
    vec![
        if resolved.is_empty() {
            item(
                "dns_resolves",
                "fail",
                format!("{domain} does not resolve yet; create the A/AAAA record first."),
                false,
            )
        } else {
            item(
                "dns_resolves",
                "pass",
                format!(
                    "{domain} resolves to {}.",
                    resolved
                        .iter()
                        .map(|i| i.to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                false,
            )
        },
        match &ctx.host {
            Some(host) => item(
                "host_exists",
                "pass",
                format!(
                    "Proxy host #{} forwards to {}://{}:{}.",
                    host.id, host.forward_scheme, host.forward_host, host.forward_port
                ),
                false,
            ),
            None => item(
                "host_exists",
                "fail",
                "No proxy host serves this domain; create one.".into(),
                false,
            ),
        },
        match &ctx.cert {
            Some(cert) => match cert_expiry(cert) {
                Some(exp) if exp > ctx.now => item(
                    "cert_issued",
                    "pass",
                    format!("Certificate #{} is issued and valid.", cert.id),
                    false,
                ),
                _ => item(
                    "cert_issued",
                    "warn",
                    format!(
                        "Certificate #{} exists but is not currently valid (pending or expired).",
                        cert.id
                    ),
                    false,
                ),
            },
            None => item(
                "cert_issued",
                "fail",
                "No certificate for this domain; request a Let's Encrypt certificate.".into(),
                false,
            ),
        },
        host_flag_item(
            ctx,
            "ssl_forced",
            ctx.host.as_ref().map(|h| h.ssl_forced).unwrap_or(false),
            "Force SSL redirects HTTP to HTTPS.",
            "Force SSL is off.",
        ),
        host_flag_item(
            ctx,
            "hsts",
            ctx.host.as_ref().map(|h| h.hsts_enabled).unwrap_or(false),
            "HSTS pins browsers to HTTPS.",
            "HSTS is off; enable it once HTTPS is confirmed working.",
        ),
        if total > 0 {
            item(
                "monitoring_seen",
                "pass",
                format!("{total} request(s) for this domain are in the request log."),
                false,
            )
        } else {
            item(
                "monitoring_seen",
                "info",
                "No requests seen for this domain yet; visit it once to confirm routing.".into(),
                false,
            )
        },
        if runs.is_empty() {
            item(
                "perf_test_done",
                "info",
                "No performance test recorded for this domain yet.".into(),
                false,
            )
        } else {
            item(
                "perf_test_done",
                "pass",
                format!("{} performance run(s) recorded.", runs.len()),
                false,
            )
        },
    ]
}

fn eval_panel(st: &AppState, ctx: &Ctx, auth_id: i64) -> Vec<Item> {
    let users = st.store.list_users().unwrap_or_default();
    let admins: Vec<_> = users
        .iter()
        .filter(|u| u.enabled && u.roles.iter().any(|r| r == "admin"))
        .collect();
    let protected = admins.iter().filter(|u| u.totp_enabled).count();
    let panel = crate::panel::panel_domain_status(&st.store);
    let system = crate::api::sysstat::sample();
    let ddos_cfg = crate::ddos::DdosConfig::from_settings(&ctx.settings);
    let retention = crate::store::retention_days(
        &ctx.settings,
        crate::store::REQUEST_LOG_RETENTION_KEY,
        crate::store::DEFAULT_REQUEST_LOG_RETENTION_DAYS,
    );
    let key_path = st.store.data_dir.join("encryption.key");
    let env_key = std::env::var("PPM_ENCRYPTION_KEY")
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false);
    vec![
        if admins.is_empty() {
            item("admin_2fa", "fail", "No enabled administrator account exists.".into(), false)
        } else if protected == admins.len() {
            item(
                "admin_2fa",
                "pass",
                format!("All {} administrator(s) have TOTP enabled.", admins.len()),
                false,
            )
        } else if protected == 0 {
            item(
                "admin_2fa",
                "fail",
                "No administrator has TOTP enabled; enable it in Profile.".into(),
                false,
            )
        } else {
            item(
                "admin_2fa",
                "warn",
                format!("{protected} of {} administrator(s) have TOTP enabled.", admins.len()),
                false,
            )
        },
        match panel["status"].as_str().unwrap_or("unset") {
            "active" => item(
                "panel_https",
                "pass",
                format!(
                    "Panel domain {} is active with HTTPS.",
                    panel["domain"].as_str().unwrap_or("?")
                ),
                false,
            ),
            "pending" => item(
                "panel_https",
                "warn",
                "Panel domain certificate is pending issuance.".into(),
                false,
            ),
            "failed" => item(
                "panel_https",
                "fail",
                format!(
                    "Panel domain setup failed{}.",
                    panel["error"]
                        .as_str()
                        .map(|e| format!(": {e}"))
                        .unwrap_or_default()
                ),
                false,
            ),
            _ => item(
                "panel_https",
                "warn",
                "No panel domain configured; the panel is reachable over plain HTTP on port 81.".into(),
                false,
            ),
        },
        match ctx.settings.get("session_timeout_minutes") {
            Some(v) => match v.as_i64() {
                Some(m) if (1..=1440).contains(&m) => item(
                    "session_timeout",
                    "pass",
                    format!("session_timeout_minutes is configured to {m} minutes."),
                    false,
                ),
                Some(m) => item(
                    "session_timeout",
                    "warn",
                    format!("session_timeout_minutes is {m} minutes; 1440 or less is recommended."),
                    false,
                ),
                None => item(
                    "session_timeout",
                    "warn",
                    "session_timeout_minutes has an invalid value.".into(),
                    false,
                ),
            },
            None => item(
                "session_timeout",
                "info",
                "session_timeout_minutes is not configured; session tokens use the fixed default lifetime.".into(),
                false,
            ),
        },
        if retention == 0 {
            item(
                "log_retention_set",
                "info",
                "Request-log retention is 'keep forever' (the 50,000-row cap still applies).".into(),
                false,
            )
        } else {
            item(
                "log_retention_set",
                "pass",
                format!("Request logs are retained for {retention} day(s)."),
                false,
            )
        },
        {
            let pct = system.host.disk_percent;
            let status = if pct >= 90.0 {
                "fail"
            } else if pct >= 80.0 {
                "warn"
            } else {
                "pass"
            };
            item(
                "disk_ok",
                status,
                format!("Disk usage is {pct:.1}%."),
                false,
            )
        },
        {
            let pct = system.host.mem_percent;
            let status = if pct >= 95.0 {
                "fail"
            } else if pct >= 85.0 {
                "warn"
            } else {
                "pass"
            };
            item(
                "memory_ok",
                status,
                format!("Host memory usage is {pct:.1}%."),
                false,
            )
        },
        item(
            "version_current",
            "info",
            format!(
                "Running version {}; no update check is performed by the panel.",
                env!("CARGO_PKG_VERSION")
            ),
            false,
        ),
        if key_path.exists() {
            item(
                "encryption_key_present",
                "pass",
                "At-rest encryption key file is present in the data directory.".into(),
                false,
            )
        } else if env_key {
            item(
                "encryption_key_present",
                "pass",
                "At-rest encryption key is provided via PPM_ENCRYPTION_KEY.".into(),
                false,
            )
        } else {
            item(
                "encryption_key_present",
                "warn",
                "No encryption key file found in the data directory.".into(),
                false,
            )
        },
        if ddos_cfg.enabled {
            item(
                "ddos_enabled",
                "pass",
                "Global DDoS rate limiting is enabled.".into(),
                false,
            )
        } else {
            item(
                "ddos_enabled",
                "warn",
                "Global DDoS rate limiting is disabled.".into(),
                true,
            )
        },
        {
            let me = users.iter().find(|u| u.id == auth_id);
            match me {
                Some(u) if u.totp_enabled => item(
                    "step_up_active",
                    "pass",
                    "Your account has TOTP; sensitive operations require a step-up code.".into(),
                    false,
                ),
                _ => item(
                    "step_up_active",
                    "info",
                    "Step-up activates when your account enables TOTP two-factor authentication.".into(),
                    false,
                ),
            }
        },
    ]
}

fn eval_backup(st: &AppState, _ctx: &Ctx) -> Vec<Item> {
    let certs_dir = st.store.data_dir.join("certs");
    let cert_files = std::fs::read_dir(&certs_dir)
        .map(|entries| {
            entries
                .flatten()
                .filter(|e| {
                    e.path()
                        .extension()
                        .and_then(|x| x.to_str())
                        .map(|x| x == "crt" || x == "key")
                        .unwrap_or(false)
                })
                .count()
        })
        .unwrap_or(0);
    vec![
        item(
            "data_volume_persistent",
            "info",
            "The panel cannot tell whether its data directory is a persistent volume; make sure /data survives container replacement (named volume or bind mount).".into(),
            false,
        ),
        item(
            "encryption_key_backed_up",
            "warn",
            "Back up the encryption key file together with the database; without it, encrypted chats and secrets cannot be recovered.".into(),
            false,
        ),
        item(
            "config_export_available",
            "info",
            "No built-in configuration export yet; back up the whole data directory (database, certificates, keys).".into(),
            false,
        ),
        item(
            "cert_backup",
            "warn",
            format!(
                "{cert_files} certificate file(s) live in the data directory; include them in backups or re-issuance will be needed after a loss."
            ),
            false,
        ),
    ]
}

fn eval_incident(st: &AppState, ctx: &Ctx) -> Vec<Item> {
    let (total_1h, errors_1h) = st
        .store
        .request_logs_window_stats(ctx.now - 3600)
        .unwrap_or((0, 0));
    let (total_24h, errors_24h) = st
        .store
        .request_logs_window_stats(ctx.now - 86400)
        .unwrap_or((0, 0));
    let rate = |e: i64, t: i64| {
        if t > 0 {
            e as f64 / t as f64 * 100.0
        } else {
            0.0
        }
    };
    let (r1, r24) = (rate(errors_1h, total_1h), rate(errors_24h, total_24h));
    let ddos = crate::ddos::status();
    let bans = ddos["active_bans"].as_array().map(|a| a.len()).unwrap_or(0);
    let certs: Vec<Certificate> = st
        .store
        .list(Kind::Certificates)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|d| serde_json::from_value(d).ok())
        .collect();
    let expired = certs
        .iter()
        .filter(|c| cert_expiry(c).map(|e| e <= ctx.now).unwrap_or(false))
        .count();
    let acme_counts = st.store.acme_status_counts().unwrap_or_default();
    let acme_failed: i64 = acme_counts
        .iter()
        .filter(|(s, _)| s == "failed")
        .map(|(_, n)| *n)
        .sum();
    let acme_active: i64 = acme_counts
        .iter()
        .filter(|(s, _)| matches!(s.as_str(), "queued" | "processing" | "retry"))
        .map(|(_, n)| *n)
        .sum();
    let system = crate::api::sysstat::sample();
    let failed_logins = st
        .store
        .audit_action_count_since("login_2fa_failed", ctx.now - 86400)
        .unwrap_or(0)
        + st.store
            .audit_action_count_since("step_up_failed", ctx.now - 86400)
            .unwrap_or(0);
    vec![
        if total_1h == 0 {
            item(
                "error_rate_spike",
                "info",
                "No requests in the last hour.".into(),
                false,
            )
        } else if r1 >= 20.0 || (r1 >= 5.0 && r1 > r24 * 2.0) {
            item(
                "error_rate_spike",
                "fail",
                format!(
                    "5xx rate is {r1:.1}% in the last hour ({errors_1h}/{total_1h}) vs {r24:.1}% over 24h."
                ),
                false,
            )
        } else if r1 >= 5.0 {
            item(
                "error_rate_spike",
                "warn",
                format!("5xx rate is {r1:.1}% in the last hour ({errors_1h}/{total_1h})."),
                false,
            )
        } else {
            item(
                "error_rate_spike",
                "pass",
                format!("5xx rate is {r1:.1}% in the last hour ({errors_1h}/{total_1h})."),
                false,
            )
        },
        if bans == 0 {
            item(
                "active_ddos_bans",
                "pass",
                "No active DDoS bans.".into(),
                false,
            )
        } else {
            item(
                "active_ddos_bans",
                "warn",
                format!("{bans} IP(s) are currently banned by DDoS protection."),
                false,
            )
        },
        if expired == 0 {
            item(
                "cert_failures",
                "pass",
                "No expired certificates.".into(),
                false,
            )
        } else {
            item(
                "cert_failures",
                "fail",
                format!("{expired} certificate(s) are expired."),
                false,
            )
        },
        if acme_failed > 0 {
            item(
                "acme_failures",
                "warn",
                format!(
                    "{acme_failed} ACME request(s) failed; {acme_active} still active. Check the certificate's ACME status."
                ),
                false,
            )
        } else {
            item(
                "acme_failures",
                "pass",
                format!("No failed ACME requests; {acme_active} active."),
                false,
            )
        },
        {
            let pct = system.host.disk_percent;
            let status = if pct >= 90.0 {
                "fail"
            } else if pct >= 80.0 {
                "warn"
            } else {
                "pass"
            };
            item(
                "disk_pressure",
                status,
                format!("Disk usage is {pct:.1}%."),
                false,
            )
        },
        if failed_logins == 0 {
            item(
                "recent_failed_logins",
                "pass",
                "No failed two-factor logins in the last 24 hours.".into(),
                false,
            )
        } else if failed_logins >= 10 {
            item(
                "recent_failed_logins",
                "warn",
                format!("{failed_logins} failed two-factor/step-up attempts in the last 24 hours."),
                false,
            )
        } else {
            item(
                "recent_failed_logins",
                "info",
                format!(
                    "{failed_logins} failed two-factor/step-up attempt(s) in the last 24 hours."
                ),
                false,
            )
        },
    ]
}

// ---------- evaluate / apply ----------

type ApiErr = (StatusCode, Json<Value>);

fn resolve_domain(cat: &Category, domain: Option<&str>) -> Result<Option<String>, ApiErr> {
    if !cat.domain_scoped {
        return Ok(None);
    }
    let domain = domain
        .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|d| !d.is_empty())
        .ok_or_else(|| bad("domain query parameter is required for this checklist"))?;
    crate::validate::domain_name(&domain).map_err(|e| bad(&e))?;
    Ok(Some(domain))
}

pub async fn evaluate(
    st: &AppState,
    auth_id: i64,
    category_id: &str,
    domain: Option<&str>,
) -> Result<Value, ApiErr> {
    let cat = category(category_id)
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "unknown checklist category"))?;
    let domain = resolve_domain(cat, domain)?;
    let work = async {
        let ctx = build_ctx(st, cat, domain.clone()).await;
        let items = match cat.id {
            "security" => eval_security(st, &ctx),
            "performance" => eval_performance(st, &ctx),
            "ssl" => eval_ssl(st, &ctx),
            "dns" => eval_dns(st, &ctx).await,
            "availability" => eval_availability(st, &ctx).await,
            "cloudflare" => eval_cloudflare(&ctx),
            "onboarding" => eval_onboarding(st, &ctx),
            "panel" => eval_panel(st, &ctx, auth_id),
            "backup" => eval_backup(st, &ctx),
            "incident" => eval_incident(st, &ctx),
            _ => Vec::new(),
        };
        items
    };
    // Hard budget: evaluation must never hang the panel.
    let items = tokio::time::timeout(Duration::from_secs(10), work)
        .await
        .map_err(|_| {
            err(
                StatusCode::GATEWAY_TIMEOUT,
                "checklist evaluation timed out",
            )
        })?;
    let mut summary = json!({ "pass": 0, "warn": 0, "fail": 0, "info": 0 });
    for it in &items {
        summary[it.status] = json!(summary[it.status].as_i64().unwrap_or(0) + 1);
    }
    Ok(json!({
        "category": cat.id,
        "domain": domain,
        "summary": summary,
        "items": items.iter().map(|it| json!({
            "id": it.id,
            "status": it.status,
            "detail": it.detail,
            "fixable": it.fixable,
        })).collect::<Vec<_>>(),
    }))
}

/// Set one boolean flag on the domain's proxy host through the same
/// validated update path as the REST API.
fn fix_host_flag(st: &AppState, ctx: &Ctx, field: &str, value: Value) -> Result<String, String> {
    let host = ctx
        .host
        .as_ref()
        .ok_or_else(|| "no proxy host serves this domain".to_string())?;
    for _attempt in 0..4 {
        let existing = st
            .store
            .get(Kind::ProxyHosts, host.id)?
            .ok_or_else(|| "proxy host no longer exists".to_string())?;
        let mut doc = existing.clone();
        doc[field] = value.clone();
        let mut prepared = prepare(
            Kind::ProxyHosts,
            doc,
            Some(&existing),
            allow_private_upstreams(st),
        )?;
        reconcile_pending_after_host_edit(st, &mut prepared);
        let enabled = prepared["enabled"].as_bool().unwrap_or(true);
        let _guard = st.store.lock_mutations();
        if st
            .store
            .update_cas(Kind::ProxyHosts, host.id, &existing, &prepared, enabled)?
        {
            st.store.write_snapshot()?;
            return Ok(format!("Set {field} on proxy host #{}.", host.id));
        }
    }
    Err("proxy host changed concurrently; retry".to_string())
}

async fn fix_cf_setting(
    st: &AppState,
    ctx: &Ctx,
    key: &str,
    value: Value,
) -> Result<String, String> {
    let token = crate::cloudflare::stored_token(&st.store)
        .ok_or_else(|| "Cloudflare is not connected".to_string())?;
    let zid = ctx
        .cf
        .zone_id
        .as_deref()
        .ok_or_else(|| "no Cloudflare zone matches this domain".to_string())?;
    cf_patch_setting(&token, zid, key, value.clone()).await?;
    Ok(format!(
        "Set Cloudflare zone setting {key} = {value} on zone {}.",
        ctx.cf.zone_name.as_deref().unwrap_or(zid)
    ))
}

async fn apply_one(
    st: &AppState,
    ctx: &Ctx,
    category_id: &str,
    item_id: &str,
) -> Result<String, String> {
    match (category_id, item_id) {
        ("security" | "onboarding", "ssl_forced") => {
            // Never force HTTPS onto a host with no certificate
            // attached: that redirects visitors to a broken TLS
            // endpoint. One-click SSL attaches first, then forces.
            match ctx.host.as_ref() {
                Some(host)
                    if crate::certs::usable_for(
                        &st.store.data_dir,
                        host.certificate_id,
                        ctx.domain.as_deref().unwrap_or_default(),
                    ) =>
                {
                    fix_host_flag(st, ctx, "ssl_forced", json!(true))
                }
                _ => Err(
                    "no usable certificate attached yet; request one-click SSL first; Force SSL applies after successful issuance"
                        .to_string(),
                ),
            }
        }
        ("security" | "onboarding", "hsts") => fix_host_flag(st, ctx, "hsts_enabled", json!(true)),
        ("security", "block_exploits") => fix_host_flag(st, ctx, "block_exploits", json!(true)),
        ("security", "cf_ssl_strict") => fix_cf_setting(st, ctx, "ssl", json!("strict")).await,
        ("security", "cf_always_https") => {
            fix_cf_setting(st, ctx, "always_use_https", json!(true)).await
        }
        ("security", "cf_min_tls") => {
            fix_cf_setting(st, ctx, "min_tls_version", json!("1.2")).await
        }
        ("performance", "http2") => fix_host_flag(st, ctx, "http2_support", json!(true)),
        ("performance", "error_pages_on") => fix_host_flag(st, ctx, "error_pages", json!(true)),
        ("performance", "compression_on") => {
            fix_host_flag(st, ctx, "compression_enabled", json!(true))
        }
        ("performance", "cache_headers_on") => {
            fix_host_flag(st, ctx, "cache_headers_enabled", json!(true))
        }
        ("performance", "cf_cache_level") => {
            fix_cf_setting(st, ctx, "cache_level", json!("aggressive")).await
        }
        ("ssl", "auto_renew_on") => {
            let cert = ctx
                .cert
                .as_ref()
                .ok_or_else(|| "no certificate covers this domain".to_string())?;
            if cert.provider == "custom" {
                return Err("custom certificates cannot auto-renew".to_string());
            }
            for _attempt in 0..4 {
                let existing = st
                    .store
                    .get(Kind::Certificates, cert.id)?
                    .ok_or_else(|| "certificate no longer exists".to_string())?;
                let mut doc = existing.clone();
                doc["auto_renew"] = json!(true);
                let prepared = prepare(
                    Kind::Certificates,
                    doc,
                    Some(&existing),
                    allow_private_upstreams(st),
                )?;
                let _guard = st.store.lock_mutations();
                if st
                    .store
                    .update_cas(Kind::Certificates, cert.id, &existing, &prepared, true)?
                {
                    st.store.write_snapshot()?;
                    return Ok(format!("Enabled auto-renew on certificate #{}.", cert.id));
                }
            }
            Err("certificate changed concurrently; retry".to_string())
        }
        ("availability", "health_check_on") => {
            let host = ctx
                .host
                .as_ref()
                .ok_or_else(|| "no proxy host serves this domain".to_string())?;
            if host.upstreams.len() <= 1 {
                return Err(
                    "active health checks need a load-balancer pool (more than one upstream)"
                        .to_string(),
                );
            }
            let mut hc = serde_json::to_value(&host.health_check).unwrap_or_else(|_| json!({}));
            hc["enabled"] = json!(true);
            fix_host_flag(st, ctx, "health_check", hc)
        }
        ("availability", "ddos_protection_on") => {
            fix_host_flag(st, ctx, "ddos_protection", json!(true))
        }
        ("cloudflare", "ssl_mode") => fix_cf_setting(st, ctx, "ssl", json!("strict")).await,
        ("cloudflare", "always_online") => {
            fix_cf_setting(st, ctx, "always_online", json!(true)).await
        }
        ("cloudflare", "http3") => fix_cf_setting(st, ctx, "http3", json!(true)).await,
        ("cloudflare", "cache_settings") => {
            let token = crate::cloudflare::stored_token(&st.store)
                .ok_or_else(|| "Cloudflare is not connected".to_string())?;
            let zid = ctx
                .cf
                .zone_id
                .as_deref()
                .ok_or_else(|| "no Cloudflare zone matches this domain".to_string())?;
            cf_result(
                &token,
                reqwest::Method::PATCH,
                &format!("/zones/{zid}/cache/tiered_cache"),
                Some(json!({ "value": "on" })),
            )
            .await?;
            Ok(format!(
                "Enabled Tiered Cache on zone {}.",
                ctx.cf.zone_name.as_deref().unwrap_or(zid)
            ))
        }
        ("panel", "ddos_enabled") => {
            let doc = st.store.settings_mutate(|doc| {
                doc.as_object_mut()
                    .expect("settings doc is an object")
                    .insert("ddos_enabled".to_string(), json!(true));
                Ok(())
            })?;
            crate::ddos::apply_settings(&doc);
            Ok("Enabled global DDoS rate limiting.".into())
        }
        _ => Err("not fixable".to_string()),
    }
}

pub async fn apply(
    st: &AppState,
    auth_id: i64,
    category_id: &str,
    domain: Option<&str>,
    items: &[String],
) -> Result<Value, ApiErr> {
    let cat = category(category_id)
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "unknown checklist category"))?;
    let domain = resolve_domain(cat, domain)?;
    if items.is_empty() {
        return Err(bad("items must not be empty"));
    }
    if items.len() > 32 {
        return Err(bad("items: at most 32 per apply"));
    }
    let ctx = build_ctx(st, cat, domain).await;
    let mut results = Vec::new();
    for item_id in items {
        let result = if !cat.items.contains(&item_id.as_str()) {
            json!({ "id": item_id, "ok": false, "detail": "unknown item" })
        } else if !fixable_in_principle(cat.id, item_id) {
            json!({ "id": item_id, "ok": false, "detail": "not fixable" })
        } else {
            match apply_one(st, &ctx, cat.id, item_id).await {
                Ok(detail) => json!({ "id": item_id, "ok": true, "detail": detail }),
                Err(detail) => json!({ "id": item_id, "ok": false, "detail": detail }),
            }
        };
        results.push(result);
    }
    st.store.audit(auth_id, "checklist_apply", "checklists", 0);
    Ok(json!({ "results": results }))
}

// ---------- HTTP handlers (admin-only) ----------

pub async fn list_h(State(_st): State<Arc<AppState>>, auth: AuthUser) -> ApiResult {
    require_admin(&auth)?;
    Ok(Json(categories_json()))
}

pub async fn evaluate_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
    Path(category_id): Path<String>,
    Query(params): Query<HashMap<String, String>>,
) -> ApiResult {
    require_admin(&auth)?;
    let domain = params.get("domain").map(String::as_str);
    Ok(Json(evaluate(&st, auth.id, &category_id, domain).await?))
}

pub async fn apply_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
    Path(category_id): Path<String>,
    Json(body): Json<Value>,
) -> ApiResult {
    require_admin(&auth)?;
    let domain = body["domain"].as_str();
    let items: Vec<String> = body["items"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    if body["items"].as_array().map(|a| a.len()).unwrap_or(0) != items.len() {
        return Err(bad("items must be an array of item id strings"));
    }
    Ok(Json(
        apply(&st, auth.id, &category_id, domain, &items).await?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Store;
    #[test]
    fn wildcard_matching_requires_label_boundary() {
        let host: ProxyHost = serde_json::from_value(json!({
            "id": 1, "domain_names": ["*.example.com"],
            "forward_scheme": "http", "forward_host": "127.0.0.1",
            "forward_port": 3000, "certificate_id": null,
            "access_list_id": null
        }))
        .unwrap();
        let cert: Certificate = serde_json::from_value(json!({
            "id": 1, "domain_names": ["*.example.com"],
            "provider": "custom", "expires_at": null
        }))
        .unwrap();
        for domain in ["app.example.com", "APP.EXAMPLE.COM"] {
            assert!(host_matches(&host, domain), "{domain}");
            assert!(cert_covers(&cert, domain), "{domain}");
        }
        for domain in [
            "evilexample.com",
            "example.com",
            "a.b.example.com",
            "app.example.com.evil.com",
            "notexample.com",
        ] {
            assert!(!host_matches(&host, domain), "{domain} must not match");
            assert!(!cert_covers(&cert, domain), "{domain} must not be covered");
        }
    }

    fn test_state(tag: &str) -> (Arc<AppState>, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "ppm-checklists-test-{}-{}",
            tag,
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = Arc::new(Store::open(&dir).unwrap());
        (
            Arc::new(AppState {
                store,
                jwt_secret: "test-secret".to_string(),
                login_limiter: crate::api::LoginLimiter::new(),
                totp_limiter: crate::api::TotpLimiter::new(),
                step_up: crate::stepup::StepUpState::new(),
            }),
            dir,
        )
    }

    /// Seed an admin, a proxy host for a.example.com (all hardening
    /// flags off) and a Let's Encrypt certificate with auto-renew
    /// off. Returns (admin_id, host_id, cert_id).
    fn seed(st: &AppState) -> (i64, i64, i64) {
        let hash = crate::auth::hash_password("password-9-chars").unwrap();
        let admin_id = st
            .store
            .create_user("admin@x.com", "Admin", &hash, &["admin".to_string()])
            .unwrap();
        st.store
            .settings_put(&json!({ "allow_private_upstreams": true }))
            .unwrap();
        let cert_doc = prepare(
            Kind::Certificates,
            json!({
                "domain_names": ["a.example.com"],
                "provider": "letsencrypt",
                "expires_at": "2099-01-01T00:00:00Z",
                "auto_renew": false,
            }),
            None,
            true,
        )
        .unwrap();
        let cert_id = st
            .store
            .insert(Kind::Certificates, &cert_doc, true)
            .unwrap();
        st.store.patch_id(Kind::Certificates, cert_id).unwrap();
        // Real usable pair (fixture A covers a.example.com) so
        // readiness-based checks see a valid certificate.
        std::fs::create_dir_all(st.store.data_dir.join("certs")).unwrap();
        std::fs::write(
            st.store.data_dir.join(format!("certs/{cert_id}.crt")),
            crate::fixtures::CERT_A,
        )
        .unwrap();
        std::fs::write(
            st.store.data_dir.join(format!("certs/{cert_id}.key")),
            crate::fixtures::KEY_A,
        )
        .unwrap();
        let host_doc = prepare(
            Kind::ProxyHosts,
            json!({
                "domain_names": ["a.example.com"],
                "forward_scheme": "http",
                "forward_host": "127.0.0.1",
                "forward_port": 8080,
                "certificate_id": cert_id,
                "ssl_forced": false,
                "hsts_enabled": false,
                "block_exploits": false,
                "http2_support": false,
                "access_list_id": null,
                "enabled": true,
            }),
            None,
            true,
        )
        .unwrap();
        let host_id = st.store.insert(Kind::ProxyHosts, &host_doc, true).unwrap();
        st.store.patch_id(Kind::ProxyHosts, host_id).unwrap();
        (admin_id, host_id, cert_id)
    }

    fn status_of(report: &Value, id: &str) -> String {
        report["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["id"] == id)
            .unwrap_or_else(|| panic!("item {id} missing"))["status"]
            .as_str()
            .unwrap()
            .to_string()
    }

    fn fixable_of(report: &Value, id: &str) -> bool {
        report["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["id"] == id)
            .unwrap_or_else(|| panic!("item {id} missing"))["fixable"]
            .as_bool()
            .unwrap()
    }

    #[test]
    fn category_item_matrix_is_complete_and_unique() {
        assert_eq!(CATEGORIES.len(), 10);
        let mut seen = std::collections::HashSet::new();
        for cat in CATEGORIES {
            assert!(seen.insert(cat.id), "duplicate category {}", cat.id);
            assert!(!cat.items.is_empty());
            let mut items = std::collections::HashSet::new();
            for item_id in cat.items {
                assert!(
                    items.insert(*item_id),
                    "duplicate item {item_id} in {}",
                    cat.id
                );
            }
        }
        let listed = categories_json();
        assert_eq!(listed["categories"].as_array().unwrap().len(), 10);
        for entry in listed["categories"].as_array().unwrap() {
            let cat = category(entry["id"].as_str().unwrap()).unwrap();
            assert_eq!(entry["domain_scoped"], json!(cat.domain_scoped));
            assert_eq!(entry["item_count"], json!(cat.items.len()));
        }
        // DNS/backup/incident never auto-fix anything.
        for cat_id in ["dns", "backup", "incident"] {
            for item_id in category(cat_id).unwrap().items {
                assert!(
                    !fixable_in_principle(cat_id, item_id),
                    "{cat_id}/{item_id} must not be fixable"
                );
            }
        }
    }

    #[tokio::test]
    async fn evaluate_security_and_apply_ssl_forced_fix() {
        let (st, dir) = test_state("security");
        let (admin_id, host_id, _cert_id) = seed(&st);

        let report = evaluate(&st, admin_id, "security", Some("a.example.com"))
            .await
            .unwrap();
        assert_eq!(report["category"], "security");
        assert_eq!(report["domain"], "a.example.com");
        assert_eq!(report["items"].as_array().unwrap().len(), 8);
        assert_eq!(status_of(&report, "ssl_forced"), "warn");
        assert!(fixable_of(&report, "ssl_forced"));
        assert_eq!(status_of(&report, "cert_valid"), "pass");
        assert_eq!(status_of(&report, "access_list_attached"), "info");
        // Cloudflare not connected: info, never fixable.
        assert_eq!(status_of(&report, "cf_ssl_strict"), "info");
        assert!(!fixable_of(&report, "cf_ssl_strict"));
        let summary = &report["summary"];
        let total: i64 = ["pass", "warn", "fail", "info"]
            .iter()
            .map(|k| summary[k].as_i64().unwrap())
            .sum();
        assert_eq!(total, 8);

        // Apply the fix; the stored host must actually change.
        let applied = apply(
            &st,
            admin_id,
            "security",
            Some("a.example.com"),
            &["ssl_forced".to_string()],
        )
        .await
        .unwrap();
        assert_eq!(applied["results"][0]["ok"], json!(true));
        let host = st.store.get(Kind::ProxyHosts, host_id).unwrap().unwrap();
        assert_eq!(host["ssl_forced"], json!(true));

        // Re-evaluation now passes and is no longer fixable.
        let report = evaluate(&st, admin_id, "security", Some("a.example.com"))
            .await
            .unwrap();
        assert_eq!(status_of(&report, "ssl_forced"), "pass");
        assert!(!fixable_of(&report, "ssl_forced"));

        // Audit row written.
        let audit = st.store.audit_list(10).unwrap();
        assert!(audit.iter().any(|a| a["action"] == "checklist_apply"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn apply_rejects_non_fixable_and_unknown_items() {
        let (st, dir) = test_state("apply-reject");
        let (admin_id, _host_id, _cert_id) = seed(&st);
        let applied = apply(
            &st,
            admin_id,
            "security",
            Some("a.example.com"),
            &[
                "cert_valid".to_string(),
                "nope".to_string(),
                "cf_ssl_strict".to_string(),
            ],
        )
        .await
        .unwrap();
        let results = applied["results"].as_array().unwrap();
        assert_eq!(results[0]["ok"], json!(false));
        assert_eq!(results[0]["detail"], "not fixable");
        assert_eq!(results[1]["ok"], json!(false));
        assert_eq!(results[1]["detail"], "unknown item");
        // Fixable in principle but Cloudflare is not connected.
        assert_eq!(results[2]["ok"], json!(false));
        assert!(results[2]["detail"]
            .as_str()
            .unwrap()
            .contains("not connected"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn ssl_auto_renew_fix_and_panel_ddos_fix() {
        let (st, dir) = test_state("ssl-panel");
        let (admin_id, _host_id, cert_id) = seed(&st);

        let report = evaluate(&st, admin_id, "ssl", Some("a.example.com"))
            .await
            .unwrap();
        assert_eq!(status_of(&report, "cert_present"), "pass");
        assert_eq!(status_of(&report, "auto_renew_on"), "warn");
        assert!(fixable_of(&report, "auto_renew_on"));

        let applied = apply(
            &st,
            admin_id,
            "ssl",
            Some("a.example.com"),
            &["auto_renew_on".to_string()],
        )
        .await
        .unwrap();
        assert_eq!(applied["results"][0]["ok"], json!(true));
        let cert = st.store.get(Kind::Certificates, cert_id).unwrap().unwrap();
        assert_eq!(cert["auto_renew"], json!(true));

        // Panel: disable DDoS in settings, evaluate, fix.
        let mut doc = st.store.settings_get().unwrap();
        doc["ddos_enabled"] = json!(false);
        st.store.settings_put(&doc).unwrap();
        let report = evaluate(&st, admin_id, "panel", None).await.unwrap();
        assert_eq!(report["domain"], Value::Null);
        assert_eq!(status_of(&report, "ddos_enabled"), "warn");
        assert!(fixable_of(&report, "ddos_enabled"));
        assert_eq!(status_of(&report, "admin_2fa"), "fail");
        let applied = apply(&st, admin_id, "panel", None, &["ddos_enabled".to_string()])
            .await
            .unwrap();
        assert_eq!(applied["results"][0]["ok"], json!(true));
        assert_eq!(
            st.store.settings_get().unwrap()["ddos_enabled"],
            json!(true)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn domain_required_for_scoped_and_unknown_category_404() {
        let (st, dir) = test_state("domain-required");
        let (admin_id, _h, _c) = seed(&st);
        let e = evaluate(&st, admin_id, "security", None).await.unwrap_err();
        assert_eq!(e.0, StatusCode::BAD_REQUEST);
        let e = evaluate(&st, admin_id, "security", Some("not a domain"))
            .await
            .unwrap_err();
        assert_eq!(e.0, StatusCode::BAD_REQUEST);
        let e = evaluate(&st, admin_id, "nope", None).await.unwrap_err();
        assert_eq!(e.0, StatusCode::NOT_FOUND);
        // Global categories evaluate without a domain.
        for cat_id in ["panel", "backup", "incident"] {
            let report = evaluate(&st, admin_id, cat_id, None).await.unwrap();
            assert_eq!(
                report["items"].as_array().unwrap().len(),
                category(cat_id).unwrap().items.len()
            );
        }
        // Onboarding sees the seeded host/cert.
        let report = evaluate(&st, admin_id, "onboarding", Some("a.example.com"))
            .await
            .unwrap();
        assert_eq!(status_of(&report, "host_exists"), "pass");
        assert_eq!(status_of(&report, "cert_issued"), "pass");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dns_answer_parser_txt_and_caa() {
        // Hand-built response: one question, one TXT answer with a
        // compression pointer, one CAA answer.
        let mut pkt = vec![0x50, 0x50, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0];
        // question: example.com TXT IN
        pkt.extend_from_slice(&[7]);
        pkt.extend_from_slice(b"example");
        pkt.extend_from_slice(&[3]);
        pkt.extend_from_slice(b"com");
        pkt.extend_from_slice(&[0, 0, 16, 0, 1]);
        // answer 1: pointer to offset 12, TXT, ttl 300
        let txt = b"v=spf1 -all";
        pkt.extend_from_slice(&[0xC0, 0x0C, 0, 16, 0, 1, 0, 0, 1, 44]);
        pkt.extend_from_slice(&((txt.len() + 1) as u16).to_be_bytes());
        pkt.push(txt.len() as u8);
        pkt.extend_from_slice(txt);
        // answer 2: pointer, CAA issue "letsencrypt.org"
        let caa_value = b"letsencrypt.org";
        pkt.extend_from_slice(&[0xC0, 0x0C, 1, 1, 0, 1, 0, 0, 1, 44]);
        pkt.extend_from_slice(&((2 + 5 + caa_value.len()) as u16).to_be_bytes());
        pkt.extend_from_slice(&[0, 5]);
        pkt.extend_from_slice(b"issue");
        pkt.extend_from_slice(caa_value);

        assert_eq!(
            parse_dns_answers(&pkt, 16).unwrap(),
            vec!["v=spf1 -all".to_string()]
        );
        assert_eq!(
            parse_dns_answers(&pkt, 257).unwrap(),
            vec!["issue \"letsencrypt.org\"".to_string()]
        );
        assert!(parse_dns_answers(&[0u8; 4], 16).is_err());
    }

    #[test]
    fn apex_guess() {
        assert_eq!(apex_of("example.com"), "example.com");
        assert_eq!(apex_of("www.example.com"), "example.com");
        assert_eq!(apex_of("a.b.example.com"), "example.com");
    }
}
