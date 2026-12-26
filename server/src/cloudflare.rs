//! Cloudflare control plane: manage a Cloudflare account from the
//! panel (zones, DNS records, curated zone settings, cache purge and
//! cache settings) so the owner never has to log into cloudflare.com.
//!
//! The API token lives in the settings document under `cf_api_token`
//! and is NEVER returned by any endpoint — status exposes only the
//! last four characters. All outbound calls go to
//! `https://api.cloudflare.com/client/v4` with the bearer token, from
//! a single shared client, only when a panel endpoint is hit (no
//! background tasks, no polling). The zones list carries a 60-second
//! in-memory cache; everything else is fetched live.
//!
//! Every handler here is admin-only (see api.rs `require_admin`).

use crate::api::{bad, err, prepare, require_admin, ApiResult, AuthUser};
use crate::store::{Kind, Store};
use crate::validate;
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

pub const TOKEN_KEY: &str = "cf_api_token";
const API_BASE: &str = "https://api.cloudflare.com/client/v4";
const ZONES_CACHE_TTL: Duration = Duration::from_secs(60);

// ---------- token storage ----------

/// The stored Cloudflare API token, if one is configured.
pub fn stored_token(store: &Store) -> Option<String> {
    let s = store.settings_get().ok()?;
    s.get(TOKEN_KEY)
        .and_then(|v| v.as_str())
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
}

/// Merge (or remove, on `None`) the token key in the settings
/// document, preserving every other setting.
fn store_token(store: &Store, token: Option<&str>) -> Result<(), String> {
    let token = token.map(str::to_string);
    store.settings_mutate(|s| {
        let obj = s.as_object_mut().expect("settings doc is an object");
        match &token {
            Some(t) => {
                obj.insert(TOKEN_KEY.to_string(), json!(t));
            }
            None => {
                obj.remove(TOKEN_KEY);
            }
        }
        Ok(())
    })?;
    Ok(())
}

/// Display form of a token: bullets + last 4 characters only.
pub fn mask_token(token: &str) -> String {
    let tail: String = token
        .chars()
        .rev()
        .take(4)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("\u{2022}\u{2022}\u{2022}\u{2022}{tail}")
}

// ---------- HTTP client + Cloudflare call plumbing ----------

fn client() -> reqwest::Client {
    crate::outbound::client_for("cloudflare", Duration::from_secs(15), false)
}

type CfResult = Result<Value, (StatusCode, Json<Value>)>;

fn cf_unavailable(msg: &str) -> (StatusCode, Json<Value>) {
    err(StatusCode::BAD_GATEWAY, &format!("cloudflare: {msg}"))
}

/// One call against the Cloudflare API. On success returns the full
/// response body (callers pick `result` / `result_info`); a Cloudflare
/// error envelope or a transport failure becomes 502
/// `{"error": "cloudflare: <message>"}`.
async fn cf_call(
    token: &str,
    method: reqwest::Method,
    path: &str,
    body: Option<Value>,
) -> CfResult {
    let url = format!("{API_BASE}{path}");
    let send = |c: reqwest::Client| {
        let mut req = c.request(method.clone(), &url).bearer_auth(token);
        if let Some(b) = &body { req = req.json(b); }
        req.send()
    };
    let resp = match send(client()).await {
        Ok(r) => r,
        Err(e) if crate::outbound::proxy_active("cloudflare") && (e.is_timeout() || e.is_connect()) => {
            log::warn!("cloudflare via proxy failed ({e}); retrying direct");
            send(crate::outbound::direct_client(Duration::from_secs(15), false)).await
                .map_err(|e| cf_unavailable(&format!("request failed: {e}")))?
        }
        Err(e) => return Err(cf_unavailable(&format!("request failed: {e}"))),
    };
    let parsed: Value = resp
        .json()
        .await
        .map_err(|e| cf_unavailable(&format!("invalid response: {e}")))?;
    if parsed["success"].as_bool() != Some(true) {
        let msg = parsed["errors"][0]["message"]
            .as_str()
            .unwrap_or("unknown error")
            .to_string();
        return Err(cf_unavailable(&msg));
    }
    Ok(parsed)
}

/// Like `cf_call`, but an API-level rejection (Cloudflare answered with
/// success=false) is reported distinctly from a transport failure, so
/// the token-verify path can map a rejected token to 400 invalid_token
/// instead of a misleading 502.
async fn cf_call_checked(
    token: &str,
    method: reqwest::Method,
    path: &str,
    body: Option<Value>,
) -> Result<Value, CfCheckError> {
    let url = format!("{API_BASE}{path}");
    let send = |c: reqwest::Client| {
        let mut req = c.request(method.clone(), &url).bearer_auth(token);
        if let Some(b) = &body { req = req.json(b); }
        req.send()
    };
    let resp = match send(client()).await {
        Ok(r) => r,
        Err(e) if crate::outbound::proxy_active("cloudflare") && (e.is_timeout() || e.is_connect()) => {
            send(crate::outbound::direct_client(Duration::from_secs(15), false)).await
                .map_err(|e| CfCheckError::Transport(e.to_string()))?
        }
        Err(e) => return Err(CfCheckError::Transport(e.to_string())),
    };
    let parsed: Value = resp
        .json()
        .await
        .map_err(|e| CfCheckError::Transport(e.to_string()))?;
    if parsed["success"].as_bool() != Some(true) {
        let msg = parsed["errors"][0]["message"]
            .as_str()
            .unwrap_or("unknown error")
            .to_string();
        return Err(CfCheckError::Api(msg));
    }
    Ok(parsed)
}

enum CfCheckError {
    /// Cloudflare answered and rejected the request (e.g. bad token).
    Api(String),
    /// The request never completed (network, timeout, bad body).
    Transport(String),
}

/// `cf_call` reduced to the `result` field.
async fn cf_result(
    token: &str,
    method: reqwest::Method,
    path: &str,
    body: Option<Value>,
) -> CfResult {
    Ok(cf_call(token, method, path, body).await?["result"].clone())
}

fn token_or_400(store: &Store) -> Result<String, (StatusCode, Json<Value>)> {
    stored_token(store).ok_or_else(|| bad("cloudflare_not_connected"))
}
/// Cloudflare zone/record/certificate ids are opaque hex strings.
/// Same rule as the AI tools' `arg_cf_id` (ai.rs): at most 64 chars
/// of `[A-Za-z0-9_-]`. Anything else (slashes, dots, `%`, `?`, `#`,
/// whitespace, empty) is refused with 400 before any outbound call,
/// so a path parameter can never rewrite the API path the stored
/// token is sent to.
fn valid_cf_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn require_cf_id(id: &str) -> Result<(), (StatusCode, Json<Value>)> {
    if valid_cf_id(id) {
        Ok(())
    } else {
        Err(bad("invalid_cloudflare_id"))
    }
}

// ---------- status / token ----------

/// Verify a token against Cloudflare; returns the account email when
/// it can be fetched cheaply alongside (one extra `/user` call).
async fn verify_token(token: &str) -> Result<Option<String>, (StatusCode, Json<Value>)> {
    let body = cf_call_checked(token, reqwest::Method::GET, "/user/tokens/verify", None)
        .await
        .map_err(|e| match e {
            CfCheckError::Api(_) => bad("invalid_token"),
            CfCheckError::Transport(m) => cf_unavailable(&format!("request failed: {m}")),
        })?;
    let result = &body["result"];
    if result["status"].as_str() != Some("active") {
        return Err(bad("invalid_token"));
    }
    let email = cf_result(token, reqwest::Method::GET, "/user", None)
        .await
        .ok()
        .and_then(|u| u["email"].as_str().map(|s| s.to_string()));
    Ok(email)
}

async fn status_json(store: &Store) -> Value {
    match stored_token(store) {
        None => json!({ "connected": false, "token_masked": null, "account_email": null }),
        Some(token) => {
            let masked = mask_token(&token);
            match verify_token(&token).await {
                Ok(email) => json!({
                    "connected": true,
                    "token_masked": masked,
                    "account_email": email,
                }),
                Err(_) => json!({
                    "connected": false,
                    "token_masked": masked,
                    "account_email": null,
                }),
            }
        }
    }
}

pub async fn status_h(State(st): State<Arc<crate::api::AppState>>, auth: AuthUser) -> ApiResult {
    require_admin(&auth)?;
    Ok(Json(status_json(&st.store).await))
}

pub async fn token_put_h(
    State(st): State<Arc<crate::api::AppState>>,
    auth: AuthUser,
    Json(body): Json<Value>,
) -> ApiResult {
    require_admin(&auth)?;
    let token = body["token"].as_str().unwrap_or("").trim().to_string();
    if token.is_empty() {
        return Err(bad("invalid_token"));
    }
    // Verify first; only a token Cloudflare accepts is ever stored.
    verify_token(&token).await?;
    store_token(&st.store, Some(&token)).map_err(|e| bad(&e))?;
    ZONES_CACHE.lock().unwrap().take();
    st.store
        .audit(auth.id, "cloudflare_token_set", "cloudflare", 0);
    Ok(Json(status_json(&st.store).await))
}

pub async fn token_delete_h(
    State(st): State<Arc<crate::api::AppState>>,
    auth: AuthUser,
) -> ApiResult {
    require_admin(&auth)?;
    store_token(&st.store, None).map_err(|e| bad(&e))?;
    ZONES_CACHE.lock().unwrap().take();
    st.store
        .audit(auth.id, "cloudflare_token_remove", "cloudflare", 0);
    Ok(Json(json!({ "connected": false })))
}

// ---------- zones ----------

struct ZonesCache {
    at: Instant,
    token: String,
    zones: Vec<Value>,
}

static ZONES_CACHE: Mutex<Option<ZonesCache>> = Mutex::new(None);

/// Drop the cached zones list (panel cache-clear action, see perf.rs).
pub(crate) fn clear_zones_cache() {
    ZONES_CACHE.lock().unwrap().take();
}

fn map_zone(z: &Value) -> Value {
    json!({
        "id": z["id"].clone(),
        "name": z["name"].clone(),
        "status": z["status"].clone(),
        "plan": z["plan"]["name"].clone(),
    })
}

/// Zones for the account, following pagination up to 5 pages of 50.
async fn fetch_zones(token: &str) -> Result<Vec<Value>, (StatusCode, Json<Value>)> {
    let mut out = Vec::new();
    for page in 1..=5 {
        let body = cf_call(
            token,
            reqwest::Method::GET,
            &format!("/zones?per_page=50&page={page}"),
            None,
        )
        .await?;
        if let Some(items) = body["result"].as_array() {
            out.extend(items.iter().map(map_zone));
        }
        let total_pages = body["result_info"]["total_pages"].as_u64().unwrap_or(1);
        if (page as u64) >= total_pages {
            break;
        }
    }
    Ok(out)
}

pub async fn zones_h(State(st): State<Arc<crate::api::AppState>>, auth: AuthUser) -> ApiResult {
    require_admin(&auth)?;
    let token = token_or_400(&st.store)?;
    {
        let cache = ZONES_CACHE.lock().unwrap();
        if let Some(c) = cache.as_ref() {
            if c.token == token && c.at.elapsed() < ZONES_CACHE_TTL {
                return Ok(Json(json!(c.zones)));
            }
        }
    }
    let zones = fetch_zones(&token).await?;
    *ZONES_CACHE.lock().unwrap() = Some(ZonesCache {
        at: Instant::now(),
        token,
        zones: zones.clone(),
    });
    Ok(Json(json!(zones)))
}

// ---------- DNS records ----------

const DNS_TYPES: [&str; 9] = ["A", "AAAA", "CNAME", "MX", "TXT", "SRV", "CAA", "NS", "PTR"];

/// Validate (and normalize to uppercase) a DNS record type.
pub fn valid_dns_type(raw: &str) -> Option<String> {
    let up = raw.trim().to_ascii_uppercase();
    DNS_TYPES.contains(&up.as_str()).then_some(up)
}

fn map_record(r: &Value) -> Value {
    json!({
        "id": r["id"].clone(),
        "type": r["type"].clone(),
        "name": r["name"].clone(),
        "content": r["content"].clone(),
        "ttl": r["ttl"].clone(),
        "proxied": r["proxied"].as_bool().unwrap_or(false),
        "priority": r["priority"].clone(),
    })
}

/// Build the Cloudflare record payload from a panel request body.
/// `type` is validated against the supported set; optional fields are
/// forwarded only when present.
fn dns_payload(body: &Value) -> Result<Value, (StatusCode, Json<Value>)> {
    let ty = body["type"]
        .as_str()
        .and_then(valid_dns_type)
        .ok_or_else(|| bad("invalid_dns_type"))?;
    let name = body["name"].as_str().unwrap_or("");
    let content = body["content"].as_str().unwrap_or("");
    if name.is_empty() || content.is_empty() {
        return Err(bad("dns_name_and_content_required"));
    }
    let mut out = json!({ "type": ty, "name": name, "content": content });
    for key in ["ttl", "proxied", "priority"] {
        if !body[key].is_null() {
            out[key] = body[key].clone();
        }
    }
    Ok(out)
}

pub async fn dns_list_h(
    State(st): State<Arc<crate::api::AppState>>,
    auth: AuthUser,
    Path(zid): Path<String>,
) -> ApiResult {
    require_admin(&auth)?;
    require_cf_id(&zid)?;
    let token = token_or_400(&st.store)?;
    let result = cf_result(
        &token,
        reqwest::Method::GET,
        &format!("/zones/{zid}/dns_records?per_page=100"),
        None,
    )
    .await?;
    let records: Vec<Value> = result
        .as_array()
        .map(|items| items.iter().map(map_record).collect())
        .unwrap_or_default();
    Ok(Json(json!(records)))
}

pub async fn dns_create_h(
    State(st): State<Arc<crate::api::AppState>>,
    auth: AuthUser,
    Path(zid): Path<String>,
    Json(body): Json<Value>,
) -> ApiResult {
    require_admin(&auth)?;
    require_cf_id(&zid)?;
    let token = token_or_400(&st.store)?;
    let payload = dns_payload(&body)?;
    let created = cf_result(
        &token,
        reqwest::Method::POST,
        &format!("/zones/{zid}/dns_records"),
        Some(payload),
    )
    .await?;
    st.store
        .audit(auth.id, "cloudflare_dns_create", "cloudflare", 0);
    Ok(Json(map_record(&created)))
}

pub async fn dns_update_h(
    State(st): State<Arc<crate::api::AppState>>,
    auth: AuthUser,
    Path((zid, rid)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> ApiResult {
    require_admin(&auth)?;
    require_cf_id(&zid)?;
    require_cf_id(&rid)?;
    let token = token_or_400(&st.store)?;
    let payload = dns_payload(&body)?;
    let updated = cf_result(
        &token,
        reqwest::Method::PUT,
        &format!("/zones/{zid}/dns_records/{rid}"),
        Some(payload),
    )
    .await?;
    st.store
        .audit(auth.id, "cloudflare_dns_update", "cloudflare", 0);
    Ok(Json(map_record(&updated)))
}

pub async fn dns_delete_h(
    State(st): State<Arc<crate::api::AppState>>,
    auth: AuthUser,
    Path((zid, rid)): Path<(String, String)>,
) -> ApiResult {
    require_admin(&auth)?;
    require_cf_id(&zid)?;
    require_cf_id(&rid)?;
    let token = token_or_400(&st.store)?;
    cf_result(
        &token,
        reqwest::Method::DELETE,
        &format!("/zones/{zid}/dns_records/{rid}"),
        None,
    )
    .await?;
    st.store
        .audit(auth.id, "cloudflare_dns_delete", "cloudflare", 0);
    Ok(Json(json!({ "ok": true })))
}

// ---------- curated zone settings ----------

/// The curated zone settings the panel exposes. Anything outside this
/// list is rejected on write and ignored on read, so plan-gated or
/// unknown settings never break the page.
pub const CURATED_SETTINGS: [&str; 17] = [
    "ssl",
    "always_use_https",
    "automatic_https_rewrites",
    "min_tls_version",
    "tls_1_3",
    "opportunistic_encryption",
    "security_level",
    "challenge_ttl",
    "browser_check",
    "hotlink_protection",
    "cache_level",
    "browser_cache_ttl",
    "development_mode",
    "always_online",
    "websockets",
    "http3",
    "rocket_loader",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SettingKind {
    Bool,
    Number,
    Text,
}

fn setting_kind(key: &str) -> Option<SettingKind> {
    if !CURATED_SETTINGS.contains(&key) {
        return None;
    }
    Some(match key {
        "always_use_https"
        | "automatic_https_rewrites"
        | "opportunistic_encryption"
        | "browser_check"
        | "hotlink_protection"
        | "development_mode"
        | "always_online"
        | "websockets"
        | "http3"
        | "rocket_loader" => SettingKind::Bool,
        "challenge_ttl" | "browser_cache_ttl" => SettingKind::Number,
        // The remaining curated keys (ssl, min_tls_version, tls_1_3,
        // security_level, cache_level) are string enums.
        _ => SettingKind::Text,
    })
}

/// Normalize a raw Cloudflare setting value to a plain JSON value:
/// "on"/"off" become booleans for bool settings, numbers pass through,
/// strings pass through (e.g. tls_1_3 may legitimately be "zrt").
/// Unknown keys and type mismatches yield `None` (the key is omitted).
pub fn normalize_setting(key: &str, raw: &Value) -> Option<Value> {
    match setting_kind(key)? {
        SettingKind::Bool => match raw {
            Value::Bool(b) => Some(json!(b)),
            Value::String(s) if s == "on" => Some(json!(true)),
            Value::String(s) if s == "off" => Some(json!(false)),
            _ => None,
        },
        SettingKind::Number => raw.as_number().map(|n| json!(n)),
        SettingKind::Text => raw.as_str().map(|s| json!(s)),
    }
}

/// Convert a panel-supplied value back to the Cloudflare wire form:
/// booleans become "on"/"off", numbers and strings pass through.
/// Unknown keys and type mismatches yield `None` (rejected as 400).
pub fn denormalize_setting(key: &str, value: &Value) -> Option<Value> {
    match setting_kind(key)? {
        SettingKind::Bool => match value {
            Value::Bool(true) => Some(json!("on")),
            Value::Bool(false) => Some(json!("off")),
            Value::String(s) if s == "on" || s == "off" => Some(json!(s)),
            _ => None,
        },
        SettingKind::Number => value.as_number().map(|n| json!(n)),
        SettingKind::Text => value.as_str().map(|s| json!(s)),
    }
}

pub async fn settings_get_h(
    State(st): State<Arc<crate::api::AppState>>,
    auth: AuthUser,
    Path(zid): Path<String>,
) -> ApiResult {
    require_admin(&auth)?;
    require_cf_id(&zid)?;
    let token = token_or_400(&st.store)?;
    let result = cf_result(
        &token,
        reqwest::Method::GET,
        &format!("/zones/{zid}/settings"),
        None,
    )
    .await?;
    let mut out = serde_json::Map::new();
    if let Some(items) = result.as_array() {
        for item in items {
            let Some(id) = item["id"].as_str() else {
                continue;
            };
            if let Some(v) = normalize_setting(id, &item["value"]) {
                out.insert(id.to_string(), v);
            }
        }
    }
    Ok(Json(Value::Object(out)))
}

pub async fn settings_patch_h(
    State(st): State<Arc<crate::api::AppState>>,
    auth: AuthUser,
    Path((zid, key)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> ApiResult {
    require_admin(&auth)?;
    require_cf_id(&zid)?;
    let token = token_or_400(&st.store)?;
    let wire = denormalize_setting(&key, &body["value"])
        .ok_or_else(|| bad("invalid_setting_key_or_value"))?;
    let result = cf_result(
        &token,
        reqwest::Method::PATCH,
        &format!("/zones/{zid}/settings/{key}"),
        Some(json!({ "value": wire })),
    )
    .await?;
    st.store
        .audit(auth.id, "cloudflare_setting_change", "cloudflare", 0);
    let value = normalize_setting(&key, &result["value"])
        .unwrap_or_else(|| normalize_setting(&key, &body["value"]).unwrap_or(Value::Null));
    Ok(Json(json!({ "key": key, "value": value })))
}

// ---------- cache: purge + cache settings ----------

pub async fn purge_h(
    State(st): State<Arc<crate::api::AppState>>,
    auth: AuthUser,
    Path(zid): Path<String>,
    Json(body): Json<Value>,
) -> ApiResult {
    require_admin(&auth)?;
    require_cf_id(&zid)?;
    let token = token_or_400(&st.store)?;
    let payload = if body["everything"].as_bool() == Some(true) {
        json!({ "purge_everything": true })
    } else if let Some(files) = body["files"].as_array() {
        if files.is_empty() || files.iter().any(|f| !f.is_string()) {
            return Err(bad("nothing_to_purge"));
        }
        json!({ "files": files })
    } else {
        return Err(bad("nothing_to_purge"));
    };
    cf_result(
        &token,
        reqwest::Method::POST,
        &format!("/zones/{zid}/purge_cache"),
        Some(payload),
    )
    .await?;
    st.store.audit(auth.id, "cloudflare_purge", "cloudflare", 0);
    Ok(Json(json!({ "ok": true })))
}

/// One cache feature value ("on"/"off" string), or null when the API
/// errors — e.g. the feature is gated behind a higher plan.
async fn cache_feature(token: &str, zid: &str, feature: &str) -> Option<Value> {
    let result = cf_result(
        token,
        reqwest::Method::GET,
        &format!("/zones/{zid}/cache/{feature}"),
        None,
    )
    .await
    .ok()?;
    match &result["value"] {
        Value::Null => None,
        v => Some(v.clone()),
    }
}

async fn cache_settings_json(token: &str, zid: &str) -> Value {
    json!({
        "tiered_cache": cache_feature(token, zid, "tiered_cache").await.unwrap_or(Value::Null),
        "cache_reserve": cache_feature(token, zid, "cache_reserve").await.unwrap_or(Value::Null),
    })
}

pub async fn cache_settings_get_h(
    State(st): State<Arc<crate::api::AppState>>,
    auth: AuthUser,
    Path(zid): Path<String>,
) -> ApiResult {
    require_admin(&auth)?;
    require_cf_id(&zid)?;
    let token = token_or_400(&st.store)?;
    Ok(Json(cache_settings_json(&token, &zid).await))
}

pub async fn cache_settings_patch_h(
    State(st): State<Arc<crate::api::AppState>>,
    auth: AuthUser,
    Path(zid): Path<String>,
    Json(body): Json<Value>,
) -> ApiResult {
    require_admin(&auth)?;
    require_cf_id(&zid)?;
    let token = token_or_400(&st.store)?;
    let mut touched = false;
    for (field, feature) in [
        ("tiered_cache", "tiered_cache"),
        ("cache_reserve", "cache_reserve"),
    ] {
        if !body[field].is_null() {
            cf_result(
                &token,
                reqwest::Method::PATCH,
                &format!("/zones/{zid}/cache/{feature}"),
                Some(json!({ "value": body[field] })),
            )
            .await?;
            touched = true;
        }
    }
    if !touched {
        return Err(bad("nothing_to_update"));
    }
    st.store
        .audit(auth.id, "cloudflare_setting_change", "cloudflare", 0);
    Ok(Json(cache_settings_json(&token, &zid).await))
}

// ---------- Origin CA certificates ----------
//
// Cloudflare Origin CA issues certificates that only Cloudflare's
// edge trusts — exactly right for the origin leg behind the CDN.
// The keypair and CSR are generated locally (rcgen); the private
// key never leaves this server except in the one create response
// when the operator chooses not to install it into the panel.
// Token permission required: Zone -> SSL and Certificates -> Edit
// (Read for listing). A permission rejection surfaces through the
// usual 502 `cloudflare: <message>` mapping.

const ORIGIN_VALIDITY_DAYS: [i64; 7] = [7, 30, 90, 365, 730, 1095, 5475];

fn map_origin_cert(c: &Value) -> Value {
    json!({
        "id": c["id"].clone(),
        "hostnames": c["hostnames"].clone(),
        "expires_on": c["expires_on"].clone(),
        "request_type": c["request_type"].clone(),
    })
}

/// Generate a fresh keypair and a CSR covering `hostnames`.
/// `key_type` is "rsa" (2048-bit) or "ecc" (P-256), matching
/// Cloudflare's origin-rsa / origin-ecc request types.
/// Returns (csr_pem, key_pem). The key is returned to the caller
/// only; it is never logged or stored by this function.
pub(crate) fn generate_csr(
    hostnames: &[String],
    key_type: &str,
) -> Result<(String, String), String> {
    let key_pair = match key_type {
        "rsa" => {
            rcgen::KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, rcgen::RsaKeySize::_2048)
        }
        "ecc" => rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256),
        _ => return Err("invalid_key_type".to_string()),
    }
    .map_err(|e| format!("key generation failed: {e}"))?;
    let mut params = rcgen::CertificateParams::new(hostnames.to_vec())
        .map_err(|e| format!("csr parameters rejected: {e}"))?;
    if let Some(first) = hostnames.first() {
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, first.clone());
    }
    let csr = params
        .serialize_request(&key_pair)
        .map_err(|e| format!("csr signing failed: {e}"))?;
    let csr_pem = csr.pem().map_err(|e| format!("csr encoding failed: {e}"))?;
    Ok((csr_pem, key_pair.serialize_pem()))
}

pub async fn origin_certs_list_h(
    State(st): State<Arc<crate::api::AppState>>,
    auth: AuthUser,
    Path(zid): Path<String>,
) -> ApiResult {
    require_admin(&auth)?;
    require_cf_id(&zid)?;
    let token = token_or_400(&st.store)?;
    let result = cf_result(
        &token,
        reqwest::Method::GET,
        &format!("/certificates?zone_id={zid}"),
        None,
    )
    .await?;
    let certs: Vec<Value> = result
        .as_array()
        .map(|items| items.iter().map(map_origin_cert).collect())
        .unwrap_or_default();
    Ok(Json(json!(certs)))
}

pub async fn origin_certs_create_h(
    State(st): State<Arc<crate::api::AppState>>,
    auth: AuthUser,
    Path(zid): Path<String>,
    Json(body): Json<Value>,
) -> ApiResult {
    require_admin(&auth)?;
    require_cf_id(&zid)?;
    let token = token_or_400(&st.store)?;

    let hostnames: Vec<String> = body["hostnames"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|h| h.as_str().map(|s| s.trim().to_ascii_lowercase()))
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    if hostnames.is_empty() || hostnames.len() > 100 {
        return Err(bad("hostnames_required"));
    }
    for hostname in &hostnames {
        validate::domain_name(hostname).map_err(|_| bad("invalid_hostname"))?;
    }
    let validity_days = body["validity_days"].as_i64().unwrap_or(5475);
    if !ORIGIN_VALIDITY_DAYS.contains(&validity_days) {
        return Err(bad("invalid_validity_days"));
    }
    let key_type = body["key_type"].as_str().unwrap_or("rsa").to_string();
    if !["rsa", "ecc"].contains(&key_type.as_str()) {
        return Err(bad("invalid_key_type"));
    }
    let install = body["install"].as_bool().unwrap_or(false);
    let request_type = if key_type == "ecc" {
        "origin-ecc"
    } else {
        "origin-rsa"
    };

    // RSA key generation is CPU work; keep it off the async workers.
    let csr_hostnames = hostnames.clone();
    let csr_key_type = key_type.clone();
    let (csr_pem, key_pem) =
        tokio::task::spawn_blocking(move || generate_csr(&csr_hostnames, &csr_key_type))
            .await
            .map_err(|e| bad(&format!("key generation task failed: {e}")))?
            .map_err(|e| bad(&e))?;

    let created = cf_result(
        &token,
        reqwest::Method::POST,
        "/certificates",
        Some(json!({
            "hostnames": hostnames,
            "requested_validity": validity_days,
            "request_type": request_type,
            "csr": csr_pem,
        })),
    )
    .await?;
    let _ = zid; // hostnames scope the certificate; zone id is the panel's context
    let cert_pem = created["certificate"].as_str().unwrap_or("").to_string();
    let mut out = map_origin_cert(&created);
    out["hostnames"] = json!(hostnames);

    if install {
        // Same validation path as a custom-certificate upload:
        // prepare() validates domains/provider and derives
        // expires_at from the PEM; the certificate write plan verifies the
        // key matches the leaf and writes the key mode 0600.
        let doc_body = json!({
            "domain_names": hostnames,
            "provider": "custom",
            "cert_pem": cert_pem,
            "key_pem": key_pem,
            "auto_renew": false,
        });
        let installed = (|| -> Result<i64, String> {
            let doc = prepare(Kind::Certificates, doc_body.clone(), None, false)?;
            let plan = crate::api::plan_certificate_write(&st, None, None, &doc, &doc_body)?;
            let enabled = doc["enabled"].as_bool().unwrap_or(true);
            let _guard = st.store.lock_mutations();
            let id = st.store.insert_with_id(Kind::Certificates, &doc, enabled)?;
            if let Err(e) =
                crate::api::apply_certificate_write(&st, id, &plan, "cloudflare origin certificate")
            {
                let _ = st.store.delete(Kind::Certificates, id);
                let _ = std::fs::remove_file(st.store.data_dir.join(format!("certs/{id}.crt")));
                let _ = std::fs::remove_file(st.store.data_dir.join(format!("certs/{id}.key")));
                let _ = st.store.write_snapshot();
                return Err(e);
            }
            st.store.write_snapshot()?;
            Ok(id)
        })();
        match installed {
            Ok(certificate_id) => {
                st.store.audit(
                    auth.id,
                    "cloudflare_origin_cert_create",
                    "cloudflare",
                    certificate_id,
                );
                st.store
                    .audit(auth.id, "create", "certificates", certificate_id);
                out["certificate_id"] = json!(certificate_id);
                out["installed"] = json!(true);
                return Ok(Json(out));
            }
            Err(e) => {
                // The certificate exists at Cloudflare and this is
                // the only copy of its key: hand both back instead
                // of losing them to an install failure.
                st.store
                    .audit(auth.id, "cloudflare_origin_cert_create", "cloudflare", 0);
                out["installed"] = json!(false);
                out["install_error"] = json!(e);
                out["cert_pem"] = json!(cert_pem);
                out["key_pem"] = json!(key_pem);
                return Ok(Json(out));
            }
        }
    }

    st.store
        .audit(auth.id, "cloudflare_origin_cert_create", "cloudflare", 0);
    out["installed"] = json!(false);
    out["cert_pem"] = json!(cert_pem);
    out["key_pem"] = json!(key_pem);
    Ok(Json(out))
}

pub async fn origin_certs_delete_h(
    State(st): State<Arc<crate::api::AppState>>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> ApiResult {
    require_admin(&auth)?;
    require_cf_id(&id)?;
    let token = token_or_400(&st.store)?;
    cf_result(
        &token,
        reqwest::Method::DELETE,
        &format!("/certificates/{id}"),
        None,
    )
    .await?;
    st.store
        .audit(auth.id, "cloudflare_origin_cert_revoke", "cloudflare", 0);
    Ok(Json(json!({ "ok": true })))
}

// ---------- tests ----------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn curated_list_matches_the_contract() {
        // The 17 keys of the panel contract, no more, no fewer: the
        // public constant and the kind table must agree exactly.
        let contract = [
            "ssl",
            "always_use_https",
            "automatic_https_rewrites",
            "min_tls_version",
            "tls_1_3",
            "opportunistic_encryption",
            "security_level",
            "challenge_ttl",
            "browser_check",
            "hotlink_protection",
            "cache_level",
            "browser_cache_ttl",
            "development_mode",
            "always_online",
            "websockets",
            "http3",
            "rocket_loader",
        ];
        assert_eq!(CURATED_SETTINGS.len(), contract.len());
        for key in contract {
            assert!(CURATED_SETTINGS.contains(&key), "constant missing {key}");
            assert!(setting_kind(key).is_some(), "kind table missing {key}");
        }
    }

    #[test]
    fn normalize_bool_on_off() {
        assert_eq!(
            normalize_setting("always_use_https", &json!("on")),
            Some(json!(true))
        );
        assert_eq!(
            normalize_setting("always_use_https", &json!("off")),
            Some(json!(false))
        );
        assert_eq!(
            normalize_setting("development_mode", &json!(true)),
            Some(json!(true))
        );
        // A bool setting fed a string enum value is omitted, not guessed.
        assert_eq!(normalize_setting("http3", &json!("zrt")), None);
    }

    #[test]
    fn normalize_number_passthrough() {
        assert_eq!(
            normalize_setting("browser_cache_ttl", &json!(14400)),
            Some(json!(14400))
        );
        assert_eq!(
            normalize_setting("challenge_ttl", &json!(1800)),
            Some(json!(1800))
        );
        // Numbers do not accept strings.
        assert_eq!(
            normalize_setting("browser_cache_ttl", &json!("14400")),
            None
        );
    }

    #[test]
    fn normalize_text_passthrough() {
        assert_eq!(
            normalize_setting("ssl", &json!("full")),
            Some(json!("full"))
        );
        assert_eq!(
            normalize_setting("tls_1_3", &json!("zrt")),
            Some(json!("zrt"))
        );
        assert_eq!(
            normalize_setting("min_tls_version", &json!("1.2")),
            Some(json!("1.2"))
        );
    }

    #[test]
    fn unknown_keys_are_rejected() {
        assert_eq!(normalize_setting("minify", &json!("on")), None);
        assert_eq!(denormalize_setting("minify", &json!(true)), None);
        assert_eq!(normalize_setting("", &json!("on")), None);
    }

    #[test]
    fn denormalize_bool_round_trip() {
        assert_eq!(
            denormalize_setting("websockets", &json!(true)),
            Some(json!("on"))
        );
        assert_eq!(
            denormalize_setting("websockets", &json!(false)),
            Some(json!("off"))
        );
        assert_eq!(
            denormalize_setting("websockets", &json!("on")),
            Some(json!("on"))
        );
        // Wrong type for a bool setting is rejected.
        assert_eq!(denormalize_setting("websockets", &json!(3)), None);
        assert_eq!(
            denormalize_setting("browser_cache_ttl", &json!(3600)),
            Some(json!(3600))
        );
        assert_eq!(denormalize_setting("browser_cache_ttl", &json!(true)), None);
        assert_eq!(
            denormalize_setting("security_level", &json!("high")),
            Some(json!("high"))
        );
    }

    #[test]
    fn mask_shows_only_last_four() {
        assert_eq!(mask_token("cf-token-abcdef1234"), "••••1234");
        assert_eq!(mask_token("ab"), "••••ab");
    }

    #[test]
    fn origin_csr_rsa_and_ecc_parse_with_hostnames() {
        use pingora::tls::x509::X509Req;
        let hostnames = vec![
            "example.com".to_string(),
            "*.example.com".to_string(),
            "www.example.com".to_string(),
        ];
        for key_type in ["rsa", "ecc"] {
            let (csr_pem, key_pem) = generate_csr(&hostnames, key_type).unwrap();
            assert!(csr_pem.contains("BEGIN CERTIFICATE REQUEST"), "{key_type}");
            assert!(key_pem.contains("PRIVATE KEY"), "{key_type}");
            // Parseable by the same X.509 stack the data plane uses,
            // self-signature verifies against the CSR's public key,
            // and the key matches that public key.
            let req = X509Req::from_pem(csr_pem.as_bytes()).unwrap();
            let pubkey = req.public_key().unwrap();
            assert_eq!(req.verify(&pubkey).unwrap(), true, "{key_type}");
            let pkey = pingora::tls::pkey::PKey::private_key_from_pem(key_pem.as_bytes()).unwrap();
            assert_eq!(
                pubkey.public_key_to_der().unwrap(),
                pkey.public_key_to_der().unwrap(),
                "{key_type}"
            );
            // SAN extension carries every requested hostname. The
            // DER of the extension is checked as bytes: each DNS
            // name appears verbatim in the CSR.
            let der = req.to_der().unwrap();
            for hostname in &hostnames {
                assert!(
                    der.windows(hostname.len())
                        .any(|w| w == hostname.as_bytes()),
                    "{key_type} CSR missing SAN {hostname}"
                );
            }
        }
        assert!(generate_csr(&hostnames, "dsa").is_err());
    }

    #[test]
    fn cf_ids_cannot_rewrite_api_path() {
        // Same accept set as ai.rs arg_cf_id.
        for good in [
            "023e105f4ecef8ad9ca31a8372d0c353",
            "a",
            "zone_id-1",
            "A_B-c9",
        ] {
            assert!(valid_cf_id(good), "{good} must be accepted");
            assert!(require_cf_id(good).is_ok());
        }
        assert!(valid_cf_id(&"x".repeat(64)));
        for bad_id in [
            "",
            "../../user/tokens",
            "..",
            "a/b",
            "a.b",
            "a%2fb",
            "a%2Fb",
            "a?zone_id=x",
            "a#frag",
            "a b",
            " a",
            "a ",
            "a\\b",
            "a:b",
            "caf\u{e9}",
        ] {
            assert!(!valid_cf_id(bad_id), "{bad_id:?} must be refused");
            let (status, _) = require_cf_id(bad_id).unwrap_err();
            assert_eq!(status, StatusCode::BAD_REQUEST);
        }
        assert!(!valid_cf_id(&"x".repeat(65)));
    }

    #[test]
    fn dns_type_validation() {
        assert_eq!(valid_dns_type("a"), Some("A".to_string()));
        assert_eq!(valid_dns_type(" TXT "), Some("TXT".to_string()));
        assert_eq!(valid_dns_type("SRV"), Some("SRV".to_string()));
        assert_eq!(valid_dns_type("DNSKEY"), None);
        assert_eq!(valid_dns_type(""), None);
    }
}
