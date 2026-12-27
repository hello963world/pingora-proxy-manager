//! Data plane: a Pingora ProxyHttp service whose routing table is a
//! shared, atomically-swapped Snapshot (see model.rs). One instance serves
//! plain HTTP (port 80), another terminates TLS (port 443) with dynamic
//! per-SNI certificate selection. Project: Pingora Proxy Manager.

use async_trait::async_trait;
use base64::Engine;
use pingora::http::{RequestHeader, ResponseHeader, StatusCode};
use pingora::listeners::TlsAccept;
use pingora::prelude::*;
use foreign_types_shared::ForeignTypeRef;
use pingora::protocols::GetSocketDigest;
use pingora::proxy::{FailToProxy, ProxyHttp, Session};
use pingora::tls::ext;
use pingora::tls::pkey::{PKey, Private};
use pingora::tls::ssl::SslRef;
use pingora::tls::x509::X509;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use crate::access;
use crate::branding;
use crate::compress;
use crate::errpage;
use crate::httpcache;
use crate::model::{GeoRule, ProxyHost, Snapshot, Upstream};

pub type SharedSnapshot = Arc<RwLock<Snapshot>>;

pub fn load_snapshot(path: &std::path::Path) -> Option<Snapshot> {
    let body = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&body).ok()
}

/// Normalize an authority/Host value to a bare lowercase hostname:
/// strips brackets/port and a trailing root dot.
fn normalize_host(raw: &str) -> String {
    let raw = raw.trim();
    let host = if let Some(rest) = raw.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else {
        raw.split(':').next().unwrap_or(raw)
    };
    host.trim_end_matches('.').to_ascii_lowercase()
}

fn host_header(session: &Session) -> Option<String> {
    session
        .get_header(http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(normalize_host)
        .filter(|h| !h.is_empty())
}

fn request_host(session: &Session) -> String {
    if let Some(h) = session.req_header().uri.host() {
        return normalize_host(h);
    }
    host_header(session).unwrap_or_default()
}

/// Absolute-form authority must agree with the Host header and with
/// this listener's scheme; a mismatch is a smuggling/routing
/// confusion attempt (route by one name, upstream sees another).
fn absolute_form_mismatch(session: &Session, tls: bool) -> bool {
    let uri = &session.req_header().uri;
    let Some(authority_host) = uri.host() else {
        return false;
    };
    if let Some(scheme) = uri.scheme_str() {
        let expected = if tls { "https" } else { "http" };
        if !scheme.eq_ignore_ascii_case(expected) {
            return true;
        }
    }
    match host_header(session) {
        Some(h) => h != normalize_host(authority_host),
        None => false,
    }
}

/// TLS facts captured at handshake-complete (see
/// DynamicCertStore): the SNI name the certificate was selected
/// for, and the downstream client certificate when one was
/// presented and verified against the host's CA (phase 4).
pub struct TlsInfo {
    pub sni: Option<String>,
    pub client_cert_subject: Option<String>,
    pub client_cert_verified: bool,
}

fn tls_info(session: &Session) -> Option<&TlsInfo> {
    session
        .as_downstream()
        .digest()?
        .ssl_digest
        .as_ref()?
        .extension
        .get::<TlsInfo>()
}

fn sni_host(session: &Session) -> Option<String> {
    tls_info(session)
        .and_then(|info| info.sni.as_deref())
        .map(normalize_host)
        .filter(|h| !h.is_empty())
}

fn path_and_query(session: &Session) -> String {
    session
        .req_header()
        .uri
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string())
}

fn client_ip(session: &Session) -> Option<IpAddr> {
    let raw = session.client_addr().and_then(|a| a.as_inet()).copied()?;
    if let Some(asserted) = crate::advanced::proxy_source(raw) {
        return Some(asserted.ip().to_canonical());
    }
    Some(raw.ip().to_canonical())
}

/// Common exploit patterns (checked against the lowercased,
/// percent-decoded request URI).
const EXPLOIT_PATTERNS: &[&str] = &[
    "../",
    "..\\",
    "/.env",
    "/.git/",
    "/.git\\",
    "union select",
    "union+select",
    "<script",
    "%3cscript",
    "base64_decode(",
    "/wp-config.php",
    "/phpmyadmin",
    "..;/",
];

pub fn is_exploit_uri(uri: &str) -> bool {
    // Decode up to two levels of percent-encoding before matching, so a
    // double-encoded payload ("%252e%252e%252f") cannot slip past the
    // filter as "%2e%2e%2f" (SECURITY-REVIEW #11).
    let mut decoded = uri.to_string();
    for _ in 0..2 {
        let next = percent_decode(&decoded);
        if next == decoded {
            break;
        }
        decoded = next;
    }
    let decoded = decoded.to_lowercase();
    EXPLOIT_PATTERNS.iter().any(|p| decoded.contains(p))
}

/// Strict per-host scanner block (`exploit_block_strict`, opt-in):
/// script-extension probes (*.php*, *.asp*, *.cgi*, *.phtml*),
/// WordPress paths (wp-*) and the common scan-ban probes that get
/// a client banned by strict upstreams (e.g. a mail server's
/// scan-ban) are answered 403 here, before the upstream ever sees
/// them. Path only — a query string mentioning wp- is not a probe.
/// Never global: hosts running real PHP apps leave this off.
pub fn is_strict_exploit_uri(uri: &str) -> bool {
    let path = uri.split('?').next().unwrap_or(uri);
    let mut decoded = path.to_string();
    for _ in 0..2 {
        let next = percent_decode(&decoded);
        if next == decoded {
            break;
        }
        decoded = next;
    }
    // Segment-based matching on the normalized path: backslash
    // spellings cannot bypass, and a legitimate segment that merely
    // CONTAINS a probe substring (my-php-notes, wp-theme-guide)
    // is not blocked.
    let normalized = crate::compress::normalized_guard_path(&decoded);
    const SCRIPT_EXTS: &[&str] = &["php", "phtml", "asp", "aspx", "cgi"];
    const PROBE_SEGMENTS: &[&str] = &[
        "wp-admin",
        "wp-content",
        "wp-includes",
        "wp-login.php",
        "wp-config.php",
        "xmlrpc.php",
        "phpmyadmin",
        "adminer",
        "adminer.php",
        ".env",
        ".git",
        ".aws",
        ".svn",
        "cgi-bin",
        "boaform",
        "eval-stdin.php",
    ];
    let segments: Vec<&str> = normalized.split('/').filter(|s| !s.is_empty()).collect();
    for (i, seg) in segments.iter().enumerate() {
        if PROBE_SEGMENTS.contains(seg) {
            return true;
        }
        // Script extension at the end of a segment, or followed by
        // path-info (`index.php/foo`): the extension is the part
        // after the last dot of this segment.
        if let Some((_, ext)) = seg.rsplit_once('.') {
            if SCRIPT_EXTS.contains(&ext) {
                return true;
            }
        }
        // vendor/phpunit probe pair.
        if *seg == "vendor" && segments.get(i + 1) == Some(&"phpunit") {
            return true;
        }
    }
    false
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
            if let Ok(v) = u8::from_str_radix(hex, 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parse an HTTP Basic Authorization header into (username, password).
fn basic_credentials(session: &Session) -> Option<(String, String)> {
    let value = session
        .get_header(http::header::AUTHORIZATION)?
        .to_str()
        .ok()?;
    // Auth scheme is case-insensitive (RFC 9110): "basic"/"BASIC"
    // are the same credentials, not a different scheme.
    let (scheme, b64) = value.split_once(char::is_whitespace)?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let raw = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .ok()?;
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (u, p) = text.split_once(':')?;
    Some((u.to_string(), p.to_string()))
}

async fn respond(
    session: &mut Session,
    status: StatusCode,
    headers: &[(&'static str, String)],
) -> Result<bool> {
    let mut resp = ResponseHeader::build(status, Some(headers.len()))?;
    for (k, v) in headers {
        resp.insert_header(*k, v.clone())?;
    }
    session.write_response_header(Box::new(resp), true).await?;
    Ok(true)
}

/// ACME HTTP-01 challenge decision for the port-80 service (ACME.md
/// §5): `None` = not a challenge path (route normally), `Some(None)` =
/// challenge path with an unknown/expired token (404 — the CA must not
/// be redirected or proxied), `Some(Some(_))` = serve this
/// key_authorization as text/plain.
fn acme_challenge_answer(
    store: &crate::acme::ChallengeStore,
    path: &str,
) -> Option<Option<String>> {
    let token = crate::acme::challenge_token(path)?;
    Some(store.get(token))
}

pub(crate) const HSTS_VALUE: &str = "max-age=31536000; includeSubDomains";

async fn respond_text(
    session: &mut Session,
    status: StatusCode,
    content_type: &str,
    body: &str,
) -> Result<bool> {
    respond_text_hsts(session, status, content_type, body, false).await
}

async fn respond_text_hsts(
    session: &mut Session,
    status: StatusCode,
    content_type: &str,
    body: &str,
    hsts: bool,
) -> Result<bool> {
    let mut resp = ResponseHeader::build(status, Some(3))?;
    resp.insert_header("Content-Type", content_type)?;
    resp.insert_header("Content-Length", body.len().to_string())?;
    if hsts {
        resp.insert_header("Strict-Transport-Security", HSTS_VALUE)?;
    }
    session.write_response_header(Box::new(resp), false).await?;
    session
        .write_response_body(Some(bytes::Bytes::copy_from_slice(body.as_bytes())), true)
        .await?;
    Ok(true)
}

fn header_str(session: &Session, name: &str) -> Option<String> {
    session
        .get_header(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
}

fn accept_language(session: &Session) -> Option<String> {
    session
        .get_header(http::header::ACCEPT_LANGUAGE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
}

/// Answer with the branded error page for `status` (errpage.rs),
/// unless the host opted out (`error_pages = false`) or the hostname
/// is proxied by Cloudflare — then the previous plain response is
/// served. Extra headers (e.g. WWW-Authenticate on 401) are preserved
/// in both branches.
async fn respond_branded(
    session: &mut Session,
    status: u16,
    error_pages_enabled: bool,
    extra_headers: &[(&'static str, String)],
) -> Result<bool> {
    respond_branded_hsts(session, status, error_pages_enabled, extra_headers, false).await
}

async fn respond_branded_hsts(
    session: &mut Session,
    status: u16,
    error_pages_enabled: bool,
    extra_headers: &[(&'static str, String)],
    hsts: bool,
) -> Result<bool> {
    let host = request_host(session);
    let code = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    if !errpage::brand_decision(error_pages_enabled, &host) {
        if hsts {
            let mut headers: Vec<(&'static str, String)> = extra_headers.to_vec();
            headers.push(("Strict-Transport-Security", HSTS_VALUE.to_string()));
            return respond(session, code, &headers).await;
        }
        return respond(session, code, extra_headers).await;
    }
    let body = errpage::render(
        status,
        &host,
        client_ip(session),
        accept_language(session).as_deref(),
    );
    let mut resp = ResponseHeader::build(code, Some(3 + extra_headers.len()))?;
    resp.insert_header("Content-Type", "text/html; charset=utf-8")?;
    resp.insert_header("Content-Length", body.len().to_string())?;
    resp.insert_header("Cache-Control", "no-store")?;
    if hsts {
        resp.insert_header("Strict-Transport-Security", HSTS_VALUE)?;
    }
    for (k, v) in extra_headers {
        resp.insert_header(*k, v.clone())?;
    }
    session.write_response_header(Box::new(resp), false).await?;
    session
        .write_response_body(Some(bytes::Bytes::from(body)), true)
        .await?;
    Ok(true)
}

async fn redirect_to_https(session: &mut Session, host: &str) -> Result<bool> {
    // 308 (method/body preserved, unlike 301) and path+query only:
    // an absolute-form request URI must never be spliced after the
    // host (`https://hosthttp://evil/...`).
    let pq = path_and_query(session);
    let authority = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    respond(
        session,
        StatusCode::PERMANENT_REDIRECT,
        &[("Location", format!("https://{authority}{pq}"))],
    )
    .await
}

pub struct Ctx {
    upstream: Option<(String, String, u16)>, // (scheme, host, port)
    /// Ordered upstream candidates (Wave G): LB pick first, then
    /// fallbacks. upstream_peer walks this list applying the SSRF
    /// guard and DNS resolution per candidate.
    candidates: Vec<Candidate>,
    /// Pool member currently charged with this request's in-flight
    /// count (incremented at selection, decremented in logging).
    /// Also the passive-health target on connect failure.
    lb_member: Option<Arc<MemberState>>,
    hsts: bool,
    strip_auth: bool,
    /// Request start, for the request log's latency measurement. Set
    /// when the ctx is created (immediately before request_filter).
    start: std::time::Instant,
    /// The routed host is the panel-managed host (its id matched the
    /// snapshot's panel_proxy_host_id at routing time). Only this host
    /// may reach a loopback upstream at connect time.
    panel_managed: bool,
    /// Per-host branded-error-pages opt-out (ProxyHost.error_pages),
    /// captured at routing time for fail_to_proxy.
    error_pages: bool,
    /// Status forced by upstream_peer (523 DNS failure, 503 SSRF
    /// refusal) where Pingora's error type cannot express it.
    error_override: Option<u16>,
    /// Status actually answered by fail_to_proxy, for the request log.
    final_status: Option<u16>,
    /// Client IP charged with a DDoS in-flight connection slot
    /// (ddos.rs); released exactly once in the logging phase.
    ddos_conn_ip: Option<IpAddr>,
    /// LB connect-retry state (D4): index of the candidate most
    /// recently handed to Pingora, the first index not yet tried,
    /// how many distinct candidates have been handed out, and
    /// whether the next upstream_peer call must advance past the
    /// failed candidate (set by fail_to_connect; an
    /// error_while_proxy retry of a stale pooled connection leaves
    /// it false and re-serves the same candidate).
    current_candidate: Option<usize>,
    next_candidate: usize,
    connect_attempts: usize,
    advance_candidate: bool,
    /// fail_to_connect already charged passive health for the
    /// current failure; fail_to_proxy must not double-mark it.
    connect_failure_marked: bool,
    /// LB correctness (phase 5 part 2), captured at routing:
    /// cookie sticky on/off and the passive-failure threshold.
    lb_sticky_cookie: bool,
    lb_passive_max_fails: u32,
    /// Host has WebSocket support: long-lived upgraded connections
    /// keep the longer read-idle timeout (see apply_peer_timeouts).
    websocket_support: bool,
    /// Per-host upstream compression / cache-header toggles and the
    /// request facts their decisions need, captured at routing time
    /// (see compress.rs).
    compression_enabled: bool,
    cache_headers_enabled: bool,
    /// Native Pingora HTTP cache (httpcache.rs): per-host
    /// opt-in, key/host/TTL captured at routing; eligibility
    /// decided in request_filter, the cache itself is enabled
    /// in request_cache_filter and filled by Pingora.
    http_cache_enabled: bool,
    http_cache_ttl_secs: u32,
    /// Phase 5 part 3 cache depth captured at routing: negative
    /// caching + TTL, background revalidation + SWR window.
    http_cache_negative_enabled: bool,
    http_cache_negative_ttl_secs: u32,
    http_cache_background_revalidate: bool,
    http_cache_swr_secs: u32,
    /// Phase 3 upstream protocol/pool tuning captured at routing.
    upstream_tuning: UpstreamTuning,
    /// Phase 4 upstream mTLS captured at routing: present this
    /// certificate as the client certificate to the origin.
    upstream_mtls_enabled: bool,
    upstream_client_cert_id: Option<i64>,
    /// Routed proxy host id (0 until routing), for log lines.
    proxy_host_id: i64,
    /// Per-host request size caps (phase 5 part 1), captured at
    /// routing; 0 = unlimited. `request_body_seen` is the
    /// streaming byte count request_body_filter enforces.
    max_request_body_bytes: u64,
    request_body_seen: u64,
    /// Downstream TCP peer, for the connection-cap registry
    /// (conn.rs); captured in early_request_filter.
    conn_addr: Option<SocketAddr>,
    /// Verified downstream client-certificate subject (phase 4),
    /// captured at routing for the access log; None when the
    /// connection presented no (verified) client certificate.
    client_cert_subject: Option<String>,
    /// This request is gRPC (host toggle on + application/grpc):
    /// cache and body compression bypass, trailers pass through.
    grpc_request: bool,
    /// WebSocket upgrade request: never forced onto h2 upstream
    /// (upgrade semantics are HTTP/1.1 here).
    websocket_upgrade: bool,
    cache_key: Option<String>,
    cache_host_id: i64,
    /// X-PPM-Cache value for this response (HIT/MISS/BYPASS),
    /// set by the cache hooks / bypass decision.
    cache_status: Option<&'static str>,
    accept_encoding: Option<String>,
    request_method: String,
    request_path: String,
    request_has_authorization: bool,
    request_has_cookie: bool,
    request_has_range: bool,
    request_has_query: bool,
    /// Client Accept suggests an HTML navigation (text/html or */*).
    request_accepts_html: bool,
    /// Live streaming encoder once response_filter decided to
    /// compress this response; consumed at end of stream.
    encoder: Option<compress::Encoder>,
    /// Per-host branding (branding.rs), captured at routing time.
    branding_enabled: bool,
    branding_title_from: String,
    branding_title_to: String,
    /// HTML body being buffered for the branding rewrite; None
    /// when this response is not being rewritten.
    branding_buffer: Option<Vec<u8>>,
    /// Buffer exceeded the rewrite cap: flush identity bytes
    /// unrewritten (only possible when no compression was armed).
    branding_overflow: bool,
    /// Encoding to apply to the rewritten HTML at end of stream.
    /// Armed only when the upstream Content-Length was known and
    /// within the rewrite cap, so overflow cannot corrupt framing.
    branding_compress: Option<compress::Encoding>,
    adv: Option<ProxyHost>,
    request_id: String,
    upstream_started: Option<Instant>,
    upstream_ms: i64,
    inflight_guard: Option<pingora_limits::inflight::Guard>,
    inflight_host: Option<i64>,
    grpc_web_original_content_type: Option<String>,
    mirror_body: Vec<u8>,
    mirror_overflow: bool,
}

/// Client-supplied forwarding/identity headers are spoofable and must
/// never reach the upstream (SECURITY-REVIEW #12). Strip them all, then
/// set our own values from the actual connection.
const SPOOFABLE_HEADERS: &[&str] = &[
    "forwarded",
    "x-real-ip",
    "x-client-ip",
    "true-client-ip",
    "cf-connecting-ip",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-forwarded-port",
    "x-forwarded-server",
    "x-forwarded-scheme",
    "x-forwarded-ssl",
    "x-forwarded-protocol",
    "x-forwarded-path",
    "x-original-host",
    "x-original-url",
    "x-original-forwarded-for",
    "x-rewrite-url",
    "x-real-host",
    "x-host",
    "x-cluster-client-ip",
    "fastly-client-ip",
    "x-azure-clientip",
    "x-envoy-external-address",
    // Identity headers injected by auth proxies (oauth2-proxy,
    // Authelia, Traefik forwardAuth, Pomerium, cloud IAPs): an
    // upstream trusting these must only ever see values from a real
    // auth proxy in front of it, never from the client through us.
    "x-forwarded-client-ip",
    "x-forwarded-user",
    "x-forwarded-email",
    "x-forwarded-groups",
    "x-forwarded-access-token",
    "x-forwarded-preferred-username",
    "x-auth-request-user",
    "x-auth-request-email",
    "x-auth-request-groups",
    "x-auth-request-access-token",
    "x-auth-request-preferred-username",
    "x-remote-user",
    "x-remote-addr",
    "x-remote-host",
    "remote-user",
    "remote-groups",
    "remote-email",
    "remote-name",
    "x-webauth-user",
    "x-auth-user",
    "x-auth-email",
    "cf-access-authenticated-user-email",
    "x-ms-client-principal",
    "x-ms-client-principal-id",
    "x-ms-client-principal-name",
    "x-arr-clientcert",
];

/// Header-name prefixes that are always auth-proxy identity
/// assertions, whatever the exact suffix.
const SPOOFABLE_PREFIXES: &[&str] = &[
    "x-auth-request-",
    "x-pomerium-",
    "x-amzn-oidc-",
    "x-goog-authenticated-user-",
];

fn sanitize_upstream_headers(
    req: &mut RequestHeader,
    proto: &str,
    host: &str,
    port: u16,
    ip: Option<IpAddr>,
    strip_auth: bool,
) -> Result<()> {
    // Every client-supplied forwarding header is removed first, so
    // the values below OVERWRITE (never append to) whatever the
    // client claimed: X-Forwarded-For carries exactly the real
    // peer IP, X-Real-IP the same, Host/Proto/Port the actual
    // downstream connection.
    for h in SPOOFABLE_HEADERS {
        let _ = req.remove_header(*h);
    }
    let prefixed: Vec<String> = req
        .headers
        .keys()
        .map(|k| k.as_str().to_ascii_lowercase())
        .filter(|k| SPOOFABLE_PREFIXES.iter().any(|p| k.starts_with(p)))
        .collect();
    for h in prefixed {
        let _ = req.remove_header(h.as_str());
    }
    req.insert_header("X-Forwarded-Proto", proto)?;
    req.insert_header("X-Forwarded-Host", host.to_string())?;
    req.insert_header("X-Forwarded-Port", port.to_string())?;
    // The scheme/ssl spellings upstreams also trust carry OUR
    // values, never the client's claim.
    req.insert_header("X-Forwarded-Scheme", proto)?;
    req.insert_header(
        "X-Forwarded-Ssl",
        if proto == "https" { "on" } else { "off" },
    )?;
    if let Some(ip) = ip {
        // Bare IP, no port, no IPv6 brackets (IpAddr Display).
        let ip = ip.to_canonical().to_string();
        req.insert_header("X-Forwarded-For", ip.clone())?;
        req.insert_header("X-Real-IP", ip)?;
    }
    if strip_auth {
        let _ = req.remove_header("authorization");
    }
    // HTTP/2 clients send each cookie as its own Cookie field. Forwarding
    // several Cookie headers to an HTTP/1.1 upstream breaks parsers that
    // concatenate same-name fields (Werkzeug/Flask merged the session
    // cookie value with the next cookie, breaking Mailu webmail login).
    // RFC 6265: combine into a single Cookie header joined by "; ".
    let cookies: Vec<String> = req
        .headers
        .get_all("cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(|s| s.trim().trim_end_matches(';').trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if cookies.len() > 1 {
        let _ = req.remove_header("cookie");
        req.insert_header("Cookie", cookies.join("; "))?;
    }
    Ok(())
}

/// Serve one branding static file (branding.rs contract) with
/// MIME, ETag/revalidation and cache policy. Returns Ok(true) when
/// answered here; Ok(false) falls through to the upstream (missing
/// file, oversized file, non-GET/HEAD).
async fn serve_branding_static(
    session: &mut Session,
    data_dir: &std::path::Path,
    host_id: i64,
    path: &str,
    behind_access_list: bool,
    hsts: bool,
) -> Result<bool> {
    let method = session.req_header().method.clone();
    if method != http::Method::GET && method != http::Method::HEAD {
        return Ok(false);
    }
    // File open/read on a blocking thread; metadata and ETag come
    // from the opened handle (branding::open_static_file), and the
    // size cap is checked before allocating the body buffer.
    let data_dir = data_dir.to_path_buf();
    let path_owned = path.to_string();
    let loaded = tokio::task::spawn_blocking(move || {
        use std::io::Read;
        let (mut file, meta, resolved) =
            branding::open_static_file(&data_dir, host_id, &path_owned)?;
        if meta.len() > 16 * 1024 * 1024 {
            return None;
        }
        let etag = branding::etag_for(&meta);
        let mut body = Vec::with_capacity(meta.len() as usize);
        file.by_ref()
            .take(16 * 1024 * 1024 + 1)
            .read_to_end(&mut body)
            .ok()?;
        if body.len() > 16 * 1024 * 1024 {
            return None;
        }
        Some((body, etag, resolved))
    })
    .await
    .ok()
    .flatten();
    let Some((body, etag, resolved)) = loaded else {
        return Ok(false);
    };
    let cache = branding::cache_control_for(path, behind_access_list);
    if let Some(inm) = header_str(session, "if-none-match") {
        if inm.split(',').any(|t| t.trim() == etag || t.trim() == "*") {
            let mut resp = ResponseHeader::build(StatusCode::NOT_MODIFIED, Some(2))?;
            resp.insert_header("ETag", etag)?;
            resp.insert_header("Cache-Control", cache)?;
            if hsts {
                resp.insert_header("Strict-Transport-Security", HSTS_VALUE)?;
            }
            session.write_response_header(Box::new(resp), true).await?;
            return Ok(true);
        }
    }
    let mut resp = ResponseHeader::build(StatusCode::OK, Some(5))?;
    resp.insert_header("Content-Type", branding::mime_for(&resolved))?;
    resp.insert_header("Content-Length", body.len().to_string())?;
    resp.insert_header("ETag", etag)?;
    resp.insert_header("Cache-Control", cache)?;
    resp.insert_header("X-Content-Type-Options", "nosniff")?;
    if hsts {
        resp.insert_header("Strict-Transport-Security", HSTS_VALUE)?;
    }
    session.write_response_header(Box::new(resp), false).await?;
    session
        .write_response_body(
            Some(bytes::Bytes::from(if method == http::Method::HEAD {
                Vec::new()
            } else {
                body
            })),
            true,
        )
        .await?;
    Ok(true)
}

/// Force SSL may redirect only when the attached certificate is
/// really usable for this hostname right now (files, chain, EKU,
/// SAN, validity). An expired/broken/pending certificate must
/// never bounce HTTP visitors onto broken TLS.
fn force_ssl_redirects(
    data_dir: &std::path::Path,
    ssl_forced: bool,
    certificate_id: Option<i64>,
    host: &str,
) -> bool {
    ssl_forced && crate::certs::usable_for(data_dir, certificate_id, host)
}

// Helper: the representation now varies by Accept-Encoding.
// Every upstream Vary field is preserved; `Vary: *` already
// covers everything and is left exactly as sent.
pub(crate) fn add_vary_accept_encoding(resp: &mut ResponseHeader) -> Result<()> {
    let values: Vec<String> = resp
        .headers
        .get_all("vary")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(|v| v.to_string())
        .collect();
    let tokens: Vec<String> = values
        .iter()
        .flat_map(|v| v.split(','))
        .map(|t| t.trim().to_ascii_lowercase())
        .collect();
    if tokens.iter().any(|t| t == "*" || t == "accept-encoding") {
        return Ok(());
    }
    if values.is_empty() {
        resp.insert_header("Vary", "Accept-Encoding")?;
    } else {
        let _ = resp.remove_header("vary");
        resp.insert_header("Vary", format!("{}, Accept-Encoding", values.join(", ")))?;
    }
    Ok(())
}

/// Wire-size estimate of the request header block: request line
/// plus `name: value\r\n` per header. The per-host header cap
/// (phase 5 part 1) compares against this; Pingora's own parser
/// limits (H1: ~256 headers / ~1MiB) still apply before our hook,
/// so a cap above those is inert on H1 and binding on H2.
pub fn request_header_bytes(
    method: &str,
    uri: &str,
    headers: impl Iterator<Item = (usize, usize)>,
) -> u64 {
    let mut total = (method.len() + uri.len() + 12) as u64; // " HTTP/1.1\r\n" + spaces
    for (name_len, value_len) in headers {
        total += (name_len + value_len + 4) as u64; // ": " + "\r\n"
    }
    total + 2 // final "\r\n"
}


fn inflight_registry() -> &'static pingora_limits::inflight::Inflight {
    static R: OnceLock<pingora_limits::inflight::Inflight> = OnceLock::new();
    R.get_or_init(pingora_limits::inflight::Inflight::new)
}
fn exact_inflight() -> &'static Mutex<HashMap<i64, i64>> {
    static R: OnceLock<Mutex<HashMap<i64, i64>>> = OnceLock::new();
    R.get_or_init(|| Mutex::new(HashMap::new()))
}
fn apply_header_lines_req(req: &mut RequestHeader, text: &str) {
    for (name, value) in crate::advanced::parse_header_lines(text) {
        // Never let custom headers override routing/security identity.
        if ["host","content-length","transfer-encoding","connection","x-forwarded-for","x-real-ip"].contains(&name.as_str()) { continue; }
        let _ = req.remove_header(name.as_str());
        if let Some(v) = value { let _ = req.insert_header(name, v); }
    }
}
fn apply_header_lines_resp(resp: &mut ResponseHeader, text: &str) {
    for (name, value) in crate::advanced::parse_header_lines(text) {
        if ["content-length","transfer-encoding","connection"].contains(&name.as_str()) { continue; }
        let _ = resp.remove_header(name.as_str());
        if let Some(v) = value { let _ = resp.insert_header(name, v); }
    }
}
fn cookie_value(header: Option<&str>, name: &str) -> Option<String> {
    header?.split(';').find_map(|part| {
        let (k,v)=part.trim().split_once('=')?;
        (k.trim()==name).then(|| v.trim().trim_matches('"').to_string())
    }).filter(|v| !v.is_empty())
}
fn query_value(query: Option<&str>, name: &str) -> Option<String> {
    query?.split('&').find_map(|part| {
        let (k,v)=part.split_once('=').unwrap_or((part,""));
        (k==name).then(|| percent_decode(v))
    }).filter(|v| !v.is_empty())
}
#[derive(Debug)]
struct ProxyOutboundL4 { source: SocketAddr, destination: SocketAddr, version: u32 }
#[async_trait]
impl pingora::connectors::L4Connect for ProxyOutboundL4 {
    async fn connect(&self, addr: &pingora::protocols::l4::socket::SocketAddr) -> Result<pingora::protocols::l4::stream::Stream> {
        use tokio::io::AsyncWriteExt;
        let target = addr.as_inet().copied().ok_or_else(|| Error::new_str("PROXY protocol requires inet upstream"))?;
        let mut stream = tokio::net::TcpStream::connect(target).await.map_err(|e| Error::because(pingora::ErrorType::ConnectError, "PROXY protocol connect", e))?;
        let header = if self.version == 1 {
            crate::advanced::build_proxy_v1(self.source, self.destination).into_bytes()
        } else {
            crate::advanced::build_proxy_v2(self.source, self.destination)
        };
        stream.write_all(&header).await.map_err(|e| Error::because(pingora::ErrorType::WriteError, "PROXY protocol write", e))?;
        Ok(stream.into())
    }
}

#[derive(Debug)]
struct ConnectProxyL4 { proxy: SocketAddr, target_host: String, target_port: u16, headers: Vec<(String,String)> }
#[async_trait]
impl pingora::connectors::L4Connect for ConnectProxyL4 {
    async fn connect(&self, _addr: &pingora::protocols::l4::socket::SocketAddr) -> Result<pingora::protocols::l4::stream::Stream> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(self.proxy).await.map_err(|e| Error::because(pingora::ErrorType::ConnectError,"CONNECT proxy connect",e))?;
        let authority = if self.target_host.contains(':') && !self.target_host.starts_with('[') { format!("[{}]:{}",self.target_host,self.target_port) } else { format!("{}:{}",self.target_host,self.target_port) };
        let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: keep-alive\r\n");
        for (k,v) in &self.headers { req.push_str(&format!("{k}: {v}\r\n")); }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).await.map_err(|e| Error::because(pingora::ErrorType::WriteError,"CONNECT proxy write",e))?;
        // Byte-at-a-time header read: never consume tunneled bytes.
        let mut buf=Vec::new(); let mut byte=[0u8;1];
        loop {
            let n=tokio::time::timeout(Duration::from_secs(10),stream.read(&mut byte)).await.map_err(|_| Error::new_str("CONNECT proxy timeout"))?.map_err(|e| Error::because(pingora::ErrorType::ReadError,"CONNECT proxy read",e))?;
            if n==0 { return Err(Error::new_str("CONNECT proxy closed")); }
            buf.push(byte[0]);
            if buf.len()>16384 { return Err(Error::new_str("CONNECT proxy header too large")); }
            if buf.ends_with(b"\r\n\r\n") { break; }
        }
        let text=String::from_utf8_lossy(&buf);
        let status=text.split_whitespace().nth(1).and_then(|v| v.parse::<u16>().ok()).unwrap_or(0);
        if !(200..300).contains(&status) { return Err(Error::explain(pingora::ErrorType::ConnectError, format!("CONNECT proxy status {status}"))); }
        Ok(stream.into())
    }
}
pub struct ProxyProtocolInbound { pub version: u32, pub trusted_cidrs: String }
#[async_trait]
impl pingora::listeners::PreTlsProcess for ProxyProtocolInbound {
    async fn process(&self, stream: &mut pingora::protocols::l4::stream::Stream) -> Result<()> {
        use tokio::io::AsyncReadExt;
        // Only trusted peers may assert a client address. Untrusted
        // peers are left untouched (their bytes are the TLS ClientHello).
        let peer = stream.get_socket_digest().and_then(|d| d.peer_addr().and_then(|a| a.as_inet()).copied());
        let trusted = peer.map(|p| {
            self.trusted_cidrs.split(',').map(str::trim).filter(|x| !x.is_empty()).any(|cidr| {
                crate::advanced::ip_in_cidr(p.ip(), cidr)
            })
        }).unwrap_or(false);
        if !trusted { return Ok(()); }
        let mut buf = vec![0u8; 512];
        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf)).await
            .map_err(|_| Error::new_str("PROXY protocol timeout"))?
            .map_err(|e| Error::because(pingora::ErrorType::ReadError, "PROXY protocol read", e))?;
        buf.truncate(n);
        if buf.is_empty() { return Err(Error::new_str("PROXY protocol empty")); }
        let (info, consumed) = if buf.starts_with(crate::advanced::PROXY_V2_SIGNATURE) {
            crate::advanced::parse_proxy_v2(&buf).ok_or_else(|| Error::new_str("invalid PROXY v2 header"))?
        } else {
            let text = String::from_utf8_lossy(&buf);
            let end = text.find("\r\n").ok_or_else(|| Error::new_str("invalid PROXY v1 header"))?;
            (crate::advanced::parse_proxy_v1(&text[..end]).ok_or_else(|| Error::new_str("invalid PROXY v1 header"))?, end + 2)
        };
        if consumed < buf.len() { stream.rewind(&buf[consumed..]); }
        if let (Some(source), Some(real)) = (info.source, peer) {
            crate::advanced::remember_proxy_source(real, source);
        }
        Ok(())
    }
}


async fn resolve_checked(host: &str, port: u16, allow_private: bool) -> Result<Vec<IpAddr>, String> {
    let ips = resolve_upstream_ips(host, port).await.ok_or_else(|| format!("DNS failed for {host}"))?;
    if !allow_private && ips.iter().any(|ip| crate::validate::ip_is_blocked(*ip)) {
        return Err(format!("{host} resolves to a blocked address"));
    }
    Ok(ips)
}
async fn forward_auth_check(entry: &ProxyHost, session: &Session, host: &str, path: &str, allow_private: bool) -> Result<bool, String> {
    let url = reqwest::Url::parse(entry.forward_auth_url.trim()).map_err(|_| "forward_auth_url invalid".to_string())?;
    if !matches!(url.scheme(), "http"|"https") { return Err("forward_auth_url scheme".into()); }
    let auth_host = url.host_str().ok_or("forward_auth_url host")?.to_string();
    let port = url.port_or_known_default().unwrap_or(80);
    let ips = resolve_checked(&auth_host, port, allow_private).await?;
    let timeout = Duration::from_secs(if entry.forward_auth_timeout_secs==0 {5} else {entry.forward_auth_timeout_secs.min(60) as u64});
    let mut builder = reqwest::Client::builder().timeout(timeout).no_proxy().redirect(reqwest::redirect::Policy::none());
    if auth_host.parse::<IpAddr>().is_err() {
        builder = builder.resolve(&auth_host, SocketAddr::new(ips[0], port));
    }
    let client = builder.build().map_err(|e| e.to_string())?;
    let mut req = client.get(url)
        .header("X-Forwarded-Method", session.req_header().method.as_str())
        .header("X-Forwarded-Host", host)
        .header("X-Forwarded-Uri", path)
        .header("X-Forwarded-Proto", if session.as_downstream().digest().and_then(|d| d.ssl_digest.as_ref()).is_some() {"https"} else {"http"});
    if let Some(ip)=client_ip(session) { req=req.header("X-Forwarded-For", ip.to_string()); }
    // Only operator-listed headers are forwarded (default: cookie+authorization).
    let names: Vec<String> = if entry.forward_auth_headers.trim().is_empty() {
        vec!["cookie".into(),"authorization".into()]
    } else {
        entry.forward_auth_headers.split(',').map(|x| x.trim().to_ascii_lowercase()).filter(|x| !x.is_empty()).collect()
    };
    for name in names {
        if ["host","content-length","connection"].contains(&name.as_str()) { continue; }
        if let Some(v)=header_str(session,&name) { req=req.header(name,v); }
    }
    let resp = req.send().await.map_err(|e| e.to_string())?;
    Ok(resp.status().is_success())
}
fn spawn_mirror(entry: ProxyHost, method: String, path: String, body: Vec<u8>, allow_private: bool) {
    tokio::spawn(async move {
        let Ok(ips)=resolve_checked(&entry.mirror_host, entry.mirror_port, allow_private).await else { return };
        let url = format!("http://{}:{}{}", if ips[0].is_ipv6() {format!("[{}]",ips[0])} else {ips[0].to_string()}, entry.mirror_port, path);
        let client = crate::outbound::direct_client(Duration::from_secs(5), true);
        let m = reqwest::Method::from_bytes(method.as_bytes()).unwrap_or(reqwest::Method::GET);
        let _ = client.request(m,url).header("Host", entry.mirror_host.clone()).body(body).send().await;
        crate::metrics::record_mirror();
    });
}

pub struct ManagerProxy {
    pub snapshot: SharedSnapshot,
    /// true for the TLS-terminating instance, false for plain HTTP.
    pub tls: bool,
    /// Actual downstream listen port (PPM_HTTP_ADDR/PPM_HTTPS_ADDR),
    /// reported as X-Forwarded-Port; not assumed to be 80/443.
    pub listen_port: u16,
    /// Data dir; the access log lives at <data_dir>/logs/access.log.
    pub data_dir: PathBuf,
    /// Live ACME HTTP-01 challenges; consulted on port 80 before any
    /// routing or redirect (ACME.md §5).
    pub challenges: Arc<crate::acme::ChallengeStore>,
    /// Advanced request log producer (see reqlog.rs); the logging
    /// phase hands every completed request to it via try_send.
    pub reqlog: crate::reqlog::Logger,
}

/// Append one line to <data_dir>/logs/access.log. Simple rotation: once
/// the file passes 3 MiB it is renamed to access.log.1 (overwritten).
/// Writes are serialized through a process-wide lock shared by the HTTP
/// and HTTPS instances. Failures are silent on purpose: logging must
/// never break proxying.
fn write_access_log(data_dir: &std::path::Path, line: &str) {
    use std::io::Write;
    static LOCK: Mutex<()> = Mutex::new(());
    let _guard = LOCK.lock().unwrap();
    let dir = data_dir.join("logs");
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("access.log");
    if let Ok(meta) = std::fs::metadata(&path) {
        if meta.len() > 3 * 1024 * 1024 {
            let _ = std::fs::rename(&path, dir.join("access.log.1"));
        }
    }
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    {
        let _ = f.write_all(line.as_bytes());
    }
}

/// Short-TTL upstream DNS cache: hostname -> resolved IPs (None =
/// resolution failed). Successes cache 60s, failures 10s, so a dead
/// origin does not hammer the resolver on every request. The cache
/// holds addresses only; the SSRF predicate is re-checked against
/// the cached IPs at every connect (see pinned_ip), so a cached
/// answer can never smuggle a blocked address past a settings
/// change or a predicate fix.
fn dns_cache() -> &'static Mutex<HashMap<String, (std::time::Instant, Option<Vec<IpAddr>>)>> {
    static CACHE: std::sync::OnceLock<
        Mutex<HashMap<String, (std::time::Instant, Option<Vec<IpAddr>>)>>,
    > = std::sync::OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Drop every cached upstream DNS answer (panel cache-clear action,
/// see perf.rs); the next request per hostname re-resolves.
pub(crate) fn clear_dns_cache() {
    dns_cache().lock().unwrap().clear();
}

/// Resolve an upstream hostname ourselves instead of letting
/// `HttpPeer::new` do it: Pingora 0.9 resolves inside `new()` with
/// `unwrap()`, so an unresolvable upstream hostname would panic the
/// worker instead of producing the branded 523 page. IP literals
/// skip DNS entirely. This is the ONLY resolution on the connect
/// path (S3): the caller SSRF-checks these exact addresses and
/// builds the peer from one of them, so there is no second
/// resolution between check and connect for DNS rebinding to race.
async fn resolve_upstream_ips(host: &str, port: u16) -> Option<Vec<IpAddr>> {
    resolve_upstream_ips_ttl(host, port, 60).await
}
async fn resolve_upstream_ips_ttl(host: &str, port: u16, ttl_secs: u64) -> Option<Vec<IpAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(vec![ip]);
    }
    {
        let cache = dns_cache().lock().unwrap();
        if let Some((at, ips)) = cache.get(host) {
            let ttl = if ips.is_some() { ttl_secs } else { 10 };
            if at.elapsed() < std::time::Duration::from_secs(ttl) {
                return ips.clone();
            }
        }
    }
    let resolved = match tokio::time::timeout(
        std::time::Duration::from_secs(6),
        tokio::net::lookup_host((host, port)),
    )
    .await
    {
        Ok(Ok(addrs)) => {
            let mut ips: Vec<IpAddr> = Vec::new();
            for addr in addrs {
                if !ips.contains(&addr.ip()) {
                    ips.push(addr.ip());
                }
            }
            if ips.is_empty() {
                None
            } else {
                Some(ips)
            }
        }
        _ => None,
    };
    dns_cache().lock().unwrap().insert(
        host.to_string(),
        (std::time::Instant::now(), resolved.clone()),
    );
    resolved
}

/// Why a resolved candidate cannot be pinned.
#[derive(Debug, PartialEq, Eq)]
enum PinError {
    /// A resolved address is in a blocked range (the offending IP).
    Blocked(IpAddr),
    /// Resolution produced no addresses.
    Empty,
}

/// S3 pin decision: choose the exact IP to connect to from the one
/// resolution, after SSRF-checking EVERY resolved address with the
/// shared predicate (`validate::ip_is_blocked`). A name returning
/// both public and blocked addresses is refused whole — the same
/// semantics validation has always applied — rather than quietly
/// using the public one. `allow_private` is the operator opt-in.
/// `panel_loopback_exempt` is the single narrow exemption: the
/// panel-managed host forwarding to a loopback literal; it covers
/// loopback addresses only, never private/link-local/metadata.
fn pinned_ip(
    ips: &[IpAddr],
    allow_private: bool,
    panel_loopback_exempt: bool,
) -> Result<IpAddr, PinError> {
    let first = ips.first().copied().ok_or(PinError::Empty)?;
    if allow_private {
        return Ok(first);
    }
    for ip in ips {
        if panel_loopback_exempt && ip.is_loopback() {
            continue;
        }
        if crate::validate::ip_is_blocked(*ip) {
            return Err(PinError::Blocked(*ip));
        }
    }
    Ok(first)
}

/// The panel-loopback exemption applies only when the configured
/// target itself is a loopback IP literal on the panel-managed
/// host — a hostname that merely resolves to loopback gets no
/// exemption (unchanged from the pre-pin guard).
fn panel_loopback_exempt(panel_managed: bool, host: &str) -> bool {
    panel_managed
        && host
            .parse::<IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false)
}

// ---------- upstream timeouts (D3) ----------

/// TCP connect timeout: a blackholed origin answers branded 522
/// after 5s instead of hanging the client.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Whole connect phase including the TLS handshake (3-6-9 ladder).
const TOTAL_CONNECT_TIMEOUT: Duration = Duration::from_secs(9);
/// First-byte / read-idle timeout: an origin that accepts and then
/// stalls answers branded 524 after 30s.
const READ_TIMEOUT: Duration = Duration::from_secs(30);
/// Read-idle for WebSocket-enabled hosts: upgraded connections are
/// legitimately idle between messages/pings far longer than 30s.
const WS_READ_TIMEOUT: Duration = Duration::from_secs(96);

/// Per-host upstream protocol + pool tuning (phase 3), captured
/// from the ProxyHost at routing time. Zero timeouts/pool mean the
/// built-in defaults, so a host without the new fields produces a
/// peer identical to pre-phase-3.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct UpstreamTuning {
    http2: bool,
    grpc: bool,
    connect_timeout_secs: u32,
    read_timeout_secs: u32,
    idle_timeout_secs: u32,
    tcp_keepalive_secs: u32,
    pool_size: u32,
}

impl From<&ProxyHost> for UpstreamTuning {
    fn from(h: &ProxyHost) -> Self {
        UpstreamTuning {
            http2: h.upstream_http2,
            grpc: h.upstream_grpc,
            connect_timeout_secs: h.upstream_connect_timeout_secs,
            read_timeout_secs: h.upstream_read_timeout_secs,
            idle_timeout_secs: h.upstream_idle_timeout_secs,
            tcp_keepalive_secs: h.upstream_tcp_keepalive_secs,
            pool_size: h.upstream_pool_size,
        }
    }
}

/// gRPC request detection: only on hosts with the gRPC toggle, and
/// only for the gRPC media type (application/grpc, +proto/+json).
fn is_grpc_content_type(value: Option<&str>) -> bool {
    value.is_some_and(|v| {
        let ty = v.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
        ty == "application/grpc" || ty.starts_with("application/grpc+")
    })
}


// ---------- upstream mTLS client certificate (phase 4) ----------

/// Cached client CertKey plus the file mtimes it was loaded from,
/// mirroring DynamicCertStore: a replaced certificate is picked up
/// on the next connection, never served stale until restart, and
/// the files are not re-read per request.
struct CachedClientCert {
    cert_key: Arc<pingora::utils::tls::CertKey>,
    /// Trust anchors for the upstream server certificate, taken
    /// from the chain certificates after the leaf when the stored
    /// PEM carries them (the usual private-PKI mTLS shape: one CA
    /// signs both the client certificate and the origin). `None`
    /// for a leaf-only PEM, which keeps the system roots.
    ca: Option<Arc<Box<[X509]>>>,
    crt_mtime: Option<std::time::SystemTime>,
    key_mtime: Option<std::time::SystemTime>,
}

fn client_cert_cache() -> &'static Mutex<HashMap<i64, CachedClientCert>> {
    static CACHE: OnceLock<Mutex<HashMap<i64, CachedClientCert>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Load (and cache) the client certificate/key pair of a stored
/// Certificate record for upstream mTLS. Every failure is a hard
/// error string: the caller must fail the connection rather than
/// silently connect without a client certificate.
fn load_client_cert_key(
    data_dir: &std::path::Path,
    cert_id: i64,
) -> Result<(Arc<pingora::utils::tls::CertKey>, Option<Arc<Box<[X509]>>>), String> {
    let crt_path = data_dir.join(format!("certs/{cert_id}.crt"));
    let key_path = data_dir.join(format!("certs/{cert_id}.key"));
    let crt_mtime = std::fs::metadata(&crt_path).and_then(|m| m.modified()).ok();
    let key_mtime = std::fs::metadata(&key_path).and_then(|m| m.modified()).ok();
    if crt_mtime.is_none() || key_mtime.is_none() {
        client_cert_cache().lock().unwrap().remove(&cert_id);
        return Err(format!(
            "client certificate {cert_id}: files missing under {}",
            crt_path.display()
        ));
    }
    {
        let cache = client_cert_cache().lock().unwrap();
        if let Some(hit) = cache.get(&cert_id) {
            if hit.crt_mtime == crt_mtime && hit.key_mtime == key_mtime {
                return Ok((hit.cert_key.clone(), hit.ca.clone()));
            }
        }
    }
    let crt = std::fs::read(&crt_path)
        .map_err(|e| format!("client certificate {cert_id}: read {}: {e}", crt_path.display()))?;
    let key = std::fs::read(&key_path)
        .map_err(|e| format!("client certificate {cert_id}: read {}: {e}", key_path.display()))?;
    let chain = X509::stack_from_pem(&crt)
        .map_err(|_| format!("client certificate {cert_id}: invalid certificate PEM"))?;
    if chain.is_empty() {
        return Err(format!("client certificate {cert_id}: empty certificate chain"));
    }
    let pkey = PKey::private_key_from_pem(&key)
        .map_err(|_| format!("client certificate {cert_id}: invalid private key PEM"))?;
    let ca: Option<Arc<Box<[X509]>>> = if chain.len() > 1 {
        Some(Arc::new(chain[1..].to_vec().into_boxed_slice()))
    } else {
        None
    };
    let cert_key = Arc::new(pingora::utils::tls::CertKey::new(chain, pkey));
    client_cert_cache().lock().unwrap().insert(
        cert_id,
        CachedClientCert {
            cert_key: cert_key.clone(),
            ca: ca.clone(),
            crt_mtime,
            key_mtime,
        },
    );
    Ok((cert_key, ca))
}

fn apply_peer_timeouts(peer: &mut HttpPeer, websocket_support: bool) {
    apply_peer_options(peer, websocket_support, false, &UpstreamTuning::default());
}

/// Apply timeouts, ALPN and pool tuning to an upstream peer.
/// `websocket_upgrade` requests stay on HTTP/1.1 even on h2 hosts.
fn apply_peer_options(
    peer: &mut HttpPeer,
    websocket_support: bool,
    websocket_upgrade: bool,
    tuning: &UpstreamTuning,
) {
    let connect = if tuning.connect_timeout_secs > 0 {
        Duration::from_secs(tuning.connect_timeout_secs as u64)
    } else {
        CONNECT_TIMEOUT
    };
    peer.options.connection_timeout = Some(connect);
    // Total connect (incl. TLS) keeps the default headroom over the
    // per-host connect timeout, never below the built-in ladder.
    peer.options.total_connection_timeout = Some(
        TOTAL_CONNECT_TIMEOUT.max(connect + Duration::from_secs(4)),
    );
    peer.options.read_timeout = Some(if tuning.read_timeout_secs > 0 {
        Duration::from_secs(tuning.read_timeout_secs as u64)
    } else if websocket_support {
        WS_READ_TIMEOUT
    } else {
        READ_TIMEOUT
    });
    peer.options.write_timeout = Some(Duration::from_secs(96));
    peer.options.idle_timeout = Some(if tuning.idle_timeout_secs > 0 {
        Duration::from_secs(tuning.idle_timeout_secs as u64)
    } else {
        Duration::from_secs(126)
    });
    if tuning.tcp_keepalive_secs > 0 {
        let idle = Duration::from_secs(tuning.tcp_keepalive_secs as u64);
        peer.options.tcp_keepalive = Some(pingora::protocols::TcpKeepalive {
            idle,
            interval: idle,
            count: 5,
            #[cfg(target_os = "linux")]
            user_timeout: Duration::ZERO,
        });
    }
    if (tuning.http2 || tuning.grpc) && !websocket_upgrade {
        // Strict h2: ALPN h2 on TLS upstreams, h2c
        // prior-knowledge on plaintext (use_tls=false). No h1
        // fallback — the operator opted into an h2 origin, and a
        // silent downgrade would break gRPC trailers.
        peer.options.alpn = pingora::protocols::ALPN::H2;
        if tuning.pool_size > 0 {
            // Pingora's keepalive pool size is server-global
            // (ServerConf), not per-peer; the per-host pool size
            // caps concurrent h2 streams on each pooled
            // connection instead (see ROADMAP phase 3).
            peer.options.max_h2_streams = tuning.pool_size as usize;
        }
        // Keep pooled h2 connections alive with periodic pings so
        // idle-timeout reuse actually survives NAT/LB idle drops.
        peer.options.h2_ping_interval = Some(Duration::from_secs(30));
    }
}

// ---------- LB connect retry (D4) ----------

/// Hard cap on connect attempts per request, however large the pool.
const MAX_CONNECT_ATTEMPTS: usize = 3;

/// Error types that mean "the connection was never established, no
/// request bytes were sent" — the only failures safe to retry on
/// the next pool member for any method. TLS handshake failures are
/// connect-phase too; an invalid certificate is not retried (it is
/// a configuration/trust failure, answered 526).
fn is_connect_phase_error(etype: &pingora::ErrorType) -> bool {
    use pingora::ErrorType::*;
    matches!(
        etype,
        ConnectRefused
            | ConnectTimedout
            | ConnectNoRoute
            | ConnectError
            | SocketError
            | TLSHandshakeFailure
            | TLSHandshakeTimedout
            | HandshakeError
    )
}

/// Retry decision for fail_to_connect: connect-phase failure, an
/// untried candidate remains, and the attempt budget (pool size,
/// capped at MAX_CONNECT_ATTEMPTS) is not spent. `attempts_made`
/// counts distinct candidates already handed out.
fn should_retry_connect(
    etype: &pingora::ErrorType,
    attempts_made: usize,
    candidates_remaining: usize,
    candidate_count: usize,
) -> bool {
    is_connect_phase_error(etype)
        && candidates_remaining > 0
        && attempts_made < candidate_count.min(MAX_CONNECT_ATTEMPTS)
}

// ---------- load balancing + geo routing (Wave G) ----------
//
// Per-host runtime state lives in a process-wide registry keyed by
// proxy-host id, NOT in the snapshot: the snapshot is swapped whole
// every 5s and must not reset round-robin counters, in-flight counts
// or health marks. Member state is keyed by (host, port) inside the
// host entry, so editing weights/algorithms keeps health history,
// while a removed member's state is simply never looked up again.

struct MemberHealth {
    /// Passive-health down mark: skip until this instant.
    down_until: Option<Instant>,
    /// Next passive backoff, seconds: starts 30, doubles per
    /// consecutive connect failure, capped at 300 (5min).
    backoff_secs: u64,
    /// Consecutive active-probe failures / successes (phase 5
    /// part 2 thresholds are configurable per host).
    probe_fails: u32,
    probe_oks: u32,
    /// Consecutive passive failures (connect / 5xx / read
    /// timeout) since the last success or ejection.
    passive_fails: u32,
    /// Active-health down mark (unhealthy_threshold consecutive
    /// probe failures; healthy_threshold successes clear it).
    active_down: bool,
}

pub(crate) struct MemberState {
    inflight: AtomicI64,
    /// Smooth-weighted-round-robin current weight.
    swrr_current: Mutex<i64>,
    health: Mutex<MemberHealth>,
}

impl MemberState {
    fn new() -> Self {
        MemberState {
            inflight: AtomicI64::new(0),
            swrr_current: Mutex::new(0),
            health: Mutex::new(MemberHealth {
                down_until: None,
                backoff_secs: 30,
                probe_fails: 0,
                probe_oks: 0,
                passive_fails: 0,
                active_down: false,
            }),
        }
    }

    fn is_healthy(&self, now: Instant) -> bool {
        let h = self.health.lock().unwrap();
        !h.active_down && h.down_until.map(|t| t <= now).unwrap_or(true)
    }

    /// Passive health (phase 5 part 2): a connect/DNS failure, an
    /// upstream 5xx response or an upstream read timeout counts
    /// toward the host's `lb_passive_max_fails` threshold
    /// (default 1 = the pre-0.1.8 connect behaviour); reaching it
    /// ejects the member for the current backoff, which then
    /// doubles (30s → 5min, preserved). The counter resets on
    /// ejection and on any non-5xx upstream response, so a
    /// recovered member must fail the full threshold again.
    fn mark_passive_failure(&self, now: Instant, max_fails: u32) {
        let mut h = self.health.lock().unwrap();
        h.passive_fails += 1;
        if h.passive_fails >= max_fails.max(1) {
            h.passive_fails = 0;
            h.down_until = Some(now + Duration::from_secs(h.backoff_secs));
            h.backoff_secs = (h.backoff_secs * 2).min(300);
        }
    }

    fn mark_connect_failure(&self, now: Instant) {
        self.mark_passive_failure(now, 1);
    }

    /// A real upstream response proves the member is up: clear both
    /// passive and active down marks and reset the backoff ladder.
    fn mark_success(&self) {
        let mut h = self.health.lock().unwrap();
        h.down_until = None;
        h.backoff_secs = 30;
        h.probe_fails = 0;
        h.passive_fails = 0;
        h.active_down = false;
    }

    /// Active health: `unhealthy_threshold` consecutive probe
    /// failures mark down (default 2), `healthy_threshold`
    /// consecutive successes mark up (default 1) — the defaults
    /// preserve the pre-0.1.8 behaviour exactly.
    fn probe_result(&self, ok: bool) {
        self.probe_result_thresholds(ok, 1, 2);
    }

    fn probe_result_thresholds(&self, ok: bool, healthy: u32, unhealthy: u32) {
        let mut h = self.health.lock().unwrap();
        if ok {
            h.probe_fails = 0;
            h.probe_oks += 1;
            if h.probe_oks >= healthy.max(1) {
                h.active_down = false;
            }
        } else {
            h.probe_oks = 0;
            h.probe_fails += 1;
            if h.probe_fails >= unhealthy.max(1) {
                h.active_down = true;
            }
        }
    }
}

struct HostLb {
    rr: AtomicU64,
    members: Mutex<HashMap<(String, u16), Arc<MemberState>>>,
    /// Serializes smooth-WRR current-weight updates per host.
    swrr_lock: Mutex<()>,
    /// Cached ketama continuum (phase 4), keyed by the candidate
    /// fingerprint it was built from; rebuilt only when the
    /// candidate set (member host/port/weight) changes, never
    /// per request.
    ketama: Mutex<Option<KetamaRing>>,
}

/// One built ketama ring plus the map back from the ring's
/// synthetic node addresses to pool member indices.
struct KetamaRing {
    fingerprint: String,
    continuum: pingora_ketama::Continuum,
    /// Synthetic node address -> member index in the full pool.
    nodes: HashMap<std::net::SocketAddr, usize>,
}

fn lb_registry() -> &'static Mutex<HashMap<i64, Arc<HostLb>>> {
    static REGISTRY: OnceLock<Mutex<HashMap<i64, Arc<HostLb>>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

fn host_lb(host_id: i64) -> Arc<HostLb> {
    lb_registry()
        .lock()
        .unwrap()
        .entry(host_id)
        .or_insert_with(|| {
            Arc::new(HostLb {
                rr: AtomicU64::new(0),
                members: Mutex::new(HashMap::new()),
                swrr_lock: Mutex::new(()),
                ketama: Mutex::new(None),
            })
        })
        .clone()
}

fn member_state(host_id: i64, host: &str, port: u16) -> Arc<MemberState> {
    host_lb(host_id)
        .members
        .lock()
        .unwrap()
        .entry((host.to_string(), port))
        .or_insert_with(|| Arc::new(MemberState::new()))
        .clone()
}

/// Pick one pool member index by the host's algorithm, among healthy
/// members. When every member is down the pick fails open over the
/// whole pool — trying a possibly-recovered member beats a hard 503.
fn pick_index(
    algorithm: &str,
    members: &[Upstream],
    states: &[Arc<MemberState>],
    lb: &HostLb,
    client_ip: Option<IpAddr>,
    now: Instant,
    hash_key: Option<&str>,
) -> usize {
    debug_assert_eq!(members.len(), states.len());
    let healthy: Vec<usize> = (0..members.len())
        .filter(|&i| !members[i].drain && states[i].is_healthy(now))
        .collect();
    // Fail open over the non-drained pool when every member is
    // down; drained members never take new requests (phase 5
    // part 2). build_candidates guarantees >=1 non-drained here.
    let all: Vec<usize> = (0..members.len())
        .filter(|&i| !members[i].drain)
        .collect();
    let candidates: &[usize] = if healthy.is_empty() { &all } else { &healthy };
    match algorithm {
        "weighted" => {
            // Smooth weighted round robin (nginx): each candidate's
            // current weight grows by its weight, the max wins and
            // pays back the candidate total.
            let _guard = lb.swrr_lock.lock().unwrap();
            let total: i64 = candidates
                .iter()
                .map(|&i| members[i].weight.max(1) as i64)
                .sum();
            let mut best = candidates[0];
            let mut best_current = i64::MIN;
            for &i in candidates {
                let mut current = lb_member_current(&states[i]);
                *current += members[i].weight.max(1) as i64;
                if *current > best_current {
                    best_current = *current;
                    best = i;
                }
            }
            *lb_member_current(&states[best]) -= total;
            best
        }
        "least_connections" => {
            let min = candidates
                .iter()
                .map(|&i| states[i].inflight.load(Ordering::Relaxed))
                .min()
                .unwrap_or(0);
            let ties: Vec<usize> = candidates
                .iter()
                .copied()
                .filter(|&i| states[i].inflight.load(Ordering::Relaxed) == min)
                .collect();
            ties[(lb.rr.fetch_add(1, Ordering::Relaxed) as usize) % ties.len()]
        }
        "ip_hash" => {
            use std::hash::{Hash, Hasher};
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            match hash_key.filter(|k| !k.is_empty()) {
                Some(k) => k.hash(&mut hasher),
                None => client_ip.hash(&mut hasher),
            }
            candidates[(hasher.finish() as usize) % candidates.len()]
        }
        "ketama" => ketama_pick(members, candidates, lb, client_ip),
        "random" => {
            let seed = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0)
                ^ lb.rr.fetch_add(0x9e3779b97f4a7c15, Ordering::Relaxed);
            candidates[(crate::advanced::fnv_hash(&seed.to_string()) as usize) % candidates.len()]
        }
        "fnv_hash" => {
            let key = hash_key.filter(|k| !k.is_empty()).map(str::to_string)
                .unwrap_or_else(|| client_ip.map(|ip| ip.to_string()).unwrap_or_default());
            candidates[(crate::advanced::fnv_hash(&key) as usize) % candidates.len()]
        }
        // "round_robin" and anything unknown (validation whitelists
        // the stored value; this is the safe fallback).
        _ => candidates[(lb.rr.fetch_add(1, Ordering::Relaxed) as usize) % candidates.len()],
    }
}

/// FNV-1a 64-bit: stable across processes and Rust releases
/// (unlike DefaultHasher), which the ketama node addresses need —
/// a member's ring points must not move when the process restarts.
fn fnv1a64(seed: u64, bytes: &[u8]) -> u64 {
    let mut hash = seed;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Stable synthetic ring address for one pool member.
/// pingora-ketama buckets are SocketAddrs and ring points are
/// hashed from the address string, but pool members may be
/// hostnames. Deriving a synthetic IPv6 address from the member's
/// host:port (never from its pool index) keeps every member's
/// points identical when another member is added or removed —
/// that is the whole point of consistent hashing. 128 bits of
/// FNV-1a make an accidental address collision between distinct
/// members negligible; identical host:port members are the same
/// member by definition.
fn ketama_node_addr(member: &Upstream) -> std::net::SocketAddr {
    let key = format!("{}:{}", member.host.to_ascii_lowercase(), member.port);
    let hi = fnv1a64(0xcbf2_9ce4_8422_2325, key.as_bytes());
    let lo = fnv1a64(0x8422_2325_cbf2_9ce4, key.as_bytes());
    let mut octets = [0u8; 16];
    octets[..8].copy_from_slice(&hi.to_be_bytes());
    octets[8..].copy_from_slice(&lo.to_be_bytes());
    std::net::SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::from(octets)), member.port)
}

/// Ketama consistent hashing (phase 4, pingora-ketama): the
/// client IP is hashed onto a continuum of virtual points
/// (160 per weight unit, nginx-style), so clients spread evenly
/// like ip_hash but removing/adding a member remaps only that
/// member's share of clients instead of nearly all of them.
/// Member weights scale the point count, capped so an absurd
/// weight cannot blow up the ring (32 members x cap x 160
/// points worst case). The ring is cached per host and rebuilt
/// only when the candidate set changes (config edit or a member
/// entering/leaving the healthy set).
fn ketama_pick(
    members: &[Upstream],
    candidates: &[usize],
    lb: &HostLb,
    client_ip: Option<IpAddr>,
) -> usize {
    const MAX_KETAMA_WEIGHT: u32 = 100;
    let fingerprint = candidates
        .iter()
        .map(|&i| {
            format!(
                "{}:{}:{}",
                members[i].host.to_ascii_lowercase(),
                members[i].port,
                members[i].weight.clamp(1, MAX_KETAMA_WEIGHT)
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let mut cache = lb.ketama.lock().unwrap();
    let stale = cache
        .as_ref()
        .map(|ring| ring.fingerprint != fingerprint)
        .unwrap_or(true);
    if stale {
        let mut nodes = HashMap::new();
        let buckets: Vec<pingora_ketama::Bucket> = candidates
            .iter()
            .map(|&i| {
                let addr = ketama_node_addr(&members[i]);
                nodes.insert(addr, i);
                pingora_ketama::Bucket::new(
                    addr,
                    members[i].weight.clamp(1, MAX_KETAMA_WEIGHT),
                )
            })
            .collect();
        *cache = Some(KetamaRing {
            fingerprint,
            continuum: pingora_ketama::Continuum::new(&buckets),
            nodes,
        });
    }
    let ring = cache.as_ref().expect("ring just built");
    let key = client_ip.map(|ip| ip.to_string()).unwrap_or_default();
    ring.continuum
        .node(key.as_bytes())
        .and_then(|addr| ring.nodes.get(&addr).copied())
        .unwrap_or(candidates[0])
}

fn lb_member_current(state: &MemberState) -> std::sync::MutexGuard<'_, i64> {
    state.swrr_current.lock().unwrap()
}

/// First geo rule whose country list contains `country`.
fn geo_rule_for<'a>(rules: &'a [GeoRule], country: Option<&str>) -> Option<&'a GeoRule> {
    let country = country?;
    rules
        .iter()
        .find(|r| r.countries.iter().any(|c| c.eq_ignore_ascii_case(country)))
}

/// One upstream candidate for a request, in preference order. The
/// data plane tries them in order at connect time (SSRF guard + DNS
/// per candidate), so an unresolvable selected member falls through
/// to the next healthy alternative instead of a branded 523.
#[derive(Clone)]
struct Candidate {
    scheme: String,
    host: String,
    port: u16,
    /// Pool member state for in-flight counting and passive health;
    /// None for location/geo/legacy single targets.
    member: Option<Arc<MemberState>>,
}

/// Ordered upstream candidates for one request. Precedence:
/// matching location (path-specific, pre-Wave-G behavior) → geo rule
/// for the client's country → load-balancer pool pick (+ remaining
/// members as connect-time fallbacks, healthy first) → legacy
/// single forward target.
/// Sticky-cookie name (phase 5 part 2). Value: 16 hex chars of
/// FNV-1a over the member's `host:port` — stable across restarts
/// and pool edits (never the pool index), opaque to clients.
pub(crate) const STICKY_COOKIE: &str = "PPM_STICKY";

fn sticky_value(host: &str, port: u16) -> String {
    let key = format!("{}:{}", host.to_ascii_lowercase(), port);
    format!("{:016x}", fnv1a64(0xcbf2_9ce4_8422_2325, key.as_bytes()))
}

/// Extract our sticky value from a Cookie header, if present.
fn sticky_cookie_value(cookie_header: Option<&str>) -> Option<String> {
    let header = cookie_header?;
    for part in header.split(';') {
        let part = part.trim();
        if let Some(v) = part.strip_prefix(STICKY_COOKIE).and_then(|r| r.strip_prefix('=')) {
            let v = v.trim().trim_matches('"');
            if !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

fn build_candidates(
    entry: &ProxyHost,
    path: &str,
    client_ip: Option<IpAddr>,
    country: Option<&str>,
) -> Vec<Candidate> {
    build_candidates_sticky(entry, path, client_ip, country, None)
}

fn build_candidates_sticky(
    entry: &ProxyHost,
    path: &str,
    client_ip: Option<IpAddr>,
    country: Option<&str>,
    sticky: Option<&str>,
) -> Vec<Candidate> {
    build_candidates_hash(entry, path, client_ip, country, sticky, None)
}
fn build_candidates_hash(
    entry: &ProxyHost,
    path: &str,
    client_ip: Option<IpAddr>,
    country: Option<&str>,
    sticky: Option<&str>,
    hash_key: Option<&str>,
) -> Vec<Candidate> {
    if let Some((scheme, host, port)) = ManagerProxy::location_upstream(entry, path) {
        return vec![Candidate {
            scheme,
            host,
            port,
            member: None,
        }];
    }
    if let Some(rule) = geo_rule_for(&entry.geo_rules, country) {
        return vec![Candidate {
            scheme: entry.forward_scheme.clone(),
            host: rule.host.clone(),
            port: rule.port,
            member: None,
        }];
    }
    if !entry.upstreams.is_empty() {
        // Drain (phase 5 part 2): drained members take no new
        // requests and are not retry fallbacks either. If every
        // member is drained there is no candidate at all and the
        // caller answers 503 — silently un-draining would defeat
        // maintenance drains.
        if entry.upstreams.iter().all(|u| u.drain) {
            return Vec::new();
        }
        let lb = host_lb(entry.id);
        let states: Vec<Arc<MemberState>> = entry
            .upstreams
            .iter()
            .map(|u| member_state(entry.id, &u.host, u.port))
            .collect();
        let now = Instant::now();
        // Sticky cookie (opt-in): a request bearing PPM_STICKY for
        // a healthy, non-drained member returns to that member,
        // whatever the algorithm; otherwise the algorithm picks
        // and the response re-issues the cookie.
        let sticky_pick = sticky.and_then(|v| {
            entry.upstreams.iter().position(|u| {
                !u.drain && sticky_value(&u.host, u.port) == v
            })
        }).filter(|&i| states[i].is_healthy(now));
        let pick = sticky_pick.unwrap_or_else(|| {
            pick_index(
                &entry.lb_algorithm,
                &entry.upstreams,
                &states,
                &lb,
                client_ip,
                now,
                hash_key,
            )
        });
        if entry
            .upstreams
            .iter()
            .zip(&states)
            .all(|(u, s)| u.drain || !s.is_healthy(now))
        {
            log::warn!(
                "proxy host {}: all {} upstream members marked down; failing open",
                entry.id,
                entry.upstreams.len()
            );
        }
        let mut order = vec![pick];
        // Fallbacks (retry excludes the failed member by walking
        // this list forward — the select_with equivalent in PPM's
        // own pool): remaining healthy non-drained members first
        // (configured order), then down non-drained members.
        for want_healthy in [true, false] {
            for i in 0..entry.upstreams.len() {
                if i != pick
                    && !entry.upstreams[i].drain
                    && states[i].is_healthy(now) == want_healthy
                {
                    order.push(i);
                }
            }
        }
        return order
            .into_iter()
            .map(|i| Candidate {
                scheme: entry.forward_scheme.clone(),
                host: entry.upstreams[i].host.clone(),
                port: entry.upstreams[i].port,
                member: Some(states[i].clone()),
            })
            .collect();
    }
    if entry.service_discovery_enabled && !entry.service_discovery_name.trim().is_empty() {
        let name = entry.service_discovery_name.trim().to_string();
        if crate::advanced::discovery_stale(&name, entry.service_discovery_interval_secs) {
            // Background refresh; current request uses last good set
            // (or legacy target until first refresh lands).
            let lookup = name.clone();
            let port = entry.forward_port;
            tokio::spawn(async move {
                if let Ok(addrs) = tokio::net::lookup_host((lookup.as_str(), port)).await {
                    let mut ips: Vec<IpAddr> = Vec::new();
                    for a in addrs { if !ips.contains(&a.ip()) { ips.push(a.ip()); } }
                    crate::advanced::store_discovered(&lookup, ips);
                }
            });
        }
        let discovered = crate::advanced::discovered_addresses(&name);
        if !discovered.is_empty() {
            // Rotate start by hash/rr so discovered set is load-balanced.
            let start = (crate::advanced::fnv_hash(&format!("{}:{}", entry.id, client_ip.map(|i| i.to_string()).unwrap_or_default())) as usize) % discovered.len();
            return (0..discovered.len()).map(|i| Candidate {
                scheme: entry.forward_scheme.clone(),
                host: discovered[(start+i)%discovered.len()].to_string(),
                port: entry.forward_port,
                member: None,
            }).collect();
        }
    }
    vec![Candidate {
        scheme: entry.forward_scheme.clone(),
        host: entry.forward_host.clone(),
        port: entry.forward_port,
        member: None,
    }]
}

// ---------- active health probes ----------
//
// One probe thread per host that has >1 upstreams AND health checks
// enabled; none otherwise (resource discipline). The supervisor tick
// piggybacks on the snapshot poller's 5s loop in main.rs and
// reconciles the running set against the live snapshot, so config
// edits start/stop/replace probes without a restart.

struct ProbeTask {
    stop: Arc<AtomicBool>,
    fingerprint: String,
}

fn probe_tasks() -> &'static Mutex<HashMap<i64, ProbeTask>> {
    static TASKS: OnceLock<Mutex<HashMap<i64, ProbeTask>>> = OnceLock::new();
    TASKS.get_or_init(|| Mutex::new(HashMap::new()))
}

#[derive(Clone)]
struct ProbeConfig {
    host_id: i64,
    scheme: String,
    members: Vec<Upstream>,
    path: String,
    interval: Duration,
    expected_status: u16,
    timeout: Duration,
    healthy_threshold: u32,
    unhealthy_threshold: u32,
    /// Probe port override; 0 = member port.
    port: u16,
    expected_body: String,
    verify_tls: bool,
    allow_private: bool,
    panel_managed: bool,
}

pub fn health_supervisor_tick(snapshot: &SharedSnapshot) {
    let snap = snapshot.read().unwrap().clone();
    let mut desired: HashMap<i64, (String, ProbeConfig)> = HashMap::new();
    for host in &snap.proxy_hosts {
        if !host.enabled || host.upstreams.len() <= 1 || !host.health_check.enabled {
            continue;
        }
        let cfg = ProbeConfig {
            host_id: host.id,
            scheme: host.forward_scheme.clone(),
            members: host.upstreams.clone(),
            path: if host.health_check.path.is_empty() {
                "/".to_string()
            } else {
                host.health_check.path.clone()
            },
            interval: Duration::from_secs(host.health_check.interval_seconds.clamp(5, 600) as u64),
            expected_status: host.health_check.expected_status,
            timeout: Duration::from_secs(host.health_check.timeout_seconds.clamp(1, 60) as u64),
            healthy_threshold: host.health_check.healthy_threshold.clamp(1, 100),
            unhealthy_threshold: host.health_check.unhealthy_threshold.clamp(1, 100),
            port: host.health_check.port,
            expected_body: host.health_check.expected_body.clone(),
            verify_tls: host.health_check.verify_tls,
            allow_private: snap.allow_private_upstreams,
            panel_managed: snap.is_panel_host(host.id),
        };
        let fingerprint = format!(
            "{}|{:?}|{}|{:?}|{}|{:?}|{}|{}|{}|{}|{}|{}|{}",
            cfg.scheme,
            cfg.members
                .iter()
                .map(|u| format!("{}:{}:{}", u.host, u.port, u.weight))
                .collect::<Vec<_>>(),
            cfg.path,
            cfg.interval,
            cfg.expected_status,
            cfg.timeout,
            cfg.healthy_threshold,
            cfg.unhealthy_threshold,
            cfg.port,
            cfg.expected_body,
            cfg.verify_tls,
            cfg.allow_private,
            cfg.panel_managed
        );
        desired.insert(host.id, (fingerprint, cfg));
    }

    let mut tasks = probe_tasks().lock().unwrap();
    // Stop tasks whose host no longer qualifies or whose config changed.
    let stale: Vec<i64> = tasks
        .iter()
        .filter(|(id, task)| {
            desired
                .get(id)
                .map(|(fp, _)| fp != &task.fingerprint)
                .unwrap_or(true)
        })
        .map(|(id, _)| *id)
        .collect();
    for id in stale {
        if let Some(task) = tasks.remove(&id) {
            task.stop.store(true, Ordering::SeqCst);
        }
    }
    // Start tasks for newly qualifying hosts.
    for (id, (fingerprint, cfg)) in desired {
        if tasks.contains_key(&id) {
            continue;
        }
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = stop.clone();
        std::thread::spawn(move || probe_loop(cfg, thread_stop));
        tasks.insert(id, ProbeTask { stop, fingerprint });
    }
}

fn probe_loop(cfg: ProbeConfig, stop: Arc<AtomicBool>) {
    loop {
        for member in &cfg.members {
            if stop.load(Ordering::SeqCst) {
                return;
            }
            let ok = probe_one(&cfg, member);
            member_state(cfg.host_id, &member.host, member.port).probe_result_thresholds(
                ok,
                cfg.healthy_threshold,
                cfg.unhealthy_threshold,
            );
        }
        // Sleep the interval in 1s slices so config changes stop
        // the task promptly.
        let mut waited = Duration::ZERO;
        while waited < cfg.interval {
            if stop.load(Ordering::SeqCst) {
                return;
            }
            let slice = Duration::from_secs(1).min(cfg.interval - waited);
            std::thread::sleep(slice);
            waited += slice;
        }
    }
}

/// One active probe (phase 5 part 2): resolve, TCP connect, and
/// a real `GET <path>` — over TLS for https upstreams (BoringSSL
/// client, the same stack as the data plane; certificate chain +
/// hostname verified unless `verify_tls` is off, IP-literal hosts
/// skip only the name check, mirroring upstream_peer). The status
/// must match `expected_status` (0 = any status < 500) and, when
/// `expected_body` is set, the (de-chunked) response must contain
/// it. `port` overrides the member port; `timeout` bounds
/// connect, handshake and response. The SSRF guard applies
/// exactly as at connect time: a blocked target is reported down
/// without connecting.
fn probe_one(cfg: &ProbeConfig, member: &Upstream) -> bool {
    use std::io::{Read, Write};
    // S3 pinning, same as the data plane: resolve ONCE, SSRF-check
    // every resolved address, connect to that exact IP.
    use std::net::ToSocketAddrs;
    let probe_port = if cfg.port != 0 { cfg.port } else { member.port };
    let ips: Vec<IpAddr> = if let Ok(ip) = member.host.parse::<IpAddr>() {
        vec![ip]
    } else {
        match (member.host.as_str(), probe_port).to_socket_addrs() {
            Ok(addrs) => {
                let mut ips: Vec<IpAddr> = Vec::new();
                for addr in addrs {
                    if !ips.contains(&addr.ip()) {
                        ips.push(addr.ip());
                    }
                }
                ips
            }
            Err(_) => return false,
        }
    };
    let exempt = panel_loopback_exempt(cfg.panel_managed, &member.host);
    let Ok(ip) = pinned_ip(&ips, cfg.allow_private, exempt) else {
        return false;
    };
    let addr = SocketAddr::new(ip, probe_port);
    let timeout = cfg.timeout;
    let Ok(stream) = std::net::TcpStream::connect_timeout(&addr, timeout) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    // Box the plain/TLS stream behind one Read+Write.
    trait ReadWrite: Read + Write {}
    impl<T: Read + Write> ReadWrite for T {}
    let mut stream: Box<dyn ReadWrite> = if cfg.scheme == "https" {
        let mut builder =
            match boring::ssl::SslConnector::builder(boring::ssl::SslMethod::tls()) {
                Ok(b) => b,
                Err(_) => return false,
            };
        if cfg.verify_tls {
            // SslConnector::builder alone loads no trust roots:
            // without default verify paths (SSL_CERT_FILE /
            // system store, exactly what Pingora's connector
            // sets) every https probe would fail verification.
            builder.set_verify(boring::ssl::SslVerifyMode::PEER);
            if builder.set_default_verify_paths().is_err() {
                return false;
            }
        } else {
            builder.set_verify(boring::ssl::SslVerifyMode::NONE);
        }
        let connector = builder.build();
        let mut conf = match connector.configure() {
            Ok(c) => c,
            Err(_) => return false,
        };
        // IP-literal SNI can never hostname-match (see
        // upstream_peer); chain verification still applies.
        if !cfg.verify_tls || member.host.parse::<IpAddr>().is_ok() {
            conf.set_verify_hostname(false);
        }
        match conf.connect(&member.host, stream) {
            Ok(tls) => Box::new(tls),
            Err(_) => return false,
        }
    } else {
        Box::new(stream)
    };
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: PingoraProxyManager-HealthCheck\r\nConnection: close\r\n\r\n",
        cfg.path, member.host
    );
    if stream.write_all(request.as_bytes()).is_err() {
        return false;
    }
    // Bounded read: status line + enough body for the substring
    // validator; a member streaming forever cannot pin the probe.
    let mut raw: Vec<u8> = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.len() >= 65536 {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    if raw.is_empty() {
        return false;
    }
    let text = String::from_utf8_lossy(&raw);
    let status: Option<u16> = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok());
    let status_ok = match status {
        Some(code) if cfg.expected_status == 0 => code < 500,
        Some(code) => code == cfg.expected_status,
        None => false,
    };
    if !status_ok {
        return false;
    }
    if cfg.expected_body.is_empty() {
        return true;
    }
    // Body = after the header block, de-chunked when needed so a
    // substring split across chunks still matches.
    let body = match text.split_once("\r\n\r\n") {
        Some((head, rest)) => {
            if head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
                dechunk(rest)
            } else {
                rest.to_string()
            }
        }
        None => return false,
    };
    body.contains(&cfg.expected_body)
}

/// Minimal HTTP chunked de-framing for the probe body validator.
fn dechunk(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    loop {
        let Some((line, after)) = rest.split_once("\r\n") else { break };
        let Ok(size) = usize::from_str_radix(line.trim().split(';').next().unwrap_or(""), 16)
        else {
            break;
        };
        if size == 0 {
            break;
        }
        let take = size.min(after.len());
        out.push_str(&after[..take]);
        rest = after[take..].strip_prefix("\r\n").unwrap_or(&after[take..]);
    }
    out
}

/// Segment-boundary location match: `/api` matches `/api` and
/// `/api/...` but never `/apixyz`; `/` (and empty) match all.
fn location_matches(location: &str, path: &str) -> bool {
    if location.is_empty() || location == "/" {
        return true;
    }
    let loc = location.trim_end_matches('/');
    path == loc
        || path
            .strip_prefix(loc)
            .is_some_and(|rest| rest.starts_with('/'))
}

impl ManagerProxy {
    /// Longest-prefix location match for `path`, if any. A matching
    /// location is the most specific routing rule and wins over geo
    /// rules and the load-balancer pool (see build_candidates).
    fn location_upstream(host_entry: &ProxyHost, path: &str) -> Option<(String, String, u16)> {
        let mut best: Option<&crate::model::Location> = None;
        for loc in &host_entry.locations {
            if location_matches(&loc.path, path)
                && best.map(|b| loc.path.len() > b.path.len()).unwrap_or(true)
            {
                best = Some(loc);
            }
        }
        best.map(|loc| {
            (
                loc.forward_scheme.clone(),
                loc.forward_host.clone(),
                loc.forward_port,
            )
        })
    }
}

#[async_trait]
impl ProxyHttp for ManagerProxy {
    type CTX = Ctx;

    fn new_ctx(&self) -> Self::CTX {
        Ctx {
            upstream: None,
            candidates: Vec::new(),
            lb_member: None,
            hsts: false,
            strip_auth: false,
            panel_managed: false,
            error_pages: true,
            error_override: None,
            final_status: None,
            ddos_conn_ip: None,
            current_candidate: None,
            next_candidate: 0,
            connect_attempts: 0,
            advance_candidate: false,
            connect_failure_marked: false,
            lb_sticky_cookie: false,
            lb_passive_max_fails: 1,
            websocket_support: false,
            compression_enabled: true,
            cache_headers_enabled: true,
            http_cache_enabled: false,
            http_cache_ttl_secs: 300,
            http_cache_negative_enabled: false,
            http_cache_negative_ttl_secs: 60,
            http_cache_background_revalidate: false,
            http_cache_swr_secs: 60,
            upstream_tuning: UpstreamTuning::default(),
            upstream_mtls_enabled: false,
            upstream_client_cert_id: None,
            max_request_body_bytes: 0,
            request_body_seen: 0,
            conn_addr: None,
            proxy_host_id: 0,
            client_cert_subject: None,
            grpc_request: false,
            websocket_upgrade: false,
            cache_key: None,
            cache_host_id: 0,
            cache_status: None,
            accept_encoding: None,
            request_method: String::new(),
            request_path: String::new(),
            request_has_authorization: false,
            request_has_cookie: false,
            request_has_range: false,
            request_has_query: false,
            request_accepts_html: false,
            encoder: None,
            branding_enabled: false,
            branding_title_from: String::new(),
            branding_title_to: String::new(),
            branding_buffer: None,
            branding_overflow: false,
            branding_compress: None,
            adv: None,
            request_id: String::new(),
            upstream_started: None,
            upstream_ms: 0,
            inflight_guard: None,
            inflight_host: None,
            grpc_web_original_content_type: None,
            mirror_body: Vec::new(),
            mirror_overflow: false,
            start: std::time::Instant::now(),
        }
    }

    fn init_downstream_modules(&self, modules: &mut pingora::modules::http::HttpModules) {
        modules.add_module(Box::new(pingora::modules::http::grpc_web::GrpcWeb));
        modules.add_module(pingora::modules::http::compression::ResponseCompressionBuilder::enable(0));
    }
    fn init_upstream_modules(&self, _modules: &mut pingora::modules::http::HttpModules) {
        // upstream_modules feature enabled; no upstream module is
        // registered by default (compression/cache stay in PPM hooks).
    }
    /// Phase 5 part 1: apply the global downstream timeouts to
    /// this session (hot-applied from settings; defaults are
    /// Pingora's own) and register the connection with the cap
    /// registry. Runs after the request header is read — Pingora
    /// 0.9.1 has no hook before that, so the header read itself
    /// keeps Pingora's built-in 60s H1 read timeout (conn.rs).
    async fn early_request_filter(
        &self,
        session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        let cfg = crate::conn::current_config();
        let downstream = session.as_downstream_mut();
        downstream.set_read_timeout(
            (cfg.read_timeout_secs > 0)
                .then(|| Duration::from_secs(cfg.read_timeout_secs as u64)),
        );
        downstream.set_write_timeout(
            (cfg.write_timeout_secs > 0)
                .then(|| Duration::from_secs(cfg.write_timeout_secs as u64)),
        );
        downstream.set_min_send_rate(
            (cfg.min_send_rate_bps > 0).then_some(cfg.min_send_rate_bps as usize),
        );
        // gRPC-Web bridge is opt-in per host: downstream modules run
        // before request_filter, so hide the media type from the
        // bridge unless the routed host enabled it; request_filter
        // restores it for non-bridged hosts.
        {
            let host = request_host(session);
            let enabled = self.snapshot.read().unwrap().proxy_host_for(&host).map(|h| h.grpc_web_enabled).unwrap_or(false);
            if !enabled {
                if let Some(ct) = header_str(session, "content-type") {
                    if ct.to_ascii_lowercase().starts_with("application/grpc-web") {
                        ctx.grpc_web_original_content_type = Some(ct);
                        let _ = session.req_header_mut().insert_header("content-type", "application/x-ppm-grpc-web-passthrough");
                    }
                }
            }
        }
        ctx.conn_addr = session.client_addr().and_then(|a| a.as_inet()).copied();
        crate::conn::session_started(ctx.conn_addr);
        Ok(())
    }

    /// Per-host request body cap (phase 5 part 1): streaming
    /// count for chunked / understated bodies; the declared
    /// Content-Length case is already refused in request_filter
    /// before any body byte reaches the upstream. On overflow
    /// the branded 413 is forced via ctx.error_override (the
    /// fail_to_proxy path); if the upstream already answered,
    /// that response stands and the connection is dropped.
    async fn request_body_filter(
        &self,
        _session: &mut Session,
        body: &mut Option<bytes::Bytes>,
        _end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        if ctx.adv.as_ref().map(|h| h.mirror_enabled).unwrap_or(false) {
            if let Some(chunk) = body.as_ref() {
                if ctx.mirror_body.len() + chunk.len() <= 65_536 {
                    ctx.mirror_body.extend_from_slice(chunk);
                } else { ctx.mirror_overflow = true; }
            }
        }
        if ctx.max_request_body_bytes > 0 {
            if let Some(chunk) = body.as_ref() {
                ctx.request_body_seen =
                    ctx.request_body_seen.saturating_add(chunk.len() as u64);
                if ctx.request_body_seen > ctx.max_request_body_bytes {
                    ctx.error_override = Some(413);
                    let mut e = Error::explain(
                        pingora::ErrorType::HTTPStatus(413),
                        "request body exceeds the per-host size cap",
                    );
                    e.set_retry(false);
                    return Err(e);
                }
            }
        }
        Ok(())
    }

    /// H1 keepalive reuse: the connection stays counted against
    /// the TCP caps for its keepalive window (conn.rs).
    fn persist_connection_context(
        &self,
        _session: &Session,
        ctx: &Self::CTX,
    ) -> Option<Box<dyn std::any::Any + Send + Sync>> {
        crate::conn::mark_reusable(ctx.conn_addr);
        None
    }

    async fn request_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<bool> {
        // Opportunistic Cloudflare-proxied-hostname refresh behind a
        // 5-minute gate (errpage.rs); never blocks the request.
        errpage::maybe_refresh(&self.data_dir);
        let host = request_host(session);
        let uri = session.req_header().uri.to_string();
        let path = session.req_header().uri.path().to_string();
        let snap = self.snapshot.read().unwrap().clone();
        if absolute_form_mismatch(session, self.tls) {
            return respond(session, StatusCode::BAD_REQUEST, &[]).await;
        }
        // SNI/Host mismatch: the certificate was selected for the
        // SNI name; routing by a different Host would serve another
        // vhost under this connection's TLS identity. 421 per RFC.
        if self.tls {
            if let Some(sni) = sni_host(session) {
                if sni != host {
                    return respond(
                        session,
                        StatusCode::from_u16(421).unwrap(),
                        &[],
                    )
                    .await;
                }
            }
        }

        // ACME HTTP-01 challenges come before everything else on plain
        // HTTP (ACME.md §5): the CA arrives over HTTP, a redirect would
        // fail validation, and a domain mid-issuance usually has no
        // route yet — routing first would 404 the challenge.
        if !self.tls {
            if let Some(answer) = acme_challenge_answer(&self.challenges, &path) {
                return match answer {
                    Some(key_authorization) => {
                        respond_text(session, StatusCode::OK, "text/plain", &key_authorization)
                            .await
                    }
                    None => respond(session, StatusCode::NOT_FOUND, &[]).await,
                };
            }
        }

        // Redirection hosts.
        if let Some(redir) = snap.redirection_host_for(&host) {
            // Force SSL is exactly ssl_forced: merely attaching a
            // certificate must not redirect (force_ssl=false has to
            // really mean HTTP keeps working).
            if !self.tls
                && force_ssl_redirects(
                    &self.data_dir,
                    redir.ssl_forced,
                    redir.certificate_id,
                    &host,
                )
            {
                return redirect_to_https(session, &host).await;
            }
            let target = if redir.preserve_path {
                format!(
                    "{}://{}{}",
                    redir.forward_scheme,
                    redir.forward_domain,
                    path_and_query(session)
                )
            } else {
                format!("{}://{}/", redir.forward_scheme, redir.forward_domain)
            };
            let status =
                StatusCode::from_u16(redir.status_code).unwrap_or(StatusCode::MOVED_PERMANENTLY);
            return respond(session, status, &[("Location", target)]).await;
        }

        // Dead (404) hosts: branded page (no per-host opt-out field
        // on dead hosts; Cloudflare-CDN suppression still applies).
        if let Some(dead) = snap.dead_host_for(&host) {
            if !self.tls
                && force_ssl_redirects(&self.data_dir, dead.ssl_forced, dead.certificate_id, &host)
            {
                return redirect_to_https(session, &host).await;
            }
            return respond_branded(session, 404, true, &[]).await;
        }

        // Proxy hosts.
        let entry = match snap.proxy_host_for(&host) {
            Some(e) => e.clone(),
            None => {
                // A configured but disabled host is a 503 (no upstream
                // available), distinct from an unknown domain's 404.
                if let Some(disabled) = snap.proxy_hosts.iter().find(|h| {
                    !h.enabled
                        && h.domain_names
                            .iter()
                            .any(|d| crate::model::domain_matches(d, &host))
                }) {
                    let enabled_pages = disabled.error_pages;
                    let hsts = self.tls && disabled.hsts_enabled;
                    return respond_branded_hsts(session, 503, enabled_pages, &[], hsts).await;
                }
                return respond_branded(session, 404, true, &[]).await;
            }
        };
        ctx.error_pages = entry.error_pages;
        // Per-host request size caps (phase 5 part 1), before any
        // other host policy or upstream work: headers over the
        // cap get 431, a declared Content-Length over the body
        // cap gets 413 without reading the body. 0 = unlimited.
        ctx.max_request_body_bytes = entry.max_request_body_bytes;
        if entry.max_request_header_bytes > 0 {
            let header_bytes = request_header_bytes(
                session.req_header().method.as_str(),
                &uri,
                session
                    .req_header()
                    .headers
                    .iter()
                    .map(|(name, value)| (name.as_str().len(), value.len())),
            );
            if header_bytes > entry.max_request_header_bytes {
                return respond_branded_hsts(
                    session,
                    431,
                    entry.error_pages,
                    &[],
                    self.tls && entry.hsts_enabled,
                )
                .await;
            }
        }
        if entry.max_request_body_bytes > 0 {
            let declared = session
                .req_header()
                .headers
                .get(http::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse::<u64>().ok());
            if declared.map(|n| n > entry.max_request_body_bytes).unwrap_or(false) {
                return respond_branded_hsts(
                    session,
                    413,
                    entry.error_pages,
                    &[],
                    self.tls && entry.hsts_enabled,
                )
                .await;
            }
        }
        ctx.client_cert_subject = tls_info(session)
            .filter(|info| info.client_cert_verified)
            .and_then(|info| info.client_cert_subject.clone());
        ctx.hsts = entry.hsts_enabled;
        let hsts = self.tls && entry.hsts_enabled;
        let panel_managed = snap.is_panel_host(entry.id);
        let stealth_cfg = crate::stealth::current_config();

        // Panel stealth decoy (Wave L, stealth.rs): with a secret
        // path set, everything on the panel domain outside it —
        // root included — 302s to the decoy (default Google).
        // ACME HTTP-01 was already answered above and is never
        // decoyed. Other hosts are unaffected.
        if panel_managed
            && !stealth_cfg.secret_path.is_empty()
            && crate::stealth::strip_secret_prefix(&path, &stealth_cfg.secret_path).is_none()
        {
            let mut headers = vec![("Location", stealth_cfg.decoy_redirect_url.clone())];
            if hsts {
                headers.push(("Strict-Transport-Security", HSTS_VALUE.to_string()));
            }
            return respond(session, StatusCode::FOUND, &headers).await;
        }

        // Bot-challenge verification endpoint (Wave L): intercepted
        // before upstream routing on protected hosts; on the panel
        // host it lives under the secret prefix when one is set.
        if stealth_cfg.bot_enabled
            && (panel_managed || entry.bot_protection)
            && crate::stealth::is_verify_path(&path, &stealth_cfg.secret_path, panel_managed)
        {
            if session.req_header().method != http::Method::POST {
                return respond(session, StatusCode::METHOD_NOT_ALLOWED, &[]).await;
            }
            let mut body = Vec::new();
            while let Ok(Some(chunk)) = session.read_request_body().await {
                body.extend_from_slice(&chunk);
                if body.len() > 64 * 1024 {
                    break;
                }
            }
            let parsed: serde_json::Value =
                serde_json::from_slice(&body).unwrap_or(serde_json::json!({}));
            let peer = client_ip(session).unwrap_or(IpAddr::from([0, 0, 0, 0]));
            let ip = crate::stealth::effective_client_ip(
                peer,
                header_str(session, "x-forwarded-for").as_deref(),
                header_str(session, "cf-connecting-ip").as_deref(),
            );
            let outcome = crate::stealth::verify_challenge(ip, &host, &parsed, self.tls);
            let status =
                StatusCode::from_u16(outcome.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            let text = outcome.body.to_string();
            let mut resp = ResponseHeader::build(status, Some(3))?;
            resp.insert_header("Content-Type", "application/json")?;
            resp.insert_header("Content-Length", text.len().to_string())?;
            resp.insert_header("Cache-Control", "no-store")?;
            if hsts {
                resp.insert_header("Strict-Transport-Security", HSTS_VALUE)?;
            }
            if let Some(cookie) = &outcome.set_cookie {
                resp.insert_header("Set-Cookie", cookie.clone())?;
            }
            session.write_response_header(Box::new(resp), false).await?;
            session
                .write_response_body(Some(bytes::Bytes::copy_from_slice(text.as_bytes())), true)
                .await?;
            return Ok(true);
        }

        // DDoS protection (Wave I, ddos.rs): per-IP/per-host rate
        // limits, connection cap, violation ladder to bans. Runs
        // before the SSL redirect and access list so floods are
        // counted and shed before any expensive work. Exemptions:
        // per-host opt-out and the panel-managed host (fully exempt
        // — the owner must never be locked out of the panel by his
        // own limiter; whitelist/global-enable live in ddos.rs).
        if entry.ddos_protection && !snap.is_panel_host(entry.id) {
            if let Some(ip) = client_ip(session) {
                let (decision, charged) =
                    crate::ddos::check(ip, entry.id, &host, entry.ddos_rate_per_minute);
                match decision {
                    crate::ddos::Decision::Allow => {
                        if charged {
                            ctx.ddos_conn_ip = Some(ip);
                        }
                    }
                    crate::ddos::Decision::RateLimited { retry_after_secs } => {
                        return respond_branded_hsts(
                            session,
                            429,
                            entry.error_pages,
                            &[("Retry-After", retry_after_secs.to_string())],
                            hsts,
                        )
                        .await;
                    }
                    crate::ddos::Decision::Banned { retry_after_secs } => {
                        return respond_branded_hsts(
                            session,
                            403,
                            entry.error_pages,
                            &[("Retry-After", retry_after_secs.to_string())],
                            hsts,
                        )
                        .await;
                    }
                }
            }
        }

        // Strict per-host scanner block: 403 before the Force-SSL
        // redirect, bot gate, access list and upstream, so scan
        // probes never reach a scan-banning upstream on either
        // scheme. Opt-in per host only.
        if entry.exploit_block_strict && is_strict_exploit_uri(&uri) {
            return respond_branded_hsts(session, 403, entry.error_pages, &[], hsts).await;
        }

        // Plain-HTTP instance: only an explicit Force SSL upgrades
        // to HTTPS. A certificated host with ssl_forced=false is
        // proxied in the clear on HTTP and over TLS on HTTPS —
        // attaching a certificate alone never redirects.
        if !self.tls
            && force_ssl_redirects(
                &self.data_dir,
                entry.ssl_forced,
                entry.certificate_id,
                &host,
            )
        {
            return redirect_to_https(session, &host).await;
        }

        // Downstream client-certificate verification (phase 4):
        // the handshake already required a CA-signed certificate
        // for this SNI (see DynamicCertStore); this is the
        // fail-closed second line for every path the handshake
        // cannot cover — plain HTTP without a Force-SSL redirect,
        // a resumed session, or a verify toggle switched on after
        // the connection was established. No verified client
        // certificate, no service on this host.
        if entry.client_cert_verify_enabled {
            let verified = self.tls
                && tls_info(session)
                    .map(|info| info.client_cert_verified)
                    .unwrap_or(false);
            if !verified {
                log::warn!(
                    "proxy host {} ({}): client certificate required but not verified; refusing",
                    entry.id,
                    host
                );
                return respond_branded_hsts(session, 403, entry.error_pages, &[], hsts).await;
            }
        }

        // Bot gate (Wave L, stealth.rs): datacenter/automation
        // visitors on the panel host (always) or bot_protection
        // hosts solve a PoW (+puzzle on hard) challenge; whitelist,
        // pass cookie and verified good bots skip it. Runs after
        // the SSL redirect so the pass cookie is minted over HTTPS.
        if stealth_cfg.bot_enabled && (panel_managed || entry.bot_protection) {
            let peer = client_ip(session).unwrap_or(IpAddr::from([0, 0, 0, 0]));
            let ua = header_str(session, "user-agent");
            let cookie = header_str(session, "cookie");
            let xff = header_str(session, "x-forwarded-for");
            let cf_ip = header_str(session, "cf-connecting-ip");
            let accept = header_str(session, "accept");
            let lang = accept_language(session);
            let action = crate::stealth::gate(&crate::stealth::GateInput {
                peer_ip: peer,
                x_forwarded_for: xff.as_deref(),
                cf_connecting_ip: cf_ip.as_deref(),
                user_agent: ua.as_deref(),
                cookie_header: cookie.as_deref(),
                method: session.req_header().method.as_str(),
                uri: &uri,
                path: &path,
                accept: accept.as_deref(),
                accept_language: lang.as_deref(),
                panel_managed,
                host_bot_protection: entry.bot_protection,
                host: &host,
            });
            match action {
                crate::stealth::GateAction::Pass => {}
                crate::stealth::GateAction::ForbiddenJson => {
                    return respond_text_hsts(
                        session,
                        StatusCode::FORBIDDEN,
                        "application/json",
                        "{\"error\":\"bot_challenge_required\"}",
                        hsts,
                    )
                    .await;
                }
                crate::stealth::GateAction::Challenge(page) => {
                    let mut resp = ResponseHeader::build(StatusCode::OK, Some(3))?;
                    resp.insert_header("Content-Type", "text/html; charset=utf-8")?;
                    resp.insert_header("Content-Length", page.len().to_string())?;
                    resp.insert_header("Cache-Control", "no-store")?;
                    if hsts {
                        resp.insert_header("Strict-Transport-Security", HSTS_VALUE)?;
                    }
                    session.write_response_header(Box::new(resp), false).await?;
                    session
                        .write_response_body(Some(bytes::Bytes::from(page)), true)
                        .await?;
                    return Ok(true);
                }
            }
        }

        if entry.block_exploits && is_exploit_uri(&uri) {
            return respond_branded_hsts(session, 403, entry.error_pages, &[], hsts).await;
        }

        if !entry.websocket_support {
            let is_ws = session
                .get_header(http::header::UPGRADE)
                .and_then(|v| v.to_str().ok())
                .map(|v| v.eq_ignore_ascii_case("websocket"))
                .unwrap_or(false);
            if is_ws {
                return respond_branded_hsts(session, 400, entry.error_pages, &[], hsts).await;
            }
        }

        // Access list: IP rules + HTTP Basic Auth. A dangling
        // access_list_id (list deleted / snapshot inconsistent)
        // fails CLOSED: the operator attached a restriction, so
        // serving unrestricted would silently drop it.
        if let Some(list_id) = entry.access_list_id {
            let Some(list) = snap.access_list(list_id) else {
                log::error!(
                    "proxy host {} references missing access list {list_id}; refusing",
                    entry.id
                );
                return respond_branded_hsts(session, 503, entry.error_pages, &[], hsts).await;
            };
            {
                let ip = client_ip(session).unwrap_or(IpAddr::from([0, 0, 0, 0]));
                let creds = basic_credentials(session);
                let cred_ref = creds.as_ref().map(|(u, p)| (u.as_str(), p.as_str()));
                if !access::decide(list, ip, cred_ref) {
                    // IP-leg failure is a hard 403 (credentials cannot
                    // rescue it) unless satisfy_any lets the auth leg
                    // pass on its own; auth-leg failure is a 401
                    // challenge with a branded body — the
                    // WWW-Authenticate header is preserved either way
                    // so the browser prompt still works.
                    let ip_ok = list.clients.is_empty() || access::ip_allowed(list, ip);
                    if !ip_ok && !list.satisfy_any {
                        return respond_branded_hsts(session, 403, entry.error_pages, &[], hsts).await;
                    }
                    if !list.auth_items.is_empty() {
                        return respond_branded_hsts(
                            session,
                            401,
                            entry.error_pages,
                            &[("WWW-Authenticate", "Basic realm=\"restricted\"".to_string())],
                            hsts,
                        )
                        .await;
                    }
                    return respond_branded_hsts(session, 403, entry.error_pages, &[], hsts).await;
                }
                ctx.strip_auth = !list.pass_auth;
            }
        }


        // ---- Phase 5 parts 5-14 per-host policies ----
        ctx.adv = Some(entry.clone());
        if let Some(ct) = ctx.grpc_web_original_content_type.take() {
            let _ = session.req_header_mut().insert_header("content-type", ct);
        }
        if entry.request_id_enabled {
            let incoming = header_str(session, "x-request-id").filter(|v| crate::advanced::valid_request_id(v));
            ctx.request_id = incoming.unwrap_or_else(crate::advanced::new_request_id);
        }
        if let Some((status, target)) = crate::advanced::redirect_for(&entry.redirect_rules, &path, session.req_header().uri.query()) {
            let code = StatusCode::from_u16(status).unwrap_or(StatusCode::FOUND);
            let mut headers = vec![("Location", target)];
            if hsts { headers.push(("Strict-Transport-Security", HSTS_VALUE.to_string())); }
            if !ctx.request_id.is_empty() { headers.push(("X-Request-Id", ctx.request_id.clone())); }
            return respond(session, code, &headers).await;
        }
        // CORS preflight answered here; simple CORS headers are
        // added in response_filter.
        if entry.cors_enabled && session.req_header().method == http::Method::OPTIONS
            && session.get_header("access-control-request-method").is_some() {
            let origin = header_str(session, "origin");
            match crate::advanced::cors_headers(origin.as_deref(), &entry.cors_allow_origins, &entry.cors_allow_methods, &entry.cors_allow_headers, &entry.cors_expose_headers, entry.cors_allow_credentials, entry.cors_max_age_secs, true) {
                Some(headers) => {
                    let mut resp = ResponseHeader::build(StatusCode::NO_CONTENT, Some(headers.len()+1))?;
                    for (k,v) in headers { resp.insert_header(k, v)?; }
                    if !ctx.request_id.is_empty() { resp.insert_header("X-Request-Id", ctx.request_id.clone())?; }
                    session.write_response_header(Box::new(resp), true).await?;
                    return Ok(true);
                }
                None => return respond_branded_hsts(session, 403, entry.error_pages, &[], hsts).await,
            }
        }
        if !entry.geo_block_countries.trim().is_empty() || !entry.geo_allow_countries.trim().is_empty() {
            let country = client_ip(session).and_then(crate::geoip::country);
            if !crate::advanced::geo_allowed(country.as_deref(), &entry.geo_block_countries, &entry.geo_allow_countries) {
                crate::metrics::record_geo_block();
                return respond_branded_hsts(session, 403, entry.error_pages, &[], hsts).await;
            }
        }
        if !entry.waf_rules.trim().is_empty() {
            let query = session.req_header().uri.query().unwrap_or("").to_string();
            let headers = |name: &str| header_str(session, name);
            if let Some(status) = crate::advanced::waf_block_status(&entry.waf_rules, session.req_header().method.as_str(), &path, &query, &headers) {
                crate::metrics::record_waf_block();
                return respond_branded_hsts(session, status, entry.error_pages, &[], hsts).await;
            }
        }
        if entry.circuit_breaker_enabled
            && !crate::advanced::breaker_allow(entry.id, entry.circuit_breaker_cooldown_secs) {
            crate::metrics::record_circuit_rejection();
            return respond_branded_hsts(session, 503, entry.error_pages, &[("Retry-After", entry.circuit_breaker_cooldown_secs.max(1).to_string())], hsts).await;
        }
        if entry.max_inflight_requests > 0 {
            let (guard, _estimate) = inflight_registry().incr(entry.id, 1);
            let exact = {
                let mut map = exact_inflight().lock().unwrap();
                let v = map.entry(entry.id).or_insert(0);
                *v += 1;
                *v
            };
            if exact > entry.max_inflight_requests as i64 {
                exact_inflight().lock().unwrap().entry(entry.id).and_modify(|v| *v -= 1);
                drop(guard);
                return respond_branded_hsts(session, 503, entry.error_pages, &[("Retry-After", "1".to_string())], hsts).await;
            }
            ctx.inflight_guard = Some(guard);
            ctx.inflight_host = Some(entry.id);
            crate::metrics::inflight_inc();
        }
        if !entry.forward_auth_url.trim().is_empty() {
            match forward_auth_check(&entry, session, &host, &path, snap.allow_private_upstreams).await {
                Ok(true) => {}
                Ok(false) => return respond_branded_hsts(session, 401, entry.error_pages, &[], hsts).await,
                Err(e) => {
                    log::warn!("proxy host {}: forward-auth failed closed: {e}", entry.id);
                    return respond_branded_hsts(session, 502, entry.error_pages, &[], hsts).await;
                }
            }
        }
        if entry.websocket_timeout_secs > 0 && session.get_header(http::header::UPGRADE).and_then(|v| v.to_str().ok()).map(|v| v.eq_ignore_ascii_case("websocket")).unwrap_or(false) {
            session.as_downstream_mut().set_read_timeout(Some(Duration::from_secs(entry.websocket_timeout_secs as u64)));
        }

        // Branding static routes (opt-in per host): answered from
        // <data>/branding/<host-id>/ after the access list, so host
        // policy still applies; a missing file falls through.
        if entry.branding_enabled
            && serve_branding_static(
                session,
                &self.data_dir,
                entry.id,
                &path,
                entry.access_list_id.is_some(),
                hsts,
            )
            .await?
        {
            return Ok(true);
        }

        ctx.hsts = entry.hsts_enabled;
        ctx.websocket_support = entry.websocket_support;
        ctx.compression_enabled = entry.compression_enabled;
        ctx.cache_headers_enabled = entry.cache_headers_enabled;
        ctx.http_cache_enabled = entry.http_cache_enabled;
        ctx.http_cache_ttl_secs = entry.http_cache_ttl_secs.clamp(1, 86400);
        ctx.http_cache_negative_enabled = entry.http_cache_negative_enabled;
        ctx.http_cache_negative_ttl_secs = entry.http_cache_negative_ttl_secs.clamp(1, 86400);
        ctx.http_cache_background_revalidate = entry.http_cache_background_revalidate;
        ctx.http_cache_swr_secs = entry.http_cache_swr_secs.clamp(1, 86400);
        if entry.http_cache_enabled {
            // Per-host caps + admission read the policy map by
            // user_tag (host id) inside the cache backend.
            httpcache::set_host_policy(
                entry.id,
                entry.http_cache_max_mb,
                entry.http_cache_max_entries,
                &entry.http_cache_admission,
            );
        }
        ctx.upstream_tuning = UpstreamTuning::from(&entry);
        ctx.upstream_mtls_enabled = entry.upstream_mtls_enabled;
        ctx.upstream_client_cert_id = entry.upstream_client_cert_id;
        ctx.proxy_host_id = entry.id;
        ctx.lb_sticky_cookie = entry.lb_sticky_cookie;
        ctx.lb_passive_max_fails = entry.lb_passive_max_fails.clamp(1, 100);

        ctx.grpc_request = entry.upstream_grpc
            && is_grpc_content_type(header_str(session, "content-type").as_deref());
        ctx.websocket_upgrade = session
            .get_header(http::header::UPGRADE)
            .and_then(|v| v.to_str().ok())
            .map(|v| v.eq_ignore_ascii_case("websocket"))
            .unwrap_or(false);
        ctx.branding_enabled = entry.branding_enabled;
        ctx.branding_title_from = entry.branding_title_from.clone();
        ctx.branding_title_to = entry.branding_title_to.clone();
        ctx.accept_encoding = header_str(session, "accept-encoding");
        ctx.request_method = session.req_header().method.to_string();
        ctx.request_path = path.clone();
        ctx.request_has_authorization = session.get_header(http::header::AUTHORIZATION).is_some();
        ctx.request_has_cookie = session.get_header(http::header::COOKIE).is_some();
        ctx.request_has_range = session.get_header(http::header::RANGE).is_some();
        ctx.request_has_query = session.req_header().uri.query().is_some();
        ctx.request_accepts_html = match header_str(session, "accept") {
            None => true,
            Some(accept) => accept.split(',').any(|part| {
                let ty = part.split(';').next().unwrap_or("").trim();
                ty.eq_ignore_ascii_case("text/html")
                    || ty.eq_ignore_ascii_case("*/*")
                    || ty.eq_ignore_ascii_case("text/*")
            }),
        };
        // Native Pingora HTTP cache (httpcache.rs): opt-in per
        // host, after DDoS/bot/access-list/branding gates so host
        // policy always applies first. Panel, access-listed,
        // branded and geo-routed hosts bypass (their answers can
        // vary by caller); credential/conditional/If-Range requests
        // bypass inside request_eligible. Eligible requests only
        // capture the key here — Pingora's cache lookup runs
        // after request_filter via request_cache_filter.
        if ctx.http_cache_enabled
            && !ctx.grpc_request
            && httpcache::enabled()
            && !panel_managed
            && entry.access_list_id.is_none()
            && !entry.branding_enabled
            && entry.geo_rules.is_empty()
        {
            // A plain Range stays eligible (206 served from
            // cache); conditional and If-Range requests bypass.
            let eligible = httpcache::request_eligible(
                &ctx.request_method,
                ctx.request_has_authorization,
                ctx.request_has_cookie,
                session.get_header(http::header::IF_NONE_MATCH).is_some()
                    || session
                        .get_header(http::header::IF_MODIFIED_SINCE)
                        .is_some()
                    || session.get_header(http::header::IF_MATCH).is_some()
                    || session
                        .get_header(http::header::IF_UNMODIFIED_SINCE)
                        .is_some(),
                session.get_header(http::header::IF_RANGE).is_some(),
                session.get_header(http::header::UPGRADE).is_some(),
                header_str(session, "cache-control").as_deref(),
            );
            if eligible {
                ctx.cache_key = Some(httpcache::make_key(
                    entry.id,
                    &host,
                    &httpcache::strip_query_params(
                        &path_and_query(session),
                        &entry.http_cache_strip_query_params,
                    ),
                ));
                ctx.cache_host_id = entry.id;
            } else {
                ctx.cache_status = Some("BYPASS");
                httpcache::note_bypass(entry.id);
            }
        }
        // Mark the panel-managed host (id carried in the snapshot from
        // settings at build time) so upstream_peer can exempt exactly
        // this host's loopback upstream from the SSRF guard.
        ctx.panel_managed = snap.is_panel_host(entry.id);
        // Wave G routing: location → geo rule → LB pool → legacy.
        // The GeoIP lookup runs only for hosts with geo rules.
        let ip = client_ip(session);
        let country = if entry.geo_rules.is_empty() {
            None
        } else {
            ip.and_then(crate::geoip::country)
        };
        let sticky = if entry.lb_sticky_cookie {
            sticky_cookie_value(header_str(session, "cookie").as_deref())
        } else {
            None
        };
        let hash_key = match entry.lb_hash_key_source.as_str() {
            "header" => header_str(session, &entry.lb_hash_key_name),
            "cookie" => cookie_value(header_str(session, "cookie").as_deref(), &entry.lb_hash_key_name),
            "query" => query_value(session.req_header().uri.query(), &entry.lb_hash_key_name),
            "ip" => ip.map(|v| v.to_string()),
            _ => None,
        };
        ctx.candidates =
            build_candidates_hash(&entry, &path, ip, country.as_deref(), sticky.as_deref(), hash_key.as_deref());
        if ctx.candidates.is_empty() && !entry.upstreams.is_empty() {
            // Every pool member drained (phase 5 part 2).
            ctx.error_override = Some(503);
        }
        if let Some(first) = ctx.candidates.first() {
            ctx.upstream = Some((first.scheme.clone(), first.host.clone(), first.port));
            if let Some(member) = &first.member {
                member.inflight.fetch_add(1, Ordering::Relaxed);
                ctx.lb_member = Some(member.clone());
            }
        }
        Ok(false)
    }

    /// Enable Pingora's native cache for eligible opt-in
    /// requests (key captured in request_filter). Runs after
    /// request_filter, before lookup.
    fn request_cache_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<()> {
        if ctx.cache_key.is_some() {
            httpcache::enable_session(session);
        }
        Ok(())
    }

    fn cache_key_callback(
        &self,
        _session: &Session,
        ctx: &mut Self::CTX,
    ) -> Result<pingora_cache::CacheKey> {
        let key = ctx.cache_key.clone().unwrap_or_default();
        // Phase 2 predictor: Pingora bypasses the lookup for
        // remembered-uncacheable keys right after this callback;
        // surface that as BYPASS (a response that becomes
        // cacheable re-labels itself MISS via cache_miss).
        if httpcache::predicted_uncacheable(&key, ctx.cache_host_id) {
            ctx.cache_status = Some("BYPASS");
            httpcache::note_predictor_bypass(ctx.cache_host_id);
        }
        Ok(pingora_cache::CacheKey::new(
            key,
            ctx.cache_host_id.to_string(),
        ))
    }

    fn cache_miss(&self, session: &mut Session, ctx: &mut Self::CTX) {
        ctx.cache_status = Some("MISS");
        httpcache::note_miss(ctx.cache_host_id);
        session.cache.cache_miss();
    }

    async fn cache_hit_filter(
        &self,
        _session: &mut Session,
        meta: &pingora_cache::CacheMeta,
        _hit_handler: &mut pingora_cache::HitHandler,
        is_fresh: bool,
        ctx: &mut Self::CTX,
    ) -> Result<Option<pingora_cache::ForcedFreshness>> {
        ctx.cache_status = Some(if is_fresh { "HIT" } else { "STALE" });
        httpcache::note_hit(ctx.cache_host_id);
        if ctx.request_has_range {
            httpcache::note_range_hit(ctx.cache_host_id);
        }
        if ctx.request_method.eq_ignore_ascii_case("HEAD") {
            // HEAD shares the GET entry's key: a hit serves
            // the stored headers with no body; a HEAD miss
            // never stores (response_ttl rejects non-GET), so
            // it cannot poison the entry.
            httpcache::note_head_hit(ctx.cache_host_id);
        }
        if httpcache::is_negative_status(meta.response_header().status.as_u16()) {
            httpcache::note_negative_hit(ctx.cache_host_id);
        }
        if meta.variance().is_some() {
            httpcache::note_variance_hit(ctx.cache_host_id);
        }
        if !is_fresh && ctx.http_cache_background_revalidate {
            httpcache::note_background_revalidation(ctx.cache_host_id);
        }
        Ok(None)
    }

    /// Real Vary variance (phase 5 part 3): the stored meta's
    /// `Vary` names the request headers that select the
    /// variant; Pingora calls this at lookup (primary slot) and
    /// again at store time, and httpcache::variance_hash makes
    /// both sides agree. Accept-Encoding is not an axis (bodies
    /// are stored identity).
    fn cache_vary_filter(
        &self,
        meta: &pingora_cache::CacheMeta,
        _ctx: &mut Self::CTX,
        req: &RequestHeader,
    ) -> Option<pingora_cache::key::HashBinary> {
        let vary = meta
            .headers()
            .get_all("vary")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect::<Vec<_>>()
            .join(", ");
        httpcache::variance_hash(Some(&vary), |name| {
            let values: Vec<&str> = req
                .headers
                .get_all(name)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .collect();
            if values.is_empty() {
                None
            } else {
                Some(values.join(", "))
            }
        })
    }

    /// Background revalidation (phase 5 part 3): only hosts
    /// with the opt-in toggle serve stale while Pingora
    /// refreshes the entry in a background subrequest
    /// (ServerSession::Subrequest, spawned by pingora-proxy's
    /// proxy_cache). Every other host keeps Pingora's default:
    /// stale only on an upstream error inside the stale-if-error
    /// window.
    fn should_serve_stale(
        &self,
        _session: &mut Session,
        ctx: &mut Self::CTX,
        error: Option<&Error>,
    ) -> bool {
        if ctx.http_cache_background_revalidate && error.is_none() {
            return true;
        }
        error.is_some_and(|e| e.esource() == &pingora::ErrorSource::Upstream)
    }

    fn allow_spawning_subrequest(&self, _session: &Session, ctx: &Self::CTX) -> bool
    where
        Self::CTX: Send + Sync,
    {
        ctx.http_cache_background_revalidate
    }

    /// Store decision on the raw upstream header (Pingora calls
    /// this before response_filter mutates anything, and the
    /// body it admits is the identity body). Policy is
    /// httpcache::response_ttl; freshness/stale windows go into
    /// Pingora's CacheMeta.
    fn response_cache_filter(
        &self,
        session: &Session,
        resp: &ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> Result<pingora_cache::RespCacheable> {
        use pingora_cache::{NoCacheReason, RespCacheable};
        fn header(resp: &ResponseHeader, name: &str) -> Option<String> {
            resp.headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(|v| v.to_string())
        }
        let cache_control = header(resp, "cache-control");
        // All Vary lines joined: variance must see every axis.
        let vary_joined = {
            let values: Vec<&str> = resp
                .headers
                .get_all("vary")
                .iter()
                .filter_map(|v| v.to_str().ok())
                .collect();
            if values.is_empty() {
                None
            } else {
                Some(values.join(", "))
            }
        };
        let ttl = httpcache::response_ttl(
            &ctx.request_method,
            resp.status.as_u16(),
            &ctx.request_path,
            header(resp, "content-type").as_deref(),
            cache_control.as_deref(),
            vary_joined.as_deref(),
            header(resp, "content-encoding").as_deref(),
            resp.headers.contains_key("set-cookie"),
            resp.headers.contains_key("www-authenticate"),
            header(resp, "content-length")
                .and_then(|v| v.trim().parse::<u64>().ok()),
            header(resp, "age").and_then(|v| v.trim().parse::<u64>().ok()),
            ctx.http_cache_ttl_secs,
            header(resp, "expires").as_deref(),
            header(resp, "date").as_deref(),
            ctx.http_cache_negative_enabled,
            ctx.http_cache_negative_ttl_secs,
        );
        match ttl {
            Some(ttl) => {
                let (mut swr, sie) = httpcache::stale_windows(cache_control.as_deref());
                if ctx.http_cache_background_revalidate {
                    // The opt-in raises the SWR window so stale
                    // answers are served while the background
                    // subrequest refreshes the entry; a larger
                    // upstream window still wins.
                    swr = swr.max(ctx.http_cache_swr_secs);
                }
                // Never replay hop-by-hop / per-response headers
                // from cache; keep the storable set only.
                let mut stored = ResponseHeader::build(resp.status, None)?;
                for name in [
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
                    "content-length",
                ] {
                    for value in resp.headers.get_all(name).iter() {
                        let _ = stored.append_header(name.to_string(), value.clone());
                    }
                }
                if let Some(key) = &ctx.cache_key {
                    // Register the exact variant so purge removes
                    // every variant of the URL.
                    let variance =
                        httpcache::variance_hash(vary_joined.as_deref(), |name| {
                            let values: Vec<&str> = session
                                .req_header()
                                .headers
                                .get_all(name)
                                .iter()
                                .filter_map(|v| v.to_str().ok())
                                .collect();
                            if values.is_empty() {
                                None
                            } else {
                                Some(values.join(", "))
                            }
                        });
                    // Cache tags for tag purge (not replayed:
                    // they are not in the stored header set).
                    let tag_values: Vec<&str> = ["cache-tag", "surrogate-key"]
                        .iter()
                        .flat_map(|name| resp.headers.get_all(*name).iter())
                        .filter_map(|v| v.to_str().ok())
                        .collect();
                    let tags = httpcache::parse_cache_tags(&tag_values);
                    httpcache::register(key, ctx.cache_host_id, variance, &tags);
                }
                httpcache::note_store(ctx.cache_host_id);
                let now = std::time::SystemTime::now();
                Ok(RespCacheable::Cacheable(pingora_cache::CacheMeta::new(
                    now + ttl,
                    now,
                    swr,
                    sie,
                    stored,
                )))
            }
            None => Ok(RespCacheable::Uncacheable(NoCacheReason::OriginNotCache)),
        }
    }

    async fn upstream_peer(
        &self,
        session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> Result<Box<HttpPeer>> {
        if ctx.candidates.is_empty() {
            return Err(Error::new_str("no route resolved"));
        }
        // S3 pinned connect: resolve each candidate ONCE, SSRF-check
        // the resolved addresses themselves against the live
        // snapshot's opt-in, and build the peer from that exact IP
        // (SNI keeps the configured hostname for TLS; the downstream
        // Host header is forwarded unchanged). No second resolution
        // exists between check and connect, and cached answers are
        // re-checked here on every connection, so DNS rebinding and
        // settings changes are both covered. Candidates are tried
        // in preference order (Wave G): a guard-blocked or
        // unresolvable member falls through to the next; branded
        // 503/523 only when no candidate can be used.
        //
        // D4 retry: after a connect failure, fail_to_connect sets
        // advance_candidate and Pingora calls us again — start past
        // the failed member. Without that flag (first call, or an
        // error_while_proxy retry of a stale pooled connection)
        // re-serve the current candidate.
        let allow_private = self.snapshot.read().unwrap().allow_private_upstreams;
        if !ctx.candidates.is_empty() {
            ctx.error_override = None;
        }
        ctx.connect_failure_marked = false;
        let start = if ctx.advance_candidate {
            ctx.next_candidate
        } else {
            ctx.current_candidate.unwrap_or(0)
        };
        ctx.advance_candidate = false;
        let mut saw_dns_failure = false;
        for idx in start..ctx.candidates.len() {
            let cand = ctx.candidates[idx].clone();
            // Resolve first (see resolve_upstream_ips): the peer is
            // built from the pinned address so Pingora never
            // resolves — and never panics — on its own. A DNS
            // failure marks a pool member down (passive health) and
            // moves to the next candidate; 523 only when nothing
            // resolves.
            let dns_ttl = ctx.adv.as_ref().map(|h| if h.dns_cache_ttl_secs==0 {60} else {h.dns_cache_ttl_secs.min(86400) as u64}).unwrap_or(60);
            let resolved = resolve_upstream_ips_ttl(&cand.host, cand.port, dns_ttl).await;
            let resolved = resolved.map(|ips| {
                if ctx.adv.as_ref().map(|h| h.happy_eyeballs_enabled).unwrap_or(false) {
                    crate::advanced::happy_eyeballs_order(&ips)
                } else { ips }
            });
            let Some(ips) = resolved else {
                log::warn!("upstream DNS resolution failed for {}", cand.host);
                saw_dns_failure = true;
                if let Some(member) = &cand.member {
                    member.mark_passive_failure(Instant::now(), ctx.lb_passive_max_fails);
                }
                continue;
            };
            let exempt = panel_loopback_exempt(ctx.panel_managed, &cand.host);
            let ip = match pinned_ip(&ips, allow_private, exempt) {
                Ok(ip) => ip,
                Err(PinError::Blocked(blocked)) => {
                    log::warn!(
                        "refusing upstream connection: {} resolves to blocked address {blocked}",
                        cand.host
                    );
                    continue;
                }
                Err(PinError::Empty) => {
                    saw_dns_failure = true;
                    continue;
                }
            };
            if ctx.current_candidate != Some(idx) {
                ctx.connect_attempts += 1;
            }
            ctx.current_candidate = Some(idx);
            ctx.next_candidate = idx + 1;
            // Charge the in-flight count to the member actually used.
            let same_member = match (&ctx.lb_member, &cand.member) {
                (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                (None, None) => true,
                _ => false,
            };
            if !same_member {
                if let Some(old) = ctx.lb_member.take() {
                    old.inflight.fetch_sub(1, Ordering::Relaxed);
                }
                if let Some(member) = &cand.member {
                    member.inflight.fetch_add(1, Ordering::Relaxed);
                    ctx.lb_member = Some(member.clone());
                }
            }
            ctx.upstream = Some((cand.scheme.clone(), cand.host.clone(), cand.port));
            let use_tls = cand.scheme == "https";
            // Upstream mTLS (phase 4): when the host has it on,
            // the selected client certificate is mandatory on
            // every candidate. A plaintext candidate or an
            // unloadable certificate fails the request outright —
            // never a silent fallback to no client certificate,
            // which would either break the origin handshake
            // mysteriously or, worse, succeed unauthenticated.
            let client_cert_key = if ctx.upstream_mtls_enabled {
                if !use_tls {
                    log::error!(
                        "proxy host {}: upstream mTLS is on but candidate {}:{} is plaintext; refusing",
                        ctx.proxy_host_id,
                        cand.host,
                        cand.port
                    );
                    ctx.error_override = Some(502);
                    return Err(Error::new_str(
                        "upstream mTLS requires an https upstream",
                    ));
                }
                let Some(cert_id) = ctx.upstream_client_cert_id else {
                    log::error!(
                        "proxy host {}: upstream mTLS is on but no client certificate selected; refusing",
                        ctx.proxy_host_id
                    );
                    ctx.error_override = Some(502);
                    return Err(Error::new_str(
                        "upstream mTLS enabled without a client certificate",
                    ));
                };
                match load_client_cert_key(&self.data_dir, cert_id) {
                    Ok(pair) => Some(pair),
                    Err(e) => {
                        log::error!(
                            "proxy host {}: upstream mTLS client certificate load failed: {e}",
                            ctx.proxy_host_id
                        );
                        ctx.error_override = Some(502);
                        return Err(Error::new_str(
                            "upstream mTLS client certificate failed to load",
                        ));
                    }
                }
            } else {
                None
            };
            let (client_cert_key, upstream_ca) = match client_cert_key {
                Some((cert_key, ca)) => (Some(cert_key), ca),
                None => (None, None),
            };
            // SNI + certificate hostname verification use the
            // configured hostname, never the pinned IP.
            let sni = if use_tls {
                ctx.adv.as_ref().map(|h| h.upstream_sni_override.trim().to_string()).filter(|v| !v.is_empty()).unwrap_or_else(|| cand.host.clone())
            } else {
                String::new()
            };
            let mut peer = Box::new(HttpPeer::new(SocketAddr::new(ip, cand.port), use_tls, sni));
            // Pingora presents this on the upstream TLS handshake
            // (HttpPeer::client_cert_key; the pool reuse hash
            // includes the certificate serial, so mTLS and plain
            // connections to the same origin never share a pooled
            // connection).
            peer.client_cert_key = client_cert_key;
            // Private-PKI origins: when the stored client PEM
            // carries its issuing chain, those CA certificates
            // also anchor upstream server verification for this
            // host (leaf-only PEMs keep the system roots).
            if let Some(ca) = upstream_ca {
                peer.options.ca = Some(ca);
            }
            // IP-literal upstream: Pingora/BoringSSL hostname
            // verification matches the SNI as a DNS name, so an
            // IP SAN can never match and every such origin would
            // fail with CERTIFICATE_VERIFY_FAILED. Keep chain
            // verification, skip only the name check for IP SNI.
            if use_tls && cand.host.parse::<IpAddr>().is_ok() {
                peer.options.verify_hostname = false;
            }
            apply_peer_options(&mut peer, ctx.websocket_support, ctx.websocket_upgrade, &ctx.upstream_tuning);
            if let Some(h) = ctx.adv.clone() {
                peer.options.verify_cert = h.upstream_tls_verify_enabled;
                peer.options.verify_hostname = h.upstream_verify_hostname && !(use_tls && cand.host.parse::<IpAddr>().is_ok() && h.upstream_sni_override.trim().is_empty());
                if !h.upstream_alternative_cn.trim().is_empty() { peer.options.alternative_cn = Some(h.upstream_alternative_cn.trim().to_string()); }
                match h.upstream_alpn_mode.as_str() {
                    "h1" => peer.options.alpn = pingora::protocols::ALPN::H1,
                    "h2" => peer.options.alpn = pingora::protocols::ALPN::H2,
                    "h2h1" => peer.options.alpn = pingora::protocols::ALPN::H2H1,
                    _ => {}
                }
                if h.grpc_web_enabled { peer.options.alpn = pingora::protocols::ALPN::H2; }
                if h.upstream_write_timeout_secs>0 { peer.options.write_timeout=Some(Duration::from_secs(h.upstream_write_timeout_secs as u64)); }
                if h.upstream_total_connect_timeout_secs>0 { peer.options.total_connection_timeout=Some(Duration::from_secs(h.upstream_total_connect_timeout_secs as u64)); }
                if h.websocket_timeout_secs>0 && ctx.websocket_upgrade { peer.options.read_timeout=Some(Duration::from_secs(h.websocket_timeout_secs as u64)); }
                if h.websocket_ping_interval_secs>0 && ctx.websocket_upgrade {
                    // Opaque upgraded tunnel: Pingora cannot inject WS
                    // ping frames without terminating the protocol.
                    // TCP keepalive probes at the configured interval
                    // are the transport-level equivalent.
                    let idle=Duration::from_secs(h.websocket_ping_interval_secs as u64);
                    peer.options.tcp_keepalive=Some(pingora::protocols::TcpKeepalive{idle,interval:idle,count:3,#[cfg(target_os="linux")] user_timeout:Duration::ZERO});
                }
                if !h.upstream_bind_to.trim().is_empty() {
                    if let Ok(ip)=h.upstream_bind_to.trim().parse::<IpAddr>() {
                        let mut bind=pingora::connectors::l4::BindTo::default(); bind.addr=Some(SocketAddr::new(ip,0)); peer.options.bind_to=Some(bind);
                    }
                }
                if h.upstream_dscp>0 { peer.options.dscp=Some(h.upstream_dscp.min(63) as u8); }
                peer.options.tcp_fast_open = h.upstream_tcp_fast_open;
                if h.upstream_tcp_recv_buf>0 { peer.options.tcp_recv_buf=Some(h.upstream_tcp_recv_buf as usize); }
                if h.upstream_h2_stream_window>0 { peer.options.h2_stream_window_size=Some(h.upstream_h2_stream_window); }
                if h.upstream_h2_connection_window>0 { peer.options.h2_connection_window_size=Some(h.upstream_h2_connection_window); }
                if h.upstream_h2_ping_interval_secs>0 { peer.options.h2_ping_interval=Some(Duration::from_secs(h.upstream_h2_ping_interval_secs as u64)); }
                if !h.upstream_curves.trim().is_empty() { peer.options.curves=Some(std::borrow::Cow::Owned(h.upstream_curves.trim().to_string())); }
                peer.options.second_keyshare = h.upstream_second_keyshare;
                for (name,value) in crate::advanced::parse_header_lines(&h.upstream_extra_proxy_headers) {
                    if let Some(v)=value { peer.options.extra_proxy_headers.insert(name, v.into_bytes()); }
                }
                if let Some(ca_id)=h.upstream_ca_cert_id {
                    match load_client_cert_key(&self.data_dir, ca_id) {
                        Ok((_,Some(ca))) => peer.options.ca=Some(ca),
                        Ok((cert_key,None)) => {
                            // Leaf-only stored cert used as its own CA anchor.
                            let _=cert_key;
                            if let Ok(pem)=std::fs::read(self.data_dir.join(format!("certs/{ca_id}.crt"))) {
                                if let Ok(chain)=X509::stack_from_pem(&pem) {
                                    peer.options.ca=Some(Arc::new(chain.into_boxed_slice()));
                                }
                            }
                        }
                        Err(e)=>{ log::error!("proxy host {}: upstream CA load failed: {e}",h.id); ctx.error_override=Some(502); return Err(Error::new_str("upstream CA failed to load")); }
                    }
                }
                if !h.upstream_connect_proxy_host.trim().is_empty() && h.upstream_connect_proxy_port>0 {
                    // CONNECT proxy via Pingora's native Proxy support.
                    let proxy_host=h.upstream_connect_proxy_host.trim().to_string();
                    let proxy_ips=resolve_checked(&proxy_host,h.upstream_connect_proxy_port,allow_private).await;
                    match proxy_ips {
                        Ok(ips)=>{
                            let headers=peer.options.extra_proxy_headers.iter().map(|(k,v)| (k.clone(),String::from_utf8_lossy(v).into_owned())).collect();
                            peer.options.custom_l4=Some(Arc::new(ConnectProxyL4{proxy:SocketAddr::new(ips[0],h.upstream_connect_proxy_port),target_host:cand.host.clone(),target_port:cand.port,headers}));
                        }
                        Err(e)=>{ log::error!("proxy host {}: CONNECT proxy refused: {e}",h.id); ctx.error_override=Some(502); return Err(Error::new_str("CONNECT proxy target blocked")); }
                    }
                } else if h.proxy_protocol_outbound_enabled {
                    let source=session.client_addr().and_then(|a| a.as_inet()).copied().unwrap_or(SocketAddr::from(([0,0,0,0],0)));
                    let asserted=crate::advanced::proxy_source(source).unwrap_or(source);
                    peer.options.custom_l4=Some(Arc::new(ProxyOutboundL4{source:asserted,destination:SocketAddr::new(ip,cand.port),version:if h.proxy_protocol_outbound_version==1 {1} else {2}}));
                }
            }
            ctx.upstream_started = Some(Instant::now());
            return Ok(peer);
        }
        if saw_dns_failure {
            ctx.error_override = Some(523);
            Err(Error::new_str("upstream DNS resolution failed"))
        } else {
            // Every candidate refused by the SSRF guard: branded
            // 503, not a 500.
            ctx.error_override = Some(503);
            Err(Error::new_str("upstream target blocked by SSRF guard"))
        }
    }

    async fn upstream_request_filter(
        &self,
        session: &mut Session,
        upstream_request: &mut RequestHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        // When this host compresses upstream responses itself, ask
        // the upstream for the identity representation: a body it
        // pre-compressed could not get our cache headers applied to
        // a known encoding, and double compression must never
        // happen. Only when the client actually accepts an encoding
        // we can produce.
        // Branding HTML rewriting likewise needs the identity
        // body (branding.rs): ask for it on rewrite-eligible paths.
        // Only plausible HTML navigations pay identity encoding;
        // asset/API/download GETs keep their Accept-Encoding.
        let branding_identity = ctx.branding_enabled
            && ctx.request_method.eq_ignore_ascii_case("GET")
            && ctx.request_accepts_html
            && branding::may_be_html_path(&ctx.request_path);
        if (ctx.compression_enabled
            && !ctx.grpc_request
            && !ctx.request_has_authorization
            && !ctx.request_has_cookie
            && compress::negotiate_with(ctx.accept_encoding.as_deref(), ctx.adv.as_ref().map(|h| h.compression_zstd_enabled).unwrap_or(false)).is_some())
            || branding_identity
            || ctx.cache_key.is_some()
        {
            let _ = upstream_request.remove_header("accept-encoding");
        }
        sanitize_upstream_headers(
            upstream_request,
            if self.tls { "https" } else { "http" },
            &request_host(session),
            self.listen_port,
            client_ip(session),
            ctx.strip_auth,
        )?;
        if let Some(h)=ctx.adv.clone() {
            apply_header_lines_req(upstream_request,&h.custom_request_headers);
            if !h.host_override.trim().is_empty() {
                let _=upstream_request.remove_header("host");
                let _=upstream_request.insert_header("Host",h.host_override.trim().to_string());
            }
            if !h.rewrite_from.trim().is_empty() || !h.strip_prefix.trim().is_empty() {
                let pq=upstream_request.uri.path_and_query().map(|v| v.as_str().to_string()).unwrap_or_else(|| "/".into());
                let (path,query)=match pq.split_once('?') { Some((a,b))=>(a.to_string(),Some(b.to_string())), None=>(pq,None) };
                let new_path=crate::advanced::rewrite_path(&path,&h.rewrite_from,&h.rewrite_to,&h.strip_prefix);
                let new_pq=match query { Some(q)=>format!("{new_path}?{q}"), None=>new_path };
                if let Ok(uri)=new_pq.parse::<http::Uri>() { upstream_request.set_uri(uri); }
            }
            if !ctx.request_id.is_empty() { let _=upstream_request.insert_header("X-Request-Id",ctx.request_id.clone()); }
        }
        Ok(())
    }

    async fn response_filter(
        &self,
        _session: &mut Session,
        upstream_response: &mut ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        // Passive failover (phase 5 part 2): a 5xx answer counts
        // toward ejection (lb_passive_max_fails, then backoff) —
        // the member is no longer declared healthy on a 5xx. Any
        // other status proves the member up and resets counters.
        // Note: Pingora 0.9.1 cannot retry a request once the
        // response header exists, so 5xx failover applies to
        // subsequent requests; in-request retry covers the
        // connect phase and pre-response read timeouts.
        if let Some(member) = &ctx.lb_member {
            if upstream_response.status.as_u16() >= 500 {
                member.mark_passive_failure(Instant::now(), ctx.lb_passive_max_fails);
            } else {
                member.mark_success();
            }
        }
        // Sticky cookie (opt-in): pin the client to the member
        // that actually answered. HttpOnly + SameSite=Lax, Secure
        // on TLS downstream; no expiry = session cookie.
        if ctx.lb_sticky_cookie && ctx.lb_member.is_some() {
            if let Some((_, host, port)) = &ctx.upstream {
                let secure = if self.tls { "; Secure" } else { "" };
                let _ = upstream_response.append_header(
                    "Set-Cookie",
                    format!(
                        "{STICKY_COOKIE}={}; Path=/; HttpOnly; SameSite=Lax{secure}",
                        sticky_value(host, *port)
                    ),
                );
            }
        }
        ctx.upstream_ms = ctx.upstream_started.map(|t| t.elapsed().as_millis() as i64).unwrap_or(0);
        crate::metrics::record_upstream(upstream_response.status.as_u16()>=500);
        if let Some(h)=ctx.adv.clone() {
            if h.circuit_breaker_enabled {
                crate::advanced::breaker_record(h.id, upstream_response.status.as_u16()<500, h.circuit_breaker_threshold);
            }
            apply_header_lines_resp(upstream_response,&h.custom_response_headers);
            if h.security_headers_enabled {
                let text=if h.security_headers.trim().is_empty() { crate::advanced::DEFAULT_SECURITY_HEADERS } else { &h.security_headers };
                for (name,value) in crate::advanced::parse_header_lines(text) {
                    if !upstream_response.headers.contains_key(name.as_str()) {
                        if let Some(v)=value { let _=upstream_response.insert_header(name,v); }
                    }
                }
            }
            if h.cors_enabled {
                let origin=_session.get_header("origin").and_then(|v| v.to_str().ok()).map(str::to_string);
                if let Some(headers)=crate::advanced::cors_headers(origin.as_deref(),&h.cors_allow_origins,&h.cors_allow_methods,&h.cors_allow_headers,&h.cors_expose_headers,h.cors_allow_credentials,h.cors_max_age_secs,false) {
                    for (k,v) in headers { let _=upstream_response.insert_header(k,v); }
                }
            }
            if !ctx.request_id.is_empty() { let _=upstream_response.insert_header("X-Request-Id",ctx.request_id.clone()); }
            if h.timing_headers_enabled {
                let total=ctx.start.elapsed().as_millis();
                let _=upstream_response.insert_header("Server-Timing",format!("upstream;dur={}, total;dur={}",ctx.upstream_ms,total));
                let _=upstream_response.insert_header("X-PPM-Timing",format!("upstream_ms={};total_ms={}",ctx.upstream_ms,total));
            }
        }
        if self.tls && ctx.hsts {
            let value=ctx.adv.as_ref().map(|h| crate::advanced::hsts_value(h.hsts_max_age_secs,h.hsts_subdomains,h.hsts_preload,h.hsts_max_age_secs>0||h.hsts_preload)).unwrap_or_else(|| HSTS_VALUE.to_string());
            upstream_response
                .insert_header("Strict-Transport-Security", value)?;
        }
        fn header(resp: &ResponseHeader, name: &str) -> Option<String> {
            resp.headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(|v| v.to_string())
        }
        let status = upstream_response.status.as_u16();
        let content_type = header(upstream_response, "content-type");
        // Cache-header rules: only inject when the upstream set no
        // Cache-Control and the response is not an API/auth answer
        // (compress::cache_control_to_inject enforces all of it).
        if ctx.cache_headers_enabled && !ctx.grpc_request {
            let other_cache_headers = ["expires", "pragma", "surrogate-control", "vary"]
                .iter()
                .any(|h| upstream_response.headers.contains_key(*h));
            let cache_path = if ctx.request_has_query {
                format!("{}?x", ctx.request_path)
            } else {
                ctx.request_path.clone()
            };
            if let Some(value) = compress::cache_control_to_inject(
                &ctx.request_method,
                &cache_path,
                status,
                content_type.as_deref(),
                header(upstream_response, "cache-control").as_deref(),
                upstream_response.headers.contains_key("set-cookie"),
                ctx.request_has_authorization,
                ctx.request_has_cookie,
                other_cache_headers,
            ) {
                upstream_response.insert_header("Cache-Control", value)?;
            }
        }
        let content_length =
            header(upstream_response, "content-length").and_then(|v| v.trim().parse::<u64>().ok());
        let content_encoding = header(upstream_response, "content-encoding");
        let cache_control = header(upstream_response, "cache-control");
        let compressible = ctx.compression_enabled
            && !ctx.grpc_request
            && compress::should_compress(
                &ctx.request_method,
                status,
                content_type.as_deref(),
                content_encoding.as_deref(),
                cache_control.as_deref(),
                content_length,
                ctx.request_has_range,
                ctx.request_has_authorization,
                ctx.request_has_cookie,
                upstream_response.headers.contains_key("set-cookie"),
            );
        if let Some(status_value) = ctx.cache_status {
            upstream_response.insert_header("X-PPM-Cache", status_value)?;
        }
        let negotiated = if compressible {
            compress::negotiate_with(ctx.accept_encoding.as_deref(), ctx.adv.as_ref().map(|h| h.compression_zstd_enabled).unwrap_or(false))
        } else {
            None
        };
        // Branding HTML rewrite: buffer the (bounded) body and
        // rewrite at end of stream. Length/ETag/digests described
        // the original bytes, so they are removed, never forwarded
        // stale. Compression of the rewritten bytes is armed only
        // when the upstream length was known and within the cap.
        if ctx.branding_enabled
            && branding::should_rewrite_html(
                &ctx.request_method,
                status,
                &ctx.request_path,
                content_type.as_deref(),
                content_encoding.as_deref(),
                content_length,
                ctx.request_has_range,
                cache_control.as_deref(),
            )
        {
            let _ = upstream_response.remove_header("content-length");
            let _ = upstream_response.remove_header("accept-ranges");
            let _ = upstream_response.remove_header("etag");
            for h in compress::BODY_DIGEST_HEADERS {
                let _ = upstream_response.remove_header(*h);
            }
            ctx.branding_buffer = Some(Vec::new());
            ctx.branding_overflow = false;
            if content_length.is_some() {
                if let Some(encoding) = negotiated {
                    upstream_response.insert_header("Content-Encoding", encoding.header_value())?;
                    add_vary_accept_encoding(upstream_response)?;
                    ctx.branding_compress = Some(encoding);
                }
            }
            return Ok(());
        }
        // Upstream compression: decide here, stream-encode in
        // response_body_filter.
        if let Some(encoding) = negotiated {
            upstream_response.insert_header("Content-Encoding", encoding.header_value())?;
            // Length changes under compression; downstream
            // framing becomes chunked (h1) / DATA frames (h2).
            // Byte ranges of the identity body no longer apply.
            let _ = upstream_response.remove_header("content-length");
            let _ = upstream_response.remove_header("accept-ranges");
            // Body digests describe the identity bytes: remove.
            for h in compress::BODY_DIGEST_HEADERS {
                let _ = upstream_response.remove_header(*h);
            }
            // A strong ETag no longer describes the bytes on
            // the wire: weaken it (RFC 9110 §8.8.1).
            if let Some(etag) = header(upstream_response, "etag") {
                if !etag.starts_with("W/") {
                    upstream_response.insert_header("ETag", format!("W/{etag}"))?;
                }
            }
            add_vary_accept_encoding(upstream_response)?;
            ctx.encoder = Some(compress::Encoder::new(encoding));
        }
        Ok(())
    }

    /// Stream-encode the upstream body chunk by chunk when
    /// response_filter armed an encoder; buffer+rewrite when it
    /// armed the branding rewrite; otherwise pass through.
    /// Encoder failures abort the stream with a logged error:
    /// Content-Encoding is already on the wire, so silently
    /// truncating would corrupt the body — failing the response
    /// is the fail-safe outcome.
    fn response_body_filter(
        &self,
        _session: &mut Session,
        body: &mut Option<bytes::Bytes>,
        end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<Option<std::time::Duration>> {
        if ctx.branding_buffer.is_some() {
            if let Some(chunk) = body.as_ref() {
                if !chunk.is_empty() && !ctx.branding_overflow {
                    let buf = ctx.branding_buffer.as_mut().unwrap();
                    buf.extend_from_slice(chunk);
                    if buf.len() > branding::MAX_REWRITE_BYTES {
                        ctx.branding_overflow = true;
                    }
                }
            }
            if !end_of_stream {
                if ctx.branding_overflow {
                    if ctx.branding_compress.is_some() {
                        // Length was promised within the cap; an
                        // overflow is a protocol violation and the
                        // Content-Encoding header is already sent.
                        log::error!(
                            "branding rewrite overflow with compression armed; aborting response"
                        );
                        return Err(Error::new_str("branding rewrite overflow"));
                    }
                    // Fail-safe: flush the original bytes unrewritten
                    // and pass the rest of the stream through.
                    let buf = ctx.branding_buffer.take().unwrap();
                    ctx.branding_overflow = false;
                    *body = Some(bytes::Bytes::from(buf));
                } else {
                    *body = None;
                }
                return Ok(None);
            }
            let buf = ctx.branding_buffer.take().unwrap();
            let overflow = ctx.branding_overflow;
            ctx.branding_overflow = false;
            let mut out: Vec<u8> = if overflow {
                buf
            } else {
                match std::str::from_utf8(&buf) {
                    Ok(html) => branding::rewrite_html(
                        html,
                        &ctx.branding_title_from,
                        &ctx.branding_title_to,
                    )
                    .into_bytes(),
                    // Not UTF-8: never guess an encoding; original
                    // bytes go out exactly as received.
                    Err(_) => buf,
                }
            };
            if let Some(encoding) = ctx.branding_compress.take() {
                let mut enc = compress::Encoder::new(encoding);
                let encoded = enc.encode_chunk(&out).and_then(|()| {
                    let mut bytes = enc.take_output();
                    bytes.extend(enc.finish()?);
                    Ok(bytes)
                });
                match encoded {
                    Ok(bytes) => out = bytes,
                    Err(e) => {
                        log::error!(
                            "branding HTML {} compression failed: {e}; aborting response",
                            encoding.header_value()
                        );
                        return Err(Error::new_str("upstream compression failed"));
                    }
                }
            }
            *body = Some(bytes::Bytes::from(out));
            return Ok(None);
        }
        if ctx.encoder.is_none() {
            return Ok(None);
        }
        let encoding = ctx.encoder.as_ref().unwrap().encoding();
        let mut out: Vec<u8> = Vec::new();
        let mut result: std::io::Result<()> = Ok(());
        if let Some(chunk) = body.as_ref() {
            if !chunk.is_empty() {
                let enc = ctx.encoder.as_mut().unwrap();
                result = enc.encode_chunk(chunk).map(|()| {
                    out.extend(enc.take_output());
                });
            }
        }
        if result.is_ok() && end_of_stream {
            if let Some(enc) = ctx.encoder.take() {
                result = enc.finish().map(|tail| out.extend(tail));
            }
        }
        if let Err(e) = result {
            log::error!(
                "upstream {} compression failed: {e}; aborting response",
                encoding.header_value()
            );
            return Err(Error::new_str("upstream compression failed"));
        }
        *body = if out.is_empty() && !end_of_stream {
            None
        } else {
            Some(bytes::Bytes::from(out))
        };
        Ok(None)
    }

    /// Connect-phase failure (D4): no request bytes were sent, so
    /// retrying the next pool member inside the same request is
    /// safe for every method. Mark the failed member down (passive
    /// health) and tell Pingora to re-run upstream_peer, which
    /// advances past it — bounded by should_retry_connect (pool
    /// size, capped at 3 attempts). Pingora's own max_retries (16
    /// by default) stays the outer bound.
    fn fail_to_connect(
        &self,
        _session: &mut Session,
        _peer: &HttpPeer,
        ctx: &mut Self::CTX,
        mut e: Box<Error>,
    ) -> Box<Error> {
        if is_connect_phase_error(e.etype()) {
            if let Some(member) = &ctx.lb_member {
                member.mark_passive_failure(Instant::now(), ctx.lb_passive_max_fails);
                ctx.connect_failure_marked = true;
            }
        }
        let remaining = ctx.candidates.len().saturating_sub(ctx.next_candidate);
        let retry = should_retry_connect(
            e.etype(),
            ctx.connect_attempts,
            remaining,
            ctx.candidates.len(),
        );
        crate::metrics::record_upstream_connect_error();
        if let Some(h)=&ctx.adv { if h.circuit_breaker_enabled { crate::advanced::breaker_record(h.id,false,h.circuit_breaker_threshold); } }
        if retry {
            crate::metrics::record_lb_retry();
            ctx.advance_candidate = true;
            log::warn!(
                "upstream connect failed ({}); retrying next pool member (attempt {} of {})",
                e.etype().as_str(),
                ctx.connect_attempts + 1,
                ctx.candidates.len().min(MAX_CONNECT_ATTEMPTS)
            );
        }
        e.set_retry(retry);
        e
    }

    /// Error after connect (phase 5 part 2): an upstream read
    /// timeout counts toward passive ejection, and the request
    /// retries on the NEXT candidate (the failed member is
    /// excluded — advance_candidate walks the ordered list past
    /// it, the select_with equivalent in PPM's own pool) only
    /// when safe: idempotent method, retry buffer intact, no
    /// response written downstream yet, attempt budget left.
    /// Non-idempotent requests are never replayed. Other errors
    /// keep Pingora's default policy (reused-connection retry
    /// for idempotent methods, same member).
    fn error_while_proxy(
        &self,
        peer: &HttpPeer,
        session: &mut Session,
        mut e: Box<Error>,
        ctx: &mut Self::CTX,
        client_reused: bool,
    ) -> Box<Error> {
        let upstream_read_timeout = matches!(e.esource(), pingora::ErrorSource::Upstream)
            && matches!(e.etype(), pingora::ErrorType::ReadTimedout);
        if upstream_read_timeout {
            if let Some(member) = &ctx.lb_member {
                member.mark_passive_failure(Instant::now(), ctx.lb_passive_max_fails);
                ctx.connect_failure_marked = true;
            }
            let remaining = ctx.candidates.len().saturating_sub(ctx.next_candidate);
            let safe_retry = session.req_header().method.is_idempotent()
                && !session.as_ref().retry_buffer_truncated()
                && session.response_written().is_none()
                && remaining > 0
                && ctx.connect_attempts < ctx.candidates.len().min(MAX_CONNECT_ATTEMPTS);
            if safe_retry {
                ctx.advance_candidate = true;
                log::warn!(
                    "upstream read timeout; retrying next pool member (attempt {} of {})",
                    ctx.connect_attempts + 1,
                    ctx.candidates.len().min(MAX_CONNECT_ATTEMPTS)
                );
                e.set_retry(true);
                return e;
            }
            e.set_retry(false);
            return e;
        }
        // Pingora's default policy, verbatim.
        let mut e = e.more_context(format!("Peer: {peer}"));
        if !session.req_header().method.is_idempotent()
            || session.as_ref().retry_buffer_truncated()
        {
            e.set_retry(false);
        } else {
            e.retry.decide_reuse(client_reused);
        }
        e
    }

    /// Fatal proxy error: answer with the branded error page mapped
    /// from Pingora's error type/source (errpage::status_for_error —
    /// Cloudflare 52x scheme), honoring the per-host opt-out and
    /// Cloudflare-CDN suppression. If a response already went
    /// downstream, or the client connection is dead, write nothing.
    async fn fail_to_proxy(
        &self,
        session: &mut Session,
        e: &Error,
        ctx: &mut Self::CTX,
    ) -> FailToProxy {
        // Passive health (Wave G): an upstream connect failure marks
        // the pool member down with backoff, so subsequent requests
        // shift to surviving members. fail_to_connect already marked
        // connect-phase failures (D4); marking again here would
        // double the member's backoff for one failure.
        if !ctx.connect_failure_marked {
            if let Some(member) = &ctx.lb_member {
                use pingora::ErrorType::*;
                if matches!(e.esource(), pingora::ErrorSource::Upstream)
                    && matches!(
                        e.etype(),
                        ConnectRefused
                            | ConnectTimedout
                            | ConnectNoRoute
                            | ConnectError
                            | SocketError
                            | ReadTimedout
                    )
                {
                    member.mark_passive_failure(Instant::now(), ctx.lb_passive_max_fails);
                }
            }
        }
        if let Some(written) = session.response_written() {
            let code = written.status.as_u16();
            ctx.final_status = Some(code);
            return FailToProxy {
                error_code: code,
                can_reuse_downstream: false,
            };
        }
        let status = ctx
            .error_override
            .or_else(|| errpage::status_for_error(e.etype(), e.esource()));
        let Some(status) = status else {
            ctx.final_status = Some(0);
            return FailToProxy {
                error_code: 0,
                can_reuse_downstream: false,
            };
        };
        ctx.final_status = Some(status);
        if let Err(write_err) =
            respond_branded_hsts(session, status, ctx.error_pages, &[], self.tls && ctx.hsts)
                .await
        {
            log::error!("failed to send branded error page downstream: {write_err}");
        }
        FailToProxy {
            error_code: status,
            can_reuse_downstream: false,
        }
    }

    async fn logging(&self, session: &mut Session, e: Option<&Error>, ctx: &mut Self::CTX) {
        if let Some(host_id)=ctx.inflight_host.take() {
            exact_inflight().lock().unwrap().entry(host_id).and_modify(|v| *v-=1);
            crate::metrics::inflight_dec();
        }
        ctx.inflight_guard.take();
        // Session end: release the pool member's in-flight count
        // (least_connections). take() makes this exactly-once.
        if let Some(member) = ctx.lb_member.take() {
            member.inflight.fetch_sub(1, Ordering::Relaxed);
        }
        // Same for the DDoS in-flight connection slot (ddos.rs).
        if let Some(ip) = ctx.ddos_conn_ip.take() {
            crate::ddos::release(ip);
        }
        // Connection-cap registry (conn.rs): this session ended;
        // a keepalive-reused connection is re-marked by
        // persist_connection_context right after logging.
        crate::conn::session_ended(ctx.conn_addr);
        let host = request_host(session);
        let method = session.req_header().method.to_string();
        let uri = session.req_header().uri.to_string();
        // Final status: what was actually written to the client. When
        // the session died before any response (upstream connect
        // failure etc.) Pingora answers 502 itself, so record that;
        // 0 remains for a client that vanished mid-request.
        let status = match session.response_written() {
            Some(r) => r.status.as_u16(),
            None => ctx
                .final_status
                .unwrap_or(if e.is_some() { 502 } else { 0 }),
        };
        let ip = client_ip(session)
            .map(|i| i.to_string())
            .unwrap_or_default();
        let line = format!(
            "ts={} host={} ip={} method={} uri={} status={} tls={} client_cert={}\n",
            crate::auth::now_unix(),
            host,
            ip,
            method,
            crate::reqlog::redact_path(&uri),
            status,
            self.tls,
            ctx.client_cert_subject.as_deref().unwrap_or("-")
        );
        write_access_log(&self.data_dir, &line);

        // Advanced request log (reqlog.rs): this phase runs for every
        // session — proxied, redirected, and early-rejected alike
        // (block-exploits 403, access-list 401/403, unknown-host 404,
        // SSL-forced redirects) — because the early exits above only
        // ever set ctx fields / write a response and return.
        let path = session
            .req_header()
            .uri
            .path_and_query()
            .map(|pq| pq.as_str().to_string())
            .unwrap_or_else(|| uri.clone());
        let user_agent = session
            .get_header(http::header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .chars()
            .take(256)
            .collect();
        // Network traffic counters for the Monitoring page's in/out
        // graphs (reqlog.rs): outbound is the exact body bytes sent
        // to the client; inbound is the Content-Length body size
        // plus a request-line/header wire estimate. Both feed cheap
        // relaxed atomics — counting never blocks the proxy.
        let response_bytes = session.as_downstream().body_bytes_sent();
        let content_length = session
            .req_header()
            .headers
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let request_bytes = crate::reqlog::estimate_request_bytes(
            &method,
            &uri,
            content_length,
            session
                .req_header()
                .headers
                .iter()
                .map(|(name, value)| (name.as_str().len(), value.len())),
        );
        crate::reqlog::record_traffic(request_bytes, response_bytes as u64);
        // Prometheus request counters (phase 4, metrics.rs).
        crate::metrics::record_request(&host, status);
        crate::metrics::record_latency(ctx.start.elapsed());
        crate::metrics::record_bytes(request_bytes, response_bytes as u64);
        if self.tls { crate::metrics::record_tls_request(); }
        if let Some(h)=ctx.adv.clone() {
            if h.mirror_enabled && !ctx.mirror_overflow && h.mirror_port>0 && !h.mirror_host.trim().is_empty() {
                let methods: Vec<String>=h.mirror_methods.split(',').map(|x| x.trim().to_ascii_uppercase()).filter(|x| !x.is_empty()).collect();
                let percent=if h.mirror_percent==0 {100} else {h.mirror_percent.min(100)};
                let seed = if ctx.request_id.is_empty() {
                    format!("{}:{}:{}:{}", h.id, path, ip, ctx.start.elapsed().as_nanos())
                } else { format!("{}:{}", h.id, ctx.request_id) };
                let bucket=(crate::advanced::fnv_hash(&seed)%100) as u32;
                if (methods.is_empty()||methods.contains(&method.to_ascii_uppercase())) && bucket<percent {
                    let allow_private=self.snapshot.read().unwrap().allow_private_upstreams;
                    spawn_mirror(h,method.clone(),path.clone(),ctx.mirror_body.clone(),allow_private);
                }
            }
        }
        self.reqlog.log(crate::reqlog::RequestLog {
            created_at: crate::auth::now_unix(),
            method,
            host,
            path,
            status: status as i64,
            latency_ms: ctx.start.elapsed().as_millis() as i64,
            response_bytes: response_bytes as i64,
            client_ip: ip,
            upstream: match &ctx.upstream {
                Some((_, h, p)) => format!("{h}:{p}"),
                None => "-".to_string(),
            },
            user_agent,
            request_id: ctx.request_id.clone(),
            upstream_ms: ctx.upstream_ms,
            timing: format!("total_ms={};upstream_ms={}",ctx.start.elapsed().as_millis(),ctx.upstream_ms),
        });
    }
}

/// Dynamic per-SNI certificate store: resolves the certificate id for the
/// SNI host from the live snapshot, loads /data/certs/<id>.crt|.key, and
/// caches the parsed chain. Follows the proven BoringSSL callback pattern:
/// the servername is copied into an owned String before the SslRef is
/// mutated, and chain certificates go through add_chain_cert.
/// A cached certificate plus the on-disk modification times it was
/// loaded from. The cache entry is only reused while both files keep
/// those mtimes; a replaced or deleted certificate is picked up on the
/// next handshake instead of being served until restart
/// (SECURITY-REVIEW #10).
struct CachedCert {
    chain: Vec<X509>,
    key: PKey<Private>,
    crt_mtime: Option<std::time::SystemTime>,
    key_mtime: Option<std::time::SystemTime>,
}

pub struct DynamicCertStore {
    pub snapshot: SharedSnapshot,
    pub data_dir: PathBuf,
    cache: Mutex<HashMap<i64, CachedCert>>,
    /// Client-certificate CA chains (phase 4), keyed by
    /// certificate id with the .crt mtime they were loaded from.
    /// Only the certificate file is read for a CA — never its key.
    ca_cache: Mutex<HashMap<i64, (Option<std::time::SystemTime>, Vec<X509>)>>,
}

impl DynamicCertStore {
    pub fn new(snapshot: SharedSnapshot, data_dir: PathBuf) -> Self {
        DynamicCertStore {
            snapshot,
            data_dir,
            cache: Mutex::new(HashMap::new()),
            ca_cache: Mutex::new(HashMap::new()),
        }
    }

    /// Load the CA chain of a stored Certificate record from
    /// certs/<id>.crt (cached by mtime like the server certs).
    fn load_ca(&self, id: i64) -> Option<Vec<X509>> {
        let crt_path = self.data_dir.join(format!("certs/{id}.crt"));
        let crt_mtime = std::fs::metadata(&crt_path).and_then(|m| m.modified()).ok();
        if crt_mtime.is_none() {
            self.ca_cache.lock().unwrap().remove(&id);
            return None;
        }
        {
            let cache = self.ca_cache.lock().unwrap();
            if let Some((mtime, chain)) = cache.get(&id) {
                if *mtime == crt_mtime {
                    return Some(chain.clone());
                }
            }
        }
        let crt = std::fs::read(&crt_path).ok()?;
        let chain = X509::stack_from_pem(&crt).ok()?;
        if chain.is_empty() {
            return None;
        }
        self.ca_cache
            .lock()
            .unwrap()
            .insert(id, (crt_mtime, chain.clone()));
        Some(chain)
    }

    /// Downstream client-certificate verification (phase 4),
    /// applied per connection inside the certificate callback —
    /// which BoringSSL runs after the ClientHello (SNI known) and
    /// before the server flight, so the verify mode and CA store
    /// set here govern this connection's CertificateRequest.
    /// Only SNI names whose proxy host has the toggle on request
    /// a client certificate; every other host is untouched.
    /// Fail closed: toggle on but CA missing/unloadable still
    /// demands a certificate, verified against an empty store,
    /// so no client can pass until the operator fixes the CA.

    fn apply_host_tls(&self, ssl: &mut SslRef, name: &str, cert: Option<(i64, &[X509])>) {
        let host = {
            let snap = self.snapshot.read().unwrap();
            snap.proxy_host_for(name).cloned()
        };
        let Some(host) = host else { return };
        use pingora::tls::ssl::SslVersion;
        let version = |v: &str| match v {
            "1.0" => Some(SslVersion::TLS1),
            "1.1" => Some(SslVersion::TLS1_1),
            "1.2" => Some(SslVersion::TLS1_2),
            "1.3" => Some(SslVersion::TLS1_3),
            _ => None,
        };
        if let Some(v) = version(host.tls_min_version.trim()) {
            if let Err(e) = ssl.set_min_proto_version(Some(v)) { log::warn!("host {} min TLS: {e}", host.id); }
        }
        if let Some(v) = version(host.tls_max_version.trim()) {
            if let Err(e) = ssl.set_max_proto_version(Some(v)) { log::warn!("host {} max TLS: {e}", host.id); }
        }
        if !host.tls_ciphers.trim().is_empty() {
            // SslRef has no set_cipher_list in boring 5; call
            // SSL_set_cipher_list on this connection directly.
            if let Ok(list) = std::ffi::CString::new(host.tls_ciphers.trim()) {
                let ok = unsafe { boring_sys::SSL_set_cipher_list(ssl.as_ptr(), list.as_ptr()) };
                if ok != 1 { log::warn!("host {} ciphers rejected", host.id); }
            }
        }
        if !host.tls_curves.trim().is_empty() {
            if let Err(e) = ssl.set_curves_list(host.tls_curves.trim()) { log::warn!("host {} curves: {e}", host.id); }
        }
        // Per-host downstream HTTP/2: ALPN is decided in this
        // callback, so http2_support=false really removes h2 for
        // this SNI instead of only hiding it at the HTTP layer.
        let alpn: &[u8] = if host.http2_support { b"\x02h2\x08http/1.1" } else { b"\x08http/1.1" };
        if let Err(e) = ssl.set_alpn_protos(alpn) { log::warn!("host {} ALPN: {e}", host.id); }
        if host.ocsp_stapling_enabled {
            if let Some((cert_id, chain)) = cert {
                if let Some(leaf) = chain.first() {
                    let responder = leaf.ocsp_responders().ok()
                        .and_then(|stack| stack.iter().next().map(|s| s.to_string()))
                        .unwrap_or_default();
                    let issuer = chain.get(1).unwrap_or(leaf);
                    if let (Ok(leaf_der), Ok(issuer_der)) = (leaf.to_der(), issuer.to_der()) {
                        if let Some(staple) = crate::ocsp::staple_for(cert_id, &responder, leaf_der, issuer_der) {
                            if let Err(e) = ssl.set_ocsp_status(&staple) {
                                log::warn!("host {} OCSP staple: {e}", host.id);
                            }
                        }
                    }
                }
            }
        }
    }

    fn apply_client_cert_verify(&self, ssl: &mut SslRef, name: &str) {
        let host = {
            let snap = self.snapshot.read().unwrap();
            snap.proxy_host_for(name).cloned()
        };
        let Some(host) = host.filter(|h| h.client_cert_verify_enabled) else {
            return;
        };
        use pingora::tls::ssl::SslVerifyMode;
        ssl.set_verify(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT);
        let ca_chain = host.client_cert_ca_id.and_then(|id| self.load_ca(id));
        match (&ca_chain, host.client_cert_ca_id) {
            (Some(_), _) => {}
            (None, Some(id)) => log::error!(
                "proxy host {} ({name}): client-cert CA {id} failed to load;                  refusing all client certificates",
                host.id
            ),
            (None, None) => log::error!(
                "proxy host {} ({name}): client-cert verification on but no CA selected;                  refusing all client certificates",
                host.id
            ),
        }
        // Trust store for this connection only.
        match pingora::tls::x509::store::X509StoreBuilder::new() {
            Ok(mut builder) => {
                if let Some(chain) = &ca_chain {
                    for ca in chain {
                        if let Err(e) = builder.add_cert(ca) {
                            log::error!(
                                "proxy host {} ({name}): CA store add_cert failed: {e}",
                                host.id
                            );
                        }
                    }
                }
                let store = builder.build();
                if let Err(e) = ext::ssl_set_verify_cert_store(ssl, &store) {
                    log::error!(
                        "proxy host {} ({name}): set verify cert store failed: {e}",
                        host.id
                    );
                }
            }
            Err(e) => log::error!(
                "proxy host {} ({name}): X509StoreBuilder failed: {e}",
                host.id
            ),
        }
        // Advertise the accepted CA names so browsers/clients know
        // which certificate to present.
        if let Some(ca_id) = host.client_cert_ca_id {
            if ca_chain.is_some() {
                let crt_path = self.data_dir.join(format!("certs/{ca_id}.crt"));
                match boring::x509::X509Name::load_client_ca_file(&crt_path) {
                    Ok(list) => ssl.set_client_ca_list(list),
                    Err(e) => log::warn!(
                        "proxy host {} ({name}): client CA list load failed: {e}",
                        host.id
                    ),
                }
            }
        }
    }

    fn load(&self, id: i64) -> Option<(Vec<X509>, PKey<Private>)> {
        let crt_path = self.data_dir.join(format!("certs/{id}.crt"));
        let key_path = self.data_dir.join(format!("certs/{id}.key"));
        let crt_mtime = std::fs::metadata(&crt_path).and_then(|m| m.modified()).ok();
        let key_mtime = std::fs::metadata(&key_path).and_then(|m| m.modified()).ok();
        if crt_mtime.is_none() || key_mtime.is_none() {
            // Files gone (certificate deleted): drop any stale entry.
            self.cache.lock().unwrap().remove(&id);
            return None;
        }
        {
            let cache = self.cache.lock().unwrap();
            if let Some(hit) = cache.get(&id) {
                if hit.crt_mtime == crt_mtime && hit.key_mtime == key_mtime {
                    // Clone of X509/PKey is refcounted in the boring backend.
                    return Some((hit.chain.clone(), hit.key.clone()));
                }
            }
        }
        let crt = std::fs::read(&crt_path).ok()?;
        let key = std::fs::read(&key_path).ok()?;
        let chain = X509::stack_from_pem(&crt).ok()?;
        if chain.is_empty() {
            return None;
        }
        let pkey = PKey::private_key_from_pem(&key).ok()?;
        self.cache.lock().unwrap().insert(
            id,
            CachedCert {
                chain: chain.clone(),
                key: pkey.clone(),
                crt_mtime,
                key_mtime,
            },
        );
        Some((chain, pkey))
    }
}

#[async_trait]
impl TlsAccept for DynamicCertStore {
    async fn certificate_callback(&self, ssl: &mut SslRef) {
        let name = ssl
            .servername(pingora::tls::ssl::NameType::HOST_NAME)
            .unwrap_or("")
            .to_string();
        let cert_id = {
            let snap = self.snapshot.read().unwrap();
            snap.certificate_id_for(&name)
        };
        let Some(cert_id) = cert_id else {
            log::warn!("no certificate configured for SNI {name:?}");
            self.apply_client_cert_verify(ssl, &name);
            return;
        };
        let Some((chain, key)) = self.load(cert_id) else {
            log::error!("certificate {cert_id} for SNI {name:?} failed to load");
            self.apply_client_cert_verify(ssl, &name);
            return;
        };
        let (leaf, rest) = chain.split_first().expect("chain checked non-empty");
        if let Err(e) = ext::ssl_use_certificate(ssl, leaf) {
            log::error!("ssl_use_certificate for {name}: {e}");
            return;
        }
        if let Err(e) = ext::ssl_use_private_key(ssl, &key) {
            log::error!("ssl_use_private_key for {name}: {e}");
            return;
        }
        for extra in rest {
            if let Err(e) = ssl.add_chain_cert(extra) {
                log::error!("add_chain_cert for {name}: {e}");
                return;
            }
        }
        self.apply_host_tls(ssl, &name, Some((cert_id, &chain)));
        self.apply_client_cert_verify(ssl, &name);
    }

    async fn handshake_complete_callback(
        &self,
        ssl: &SslRef,
    ) -> Option<std::sync::Arc<dyn std::any::Any + Send + Sync>> {
        // Capture SNI plus the client-certificate outcome (phase
        // 4). "Verified" requires a presented certificate AND a
        // clean verify result; with no CertificateRequest sent,
        // verify_result is trivially Ok but no certificate exists,
        // which must not count as verified.
        let peer = ssl.peer_certificate();
        let verified = peer.is_some() && ssl.verify_result().is_ok();
        let subject = peer.as_ref().map(|cert| {
            cert.subject_name()
                .entries()
                .map(|entry| {
                    let field = entry
                        .object()
                        .nid()
                        .short_name()
                        .unwrap_or("?")
                        .to_string();
                    let value = String::from_utf8_lossy(entry.data().as_slice())
                        .chars()
                        .map(|c| if c.is_control() || c.is_whitespace() { '_' } else { c })
                        .collect::<String>();
                    format!("{field}={value}")
                })
                .collect::<Vec<_>>()
                .join(",")
        });
        if verified {
            if let Some(subject) = &subject {
                log::info!("client certificate verified: {subject}");
            }
        }
        Some(std::sync::Arc::new(TlsInfo {
            sni: ssl
                .servername(pingora::tls::ssl::NameType::HOST_NAME)
                .map(str::to_string),
            client_cert_subject: subject,
            client_cert_verified: verified,
        }) as std::sync::Arc<dyn std::any::Any + Send + Sync>)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ProxyHost;

    fn host(locations: Vec<crate::model::Location>) -> ProxyHost {
        ProxyHost {
            id: 1,
            domain_names: vec!["example.com".into()],
            forward_scheme: "http".into(),
            forward_host: "127.0.0.1".into(),
            forward_port: 3000,
            certificate_id: None,
            ssl_forced: false,
            pending_certificate_id: None,
            pending_ssl_forced: None,
            pending_ssl_error: None,
            exploit_block_strict: false,
            branding_enabled: false,
            branding_title_from: String::new(),
            branding_title_to: String::new(),
            http2_support: false,
            hsts_enabled: false,
            block_exploits: false,
            websocket_support: false,
            access_list_id: None,
            locations,
            error_pages: true,
            upstreams: Vec::new(),
            lb_algorithm: "round_robin".into(),
            health_check: Default::default(),
            lb_sticky_cookie: false,
            lb_passive_max_fails: 1,
            geo_rules: Vec::new(),
            ddos_protection: true,
            ddos_rate_per_minute: None,
            bot_protection: false,
            compression_enabled: true,
            cache_headers_enabled: true,
            http_cache_enabled: false,
            http_cache_ttl_secs: 300,
            http_cache_negative_enabled: false,
            http_cache_negative_ttl_secs: 60,
            http_cache_max_mb: 0,
            http_cache_max_entries: 0,
            http_cache_admission: "always".into(),
            http_cache_strip_query_params: String::new(),
            http_cache_background_revalidate: false,
            http_cache_swr_secs: 60,
            upstream_http2: false,
            upstream_grpc: false,
            upstream_connect_timeout_secs: 0,
            upstream_read_timeout_secs: 0,
            upstream_idle_timeout_secs: 0,
            upstream_tcp_keepalive_secs: 0,
            upstream_pool_size: 0,
            upstream_mtls_enabled: false,
            upstream_client_cert_id: None,
            client_cert_verify_enabled: false,
            client_cert_ca_id: None,
            max_request_body_bytes: 0,
            max_request_header_bytes: 0,
            enabled: true,
            created_at: 0,
            updated_at: 0,
            ..Default::default()
        }
    }

    #[test]
    fn request_header_bytes_counts_wire_size() {
        // "GET / HTTP/1.1\r\n" (16) + "host: a.b\r\n" (11) + "\r\n" (2)
        let n = request_header_bytes("GET", "/", [("host".len(), "a.b".len())].into_iter());
        assert_eq!(n, 29);
        // No headers: request line + final CRLF only.
        assert_eq!(request_header_bytes("POST", "/upload", [].into_iter()), 25);
    }

    #[test]
    fn longest_location_prefix_wins() {
        let h = host(vec![
            crate::model::Location {
                path: "/api".into(),
                forward_scheme: "http".into(),
                forward_host: "10.0.0.3".into(),
                forward_port: 9000,
            },
            crate::model::Location {
                path: "/api/v2".into(),
                forward_scheme: "https".into(),
                forward_host: "10.0.0.6".into(),
                forward_port: 9443,
            },
        ]);
        let first = |path: &str| {
            let c = build_candidates(&h, path, None, None);
            (c[0].scheme.clone(), c[0].host.clone(), c[0].port)
        };
        assert_eq!(
            first("/api/v2/users"),
            ("https".to_string(), "10.0.0.6".to_string(), 9443)
        );
        assert_eq!(
            first("/api/v1"),
            ("http".to_string(), "10.0.0.3".to_string(), 9000)
        );
        // Segment boundary: /api must not capture /apixyz.
        assert_eq!(
            first("/apixyz"),
            ("http".to_string(), "127.0.0.1".to_string(), 3000)
        );
        assert_eq!(
            first("/api"),
            ("http".to_string(), "10.0.0.3".to_string(), 9000)
        );
        // No location match: legacy single forward target.
        assert_eq!(
            first("/other"),
            ("http".to_string(), "127.0.0.1".to_string(), 3000)
        );
    }

    fn pool(weights: &[u32]) -> (Vec<Upstream>, Vec<Arc<MemberState>>, Arc<HostLb>) {
        let members: Vec<Upstream> = weights
            .iter()
            .enumerate()
            .map(|(i, w)| Upstream {
                host: format!("10.0.0.{}", i + 1),
                port: 8080,
                weight: *w,
                drain: false,
            })
            .collect();
        let states = members
            .iter()
            .map(|_| Arc::new(MemberState::new()))
            .collect();
        let lb = Arc::new(HostLb {
            rr: AtomicU64::new(0),
            members: Mutex::new(HashMap::new()),
            swrr_lock: Mutex::new(()),
            ketama: Mutex::new(None),
        });
        (members, states, lb)
    }

    #[test]
    fn round_robin_alternates_and_skips_down_members() {
        let (members, states, lb) = pool(&[1, 1]);
        let now = Instant::now();
        let picks: Vec<usize> = (0..6)
            .map(|_| pick_index("round_robin", &members, &states, &lb, None, now, None))
            .collect();
        assert_eq!(picks, vec![0, 1, 0, 1, 0, 1]);
        // Member 0 down (passive): every pick lands on member 1.
        states[0].mark_connect_failure(now);
        for _ in 0..4 {
            assert_eq!(
                pick_index("round_robin", &members, &states, &lb, None, now, None),
                1
            );
        }
        // All down: fail open — still returns a member.
        states[1].mark_connect_failure(now);
        let p = pick_index("round_robin", &members, &states, &lb, None, now, None);
        assert!(p < 2);
    }

    #[test]
    fn weighted_smooth_distribution_is_exact() {
        let (members, states, lb) = pool(&[3, 1]);
        let now = Instant::now();
        let mut counts = [0usize; 2];
        for _ in 0..400 {
            counts[pick_index("weighted", &members, &states, &lb, None, now, None)] += 1;
        }
        assert_eq!(counts, [300, 100]);
        // Smoothness: no run of the heavy member longer than its
        // weight in the first cycle.
        let (members, states, lb) = pool(&[3, 1]);
        let seq: Vec<usize> = (0..8)
            .map(|_| pick_index("weighted", &members, &states, &lb, None, now, None))
            .collect();
        assert_eq!(seq.iter().filter(|&&i| i == 0).count(), 6);
        assert!(seq.windows(4).all(|w| w.iter().any(|&i| i == 1)));
    }

    #[test]
    fn least_connections_picks_the_idlest() {
        let (members, states, lb) = pool(&[1, 1, 1]);
        let now = Instant::now();
        states[0].inflight.store(5, Ordering::Relaxed);
        states[1].inflight.store(1, Ordering::Relaxed);
        states[2].inflight.store(3, Ordering::Relaxed);
        assert_eq!(
            pick_index("least_connections", &members, &states, &lb, None, now, None),
            1
        );
        // The idlest is down: next idlest healthy member wins.
        states[1].mark_connect_failure(now);
        assert_eq!(
            pick_index("least_connections", &members, &states, &lb, None, now, None),
            2
        );
    }

    #[test]
    fn ip_hash_is_stable_per_client() {
        let (members, states, lb) = pool(&[1, 1, 1, 1]);
        let now = Instant::now();
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let first = pick_index("ip_hash", &members, &states, &lb, Some(ip), now, None);
        for _ in 0..50 {
            assert_eq!(
                pick_index("ip_hash", &members, &states, &lb, Some(ip), now, None),
                first
            );
        }
        // Different clients spread across the pool.
        let mut seen = std::collections::HashSet::new();
        for n in 0..64u8 {
            let ip = IpAddr::from([198, 51, 100, n]);
            seen.insert(pick_index("ip_hash", &members, &states, &lb, Some(ip), now, None));
        }
        assert!(seen.len() > 1, "ip_hash must spread clients: {seen:?}");
    }

    #[test]
    fn ketama_distribution_is_even_and_stable() {
        let (members, states, lb) = pool(&[1, 1, 1, 1]);
        let now = Instant::now();
        let mut counts = [0usize; 4];
        for n in 0..4000u32 {
            let ip = IpAddr::from([
                198,
                51,
                (n >> 8) as u8,
                (n & 0xff) as u8,
            ]);
            let pick = pick_index("ketama", &members, &states, &lb, Some(ip), now, None);
            counts[pick] += 1;
            // Same client always lands on the same member.
            assert_eq!(
                pick_index("ketama", &members, &states, &lb, Some(ip), now, None),
                pick
            );
        }
        // 4000 clients over 4 equal members: expect ~1000 each;
        // ketama's 160 points/member keeps this well inside +-25%.
        for (i, c) in counts.iter().enumerate() {
            assert!(
                (750..=1250).contains(c),
                "member {i} got {c}/4000 clients: {counts:?}"
            );
        }
    }

    #[test]
    fn ketama_remaps_minimally_when_member_removed() {
        let (members, states, lb) = pool(&[1, 1, 1, 1]);
        let now = Instant::now();
        let clients: Vec<IpAddr> = (0..4000u32)
            .map(|n| IpAddr::from([203, 0, (n >> 8) as u8, (n & 0xff) as u8]))
            .collect();
        let before: Vec<usize> = clients
            .iter()
            .map(|ip| pick_index("ketama", &members, &states, &lb, Some(*ip), now, None))
            .collect();
        // Member 3 leaves the pool entirely (config edit): the
        // remaining pool is a fresh 3-member set, as build_candidates
        // would present it after the edit.
        let (members3, states3, lb3) = pool(&[1, 1, 1]);
        let after: Vec<usize> = clients
            .iter()
            .map(|ip| pick_index("ketama", &members3, &states3, &lb3, Some(*ip), now, None))
            .collect();
        let mut moved = 0usize;
        let mut moved_from_survivors = 0usize;
        for (b, a) in before.iter().zip(after.iter()) {
            if b != a {
                moved += 1;
                if *b != 3 {
                    moved_from_survivors += 1;
                }
            }
        }
        // Only the removed member's clients (~25%) may move; a
        // client of a surviving member must never remap. (ip_hash
        // would move ~75% here.)
        assert_eq!(
            moved_from_survivors, 0,
            "surviving members' clients remapped: {moved} moved total"
        );
        assert!(
            moved < clients.len() / 2,
            "removal moved {moved}/{} clients, expected ~25%",
            clients.len()
        );
        // Weighted ketama: a weight-3 member takes roughly triple
        // the share of a weight-1 member.
        let (wmembers, wstates, wlb) = pool(&[3, 1]);
        let mut wcounts = [0usize; 2];
        for ip in &clients {
            wcounts[pick_index("ketama", &wmembers, &wstates, &wlb, Some(*ip), now, None)] += 1;
        }
        assert!(
            wcounts[0] > wcounts[1] * 2,
            "weighted ketama share wrong: {wcounts:?}"
        );
    }

    #[test]
    fn passive_backoff_doubles_to_five_minutes_and_success_resets() {
        let m = MemberState::new();
        let t0 = Instant::now();
        assert!(m.is_healthy(t0));
        m.mark_connect_failure(t0);
        assert!(!m.is_healthy(t0 + Duration::from_secs(29)));
        assert!(m.is_healthy(t0 + Duration::from_secs(31)));
        // Second consecutive failure: 60s.
        m.mark_connect_failure(t0);
        assert!(!m.is_healthy(t0 + Duration::from_secs(59)));
        assert!(m.is_healthy(t0 + Duration::from_secs(61)));
        // Ladder caps at 300s.
        for _ in 0..6 {
            m.mark_connect_failure(t0);
        }
        assert!(!m.is_healthy(t0 + Duration::from_secs(299)));
        assert!(m.is_healthy(t0 + Duration::from_secs(301)));
        // Success clears the mark and resets the ladder to 30s.
        m.mark_success();
        assert!(m.is_healthy(t0));
        m.mark_connect_failure(t0);
        assert!(m.is_healthy(t0 + Duration::from_secs(31)));
    }

    #[test]
    fn active_probe_needs_two_failures_and_one_success() {
        let m = MemberState::new();
        let now = Instant::now();
        m.probe_result(false);
        assert!(m.is_healthy(now), "one probe failure must not mark down");
        m.probe_result(false);
        assert!(!m.is_healthy(now), "two consecutive failures mark down");
        m.probe_result(true);
        assert!(m.is_healthy(now), "one success marks up");
        // A success between failures resets the consecutive count.
        m.probe_result(false);
        m.probe_result(true);
        m.probe_result(false);
        assert!(m.is_healthy(now));
    }

    #[test]
    fn passive_threshold_counts_consecutive_failures() {
        // Phase 5 part 2: 5xx/read-timeout/connect share one
        // counter; ejection only at the configured threshold.
        let m = MemberState::new();
        let now = Instant::now();
        m.mark_passive_failure(now, 3);
        m.mark_passive_failure(now, 3);
        assert!(m.is_healthy(now), "below threshold stays in rotation");
        m.mark_success();
        m.mark_passive_failure(now, 3);
        m.mark_passive_failure(now, 3);
        assert!(m.is_healthy(now), "success reset the counter");
        m.mark_passive_failure(now, 3);
        assert!(!m.is_healthy(now), "third consecutive failure ejects");
        assert!(m.is_healthy(now + Duration::from_secs(31)), "30s backoff");
    }

    #[test]
    fn probe_thresholds_are_configurable() {
        let m = MemberState::new();
        let now = Instant::now();
        for _ in 0..2 {
            m.probe_result_thresholds(false, 2, 3);
        }
        assert!(m.is_healthy(now));
        m.probe_result_thresholds(false, 2, 3);
        assert!(!m.is_healthy(now), "3 failures mark down");
        m.probe_result_thresholds(true, 2, 3);
        assert!(!m.is_healthy(now), "1 success < healthy_threshold 2");
        m.probe_result_thresholds(true, 2, 3);
        assert!(m.is_healthy(now), "2 successes mark up");
    }

    #[test]
    fn drain_excludes_member_and_all_drained_is_empty() {
        let mut h = host(vec![]);
        h.id = 4243;
        h.upstreams = vec![
            Upstream { host: "10.0.0.1".into(), port: 8080, weight: 1, drain: true },
            Upstream { host: "10.0.0.2".into(), port: 8080, weight: 1, drain: false },
        ];
        for _ in 0..10 {
            let c = build_candidates(&h, "/", None, None);
            assert_eq!(c.len(), 1, "drained member is not even a fallback");
            assert_eq!(c[0].host, "10.0.0.2");
        }
        h.upstreams[1].drain = true;
        assert!(build_candidates(&h, "/", None, None).is_empty());
    }

    #[test]
    fn sticky_cookie_pins_and_falls_back_when_down() {
        let mut h = host(vec![]);
        h.id = 4244;
        h.upstreams = vec![
            Upstream { host: "10.0.0.1".into(), port: 8080, weight: 1, drain: false },
            Upstream { host: "10.0.0.2".into(), port: 8080, weight: 1, drain: false },
        ];
        let v = sticky_value("10.0.0.2", 8080);
        assert_eq!(sticky_cookie_value(Some(&format!("a=1; PPM_STICKY={v}; b=2"))), Some(v.clone()));
        assert_eq!(sticky_cookie_value(Some("PPM_STICKY=")), None);
        assert_eq!(sticky_cookie_value(None), None);
        for _ in 0..10 {
            let c = build_candidates_sticky(&h, "/", None, None, Some(&v));
            assert_eq!(c[0].host, "10.0.0.2", "sticky member first");
        }
        // Member down: sticky no longer pins, algorithm picks.
        member_state(4244, "10.0.0.2", 8080).mark_passive_failure(Instant::now(), 1);
        let c = build_candidates_sticky(&h, "/", None, None, Some(&v));
        assert_eq!(c[0].host, "10.0.0.1");
        // Unknown value: ignored.
        let c = build_candidates_sticky(&h, "/", None, None, Some("deadbeefdeadbeef"));
        assert_eq!(c.len(), 2);
    }

    #[test]
    fn probe_dechunk_joins_split_body() {
        assert_eq!(dechunk("4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n"), "Wikipedia");
        assert_eq!(dechunk("garbage"), "");
    }

    #[test]
    fn geo_rule_beats_pool_and_location_beats_geo() {
        let mut h = host(vec![]);
        h.id = 4242; // registry key unique to this test
        h.upstreams = vec![
            Upstream {
                host: "10.0.0.1".into(),
                port: 8080,
                weight: 1,
                drain: false,
            },
            Upstream {
                host: "10.0.0.2".into(),
                port: 8080,
                weight: 1,
                drain: false,
            },
        ];
        h.geo_rules = vec![GeoRule {
            countries: vec!["IR".into(), "DE".into()],
            host: "10.0.0.9".into(),
            port: 9000,
        }];
        // Matching country: single geo candidate, no pool member.
        let c = build_candidates(&h, "/", None, Some("IR"));
        assert_eq!(c.len(), 1);
        assert_eq!((c[0].host.as_str(), c[0].port), ("10.0.0.9", 9000));
        assert!(c[0].member.is_none());
        // Non-matching country: pool candidates with fallbacks.
        let c = build_candidates(&h, "/", None, Some("FR"));
        assert_eq!(c.len(), 2);
        assert!(c[0].member.is_some());
        // Unknown country (no DB / private client): pool.
        let c = build_candidates(&h, "/", None, None);
        assert_eq!(c.len(), 2);
        // Location match wins over the geo rule.
        h.locations = vec![crate::model::Location {
            path: "/api".into(),
            forward_scheme: "http".into(),
            forward_host: "10.0.0.3".into(),
            forward_port: 9001,
        }];
        let c = build_candidates(&h, "/api/x", None, Some("IR"));
        assert_eq!((c[0].host.as_str(), c[0].port), ("10.0.0.3", 9001));
    }

    #[test]
    fn acme_challenge_answer_decision() {
        let store = crate::acme::ChallengeStore::new();
        store.insert("tok123", "tok123.thumbprint");
        // Registered token -> serve its key authorization.
        assert_eq!(
            acme_challenge_answer(&store, "/.well-known/acme-challenge/tok123"),
            Some(Some("tok123.thumbprint".to_string()))
        );
        // Challenge-shaped path, unknown token -> 404 decision.
        assert_eq!(
            acme_challenge_answer(&store, "/.well-known/acme-challenge/nope"),
            Some(None)
        );
        // Anything else is not a challenge at all (routes normally) —
        // including nested/empty token shapes.
        assert_eq!(acme_challenge_answer(&store, "/index.html"), None);
        assert_eq!(
            acme_challenge_answer(&store, "/.well-known/acme-challenge/"),
            None
        );
        assert_eq!(
            acme_challenge_answer(&store, "/.well-known/acme-challenge/a/b"),
            None
        );
        assert_eq!(
            acme_challenge_answer(&store, "/.well-known/other/tok123"),
            None
        );
    }

    #[test]
    fn exploit_detection() {
        assert!(is_exploit_uri("/../etc/passwd"));
        assert!(is_exploit_uri("/%2e%2e/etc/passwd"));
        assert!(is_exploit_uri("/.env"));
        assert!(is_exploit_uri("/search?q=1 union select * from users"));
        assert!(!is_exploit_uri("/normal/path?x=1"));
        assert!(!is_exploit_uri("/script.js"));
    }

    #[test]
    fn exploit_detection_double_encoded() {
        // SECURITY-REVIEW #11: double percent-encoding must not bypass.
        assert!(is_exploit_uri("/%252e%252e%252fetc/passwd"));
        assert!(is_exploit_uri("/%252e%252e/etc/passwd"));
        assert!(is_exploit_uri("/foo/%252eenv"));
        assert!(!is_exploit_uri("/normal/%41%42"));
    }

    #[test]
    fn strict_exploit_block_is_opt_in_shaped() {
        // The predicate itself is only consulted when the host set
        // exploit_block_strict; these are the probe shapes it stops.
        for evil in [
            "/index.php",
            "/wp-admin/install.php",
            "/wp-login.php",
            "/foo/bar.asp",
            "/foo/bar.aspx?x=1",
            "/cgi-bin/test.cgi",
            "/xmlrpc.php",
            "/phpmyadmin/index.php",
            "/%2e%2e/wp-config.php",
            "/.env",
        ] {
            assert!(is_strict_exploit_uri(evil), "{evil}");
        }
        for legit in [
            "/",
            "/admin",
            "/login",
            "/jmap",
            "/assets/index-1234abcd.js",
            "/search?q=wp-admin",
            "/mail/inbox",
        ] {
            assert!(!is_strict_exploit_uri(legit), "{legit}");
        }
    }

    #[test]
    fn spoofed_x_forwarded_for_is_overwritten_not_appended() {
        let mut req = RequestHeader::build(http::Method::GET, b"/", None).unwrap();
        req.append_header("X-Forwarded-For", "6.6.6.6").unwrap();
        req.append_header("X-Forwarded-For", "7.7.7.7, 8.8.8.8")
            .unwrap();
        req.insert_header("X-Real-IP", "6.6.6.6").unwrap();
        req.insert_header("Host", "mail.example.com").unwrap();
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        sanitize_upstream_headers(&mut req, "https", "mail.example.com", 443, Some(ip), false)
            .unwrap();
        let xff: Vec<&str> = req
            .headers
            .get_all("x-forwarded-for")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        assert_eq!(xff, vec!["203.0.113.9"], "exactly the real client IP");
        let get = |n: &str| {
            req.headers
                .get(n)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string())
        };
        assert_eq!(get("x-real-ip"), Some("203.0.113.9".to_string()));
        assert_eq!(get("host"), Some("mail.example.com".to_string()));
        assert_eq!(get("x-forwarded-proto"), Some("https".to_string()));
        assert_eq!(get("x-forwarded-port"), Some("443".to_string()));
        assert_eq!(
            get("x-forwarded-host"),
            Some("mail.example.com".to_string())
        );
    }

    #[test]
    fn forwarded_for_is_bare_ip_ipv4_and_ipv6() {
        // Regression (backend group): X-Forwarded-For / X-Real-IP
        // must be the bare IP — never ip:port, never [ipv6]:port.
        for (peer, expected) in [
            ("203.0.113.9", "203.0.113.9"),
            ("2001:db8::1", "2001:db8::1"),
            ("::ffff:203.0.113.9", "203.0.113.9"),
        ] {
            let mut req = RequestHeader::build(http::Method::GET, b"/", None).unwrap();
            req.insert_header("X-Forwarded-For", "6.6.6.6:1234").unwrap();
            let ip: IpAddr = peer.parse().unwrap();
            sanitize_upstream_headers(&mut req, "https", "app.example.com", 443, Some(ip), false)
                .unwrap();
            for name in ["x-forwarded-for", "x-real-ip"] {
                let value = req.headers.get(name).unwrap().to_str().unwrap();
                assert_eq!(value, expected, "{name} for peer {peer}");
                assert_eq!(value.parse::<IpAddr>().unwrap().to_string(), expected);
            }
        }
    }

    #[test]
    fn upstream_headers_are_sanitized() {
        // SECURITY-REVIEW #12: spoofed identity headers are stripped and
        // replaced with values from the real connection.
        let mut req = RequestHeader::build(http::Method::GET, b"/", None).unwrap();
        req.insert_header("X-Real-IP", "6.6.6.6").unwrap();
        req.insert_header("Forwarded", "for=6.6.6.6").unwrap();
        req.insert_header("X-Forwarded-For", "6.6.6.6").unwrap();
        req.insert_header("X-Forwarded-Port", "9999").unwrap();
        req.insert_header("Authorization", "Basic abc").unwrap();
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        sanitize_upstream_headers(&mut req, "https", "app.example.com", 443, Some(ip), true)
            .unwrap();
        let get = |n: &str| {
            req.headers
                .get(n)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string())
        };
        assert_eq!(get("x-real-ip"), Some("203.0.113.7".to_string()));
        assert_eq!(get("x-forwarded-for"), Some("203.0.113.7".to_string()));
        assert_eq!(get("x-forwarded-proto"), Some("https".to_string()));
        assert_eq!(get("x-forwarded-host"), Some("app.example.com".to_string()));
        assert_eq!(get("forwarded"), None);
        // Port is overwritten with the real downstream port.
        assert_eq!(get("x-forwarded-port"), Some("443".to_string()));
        assert_eq!(get("authorization"), None, "strip_auth must drop it");
    }

    #[test]
    fn multiple_cookie_headers_are_merged() {
        // HTTP/2 clients send one Cookie field per cookie; the upstream
        // must receive a single combined Cookie header.
        let mut req = RequestHeader::build(http::Method::GET, b"/", None).unwrap();
        req.append_header("Cookie", "session=abc").unwrap();
        req.append_header("Cookie", "roundcube_sessid=xyz").unwrap();
        sanitize_upstream_headers(&mut req, "https", "mail.example.com", 443, None, false).unwrap();
        let values: Vec<&str> = req
            .headers
            .get_all("cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        assert_eq!(values, vec!["session=abc; roundcube_sessid=xyz"]);
    }

    #[test]
    fn cert_cache_invalidates_on_file_change() {
        // SECURITY-REVIEW #10: replacing the cert files on disk must be
        // picked up without a restart; deleting them must evict.
        use crate::fixtures::{CERT_A, CERT_B, KEY_A, KEY_B};
        let dir = std::env::temp_dir().join(format!("ppm-certcache-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("certs")).unwrap();
        let crt = dir.join("certs/3.crt");
        let key = dir.join("certs/3.key");
        std::fs::write(&crt, CERT_A).unwrap();
        std::fs::write(&key, KEY_A).unwrap();

        let snap: SharedSnapshot = Arc::new(RwLock::new(Snapshot::default()));
        let store = DynamicCertStore::new(snap, dir.clone());
        let leaf_der = |s: &DynamicCertStore| {
            let (chain, _) = s.load(3).expect("cert must load");
            chain[0].to_der().unwrap()
        };
        let der_a = leaf_der(&store);
        // Second load is a cache hit with identical output.
        assert_eq!(leaf_der(&store), der_a);

        // Replace the pair and force a distinct mtime.
        std::fs::write(&crt, CERT_B).unwrap();
        std::fs::write(&key, KEY_B).unwrap();
        let later = std::time::SystemTime::now() + std::time::Duration::from_secs(3600);
        for p in [&crt, &key] {
            std::fs::File::open(p).unwrap().set_modified(later).unwrap();
        }
        let der_b = leaf_der(&store);
        assert_ne!(der_a, der_b, "replaced certificate must be reloaded");

        // Deleting the files evicts the entry.
        std::fs::remove_file(&crt).unwrap();
        std::fs::remove_file(&key).unwrap();
        assert!(store.load(3).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pinned_ip_checks_every_resolved_address() {
        let ips =
            |list: &[&str]| -> Vec<IpAddr> { list.iter().map(|s| s.parse().unwrap()).collect() };
        // Public answer pins its first address.
        assert_eq!(
            pinned_ip(&ips(&["8.8.8.8", "1.1.1.1"]), false, false),
            Ok("8.8.8.8".parse().unwrap())
        );
        // Blocked literal / rebinding answer refused.
        assert_eq!(
            pinned_ip(&ips(&["169.254.169.254"]), false, false),
            Err(PinError::Blocked("169.254.169.254".parse().unwrap()))
        );
        assert_eq!(
            pinned_ip(&ips(&["127.0.0.1"]), false, false),
            Err(PinError::Blocked("127.0.0.1".parse().unwrap()))
        );
        // Mixed public+private answer refused whole, either order.
        assert!(matches!(
            pinned_ip(&ips(&["8.8.8.8", "10.0.0.5"]), false, false),
            Err(PinError::Blocked(_))
        ));
        assert!(matches!(
            pinned_ip(&ips(&["10.0.0.5", "8.8.8.8"]), false, false),
            Err(PinError::Blocked(_))
        ));
        // Operator opt-in permits private targets.
        assert_eq!(
            pinned_ip(&ips(&["10.0.0.5"]), true, false),
            Ok("10.0.0.5".parse().unwrap())
        );
        // Panel exemption covers loopback only, never private or
        // metadata addresses riding along.
        assert_eq!(
            pinned_ip(&ips(&["127.0.0.1"]), false, true),
            Ok("127.0.0.1".parse().unwrap())
        );
        assert!(matches!(
            pinned_ip(&ips(&["127.0.0.1", "169.254.169.254"]), false, true),
            Err(PinError::Blocked(_))
        ));
        assert!(matches!(
            pinned_ip(&ips(&["192.168.1.1"]), false, true),
            Err(PinError::Blocked(_))
        ));
        assert_eq!(pinned_ip(&[], false, false), Err(PinError::Empty));
        // Exemption requires a loopback literal on the panel host.
        assert!(panel_loopback_exempt(true, "127.0.0.1"));
        assert!(panel_loopback_exempt(true, "::1"));
        assert!(!panel_loopback_exempt(true, "localhost.example.com"));
        assert!(!panel_loopback_exempt(true, "10.0.0.1"));
        assert!(!panel_loopback_exempt(false, "127.0.0.1"));
    }

    #[test]
    fn connect_retry_decision() {
        use pingora::ErrorType::*;
        // Dead first member of two: retry the survivor.
        assert!(should_retry_connect(&ConnectRefused, 1, 1, 2));
        assert!(should_retry_connect(&ConnectTimedout, 1, 2, 3));
        assert!(should_retry_connect(&TLSHandshakeFailure, 2, 1, 3));
        // Budget spent: pool size, capped at 3.
        assert!(!should_retry_connect(&ConnectRefused, 2, 0, 2));
        assert!(!should_retry_connect(&ConnectRefused, 3, 2, 5));
        assert!(should_retry_connect(&ConnectRefused, 2, 3, 5));
        // Single upstream: nothing to retry onto.
        assert!(!should_retry_connect(&ConnectRefused, 1, 0, 1));
        // Post-connect failures never retry here (request may have
        // been sent); read timeout is 524, not a failover trigger.
        assert!(!should_retry_connect(&ReadTimedout, 1, 1, 2));
        assert!(!should_retry_connect(&WriteTimedout, 1, 1, 2));
        assert!(!should_retry_connect(&InvalidCert, 1, 1, 2));
        assert!(!should_retry_connect(&ConnectionClosed, 1, 1, 2));
    }

    #[test]
    fn peer_timeouts_match_d3() {
        let addr: SocketAddr = "8.8.8.8:443".parse().unwrap();
        let mut peer = HttpPeer::new(addr, true, "example.com".to_string());
        apply_peer_timeouts(&mut peer, false);
        assert_eq!(
            peer.options.connection_timeout,
            Some(Duration::from_secs(5))
        );
        assert_eq!(peer.options.read_timeout, Some(Duration::from_secs(30)));
        // WebSocket hosts keep the long read-idle.
        apply_peer_timeouts(&mut peer, true);
        assert_eq!(peer.options.read_timeout, Some(Duration::from_secs(96)));
        assert_eq!(
            peer.options.connection_timeout,
            Some(Duration::from_secs(5))
        );
    }

    #[test]
    fn peer_options_phase3_tuning() {
        use pingora::protocols::GetSocketDigest;
use pingora::protocols::ALPN;
        let addr: SocketAddr = "8.8.8.8:443".parse().unwrap();
        // Default tuning: exact pre-phase-3 peer (h1, no keepalive).
        let mut peer = HttpPeer::new(addr, true, "example.com".to_string());
        apply_peer_options(&mut peer, false, false, &UpstreamTuning::default());
        assert!(matches!(peer.options.alpn, ALPN::H1));
        assert!(peer.options.tcp_keepalive.is_none());
        assert_eq!(peer.options.idle_timeout, Some(Duration::from_secs(126)));

        // h2 + pool tuning reflected in peer options.
        let tuning = UpstreamTuning {
            http2: true,
            grpc: false,
            connect_timeout_secs: 3,
            read_timeout_secs: 45,
            idle_timeout_secs: 600,
            tcp_keepalive_secs: 60,
            pool_size: 32,
        };
        let mut peer = HttpPeer::new(addr, false, String::new());
        apply_peer_options(&mut peer, false, false, &tuning);
        assert!(matches!(peer.options.alpn, ALPN::H2));
        assert_eq!(peer.options.connection_timeout, Some(Duration::from_secs(3)));
        assert_eq!(peer.options.read_timeout, Some(Duration::from_secs(45)));
        assert_eq!(peer.options.idle_timeout, Some(Duration::from_secs(600)));
        assert_eq!(peer.options.max_h2_streams, 32);
        let ka = peer.options.tcp_keepalive.expect("keepalive set");
        assert_eq!(ka.idle, Duration::from_secs(60));

        // gRPC implies h2; a WebSocket upgrade never does.
        let grpc = UpstreamTuning { grpc: true, ..Default::default() };
        let mut peer = HttpPeer::new(addr, false, String::new());
        apply_peer_options(&mut peer, false, false, &grpc);
        assert!(matches!(peer.options.alpn, ALPN::H2));
        let mut peer = HttpPeer::new(addr, false, String::new());
        apply_peer_options(&mut peer, true, true, &tuning);
        assert!(matches!(peer.options.alpn, ALPN::H1));
        assert_eq!(peer.options.read_timeout, Some(Duration::from_secs(45)));
    }

    #[test]
    fn grpc_content_type_detection() {
        assert!(is_grpc_content_type(Some("application/grpc")));
        assert!(is_grpc_content_type(Some("application/grpc+proto")));
        assert!(is_grpc_content_type(Some("Application/GRPC; charset=utf-8")));
        assert!(!is_grpc_content_type(Some("application/json")));
        assert!(!is_grpc_content_type(Some("application/grpc-web")));
        assert!(!is_grpc_content_type(None));
    }

    #[test]
    fn snapshot_routing() {
        let mut snap = Snapshot::default();
        snap.proxy_hosts.push(host(vec![]));
        assert!(snap.proxy_host_for("example.com").is_some());
        assert!(snap.proxy_host_for("EXAMPLE.com").is_some());
        assert!(snap.proxy_host_for("nope.com").is_none());
        snap.proxy_hosts[0].enabled = false;
        assert!(snap.proxy_host_for("example.com").is_none());
    }

    #[test]
    fn strict_block_segment_based_no_false_positive_no_backslash_bypass() {
        for legit in [
            "/my-php-notes",
            "/wp-theme-guide",
            "/docs/phpmyadmin-setup",
            "/assets/index.php.png",
            "/search?q=index.php",
        ] {
            assert!(!is_strict_exploit_uri(legit), "{legit}");
        }
        for evil in [
            "\\wp-login.php",
            "/foo\\..\\wp-admin",
            "/index.php/foo",
            "/wp-admin",
            "/.env",
            "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
        ] {
            assert!(is_strict_exploit_uri(evil), "{evil}");
        }
    }

    #[test]
    fn spoofable_forwarded_family_is_stripped_or_rewritten() {
        let mut req = RequestHeader::build(http::Method::GET, b"/", None).unwrap();
        for h in [
            "X-Forwarded-Server",
            "X-Forwarded-Scheme",
            "X-Forwarded-Ssl",
            "X-Forwarded-Protocol",
            "X-Forwarded-Path",
            "X-Original-Host",
            "X-Original-Url",
            "X-Original-Forwarded-For",
            "X-Rewrite-Url",
            "X-Real-Host",
            "X-Host",
            "X-Cluster-Client-Ip",
            "Fastly-Client-Ip",
            "X-Forwarded-Client-IP",
            "X-Auth-Request-User",
            "X-Auth-Request-Groups",
            "X-Remote-User",
            "X-Remote-Addr",
            "X-Forwarded-User",
            "Remote-Email",
            "X-Pomerium-Claim-Email",
            "X-Amzn-Oidc-Identity",
        ] {
            req.insert_header(h, "evil.example.com").unwrap();
        }
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        sanitize_upstream_headers(&mut req, "https", "app.example.com", 443, Some(ip), false)
            .unwrap();
        let get = |n: &str| {
            req.headers
                .get(n)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string())
        };
        for h in [
            "x-forwarded-server",
            "x-forwarded-protocol",
            "x-forwarded-path",
            "x-original-host",
            "x-original-url",
            "x-original-forwarded-for",
            "x-rewrite-url",
            "x-real-host",
            "x-host",
            "x-cluster-client-ip",
            "fastly-client-ip",
            "x-forwarded-client-ip",
            "x-auth-request-user",
            "x-auth-request-groups",
            "x-remote-user",
            "x-remote-addr",
            "x-forwarded-user",
            "remote-email",
            "x-pomerium-claim-email",
            "x-amzn-oidc-identity",
        ] {
            assert_eq!(get(h), None, "{h} must be stripped");
        }
        assert_eq!(get("x-forwarded-scheme"), Some("https".to_string()));
        assert_eq!(get("x-forwarded-ssl"), Some("on".to_string()));
    }

    #[test]
    fn location_boundary_and_host_normalization() {
        assert!(location_matches("/api", "/api"));
        assert!(location_matches("/api", "/api/"));
        assert!(location_matches("/api/", "/api/x"));
        assert!(!location_matches("/api", "/apixyz"));
        assert!(!location_matches("/api/", "/apiary"));
        assert!(location_matches("/", "/anything"));
        assert_eq!(normalize_host("Example.COM.:443"), "example.com");
        assert_eq!(normalize_host("[::1]:443"), "::1");
    }

    #[test]
    fn vary_preserves_all_fields_and_star() {
        let mut resp = ResponseHeader::build(StatusCode::OK, Some(2)).unwrap();
        resp.append_header("Vary", "Origin").unwrap();
        resp.append_header("Vary", "Accept-Language").unwrap();
        add_vary_accept_encoding(&mut resp).unwrap();
        let values: Vec<&str> = resp
            .headers
            .get_all("vary")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        assert_eq!(values, vec!["Origin, Accept-Language, Accept-Encoding"]);
        // Already present: no duplicate.
        add_vary_accept_encoding(&mut resp).unwrap();
        let values: Vec<&str> = resp
            .headers
            .get_all("vary")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        assert_eq!(values.len(), 1);
        // Vary: * stays exactly as sent.
        let mut resp = ResponseHeader::build(StatusCode::OK, Some(1)).unwrap();
        resp.insert_header("Vary", "*").unwrap();
        add_vary_accept_encoding(&mut resp).unwrap();
        assert_eq!(resp.headers.get("vary").unwrap().to_str().unwrap(), "*");
    }
}

/// Parse SNI from a TLS ClientHello (first record). Returns None on
/// any malformed/truncated input; caller then drops the connection.
pub fn parse_client_hello_sni(buf: &[u8]) -> Option<String> {
    if buf.len() < 5 || buf[0] != 22 { return None; }
    let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let body = buf.get(5..5 + record_len)?;
    if body.first() != Some(&1) { return None; }
    let hs_len = ((body[1] as usize) << 16) | ((body[2] as usize) << 8) | body[3] as usize;
    let hs = body.get(4..4 + hs_len)?;
    let mut pos = 2 + 32; // version + random
    let sid_len = *hs.get(pos)? as usize; pos += 1 + sid_len;
    let cs_len = u16::from_be_bytes([*hs.get(pos)?, *hs.get(pos + 1)?]) as usize; pos += 2 + cs_len;
    let comp_len = *hs.get(pos)? as usize; pos += 1 + comp_len;
    let ext_total = u16::from_be_bytes([*hs.get(pos)?, *hs.get(pos + 1)?]) as usize; pos += 2;
    let ext_end = pos + ext_total;
    while pos + 4 <= ext_end && pos + 4 <= hs.len() {
        let ty = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
        let len = u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]) as usize;
        let data = hs.get(pos + 4..pos + 4 + len)?;
        if ty == 0 {
            // server_name_list: len(2) type(1) name_len(2) name
            if data.len() < 5 || data[2] != 0 { return None; }
            let name_len = u16::from_be_bytes([data[3], data[4]]) as usize;
            let name = data.get(5..5 + name_len)?;
            return std::str::from_utf8(name).ok().map(|n| normalize_host(n));
        }
        pos += 4 + len;
    }
    None
}

/// TLS passthrough / SNI routing listener (opt-in port): peek the
/// ClientHello, route by SNI to the host's passthrough target and
/// splice raw bytes — TLS is never terminated here.
pub fn spawn_tls_passthrough(snapshot: SharedSnapshot, port: u16) {
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("passthrough runtime");
        rt.block_on(async move {
            let listener = match tokio::net::TcpListener::bind(("0.0.0.0", port)).await {
                Ok(l) => l,
                Err(e) => { log::error!("tls passthrough bind :{port} failed: {e}"); return; }
            };
            log::info!("tls passthrough listening on :{port}");
            loop {
                let Ok((mut client, peer)) = listener.accept().await else { continue };
                let snapshot = snapshot.clone();
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut buf = vec![0u8; 16384];
                    let n = match tokio::time::timeout(Duration::from_secs(10), client.read(&mut buf)).await {
                        Ok(Ok(n)) if n > 0 => n,
                        _ => return,
                    };
                    buf.truncate(n);
                    let Some(sni) = parse_client_hello_sni(&buf) else {
                        log::warn!("tls passthrough: no SNI from {peer}");
                        return;
                    };
                    let (target, allow_private) = {
                        let snap = snapshot.read().unwrap();
                        let host = snap.proxy_hosts.iter().find(|h| h.enabled && h.tls_passthrough_enabled
                            && h.domain_names.iter().any(|d| crate::model::domain_matches(d, &sni)));
                        (host.map(|h| (h.tls_passthrough_host.clone(), if h.tls_passthrough_port == 0 { 443 } else { h.tls_passthrough_port })), snap.allow_private_upstreams)
                    };
                    let Some((host, tport)) = target else {
                        log::warn!("tls passthrough: no route for SNI {sni}");
                        return;
                    };
                    let ips = match resolve_checked(&host, tport, allow_private).await {
                        Ok(v) => v,
                        Err(e) => { log::warn!("tls passthrough {sni}: {e}"); return; }
                    };
                    let mut upstream = match tokio::time::timeout(Duration::from_secs(10), tokio::net::TcpStream::connect(SocketAddr::new(ips[0], tport))).await {
                        Ok(Ok(s)) => s,
                        _ => return,
                    };
                    if upstream.write_all(&buf).await.is_err() { return; }
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                });
            }
        });
    });
}
