//! Data plane: a Pingora ProxyHttp service whose routing table is a
//! shared, atomically-swapped Snapshot (see model.rs). One instance serves
//! plain HTTP (port 80), another terminates TLS (port 443) with dynamic
//! per-SNI certificate selection. Project: Pingora Proxy Manager.

use async_trait::async_trait;
use base64::Engine;
use pingora::http::{RequestHeader, ResponseHeader, StatusCode};
use pingora::listeners::TlsAccept;
use pingora::prelude::*;
use pingora::proxy::{FailToProxy, ProxyHttp, Session};
use pingora::tls::ext;
use pingora::tls::pkey::{PKey, Private};
use pingora::tls::ssl::SslRef;
use pingora::tls::x509::X509;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};

use crate::access;
use crate::errpage;
use crate::model::{ProxyHost, Snapshot};

pub type SharedSnapshot = Arc<RwLock<Snapshot>>;

pub fn load_snapshot(path: &std::path::Path) -> Option<Snapshot> {
    let body = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&body).ok()
}

fn request_host(session: &Session) -> String {
    if let Some(h) = session.req_header().uri.host() {
        return h.to_lowercase();
    }
    session
        .get_header(http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.split(':').next().unwrap_or(s).to_lowercase())
        .unwrap_or_default()
}

fn client_ip(session: &Session) -> Option<IpAddr> {
    session
        .client_addr()
        .and_then(|a| a.as_inet())
        .map(|inet| inet.ip())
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
    let b64 = value.strip_prefix("Basic ")?;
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

async fn respond_text(
    session: &mut Session,
    status: StatusCode,
    content_type: &str,
    body: &str,
) -> Result<bool> {
    let mut resp = ResponseHeader::build(status, Some(2))?;
    resp.insert_header("Content-Type", content_type)?;
    resp.insert_header("Content-Length", body.len().to_string())?;
    session.write_response_header(Box::new(resp), false).await?;
    session
        .write_response_body(Some(bytes::Bytes::copy_from_slice(body.as_bytes())), true)
        .await?;
    Ok(true)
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
    let host = request_host(session);
    let code = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    if !errpage::brand_decision(error_pages_enabled, &host) {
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
    let uri = session.req_header().uri.to_string();
    respond(
        session,
        StatusCode::MOVED_PERMANENTLY,
        &[("Location", format!("https://{host}{uri}"))],
    )
    .await
}

pub struct Ctx {
    upstream: Option<(String, String, u16)>, // (scheme, host, port)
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
];

fn sanitize_upstream_headers(
    req: &mut RequestHeader,
    proto: &str,
    host: &str,
    ip: Option<IpAddr>,
    strip_auth: bool,
) -> Result<()> {
    for h in SPOOFABLE_HEADERS {
        let _ = req.remove_header(*h);
    }
    req.insert_header("X-Forwarded-Proto", proto)?;
    req.insert_header("X-Forwarded-Host", host.to_string())?;
    if let Some(ip) = ip {
        req.insert_header("X-Forwarded-For", ip.to_string())?;
        req.insert_header("X-Real-IP", ip.to_string())?;
    }
    if strip_auth {
        let _ = req.remove_header("authorization");
    }
    Ok(())
}

pub struct ManagerProxy {
    pub snapshot: SharedSnapshot,
    /// true for the TLS-terminating (443) instance, false for port 80.
    pub tls: bool,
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

/// Short-TTL upstream DNS cache: hostname -> resolved IP (None =
/// resolution failed). Successes cache 60s, failures 10s, so a dead
/// origin does not hammer the resolver on every request.
fn dns_cache(
) -> &'static Mutex<HashMap<String, (std::time::Instant, Option<IpAddr>)>> {
    static CACHE: std::sync::OnceLock<
        Mutex<HashMap<String, (std::time::Instant, Option<IpAddr>)>>,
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
/// skip DNS entirely.
async fn resolve_upstream_ip(host: &str, port: u16) -> Option<IpAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(ip);
    }
    {
        let cache = dns_cache().lock().unwrap();
        if let Some((at, ip)) = cache.get(host) {
            let ttl = if ip.is_some() { 60 } else { 10 };
            if at.elapsed() < std::time::Duration::from_secs(ttl) {
                return *ip;
            }
        }
    }
    let resolved = match tokio::time::timeout(
        std::time::Duration::from_secs(6),
        tokio::net::lookup_host((host, port)),
    )
    .await
    {
        Ok(Ok(mut addrs)) => addrs.next().map(|a| a.ip()),
        _ => None,
    };
    dns_cache()
        .lock()
        .unwrap()
        .insert(host.to_string(), (std::time::Instant::now(), resolved));
    resolved
}

impl ManagerProxy {
    fn resolve_upstream(host_entry: &ProxyHost, path: &str) -> (String, String, u16) {
        let mut best: Option<&crate::model::Location> = None;
        for loc in &host_entry.locations {
            if path.starts_with(&loc.path)
                && best.map(|b| loc.path.len() > b.path.len()).unwrap_or(true)
            {
                best = Some(loc);
            }
        }
        match best {
            Some(loc) => (
                loc.forward_scheme.clone(),
                loc.forward_host.clone(),
                loc.forward_port,
            ),
            None => (
                host_entry.forward_scheme.clone(),
                host_entry.forward_host.clone(),
                host_entry.forward_port,
            ),
        }
    }
}

#[async_trait]
impl ProxyHttp for ManagerProxy {
    type CTX = Ctx;

    fn new_ctx(&self) -> Self::CTX {
        Ctx {
            upstream: None,
            hsts: false,
            strip_auth: false,
            panel_managed: false,
            error_pages: true,
            error_override: None,
            final_status: None,
            start: std::time::Instant::now(),
        }
    }

    async fn request_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<bool> {
        // Opportunistic Cloudflare-proxied-hostname refresh behind a
        // 5-minute gate (errpage.rs); never blocks the request.
        errpage::maybe_refresh(&self.data_dir);
        let host = request_host(session);
        let uri = session.req_header().uri.to_string();
        let path = session.req_header().uri.path().to_string();
        let snap = self.snapshot.read().unwrap().clone();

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
            if !self.tls && (redir.ssl_forced || redir.certificate_id.is_some()) {
                return redirect_to_https(session, &host).await;
            }
            let target = if redir.preserve_path {
                format!("{}://{}{}", redir.forward_scheme, redir.forward_domain, uri)
            } else {
                format!("{}://{}/", redir.forward_scheme, redir.forward_domain)
            };
            let status =
                StatusCode::from_u16(redir.status_code).unwrap_or(StatusCode::MOVED_PERMANENTLY);
            return respond(session, status, &[("Location", target)]).await;
        }

        // Dead (404) hosts: branded page (no per-host opt-out field
        // on dead hosts; Cloudflare-CDN suppression still applies).
        if snap.dead_host_for(&host).is_some() {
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
                    return respond_branded(session, 503, enabled_pages, &[]).await;
                }
                return respond_branded(session, 404, true, &[]).await;
            }
        };
        ctx.error_pages = entry.error_pages;

        // Plain-HTTP instance: force SSL (or any certificated host) upgrades
        // to HTTPS; other hosts are proxied in the clear.
        if !self.tls && (entry.ssl_forced || entry.certificate_id.is_some()) {
            return redirect_to_https(session, &host).await;
        }

        if entry.block_exploits && is_exploit_uri(&uri) {
            return respond(session, StatusCode::FORBIDDEN, &[]).await;
        }

        if !entry.websocket_support {
            let is_ws = session
                .get_header(http::header::UPGRADE)
                .and_then(|v| v.to_str().ok())
                .map(|v| v.eq_ignore_ascii_case("websocket"))
                .unwrap_or(false);
            if is_ws {
                return respond_branded(session, 400, entry.error_pages, &[]).await;
            }
        }

        // Access list: IP rules + HTTP Basic Auth.
        if let Some(list_id) = entry.access_list_id {
            if let Some(list) = snap.access_list(list_id) {
                let ip = client_ip(session).unwrap_or(IpAddr::from([0, 0, 0, 0]));
                let creds = basic_credentials(session);
                let cred_ref = creds
                    .as_ref()
                    .map(|(u, p)| (u.as_str(), p.as_str()));
                if !access::decide(list, ip, cred_ref) {
                    // IP-leg failure is a hard 403 (credentials cannot
                    // rescue it) unless satisfy_any lets the auth leg
                    // pass on its own; auth-leg failure is a 401
                    // challenge with a branded body — the
                    // WWW-Authenticate header is preserved either way
                    // so the browser prompt still works.
                    let ip_ok = list.clients.is_empty() || access::ip_allowed(list, ip);
                    if !ip_ok && !list.satisfy_any {
                        return respond_branded(session, 403, entry.error_pages, &[]).await;
                    }
                    if !list.auth_items.is_empty() {
                        return respond_branded(
                            session,
                            401,
                            entry.error_pages,
                            &[("WWW-Authenticate", "Basic realm=\"restricted\"".to_string())],
                        )
                        .await;
                    }
                    return respond_branded(session, 403, entry.error_pages, &[]).await;
                }
                ctx.strip_auth = !list.pass_auth;
            }
        }

        ctx.hsts = entry.hsts_enabled;
        // Mark the panel-managed host (id carried in the snapshot from
        // settings at build time) so upstream_peer can exempt exactly
        // this host's loopback upstream from the SSRF guard.
        ctx.panel_managed = snap.panel_proxy_host_id == Some(entry.id);
        ctx.upstream = Some(Self::resolve_upstream(&entry, &path));
        Ok(false)
    }

    async fn upstream_peer(
        &self,
        _session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> Result<Box<HttpPeer>> {
        let (scheme, host, port) = ctx
            .upstream
            .clone()
            .ok_or_else(|| Error::new_str("no route resolved"))?;
        // SSRF guard at connect time (SECURITY-REVIEW #6): re-check the
        // target against the live snapshot's opt-in on every new
        // connection, so a DNS name that has started resolving to a
        // loopback/private/link-local address since validation is still
        // refused (the API validates at write time as well).
        let allow_private = self.snapshot.read().unwrap().allow_private_upstreams;
        if !allow_private {
            // Single narrow exemption: the panel-managed host forwards
            // to the admin API on loopback by design (panel domain
            // feature). Only a loopback literal, only for that host —
            // every other blocked target (private, link-local,
            // metadata, and any non-loopback target even on the panel
            // host) is still refused here.
            let panel_loopback = ctx.panel_managed
                && host
                    .parse::<IpAddr>()
                    .map(|ip| ip.is_loopback())
                    .unwrap_or(false);
            if !panel_loopback {
                if let Some(msg) = crate::validate::forward_target_error(&host, false) {
                    log::warn!("refusing upstream connection: {msg}");
                    // No permitted upstream: branded 503, not a 500.
                    ctx.error_override = Some(503);
                    return Err(Error::new_str("upstream target blocked by SSRF guard"));
                }
            }
        }
        let use_tls = scheme == "https";
        let sni = if use_tls { host.clone() } else { String::new() };
        // Resolve first (see resolve_upstream_ip): a DNS failure is
        // the branded 523, and the peer is built from the address so
        // Pingora never resolves — and never panics — on its own.
        let Some(ip) = resolve_upstream_ip(&host, port).await else {
            log::warn!("upstream DNS resolution failed for {host}");
            ctx.error_override = Some(523);
            return Err(Error::new_str("upstream DNS resolution failed"));
        };
        let mut peer = Box::new(HttpPeer::new(SocketAddr::new(ip, port), use_tls, sni));
        // 3-6-9 timeout ladder (seconds), as proven in production use.
        peer.options.connection_timeout = Some(std::time::Duration::from_secs(6));
        peer.options.total_connection_timeout = Some(std::time::Duration::from_secs(12));
        peer.options.read_timeout = Some(std::time::Duration::from_secs(96));
        peer.options.write_timeout = Some(std::time::Duration::from_secs(96));
        peer.options.idle_timeout = Some(std::time::Duration::from_secs(126));
        Ok(peer)
    }

    async fn upstream_request_filter(
        &self,
        session: &mut Session,
        upstream_request: &mut RequestHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        sanitize_upstream_headers(
            upstream_request,
            if self.tls { "https" } else { "http" },
            &request_host(session),
            client_ip(session),
            ctx.strip_auth,
        )
    }

    async fn response_filter(
        &self,
        _session: &mut Session,
        upstream_response: &mut ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        if self.tls && ctx.hsts {
            upstream_response.insert_header(
                "Strict-Transport-Security",
                "max-age=31536000; includeSubDomains",
            )?;
        }
        Ok(())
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
            respond_branded(session, status, ctx.error_pages, &[]).await
        {
            log::error!("failed to send branded error page downstream: {write_err}");
        }
        FailToProxy {
            error_code: status,
            can_reuse_downstream: false,
        }
    }

    async fn logging(
        &self,
        session: &mut Session,
        e: Option<&Error>,
        ctx: &mut Self::CTX,
    ) {
        let host = request_host(session);
        let method = session.req_header().method.to_string();
        let uri = session.req_header().uri.to_string();
        // Final status: what was actually written to the client. When
        // the session died before any response (upstream connect
        // failure etc.) Pingora answers 502 itself, so record that;
        // 0 remains for a client that vanished mid-request.
        let status = match session.response_written() {
            Some(r) => r.status.as_u16(),
            None => ctx.final_status.unwrap_or(if e.is_some() { 502 } else { 0 }),
        };
        let ip = client_ip(session)
            .map(|i| i.to_string())
            .unwrap_or_default();
        let line = format!(
            "ts={} host={} ip={} method={} uri={} status={} tls={}\n",
            crate::auth::now_unix(),
            host,
            ip,
            method,
            uri,
            status,
            self.tls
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
}

impl DynamicCertStore {
    pub fn new(snapshot: SharedSnapshot, data_dir: PathBuf) -> Self {
        DynamicCertStore {
            snapshot,
            data_dir,
            cache: Mutex::new(HashMap::new()),
        }
    }

    fn load(&self, id: i64) -> Option<(Vec<X509>, PKey<Private>)> {
        let crt_path = self.data_dir.join(format!("certs/{id}.crt"));
        let key_path = self.data_dir.join(format!("certs/{id}.key"));
        let crt_mtime = std::fs::metadata(&crt_path)
            .and_then(|m| m.modified())
            .ok();
        let key_mtime = std::fs::metadata(&key_path)
            .and_then(|m| m.modified())
            .ok();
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
            return;
        };
        let Some((chain, key)) = self.load(cert_id) else {
            log::error!("certificate {cert_id} for SNI {name:?} failed to load");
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
            http2_support: false,
            hsts_enabled: false,
            block_exploits: false,
            websocket_support: false,
            access_list_id: None,
            locations,
            error_pages: true,
            enabled: true,
            created_at: 0,
            updated_at: 0,
        }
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
        assert_eq!(
            ManagerProxy::resolve_upstream(&h, "/api/v2/users"),
            ("https".to_string(), "10.0.0.6".to_string(), 9443)
        );
        assert_eq!(
            ManagerProxy::resolve_upstream(&h, "/api/v1"),
            ("http".to_string(), "10.0.0.3".to_string(), 9000)
        );
        assert_eq!(
            ManagerProxy::resolve_upstream(&h, "/other"),
            ("http".to_string(), "127.0.0.1".to_string(), 3000)
        );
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
        assert_eq!(acme_challenge_answer(&store, "/.well-known/acme-challenge/"), None);
        assert_eq!(
            acme_challenge_answer(&store, "/.well-known/acme-challenge/a/b"),
            None
        );
        assert_eq!(acme_challenge_answer(&store, "/.well-known/other/tok123"), None);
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
        sanitize_upstream_headers(&mut req, "https", "app.example.com", Some(ip), true)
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
        assert_eq!(get("x-forwarded-port"), None);
        assert_eq!(get("authorization"), None, "strip_auth must drop it");
    }

    #[test]
    fn cert_cache_invalidates_on_file_change() {
        // SECURITY-REVIEW #10: replacing the cert files on disk must be
        // picked up without a restart; deleting them must evict.
        use crate::fixtures::{CERT_A, CERT_B, KEY_A, KEY_B};
        let dir = std::env::temp_dir().join(format!(
            "ppm-certcache-test-{}",
            std::process::id()
        ));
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
    fn snapshot_routing() {
        let mut snap = Snapshot::default();
        snap.proxy_hosts.push(host(vec![]));
        assert!(snap.proxy_host_for("example.com").is_some());
        assert!(snap.proxy_host_for("EXAMPLE.com").is_some());
        assert!(snap.proxy_host_for("nope.com").is_none());
        snap.proxy_hosts[0].enabled = false;
        assert!(snap.proxy_host_for("example.com").is_none());
    }
}
