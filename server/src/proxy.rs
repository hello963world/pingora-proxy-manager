//! Data plane: a Pingora ProxyHttp service whose routing table is a
//! shared, atomically-swapped Snapshot (see model.rs). One instance serves
//! plain HTTP (port 80), another terminates TLS (port 443) with dynamic
//! per-SNI certificate selection. Project: Pingora Proxy Manager,
//! (c) Abolfazl Ghasemi (hello963world).

use async_trait::async_trait;
use base64::Engine;
use pingora::http::{RequestHeader, ResponseHeader, StatusCode};
use pingora::listeners::TlsAccept;
use pingora::prelude::*;
use pingora::proxy::{ProxyHttp, Session};
use pingora::tls::ext;
use pingora::tls::pkey::{PKey, Private};
use pingora::tls::ssl::SslRef;
use pingora::tls::x509::X509;
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};

use crate::access;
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
    let decoded = percent_decode(uri).to_lowercase();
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
    headers: &[(&str, String)],
) -> Result<bool> {
    let mut resp = ResponseHeader::build(status, Some(headers.len()))?;
    for (k, v) in headers {
        resp.insert_header(*k, v.clone())?;
    }
    session.write_response_header(Box::new(resp), true).await?;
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
}

pub struct ManagerProxy {
    pub snapshot: SharedSnapshot,
    /// true for the TLS-terminating (443) instance, false for port 80.
    pub tls: bool,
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
        }
    }

    async fn request_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<bool> {
        let host = request_host(session);
        let uri = session.req_header().uri.to_string();
        let path = session.req_header().uri.path().to_string();
        let snap = self.snapshot.read().unwrap().clone();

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

        // Dead (404) hosts.
        if snap.dead_host_for(&host).is_some() {
            return respond(session, StatusCode::NOT_FOUND, &[]).await;
        }

        // Proxy hosts.
        let entry = match snap.proxy_host_for(&host) {
            Some(e) => e.clone(),
            None => return respond(session, StatusCode::NOT_FOUND, &[]).await,
        };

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
                return respond(session, StatusCode::BAD_REQUEST, &[]).await;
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
                    if !list.auth_items.is_empty() {
                        return respond(
                            session,
                            StatusCode::UNAUTHORIZED,
                            &[("WWW-Authenticate", "Basic realm=\"restricted\"".to_string())],
                        )
                        .await;
                    }
                    return respond(session, StatusCode::FORBIDDEN, &[]).await;
                }
                ctx.strip_auth = !list.pass_auth;
            }
        }

        ctx.hsts = entry.hsts_enabled;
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
        let use_tls = scheme == "https";
        let sni = if use_tls { host.clone() } else { String::new() };
        let mut peer = Box::new(HttpPeer::new(format!("{host}:{port}"), use_tls, sni));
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
        upstream_request.insert_header(
            "X-Forwarded-Proto",
            if self.tls { "https" } else { "http" },
        )?;
        upstream_request.insert_header("X-Forwarded-Host", request_host(session))?;
        if let Some(ip) = client_ip(session) {
            upstream_request.insert_header("X-Forwarded-For", ip.to_string())?;
        }
        if ctx.strip_auth {
            let _ = upstream_request.remove_header("authorization");
        }
        Ok(())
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
}

/// Dynamic per-SNI certificate store: resolves the certificate id for the
/// SNI host from the live snapshot, loads /data/certs/<id>.crt|.key, and
/// caches the parsed chain. Follows the proven BoringSSL callback pattern:
/// the servername is copied into an owned String before the SslRef is
/// mutated, and chain certificates go through add_chain_cert.
pub struct DynamicCertStore {
    pub snapshot: SharedSnapshot,
    pub data_dir: PathBuf,
    cache: Mutex<HashMap<i64, (Vec<X509>, PKey<Private>)>>,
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
        if let Some(hit) = self.cache.lock().unwrap().get(&id) {
            // Clone of X509/PKey is refcounted in the boring backend.
            return Some((hit.0.clone(), hit.1.clone()));
        }
        let crt = std::fs::read(self.data_dir.join(format!("certs/{id}.crt"))).ok()?;
        let key = std::fs::read(self.data_dir.join(format!("certs/{id}.key"))).ok()?;
        let chain = X509::stack_from_pem(&crt).ok()?;
        if chain.is_empty() {
            return None;
        }
        let pkey = PKey::private_key_from_pem(&key).ok()?;
        self.cache
            .lock()
            .unwrap()
            .insert(id, (chain.clone(), pkey.clone()));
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
    fn exploit_detection() {
        assert!(is_exploit_uri("/../etc/passwd"));
        assert!(is_exploit_uri("/%2e%2e/etc/passwd"));
        assert!(is_exploit_uri("/.env"));
        assert!(is_exploit_uri("/search?q=1 union select * from users"));
        assert!(!is_exploit_uri("/normal/path?x=1"));
        assert!(!is_exploit_uri("/script.js"));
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
