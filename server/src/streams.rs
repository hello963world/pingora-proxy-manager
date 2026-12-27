//! L4 stream listeners — the data-plane half of the panel's Streams CRUD.
//!
//! Copyright (c) 2026 Pingora Proxy Manager.
//!
//! # Why not a Pingora listening `Service` per stream (kickoff risk R1)
//!
//! Pingora 0.9 listeners are boot-time: a `pingora::services::listening::
//! Service` can only be handed to `pingora::server::Server` before
//! `run_forever()`, and the listener builder it wraps
//! (`pingora::listeners::Listeners::build`) is `pub(crate)` — there is no
//! supported way to add or remove a Pingora service at runtime. Panel
//! streams, however, are created, edited and deleted at runtime.
//!
//! Closest workable pattern, mirroring the control plane in `main.rs`: a
//! supervisor on its own tokio runtime thread owns one `TcpListener` task
//! per active stream and reconciles the running set against the desired
//! set every 5 seconds — the same cadence as the snapshot poller. New
//! streams are spawned, removed ones are stopped gracefully (accept loop
//! ends at once, in-flight connections get a short grace window to drain,
//! then are closed), and changed ones are restarted.
//!
//! # Desired-set source (deviation from "read the snapshot")
//!
//! `snapshot.json` cannot carry the desired set: the `Snapshot` document
//! has no streams field (`Store::build_snapshot` omits them). Adding one
//! was outside this track's edit scope, so the manager polls the `Store`
//! directly — the same database the API writes on every stream mutation
//! and the same source the snapshot is built from — on the same 5-second
//! cadence. Functionally equivalent; when `Snapshot` grows a streams
//! field this is the only function that needs to change.
//!
//! UDP streams (phase 3) run on a tokio `UdpSocket` per stream with
//! a per-client session map: each client address gets its own
//! connected upstream socket, so replies can never cross clients.
//! Sessions expire after an idle timeout and are capped per stream
//! and globally, exactly like TCP connections. TCP and UDP may
//! claim the same incoming port (different protocols); two streams
//! of the same protocol on one port conflict, lowest id wins.
//!
//! # Explicit non-support (never silent)
//!
//! - TLS-terminated streams (`ssl_enabled = true`) terminate with
//!   the selected certificate (rustls); upstream TLS origination,
//!   PROXY protocol in/out, reuseport/fastopen/DSCP are per-stream.
//!
//! Connection logs carry peer, target, byte counts and duration only —
//! never payload bytes.

use crate::model::Stream;
use crate::store::{Kind, Store};
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{watch, Notify};

/// How often the running listener set is reconciled with the store.
/// Matches the snapshot poll interval in `main.rs`.
pub const RECONCILE_INTERVAL: Duration = Duration::from_secs(5);
/// Upstream connect timeout per connection.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// A direction with no bytes for this long is torn down.
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
/// On stop, in-flight connections get this long to finish on their own.
const STOP_GRACE: Duration = Duration::from_secs(5);
const PUMP_BUF: usize = 16 * 1024;
/// Connection caps: per stream and across all streams. Excess
/// connections are accepted-then-closed immediately, never queued
/// unboundedly behind a slow upstream.
pub const MAX_CONNECTIONS_PER_STREAM: usize = 256;
pub const MAX_CONNECTIONS_GLOBAL: usize = 1024;
static GLOBAL_CONNECTIONS: AtomicUsize = AtomicUsize::new(0);
/// A write that cannot complete in this long (peer not reading)
/// tears the connection down instead of pinning buffers forever.
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
/// UDP session idle expiry: a client silent this long loses its
/// upstream socket (the next datagram opens a fresh session).
pub const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
/// Largest UDP datagram payload handled (full IPv4 UDP maximum).
const UDP_BUF: usize = 65_535;

/// The parts of a stream that decide its listener. Two specs that differ
/// in any field cannot share a running listener — the stream restarts.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StreamSpec {
    pub incoming_port: u16,
    /// "tcp" | "udp" (normalized lowercase).
    pub protocol: String,
    pub forward_host: String,
    pub forward_port: u16,
    pub certificate_id: Option<i64>,
    pub ssl_enabled: bool,
    pub upstream_tls_enabled: bool,
    pub upstream_sni: String,
    pub proxy_protocol_inbound_enabled: bool,
    pub proxy_protocol_outbound_enabled: bool,
    pub reuseport_enabled: bool,
    pub tcp_fastopen_enabled: bool,
    pub dscp: u32,
}

impl From<&Stream> for StreamSpec {
    fn from(s: &Stream) -> Self {
        StreamSpec {
            incoming_port: s.incoming_port,
            protocol: s.protocol.trim().to_ascii_lowercase(),
            forward_host: s.forward_host.clone(),
            forward_port: s.forward_port,
            certificate_id: s.certificate_id,
            ssl_enabled: s.ssl_enabled,
            upstream_tls_enabled: s.upstream_tls_enabled,
            upstream_sni: s.upstream_sni.clone(),
            proxy_protocol_inbound_enabled: s.proxy_protocol_inbound_enabled,
            proxy_protocol_outbound_enabled: s.proxy_protocol_outbound_enabled,
            reuseport_enabled: s.reuseport_enabled,
            tcp_fastopen_enabled: s.tcp_fastopen_enabled,
            dscp: s.dscp,
        }
    }
}
static DATA_DIR: RwLock<Option<std::path::PathBuf>> = RwLock::new(None);
fn data_dir() -> std::path::PathBuf { DATA_DIR.read().unwrap().clone().unwrap_or_else(|| "/data".into()) }
fn pem_blocks(pem: &[u8], label: &str) -> Vec<Vec<u8>> {
    use base64::Engine;
    let text=String::from_utf8_lossy(pem);
    let mut out=Vec::new(); let mut cur: Option<String>=None;
    for line in text.lines() {
        let line=line.trim();
        if line==format!("-----BEGIN {label}-----") { cur=Some(String::new()); }
        else if line==format!("-----END {label}-----") {
            if let Some(b64)=cur.take() { if let Ok(der)=base64::engine::general_purpose::STANDARD.decode(b64) { out.push(der); } }
        } else if let Some(b64)=cur.as_mut() { b64.push_str(line); }
    }
    out
}
fn tls_acceptor(cert_id: i64) -> Option<tokio_rustls::TlsAcceptor> {
    let dir=data_dir();
    let crt=std::fs::read(dir.join(format!("certs/{cert_id}.crt"))).ok()?;
    let key=std::fs::read(dir.join(format!("certs/{cert_id}.key"))).ok()?;
    let certs: Vec<rustls::pki_types::CertificateDer<'static>>=pem_blocks(&crt,"CERTIFICATE").into_iter().map(rustls::pki_types::CertificateDer::from).collect();
    if certs.is_empty() { return None; }
    let key_der=["PRIVATE KEY","RSA PRIVATE KEY","EC PRIVATE KEY"].iter().find_map(|label| pem_blocks(&key,label).into_iter().next())?;
    let private=rustls::pki_types::PrivateKeyDer::try_from(key_der).ok()?;
    let config=rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider())).with_safe_default_protocol_versions().ok()?.with_no_client_auth().with_single_cert(certs,private).ok()?;
    Some(tokio_rustls::TlsAcceptor::from(Arc::new(config)))
}
fn tls_connector() -> tokio_rustls::TlsConnector {
    let mut roots=rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config=rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider())).with_safe_default_protocol_versions().expect("tls versions").with_root_certificates(roots).with_no_client_auth();
    tokio_rustls::TlsConnector::from(Arc::new(config))
}


/// Result of planning: which enabled streams may run, and why the rest
/// may not. Pure — unit-tested without sockets.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Plan {
    pub runnable: BTreeMap<i64, StreamSpec>,
    /// stream id -> human-readable reason it is not running.
    pub blocked: BTreeMap<i64, String>,
}

/// Build the plan from raw stream docs. Disabled streams are ignored.
/// Among runnable streams claiming the same incoming port, the lowest
/// stream id wins; the losers are blocked with an explicit reason.
pub fn plan(streams: &[Stream]) -> Plan {
    let mut out = Plan::default();
    let mut enabled: Vec<&Stream> = streams.iter().filter(|s| s.enabled).collect();
    enabled.sort_by_key(|s| s.id);
    // TCP and UDP are separate port spaces: the same incoming port
    // may be claimed once per protocol.
    let mut port_owner: BTreeMap<(String, u16), i64> = BTreeMap::new();
    for s in enabled {
        let spec = StreamSpec::from(s);
        if !["tcp", "udp"].contains(&spec.protocol.as_str()) {
            out.blocked.insert(
                s.id,
                format!("protocol '{}' is not supported (tcp or udp)", s.protocol),
            );
            continue;
        }
        if s.ssl_enabled && s.certificate_id.is_none() {
            out.blocked.insert(s.id, "TLS-terminated stream requires a certificate".to_string());
            continue;
        }
        let key = (spec.protocol.clone(), s.incoming_port);
        if let Some(owner) = port_owner.get(&key) {
            out.blocked.insert(
                s.id,
                format!(
                    "incoming_port {}/{} is already claimed by stream {owner}",
                    s.incoming_port, spec.protocol
                ),
            );
            continue;
        }
        port_owner.insert(key, s.id);
        out.runnable.insert(s.id, spec);
    }
    out
}

/// Difference between the running listener set and the wanted one.
/// Pure — unit-tested without sockets.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Diff {
    pub start: Vec<(i64, StreamSpec)>,
    pub stop: Vec<i64>,
    pub restart: Vec<(i64, StreamSpec)>,
}

pub fn diff(running: &BTreeMap<i64, StreamSpec>, want: &BTreeMap<i64, StreamSpec>) -> Diff {
    let mut d = Diff::default();
    for (id, spec) in want {
        match running.get(id) {
            None => d.start.push((*id, spec.clone())),
            Some(cur) if cur != spec => d.restart.push((*id, spec.clone())),
            _ => {}
        }
    }
    for id in running.keys() {
        if !want.contains_key(id) {
            d.stop.push(*id);
        }
    }
    d
}

/// Lifecycle status of one stream id, as last computed by the manager.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListenerStatus {
    Running,
    /// Not running, by design (TLS, port conflict) — reason attached.
    Blocked(String),
    /// Wanted to run but could not (bind failure, task exit) — reason.
    Failed(String),
}

/// Counts live connections of one listener so a stop can wait for them
/// to drain (bounded by `STOP_GRACE`).
struct ConnTracker {
    count: AtomicUsize,
    drained: Notify,
    /// Live connection task handles, so stop can actually close
    /// in-flight connections (aborting the listener task alone
    /// leaves spawned connection tasks running).
    handles: std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

struct ConnGuard(Arc<ConnTracker>);

impl ConnTracker {
    fn new() -> Arc<Self> {
        Arc::new(ConnTracker {
            count: AtomicUsize::new(0),
            drained: Notify::new(),
            handles: std::sync::Mutex::new(Vec::new()),
        })
    }
    /// Acquire a connection slot under the per-stream and global
    /// caps; None = over cap, caller closes the socket at once.
    fn try_track(self: &Arc<Self>) -> Option<ConnGuard> {
        self.try_track_capped(MAX_CONNECTIONS_PER_STREAM, MAX_CONNECTIONS_GLOBAL)
    }
    fn try_track_capped(
        self: &Arc<Self>,
        per_stream_cap: usize,
        global_cap: usize,
    ) -> Option<ConnGuard> {
        loop {
            let cur = self.count.load(Ordering::SeqCst);
            if cur >= per_stream_cap {
                return None;
            }
            if self
                .count
                .compare_exchange(cur, cur + 1, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                break;
            }
        }
        loop {
            let cur = GLOBAL_CONNECTIONS.load(Ordering::SeqCst);
            if cur >= global_cap {
                self.count.fetch_sub(1, Ordering::SeqCst);
                return None;
            }
            if GLOBAL_CONNECTIONS
                .compare_exchange(cur, cur + 1, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                break;
            }
        }
        Some(ConnGuard(self.clone()))
    }
    fn register(&self, handle: tokio::task::JoinHandle<()>) {
        let mut handles = self.handles.lock().unwrap();
        handles.retain(|h| !h.is_finished());
        handles.push(handle);
    }
    /// Abort every live connection task; dropping their sockets
    /// closes both directions.
    fn abort_all(&self) {
        let handles: Vec<_> = std::mem::take(&mut *self.handles.lock().unwrap());
        for handle in handles {
            handle.abort();
        }
    }
    fn live(&self) -> usize {
        self.count.load(Ordering::SeqCst)
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        GLOBAL_CONNECTIONS.fetch_sub(1, Ordering::SeqCst);
        if self.0.count.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.0.drained.notify_waiters();
        }
    }
}

struct RunningListener {
    spec: StreamSpec,
    shutdown: watch::Sender<bool>,
    handle: tokio::task::JoinHandle<()>,
}

/// One direction of the splice. Returns the number of bytes moved.
/// Ends on EOF, on error, or after `IDLE_TIMEOUT` without a single byte;
/// the peer's write half is shut down so the reverse direction can drain
/// and finish instead of hanging.
async fn pump<R, W>(read: &mut R, write: &mut W) -> u64
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; PUMP_BUF];
    let mut total: u64 = 0;
    loop {
        match tokio::time::timeout(IDLE_TIMEOUT, read.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                total += n as u64;
                match tokio::time::timeout(WRITE_TIMEOUT, write.write_all(&buf[..n])).await {
                    Ok(Ok(())) => {}
                    _ => break, // write error or write timeout
                }
            }
            Ok(Err(_)) => break,
            Err(_) => break, // idle timeout
        }
    }
    let _ = tokio::time::timeout(WRITE_TIMEOUT, write.shutdown()).await;
    total
}

/// S3 connect-time SSRF decision for streams, mirroring the HTTP
/// data plane (proxy.rs pinned_ip): every resolved address is
/// checked with the shared predicate; a mixed public+blocked
/// answer is refused whole. Returns the exact IP to connect to.
/// Streams have no panel-loopback exemption — that exists only for
/// the panel-managed proxy host.
fn pinned_stream_ip(ips: &[IpAddr], allow_private: bool) -> Option<IpAddr> {
    let first = ips.first().copied()?;
    if !allow_private && ips.iter().any(|ip| crate::validate::ip_is_blocked(*ip)) {
        return None;
    }
    Some(first)
}


fn set_dscp(stream: &TcpStream, dscp: u8) {
    use std::os::fd::AsRawFd;
    let tos = (dscp as libc::c_int) << 2;
    unsafe {
        libc::setsockopt(stream.as_raw_fd(), libc::IPPROTO_IP, libc::IP_TOS, &tos as *const libc::c_int as *const libc::c_void, std::mem::size_of::<libc::c_int>() as libc::socklen_t);
    }
}
enum SpliceStream {
    Plain(TcpStream),
    ServerTls(tokio_rustls::server::TlsStream<TcpStream>),
    ClientTls(tokio_rustls::client::TlsStream<TcpStream>),
}
impl AsyncRead for SpliceStream {
    fn poll_read(self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &mut tokio::io::ReadBuf<'_>) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            SpliceStream::Plain(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            SpliceStream::ServerTls(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            SpliceStream::ClientTls(s) => std::pin::Pin::new(s).poll_read(cx, buf),
        }
    }
}
impl AsyncWrite for SpliceStream {
    fn poll_write(self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            SpliceStream::Plain(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            SpliceStream::ServerTls(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            SpliceStream::ClientTls(s) => std::pin::Pin::new(s).poll_write(cx, buf),
        }
    }
    fn poll_flush(self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            SpliceStream::Plain(s) => std::pin::Pin::new(s).poll_flush(cx),
            SpliceStream::ServerTls(s) => std::pin::Pin::new(s).poll_flush(cx),
            SpliceStream::ClientTls(s) => std::pin::Pin::new(s).poll_flush(cx),
        }
    }
    fn poll_shutdown(self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            SpliceStream::Plain(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            SpliceStream::ServerTls(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            SpliceStream::ClientTls(s) => std::pin::Pin::new(s).poll_shutdown(cx),
        }
    }
}
async fn splice(id: i64, spec: &StreamSpec, client: TcpStream, upstream: TcpStream, prefix: Vec<u8>) -> (u64, u64) {
    let mut client_stream = if spec.ssl_enabled {
        let Some(acceptor) = spec.certificate_id.and_then(tls_acceptor) else {
            log::warn!("stream {id}: TLS certificate failed to load");
            return (0, 0);
        };
        match tokio::time::timeout(Duration::from_secs(10), acceptor.accept(client)).await {
            Ok(Ok(s)) => SpliceStream::ServerTls(s),
            _ => return (0, 0),
        }
    } else {
        SpliceStream::Plain(client)
    };
    let mut upstream_stream = if spec.upstream_tls_enabled {
        let sni = if spec.upstream_sni.trim().is_empty() { spec.forward_host.clone() } else { spec.upstream_sni.trim().to_string() };
        let Ok(server_name) = rustls::pki_types::ServerName::try_from(sni) else { return (0, 0) };
        match tokio::time::timeout(Duration::from_secs(10), tls_connector().connect(server_name, upstream)).await {
            Ok(Ok(s)) => SpliceStream::ClientTls(s),
            _ => return (0, 0),
        }
    } else {
        SpliceStream::Plain(upstream)
    };
    if !prefix.is_empty() && upstream_stream.write_all(&prefix).await.is_err() {
        return (0, 0);
    }
    let (mut cr, mut cw) = tokio::io::split(client_stream);
    let (mut ur, mut uw) = tokio::io::split(upstream_stream);
    tokio::join!(pump(&mut cr, &mut uw), pump(&mut ur, &mut cw))
}

async fn handle_conn(
    id: i64,
    spec: StreamSpec,
    mut client: TcpStream,
    peer: SocketAddr,
    _guard: ConnGuard,
    allow_private: Arc<AtomicBool>,
) {
    let started = Instant::now();
    let target = format!("{}:{}", spec.forward_host, spec.forward_port);
    // Resolve ONCE, check the resolved addresses, connect to that
    // exact IP — never hand the hostname to TcpStream::connect,
    // which would resolve again unchecked (DNS-rebinding splice
    // into loopback/private/metadata, audit S3). The setting is
    // read per connection from the shared flag the reconcile loop
    // refreshes from the store, exactly as proxy.rs reads it from
    // the snapshot per request.
    let ips: Vec<IpAddr> = if let Ok(ip) = spec.forward_host.parse::<IpAddr>() {
        vec![ip]
    } else {
        match tokio::time::timeout(
            CONNECT_TIMEOUT,
            tokio::net::lookup_host((spec.forward_host.as_str(), spec.forward_port)),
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
                ips
            }
            Ok(Err(e)) => {
                log::warn!("stream {id}: resolve {target} for {peer} failed: {e}");
                return;
            }
            Err(_) => {
                log::warn!("stream {id}: resolve {target} for {peer} timed out");
                return;
            }
        }
    };
    let Some(ip) = pinned_stream_ip(&ips, allow_private.load(Ordering::Relaxed)) else {
        log::warn!(
            "stream {id}: refusing connection for {peer}: {target} resolves to a \
             loopback/private/link-local address (allow_private_upstreams is off)"
        );
        return;
    };
    let mut upstream = match tokio::time::timeout(
        CONNECT_TIMEOUT,
        TcpStream::connect(SocketAddr::new(ip, spec.forward_port)),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            log::warn!("stream {id}: connect to {target} ({ip}) for {peer} failed: {e}");
            return;
        }
        Err(_) => {
            log::warn!("stream {id}: connect to {target} ({ip}) for {peer} timed out");
            return;
        }
    };
    // PROXY protocol inbound: consume header, asserted source is
    // used for the outbound header/log; leftover bytes are replayed.
    let mut asserted_peer = peer;
    let mut prefix: Vec<u8> = Vec::new();
    if spec.proxy_protocol_inbound_enabled {
        let mut buf = vec![0u8; 512];
        match tokio::time::timeout(Duration::from_secs(5), client.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => {
                buf.truncate(n);
                let parsed = if buf.starts_with(crate::advanced::PROXY_V2_SIGNATURE) {
                    crate::advanced::parse_proxy_v2(&buf)
                } else {
                    let text = String::from_utf8_lossy(&buf);
                    text.find("\r\n").and_then(|end| crate::advanced::parse_proxy_v1(&text[..end]).map(|info| (info, end + 2)))
                };
                match parsed {
                    Some((info, consumed)) => {
                        if let Some(src) = info.source { asserted_peer = src; }
                        prefix = buf[consumed..].to_vec();
                    }
                    None => { log::warn!("stream {id}: invalid PROXY header from {peer}"); return; }
                }
            }
            _ => return,
        }
    }
    if spec.dscp > 0 {
        set_dscp(&upstream, spec.dscp.min(63) as u8);
        set_dscp(&client, spec.dscp.min(63) as u8);
    }
    if spec.proxy_protocol_outbound_enabled {
        let dest = SocketAddr::new(ip, spec.forward_port);
        let header = crate::advanced::build_proxy_v2(asserted_peer, dest);
        if upstream.write_all(&header).await.is_err() { return; }
    }
    // Optional TLS termination (client side) and/or TLS origination
    // (upstream side); both splice through the same pump.
    let (up, down) = splice(id, &spec, client, upstream, prefix).await;
    log::info!(
        "stream {id}: {peer} -> {target} closed after {:?}: {up} bytes up, {down} bytes down",
        started.elapsed()
    );
}

async fn listener_main(
    id: i64,
    spec: StreamSpec,
    listener: TcpListener,
    mut shutdown: watch::Receiver<bool>,
    tracker: Arc<ConnTracker>,
    allow_private: Arc<AtomicBool>,
) {
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                match accepted {
                    Ok((client, peer)) => {
                        let Some(guard) = tracker.try_track() else {
                            log::warn!(
                                "stream {id}: connection cap reached, refusing {peer}"
                            );
                            drop(client);
                            continue;
                        };
                        let spec = spec.clone();
                        let allow_private = allow_private.clone();
                        let handle = tokio::spawn(handle_conn(
                            id,
                            spec,
                            client,
                            peer,
                            guard,
                            allow_private,
                        ));
                        tracker.register(handle);
                    }
                    Err(e) => {
                        log::warn!("stream {id}: accept on :{} failed: {e}", spec.incoming_port);
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
            _ = shutdown.changed() => break,
        }
    }
    // Graceful stop: the socket is dropped with `listener`, in-flight
    // connections get STOP_GRACE to finish before this task ends (the
    // manager aborts whatever is left after that).
    drop(listener);
    let deadline = Instant::now() + STOP_GRACE;
    while tracker.live() > 0 && Instant::now() < deadline {
        let _ = tokio::time::timeout(Duration::from_millis(100), tracker.drained.notified()).await;
    }
    if tracker.live() > 0 {
        log::warn!(
            "stream {id}: stop grace expired with {} connection(s) still open; closing them",
            tracker.live()
        );
        // Actually close in-flight connections: aborting only this
        // listener task would leave spawned connection tasks (and
        // their sockets) alive indefinitely.
        tracker.abort_all();
        let deadline = Instant::now() + Duration::from_secs(2);
        while tracker.live() > 0 && Instant::now() < deadline {
            let _ =
                tokio::time::timeout(Duration::from_millis(50), tracker.drained.notified())
                    .await;
        }
    }
    log::info!("stream {id}: listener on :{} stopped", spec.incoming_port);
}


// ---------- UDP streams (phase 3) ----------

/// One UDP client session: a dedicated connected upstream socket.
/// Replies received on it can only belong to this client, so two
/// clients can never receive each other's datagrams.
struct UdpSession {
    upstream: Arc<UdpSocket>,
    last_seen: Arc<std::sync::Mutex<Instant>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

type UdpSessions = Arc<std::sync::Mutex<HashMap<SocketAddr, Arc<UdpSession>>>>;

/// Drop sessions idle longer than `timeout`; returns how many were
/// pruned. Pure over the map + clock so expiry is unit-testable.
fn prune_expired_udp_sessions(
    sessions: &mut HashMap<SocketAddr, Arc<UdpSession>>,
    now: Instant,
    timeout: Duration,
) -> usize {
    let before = sessions.len();
    sessions.retain(|_, sess| {
        let fresh = now.duration_since(*sess.last_seen.lock().unwrap()) < timeout;
        if !fresh {
            for task in &sess.tasks {
                task.abort();
            }
        }
        fresh
    });
    before - sessions.len()
}

/// Resolve + SSRF-pin the UDP upstream exactly like TCP streams:
/// resolve once, check every address, connect to the pinned IP.
async fn resolve_pinned_upstream(
    id: i64,
    spec: &StreamSpec,
    allow_private: &AtomicBool,
) -> Option<SocketAddr> {
    let ips: Vec<IpAddr> = if let Ok(ip) = spec.forward_host.parse::<IpAddr>() {
        vec![ip]
    } else {
        match tokio::time::timeout(
            CONNECT_TIMEOUT,
            tokio::net::lookup_host((spec.forward_host.as_str(), spec.forward_port)),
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
                ips
            }
            _ => {
                log::warn!(
                    "stream {id}: UDP resolve {}:{} failed",
                    spec.forward_host,
                    spec.forward_port
                );
                return None;
            }
        }
    };
    match pinned_stream_ip(&ips, allow_private.load(Ordering::Relaxed)) {
        Some(ip) => Some(SocketAddr::new(ip, spec.forward_port)),
        None => {
            log::warn!(
                "stream {id}: refusing UDP session: {}:{} resolves to a                  loopback/private/link-local address (allow_private_upstreams is off)",
                spec.forward_host,
                spec.forward_port
            );
            None
        }
    }
}

/// Client-facing socket for one session, bound to the listen
/// address (specific interface IP + incoming port, SO_REUSEADDR)
/// and connected to the client. Replies then leave from the exact
/// address the client sent to, and the client's later datagrams
/// are delivered here directly (kernel picks the connected,
/// most-specific socket) instead of the wildcard listener. This
/// also keeps working where unconnected `send_to` is restricted.
/// None = caller falls back to `send_to` on the listen socket.
async fn udp_client_socket(client: SocketAddr, incoming_port: u16) -> Option<Arc<UdpSocket>> {
    // Local interface IP the kernel would use toward this client.
    let probe = UdpSocket::bind(if client.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    })
    .await
    .ok()?;
    probe.connect(client).await.ok()?;
    let local_ip = probe.local_addr().ok()?.ip();
    drop(probe);
    let raw = bind_reuse_udp(local_ip, incoming_port)?;
    raw.set_nonblocking(true).ok()?;
    let sock = UdpSocket::from_std(raw).ok()?;
    sock.connect(client).await.ok()?;
    Some(Arc::new(sock))
}

/// std UDP socket bound with SO_REUSEADDR (set before bind).
fn bind_reuse_udp(ip: IpAddr, port: u16) -> Option<std::net::UdpSocket> {
    use std::os::fd::FromRawFd;
    let domain = if ip.is_ipv6() {
        libc::AF_INET6
    } else {
        libc::AF_INET
    };
    let fd = unsafe { libc::socket(domain, libc::SOCK_DGRAM, 0) };
    if fd < 0 {
        return None;
    }
    let sock = unsafe { std::net::UdpSocket::from_raw_fd(fd) };
    let on: libc::c_int = 1;
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            &on as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
    let addr = SocketAddr::new(ip, port);
    let (storage, len) = sockaddr_storage(&addr);
    let rc = unsafe {
        libc::bind(
            fd,
            &storage as *const libc::sockaddr_storage as *const libc::sockaddr,
            len,
        )
    };
    if rc != 0 {
        return None;
    }
    Some(sock)
}

fn sockaddr_storage(addr: &SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    match addr {
        SocketAddr::V4(v4) => {
            let sin = unsafe { &mut *(&mut storage as *mut _ as *mut libc::sockaddr_in) };
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_port = v4.port().to_be();
            sin.sin_addr.s_addr = u32::from_ne_bytes(v4.ip().octets());
            (storage, std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t)
        }
        SocketAddr::V6(v6) => {
            let sin6 = unsafe { &mut *(&mut storage as *mut _ as *mut libc::sockaddr_in6) };
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_port = v6.port().to_be();
            sin6.sin6_addr.s6_addr = v6.ip().octets();
            sin6.sin6_scope_id = v6.scope_id();
            (storage, std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t)
        }
    }
}

/// Create the session for a new client (spawned so DNS resolution
/// never head-of-line blocks other clients), flush the datagrams
/// queued while it was pending, and start its reply pump.
#[allow(clippy::too_many_arguments)]
async fn open_udp_session(
    id: i64,
    spec: StreamSpec,
    client: SocketAddr,
    queued: Vec<Vec<u8>>,
    listen_sock: Arc<UdpSocket>,
    sessions: UdpSessions,
    pending: Arc<std::sync::Mutex<HashMap<SocketAddr, Vec<Vec<u8>>>>>,
    tracker: Arc<ConnTracker>,
    allow_private: Arc<AtomicBool>,
) {
    let finish = |pending: &Arc<std::sync::Mutex<HashMap<SocketAddr, Vec<Vec<u8>>>>>| {
        pending.lock().unwrap().remove(&client);
    };
    let Some(target) = resolve_pinned_upstream(id, &spec, &allow_private).await else {
        finish(&pending);
        return;
    };
    // Bind the family matching the pinned upstream.
    let bind: SocketAddr = if target.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let upstream = match UdpSocket::bind(bind).await {
        Ok(sock) => Arc::new(sock),
        Err(e) => {
            log::warn!("stream {id}: UDP upstream bind failed: {e}");
            finish(&pending);
            return;
        }
    };
    if let Err(e) = upstream.connect(target).await {
        log::warn!("stream {id}: UDP connect to {target} failed: {e}");
        finish(&pending);
        return;
    }
    let Some(guard) = tracker.try_track() else {
        log::warn!("stream {id}: UDP session cap reached, refusing {client}");
        finish(&pending);
        return;
    };
    let last_seen = Arc::new(std::sync::Mutex::new(Instant::now()));
    // Client-facing connected socket (see udp_client_socket);
    // falls back to send_to on the listen socket when unavailable.
    let client_sock = udp_client_socket(client, spec.incoming_port).await;
    // Reply pump: upstream -> this client only. Holds the cap guard
    // for the session's whole life.
    let reply_sock = upstream.clone();
    let reply_listen = listen_sock.clone();
    let reply_client = client_sock.clone();
    let reply_task = tokio::spawn(async move {
        let _guard = guard;
        let mut buf = vec![0u8; UDP_BUF];
        loop {
            match reply_sock.recv(&mut buf).await {
                Ok(n) => {
                    let sent = match &reply_client {
                        Some(sock) => sock.send(&buf[..n]).await,
                        None => reply_listen.send_to(&buf[..n], client).await,
                    };
                    if sent.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });
    let mut tasks = vec![reply_task];
    // Client pump: datagrams the kernel delivers to the connected
    // client socket (instead of the wildcard listener) go upstream.
    if let Some(sock) = client_sock {
        let upstream_fwd = upstream.clone();
        let seen = last_seen.clone();
        tasks.push(tokio::spawn(async move {
            let mut buf = vec![0u8; UDP_BUF];
            loop {
                match sock.recv(&mut buf).await {
                    Ok(n) => {
                        *seen.lock().unwrap() = Instant::now();
                        if upstream_fwd.send(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        }));
    }
    let session = Arc::new(UdpSession {
        upstream: upstream.clone(),
        last_seen,
        tasks,
    });
    // Datagrams that arrived while resolving, plus the first one.
    let mut all = queued;
    if let Some(mut extra) = pending.lock().unwrap().remove(&client) {
        all.append(&mut extra);
    }
    for dgram in &all {
        let _ = upstream.send(dgram).await;
    }
    sessions.lock().unwrap().insert(client, session);
    log::info!("stream {id}: UDP session {client} -> {target}");
}

async fn udp_listener_main(
    id: i64,
    spec: StreamSpec,
    sock: Arc<UdpSocket>,
    mut shutdown: watch::Receiver<bool>,
    tracker: Arc<ConnTracker>,
    allow_private: Arc<AtomicBool>,
) {
    let sessions: UdpSessions = Arc::new(std::sync::Mutex::new(HashMap::new()));
    let pending: Arc<std::sync::Mutex<HashMap<SocketAddr, Vec<Vec<u8>>>>> =
        Arc::new(std::sync::Mutex::new(HashMap::new()));
    let mut buf = vec![0u8; UDP_BUF];
    let mut reaper = tokio::time::interval(Duration::from_secs(10));
    loop {
        tokio::select! {
            recv = sock.recv_from(&mut buf) => {
                let (n, client) = match recv {
                    Ok(v) => v,
                    Err(e) => {
                        log::warn!("stream {id}: UDP recv on :{} failed: {e}", spec.incoming_port);
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                let existing = sessions.lock().unwrap().get(&client).cloned();
                if let Some(sess) = existing {
                    *sess.last_seen.lock().unwrap() = Instant::now();
                    let _ = sess.upstream.send(&buf[..n]).await;
                    continue;
                }
                // New client: queue while its session resolves.
                let mut pend = pending.lock().unwrap();
                if let Some(queue) = pend.get_mut(&client) {
                    if queue.len() < 16 {
                        queue.push(buf[..n].to_vec());
                    }
                    continue;
                }
                pend.insert(client, Vec::new());
                drop(pend);
                tokio::spawn(open_udp_session(
                    id,
                    spec.clone(),
                    client,
                    vec![buf[..n].to_vec()],
                    sock.clone(),
                    sessions.clone(),
                    pending.clone(),
                    tracker.clone(),
                    allow_private.clone(),
                ));
            }
            _ = reaper.tick() => {
                let pruned = prune_expired_udp_sessions(
                    &mut sessions.lock().unwrap(),
                    Instant::now(),
                    UDP_IDLE_TIMEOUT,
                );
                if pruned > 0 {
                    log::info!("stream {id}: pruned {pruned} idle UDP session(s)");
                }
            }
            _ = shutdown.changed() => break,
        }
    }
    // Stop: abort every reply pump and drop the sockets.
    let drained: Vec<Arc<UdpSession>> = sessions
        .lock()
        .unwrap()
        .drain()
        .map(|(_, sess)| sess)
        .collect();
    for sess in drained {
        for task in &sess.tasks {
            task.abort();
        }
    }
    log::info!("stream {id}: UDP listener on :{} stopped", spec.incoming_port);
}

/// Bind and spawn one listener. Bind failure is returned synchronously so
/// the manager can record an accurate status immediately.

fn bind_tcp_listener(port: u16, reuseport: bool, fastopen: bool, dscp: u32) -> std::io::Result<TcpListener> {
    use std::os::fd::FromRawFd;
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
    if fd < 0 { return Err(std::io::Error::last_os_error()); }
    let on: libc::c_int = 1;
    unsafe {
        libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, &on as *const libc::c_int as *const libc::c_void, std::mem::size_of::<libc::c_int>() as libc::socklen_t);
        if reuseport {
            libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_REUSEPORT, &on as *const libc::c_int as *const libc::c_void, std::mem::size_of::<libc::c_int>() as libc::socklen_t);
        }
        if fastopen {
            let q: libc::c_int = 128;
            libc::setsockopt(fd, libc::IPPROTO_TCP, libc::TCP_FASTOPEN, &q as *const libc::c_int as *const libc::c_void, std::mem::size_of::<libc::c_int>() as libc::socklen_t);
        }
        if dscp > 0 {
            let tos = ((dscp.min(63) as libc::c_int) << 2);
            libc::setsockopt(fd, libc::IPPROTO_IP, libc::IP_TOS, &tos as *const libc::c_int as *const libc::c_void, std::mem::size_of::<libc::c_int>() as libc::socklen_t);
        }
    }
    let addr = SocketAddr::from(([0,0,0,0], port));
    let (storage, len) = sockaddr_storage(&addr);
    let rc = unsafe { libc::bind(fd, &storage as *const libc::sockaddr_storage as *const libc::sockaddr, len) };
    if rc != 0 { let e=std::io::Error::last_os_error(); unsafe { libc::close(fd) }; return Err(e); }
    let rc = unsafe { libc::listen(fd, 1024) };
    if rc != 0 { let e=std::io::Error::last_os_error(); unsafe { libc::close(fd) }; return Err(e); }
    let std_listener = unsafe { std::net::TcpListener::from_raw_fd(fd) };
    std_listener.set_nonblocking(true)?;
    TcpListener::from_std(std_listener)
}

async fn start_listener(
    id: i64,
    spec: StreamSpec,
    allow_private: Arc<AtomicBool>,
) -> Result<RunningListener, String> {
    let addr = format!("0.0.0.0:{}", spec.incoming_port);
    let (shutdown, rx) = watch::channel(false);
    let tracker = ConnTracker::new();
    if spec.protocol == "udp" {
        // SO_REUSEADDR so per-session client sockets can bind the
        // specific interface address on the same port.
        let raw = bind_reuse_udp(IpAddr::from([0, 0, 0, 0]), spec.incoming_port)
            .ok_or_else(|| format!("bind {addr}/udp: {}", std::io::Error::last_os_error()))?;
        raw.set_nonblocking(true)
            .map_err(|e| format!("bind {addr}/udp: {e}"))?;
        let sock = UdpSocket::from_std(raw).map_err(|e| format!("bind {addr}/udp: {e}"))?;
        log::info!(
            "stream {id}: listening on :{}/udp -> {}:{}",
            spec.incoming_port,
            spec.forward_host,
            spec.forward_port
        );
        let handle = tokio::spawn(udp_listener_main(
            id,
            spec.clone(),
            Arc::new(sock),
            rx,
            tracker,
            allow_private,
        ));
        return Ok(RunningListener {
            spec,
            shutdown,
            handle,
        });
    }
    let listener = bind_tcp_listener(spec.incoming_port, spec.reuseport_enabled, spec.tcp_fastopen_enabled, spec.dscp)
        .map_err(|e| format!("bind {addr}: {e}"))?;
    log::info!(
        "stream {id}: listening on :{} -> {}:{}",
        spec.incoming_port,
        spec.forward_host,
        spec.forward_port
    );
    let handle = tokio::spawn(listener_main(
        id,
        spec.clone(),
        listener,
        rx,
        tracker,
        allow_private,
    ));
    Ok(RunningListener {
        spec,
        shutdown,
        handle,
    })
}

async fn stop_listener(id: i64, mut rl: RunningListener) {
    let _ = rl.shutdown.send(true);
    match tokio::time::timeout(STOP_GRACE + Duration::from_secs(2), &mut rl.handle).await {
        Ok(_) => {}
        Err(_) => {
            log::warn!("stream {id}: listener task did not stop in time, aborting");
            rl.handle.abort();
        }
    }
}

async fn run_loop(store: Arc<Store>, statuses: Arc<RwLock<BTreeMap<i64, ListenerStatus>>>) {
    // SSRF opt-in shared with every listener; refreshed from the
    // store on each reconcile tick and read per connection, so a
    // settings change takes effect without restarting listeners.
    // Deny by default until the first successful read.
    let allow_private = Arc::new(AtomicBool::new(false));
    let mut running: BTreeMap<i64, RunningListener> = BTreeMap::new();
    let mut ticker = tokio::time::interval(RECONCILE_INTERVAL);
    loop {
        ticker.tick().await;

        // Reap listeners whose task died on its own (e.g. panic): they
        // drop out of `running`, so the diff below restarts them if they
        // are still wanted, and the status records why they went away.
        let dead: Vec<i64> = running
            .iter()
            .filter(|(_, rl)| rl.handle.is_finished())
            .map(|(id, _)| *id)
            .collect();
        for id in dead {
            running.remove(&id);
            statuses.write().unwrap().insert(
                id,
                ListenerStatus::Failed("listener task exited unexpectedly".to_string()),
            );
            log::error!("stream {id}: listener task exited unexpectedly");
        }

        // Desired set: the same store docs the panel CRUD writes.
        let docs = match store.list(Kind::Streams) {
            Ok(d) => d,
            Err(e) => {
                log::error!("stream manager: cannot list streams: {e}");
                continue;
            }
        };
        let mut streams: Vec<Stream> = Vec::with_capacity(docs.len());
        for doc in docs {
            match serde_json::from_value::<Stream>(doc) {
                Ok(s) => streams.push(s),
                Err(e) => log::warn!("stream manager: skipping unparsable stream doc: {e}"),
            }
        }
        let plan = plan(&streams);
        allow_private.store(
            store
                .settings_get()
                .ok()
                .and_then(|s| s["allow_private_upstreams"].as_bool())
                .unwrap_or(false),
            Ordering::Relaxed,
        );

        let running_specs: BTreeMap<i64, StreamSpec> = running
            .iter()
            .map(|(id, rl)| (*id, rl.spec.clone()))
            .collect();
        let d = diff(&running_specs, &plan.runnable);

        for id in d.stop {
            if let Some(rl) = running.remove(&id) {
                log::info!("stream {id}: stopping (removed, disabled or blocked)");
                stop_listener(id, rl).await;
                statuses.write().unwrap().remove(&id);
            }
        }
        for (id, spec) in d.restart.iter().chain(d.start.iter()) {
            if let Some(rl) = running.remove(id) {
                stop_listener(*id, rl).await;
            }
            match start_listener(*id, spec.clone(), allow_private.clone()).await {
                Ok(rl) => {
                    running.insert(*id, rl);
                    statuses
                        .write()
                        .unwrap()
                        .insert(*id, ListenerStatus::Running);
                }
                Err(e) => {
                    log::error!("stream {id}: cannot start listener: {e}");
                    statuses
                        .write()
                        .unwrap()
                        .insert(*id, ListenerStatus::Failed(e));
                }
            }
        }

        // Blocked streams (TLS / port conflict): record the status
        // and log it — once per change, never silently, never spammed.
        for (id, reason) in &plan.blocked {
            let new = ListenerStatus::Blocked(reason.clone());
            let changed = statuses.read().unwrap().get(id) != Some(&new);
            if changed {
                log::warn!("stream {id}: not started: {reason}");
                statuses.write().unwrap().insert(*id, new);
            }
        }
        // Streams deleted from the panel disappear from the status map.
        let known: Vec<i64> = statuses.read().unwrap().keys().copied().collect();
        for id in known {
            if !plan.runnable.contains_key(&id) && !plan.blocked.contains_key(&id) {
                statuses.write().unwrap().remove(&id);
            }
        }
    }
}

/// Supervisor for the panel's L4 stream listeners. Spawn once at boot;
/// runs for the life of the process on its own thread/runtime, exactly
/// like the axum control plane in `main.rs`.
pub struct StreamManager {
    statuses: Arc<RwLock<BTreeMap<i64, ListenerStatus>>>,
}

impl StreamManager {
    pub fn spawn(store: Arc<Store>) -> StreamManager {
        *DATA_DIR.write().unwrap() = Some(store.data_dir.clone());
        let statuses: Arc<RwLock<BTreeMap<i64, ListenerStatus>>> = Arc::new(RwLock::new(BTreeMap::new()));
        let thread_statuses = statuses.clone();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("stream manager tokio runtime");
            rt.block_on(run_loop(store, thread_statuses));
        });
        StreamManager { statuses }
    }

    /// Snapshot of per-stream listener statuses (for logs/future API use).
    #[allow(dead_code)] // public surface for the API track; not wired yet
    pub fn statuses(&self) -> BTreeMap<i64, ListenerStatus> {
        self.statuses.read().unwrap().clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stream(id: i64, port: u16, protocol: &str, enabled: bool) -> Stream {
        Stream {
            id,
            incoming_port: port,
            protocol: protocol.to_string(),
            forward_host: "127.0.0.1".to_string(),
            forward_port: 9000,
            certificate_id: None,
            ssl_enabled: false,
            upstream_tls_enabled: false,
            upstream_sni: String::new(),
            proxy_protocol_inbound_enabled: false,
            proxy_protocol_outbound_enabled: false,
            reuseport_enabled: false,
            tcp_fastopen_enabled: false,
            dscp: 0,
            enabled,
            created_at: 0,
            updated_at: 0,
        }
    }

    fn spec(port: u16) -> StreamSpec {
        StreamSpec {
            incoming_port: port,
            protocol: "tcp".to_string(),
            forward_host: "127.0.0.1".to_string(),
            forward_port: 9000,
            ..Default::default()
        }
    }

    #[test]
    fn plan_ignores_disabled() {
        let p = plan(&[stream(1, 5001, "tcp", false), stream(2, 5002, "tcp", true)]);
        assert_eq!(p.runnable.len(), 1);
        assert!(p.runnable.contains_key(&2));
        assert!(p.blocked.is_empty());
    }

    #[test]
    fn plan_udp_runnable_and_protocol_port_spaces() {
        // UDP is runnable (phase 3), case-insensitively.
        let p = plan(&[stream(1, 5001, "UDP", true)]);
        assert_eq!(p.runnable[&1].protocol, "udp");
        assert!(p.blocked.is_empty());
        // TCP and UDP may share an incoming port.
        let p = plan(&[stream(1, 5001, "tcp", true), stream(2, 5001, "udp", true)]);
        assert_eq!(p.runnable.len(), 2);
        // Same protocol + port: lowest id wins, loser blocked.
        let p = plan(&[stream(7, 5001, "udp", true), stream(3, 5001, "udp", true)]);
        assert!(p.runnable.contains_key(&3));
        assert!(p.blocked.get(&7).unwrap().contains("stream 3"));
        // Unknown protocols stay blocked with an explicit reason.
        let p = plan(&[stream(1, 5001, "sctp", true)]);
        assert!(p.blocked.get(&1).unwrap().contains("not supported"));
    }

    #[test]
    fn plan_blocks_tls_streams_explicitly() {
        let mut s = stream(1, 5001, "tcp", true);
        s.ssl_enabled = true;
        let p = plan(&[s]);
        assert!(p.runnable.is_empty());
        assert!(p.blocked.get(&1).unwrap().contains("certificate"));
    }

    #[test]
    fn plan_port_conflict_lowest_id_wins() {
        let p = plan(&[stream(7, 5001, "tcp", true), stream(3, 5001, "tcp", true)]);
        assert!(p.runnable.contains_key(&3));
        assert!(!p.runnable.contains_key(&7));
        assert!(p.blocked.get(&7).unwrap().contains("stream 3"));
    }

    #[test]
    fn diff_start_stop_restart_noop() {
        let running: BTreeMap<i64, StreamSpec> =
            [(1, spec(5001)), (2, spec(5002)), (3, spec(5003))]
                .into_iter()
                .collect();
        let want: BTreeMap<i64, StreamSpec> =
            [(1, spec(5001)), (2, spec(6002)), (4, spec(5004))]
                .into_iter()
                .collect();
        let d = diff(&running, &want);
        assert_eq!(d.start, vec![(4, spec(5004))]);
        assert_eq!(d.stop, vec![3]);
        assert_eq!(d.restart, vec![(2, spec(6002))]);
        // Identical sets: empty diff.
        assert_eq!(diff(&want, &want), Diff::default());
    }

    #[test]
    fn connection_caps_per_stream_and_global() {
        let tracker = ConnTracker::new();
        let g1 = tracker.try_track_capped(2, usize::MAX).unwrap();
        let _g2 = tracker.try_track_capped(2, usize::MAX).unwrap();
        assert!(tracker.try_track_capped(2, usize::MAX).is_none());
        drop(g1);
        assert!(tracker.try_track_capped(2, usize::MAX).is_some());
        // Global cap: 0 means no slot even on an idle stream.
        let fresh = ConnTracker::new();
        assert!(fresh.try_track_capped(10, 0).is_none());
        assert_eq!(fresh.live(), 0, "failed acquire must not leak a slot");
    }

    #[tokio::test]
    async fn abort_all_closes_connection_tasks() {
        let tracker = ConnTracker::new();
        let guard = tracker.try_track().unwrap();
        let handle = tokio::spawn(async move {
            let _guard = guard;
            tokio::time::sleep(Duration::from_secs(60)).await;
        });
        tracker.register(handle);
        assert_eq!(tracker.live(), 1);
        tracker.abort_all();
        tokio::time::timeout(Duration::from_secs(2), async {
            while tracker.live() > 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("aborted connection task must release its slot");
    }

    #[test]
    fn pinned_stream_ip_ssrf_decision() {
        let ips = |list: &[&str]| -> Vec<IpAddr> {
            list.iter().map(|s| s.parse().unwrap()).collect()
        };
        assert_eq!(
            pinned_stream_ip(&ips(&["8.8.8.8"]), false),
            Some("8.8.8.8".parse().unwrap())
        );
        // Loopback/private/metadata refused without the opt-in —
        // streams get no panel-loopback exemption.
        for blocked in ["127.0.0.1", "10.0.0.5", "169.254.169.254", "::1"] {
            assert_eq!(pinned_stream_ip(&ips(&[blocked]), false), None, "{blocked}");
            assert_eq!(
                pinned_stream_ip(&ips(&[blocked]), true),
                Some(blocked.parse().unwrap()),
                "{blocked} with opt-in"
            );
        }
        // Mixed answer refused whole.
        assert_eq!(pinned_stream_ip(&ips(&["8.8.8.8", "127.0.0.1"]), false), None);
        assert_eq!(pinned_stream_ip(&[], false), None);
    }

    /// Connect-time guard, live: with allow_private off, a stream to
    /// a loopback echo server must refuse the splice (client sees
    /// the connection close with no echoed bytes); flipping the
    /// shared flag on lets the same listener through.
    #[tokio::test]
    async fn stream_ssrf_guard_blocks_loopback_until_opt_in() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (mut sock, _) = echo.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if sock.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_port = probe.local_addr().unwrap().port();
        drop(probe);

        let allow_private = Arc::new(AtomicBool::new(false));
        let spec = StreamSpec {
            incoming_port: listen_port,
            protocol: "tcp".to_string(),
            forward_host: "127.0.0.1".to_string(),
            forward_port: echo_port,
            ..Default::default()
        };
        let running = start_listener(98, spec, allow_private.clone())
            .await
            .expect("listener binds");

        // Blocked: write succeeds into the socket buffer, but the
        // splice is refused so the read hits EOF/reset, never echo.
        let mut client = TcpStream::connect(("127.0.0.1", listen_port)).await.unwrap();
        let _ = client.write_all(b"ping").await;
        let mut buf = [0u8; 4];
        let blocked_read = tokio::time::timeout(
            Duration::from_secs(5),
            client.read_exact(&mut buf),
        )
        .await;
        assert!(
            matches!(blocked_read, Ok(Err(_))),
            "loopback stream must be refused with allow_private off: {blocked_read:?}"
        );
        drop(client);

        // Opt-in flipped on the shared flag: same listener splices.
        allow_private.store(true, Ordering::Relaxed);
        let mut client = TcpStream::connect(("127.0.0.1", listen_port)).await.unwrap();
        client.write_all(b"ping").await.unwrap();
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        drop(client);

        stop_listener(98, running).await;
    }

    /// Live smoke test: a real listener proxying to a real echo server,
    /// bytes flowing in both directions, then a graceful stop after
    /// which the port refuses connections.
    #[tokio::test]
    async fn smoke_tcp_proxy_roundtrip_and_stop() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Echo upstream: sends back whatever it receives.
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (mut sock, _) = echo.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if sock.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });

        // A free port for the stream listener.
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_port = probe.local_addr().unwrap().port();
        drop(probe);

        let spec = StreamSpec {
            incoming_port: listen_port,
            protocol: "tcp".to_string(),
            forward_host: "127.0.0.1".to_string(),
            forward_port: echo_port,
            ..Default::default()
        };
        let running = start_listener(99, spec, Arc::new(AtomicBool::new(true)))
            .await
            .expect("listener binds");

        // Client -> proxy -> echo -> proxy -> client (both directions).
        let mut client = TcpStream::connect(("127.0.0.1", listen_port)).await.unwrap();
        client.write_all(b"pingora-streams").await.unwrap();
        let mut got = [0u8; 15];
        client.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"pingora-streams");
        // Second round on the same connection proves it stays open.
        client.write_all(b"second").await.unwrap();
        let mut got2 = [0u8; 6];
        client.read_exact(&mut got2).await.unwrap();
        assert_eq!(&got2, b"second");
        drop(client);

        // Graceful stop: afterwards the port refuses new connections.
        stop_listener(99, running).await;
        assert!(TcpStream::connect(("127.0.0.1", listen_port)).await.is_err());
    }
    /// Live UDP fixture: echo upstream, two simultaneous clients
    /// through one stream listener — replies must reach the right
    /// client with the right payload, never crossed.
    #[tokio::test]
    async fn udp_echo_two_clients_no_crossover() {
        // Echo upstream with a connected socket per peer (the same
        // pattern the proxy itself uses; unconnected send_to is
        // restricted in some sandboxes).
        let echo_raw = bind_reuse_udp(IpAddr::from([127, 0, 0, 1]), 0).unwrap();
        echo_raw.set_nonblocking(true).unwrap();
        let echo = UdpSocket::from_std(echo_raw).unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let (n, peer) = echo.recv_from(&mut buf).await.unwrap();
                let first = buf[..n].to_vec();
                tokio::spawn(async move {
                    let raw = bind_reuse_udp(IpAddr::from([127, 0, 0, 1]), echo_port).unwrap();
                    raw.set_nonblocking(true).unwrap();
                    let sock = UdpSocket::from_std(raw).unwrap();
                    sock.connect(peer).await.unwrap();
                    // Tag replies so a crossed session is visible.
                    let mut reply = b"echo:".to_vec();
                    reply.extend_from_slice(&first);
                    let _ = sock.send(&reply).await;
                    let mut buf = [0u8; 2048];
                    loop {
                        match sock.recv(&mut buf).await {
                            Ok(n) => {
                                let mut reply = b"echo:".to_vec();
                                reply.extend_from_slice(&buf[..n]);
                                if sock.send(&reply).await.is_err() {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                });
            }
        });
        let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let listen_port = probe.local_addr().unwrap().port();
        drop(probe);

        let spec = StreamSpec {
            incoming_port: listen_port,
            protocol: "udp".to_string(),
            forward_host: "127.0.0.1".to_string(),
            forward_port: echo_port,
            ..Default::default()
        };
        let running = start_listener(97, spec, Arc::new(AtomicBool::new(true)))
            .await
            .expect("udp listener binds");

        let c1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let c2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        c1.connect(("127.0.0.1", listen_port)).await.unwrap();
        c2.connect(("127.0.0.1", listen_port)).await.unwrap();
        c1.send(b"alpha").await.unwrap();
        c2.send(b"beta-beta").await.unwrap();
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(5), c1.recv(&mut buf))
            .await
            .expect("c1 reply in time")
            .unwrap();
        assert_eq!(&buf[..n], b"echo:alpha");
        let n = tokio::time::timeout(Duration::from_secs(5), c2.recv(&mut buf))
            .await
            .expect("c2 reply in time")
            .unwrap();
        assert_eq!(&buf[..n], b"echo:beta-beta");
        // Second round reuses the sessions.
        c2.send(b"again").await.unwrap();
        let n = tokio::time::timeout(Duration::from_secs(5), c2.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"echo:again");

        stop_listener(97, running).await;
    }

    #[tokio::test]
    async fn udp_session_prune_expired_only() {
        let mk = |age: Duration| {
            let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            sock.set_nonblocking(true).unwrap();
            Arc::new(UdpSession {
                upstream: Arc::new(UdpSocket::from_std(sock).unwrap()),
                last_seen: Arc::new(std::sync::Mutex::new(Instant::now() - age)),
                tasks: vec![tokio::spawn(async {
                    tokio::time::sleep(Duration::from_secs(60)).await
                })],
            })
        };
        let mut sessions: HashMap<SocketAddr, Arc<UdpSession>> = HashMap::new();
        sessions.insert("127.0.0.1:1001".parse().unwrap(), mk(Duration::from_secs(400)));
        sessions.insert("127.0.0.1:1002".parse().unwrap(), mk(Duration::from_secs(10)));
        let pruned = prune_expired_udp_sessions(
            &mut sessions,
            Instant::now(),
            UDP_IDLE_TIMEOUT,
        );
        assert_eq!(pruned, 1);
        assert!(sessions.contains_key(&"127.0.0.1:1002".parse().unwrap()));
        for sess in sessions.values() {
            for task in &sess.tasks {
                task.abort();
            }
        }
    }

}
