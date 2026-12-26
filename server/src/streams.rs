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
//! # Explicit non-support in this phase (never silent)
//!
//! - UDP streams: `protocol = "udp"` is reported in the status map and
//!   logged as unsupported; no listener is bound. Pingora's UDP support
//!   targets QUIC/HTTP3, not generic UDP forwarding.
//! - TLS-terminated streams (`ssl_enabled = true`): reported/logged as
//!   not implemented; no listener is bound. Plain TCP only.
//!
//! Connection logs carry peer, target, byte counts and duration only —
//! never payload bytes.

use crate::model::Stream;
use crate::store::{Kind, Store};
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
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

/// The parts of a stream that decide its listener. Two specs that differ
/// in any field cannot share a running listener — the stream restarts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamSpec {
    pub incoming_port: u16,
    pub forward_host: String,
    pub forward_port: u16,
}

impl From<&Stream> for StreamSpec {
    fn from(s: &Stream) -> Self {
        StreamSpec {
            incoming_port: s.incoming_port,
            forward_host: s.forward_host.clone(),
            forward_port: s.forward_port,
        }
    }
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
    let mut port_owner: BTreeMap<u16, i64> = BTreeMap::new();
    for s in enabled {
        if !s.protocol.eq_ignore_ascii_case("tcp") {
            out.blocked.insert(
                s.id,
                format!(
                    "protocol '{}' is not supported in this phase (TCP only)",
                    s.protocol
                ),
            );
            continue;
        }
        if s.ssl_enabled {
            out.blocked.insert(
                s.id,
                "TLS-terminated streams (ssl_enabled) are not implemented in this phase"
                    .to_string(),
            );
            continue;
        }
        if let Some(owner) = port_owner.get(&s.incoming_port) {
            out.blocked.insert(
                s.id,
                format!(
                    "incoming_port {} is already claimed by stream {owner}",
                    s.incoming_port
                ),
            );
            continue;
        }
        port_owner.insert(s.incoming_port, s.id);
        out.runnable.insert(s.id, StreamSpec::from(s));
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
    /// Not running, by design (UDP, TLS, port conflict) — reason attached.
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
    let (mut cr, mut cw) = client.split();
    let (mut ur, mut uw) = upstream.split();
    let (up, down) = tokio::join!(pump(&mut cr, &mut uw), pump(&mut ur, &mut cw));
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

/// Bind and spawn one listener. Bind failure is returned synchronously so
/// the manager can record an accurate status immediately.
async fn start_listener(
    id: i64,
    spec: StreamSpec,
    allow_private: Arc<AtomicBool>,
) -> Result<RunningListener, String> {
    let addr = format!("0.0.0.0:{}", spec.incoming_port);
    let listener = TcpListener::bind(&addr)
        .await
        .map_err(|e| format!("bind {addr}: {e}"))?;
    log::info!(
        "stream {id}: listening on :{} -> {}:{}",
        spec.incoming_port,
        spec.forward_host,
        spec.forward_port
    );
    let (shutdown, rx) = watch::channel(false);
    let tracker = ConnTracker::new();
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

        // Blocked streams (UDP / TLS / port conflict): record the status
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
            enabled,
            created_at: 0,
            updated_at: 0,
        }
    }

    fn spec(port: u16) -> StreamSpec {
        StreamSpec {
            incoming_port: port,
            forward_host: "127.0.0.1".to_string(),
            forward_port: 9000,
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
    fn plan_blocks_udp_explicitly() {
        let p = plan(&[stream(1, 5001, "udp", true)]);
        assert!(p.runnable.is_empty());
        let reason = p.blocked.get(&1).expect("udp stream must be blocked");
        assert!(reason.contains("not supported"), "reason: {reason}");
    }

    #[test]
    fn plan_blocks_tls_streams_explicitly() {
        let mut s = stream(1, 5001, "tcp", true);
        s.ssl_enabled = true;
        let p = plan(&[s]);
        assert!(p.runnable.is_empty());
        assert!(p.blocked.get(&1).unwrap().contains("ssl_enabled"));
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
            forward_host: "127.0.0.1".to_string(),
            forward_port: echo_port,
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
            forward_host: "127.0.0.1".to_string(),
            forward_port: echo_port,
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
}
