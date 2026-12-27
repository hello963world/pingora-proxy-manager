//! Pingora Proxy Manager — single binary: Pingora data plane (80/443)
//! plus the axum control-plane API (81) on a separate tokio runtime.
//!
//! Copyright (c) 2026 Pingora Proxy Manager.
//!
//! Configuration (environment):
//!   PPM_DATA_DIR    data directory (default /data): database.sqlite,
//!                   snapshot.json, jwt.secret, certs/<id>.crt|.key
//!   PPM_ADMIN_ADDR  API listen address (default 0.0.0.0:81)
//!   PPM_HTTP_ADDR   plain-HTTP listen address (default 0.0.0.0:80)
//!   PPM_HTTPS_ADDR  TLS listen address (default 0.0.0.0:443)
//!   PPM_ACME_EMAIL / PPM_ACME_STAGING / PPM_ACME_DIRECTORY
//!                   Let's Encrypt account + directory (see acme.rs)

mod access;
mod acme;
mod ai;
mod api;
mod auth;
mod branding;
mod certs;
mod checklists;
mod cloudflare;
mod compress;
mod conn;
mod crypto;
mod ddos;
mod errpage;
#[cfg(test)]
mod fixtures;
mod geoip;
mod metrics;
mod httpcache;
mod model;
mod netdiag;
mod outbound;
mod panel;
mod perf;
mod proxy;
mod reqlog;
mod stealth;
mod stepup;
mod store;
mod streams;
mod totp;
mod validate;

use pingora::listeners::tls::TlsSettings;
use pingora::server::Server;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use proxy::{DynamicCertStore, ManagerProxy, SharedSnapshot};
use store::Store;

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

/// Port from a listen address (`0.0.0.0:8080`, `[::]:8443`), for
/// X-Forwarded-Port. Falls back to the scheme default when the
/// address carries no parseable port.
fn listen_port(addr: &str, default: u16) -> u16 {
    addr.rsplit(':')
        .next()
        .and_then(|p| p.trim().parse::<u16>().ok())
        .filter(|p| *p != 0)
        .unwrap_or(default)
}

fn main() {
    env_logger::init();
    metrics::init();
    let data_dir = PathBuf::from(env_or("PPM_DATA_DIR", "/data"));
    let admin_addr = env_or("PPM_ADMIN_ADDR", "0.0.0.0:81");
    let http_addr = env_or("PPM_HTTP_ADDR", "0.0.0.0:80");
    let https_addr = env_or("PPM_HTTPS_ADDR", "0.0.0.0:443");

    let store = Arc::new(Store::open(&data_dir).expect("open store"));
    let jwt_secret = store::load_or_create_jwt_secret(&data_dir).expect("jwt secret");

    // Initial snapshot: ALWAYS rebuilt from the DB at boot. A
    // snapshot.json left by a previous process may predate the
    // last mutations (crash between DB write and snapshot write,
    // restored backup); serving it would resurrect deleted hosts
    // and drop new ones. Fail closed if the rebuild fails.
    let snapshot_path = data_dir.join("snapshot.json");
    store
        .write_snapshot()
        .expect("rebuild snapshot from DB at boot");
    let initial = proxy::load_snapshot(&snapshot_path).expect("load freshly rebuilt snapshot");
    let snapshot: SharedSnapshot = Arc::new(RwLock::new(initial));

    // GeoIP country database (Wave G geo routing): load the DB-IP
    // file from the data dir if present, background-download it if
    // missing/stale. Never blocks boot; geo rules stay inert until
    // a database is loaded.
    geoip::init(&data_dir);

    // DDoS protection (Wave I): load ddos_* settings; the data
    // plane re-reads them behind a 5s gate, the settings endpoint
    // applies changes immediately.
    ddos::init(&data_dir);

    // Connection hardening (phase 5 part 1): pre-TLS filter,
    // downstream timeouts and TCP connection caps (conn.rs).
    conn::init(&data_dir);

    // Panel stealth + bot protection (Wave L): secret path, decoy,
    // ASN/good-bot data. Init after the store so the encryption
    // key exists for signing bot cookies.
    stealth::init(&data_dir);

    // Snapshot poller: the API rewrites snapshot.json after every mutation;
    // swap it in when its content changes (poll interval: 5 seconds).
    // The same cadence drives the load-balancer health-probe
    // supervisor reconcile and the daily GeoIP staleness check, so
    // neither needs its own always-on task.
    {
        let snapshot = snapshot.clone();
        let path = snapshot_path.clone();
        let data_dir = data_dir.clone();
        std::thread::spawn(move || {
            let mut last = String::new();
            loop {
                std::thread::sleep(Duration::from_secs(5));
                proxy::health_supervisor_tick(&snapshot);
                ddos::maintenance_tick();
                conn::maintenance_tick();
                stealth::maintenance_tick();
                geoip::maybe_maintain(&data_dir, false);
                if let Ok(body) = std::fs::read_to_string(&path) {
                    if body != last {
                        if let Ok(parsed) = serde_json::from_str(&body) {
                            *snapshot.write().unwrap() = parsed;
                            last = body;
                            log::info!("snapshot reloaded");
                        }
                    }
                }
            }
        });
    }

    // Control plane: axum on its own tokio runtime/thread.
    {
        let state = Arc::new(api::AppState {
            store: store.clone(),
            jwt_secret,
            login_limiter: api::LoginLimiter::new(),
            totp_limiter: api::TotpLimiter::new(),
            step_up: stepup::StepUpState::new(),
        });
        let admin_addr = admin_addr.clone();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("tokio runtime");
            if let Err(e) = rt.block_on(api::serve(state, &admin_addr)) {
                log::error!("admin api stopped: {e}");
            }
        });
    }

    // Advanced request log: a bounded channel + single writer task
    // recording every data-plane request into SQLite (see reqlog.rs).
    // The data plane only ever try_sends; a full channel drops rows
    // rather than slowing proxying.
    let reqlog = reqlog::spawn(store.clone());

    // Stream manager: dynamic L4 (TCP) listeners for the panel's Streams.
    // Pingora services are boot-time only, so a supervisor reconciles the
    // listener set from the store on the snapshot poller's 5s cadence
    // (snapshot.json itself carries no streams — see streams.rs).
    let _stream_manager = streams::StreamManager::spawn(store.clone());

    // ACME (Let's Encrypt) worker: queue-driven issuance/renewal on its
    // own thread. The ChallengeStore is the one object shared with the
    // data plane: the worker registers HTTP-01 tokens in it, the port-80
    // service serves them before any routing or redirect.
    let challenges = Arc::new(acme::ChallengeStore::new());
    acme::spawn(store.clone(), challenges.clone(), data_dir.clone());

    // System-resource sampler: persist one sysstat sample every 10s
    // for the Monitoring page's history graphs; prune samples older
    // than 8 days once an hour (the 1-week chart range plus slack;
    // ~69k rows at the 10s cadence). Sampling is total by design (missing
    // /proc sources degrade to zeros), and the whole step is wrapped
    // in catch_unwind + error logging so it can never take the
    // process down.
    {
        let store = store.clone();
        std::thread::spawn(move || {
            let mut tick: u64 = 0;
            loop {
                std::thread::sleep(Duration::from_secs(10));
                tick += 1;
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let info = api::sysstat::sample();
                    // Drain the proxy traffic counters fed by the
                    // data plane (reqlog.rs) and convert this 10s
                    // interval's bytes into bytes/sec. (`reqlog` here
                    // would resolve to the Logger handle above, hence
                    // the crate-qualified path.)
                    let (net_in_bps, net_out_bps) = crate::reqlog::take_traffic_bps(10.0);
                    store.system_sample_insert(&store::SystemSample {
                        created_at: auth::now_unix(),
                        host_cpu: info.host.cpu_percent,
                        host_mem_pct: info.host.mem_percent,
                        disk_pct: info.host.disk_percent,
                        load1: info.host.load[0],
                        cont_cpu: info.container.cpu_percent,
                        cont_rss: info.container.mem_rss_bytes as i64,
                        cont_mem_pct: info.container.mem_percent,
                        net_in_bps,
                        net_out_bps,
                    })
                }));
                match result {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => log::warn!("system sampler: insert failed: {e}"),
                    Err(_) => log::warn!("system sampler: sampling panicked; continuing"),
                }
                if tick.is_multiple_of(360) {
                    let cutoff = auth::now_unix() - 8 * 24 * 3600;
                    if let Err(e) = store.system_samples_prune(cutoff) {
                        log::warn!("system sampler: prune failed: {e}");
                    }
                }
            }
        });
    }

    // Data plane: Pingora (this thread runs it forever).
    let mut server = Server::new(None).unwrap();
    server.bootstrap();

    let cert_store = DynamicCertStore::new(snapshot.clone(), data_dir.clone());
    let mut tls_settings = TlsSettings::with_callbacks(Box::new(cert_store)).unwrap();
    tls_settings.enable_h2();

    // Phase 5 part 1: one pre-TLS connection filter for both
    // services (banned / access-list-denied IPs and TCP caps are
    // dropped after accept, before the TLS handshake), and the
    // boot-time HttpServerOptions (keepalive request limit, h2
    // idle timeout — restart-applied, see conn.rs).
    let conn_filter: std::sync::Arc<dyn pingora::listeners::ConnectionFilter> =
        std::sync::Arc::new(conn::PreTlsFilter::new(snapshot.clone()));
    let server_options = conn::boot_server_options();

    let mut tls_proxy = pingora::proxy::ProxyServiceBuilder::new(
        &server.configuration,
        ManagerProxy {
            snapshot: snapshot.clone(),
            tls: true,
            listen_port: listen_port(&https_addr, 443),
            data_dir: data_dir.clone(),
            challenges: challenges.clone(),
            reqlog: reqlog.clone(),
        },
    )
    .server_options(server_options.clone())
    .build();
    tls_proxy.set_connection_filter(conn_filter.clone());
    tls_proxy.add_tls_with_settings(&https_addr, None, tls_settings);
    server.add_service(tls_proxy);

    let mut http_proxy = pingora::proxy::ProxyServiceBuilder::new(
        &server.configuration,
        ManagerProxy {
            snapshot,
            tls: false,
            listen_port: listen_port(&http_addr, 80),
            data_dir,
            challenges,
            reqlog,
        },
    )
    .server_options(server_options)
    .build();
    http_proxy.set_connection_filter(conn_filter);
    http_proxy.add_tcp(&http_addr);
    server.add_service(http_proxy);

    log::info!("pingora proxy manager: http={http_addr} https={https_addr} admin={admin_addr}");
    server.run_forever();
}
