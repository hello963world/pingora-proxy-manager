//! Pingora Proxy Manager — single binary: Pingora data plane (80/443)
//! plus the axum control-plane API (81) on a separate tokio runtime.
//!
//! Copyright (c) 2026 Abolfazl Ghasemi (hello963world). All rights reserved.
//!
//! Configuration (environment):
//!   PPM_DATA_DIR    data directory (default /data): database.sqlite,
//!                   snapshot.json, jwt.secret, certs/<id>.crt|.key
//!   PPM_ADMIN_ADDR  API listen address (default 0.0.0.0:81)
//!   PPM_HTTP_ADDR   plain-HTTP listen address (default 0.0.0.0:80)
//!   PPM_HTTPS_ADDR  TLS listen address (default 0.0.0.0:443)

mod access;
mod api;
mod auth;
mod model;
mod proxy;
mod store;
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

fn main() {
    env_logger::init();
    let data_dir = PathBuf::from(env_or("PPM_DATA_DIR", "/data"));
    let admin_addr = env_or("PPM_ADMIN_ADDR", "0.0.0.0:81");
    let http_addr = env_or("PPM_HTTP_ADDR", "0.0.0.0:80");
    let https_addr = env_or("PPM_HTTPS_ADDR", "0.0.0.0:443");

    let store = Arc::new(Store::open(&data_dir).expect("open store"));
    let jwt_secret = store::load_or_create_jwt_secret(&data_dir).expect("jwt secret");

    // Initial snapshot: from disk if present, otherwise generated from DB.
    let snapshot_path = data_dir.join("snapshot.json");
    if !snapshot_path.exists() {
        store.write_snapshot().expect("write initial snapshot");
    }
    let initial = proxy::load_snapshot(&snapshot_path).unwrap_or_default();
    let snapshot: SharedSnapshot = Arc::new(RwLock::new(initial));

    // Snapshot poller: the API rewrites snapshot.json after every mutation;
    // swap it in when its content changes (poll interval: 5 seconds).
    {
        let snapshot = snapshot.clone();
        let path = snapshot_path.clone();
        std::thread::spawn(move || {
            let mut last = String::new();
            loop {
                std::thread::sleep(Duration::from_secs(5));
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
        });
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

    // Data plane: Pingora (this thread runs it forever).
    let mut server = Server::new(None).unwrap();
    server.bootstrap();

    let cert_store = DynamicCertStore::new(snapshot.clone(), data_dir.clone());
    let mut tls_settings = TlsSettings::with_callbacks(Box::new(cert_store)).unwrap();
    tls_settings.enable_h2();

    let mut tls_proxy = pingora::proxy::http_proxy_service(
        &server.configuration,
        ManagerProxy {
            snapshot: snapshot.clone(),
            tls: true,
        },
    );
    tls_proxy.add_tls_with_settings(&https_addr, None, tls_settings);
    server.add_service(tls_proxy);

    let mut http_proxy = pingora::proxy::http_proxy_service(
        &server.configuration,
        ManagerProxy {
            snapshot,
            tls: false,
        },
    );
    http_proxy.add_tcp(&http_addr);
    server.add_service(http_proxy);

    log::info!("pingora proxy manager: http={http_addr} https={https_addr} admin={admin_addr}");
    server.run_forever();
}
