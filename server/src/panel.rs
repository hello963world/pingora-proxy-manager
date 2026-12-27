//! Panel domain: one admin-chosen domain for the panel itself.
//!
//! Setting it is hands-free after the PUT: a managed proxy host
//! (domain -> http://127.0.0.1:81, the admin API) and a managed
//! Let's Encrypt certificate are found-or-created, issuance is queued
//! on the normal ACME request queue, and when issuance completes the
//! ACME publish path calls `attach_panel_certificate` to bind the cert
//! to the host and force SSL.
//!
//! State lives in the settings document (the same JSON doc as every
//! other setting) under three keys: `panel_domain`,
//! `panel_proxy_host_id`, `panel_certificate_id`.
//!
//! SSRF note: the managed host forwards to loopback by design, so it is
//! created here by direct store insert — the public proxy-host
//! validation (which refuses loopback targets) is never weakened. The
//! data plane's connect-time guard permits the loopback upstream only
//! for the host whose id the snapshot carries as
//! `panel_proxy_host_id` (see proxy.rs).

use crate::auth::now_unix;
use crate::model::{Certificate, ProxyHost};
use crate::store::{Kind, Store};
use serde_json::{json, Value};
use std::net::IpAddr;

/// The panel-managed values persisted inside the settings document.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PanelSettings {
    pub domain: Option<String>,
    pub proxy_host_id: Option<i64>,
    pub certificate_id: Option<i64>,
}

pub fn read_panel_settings(store: &Store) -> PanelSettings {
    let s = store.settings_get().unwrap_or_else(|_| json!({}));
    PanelSettings {
        domain: s["panel_domain"]
            .as_str()
            .map(str::to_string)
            .filter(|d| !d.is_empty()),
        proxy_host_id: s["panel_proxy_host_id"].as_i64(),
        certificate_id: s["panel_certificate_id"].as_i64(),
    }
}

/// The previous managed pair, kept serving while a domain change is
/// pending issuance; torn down only once the new certificate is
/// attached (or the panel domain is removed outright).
pub fn read_previous_panel_settings(store: &Store) -> PanelSettings {
    let s = store.settings_get().unwrap_or_else(|_| json!({}));
    PanelSettings {
        domain: s["panel_previous_domain"]
            .as_str()
            .map(str::to_string)
            .filter(|d| !d.is_empty()),
        proxy_host_id: s["panel_previous_proxy_host_id"].as_i64(),
        certificate_id: s["panel_previous_certificate_id"].as_i64(),
    }
}

/// Merge the panel keys into the settings document atomically
/// (other settings preserved); `None` removes the current keys.
/// The previous-pair keys are managed separately below.
fn store_panel_settings(store: &Store, ps: Option<&PanelSettings>) -> Result<(), String> {
    let ps = ps.cloned();
    store.settings_mutate(|s| {
        let obj = s.as_object_mut().expect("settings doc is an object");
        match &ps {
            Some(ps) => {
                obj.insert("panel_domain".into(), json!(ps.domain));
                obj.insert("panel_proxy_host_id".into(), json!(ps.proxy_host_id));
                obj.insert("panel_certificate_id".into(), json!(ps.certificate_id));
            }
            None => {
                obj.remove("panel_domain");
                obj.remove("panel_proxy_host_id");
                obj.remove("panel_certificate_id");
            }
        }
        Ok(())
    })?;
    Ok(())
}

fn store_previous_panel_settings(store: &Store, ps: Option<&PanelSettings>) -> Result<(), String> {
    let ps = ps.cloned();
    store.settings_mutate(|s| {
        let obj = s.as_object_mut().expect("settings doc is an object");
        match &ps {
            Some(ps) if ps.domain.is_some() => {
                obj.insert("panel_previous_domain".into(), json!(ps.domain));
                obj.insert(
                    "panel_previous_proxy_host_id".into(),
                    json!(ps.proxy_host_id),
                );
                obj.insert(
                    "panel_previous_certificate_id".into(),
                    json!(ps.certificate_id),
                );
            }
            _ => {
                obj.remove("panel_previous_domain");
                obj.remove("panel_previous_proxy_host_id");
                obj.remove("panel_previous_certificate_id");
            }
        }
        Ok(())
    })?;
    Ok(())
}

/// Normalize + validate a panel domain with the existing hostname rules.
/// Wildcards and IP literals are refused on top of `domain_name`: the
/// panel needs one concrete DNS name the CA can issue for.
pub fn normalize_domain(raw: &str) -> Result<String, SetupError> {
    let d = raw.trim().to_lowercase();
    if d.starts_with("*.") || d.parse::<IpAddr>().is_ok() {
        return Err(SetupError::InvalidDomain);
    }
    crate::validate::domain_name(&d).map_err(|_| SetupError::InvalidDomain)?;
    Ok(d)
}

/// What to do with a proxy host that already contains the panel domain:
/// adopt it when it forwards to the admin port (81) — adoption then
/// NORMALIZES it to the exact managed shape (see
/// `normalize_managed_host_doc`), because the snapshot marks this
/// host id as panel-managed and the data plane grants it the
/// loopback-upstream exemption: an adopted host keeping extra
/// domains, locations, an upstream pool, geo rules or an access
/// list would route other names/paths through that exemption.
/// Refuse when it forwards anywhere else, create a fresh host when
/// no existing host contains the domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdoptDecision {
    Adopt,
    Conflict,
    Create,
}

pub fn adoption_decision(existing_forward_port: Option<u16>) -> AdoptDecision {
    match existing_forward_port {
        None => AdoptDecision::Create,
        Some(81) => AdoptDecision::Adopt,
        Some(_) => AdoptDecision::Conflict,
    }
}

/// Force a host document into the exact panel-managed shape:
/// single panel domain, http://127.0.0.1:81, no locations /
/// upstream pool / geo rules / access list, enabled. Certificate
/// and Force-SSL fields are left to the attach flow.
pub fn normalize_managed_host_doc(doc: &mut Value, domain: &str) {
    doc["domain_names"] = json!([domain]);
    doc["forward_scheme"] = json!("http");
    doc["forward_host"] = json!("127.0.0.1");
    doc["forward_port"] = json!(81);
    doc["locations"] = json!([]);
    doc["upstreams"] = json!([]);
    doc["geo_rules"] = json!([]);
    doc["access_list_id"] = Value::Null;
    doc["enabled"] = json!(true);
    doc["updated_at"] = json!(now_unix());
}

/// Status derivation for GET /api/panel-domain (see the API contract):
/// unset without a stored domain; active once the cert is issued and
/// attached with ssl_forced; failed when the latest ACME request for
/// the panel cert failed; pending in between.
pub fn derive_status(
    domain: Option<&str>,
    issued_and_attached: bool,
    latest_acme_status: Option<&str>,
) -> &'static str {
    if domain.is_none() {
        return "unset";
    }
    if issued_and_attached {
        return "active";
    }
    if latest_acme_status == Some("failed") {
        return "failed";
    }
    "pending"
}

#[derive(Debug)]
pub enum SetupError {
    InvalidDomain,
    DomainInUse,
    /// Issuance would be queued but no valid ACME contact exists;
    /// nothing was torn down, created or queued.
    AcmeEmail(String),
    Store(String),
}

impl From<String> for SetupError {
    fn from(e: String) -> Self {
        SetupError::Store(e)
    }
}

/// Delete the managed host and cert recorded in `ps` (whichever
/// exist), skipping anything the current managed pair still uses
/// and any certificate another host references. Host first, so the
/// cert is never deleted from under a live host; cert files are
/// removed with the record.
fn teardown(store: &Store, ps: &PanelSettings) -> Result<(), String> {
    let current = read_panel_settings(store);
    if let Some(hid) = ps.proxy_host_id {
        if current.proxy_host_id != Some(hid) {
            store.delete(Kind::ProxyHosts, hid)?;
        }
    }
    if let Some(cid) = ps.certificate_id {
        if current.certificate_id != Some(cid) {
            let in_use = [Kind::ProxyHosts, Kind::RedirectionHosts, Kind::DeadHosts]
                .iter()
                .any(|kind| {
                    store.list(*kind).unwrap_or_default().iter().any(|h| {
                        h["certificate_id"].as_i64() == Some(cid)
                            || h["pending_certificate_id"].as_i64() == Some(cid)
                    })
                });
            if !in_use {
                store.delete(Kind::Certificates, cid)?;
                let _ = std::fs::remove_file(store.data_dir.join(format!("certs/{cid}.crt")));
                let _ = std::fs::remove_file(store.data_dir.join(format!("certs/{cid}.key")));
            }
        }
    }
    Ok(())
}

/// Tear down the previous pair once the new one is active.
fn teardown_previous(store: &Store) -> Result<(), String> {
    let previous = read_previous_panel_settings(store);
    if previous.domain.is_some() {
        teardown(store, &previous)?;
        store_previous_panel_settings(store, None)?;
    }
    Ok(())
}

fn cert_readiness_for(store: &Store, cert_id: i64, domain: &str) -> crate::certs::CertReadiness {
    crate::certs::readiness(
        &store.data_dir,
        cert_id,
        &[domain.to_string()],
        crate::acme::RENEWAL_WINDOW_SECS,
    )
}

/// Full PUT /api/panel-domain behavior. Readiness is judged from
/// the actual certificate files (chain/EKU/key/SAN), never the
/// stored `expires_at` alone. A domain change keeps the previous
/// managed pair serving (recorded as panel_previous_*) until the
/// new certificate is attached; a synchronous failure rolls the
/// settings and any created records back to the previous state.
/// The ACME contact is required exactly when issuance must be
/// queued for a certificate that is not valid today; a valid-but-
/// due certificate attaches and only its renewal is skipped (with
/// the reason visible in the status error field).
pub fn setup_panel_domain(store: &Store, raw_domain: &str) -> Result<PanelSettings, SetupError> {
    let domain = normalize_domain(raw_domain)?;
    let _guard = store.lock_mutations();
    let current = read_panel_settings(store);
    let previous = read_previous_panel_settings(store);

    let hosts: Vec<ProxyHost> = store
        .list(Kind::ProxyHosts)?
        .into_iter()
        .filter_map(|v| serde_json::from_value(v).ok())
        .collect();
    let existing = hosts.iter().find(|h| {
        h.domain_names
            .iter()
            .any(|d| d.eq_ignore_ascii_case(&domain))
    });
    let existing_port = existing.map(|h| h.forward_port);
    if adoption_decision(existing_port) == AdoptDecision::Conflict {
        return Err(SetupError::DomainInUse);
    }

    // Certificate candidates covering the domain, best readiness
    // first (valid files beat a future-dated record).
    let certs: Vec<Certificate> = store
        .list(Kind::Certificates)?
        .into_iter()
        .filter_map(|v| serde_json::from_value::<Certificate>(v).ok())
        .filter(|c| {
            c.provider == "letsencrypt"
                && c.domain_names
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case(&domain))
        })
        .collect();
    let mut chosen: Option<(i64, crate::certs::CertReadiness)> = None;
    for cert in &certs {
        let readiness = cert_readiness_for(store, cert.id, &domain);
        let better = match (&chosen, &readiness) {
            (None, _) => true,
            (Some((_, crate::certs::CertReadiness::NotValid)), r) => r.is_valid_now(),
            (
                Some((_, crate::certs::CertReadiness::ValidDue { .. })),
                crate::certs::CertReadiness::Ready { .. },
            ) => true,
            _ => false,
        };
        if better {
            chosen = Some((cert.id, readiness));
        }
    }
    let readiness = chosen
        .as_ref()
        .map(|(_, r)| r.clone())
        .unwrap_or(crate::certs::CertReadiness::NotValid);
    let valid_due = matches!(readiness, crate::certs::CertReadiness::ValidDue { .. });
    let not_valid = !readiness.is_valid_now();
    if not_valid {
        crate::acme::configured_email(store).map_err(SetupError::AcmeEmail)?;
    }
    let renewal_skipped = valid_due && crate::acme::configured_email(store).is_err();

    // Adopted host's pre-normalization doc, restored on rollback.
    let adopted_original: Option<(i64, Value)> =
        if adoption_decision(existing_port) == AdoptDecision::Adopt {
            // Adoption without normalization is not an option: if
            // the doc cannot be loaded, refuse rather than mark an
            // unexamined host panel-managed.
            let h = existing.expect("adopt implies existing host");
            let doc = store
                .get(Kind::ProxyHosts, h.id)?
                .ok_or_else(|| SetupError::Store("adopted host vanished".to_string()))?;
            Some((h.id, doc))
        } else {
            None
        };
    // From here, failures roll back to the captured state.
    let mut created_host: Option<i64> = None;
    let mut created_cert: Option<i64> = None;
    let rollback = |store: &Store, created_host: Option<i64>, created_cert: Option<i64>| {
        if let Some((hid, doc)) = &adopted_original {
            let enabled = doc["enabled"].as_bool().unwrap_or(true);
            let _ = store.update(Kind::ProxyHosts, *hid, doc, enabled);
        }
        if let Some(hid) = created_host {
            let _ = store.delete(Kind::ProxyHosts, hid);
        }
        if let Some(cid) = created_cert {
            let _ = store.delete(Kind::Certificates, cid);
        }
        let _ = store_panel_settings(
            store,
            if current.domain.is_some() {
                Some(&current)
            } else {
                None
            },
        );
        let _ = store_previous_panel_settings(
            store,
            if previous.domain.is_some() {
                Some(&previous)
            } else {
                None
            },
        );
        let _ = store.write_snapshot();
    };

    let host_id = match adoption_decision(existing_port) {
        AdoptDecision::Conflict => return Err(SetupError::DomainInUse),
        AdoptDecision::Adopt => existing.map(|h| h.id).expect("host exists"),
        AdoptDecision::Create => {
            let now = now_unix();
            let host = ProxyHost {
                id: 0,
                domain_names: vec![domain.clone()],
                forward_scheme: "http".to_string(),
                forward_host: "127.0.0.1".to_string(),
                forward_port: 81,
                certificate_id: None,
                ssl_forced: false,
                pending_certificate_id: None,
                pending_ssl_forced: None,
                pending_ssl_error: None,
                exploit_block_strict: false,
                branding_enabled: false,
                branding_title_from: String::new(),
                branding_title_to: String::new(),
                http2_support: true,
                hsts_enabled: false,
                block_exploits: true,
                websocket_support: true,
                access_list_id: None,
                locations: Vec::new(),
                error_pages: true,
                upstreams: Vec::new(),
                lb_algorithm: "round_robin".to_string(),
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
                created_at: now,
                updated_at: now,
                ..Default::default()
            };
            let doc = serde_json::to_value(&host).map_err(|e| e.to_string())?;
            match store.insert_with_id(Kind::ProxyHosts, &doc, true) {
                Ok(id) => {
                    created_host = Some(id);
                    id
                }
                Err(e) => return Err(SetupError::Store(e)),
            }
        }
    };

    let cert_id = match chosen {
        Some((cid, _)) => cid,
        None => {
            let now = now_unix();
            let cert = Certificate {
                id: 0,
                domain_names: vec![domain.clone()],
                provider: "letsencrypt".to_string(),
                cert_pem: None,
                key_pem: None,
                expires_at: None,
                auto_renew: true,
                acme_challenge_type: String::new(),
                acme_dns_provider: String::new(),
                created_at: now,
                updated_at: now,
            };
            let doc = serde_json::to_value(&cert).map_err(|e| e.to_string())?;
            match store.insert_with_id(Kind::Certificates, &doc, true) {
                Ok(id) => {
                    created_cert = Some(id);
                    id
                }
                Err(e) => {
                    rollback(store, created_host, None);
                    return Err(SetupError::Store(e));
                }
            }
        }
    };

    let ps = PanelSettings {
        domain: Some(domain.clone()),
        proxy_host_id: Some(host_id),
        certificate_id: Some(cert_id),
    };
    // Record the outgoing pair as previous (kept serving) when the
    // domain actually changes; same-domain re-setup keeps any
    // existing previous pair untouched.
    let domain_changed = current.domain.as_deref() != Some(domain.as_str());
    let apply = (|| -> Result<(), String> {
        if let Some((hid, original)) = &adopted_original {
            let mut doc = original.clone();
            normalize_managed_host_doc(&mut doc, &domain);
            if doc != *original {
                store.update(Kind::ProxyHosts, *hid, &doc, true)?;
            }
        }
        if domain_changed && current.domain.is_some() {
            store_previous_panel_settings(store, Some(&current))?;
        }
        store_panel_settings(store, Some(&ps))?;
        if readiness.is_valid_now() {
            attach_panel_certificate(store)?;
            if valid_due && !renewal_skipped {
                store.acme_enqueue_unique(cert_id, "renew", "panel domain renewal")?;
            }
            // New pair active: the previous pair may go.
            teardown_previous(store)?;
        } else {
            store.acme_enqueue_unique(cert_id, "renew", "panel domain setup")?;
        }
        store.write_snapshot()?;
        Ok(())
    })();
    if let Err(e) = apply {
        rollback(store, created_host, created_cert);
        return Err(SetupError::Store(e));
    }
    Ok(ps)
}

/// DELETE /api/panel-domain behavior: remove the managed host +
/// cert (current and previous) and clear the settings keys.
pub fn remove_panel_domain(store: &Store) -> Result<(), String> {
    let _guard = store.lock_mutations();
    let current = read_panel_settings(store);
    let previous = read_previous_panel_settings(store);
    store_panel_settings(store, None)?;
    store_previous_panel_settings(store, None)?;
    teardown(store, &current)?;
    teardown(store, &previous)?;
    store.write_snapshot()?;
    Ok(())
}

/// Bind the managed certificate to the managed host with Force SSL
/// — only when the certificate files are really usable for the
/// panel domain right now. Called from the ACME publish path and
/// from setup. On success the previous pair is torn down. Returns
/// true when the host doc changed. Snapshot refresh is the
/// caller's job (both call sites already write one).
pub fn attach_panel_certificate(store: &Store) -> Result<bool, String> {
    let _guard = store.lock_mutations();
    let ps = read_panel_settings(store);
    let (Some(domain), Some(host_id), Some(cert_id)) =
        (ps.domain.clone(), ps.proxy_host_id, ps.certificate_id)
    else {
        return Ok(false);
    };
    if !cert_readiness_for(store, cert_id, &domain).is_valid_now() {
        return Err(format!(
            "panel certificate {cert_id} is not usable for {domain} yet"
        ));
    }
    let Some(original) = store.get(Kind::ProxyHosts, host_id)? else {
        return Ok(false);
    };
    let mut doc = original.clone();
    let already = doc["certificate_id"].as_i64() == Some(cert_id)
        && doc["ssl_forced"].as_bool() == Some(true);
    if !already {
        doc["certificate_id"] = json!(cert_id);
        doc["ssl_forced"] = json!(true);
        doc["updated_at"] = json!(now_unix());
        let enabled = doc["enabled"].as_bool().unwrap_or(true);
        if !store.update_cas(Kind::ProxyHosts, host_id, &original, &doc, enabled)? {
            return Err("panel host changed concurrently during attach".to_string());
        }
    }
    teardown_previous(store)?;
    Ok(!already)
}

/// The GET /api/panel-domain response document. `active` requires
/// the attached certificate to be really usable (files), not just
/// a future stored expiry.
pub fn panel_domain_status(store: &Store) -> Value {
    let ps = read_panel_settings(store);
    let previous = read_previous_panel_settings(store);
    let Some(domain) = ps.domain.clone() else {
        return json!({
            "domain": null,
            "status": "unset",
            "proxy_host_id": ps.proxy_host_id,
            "certificate_id": ps.certificate_id,
            "expires_at": null,
            "error": null,
            "previous_domain": previous.domain,
        });
    };
    let readiness = ps
        .certificate_id
        .map(|id| cert_readiness_for(store, id, &domain))
        .unwrap_or(crate::certs::CertReadiness::NotValid);
    let expires_at = readiness
        .expires_at()
        .and_then(crate::acme::iso_to_unix)
        .or_else(|| {
            ps.certificate_id
                .and_then(|id| store.get(Kind::Certificates, id).ok().flatten())
                .and_then(|d| d["expires_at"].as_str().and_then(crate::acme::iso_to_unix))
        });
    let host_doc = ps
        .proxy_host_id
        .and_then(|id| store.get(Kind::ProxyHosts, id).ok().flatten());
    let attached = readiness.is_valid_now()
        && host_doc
            .as_ref()
            .map(|h| {
                h["certificate_id"].as_i64() == ps.certificate_id
                    && h["ssl_forced"].as_bool() == Some(true)
            })
            .unwrap_or(false);
    let latest = ps
        .certificate_id
        .and_then(|id| store.acme_latest_row(id).ok().flatten());
    let status = derive_status(
        Some(&domain),
        attached,
        latest.as_ref().map(|r| r.status.as_str()),
    );
    let error = if status == "failed" {
        latest
            .as_ref()
            .map(|r| r.detail.clone())
            .filter(|d| !d.is_empty())
    } else if matches!(readiness, crate::certs::CertReadiness::ValidDue { .. })
        && crate::acme::configured_email(store).is_err()
    {
        Some(
            "certificate is valid but inside the renewal window; renewal is not queued \
             because no ACME email is configured"
                .to_string(),
        )
    } else {
        None
    };
    json!({
        "domain": domain,
        "status": status,
        "proxy_host_id": ps.proxy_host_id,
        "certificate_id": ps.certificate_id,
        "expires_at": expires_at,
        "error": error,
        "previous_domain": previous.domain,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_store(tag: &str) -> (Store, PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("ppm-panel-test-{}-{}", tag, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = Store::open(&dir).unwrap();
        // Panel-domain setup queues issuance, so it requires a
        // valid ACME contact (see setup_refuses_without_acme_email).
        store
            .settings_put(&json!({"acme_email": "ops@example.com"}))
            .unwrap();
        (store, dir)
    }

    fn insert_host(store: &Store, domain: &str, forward_host: &str, forward_port: u16) -> i64 {
        let now = now_unix();
        let host = ProxyHost {
            id: 0,
            domain_names: vec![domain.to_string()],
            forward_scheme: "http".to_string(),
            forward_host: forward_host.to_string(),
            forward_port,
            certificate_id: None,
            ssl_forced: false,
            pending_certificate_id: None,
            pending_ssl_forced: None,
            pending_ssl_error: None,
            exploit_block_strict: false,
            branding_enabled: false,
            branding_title_from: String::new(),
            branding_title_to: String::new(),
            http2_support: true,
            hsts_enabled: false,
            block_exploits: true,
            websocket_support: true,
            access_list_id: None,
            locations: Vec::new(),
            error_pages: true,
            upstreams: Vec::new(),
            lb_algorithm: "round_robin".to_string(),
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
            created_at: now,
            updated_at: now,
            ..Default::default()
        };
        let doc = serde_json::to_value(&host).unwrap();
        let id = store.insert(Kind::ProxyHosts, &doc, true).unwrap();
        store.patch_id(Kind::ProxyHosts, id).unwrap();
        id
    }

    #[test]
    fn domain_validation_accepts_and_rejects() {
        assert_eq!(
            normalize_domain("ppm.example.com").unwrap(),
            "ppm.example.com"
        );
        assert_eq!(
            normalize_domain("  PPM.Example.COM ").unwrap(),
            "ppm.example.com"
        );
        assert!(normalize_domain("a.b.example.co.uk").is_ok());
        for bad in [
            "",
            "localhost",
            "bad_domain.com",
            "-bad.com",
            "exa mple.com",
            "*.example.com",
            "127.0.0.1",
            "::1",
        ] {
            assert!(
                matches!(normalize_domain(bad), Err(SetupError::InvalidDomain)),
                "{bad} must be rejected"
            );
        }
    }

    #[test]
    fn status_derivation_matrix() {
        assert_eq!(derive_status(None, false, None), "unset");
        assert_eq!(derive_status(None, true, Some("failed")), "unset");
        assert_eq!(derive_status(Some("x.com"), true, None), "active");
        assert_eq!(derive_status(Some("x.com"), true, Some("failed")), "active");
        assert_eq!(
            derive_status(Some("x.com"), false, Some("failed")),
            "failed"
        );
        assert_eq!(
            derive_status(Some("x.com"), false, Some("queued")),
            "pending"
        );
        assert_eq!(derive_status(Some("x.com"), false, None), "pending");
    }

    #[test]
    fn adoption_rule() {
        assert_eq!(adoption_decision(None), AdoptDecision::Create);
        assert_eq!(adoption_decision(Some(81)), AdoptDecision::Adopt);
        assert_eq!(adoption_decision(Some(8080)), AdoptDecision::Conflict);
        assert_eq!(adoption_decision(Some(443)), AdoptDecision::Conflict);
    }

    #[test]
    fn setup_creates_host_cert_settings_and_queues_issuance() {
        let (store, dir) = temp_store("setup");
        let ps = setup_panel_domain(&store, "ppm.example.com").unwrap();
        let host_id = ps.proxy_host_id.unwrap();
        let cert_id = ps.certificate_id.unwrap();

        let host = store.get(Kind::ProxyHosts, host_id).unwrap().unwrap();
        assert_eq!(host["forward_host"], json!("127.0.0.1"));
        assert_eq!(host["forward_port"], json!(81));
        assert_eq!(host["ssl_forced"], json!(false));
        assert_eq!(host["certificate_id"], Value::Null);

        let cert = store.get(Kind::Certificates, cert_id).unwrap().unwrap();
        assert_eq!(cert["provider"], json!("letsencrypt"));
        assert_eq!(cert["auto_renew"], json!(true));
        assert_eq!(cert["domain_names"], json!(["ppm.example.com"]));

        // Settings keys persisted inside the settings document.
        let settings = store.settings_get().unwrap();
        assert_eq!(settings["panel_domain"], json!("ppm.example.com"));
        assert_eq!(settings["panel_proxy_host_id"], json!(host_id));
        assert_eq!(settings["panel_certificate_id"], json!(cert_id));

        // Issuance queued on the ACME request queue; status pending.
        let req = store.acme_latest_row(cert_id).unwrap().unwrap();
        assert_eq!(req.status, "queued");
        let view = panel_domain_status(&store);
        assert_eq!(view["status"], json!("pending"));
        assert_eq!(view["domain"], json!("ppm.example.com"));
        assert_eq!(view["expires_at"], Value::Null);
        assert_eq!(view["error"], Value::Null);

        // The snapshot marks the managed host for the data plane.
        assert_eq!(store.build_snapshot().panel_proxy_host_id, Some(host_id));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn setup_refuses_without_acme_email_and_touches_nothing() {
        if std::env::var("PPM_ACME_EMAIL").is_ok_and(|v| !v.trim().is_empty()) {
            return; // env provides the contact; nothing to refuse
        }
        let (store, dir) = temp_store("no-email");
        store.settings_put(&json!({})).unwrap();
        let r = setup_panel_domain(&store, "ppm.example.com");
        assert!(matches!(r, Err(SetupError::AcmeEmail(_))), "{r:?}");
        assert_eq!(store.count(Kind::ProxyHosts).unwrap(), 0);
        assert_eq!(store.count(Kind::Certificates).unwrap(), 0);
        assert_eq!(read_panel_settings(&store).domain, None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn setup_adopts_existing_port81_host() {
        let (store, dir) = temp_store("adopt");
        let existing = insert_host(&store, "ppm.example.com", "172.17.0.1", 81);
        // Give the adopted host every shape that must not survive
        // adoption: extra domain, location, pool, geo rule, access
        // list, https scheme, disabled.
        let mut doc = store.get(Kind::ProxyHosts, existing).unwrap().unwrap();
        doc["domain_names"] = json!(["ppm.example.com", "other.example.com"]);
        doc["forward_scheme"] = json!("https");
        doc["locations"] = json!([{
            "path": "/x", "forward_scheme": "http",
            "forward_host": "10.0.0.9", "forward_port": 9000
        }]);
        doc["upstreams"] = json!([{"host": "10.0.0.9", "port": 9000, "weight": 1}]);
        doc["geo_rules"] = json!([{"countries": ["IR"], "host": "10.0.0.9", "port": 9000}]);
        doc["access_list_id"] = json!(42);
        store.update(Kind::ProxyHosts, existing, &doc, false).unwrap();
        let ps = setup_panel_domain(&store, "ppm.example.com").unwrap();
        assert_eq!(ps.proxy_host_id, Some(existing));
        assert_eq!(store.count(Kind::ProxyHosts).unwrap(), 1);
        let host = store.get(Kind::ProxyHosts, existing).unwrap().unwrap();
        assert_eq!(host["domain_names"], json!(["ppm.example.com"]));
        assert_eq!(host["forward_scheme"], json!("http"));
        assert_eq!(host["forward_host"], json!("127.0.0.1"));
        assert_eq!(host["forward_port"], json!(81));
        assert_eq!(host["locations"], json!([]));
        assert_eq!(host["upstreams"], json!([]));
        assert_eq!(host["geo_rules"], json!([]));
        assert_eq!(host["access_list_id"], Value::Null);
        assert_eq!(host["enabled"], json!(true));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn setup_conflicts_when_domain_forwards_elsewhere() {
        let (store, dir) = temp_store("conflict");
        insert_host(&store, "ppm.example.com", "10.0.0.5", 8080);
        let r = setup_panel_domain(&store, "ppm.example.com");
        assert!(matches!(r, Err(SetupError::DomainInUse)));
        // Nothing was persisted as managed.
        assert_eq!(read_panel_settings(&store).domain, None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn attach_after_issuance_makes_status_active() {
        let (store, dir) = temp_store("attach");
        // Fixture A is a real usable pair for a.example.com.
        let ps = setup_panel_domain(&store, "a.example.com").unwrap();
        let cert_id = ps.certificate_id.unwrap();
        // A future expires_at on the record alone must NOT attach:
        // readiness comes from the files.
        let mut cert = store.get(Kind::Certificates, cert_id).unwrap().unwrap();
        cert["expires_at"] = json!("2099-01-01T00:00:00Z");
        store
            .update(Kind::Certificates, cert_id, &cert, true)
            .unwrap();
        assert!(attach_panel_certificate(&store).is_err());
        assert_ne!(panel_domain_status(&store)["status"], json!("active"));
        // Simulate a completed issuance: real pair on disk.
        std::fs::create_dir_all(dir.join("certs")).unwrap();
        std::fs::write(
            dir.join(format!("certs/{cert_id}.crt")),
            crate::fixtures::CERT_A,
        )
        .unwrap();
        std::fs::write(
            dir.join(format!("certs/{cert_id}.key")),
            crate::fixtures::KEY_A,
        )
        .unwrap();
        assert!(attach_panel_certificate(&store).unwrap());
        let host = store
            .get(Kind::ProxyHosts, ps.proxy_host_id.unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(host["certificate_id"], json!(cert_id));
        assert_eq!(host["ssl_forced"], json!(true));
        // Idempotent: a second attach changes nothing.
        assert!(!attach_panel_certificate(&store).unwrap());

        let view = panel_domain_status(&store);
        assert_eq!(view["status"], json!("active"));
        assert!(view["expires_at"].as_i64().unwrap() > now_unix());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn failed_acme_request_surfaces_as_failed_status() {
        let (store, dir) = temp_store("failed");
        let ps = setup_panel_domain(&store, "ppm.example.com").unwrap();
        let req = store
            .acme_latest_row(ps.certificate_id.unwrap())
            .unwrap()
            .unwrap();
        store
            .acme_set(req.id, "failed", "CA rejected the order", 0)
            .unwrap();
        let view = panel_domain_status(&store);
        assert_eq!(view["status"], json!("failed"));
        assert_eq!(view["error"], json!("CA rejected the order"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn changing_domain_keeps_previous_until_new_attaches() {
        let (store, dir) = temp_store("change");
        let first = setup_panel_domain(&store, "old.example.com").unwrap();
        let second = setup_panel_domain(&store, "a.example.com").unwrap();
        // Previous pair still exists and serves while the new
        // certificate is pending; both hosts are panel hosts in
        // the snapshot (loopback exemption).
        assert!(store
            .get(Kind::ProxyHosts, first.proxy_host_id.unwrap())
            .unwrap()
            .is_some());
        assert!(store
            .get(Kind::Certificates, first.certificate_id.unwrap())
            .unwrap()
            .is_some());
        let snap = store.build_snapshot();
        assert!(snap.is_panel_host(first.proxy_host_id.unwrap()));
        assert!(snap.is_panel_host(second.proxy_host_id.unwrap()));
        assert_eq!(
            read_previous_panel_settings(&store).domain.as_deref(),
            Some("old.example.com")
        );
        assert_eq!(
            panel_domain_status(&store)["previous_domain"],
            json!("old.example.com")
        );
        // New issuance lands (fixture A) and attaches: only now is
        // the previous pair torn down.
        let cert_id = second.certificate_id.unwrap();
        std::fs::create_dir_all(dir.join("certs")).unwrap();
        std::fs::write(
            dir.join(format!("certs/{cert_id}.crt")),
            crate::fixtures::CERT_A,
        )
        .unwrap();
        std::fs::write(
            dir.join(format!("certs/{cert_id}.key")),
            crate::fixtures::KEY_A,
        )
        .unwrap();
        assert!(attach_panel_certificate(&store).unwrap());
        assert!(store
            .get(Kind::ProxyHosts, first.proxy_host_id.unwrap())
            .unwrap()
            .is_none());
        assert!(store
            .get(Kind::Certificates, first.certificate_id.unwrap())
            .unwrap()
            .is_none());
        assert_eq!(read_previous_panel_settings(&store).domain, None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
