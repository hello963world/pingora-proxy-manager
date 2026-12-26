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

/// Merge the panel keys into the settings document (other settings are
/// preserved); `None` removes the keys entirely.
fn store_panel_settings(store: &Store, ps: Option<&PanelSettings>) -> Result<(), String> {
    let mut s = store.settings_get()?;
    if !s.is_object() {
        s = json!({});
    }
    {
        let obj = s.as_object_mut().expect("settings doc is an object");
        match ps {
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
    }
    store.settings_put(&s)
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
/// adopt it when it forwards to the admin port (81, any host), refuse
/// when it forwards anywhere else, create a fresh host when no existing
/// host contains the domain.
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
    Store(String),
}

impl From<String> for SetupError {
    fn from(e: String) -> Self {
        SetupError::Store(e)
    }
}

/// Delete the managed host and cert recorded in `ps` (whichever exist).
/// Host first, so the cert is never deleted from under a live host;
/// cert files are removed with the record, mirroring the public
/// certificate delete handler.
fn teardown(store: &Store, ps: &PanelSettings) -> Result<(), String> {
    if let Some(hid) = ps.proxy_host_id {
        store.delete(Kind::ProxyHosts, hid)?;
    }
    if let Some(cid) = ps.certificate_id {
        store.delete(Kind::Certificates, cid)?;
        let _ = std::fs::remove_file(store.data_dir.join(format!("certs/{cid}.crt")));
        let _ = std::fs::remove_file(store.data_dir.join(format!("certs/{cid}.key")));
    }
    Ok(())
}

/// Full PUT /api/panel-domain behavior: validate, tear down the old
/// managed pair when the domain changes, find-or-create the managed
/// host + certificate, persist the settings keys, then either attach
/// an already-issued cert immediately or queue issuance on the ACME
/// request queue (the same path the renew endpoint uses).
pub fn setup_panel_domain(store: &Store, raw_domain: &str) -> Result<PanelSettings, SetupError> {
    let domain = normalize_domain(raw_domain)?;
    let current = read_panel_settings(store);
    if current.domain.as_deref() != Some(domain.as_str()) {
        teardown(store, &current)?;
    }

    // Managed proxy host: find-or-create.
    let hosts: Vec<ProxyHost> = store
        .list(Kind::ProxyHosts)?
        .into_iter()
        .filter_map(|v| serde_json::from_value(v).ok())
        .collect();
    let existing_port = hosts
        .iter()
        .find(|h| h.domain_names.iter().any(|d| d.eq_ignore_ascii_case(&domain)))
        .map(|h| h.forward_port);
    let host_id = match adoption_decision(existing_port) {
        AdoptDecision::Conflict => return Err(SetupError::DomainInUse),
        AdoptDecision::Adopt => hosts
            .iter()
            .find(|h| h.domain_names.iter().any(|d| d.eq_ignore_ascii_case(&domain)))
            .map(|h| h.id)
            .expect("adoption decision implies a host exists"),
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
                geo_rules: Vec::new(),
                ddos_protection: true,
                ddos_rate_per_minute: None,
                bot_protection: false,
                compression_enabled: true,
                cache_headers_enabled: true,
                enabled: true,
                created_at: now,
                updated_at: now,
            };
            let doc = serde_json::to_value(&host).map_err(|e| e.to_string())?;
            let id = store.insert(Kind::ProxyHosts, &doc, true)?;
            store.patch_id(Kind::ProxyHosts, id)?;
            id
        }
    };

    // Managed certificate: find-or-create a Let's Encrypt record whose
    // names cover the domain.
    let certs: Vec<Certificate> = store
        .list(Kind::Certificates)?
        .into_iter()
        .filter_map(|v| serde_json::from_value(v).ok())
        .collect();
    let cert_id = match certs.iter().find(|c| {
        c.provider == "letsencrypt"
            && c.domain_names.iter().any(|d| d.eq_ignore_ascii_case(&domain))
    }) {
        Some(c) => c.id,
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
                created_at: now,
                updated_at: now,
            };
            let doc = serde_json::to_value(&cert).map_err(|e| e.to_string())?;
            let id = store.insert(Kind::Certificates, &doc, true)?;
            store.patch_id(Kind::Certificates, id)?;
            id
        }
    };

    let ps = PanelSettings {
        domain: Some(domain),
        proxy_host_id: Some(host_id),
        certificate_id: Some(cert_id),
    };
    store_panel_settings(store, Some(&ps))?;

    // Already issued and still valid -> attach now, no new issuance.
    // Otherwise queue issuance unless one is already in flight.
    let cert_doc = store.get(Kind::Certificates, cert_id)?;
    let issued = cert_doc
        .as_ref()
        .and_then(|d| d["expires_at"].as_str())
        .and_then(crate::acme::iso_to_unix)
        .map(|exp| exp > now_unix())
        .unwrap_or(false);
    if issued {
        attach_panel_certificate(store)?;
    } else if !store.acme_has_active(cert_id)? {
        store.acme_enqueue(cert_id, "renew", "panel domain setup")?;
    }
    store.write_snapshot()?;
    Ok(ps)
}

/// DELETE /api/panel-domain behavior: remove the managed host + cert
/// and clear the settings keys.
pub fn remove_panel_domain(store: &Store) -> Result<(), String> {
    let current = read_panel_settings(store);
    teardown(store, &current)?;
    store_panel_settings(store, None)?;
    store.write_snapshot()?;
    Ok(())
}

/// Bind the managed certificate to the managed host with Force SSL.
/// Called from the ACME publish path after an issuance completes, and
/// directly from setup when the cert is already issued. Returns true
/// when the host doc changed. Snapshot refresh is the caller's job
/// (both call sites already write one).
pub fn attach_panel_certificate(store: &Store) -> Result<bool, String> {
    let ps = read_panel_settings(store);
    let (Some(host_id), Some(cert_id)) = (ps.proxy_host_id, ps.certificate_id) else {
        return Ok(false);
    };
    let Some(mut doc) = store.get(Kind::ProxyHosts, host_id)? else {
        return Ok(false);
    };
    if doc["certificate_id"].as_i64() == Some(cert_id)
        && doc["ssl_forced"].as_bool() == Some(true)
    {
        return Ok(false);
    }
    doc["certificate_id"] = json!(cert_id);
    doc["ssl_forced"] = json!(true);
    doc["updated_at"] = json!(now_unix());
    let enabled = doc["enabled"].as_bool().unwrap_or(true);
    store.update(Kind::ProxyHosts, host_id, &doc, enabled)?;
    Ok(true)
}

/// The GET /api/panel-domain response document.
pub fn panel_domain_status(store: &Store) -> Value {
    let ps = read_panel_settings(store);
    let Some(domain) = ps.domain.clone() else {
        return json!({
            "domain": null,
            "status": "unset",
            "proxy_host_id": ps.proxy_host_id,
            "certificate_id": ps.certificate_id,
            "expires_at": null,
            "error": null,
        });
    };
    let cert_doc = ps
        .certificate_id
        .and_then(|id| store.get(Kind::Certificates, id).ok().flatten());
    let expires_at = cert_doc
        .as_ref()
        .and_then(|d| d["expires_at"].as_str())
        .and_then(crate::acme::iso_to_unix);
    let issued = expires_at.map(|exp| exp > now_unix()).unwrap_or(false);
    let host_doc = ps
        .proxy_host_id
        .and_then(|id| store.get(Kind::ProxyHosts, id).ok().flatten());
    let attached = host_doc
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
        issued && attached,
        latest.as_ref().map(|r| r.status.as_str()),
    );
    let error = if status == "failed" {
        latest
            .as_ref()
            .map(|r| r.detail.clone())
            .filter(|d| !d.is_empty())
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
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_store(tag: &str) -> (Store, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "ppm-panel-test-{}-{}",
            tag,
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        (Store::open(&dir).unwrap(), dir)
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
            geo_rules: Vec::new(),
                ddos_protection: true,
                ddos_rate_per_minute: None,
                bot_protection: false,
                compression_enabled: true,
                cache_headers_enabled: true,
            enabled: true,
            created_at: now,
            updated_at: now,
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
        assert_eq!(derive_status(Some("x.com"), false, Some("failed")), "failed");
        assert_eq!(derive_status(Some("x.com"), false, Some("queued")), "pending");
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
    fn setup_adopts_existing_port81_host() {
        let (store, dir) = temp_store("adopt");
        let existing = insert_host(&store, "ppm.example.com", "172.17.0.1", 81);
        let ps = setup_panel_domain(&store, "ppm.example.com").unwrap();
        assert_eq!(ps.proxy_host_id, Some(existing));
        assert_eq!(store.count(Kind::ProxyHosts).unwrap(), 1);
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
        let ps = setup_panel_domain(&store, "ppm.example.com").unwrap();
        let cert_id = ps.certificate_id.unwrap();
        // Simulate a completed issuance: the cert record gains a
        // future expires_at (as acme publish writes it).
        let mut cert = store.get(Kind::Certificates, cert_id).unwrap().unwrap();
        cert["expires_at"] = json!("2099-01-01T00:00:00Z");
        store.update(Kind::Certificates, cert_id, &cert, true).unwrap();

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
    fn changing_domain_tears_down_old_pair() {
        let (store, dir) = temp_store("change");
        let first = setup_panel_domain(&store, "old.example.com").unwrap();
        let second = setup_panel_domain(&store, "new.example.com").unwrap();
        assert!(store
            .get(Kind::ProxyHosts, first.proxy_host_id.unwrap())
            .unwrap()
            .is_none());
        assert!(store
            .get(Kind::Certificates, first.certificate_id.unwrap())
            .unwrap()
            .is_none());
        assert!(store
            .get(Kind::ProxyHosts, second.proxy_host_id.unwrap())
            .unwrap()
            .is_some());
        assert_eq!(read_panel_settings(&store).domain.as_deref(), Some("new.example.com"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn remove_clears_everything() {
        let (store, dir) = temp_store("remove");
        let ps = setup_panel_domain(&store, "ppm.example.com").unwrap();
        remove_panel_domain(&store).unwrap();
        assert!(store
            .get(Kind::ProxyHosts, ps.proxy_host_id.unwrap())
            .unwrap()
            .is_none());
        assert!(store
            .get(Kind::Certificates, ps.certificate_id.unwrap())
            .unwrap()
            .is_none());
        let settings = store.settings_get().unwrap();
        assert_eq!(settings["panel_domain"], Value::Null);
        let view = panel_domain_status(&store);
        assert_eq!(view["status"], json!("unset"));
        assert_eq!(view["domain"], Value::Null);
        assert_eq!(store.build_snapshot().panel_proxy_host_id, None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
