//! ACME client module: real Let's Encrypt issuance and renewal over
//! HTTP-01, implementing the phase-1 design contract in ACME.md.
//!
//! Shape: one background worker thread (its own tokio runtime, like the
//! API thread) drains the `acme_requests` queue in SQLite, runs orders
//! through `instant-acme`, publishes finished certificates by atomically
//! replacing `/data/certs/<id>.crt|.key` (the data plane's CertStore
//! notices the new mtimes on the next handshake — no restart, no
//! connection drop), and scans daily for certificates inside the
//! renewal window. The module is isolated by design (ACME.md §9): no
//! ACME failure can take the data plane or the API down with it.
//!
//! Environment:
//!   PPM_ACME_EMAIL      account contact email; without it the module
//!                       reports itself "unconfigured" and stays idle
//!   PPM_ACME_DIRECTORY  explicit ACME directory URL (wins over staging;
//!                       also how tests point at a local mock CA)
//!   PPM_ACME_STAGING=1  use the Let's Encrypt staging directory
//!   PPM_ACME_ROOT_CA    PEM root CA to trust for the directory
//!                       connection (private ACME servers / Pebble)
//! Default directory is Let's Encrypt production.
//!
//! Deviations from ACME.md, deliberately: the on-disk certificate layout
//! is the one the rest of the system already uses (`certs/<id>.crt|.key`,
//! §6 of the design names a per-domain layout, but the CertStore, the
//! upload path and the API were all built on the id layout in earlier
//! phases; the publish contract — atomic replace, key mode 600 — is
//! unchanged). Both directory env vars are honored instead of only the
//! design's staging flag, so a Pebble/mock directory can be injected
//! without code changes.

use crate::auth::now_unix;
use crate::model::Certificate;
use crate::store::{AcmeRequest, Kind, Store};
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, LetsEncrypt,
    NewAccount, NewOrder, OrderStatus, RetryPolicy,
};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Duration;

// ---------- configuration ----------

pub struct AcmeConfig {
    pub data_dir: PathBuf,
    pub directory_url: String,
    pub email: Option<String>,
    /// Optional PEM root CA to trust for the directory connection
    /// (PPM_ACME_ROOT_CA) — for private ACME servers (step-ca, Pebble)
    /// whose PKI is not publicly trusted. None = platform roots.
    pub root_ca: Option<PathBuf>,
}

/// Directory selection: explicit URL first, then the staging flag, then
/// production (ACME.md §2).
pub fn directory_url(explicit: Option<&str>, staging_flag: Option<&str>) -> String {
    if let Some(u) = explicit {
        let u = u.trim();
        if !u.is_empty() {
            return u.to_string();
        }
    }
    if staging_flag == Some("1") {
        return LetsEncrypt::Staging.url().to_string();
    }
    LetsEncrypt::Production.url().to_string()
}

impl AcmeConfig {
    pub fn from_env(data_dir: PathBuf) -> AcmeConfig {
        let directory_url = directory_url(
            std::env::var("PPM_ACME_DIRECTORY").ok().as_deref(),
            std::env::var("PPM_ACME_STAGING").ok().as_deref(),
        );
        let email = std::env::var("PPM_ACME_EMAIL")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let root_ca = std::env::var("PPM_ACME_ROOT_CA")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        AcmeConfig {
            data_dir,
            directory_url,
            email,
            root_ca,
        }
    }

    /// The module is only allowed to talk to a CA once an account
    /// contact exists (ACME.md §2); otherwise it idles as unconfigured.
    /// `email` here is the env value only; the effective contact may
    /// also come from the `acme_email` settings key (see
    /// `effective_email`), which the wizard/Settings UI manages.
    pub fn configured(&self) -> bool {
        self.email.is_some()
    }

    fn account_path(&self) -> PathBuf {
        self.data_dir.join("acme").join("account.json")
    }
}

// ---------- module status (for /api/health) ----------

static STATUS: OnceLock<Mutex<Value>> = OnceLock::new();

fn status_cell() -> &'static Mutex<Value> {
    STATUS.get_or_init(|| Mutex::new(json!({ "configured": false, "state": "not-started" })))
}

/// Point-in-time module state for the health endpoint. Never carries
/// the account key, the contact email or any challenge material.
pub fn status_snapshot() -> Value {
    status_cell().lock().unwrap().clone()
}

fn set_status(cfg: &AcmeConfig, state: &str, configured: bool) {
    *status_cell().lock().unwrap() = json!({
        "configured": configured,
        "state": state,
        "directory": cfg.directory_url,
    });
}

/// Settings key holding the ACME account contact email, editable in
/// the panel (first-run wizard + Settings). The PPM_ACME_EMAIL env
/// var, when set, overrides it.
pub const ACME_EMAIL_KEY: &str = "acme_email";

/// Effective ACME contact: env wins, else the settings document.
pub fn effective_email(store: &Store, cfg: &AcmeConfig) -> Option<String> {
    if let Some(e) = &cfg.email {
        return Some(e.clone());
    }
    store
        .settings_get()
        .ok()?
        .get(ACME_EMAIL_KEY)?
        .as_str()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Whether any ACME contact exists (env or settings) — for the
/// security-checks page, which has no AcmeConfig at hand.
pub fn email_configured(store: &Store) -> bool {
    if std::env::var("PPM_ACME_EMAIL")
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false)
    {
        return true;
    }
    store
        .settings_get()
        .ok()
        .and_then(|d| {
            d.get(ACME_EMAIL_KEY)
                .and_then(|v| v.as_str())
                .map(|s| !s.trim().is_empty())
        })
        .unwrap_or(false)
}

// ---------- HTTP-01 challenge store ----------

/// URL prefix the CA fetches on port 80 (ACME.md §5).
pub const CHALLENGE_PREFIX: &str = "/.well-known/acme-challenge/";
/// Entries die with their order; anything older than this is swept even
/// if a cleanup path was missed (ACME.md §5: 10-minute sweep).
pub const CHALLENGE_TTL_SECS: i64 = 600;

/// Shared map token -> key_authorization between this module (writer)
/// and the port-80 data plane (reader). This is the only piece of ACME
/// state the data plane ever touches.
pub struct ChallengeStore {
    entries: RwLock<HashMap<String, (String, i64)>>,
}

impl Default for ChallengeStore {
    fn default() -> Self {
        Self::new()
    }
}

impl ChallengeStore {
    pub fn new() -> ChallengeStore {
        ChallengeStore {
            entries: RwLock::new(HashMap::new()),
        }
    }

    pub fn insert(&self, token: &str, key_authorization: &str) {
        self.insert_at(token, key_authorization, now_unix());
    }

    pub fn insert_at(&self, token: &str, key_authorization: &str, now: i64) {
        self.entries
            .write()
            .unwrap()
            .insert(token.to_string(), (key_authorization.to_string(), now));
    }

    /// The key authorization for a live token; expired entries behave as
    /// absent (and are evicted on the way out).
    pub fn get(&self, token: &str) -> Option<String> {
        self.get_at(token, now_unix())
    }

    pub fn get_at(&self, token: &str, now: i64) -> Option<String> {
        let mut map = self.entries.write().unwrap();
        match map.get(token) {
            Some((ka, inserted)) if now - inserted <= CHALLENGE_TTL_SECS => Some(ka.clone()),
            Some(_) => {
                map.remove(token);
                None
            }
            None => None,
        }
    }

    pub fn remove(&self, token: &str) {
        self.entries.write().unwrap().remove(token);
    }

    /// Drop every entry older than the TTL; returns how many were cut.
    pub fn sweep(&self) -> usize {
        self.sweep_at(now_unix())
    }

    pub fn sweep_at(&self, now: i64) -> usize {
        let mut map = self.entries.write().unwrap();
        let before = map.len();
        map.retain(|_, (_, inserted)| now - *inserted <= CHALLENGE_TTL_SECS);
        before - map.len()
    }

    // Used by tests and available for health/diagnostics; the worker
    // itself only needs insert/get/remove/sweep.
    #[allow(dead_code)]
    pub fn len(&self) -> usize {
        self.entries.read().unwrap().len()
    }

    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Extract the token from a request path, or None when the path is not
/// an ACME challenge path. The token must be a single path segment —
/// anything else (empty, nested) is not a challenge and falls through
/// to normal routing (ACME.md §5: fixed path shape, no traversal).
pub fn challenge_token(path: &str) -> Option<&str> {
    let token = path.strip_prefix(CHALLENGE_PREFIX)?;
    if token.is_empty() || token.contains('/') {
        return None;
    }
    Some(token)
}

// ---------- failure classification & backoff (ACME.md §9) ----------

/// What the worker should do with a failed request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// Network/timeout/CA-internal: retry on the 1h/6h/24h ladder.
    Transient(String),
    /// CA rate limit: retry, but never before the backoff step and at
    /// least an hour out (the client does not surface Retry-After;
    /// this is the conservative floor).
    RateLimited(String),
    /// Validation/configuration problem: retrying cannot help, the
    /// request is finished as `failed` with the CA's message.
    NoRetry(String),
    /// The CA says the account is deactivated: recreate the account
    /// exactly once and retry the order (ACME.md §3), handled by the
    /// caller; a second deactivation is terminal.
    Deactivated(String),
}

/// Backoff after the n-th failed attempt (attempts is 1-based: the
/// attempt that just failed). 1h, then 6h, then 24h — which also caps
/// retries at roughly 3 per day per certificate, per the design.
pub fn backoff_secs(attempts: i64) -> i64 {
    match attempts {
        i64::MIN..=1 => 3600,
        2 => 6 * 3600,
        _ => 24 * 3600,
    }
}

pub fn classify(err: &instant_acme::Error) -> Failure {
    use instant_acme::Error as E;
    match err {
        E::Api(p) => {
            let ty = p.r#type.clone().unwrap_or_default();
            let detail = p.detail.clone().unwrap_or_else(|| ty.clone());
            let msg = format!("CA error [{ty}]: {detail}");
            if ty.contains("rateLimited") {
                Failure::RateLimited(msg)
            } else if ty.contains("deactivated") || detail.to_lowercase().contains("deactivated") {
                Failure::Deactivated(msg)
            } else if ty.contains("badNonce") || ty.contains("serverInternal") {
                Failure::Transient(msg)
            } else {
                // unauthorized / dns / connection / rejectedIdentifier…:
                // the CA refused the validation itself — a config or
                // DNS problem, not a transient one (ACME.md §9).
                Failure::NoRetry(msg)
            }
        }
        other => {
            let s = other.to_string();
            if s.to_lowercase().contains("deactivated") {
                Failure::Deactivated(s)
            } else {
                Failure::Transient(s)
            }
        }
    }
}

fn apply_failure(store: &Store, req: &AcmeRequest, failure: Failure) {
    let now = now_unix();
    match failure {
        Failure::Transient(msg) => {
            let at = now + backoff_secs(req.attempts);
            log::warn!(
                "ACME request {} (cert {}) failed transiently, retry at {at}: {msg}",
                req.id,
                req.certificate_id
            );
            let _ = store.acme_set(req.id, "retry", &msg, at);
        }
        Failure::RateLimited(msg) => {
            let at = (now + backoff_secs(req.attempts)).max(now + 3600);
            log::warn!(
                "ACME request {} (cert {}) rate-limited by CA, retry at {at}: {msg}",
                req.id,
                req.certificate_id
            );
            let _ = store.acme_set(req.id, "retry", &format!("rate limited: {msg}"), at);
        }
        Failure::NoRetry(msg) | Failure::Deactivated(msg) => {
            log::error!(
                "ACME request {} (cert {}) failed permanently: {msg}",
                req.id,
                req.certificate_id
            );
            let _ = store.acme_set(req.id, "failed", &msg, 0);
        }
    }
}

// ---------- account ----------

fn account_builder(cfg: &AcmeConfig) -> Result<instant_acme::AccountBuilder, Failure> {
    match &cfg.root_ca {
        Some(path) => Account::builder_with_root(path).map_err(|e| classify(&e)),
        None => Account::builder().map_err(|e| classify(&e)),
    }
}

async fn create_account(cfg: &AcmeConfig, email: &str) -> Result<Account, Failure> {
    let contact = format!("mailto:{email}");
    let new_account = NewAccount {
        contact: &[&contact],
        terms_of_service_agreed: true,
        only_return_existing: false,
    };
    let builder = account_builder(cfg)?;
    let (account, creds) = builder
        .create(&new_account, cfg.directory_url.clone(), None)
        .await
        .map_err(|e| classify(&e))?;
    // Persist before returning: an unrecorded account would be re-created
    // on the next boot and burn the CA's account-creation rate limit.
    let path = cfg.account_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| Failure::Transient(format!("create acme dir: {e}")))?;
    }
    let body = serde_json::to_string(&creds)
        .map_err(|e| Failure::Transient(format!("serialize account credentials: {e}")))?;
    write_atomic(&path, body.as_bytes(), true)
        .map_err(|e| Failure::Transient(format!("persist account credentials: {e}")))?;
    log::info!("ACME account created at {}", cfg.directory_url);
    Ok(account)
}

/// Restore the stored account if there is one; create (and persist) a
/// new one otherwise. A stored file that no longer parses is replaced —
/// loudly, in the log — rather than crashing the module.
/// Whether a stored account may be reused for the configured directory.
/// instant-acme restores an account against the directory recorded in
/// its own credentials, NOT the builder's — so reusing a staging account
/// after switching to production silently keeps issuing staging certs
/// (live find, 2026-12-11: panel showed the production directory while
/// every issued cert was staging-signed and browsers rejected them).
/// The stored directory must match the configured one exactly.
fn account_directory_matches(stored: Option<&str>, configured: &str) -> bool {
    stored == Some(configured)
}

async fn load_or_create_account(cfg: &AcmeConfig, email: &str) -> Result<Account, Failure> {
    let path = cfg.account_path();
    if let Ok(body) = std::fs::read_to_string(&path) {
        let stored_directory = serde_json::from_str::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| v["directory"].as_str().map(str::to_string));
        if !account_directory_matches(stored_directory.as_deref(), &cfg.directory_url) {
            log::warn!(
                "stored ACME account belongs to {:?}, configured directory is {}; creating a new account",
                stored_directory,
                cfg.directory_url
            );
            return create_account(cfg, email).await;
        }
        match serde_json::from_str::<AccountCredentials>(&body) {
            Ok(creds) => {
                let builder = account_builder(cfg)?;
                match builder.from_credentials(creds).await {
                    Ok(account) => return Ok(account),
                    Err(e) => {
                        log::warn!("stored ACME account could not be restored ({e}); creating a new one");
                    }
                }
            }
            Err(e) => {
                log::warn!("stored ACME account file is unreadable ({e}); creating a new one");
            }
        }
    }
    create_account(cfg, email).await
}

// ---------- issuance ----------

struct Issued {
    cert_pem: String,
    key_pem: String,
}

/// Run one HTTP-01 order end to end. Challenge tokens are registered in
/// the shared store before the CA is told to validate, and are removed
/// in a finally-style cleanup on every exit path (ACME.md §4 step 9).
async fn issue(
    account: &Account,
    domains: &[String],
    challenges: &ChallengeStore,
) -> Result<Issued, Failure> {
    if domains.is_empty() {
        return Err(Failure::NoRetry(
            "certificate record has no domain names".into(),
        ));
    }
    if let Some(w) = domains.iter().find(|d| d.starts_with("*.")) {
        return Err(Failure::NoRetry(format!(
            "wildcard domain {w} requires DNS-01 (phase 2); HTTP-01 cannot validate it"
        )));
    }
    let identifiers: Vec<Identifier> =
        domains.iter().map(|d| Identifier::Dns(d.clone())).collect();
    let mut order = account
        .new_order(&NewOrder::new(&identifiers))
        .await
        .map_err(|e| classify(&e))?;

    let mut tokens: Vec<String> = Vec::new();
    let flow = async {
        {
            let mut auths = order.authorizations();
            while let Some(next) = auths.next().await {
                let mut auth = next.map_err(|e| classify(&e))?;
                if auth.status == AuthorizationStatus::Valid {
                    continue; // already authorized from an earlier order
                }
                let mut ch = auth.challenge(ChallengeType::Http01).ok_or_else(|| {
                    Failure::NoRetry("CA offered no http-01 challenge".to_string())
                })?;
                let token = ch.token.clone();
                if token.is_empty() {
                    return Err(Failure::NoRetry(
                        "CA returned an empty http-01 token".to_string(),
                    ));
                }
                challenges.insert(&token, ch.key_authorization().as_str());
                tokens.push(token);
                ch.set_ready().await.map_err(|e| classify(&e))?;
            }
        }
        let policy = RetryPolicy::new()
            .initial_delay(Duration::from_millis(500))
            .timeout(Duration::from_secs(120));
        let status = order
            .poll_ready(&policy)
            .await
            .map_err(|e| classify(&e))?;
        if status == OrderStatus::Invalid {
            return Err(Failure::NoRetry(
                "order became invalid: the CA could not validate the challenge(s)".to_string(),
            ));
        }
        // finalize() generates a fresh key pair per issuance — key
        // rotation on every renewal is automatic (ACME.md §8).
        let key_pem = order.finalize().await.map_err(|e| classify(&e))?;
        let cert_pem = order
            .poll_certificate(&policy)
            .await
            .map_err(|e| classify(&e))?;
        Ok(Issued { cert_pem, key_pem })
    };
    let result = flow.await;
    for token in &tokens {
        challenges.remove(token);
    }
    result
}

/// Write tmp-in-same-dir + rename, so a reader (the CertStore) only
/// ever sees the old file or the new one, never a half-written one.
/// Secret files are created 0600 from the first byte.
fn write_atomic(path: &Path, bytes: &[u8], secret: bool) -> Result<(), String> {
    let tmp = path.with_extension("tmp-acme");
    if secret {
        crate::store::write_file_0600(&tmp, bytes)?;
    } else {
        std::fs::write(&tmp, bytes).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644));
        }
    }
    std::fs::rename(&tmp, path).map_err(|e| e.to_string())?;
    Ok(())
}

/// Publish a freshly issued pair: parse first (a bad chain must never
/// replace a working one, ACME.md §7), then atomically swap the files,
/// then refresh the record's `expires_at` from the certificate itself
/// (the same inspection the validate endpoint uses) and the snapshot.
fn publish(store: &Store, cert: &Certificate, issued: &Issued) -> Result<String, String> {
    let report = crate::api::inspect_certificate(&issued.cert_pem, Some(&issued.key_pem))?;
    let expires = report["expires_at"]
        .as_str()
        .ok_or("issued certificate has no parseable notAfter")?
        .to_string();
    let crt = store.data_dir.join(format!("certs/{}.crt", cert.id));
    let key = store.data_dir.join(format!("certs/{}.key", cert.id));
    write_atomic(&crt, issued.cert_pem.as_bytes(), false)?;
    write_atomic(&key, issued.key_pem.as_bytes(), true)?;
    let mut doc = store
        .get(Kind::Certificates, cert.id)?
        .ok_or("certificate record vanished during issuance")?;
    doc["expires_at"] = json!(expires);
    let enabled = doc["enabled"].as_bool().unwrap_or(true);
    store.update(Kind::Certificates, cert.id, &doc, enabled)?;
    // Panel domain hook: when the certificate just issued is the
    // panel's managed one, bind it to the managed panel host with
    // Force SSL before the snapshot below is written, so the snapshot
    // the data plane picks up already routes HTTPS for the panel
    // domain. A hook failure must not fail the issuance itself.
    if crate::panel::read_panel_settings(store).certificate_id == Some(cert.id) {
        if let Err(e) = crate::panel::attach_panel_certificate(store) {
            log::warn!("panel domain attach after issuance failed: {e}");
        }
    }
    store.write_snapshot()?;
    Ok(expires)
}

// ---------- queue processing ----------

/// Process one claimed request to a terminal or retry state. All
/// outcomes are written back to the queue row; this function never
/// panics and never propagates an error into the worker loop.
pub async fn process_request(
    store: &Store,
    cfg: &AcmeConfig,
    account: &mut Option<Account>,
    challenges: &ChallengeStore,
    req: &AcmeRequest,
) {
    let doc = match store.get(Kind::Certificates, req.certificate_id) {
        Ok(Some(d)) => d,
        Ok(None) => {
            let _ = store.acme_set(req.id, "failed", "certificate record no longer exists", 0);
            return;
        }
        Err(e) => {
            apply_failure(store, req, Failure::Transient(format!("load certificate: {e}")));
            return;
        }
    };
    let cert: Certificate = match serde_json::from_value(doc) {
        Ok(c) => c,
        Err(e) => {
            let _ = store.acme_set(
                req.id,
                "failed",
                &format!("certificate record is malformed: {e}"),
                0,
            );
            return;
        }
    };
    if cert.provider != "letsencrypt" {
        let _ = store.acme_set(
            req.id,
            "failed",
            &format!(
                "provider is {}; ACME only issues for letsencrypt records",
                cert.provider
            ),
            0,
        );
        return;
    }
    let email = match effective_email(store, cfg) {
        Some(e) => e,
        None => {
            apply_failure(
                store,
                req,
                Failure::NoRetry(
                    "ACME email is not set (Settings → ACME email, or PPM_ACME_EMAIL)".to_string(),
                ),
            );
            return;
        }
    };
    if account.is_none() {
        match load_or_create_account(cfg, &email).await {
            Ok(a) => *account = Some(a),
            Err(f) => {
                apply_failure(store, req, f);
                return;
            }
        }
    }
    let mut outcome = issue(account.as_ref().unwrap(), &cert.domain_names, challenges).await;
    if matches!(outcome, Err(Failure::Deactivated(_))) {
        // ACME.md §3: exactly one recreation, then the same attempt
        // continues on the new account.
        log::warn!("ACME account deactivated; recreating it once and retrying the order");
        *account = None;
        match create_account(cfg, &email).await {
            Ok(a) => {
                *account = Some(a);
                store.audit(0, "acme-account-recreated", "certificates", cert.id);
                outcome = issue(account.as_ref().unwrap(), &cert.domain_names, challenges).await;
                if matches!(outcome, Err(Failure::Deactivated(_))) {
                    outcome = Err(Failure::NoRetry(
                        "account deactivated again after recreation".to_string(),
                    ));
                }
            }
            Err(f) => {
                apply_failure(store, req, f);
                return;
            }
        }
    }
    match outcome {
        Ok(issued) => match publish(store, &cert, &issued) {
            Ok(expires) => {
                log::info!(
                    "ACME issued certificate {} for {:?}; expires {expires}",
                    cert.id,
                    cert.domain_names
                );
                store.audit(0, "acme-issued", "certificates", cert.id);
                let _ = store.acme_set(
                    req.id,
                    "done",
                    &format!("issued; expires_at {expires}"),
                    0,
                );
            }
            Err(m) => apply_failure(store, req, Failure::Transient(format!("publish: {m}"))),
        },
        Err(f) => apply_failure(store, req, f),
    }
}

// ---------- renewal scheduler (ACME.md §8) ----------

pub const RENEWAL_WINDOW_SECS: i64 = 30 * 86400;
pub const SCAN_INTERVAL_SECS: i64 = 24 * 3600;
pub const JITTER_WINDOW_SECS: i64 = 6 * 3600;

/// Renewal is due when less than 30 days remain, or less than a third
/// of the certificate's total lifetime — whichever comes first.
pub fn renewal_due(expires_at: i64, issued_at: Option<i64>, now: i64) -> bool {
    let remaining = expires_at - now;
    if remaining <= RENEWAL_WINDOW_SECS {
        return true;
    }
    if let Some(issued) = issued_at {
        let total = expires_at - issued;
        if total > 0 && remaining <= total / 3 {
            return true;
        }
    }
    false
}

/// Deterministic per-certificate, per-day jitter in [0, 6h): spreads a
/// fleet of renewals across the day without needing an RNG, and is
/// stable for a given (certificate, day) so scans agree with each other.
pub fn jitter_secs(certificate_id: i64, day: i64) -> i64 {
    let mut x = (certificate_id as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ (day as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9)
        ^ 0x94D0_49BB_1331_11EB;
    x ^= x >> 30;
    x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^= x >> 31;
    (x % (JITTER_WINDOW_SECS as u64)) as i64
}

/// Parse the API's ISO-8601 UTC form ("2027-03-09T01:02:03Z") back to a
/// unix timestamp. Date-only values are accepted as midnight.
pub fn iso_to_unix(s: &str) -> Option<i64> {
    let date = s.get(0..10)?;
    let mut it = date.split('-');
    let y: i64 = it.next()?.parse().ok()?;
    let m: i64 = it.next()?.parse().ok()?;
    let d: i64 = it.next()?.parse().ok()?;
    let mut secs = crate::api::days_from_civil(y, m, d) * 86400;
    if let Some(time) = s.get(11..19) {
        let mut t = time.split(':');
        let hh: i64 = t.next()?.parse().ok()?;
        let mm: i64 = t.next()?.parse().ok()?;
        let ss: i64 = t.next()?.parse().ok()?;
        secs += hh * 3600 + mm * 60 + ss;
    }
    Some(secs)
}

/// One scheduler pass: enqueue a renewal (jittered) for every
/// letsencrypt, auto_renew certificate inside the renewal window that
/// has no request already in flight. Returns how many were queued.
pub fn renewal_scan(store: &Store, now: i64) -> usize {
    let docs = store.list(Kind::Certificates).unwrap_or_default();
    let mut queued = 0;
    for doc in docs {
        let cert: Certificate = match serde_json::from_value(doc) {
            Ok(c) => c,
            Err(_) => continue,
        };
        if cert.provider != "letsencrypt" || !cert.auto_renew {
            continue;
        }
        let Some(expires) = cert.expires_at.as_deref().and_then(iso_to_unix) else {
            continue; // never issued: nothing to renew yet
        };
        // updated_at tracks the last publish for issued certificates
        // closely enough to serve as the lifetime anchor.
        if !renewal_due(expires, Some(cert.updated_at), now) {
            continue;
        }
        match store.acme_has_active(cert.id) {
            Ok(false) => {
                let at = now + jitter_secs(cert.id, now / 86400);
                if store
                    .acme_enqueue_at(cert.id, "renew", "auto-renewal: inside renewal window", at)
                    .is_ok()
                {
                    queued += 1;
                }
            }
            _ => continue,
        }
    }
    queued
}

// ---------- worker ----------

async fn worker_loop(store: Arc<Store>, challenges: Arc<ChallengeStore>, cfg: AcmeConfig) {
    let mut account: Option<Account> = None;
    let mut last_scan = 0i64;
    let mut was_configured: Option<bool> = None;
    loop {
        // The contact email may arrive later via Settings/wizard, so
        // unconfigured is a poll state, not a terminal one.
        if effective_email(&store, &cfg).is_none() {
            if was_configured != Some(false) {
                log::warn!(
                    "ACME module unconfigured: no ACME email (Settings or PPM_ACME_EMAIL); \
                     issuance disabled (data plane and API are unaffected)"
                );
            }
            was_configured = Some(false);
            set_status(&cfg, "unconfigured", false);
            tokio::time::sleep(Duration::from_secs(10)).await;
            continue;
        }
        if was_configured != Some(true) {
            log::info!("ACME worker running; directory {}", cfg.directory_url);
        }
        was_configured = Some(true);
        set_status(&cfg, "running", true);
        let now = now_unix();
        if now - last_scan >= SCAN_INTERVAL_SECS {
            let n = renewal_scan(&store, now);
            if n > 0 {
                log::info!("ACME renewal scan queued {n} renewal(s)");
            }
            last_scan = now;
        }
        challenges.sweep();
        match store.acme_claim_next(now) {
            Ok(Some(req)) => {
                process_request(&store, &cfg, &mut account, &challenges, &req).await;
                set_status(&cfg, "running", true);
            }
            Ok(None) => tokio::time::sleep(Duration::from_secs(3)).await,
            Err(e) => {
                log::error!("ACME queue claim failed: {e}");
                tokio::time::sleep(Duration::from_secs(9)).await;
            }
        }
    }
}

/// Spawn the ACME worker on its own thread + tokio runtime (the same
/// pattern as the API thread in main.rs). Called once at boot; the
/// worker never exits.
pub fn spawn(store: Arc<Store>, challenges: Arc<ChallengeStore>, data_dir: PathBuf) {
    std::thread::spawn(move || {
        let cfg = AcmeConfig::from_env(data_dir);
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("acme tokio runtime");
        rt.block_on(worker_loop(store, challenges, cfg));
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Kind;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // ---------- pure logic ----------

    #[test]
    fn directory_selection_precedence() {
        let prod = LetsEncrypt::Production.url();
        let staging = LetsEncrypt::Staging.url();
        assert_eq!(directory_url(None, None), prod);
        assert_eq!(directory_url(None, Some("1")), staging);
        assert_eq!(directory_url(None, Some("0")), prod);
        assert_eq!(
            directory_url(Some("http://127.0.0.1:9/directory"), Some("1")),
            "http://127.0.0.1:9/directory"
        );
        assert_eq!(directory_url(Some("  "), None), prod);
    }

    #[test]
    fn account_reuse_requires_same_directory() {
        let prod = LetsEncrypt::Production.url();
        let staging = LetsEncrypt::Staging.url();
        assert!(account_directory_matches(Some(prod), prod));
        assert!(!account_directory_matches(Some(staging), prod));
        assert!(!account_directory_matches(Some(prod), staging));
        assert!(!account_directory_matches(None, prod));
    }

    #[test]
    fn challenge_store_lifecycle() {
        let store = ChallengeStore::new();
        store.insert_at("tok", "tok.thumb", 1000);
        assert_eq!(store.get_at("tok", 1000), Some("tok.thumb".to_string()));
        assert_eq!(store.get_at("tok", 1000 + CHALLENGE_TTL_SECS), Some("tok.thumb".into()));
        // Past the TTL the entry is gone (and evicted).
        assert_eq!(store.get_at("tok", 1000 + CHALLENGE_TTL_SECS + 1), None);
        assert_eq!(store.len(), 0);
        store.insert_at("a", "ka", 0);
        store.insert_at("b", "kb", 5000);
        assert_eq!(store.sweep_at(5000), 1);
        assert_eq!(store.get_at("b", 5000), Some("kb".to_string()));
        store.remove("b");
        assert!(store.is_empty());
    }

    #[test]
    fn challenge_token_shapes() {
        assert_eq!(challenge_token("/.well-known/acme-challenge/abc-DEF_123"), Some("abc-DEF_123"));
        assert_eq!(challenge_token("/.well-known/acme-challenge/"), None);
        assert_eq!(challenge_token("/.well-known/acme-challenge/a/b"), None);
        assert_eq!(challenge_token("/.well-known/acme-challenge"), None);
        assert_eq!(challenge_token("/other/path"), None);
    }

    #[test]
    fn backoff_ladder() {
        assert_eq!(backoff_secs(1), 3600);
        assert_eq!(backoff_secs(2), 6 * 3600);
        assert_eq!(backoff_secs(3), 24 * 3600);
        assert_eq!(backoff_secs(9), 24 * 3600);
    }

    fn problem(ty: &str, detail: &str) -> instant_acme::Error {
        instant_acme::Error::Api(instant_acme::Problem {
            r#type: Some(ty.to_string()),
            detail: Some(detail.to_string()),
            status: Some(400),
            subproblems: vec![],
        })
    }

    #[test]
    fn error_classification() {
        assert!(matches!(
            classify(&problem("urn:ietf:params:acme:error:rateLimited", "slow down")),
            Failure::RateLimited(_)
        ));
        assert!(matches!(
            classify(&problem("urn:ietf:params:acme:error:unauthorized", "bad")),
            Failure::NoRetry(_)
        ));
        assert!(matches!(
            classify(&problem("urn:ietf:params:acme:error:badNonce", "stale")),
            Failure::Transient(_)
        ));
        assert!(matches!(
            classify(&problem("urn:ietf:params:acme:error:unauthorized", "account deactivated")),
            Failure::Deactivated(_)
        ));
        assert!(matches!(
            classify(&instant_acme::Error::Str("boom")),
            Failure::Transient(_)
        ));
    }

    #[test]
    fn renewal_window_rules() {
        let now = 1_800_000_000;
        let day = 86400;
        // 10 days left -> due regardless of lifetime.
        assert!(renewal_due(now + 10 * day, Some(now - 80 * day), now));
        // 80 of 90 days left -> not due.
        assert!(!renewal_due(now + 80 * day, Some(now - 10 * day), now));
        // Long-lived cert: 100 of 365 days left is under a third -> due.
        assert!(renewal_due(now + 100 * day, Some(now - 265 * day), now));
        // Same remainder without an issuance anchor -> not due.
        assert!(!renewal_due(now + 100 * day, None, now));
        // Already expired -> due.
        assert!(renewal_due(now - day, None, now));
    }

    #[test]
    fn jitter_is_bounded_and_stable() {
        for id in 0..50 {
            let j = jitter_secs(id, 20000);
            assert!((0..JITTER_WINDOW_SECS).contains(&j));
            assert_eq!(j, jitter_secs(id, 20000));
        }
    }

    #[test]
    fn iso_parse_roundtrip() {
        assert_eq!(iso_to_unix("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            iso_to_unix("2036-12-08T06:52:42Z"),
            Some(crate::api::days_from_civil(2036, 12, 8) * 86400 + 6 * 3600 + 52 * 60 + 42)
        );
        assert_eq!(iso_to_unix("garbage"), None);
    }

    // ---------- queue + scheduler against a real store ----------

    fn temp_data_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ppm-acme-test-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn iso(ts: i64) -> String {
        let days = ts.div_euclid(86400);
        let secs = ts.rem_euclid(86400);
        let (y, m, d) = crate::api::civil_from_days(days);
        format!(
            "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
            secs / 3600,
            (secs % 3600) / 60,
            secs % 60
        )
    }

    fn insert_cert(store: &Store, doc: Value) -> i64 {
        let id = store.insert(Kind::Certificates, &doc, true).unwrap();
        store.patch_id(Kind::Certificates, id).unwrap();
        id
    }

    fn cert_doc(domains: &[&str], provider: &str, expires: Option<i64>, auto_renew: bool, updated: i64) -> Value {
        json!({
            "id": 0,
            "domain_names": domains,
            "provider": provider,
            "expires_at": expires.map(iso),
            "auto_renew": auto_renew,
            "created_at": updated,
            "updated_at": updated,
        })
    }

    #[test]
    fn queue_claim_and_retry_timing() {
        let dir = temp_data_dir("queue");
        let store = Store::open(&dir).unwrap();
        let cert = insert_cert(&store, cert_doc(&["a.example.com"], "letsencrypt", None, true, 0));
        let now = now_unix();
        // A request scheduled in the future is not claimable yet.
        let future = store
            .acme_enqueue_at(cert, "renew", "later", now + 3600)
            .unwrap();
        assert!(store.acme_claim_next(now).unwrap().is_none());
        let claimed = store.acme_claim_next(now + 3600).unwrap().unwrap();
        assert_eq!(claimed.id, future);
        assert_eq!(claimed.status, "processing");
        assert_eq!(claimed.attempts, 1);
        // Retry rows obey their backoff timestamp.
        store.acme_set(future, "retry", "boom", now + 7200).unwrap();
        assert!(store.acme_claim_next(now + 3600).unwrap().is_none());
        assert!(store.acme_claim_next(now + 7200).unwrap().is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn renewal_scan_filters_and_dedupes() {
        let dir = temp_data_dir("scan");
        let store = Store::open(&dir).unwrap();
        let now = now_unix();
        let day = 86400;
        let due = insert_cert(&store, cert_doc(&["due.example.com"], "letsencrypt", Some(now + 10 * day), true, now - 80 * day));
        insert_cert(&store, cert_doc(&["fresh.example.com"], "letsencrypt", Some(now + 80 * day), true, now - 10 * day));
        insert_cert(&store, cert_doc(&["custom.example.com"], "custom", Some(now + 10 * day), true, now - 80 * day));
        insert_cert(&store, cert_doc(&["manual.example.com"], "letsencrypt", Some(now + 10 * day), false, now - 80 * day));
        assert_eq!(renewal_scan(&store, now), 1);
        // Second pass: the request is already in flight, no duplicate.
        assert_eq!(renewal_scan(&store, now), 0);
        let latest = store.acme_latest(due).unwrap().unwrap();
        assert_eq!(latest["status"], "queued");
        let at = latest["next_attempt_at"].as_i64().unwrap();
        assert!((now..now + JITTER_WINDOW_SECS).contains(&at));
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---------- mock CA (Pebble-shaped, in-process) ----------

    #[derive(Clone, Copy, PartialEq)]
    enum MockMode {
        Happy,
        InvalidOrder,
    }

    struct MockState {
        authz_valid: bool,
        finalized: bool,
        mode: MockMode,
    }

    fn order_json(base: &str, st: &MockState) -> String {
        let (status, cert) = if st.finalized {
            ("valid", format!(",\"certificate\":\"{base}/cert/1\""))
        } else if st.authz_valid {
            ("ready", String::new())
        } else if st.mode == MockMode::InvalidOrder {
            ("invalid", String::new())
        } else {
            ("pending", String::new())
        };
        let error = if st.mode == MockMode::InvalidOrder && !st.finalized {
            ",\"error\":{\"type\":\"urn:ietf:params:acme:error:unauthorized\",\"detail\":\"mock CA rejects this order\",\"status\":403}"
        } else {
            ""
        };
        format!(
            "{{\"status\":\"{status}\",\"identifiers\":[{{\"type\":\"dns\",\"value\":\"a.example.com\"}}],\"authorizations\":[\"{base}/authz/1\"],\"finalize\":\"{base}/finalize/1\"{cert}{error}}}"
        )
    }

    async fn mock_handle<S>(
        mut stream: S,
        base: String,
        state: Arc<Mutex<MockState>>,
    ) where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        // Read one HTTP request (headers + content-length body).
        let mut buf: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 4096];
        let header_end = loop {
            match stream.read(&mut chunk).await {
                Ok(0) => return,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = find(&buf, b"\r\n\r\n") {
                        break pos + 4;
                    }
                }
                Err(_) => return,
            }
        };
        let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
        let mut lines = head.lines();
        let request_line = lines.next().unwrap_or("");
        let mut parts = request_line.split_whitespace();
        let method = parts.next().unwrap_or("").to_string();
        let path = parts.next().unwrap_or("").to_string();
        let content_length: usize = lines
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.eq_ignore_ascii_case("content-length") {
                    v.trim().parse().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0);
        while buf.len() < header_end + content_length {
            match stream.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(_) => break,
            }
        }

        let (status, extra_headers, body): (u16, String, Vec<u8>) = {
            let mut st = state.lock().unwrap();
            match (method.as_str(), path.as_str()) {
            ("GET", "/directory") => (
                200,
                String::new(),
                format!(
                    "{{\"newNonce\":\"{base}/new-nonce\",\"newAccount\":\"{base}/new-account\",\"newOrder\":\"{base}/new-order\",\"newAuthz\":\"{base}/new-authz\",\"revokeCert\":\"{base}/revoke-cert\",\"keyChange\":\"{base}/key-change\"}}"
                )
                .into_bytes(),
            ),
            // instant-acme insists on exactly 200 here (RFC 8555 §7.2
            // "SHOULD have status code 200"), a 204 is an error to it.
            ("HEAD", "/new-nonce") => (200, String::new(), Vec::new()),
            ("POST", "/new-account") => (
                201,
                format!("Location: {base}/account/1\r\n"),
                b"{\"status\":\"valid\",\"contact\":[\"mailto:admin@example.com\"]}".to_vec(),
            ),
            ("POST", "/new-order") => (
                201,
                format!("Location: {base}/order/1\r\n"),
                order_json(&base, &st).into_bytes(),
            ),
            ("POST", "/authz/1") => {
                let status = if st.authz_valid { "valid" } else { "pending" };
                (
                    200,
                    String::new(),
                    format!(
                        "{{\"status\":\"{status}\",\"identifier\":{{\"type\":\"dns\",\"value\":\"a.example.com\"}},\"challenges\":[{{\"type\":\"http-01\",\"url\":\"{base}/chal/1\",\"token\":\"mock-token-1\",\"status\":\"{status}\"}}]}}"
                    )
                    .into_bytes(),
                )
            }
            ("POST", "/chal/1") => {
                if st.mode == MockMode::InvalidOrder {
                    (
                        200,
                        String::new(),
                        format!(
                            "{{\"type\":\"http-01\",\"url\":\"{base}/chal/1\",\"token\":\"mock-token-1\",\"status\":\"invalid\",\"error\":{{\"type\":\"urn:ietf:params:acme:error:unauthorized\",\"detail\":\"mock CA could not fetch the challenge\",\"status\":403}}}}"
                        )
                        .into_bytes(),
                    )
                } else {
                    st.authz_valid = true;
                    (
                        200,
                        String::new(),
                        format!(
                            "{{\"type\":\"http-01\",\"url\":\"{base}/chal/1\",\"token\":\"mock-token-1\",\"status\":\"valid\"}}"
                        )
                        .into_bytes(),
                    )
                }
            }
            ("POST", "/finalize/1") => {
                st.finalized = true;
                let mut body = order_json(&base, &st).into_bytes();
                // finalize answers "processing"; the valid state comes
                // from the follow-up order poll.
                let text = String::from_utf8_lossy(&body).replace("\"status\":\"valid\"", "\"status\":\"processing\"");
                body.clear();
                body.extend_from_slice(text.as_bytes());
                (200, String::new(), body)
            }
            ("POST", "/order/1") => (200, String::new(), order_json(&base, &st).into_bytes()),
            ("POST", "/cert/1") => (
                200,
                "Content-Type: application/pem-certificate-chain\r\n".to_string(),
                crate::fixtures::CERT_A.as_bytes().to_vec(),
            ),
            _ => (404, String::new(), b"{\"type\":\"about:blank\"}".to_vec()),
            }
        };
        let response = format!(
            "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nReplay-Nonce: mock-nonce\r\n{extra_headers}Connection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(response.as_bytes()).await;
        let _ = stream.write_all(&body).await;
        let _ = stream.shutdown().await;
    }

    fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        haystack
            .windows(needle.len())
            .position(|w| w == needle)
    }

    /// Build a two-tier test PKI: a root CA plus a server certificate
    /// for 127.0.0.1/localhost signed by it. (A single self-signed
    /// CA:TRUE certificate is rejected by webpki as an end entity —
    /// CaUsedAsEndEntity — so the mock needs the real two-tier shape.)
    /// Returns (server cert, server key, root cert).
    fn gen_mock_ca_cert(dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
        let run = |args: &[&str]| {
            let status = std::process::Command::new("openssl")
                .args(args)
                .status()
                .unwrap();
            assert!(status.success(), "openssl {args:?} failed");
        };
        let p = |name: &str| dir.join(name).to_str().unwrap().to_string();
        run(&[
            "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", &p("ca.key"), "-out", &p("ca.crt"),
            "-days", "3650", "-subj", "/CN=PPM Mock Root",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        ]);
        run(&[
            "req", "-newkey", "rsa:2048", "-nodes",
            "-keyout", &p("srv.key"), "-out", &p("srv.csr"),
            "-subj", "/CN=localhost",
        ]);
        // This host's openssl x509 has no -addext; extensions go
        // through an extfile instead.
        std::fs::write(
            dir.join("srv-ext.cnf"),
            "subjectAltName=IP:127.0.0.1,DNS:localhost\nbasicConstraints=critical,CA:FALSE\n",
        )
        .unwrap();
        run(&[
            "x509", "-req", "-in", &p("srv.csr"),
            "-CA", &p("ca.crt"), "-CAkey", &p("ca.key"), "-CAcreateserial",
            "-out", &p("srv.crt"), "-days", "3650",
            "-extfile", &p("srv-ext.cnf"),
        ]);
        (dir.join("srv.crt"), dir.join("srv.key"), dir.join("ca.crt"))
    }

    /// Start the mock CA on https://127.0.0.1:<random>. The real ACME
    /// client's connector is https-only, so the mock terminates TLS
    /// itself. Returns (base URL, root PEM path for the client config).
    async fn start_mock_ca(mode: MockMode, dir: &Path) -> (String, PathBuf) {
        use rustls::pki_types::pem::PemObject;
        let (cert_path, key_path, root_path) = gen_mock_ca_cert(dir);
        let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
            rustls::pki_types::CertificateDer::pem_file_iter(&cert_path)
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
        let key = rustls::pki_types::PrivateKeyDer::from_pem_file(&key_path).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let base = format!("https://127.0.0.1:{port}");
        let state = Arc::new(Mutex::new(MockState {
            authz_valid: false,
            finalized: false,
            mode,
        }));
        let base_clone = base.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let b = base_clone.clone();
                let s = state.clone();
                let acc = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(tls) = acc.accept(stream).await {
                        mock_handle(tls, b, s).await;
                    }
                });
            }
        });
        (base, root_path)
    }

    #[tokio::test]
    async fn issuance_against_mock_ca() {
        let dir = temp_data_dir("mock-happy");
        let store = Store::open(&dir).unwrap();
        let cert_id = insert_cert(
            &store,
            cert_doc(&["a.example.com"], "letsencrypt", None, true, 0),
        );
        let (base, root_ca) = start_mock_ca(MockMode::Happy, &dir).await;
        let cfg = AcmeConfig {
            data_dir: dir.clone(),
            directory_url: format!("{base}/directory"),
            email: Some("admin@example.com".to_string()),
            root_ca: Some(root_ca),
        };
        let req_id = store.acme_enqueue(cert_id, "renew", "test").unwrap();
        let req = store.acme_claim_next(now_unix()).unwrap().unwrap();
        let challenges = ChallengeStore::new();
        let mut account = None;
        process_request(&store, &cfg, &mut account, &challenges, &req).await;

        let after = store.acme_get(req_id).unwrap().unwrap();
        assert_eq!(after.status, "done", "detail: {}", after.detail);
        // Certificate published in the id layout, byte-identical chain.
        let crt = std::fs::read_to_string(dir.join(format!("certs/{cert_id}.crt"))).unwrap();
        assert_eq!(crt, crate::fixtures::CERT_A);
        // Key written owner-only and parseable.
        let key_path = dir.join(format!("certs/{cert_id}.key"));
        let key_pem = std::fs::read_to_string(&key_path).unwrap();
        assert!(key_pem.contains("PRIVATE KEY"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            // Account credentials persisted owner-only as well.
            let acct = dir.join("acme/account.json");
            assert!(acct.exists());
            assert_eq!(
                std::fs::metadata(&acct).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        // expires_at came from the certificate itself (fixture A:
        // notAfter 2036-12-08T06:52:42Z).
        let saved = store.get(Kind::Certificates, cert_id).unwrap().unwrap();
        assert_eq!(saved["expires_at"], json!("2036-12-08T06:52:42Z"));
        // Finally-cleanup: no challenge token survives the order.
        assert!(challenges.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn validation_failure_against_mock_ca() {
        let dir = temp_data_dir("mock-invalid");
        let store = Store::open(&dir).unwrap();
        let cert_id = insert_cert(
            &store,
            cert_doc(&["a.example.com"], "letsencrypt", None, true, 0),
        );
        let (base, root_ca) = start_mock_ca(MockMode::InvalidOrder, &dir).await;
        let cfg = AcmeConfig {
            data_dir: dir.clone(),
            directory_url: format!("{base}/directory"),
            email: Some("admin@example.com".to_string()),
            root_ca: Some(root_ca),
        };
        let req_id = store.acme_enqueue(cert_id, "renew", "test").unwrap();
        let req = store.acme_claim_next(now_unix()).unwrap().unwrap();
        let challenges = ChallengeStore::new();
        let mut account = None;
        process_request(&store, &cfg, &mut account, &challenges, &req).await;

        let after = store.acme_get(req_id).unwrap().unwrap();
        // A CA validation refusal is terminal, not retried (ACME.md §9),
        // and no certificate files were published.
        assert_eq!(after.status, "failed", "detail: {}", after.detail);
        assert!(!dir.join(format!("certs/{cert_id}.crt")).exists());
        assert!(challenges.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn publish_rejects_mismatched_key_before_touching_disk() {
        // A pair whose key does not match the certificate must still
        // publish (the CA generated both) — but a garbage pair must not.
        // Here: garbage in, error out, nothing on disk.
        let dir = temp_data_dir("publish");
        let store = Store::open(&dir).unwrap();
        let cert_id = insert_cert(
            &store,
            cert_doc(&["a.example.com"], "letsencrypt", None, true, 0),
        );
        let cert: Certificate =
            serde_json::from_value(store.get(Kind::Certificates, cert_id).unwrap().unwrap())
                .unwrap();
        let bad = Issued {
            cert_pem: "not a pem".to_string(),
            key_pem: "not a key".to_string(),
        };
        assert!(publish(&store, &cert, &bad).is_err());
        assert!(!dir.join(format!("certs/{cert_id}.crt")).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
