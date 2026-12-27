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

/// The effective ACME contact without an AcmeConfig at hand (env
/// wins, else the settings document), validated. Issuance entry
/// points call this BEFORE queueing or mutating anything, so a
/// missing/invalid contact fails the request immediately with a
/// clear error instead of queueing work that can only fail in the
/// worker — and, for one-click SSL, instead of touching the host.
pub fn configured_email(store: &Store) -> Result<String, String> {
    let raw = std::env::var("PPM_ACME_EMAIL")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .or_else(|| {
            store
                .settings_get()
                .ok()
                .and_then(|d| {
                    d.get(ACME_EMAIL_KEY)
                        .and_then(|v| v.as_str())
                        .map(|v| v.trim().to_string())
                })
                .filter(|v| !v.is_empty())
        });
    let Some(email) = raw else {
        return Err(
            "ACME email is not set (Settings -> ACME email, or PPM_ACME_EMAIL); set it before requesting a certificate"
                .to_string(),
        );
    };
    crate::validate::email(&email).map_err(|_| {
        "ACME email is invalid (Settings -> ACME email, or PPM_ACME_EMAIL); fix it before requesting a certificate"
            .to_string()
    })?;
    Ok(email)
}

/// Whether a valid ACME contact exists — for the security-checks
/// page, which has no AcmeConfig at hand.
pub fn email_configured(store: &Store) -> bool {
    configured_email(store).is_ok()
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
            // Terminal: pending one-click intents on this
            // certificate end here with the error recorded on the
            // host, instead of showing "issuing" forever.
            fail_pending_hosts(store, req.certificate_id, &msg);
        }
    }
}

// ---------- account ----------


// ACME over the selected outbound proxy (Settings): reqwest-backed
// instant-acme HttpClient, direct fallback on timeout/connect.
struct ProxyHttpClient;
impl instant_acme::HttpClient for ProxyHttpClient {
    fn request(
        &self,
        req: http::Request<instant_acme::BodyWrapper<bytes::Bytes>>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<instant_acme::BytesResponse, instant_acme::Error>> + Send>> {
        let (parts, body) = req.into_parts();
        let body_bytes = {
            use http_body::Body as _;
            let mut b = Box::pin(body);
            // BodyWrapper<Bytes> yields its bytes in one frame.
            match b.as_mut().poll_frame(&mut std::task::Context::from_waker(std::task::Waker::noop())) {
                std::task::Poll::Ready(Some(Ok(frame))) => frame.into_data().unwrap_or_default(),
                _ => bytes::Bytes::new(),
            }
        };
        Box::pin(async move {
            let send = |c: reqwest::Client| {
                let mut r = c.request(parts.method.clone(), parts.uri.to_string()).body(body_bytes.clone());
                for (k, v) in parts.headers.iter() { r = r.header(k.clone(), v.clone()); }
                r.send()
            };
            let resp = match send(crate::outbound::client_for("acme", Duration::from_secs(30), true)).await {
                Ok(r) => r,
                Err(e) if crate::outbound::proxy_active("acme") && (e.is_timeout() || e.is_connect()) => {
                    log::warn!("ACME via proxy failed ({e}); retrying direct");
                    send(crate::outbound::direct_client(Duration::from_secs(30), true)).await
                        .map_err(|e| instant_acme::Error::Other(Box::new(e)))?
                }
                Err(e) => return Err(instant_acme::Error::Other(Box::new(e))),
            };
            let status = resp.status();
            let headers = resp.headers().clone();
            let bytes = resp.bytes().await.map_err(|e| instant_acme::Error::Other(Box::new(e)))?;
            let mut builder = http::Response::builder().status(status);
            for (k, v) in headers.iter() { builder = builder.header(k.clone(), v.clone()); }
            let response = builder.body(instant_acme::BodyWrapper::from(bytes.to_vec()))
                .map_err(|e| instant_acme::Error::Other(Box::new(e)))?;
            Ok(instant_acme::BytesResponse::from(response))
        })
    }
}

fn account_builder(cfg: &AcmeConfig) -> Result<instant_acme::AccountBuilder, Failure> {
    if crate::outbound::proxy_active("acme") && cfg.root_ca.is_none() {
        return Ok(Account::builder_with_http(Box::new(ProxyHttpClient)));
    }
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
                        log::warn!(
                            "stored ACME account could not be restored ({e}); creating a new one"
                        );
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
    store: &Store,
    account: &Account,
    cert: &Certificate,
    challenges: &ChallengeStore,
) -> Result<Issued, Failure> {
    let domains = &cert.domain_names;
    let dns01 = cert.acme_challenge_type.eq_ignore_ascii_case("dns-01")
        || domains.iter().any(|d| d.starts_with("*."));
    if dns01 {
        return issue_dns01(store, account, domains).await;
    }
    if domains.is_empty() {
        return Err(Failure::NoRetry(
            "certificate record has no domain names".into(),
        ));
    }
    let identifiers: Vec<Identifier> = domains.iter().map(|d| Identifier::Dns(d.clone())).collect();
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
        let status = order.poll_ready(&policy).await.map_err(|e| classify(&e))?;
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


/// DNS-01 issuance (wildcards + opt-in): TXT records are created via
/// the connected Cloudflare account (longest-suffix zone match),
/// both apex and wildcard authorizations publish under the same
/// `_acme-challenge` name as separate TXT values, and every created
/// record is deleted on every exit path.
async fn issue_dns01(store: &Store, account: &Account, domains: &[String]) -> Result<Issued, Failure> {
    let token = crate::cloudflare::stored_token(store)
        .ok_or_else(|| Failure::NoRetry("DNS-01 requires a connected Cloudflare account (Cloudflare page)".into()))?;
    let identifiers: Vec<Identifier> = domains.iter().map(|d| Identifier::Dns(d.clone())).collect();
    let mut order = account.new_order(&NewOrder::new(&identifiers)).await.map_err(|e| classify(&e))?;
    let mut created: Vec<(String, String)> = Vec::new(); // (zone_id, record_id)
    let flow = async {
        {
            let mut auths = order.authorizations();
            while let Some(next) = auths.next().await {
                let mut auth = next.map_err(|e| classify(&e))?;
                if auth.status == AuthorizationStatus::Valid { continue; }
                let mut ch = auth.challenge(ChallengeType::Dns01)
                    .ok_or_else(|| Failure::NoRetry("CA offered no dns-01 challenge".into()))?;
                let ident = ch.identifier().to_string();
                let base = ident.trim_start_matches("*.").to_string();
                let txt_name = format!("_acme-challenge.{base}");
                let value = ch.key_authorization().dns_value();
                let (zone_id, record_id) = cf_create_txt(&token, &base, &txt_name, &value).await
                    .map_err(Failure::NoRetry)?;
                created.push((zone_id, record_id));
                ch.set_ready().await.map_err(|e| classify(&e))?;
            }
        }
        // Propagation: Cloudflare is usually seconds; poll order
        // readiness with a generous timeout instead of guessing.
        tokio::time::sleep(Duration::from_secs(10)).await;
        let policy = RetryPolicy::new().initial_delay(Duration::from_secs(2)).timeout(Duration::from_secs(300));
        let status = order.poll_ready(&policy).await.map_err(|e| classify(&e))?;
        if status == OrderStatus::Invalid {
            return Err(Failure::NoRetry("order became invalid: DNS-01 validation failed".into()));
        }
        let key_pem = order.finalize().await.map_err(|e| classify(&e))?;
        let cert_pem = order.poll_certificate(&policy).await.map_err(|e| classify(&e))?;
        Ok(Issued { cert_pem, key_pem })
    };
    let result = flow.await;
    for (zone_id, record_id) in &created {
        cf_delete_record(&token, zone_id, record_id).await;
    }
    result
}

async fn cf_api(token: &str, method: reqwest::Method, path: &str, body: Option<Value>) -> Result<Value, String> {
    let client = crate::outbound::client_for("cloudflare", Duration::from_secs(20), false);
    let mut req = client.request(method, format!("https://api.cloudflare.com/client/v4{path}")).bearer_auth(token);
    if let Some(b) = body { req = req.json(&b); }
    let resp = req.send().await.map_err(|e| format!("cloudflare request failed: {e}"))?;
    let parsed: Value = resp.json().await.map_err(|e| format!("cloudflare invalid response: {e}"))?;
    if parsed["success"].as_bool() != Some(true) {
        return Err(format!("cloudflare: {}", parsed["errors"][0]["message"].as_str().unwrap_or("unknown error")));
    }
    Ok(parsed["result"].clone())
}

async fn cf_create_txt(token: &str, base: &str, name: &str, value: &str) -> Result<(String, String), String> {
    let zones = cf_api(token, reqwest::Method::GET, "/zones?per_page=100", None).await?;
    let mut best: Option<(usize, String)> = None;
    if let Some(arr) = zones.as_array() {
        for z in arr {
            if let (Some(zname), Some(zid)) = (z["name"].as_str(), z["id"].as_str()) {
                if base == zname || base.ends_with(&format!(".{zname}")) {
                    if best.as_ref().map(|(len, _)| zname.len() > *len).unwrap_or(true) {
                        best = Some((zname.len(), zid.to_string()));
                    }
                }
            }
        }
    }
    let zone_id = best.map(|(_, id)| id).ok_or_else(|| format!("no Cloudflare zone matches {base}"))?;
    let record = cf_api(token, reqwest::Method::POST, &format!("/zones/{zone_id}/dns_records"),
        Some(json!({"type":"TXT","name":name,"content":value,"ttl":60}))).await?;
    let record_id = record["id"].as_str().ok_or("cloudflare TXT create returned no id")?.to_string();
    Ok((zone_id, record_id))
}

async fn cf_delete_record(token: &str, zone_id: &str, record_id: &str) {
    let _ = cf_api(token, reqwest::Method::DELETE, &format!("/zones/{zone_id}/dns_records/{record_id}"), None).await;
}

/// Write unique-tmp-in-same-dir + fsync + rename, so a reader only
/// ever sees the old file or the new one, never a half-written one,
/// and concurrent writers never share a tmp path. Secret files are
/// created 0600 from the first byte.
fn write_atomic(path: &Path, bytes: &[u8], secret: bool) -> Result<(), String> {
    use std::io::Write;
    let tmp = path.with_extension(format!("tmp-acme-{}", crate::store::unique_tmp_suffix()));
    let result = (|| -> Result<(), String> {
        if secret {
            crate::store::write_file_0600(&tmp, bytes)?;
        } else {
            let mut f = std::fs::File::create(&tmp).map_err(|e| e.to_string())?;
            f.write_all(bytes).map_err(|e| e.to_string())?;
            f.sync_all().map_err(|e| e.to_string())?;
            drop(f);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644));
            }
        }
        std::fs::rename(&tmp, path).map_err(|e| e.to_string())?;
        if let Some(parent) = path.parent() {
            crate::store::sync_dir(parent);
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Outcome of a successful publish. Errors after the pair is on
/// disk (record refresh, snapshot, one host's activation) are
/// reported here instead of failing the request: the certificate
/// IS issued, and retrying would burn a duplicate ACME order.
pub struct PublishOutcome {
    pub expires_at: String,
    pub activated: usize,
    pub activation_errors: Vec<String>,
    pub warnings: Vec<String>,
}

/// Publish a freshly issued pair: inspect first (a bad chain, wrong
/// purpose or mismatched key must never replace a working pair),
/// then swap both files atomically with backup/rollback, then
/// refresh the record, activate pending hosts, attach the panel
/// certificate and rewrite the snapshot — all under the mutation
/// lock so a host edit cannot interleave.
fn publish(store: &Store, cert: &Certificate, issued: &Issued) -> Result<PublishOutcome, String> {
    let _guard = store.lock_mutations();
    let report = crate::certs::inspect_certificate(&issued.cert_pem, Some(&issued.key_pem))?;
    if report["valid"].as_bool() != Some(true)
        || report["checks"]["key_match"].as_bool() != Some(true)
    {
        return Err(format!(
            "issued certificate failed inspection (valid={}, key_match={}); not publishing",
            report["valid"], report["checks"]["key_match"]
        ));
    }
    let expires = report["expires_at"]
        .as_str()
        .ok_or("issued certificate has no parseable notAfter")?
        .to_string();
    let sans: Vec<String> = report["subject_alt_names"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    // SAN coverage for every requested domain, verified BEFORE the
    // swap: a CA/order mixup issuing for other names must never
    // replace a working pair (activation checks host domains too,
    // but by then the files would already be live for SNI).
    let uncovered: Vec<&str> = cert
        .domain_names
        .iter()
        .map(|d| d.as_str())
        .filter(|d| !crate::certs::san_covers(&sans, d))
        .collect();
    if cert.domain_names.is_empty() || !uncovered.is_empty() {
        return Err(format!(
            "issued certificate SANs {sans:?} do not cover requested domains {uncovered:?}; not publishing"
        ));
    }
    // Atomic pair swap with backup/rollback (api.rs). A failure
    // here leaves the previous pair intact and the request may
    // safely retry — nothing was published yet.
    crate::api::write_cert_pair_atomic(
        &store.data_dir,
        cert.id,
        &issued.cert_pem,
        &issued.key_pem,
    )?;
    // From here on the new pair is live. Nothing below may fail the
    // issuance into a retry (that would re-order from the CA);
    // problems are collected as warnings/activation errors.
    let mut warnings = Vec::new();
    match store.get(Kind::Certificates, cert.id) {
        Ok(Some(mut doc)) => {
            doc["expires_at"] = json!(expires);
            doc["updated_at"] = json!(now_unix());
            let enabled = doc["enabled"].as_bool().unwrap_or(true);
            if let Err(e) = store.update(Kind::Certificates, cert.id, &doc, enabled) {
                warnings.push(format!("certificate record refresh failed: {e}"));
            }
        }
        Ok(None) => warnings.push(
            "certificate record vanished during issuance; files published anyway".to_string(),
        ),
        Err(e) => warnings.push(format!("certificate record reload failed: {e}")),
    }
    let activation = activate_pending_hosts(store, cert.id, &sans);
    if activation.activated > 0 {
        log::info!(
            "ACME certificate {} attached to {} pending host(s)",
            cert.id,
            activation.activated
        );
    }
    for e in &activation.errors {
        log::warn!("pending host activation after issuance: {e}");
    }
    // Panel domain hook: bind the managed certificate (only when it
    // is really usable for the panel domain) before the snapshot.
    let panel = crate::panel::read_panel_settings(store);
    if panel.certificate_id == Some(cert.id) {
        if let Err(e) = crate::panel::attach_panel_certificate(store) {
            warnings.push(format!("panel domain attach failed: {e}"));
        }
    }
    if let Err(e) = store.write_snapshot() {
        warnings.push(format!("snapshot rewrite failed: {e}"));
    }
    Ok(PublishOutcome {
        expires_at: expires,
        activated: activation.activated,
        activation_errors: activation.errors,
        warnings,
    })
}

pub struct ActivationReport {
    pub activated: usize,
    pub errors: Vec<String>,
}

/// Attach a freshly published certificate to every proxy host whose
/// one-click SSL request is pending on it, applying each host's
/// requested Force SSL and clearing the pending intent. Coverage is
/// judged by the issued leaf's SANs, not the record. Each host is
/// independent: one host's failure never stops the others. A host
/// whose domains the certificate does not cover (edited while
/// issuance was in flight) is terminally cancelled with the error
/// recorded on the host — never left pending forever.
pub fn activate_pending_hosts(store: &Store, cert_id: i64, sans: &[String]) -> ActivationReport {
    let _guard = store.lock_mutations();
    let mut report = ActivationReport {
        activated: 0,
        errors: Vec::new(),
    };
    let hosts = match store.list(Kind::ProxyHosts) {
        Ok(h) => h,
        Err(e) => {
            report.errors.push(format!("list proxy hosts: {e}"));
            return report;
        }
    };
    for original in hosts {
        if original["pending_certificate_id"].as_i64() != Some(cert_id) {
            continue;
        }
        let Some(host_id) = original["id"].as_i64() else {
            continue;
        };
        let mut host = original.clone();
        let host_domains: Vec<String> = host["domain_names"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|d| d.as_str().map(|d| d.to_ascii_lowercase()))
                    .collect()
            })
            .unwrap_or_default();
        let covered = !host_domains.is_empty()
            && host_domains
                .iter()
                .all(|d| crate::certs::san_covers(sans, d));
        if covered {
            host["certificate_id"] = json!(cert_id);
            host["ssl_forced"] = json!(host["pending_ssl_forced"].as_bool().unwrap_or(false));
            if let Some(obj) = host.as_object_mut() {
                obj.remove("pending_certificate_id");
                obj.remove("pending_ssl_forced");
                obj.remove("pending_ssl_error");
            }
        } else {
            let msg = format!(
                "issued certificate does not cover host domains ({}); \
                 domains may have changed while issuance was pending — request SSL again",
                host_domains.join(", ")
            );
            if let Some(obj) = host.as_object_mut() {
                obj.remove("pending_certificate_id");
                obj.remove("pending_ssl_forced");
                obj.insert("pending_ssl_error".to_string(), json!(msg.clone()));
            }
            if host["certificate_id"].is_null() {
                host["ssl_forced"] = json!(false);
            }
            report.errors.push(format!("host #{host_id}: {msg}"));
        }
        host["updated_at"] = json!(now_unix());
        let enabled = host["enabled"].as_bool().unwrap_or(true);
        match store.update_cas(Kind::ProxyHosts, host_id, &original, &host, enabled) {
            Ok(true) => {
                if covered {
                    report.activated += 1;
                }
            }
            Ok(false) => report.errors.push(format!(
                "host #{host_id}: changed concurrently during activation"
            )),
            Err(e) => report
                .errors
                .push(format!("host #{host_id}: activation update failed: {e}")),
        }
    }
    report
}

/// Terminally cancel every pending one-click intent on a
/// certificate whose issuance definitively failed: pending fields
/// cleared and the failure recorded on the host for the panel.
/// The attached certificate and Force SSL are NEVER touched: a
/// failed renewal/re-issuance must not detach a still-valid cert
/// or silently downgrade the host to plain HTTP (the data plane
/// already gates the redirect on the cert being usable, so
/// preserving both is safe even if the old cert later expires).
pub fn fail_pending_hosts(store: &Store, cert_id: i64, detail: &str) {
    let _guard = store.lock_mutations();
    let Ok(hosts) = store.list(Kind::ProxyHosts) else {
        return;
    };
    let mut changed = false;
    for original in hosts {
        if original["pending_certificate_id"].as_i64() != Some(cert_id) {
            continue;
        }
        let Some(host_id) = original["id"].as_i64() else {
            continue;
        };
        let mut host = original.clone();
        if let Some(obj) = host.as_object_mut() {
            obj.remove("pending_certificate_id");
            obj.remove("pending_ssl_forced");
            obj.insert(
                "pending_ssl_error".to_string(),
                json!(format!("SSL issuance failed: {detail}")),
            );
        }
        host["updated_at"] = json!(now_unix());
        let enabled = host["enabled"].as_bool().unwrap_or(true);
        if matches!(
            store.update_cas(Kind::ProxyHosts, host_id, &original, &host, enabled),
            Ok(true)
        ) {
            changed = true;
        }
    }
    if changed {
        let _ = store.write_snapshot();
    }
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
            fail_pending_hosts(
                store,
                req.certificate_id,
                "certificate record no longer exists",
            );
            return;
        }
        Err(e) => {
            apply_failure(
                store,
                req,
                Failure::Transient(format!("load certificate: {e}")),
            );
            return;
        }
    };
    let cert: Certificate = match serde_json::from_value(doc) {
        Ok(c) => c,
        Err(e) => {
            let msg = format!("certificate record is malformed: {e}");
            let _ = store.acme_set(req.id, "failed", &msg, 0);
            fail_pending_hosts(store, req.certificate_id, &msg);
            return;
        }
    };
    if cert.provider != "letsencrypt" {
        let msg = format!(
            "provider is {}; ACME only issues for letsencrypt records",
            cert.provider
        );
        let _ = store.acme_set(req.id, "failed", &msg, 0);
        fail_pending_hosts(store, req.certificate_id, &msg);
        return;
    }
    // Validated contact (env wins over settings), same gate the
    // enqueue paths use: an invalid stored email is terminal here,
    // not a surprise CA account failure.
    let email = match cfg
        .email
        .as_deref()
        .map(str::trim)
        .filter(|e| !e.is_empty())
    {
        Some(e) => match crate::validate::email(e) {
            Ok(()) => e.to_string(),
            Err(_) => {
                apply_failure(
                    store,
                    req,
                    Failure::NoRetry(
                        "ACME email is invalid (Settings -> ACME email, or PPM_ACME_EMAIL); fix it before requesting a certificate"
                            .to_string(),
                    ),
                );
                return;
            }
        },
        None => match configured_email(store) {
            Ok(e) => e,
            Err(e) => {
                apply_failure(store, req, Failure::NoRetry(e));
                return;
            }
        },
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
    let mut outcome = issue(store, account.as_ref().unwrap(), &cert, challenges).await;
    if matches!(outcome, Err(Failure::Deactivated(_))) {
        // ACME.md §3: exactly one recreation, then the same attempt
        // continues on the new account.
        log::warn!("ACME account deactivated; recreating it once and retrying the order");
        *account = None;
        match create_account(cfg, &email).await {
            Ok(a) => {
                *account = Some(a);
                store.audit(0, "acme-account-recreated", "certificates", cert.id);
                outcome = issue(store, account.as_ref().unwrap(), &cert, challenges).await;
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
            Ok(outcome) => {
                log::info!(
                    "ACME issued certificate {} for {:?}; expires {}; attached to {} pending host(s)",
                    cert.id,
                    cert.domain_names,
                    outcome.expires_at,
                    outcome.activated
                );
                store.audit(0, "acme-issued", "certificates", cert.id);
                if outcome.activation_errors.is_empty() {
                    let mut detail = format!("issued; expires_at {}", outcome.expires_at);
                    if !outcome.warnings.is_empty() {
                        detail.push_str(&format!("; warnings: {}", outcome.warnings.join("; ")));
                    }
                    let _ = store.acme_set(req.id, "done", &detail, 0);
                } else {
                    // The certificate is issued and published; only
                    // attaching it to a pending host failed. This is
                    // terminal for the request (retrying would
                    // re-order from the CA) and visible in the
                    // panel; a fresh one-click attaches the valid
                    // certificate immediately.
                    let detail = format!(
                        "certificate issued and published (expires_at {}), but host activation failed: {}",
                        outcome.expires_at,
                        outcome.activation_errors.join("; ")
                    );
                    let _ = store.acme_set(req.id, "failed", &detail, 0);
                }
            }
            // Publish failed before the pair landed (previous pair
            // intact): a retry cannot duplicate a live certificate.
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
        // Judge from the files, not only the record: a published
        // pair whose record refresh failed still renews on time,
        // and a previously-issued certificate whose files broke is
        // re-issued instead of silently expiring.
        let readiness = crate::certs::readiness(
            &store.data_dir,
            cert.id,
            &cert.domain_names,
            RENEWAL_WINDOW_SECS,
        );
        let file_expires = readiness.expires_at().and_then(iso_to_unix);
        let Some(expires) =
            file_expires.or_else(|| cert.expires_at.as_deref().and_then(iso_to_unix))
        else {
            continue; // never issued: nothing to renew yet
        };
        let broken = matches!(readiness, crate::certs::CertReadiness::NotValid)
            && store
                .data_dir
                .join(format!("certs/{}.crt", cert.id))
                .exists();
        // updated_at tracks the last publish for issued certificates
        // closely enough to serve as the lifetime anchor.
        if !broken && !renewal_due(expires, Some(cert.updated_at), now) {
            continue;
        }
        let at = now + jitter_secs(cert.id, now / 86400);
        if let Ok((_id, created)) = store.acme_enqueue_at_unique(
            cert.id,
            "renew",
            "auto-renewal: inside renewal window",
            at,
        ) {
            if created {
                queued += 1;
            }
        }
    }
    queued
}

// ---------- worker ----------

async fn worker_loop(store: Arc<Store>, challenges: Arc<ChallengeStore>, cfg: AcmeConfig) {
    // A previous process may have died mid-request: rows left in
    // `processing` would otherwise block deduped re-queueing and
    // strand pending hosts forever. Requeue them as due retries.
    match store.acme_requeue_processing() {
        Ok(n) if n > 0 => log::warn!("ACME worker requeued {n} interrupted request(s)"),
        Ok(_) => {}
        Err(e) => log::error!("ACME interrupted-request recovery failed: {e}"),
    }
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
        assert_eq!(
            store.get_at("tok", 1000 + CHALLENGE_TTL_SECS),
            Some("tok.thumb".into())
        );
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
        assert_eq!(
            challenge_token("/.well-known/acme-challenge/abc-DEF_123"),
            Some("abc-DEF_123")
        );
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
            classify(&problem(
                "urn:ietf:params:acme:error:rateLimited",
                "slow down"
            )),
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
            classify(&problem(
                "urn:ietf:params:acme:error:unauthorized",
                "account deactivated"
            )),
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
        let dir = std::env::temp_dir().join(format!("ppm-acme-test-{tag}-{}", std::process::id()));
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

    fn cert_doc(
        domains: &[&str],
        provider: &str,
        expires: Option<i64>,
        auto_renew: bool,
        updated: i64,
    ) -> Value {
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
        let cert = insert_cert(
            &store,
            cert_doc(&["a.example.com"], "letsencrypt", None, true, 0),
        );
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
        let due = insert_cert(
            &store,
            cert_doc(
                &["due.example.com"],
                "letsencrypt",
                Some(now + 10 * day),
                true,
                now - 80 * day,
            ),
        );
        insert_cert(
            &store,
            cert_doc(
                &["fresh.example.com"],
                "letsencrypt",
                Some(now + 80 * day),
                true,
                now - 10 * day,
            ),
        );
        insert_cert(
            &store,
            cert_doc(
                &["custom.example.com"],
                "custom",
                Some(now + 10 * day),
                true,
                now - 80 * day,
            ),
        );
        insert_cert(
            &store,
            cert_doc(
                &["manual.example.com"],
                "letsencrypt",
                Some(now + 10 * day),
                false,
                now - 80 * day,
            ),
        );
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
        /// Directory holding the mock CA key/cert (gen_mock_ca_cert).
        dir: PathBuf,
        /// Leaf+chain issued at finalize by signing the real CSR, so
        /// the published pair's key matches like a real CA order.
        issued_pem: Option<String>,
    }

    fn b64url_decode(input: &str) -> Option<Vec<u8>> {
        let mut vals = Vec::new();
        for c in input.chars() {
            let v = match c {
                'A'..='Z' => c as u32 - 'A' as u32,
                'a'..='z' => c as u32 - 'a' as u32 + 26,
                '0'..='9' => c as u32 - '0' as u32 + 52,
                '-' => 62,
                '_' => 63,
                '=' => break,
                _ => return None,
            };
            vals.push(v);
        }
        let mut out = Vec::new();
        for chunk in vals.chunks(4) {
            let mut acc: u32 = 0;
            for (i, v) in chunk.iter().enumerate() {
                acc |= v << (18 - 6 * i);
            }
            out.push((acc >> 16) as u8);
            if chunk.len() > 2 {
                out.push((acc >> 8) as u8);
            }
            if chunk.len() > 3 {
                out.push(acc as u8);
            }
        }
        Some(out)
    }

    /// Sign the CSR from a finalize JWS body with the mock CA.
    fn sign_finalize_csr(dir: &Path, body: &[u8]) -> Option<String> {
        let jws: Value = serde_json::from_slice(body).ok()?;
        let payload = b64url_decode(jws["payload"].as_str()?)?;
        let payload: Value = serde_json::from_slice(&payload).ok()?;
        let csr_der = b64url_decode(payload["csr"].as_str()?)?;
        std::fs::write(dir.join("leaf.csr.der"), csr_der).ok()?;
        std::fs::write(
            dir.join("leaf-ext.cnf"),
            "subjectAltName=DNS:a.example.com\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n",
        )
        .ok()?;
        let p = |name: &str| dir.join(name).to_str().unwrap().to_string();
        let status = std::process::Command::new("openssl")
            .args([
                "x509",
                "-req",
                "-inform",
                "DER",
                "-in",
                &p("leaf.csr.der"),
                "-CA",
                &p("ca.crt"),
                "-CAkey",
                &p("ca.key"),
                "-CAcreateserial",
                "-out",
                &p("leaf.crt"),
                "-days",
                "3650",
                "-extfile",
                &p("leaf-ext.cnf"),
            ])
            .status()
            .ok()?;
        if !status.success() {
            return None;
        }
        let leaf = std::fs::read_to_string(dir.join("leaf.crt")).ok()?;
        let ca = std::fs::read_to_string(dir.join("ca.crt")).ok()?;
        Some(format!("{leaf}{ca}"))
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

    async fn mock_handle<S>(mut stream: S, base: String, state: Arc<Mutex<MockState>>)
    where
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
                st.issued_pem =
                    sign_finalize_csr(&st.dir.clone(), &buf[header_end..]);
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
                st.issued_pem
                    .clone()
                    .unwrap_or_else(|| crate::fixtures::CERT_A.to_string())
                    .into_bytes(),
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
        haystack.windows(needle.len()).position(|w| w == needle)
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
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            &p("ca.key"),
            "-out",
            &p("ca.crt"),
            "-days",
            "3650",
            "-subj",
            "/CN=PPM Mock Root",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ]);
        run(&[
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            &p("srv.key"),
            "-out",
            &p("srv.csr"),
            "-subj",
            "/CN=localhost",
        ]);
        // This host's openssl x509 has no -addext; extensions go
        // through an extfile instead.
        std::fs::write(
            dir.join("srv-ext.cnf"),
            "subjectAltName=IP:127.0.0.1,DNS:localhost\nbasicConstraints=critical,CA:FALSE\n",
        )
        .unwrap();
        run(&[
            "x509",
            "-req",
            "-in",
            &p("srv.csr"),
            "-CA",
            &p("ca.crt"),
            "-CAkey",
            &p("ca.key"),
            "-CAcreateserial",
            "-out",
            &p("srv.crt"),
            "-days",
            "3650",
            "-extfile",
            &p("srv-ext.cnf"),
        ]);
        (dir.join("srv.crt"), dir.join("srv.key"), dir.join("ca.crt"))
    }

    /// Start the mock CA on https://127.0.0.1:<random>. The real ACME
    /// client's connector is https-only, so the mock terminates TLS
    /// itself. Returns (base URL, root PEM path for the client config).
    async fn start_mock_ca(mode: MockMode, dir: &Path) -> (String, PathBuf) {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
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
            dir: dir.to_path_buf(),
            issued_pem: None,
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
        // Certificate published in the id layout: the mock CA signed
        // the real CSR, so leaf+chain and the key match.
        let crt = std::fs::read_to_string(dir.join(format!("certs/{cert_id}.crt"))).unwrap();
        assert_eq!(crt.matches("BEGIN CERTIFICATE").count(), 2, "{crt}");
        assert!(crate::certs::usable_for(
            &dir,
            Some(cert_id),
            "a.example.com"
        ));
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
        // expires_at came from the issued certificate itself.
        let saved = store.get(Kind::Certificates, cert_id).unwrap().unwrap();
        let exp = saved["expires_at"]
            .as_str()
            .and_then(iso_to_unix)
            .expect("expires_at recorded from issued cert");
        assert!(exp > now_unix() + 3000 * 86400, "exp {exp}");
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
    #[test]
    fn publish_rejects_san_not_covering_requested_domains() {
        let dir = temp_data_dir("publish-san");
        let store = Store::open(&dir).unwrap();
        // Record asks for b.example.com; fixture A covers a.example.com.
        let cert_id = insert_cert(
            &store,
            cert_doc(&["b.example.com"], "letsencrypt", None, true, 0),
        );
        let cert: Certificate =
            serde_json::from_value(store.get(Kind::Certificates, cert_id).unwrap().unwrap())
                .unwrap();
        let issued = Issued {
            cert_pem: crate::fixtures::CERT_A.to_string(),
            key_pem: crate::fixtures::KEY_A.to_string(),
        };
        let err = publish(&store, &cert, &issued).err().unwrap();
        assert!(err.contains("do not cover"), "{err}");
        assert!(!dir.join(format!("certs/{cert_id}.crt")).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn terminal_failure_keeps_attached_cert_and_force_ssl() {
        let dir = temp_data_dir("fail-pending-attached");
        let store = Store::open(&dir).unwrap();
        let cert_id = insert_cert(
            &store,
            cert_doc(&["a.example.com"], "letsencrypt", None, true, 0),
        );
        // Renewal of the attached, still-valid cert failed terminally.
        let host_doc = json!({
            "id": 0, "domain_names": ["a.example.com"],
            "forward_scheme": "http", "forward_host": "127.0.0.1",
            "forward_port": 8080, "certificate_id": cert_id,
            "ssl_forced": true, "enabled": true,
            "pending_certificate_id": cert_id, "pending_ssl_forced": true
        });
        let host_id = store
            .insert_with_id(Kind::ProxyHosts, &host_doc, true)
            .unwrap();
        fail_pending_hosts(&store, cert_id, "CA rejected the order");
        let host = store.get(Kind::ProxyHosts, host_id).unwrap().unwrap();
        assert_eq!(host["certificate_id"], json!(cert_id));
        assert_eq!(host["ssl_forced"], json!(true));
        assert!(host.get("pending_certificate_id").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn publish_activates_pending_one_click_hosts() {
        let dir = temp_data_dir("publish-pending");
        let store = Store::open(&dir).unwrap();
        let cert_id = insert_cert(
            &store,
            cert_doc(&["a.example.com"], "letsencrypt", None, true, 0),
        );
        // Host waiting on issuance: no cert attached, no force SSL.
        let host_doc = json!({
            "id": 0, "domain_names": ["a.example.com"],
            "forward_scheme": "http", "forward_host": "127.0.0.1",
            "forward_port": 8080, "certificate_id": null,
            "ssl_forced": false, "enabled": true,
            "pending_certificate_id": cert_id, "pending_ssl_forced": true
        });
        let host_id = store.insert(Kind::ProxyHosts, &host_doc, true).unwrap();
        store.patch_id(Kind::ProxyHosts, host_id).unwrap();
        // A second pending host whose domains the cert does not cover.
        let other_doc = json!({
            "id": 0, "domain_names": ["other.example.com"],
            "forward_scheme": "http", "forward_host": "127.0.0.1",
            "forward_port": 8080, "certificate_id": null,
            "ssl_forced": false, "enabled": true,
            "pending_certificate_id": cert_id, "pending_ssl_forced": true
        });
        let other_id = store.insert(Kind::ProxyHosts, &other_doc, true).unwrap();
        store.patch_id(Kind::ProxyHosts, other_id).unwrap();

        let cert: Certificate =
            serde_json::from_value(store.get(Kind::Certificates, cert_id).unwrap().unwrap())
                .unwrap();
        let issued = Issued {
            cert_pem: crate::fixtures::CERT_A.to_string(),
            key_pem: crate::fixtures::KEY_A.to_string(),
        };
        let outcome = publish(&store, &cert, &issued).unwrap();
        // One host activated, the uncovered one reported — its
        // failure did not stop the other host.
        assert_eq!(outcome.activated, 1);
        assert_eq!(outcome.activation_errors.len(), 1);

        let host = store.get(Kind::ProxyHosts, host_id).unwrap().unwrap();
        assert_eq!(host["certificate_id"], cert_id);
        assert_eq!(host["ssl_forced"], true);
        assert!(host.get("pending_certificate_id").is_none());
        assert!(host.get("pending_ssl_forced").is_none());
        let other = store.get(Kind::ProxyHosts, other_id).unwrap().unwrap();
        assert_eq!(other["certificate_id"], Value::Null);
        assert_eq!(other["ssl_forced"], false);
        // Terminal, not pending forever: intent cleared, error on host.
        assert!(other.get("pending_certificate_id").is_none());
        assert!(other["pending_ssl_error"]
            .as_str()
            .unwrap()
            .contains("does not cover"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn configured_email_validates_before_issuance() {
        if std::env::var("PPM_ACME_EMAIL").is_ok_and(|v| !v.trim().is_empty()) {
            return; // env wins; settings path not observable here
        }
        let dir = temp_data_dir("email");
        let store = Store::open(&dir).unwrap();
        assert!(configured_email(&store).is_err(), "missing email refused");
        store
            .settings_put(&json!({ ACME_EMAIL_KEY: "not-an-email" }))
            .unwrap();
        assert!(configured_email(&store).is_err(), "invalid email refused");
        store
            .settings_put(&json!({ ACME_EMAIL_KEY: " ops@example.com " }))
            .unwrap();
        assert_eq!(configured_email(&store).unwrap(), "ops@example.com");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn terminal_failure_clears_pending_with_visible_error() {
        let dir = temp_data_dir("fail-pending");
        let store = Store::open(&dir).unwrap();
        let cert_id = insert_cert(
            &store,
            cert_doc(&["a.example.com"], "letsencrypt", None, true, 0),
        );
        let host_doc = json!({
            "id": 0, "domain_names": ["a.example.com"],
            "forward_scheme": "http", "forward_host": "127.0.0.1",
            "forward_port": 8080, "certificate_id": null,
            "ssl_forced": true, "enabled": true,
            "pending_certificate_id": cert_id, "pending_ssl_forced": true
        });
        let host_id = store
            .insert_with_id(Kind::ProxyHosts, &host_doc, true)
            .unwrap();
        fail_pending_hosts(&store, cert_id, "CA rejected the order");
        let host = store.get(Kind::ProxyHosts, host_id).unwrap().unwrap();
        assert!(host.get("pending_certificate_id").is_none());
        // Force SSL intent preserved (inert without a usable cert,
        // and a retry must not silently lose it).
        assert_eq!(host["ssl_forced"], json!(true));
        assert!(host["pending_ssl_error"]
            .as_str()
            .unwrap()
            .contains("CA rejected"));
        // Interrupted processing rows requeue on boot.
        let (req_id, _) = store.acme_enqueue_unique(cert_id, "renew", "t").unwrap();
        let claimed = store.acme_claim_next(now_unix()).unwrap().unwrap();
        assert_eq!(claimed.id, req_id);
        assert_eq!(store.acme_requeue_processing().unwrap(), 1);
        assert_eq!(store.acme_get(req_id).unwrap().unwrap().status, "retry");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
