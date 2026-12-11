//! Control-plane REST API (axum, port 81). Contract: see KICKOFF.md and
//! the shared cross-track API contract. Bearer JWT on everything except
//! POST /api/setup and POST /api/auth/login. Passwords are never logged
//! and never returned.

use crate::auth::{hash_password, issue_token, now_unix, verify_password, verify_token};
use crate::model::*;
use crate::store::{Kind, Store};
use crate::validate;
use axum::{
    async_trait,
    extract::{FromRequestParts, Path, Query, State},
    http::{request::Parts, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;

pub struct AppState {
    pub store: Arc<Store>,
    pub jwt_secret: String,
}

type ApiResult = Result<Json<Value>, (StatusCode, Json<Value>)>;

fn err(status: StatusCode, msg: &str) -> (StatusCode, Json<Value>) {
    (status, Json(json!({ "error": msg })))
}

fn bad(msg: &str) -> (StatusCode, Json<Value>) {
    err(StatusCode::BAD_REQUEST, msg)
}

fn not_found() -> (StatusCode, Json<Value>) {
    err(StatusCode::NOT_FOUND, "not found")
}

// ---------- auth extractor ----------

pub struct AuthUser {
    pub id: i64,
    pub email: String,
}

#[async_trait]
impl FromRequestParts<Arc<AppState>> for AuthUser {
    type Rejection = (StatusCode, Json<Value>);

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        let token = parts
            .headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "missing bearer token"))?;
        let claims = verify_token(&state.jwt_secret, token)
            .map_err(|_| err(StatusCode::UNAUTHORIZED, "invalid token"))?;
        Ok(AuthUser {
            id: claims.sub,
            email: claims.email,
        })
    }
}

// ---------- validation / normalization per kind ----------

fn prepare(kind: Kind, mut doc: Value, existing: Option<&Value>) -> Result<Value, String> {
    let now = now_unix();
    doc["created_at"] = match existing {
        Some(e) => e["created_at"].clone(),
        None => json!(now),
    };
    doc["updated_at"] = json!(now);
    if doc.get("enabled").is_none() {
        doc["enabled"] = json!(true);
    }
    match kind {
        Kind::ProxyHosts => {
            let h: ProxyHost = serde_json::from_value(doc).map_err(|e| e.to_string())?;
            validate::domain_names(&h.domain_names)?;
            validate::scheme(&h.forward_scheme)?;
            validate::forward_host(&h.forward_host)?;
            validate::port(h.forward_port as u32)?;
            for loc in &h.locations {
                if !loc.path.starts_with('/') {
                    return Err("location path must start with /".into());
                }
                validate::scheme(&loc.forward_scheme)?;
                validate::forward_host(&loc.forward_host)?;
                validate::port(loc.forward_port as u32)?;
            }
            serde_json::to_value(h).map_err(|e| e.to_string())
        }
        Kind::RedirectionHosts => {
            let h: RedirectionHost = serde_json::from_value(doc).map_err(|e| e.to_string())?;
            validate::domain_names(&h.domain_names)?;
            validate::scheme(&h.forward_scheme)?;
            validate::domain_name(&h.forward_domain)?;
            if ![301, 302, 307, 308].contains(&h.status_code) {
                return Err("status_code: must be 301/302/307/308".into());
            }
            serde_json::to_value(h).map_err(|e| e.to_string())
        }
        Kind::DeadHosts => {
            let h: DeadHost = serde_json::from_value(doc).map_err(|e| e.to_string())?;
            validate::domain_names(&h.domain_names)?;
            serde_json::to_value(h).map_err(|e| e.to_string())
        }
        Kind::Streams => {
            let h: Stream = serde_json::from_value(doc).map_err(|e| e.to_string())?;
            validate::port(h.incoming_port as u32)?;
            validate::forward_host(&h.forward_host)?;
            validate::port(h.forward_port as u32)?;
            if !["tcp", "udp"].contains(&h.protocol.as_str()) {
                return Err("protocol: must be tcp/udp".into());
            }
            serde_json::to_value(h).map_err(|e| e.to_string())
        }
        Kind::Certificates => {
            let c: Certificate = serde_json::from_value(doc).map_err(|e| e.to_string())?;
            validate::domain_names(&c.domain_names)?;
            if !["letsencrypt", "custom"].contains(&c.provider.as_str()) {
                return Err("provider: must be letsencrypt/custom".into());
            }
            // cert_pem/key_pem are stripped by serialization (skip_serializing).
            serde_json::to_value(c).map_err(|e| e.to_string())
        }
        Kind::AccessLists => {
            let mut l: AccessList = serde_json::from_value(doc).map_err(|e| e.to_string())?;
            for c in &l.clients {
                validate::ip_or_cidr(&c.address)?;
                if !["allow", "deny"].contains(&c.directive.as_str()) {
                    return Err("client directive: must be allow/deny".into());
                }
            }
            for item in l.auth_items.iter_mut() {
                if item.username.trim().is_empty() {
                    return Err("auth item username: required".into());
                }
                // Hash plaintext passwords; keep existing bcrypt hashes as-is
                // (update round-trips). The plaintext is never stored/logged.
                if !item.password.starts_with("$2") {
                    validate::password(&item.password)?;
                    item.password = hash_password(&item.password)?;
                }
            }
            serde_json::to_value(l).map_err(|e| e.to_string())
        }
    }
}

// ---------- generic CRUD handlers ----------

async fn list_h(
    State(st): State<Arc<AppState>>,
    _auth: AuthUser,
    kind: Kind,
) -> ApiResult {
    let items = st.store.list(kind).map_err(|e| bad(&e))?;
    Ok(Json(json!(items)))
}

async fn get_h(
    State(st): State<Arc<AppState>>,
    _auth: AuthUser,
    kind: Kind,
    Path(id): Path<i64>,
) -> ApiResult {
    match st.store.get(kind, id).map_err(|e| bad(&e))? {
        Some(doc) => Ok(Json(doc)),
        None => Err(not_found()),
    }
}

async fn create_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
    kind: Kind,
    Json(body): Json<Value>,
) -> ApiResult {
    let doc = prepare(kind, body.clone(), None).map_err(|e| bad(&e))?;
    let enabled = doc["enabled"].as_bool().unwrap_or(true);
    let id = st.store.insert(kind, &doc, enabled).map_err(|e| bad(&e))?;
    st.store.patch_id(kind, id).map_err(|e| bad(&e))?;
    if kind == Kind::Certificates {
        write_cert_files(&st, id, &body).map_err(|e| bad(&e))?;
    }
    st.store.write_snapshot().map_err(|e| bad(&e))?;
    st.store.audit(auth.id, "create", kind.name(), id);
    let saved = st.store.get(kind, id).map_err(|e| bad(&e))?;
    Ok(Json(saved.unwrap_or(Value::Null)))
}

async fn update_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
    kind: Kind,
    Path(id): Path<i64>,
    Json(body): Json<Value>,
) -> ApiResult {
    let existing = st
        .store
        .get(kind, id)
        .map_err(|e| bad(&e))?
        .ok_or_else(not_found)?;
    let mut body = body;
    body["id"] = json!(id);
    let doc = prepare(kind, body.clone(), Some(&existing)).map_err(|e| bad(&e))?;
    let enabled = doc["enabled"].as_bool().unwrap_or(true);
    st.store.update(kind, id, &doc, enabled).map_err(|e| bad(&e))?;
    if kind == Kind::Certificates {
        write_cert_files(&st, id, &body).map_err(|e| bad(&e))?;
    }
    st.store.write_snapshot().map_err(|e| bad(&e))?;
    st.store.audit(auth.id, "update", kind.name(), id);
    let saved = st.store.get(kind, id).map_err(|e| bad(&e))?;
    Ok(Json(saved.unwrap_or(Value::Null)))
}

async fn delete_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
    kind: Kind,
    Path(id): Path<i64>,
) -> ApiResult {
    if !st.store.delete(kind, id).map_err(|e| bad(&e))? {
        return Err(not_found());
    }
    if kind == Kind::Certificates {
        let _ = std::fs::remove_file(st.store.data_dir.join(format!("certs/{id}.crt")));
        let _ = std::fs::remove_file(st.store.data_dir.join(format!("certs/{id}.key")));
    }
    st.store.write_snapshot().map_err(|e| bad(&e))?;
    st.store.audit(auth.id, "delete", kind.name(), id);
    Ok(Json(json!({ "deleted": true })))
}

async fn toggle_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
    kind: Kind,
    Path(id): Path<i64>,
) -> ApiResult {
    match st.store.toggle(kind, id).map_err(|e| bad(&e))? {
        Some(enabled) => {
            st.store.write_snapshot().map_err(|e| bad(&e))?;
            st.store.audit(auth.id, "toggle", kind.name(), id);
            Ok(Json(json!({ "id": id, "enabled": enabled })))
        }
        None => Err(not_found()),
    }
}

/// For provider=custom certificates: validate the PEM pair and write it to
/// /data/certs/<id>.crt|.key (key mode 600). PEM bodies never enter the DB
/// doc and are never logged.
fn write_cert_files(st: &AppState, id: i64, body: &Value) -> Result<(), String> {
    let provider = body["provider"].as_str().unwrap_or("");
    if provider != "custom" {
        return Ok(());
    }
    let cert_pem = body["cert_pem"].as_str().unwrap_or("");
    let key_pem = body["key_pem"].as_str().unwrap_or("");
    if cert_pem.is_empty() || key_pem.is_empty() {
        // On update, omitting the PEMs keeps the existing files.
        if st.store.data_dir.join(format!("certs/{id}.crt")).exists() {
            return Ok(());
        }
        return Err("custom certificate requires cert_pem and key_pem".into());
    }
    use pingora::tls::{pkey::PKey, x509::X509};
    let chain = X509::stack_from_pem(cert_pem.as_bytes())
        .map_err(|_| "cert_pem: invalid PEM certificate".to_string())?;
    if chain.is_empty() {
        return Err("cert_pem: empty chain".into());
    }
    PKey::private_key_from_pem(key_pem.as_bytes())
        .map_err(|_| "key_pem: invalid PEM private key".to_string())?;
    let crt_path = st.store.data_dir.join(format!("certs/{id}.crt"));
    let key_path = st.store.data_dir.join(format!("certs/{id}.key"));
    std::fs::write(&crt_path, cert_pem).map_err(|e| e.to_string())?;
    std::fs::write(&key_path, key_pem).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

// ---------- auth / setup / dashboard ----------

async fn setup_h(State(st): State<Arc<AppState>>, Json(body): Json<Value>) -> ApiResult {
    if st.store.user_count().map_err(|e| bad(&e))? > 0 {
        return Err(err(StatusCode::CONFLICT, "already set up"));
    }
    let email = body["email"].as_str().unwrap_or("");
    let name = body["name"].as_str().unwrap_or("");
    let password = body["password"].as_str().unwrap_or("");
    validate::email(email).map_err(|e| bad(&e))?;
    validate::password(password).map_err(|e| bad(&e))?;
    let hash = hash_password(password).map_err(|e| bad(&e))?;
    let id = st
        .store
        .create_user(email, name, &hash, &["admin".to_string()])
        .map_err(|e| bad(&e))?;
    st.store.audit(id, "setup", "users", id);
    let token = issue_token(&st.jwt_secret, id, email).map_err(|e| bad(&e))?;
    let user = st.store.user_by_id(id).map_err(|e| bad(&e))?;
    Ok(Json(json!({ "token": token, "user": user.map(|u| u.to_json()) })))
}

async fn login_h(State(st): State<Arc<AppState>>, Json(body): Json<Value>) -> ApiResult {
    let email = body["email"].as_str().unwrap_or("");
    let password = body["password"].as_str().unwrap_or("");
    let user = st.store.user_by_email(email).map_err(|e| bad(&e))?;
    let ok = match &user {
        Some(u) => u.enabled && verify_password(password, &u.password_hash),
        None => {
            // Spend comparable time to reduce user-enumeration signal.
            let _ = verify_password(password, "$2b$12$invalidinvalidinvalidinvalidinvalidinvalidinvalidinv");
            false
        }
    };
    if !ok {
        return Err(err(StatusCode::UNAUTHORIZED, "invalid credentials"));
    }
    let user = user.unwrap();
    let token = issue_token(&st.jwt_secret, user.id, &user.email).map_err(|e| bad(&e))?;
    Ok(Json(json!({ "token": token, "user": user.to_json() })))
}

async fn me_h(State(st): State<Arc<AppState>>, auth: AuthUser) -> ApiResult {
    match st.store.user_by_id(auth.id).map_err(|e| bad(&e))? {
        Some(u) if u.enabled => Ok(Json(u.to_json())),
        _ => Err(err(StatusCode::UNAUTHORIZED, "user gone or disabled")),
    }
}

/// Days since the unix epoch for today (UTC).
fn today_days() -> i64 {
    now_unix() / 86400
}

/// Convert a civil date (y, m, d) to days since the unix epoch
/// (Howard Hinnant's algorithm).
pub fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn iso_date_days(s: &str) -> Option<i64> {
    let date = s.get(0..10)?;
    let mut it = date.split('-');
    let y: i64 = it.next()?.parse().ok()?;
    let m: i64 = it.next()?.parse().ok()?;
    let d: i64 = it.next()?.parse().ok()?;
    Some(days_from_civil(y, m, d))
}

async fn dashboard_h(State(st): State<Arc<AppState>>, _auth: AuthUser) -> ApiResult {
    let s = &st.store;
    let certs = s.list(Kind::Certificates).map_err(|e| bad(&e))?;
    let today = today_days();
    let expiring = certs
        .iter()
        .filter(|c| {
            c["expires_at"]
                .as_str()
                .and_then(iso_date_days)
                .map(|d| d >= today && d - today <= 30)
                .unwrap_or(false)
        })
        .count();
    Ok(Json(json!({
        "proxy_hosts": s.count(Kind::ProxyHosts).map_err(|e| bad(&e))?,
        "redirection_hosts": s.count(Kind::RedirectionHosts).map_err(|e| bad(&e))?,
        "dead_hosts": s.count(Kind::DeadHosts).map_err(|e| bad(&e))?,
        "streams": s.count(Kind::Streams).map_err(|e| bad(&e))?,
        "certificates": s.count(Kind::Certificates).map_err(|e| bad(&e))?,
        "certificates_expiring_soon": expiring,
        "access_lists": s.count(Kind::AccessLists).map_err(|e| bad(&e))?,
        "users": s.user_count().map_err(|e| bad(&e))?,
        "version": env!("CARGO_PKG_VERSION"),
    })))
}

// ---------- users ----------

async fn users_list_h(State(st): State<Arc<AppState>>, _auth: AuthUser) -> ApiResult {
    let users = st.store.list_users().map_err(|e| bad(&e))?;
    Ok(Json(json!(users.iter().map(|u| u.to_json()).collect::<Vec<_>>())))
}

async fn user_get_h(
    State(st): State<Arc<AppState>>,
    _auth: AuthUser,
    Path(id): Path<i64>,
) -> ApiResult {
    match st.store.user_by_id(id).map_err(|e| bad(&e))? {
        Some(u) => Ok(Json(u.to_json())),
        None => Err(not_found()),
    }
}

async fn user_create_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
    Json(body): Json<Value>,
) -> ApiResult {
    let email = body["email"].as_str().unwrap_or("");
    let name = body["name"].as_str().unwrap_or("");
    let password = body["password"].as_str().unwrap_or("");
    validate::email(email).map_err(|e| bad(&e))?;
    validate::password(password).map_err(|e| bad(&e))?;
    let roles = parse_roles(&body);
    let hash = hash_password(password).map_err(|e| bad(&e))?;
    let id = st
        .store
        .create_user(email, name, &hash, &roles)
        .map_err(|_| err(StatusCode::CONFLICT, "email already exists"))?;
    st.store.audit(auth.id, "create", "users", id);
    let u = st.store.user_by_id(id).map_err(|e| bad(&e))?;
    Ok(Json(u.map(|u| u.to_json()).unwrap_or(Value::Null)))
}

fn parse_roles(body: &Value) -> Vec<String> {
    body["roles"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_else(|| vec!["admin".to_string()])
}

async fn user_update_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
    Path(id): Path<i64>,
    Json(body): Json<Value>,
) -> ApiResult {
    let existing = st
        .store
        .user_by_id(id)
        .map_err(|e| bad(&e))?
        .ok_or_else(not_found)?;
    let name = body["name"].as_str().unwrap_or(&existing.name);
    let roles = if body.get("roles").is_some() {
        parse_roles(&body)
    } else {
        existing.roles.clone()
    };
    let hash = match body["password"].as_str() {
        Some(p) if !p.is_empty() => {
            validate::password(p).map_err(|e| bad(&e))?;
            Some(hash_password(p).map_err(|e| bad(&e))?)
        }
        _ => None,
    };
    st.store
        .update_user(id, name, &roles, hash.as_deref())
        .map_err(|e| bad(&e))?;
    st.store.audit(auth.id, "update", "users", id);
    let u = st.store.user_by_id(id).map_err(|e| bad(&e))?;
    Ok(Json(u.map(|u| u.to_json()).unwrap_or(Value::Null)))
}

async fn user_delete_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
    Path(id): Path<i64>,
) -> ApiResult {
    if id == auth.id {
        return Err(bad("cannot delete yourself"));
    }
    if !st.store.delete_user(id).map_err(|e| bad(&e))? {
        return Err(not_found());
    }
    st.store.audit(auth.id, "delete", "users", id);
    Ok(Json(json!({ "deleted": true })))
}

async fn user_toggle_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
    Path(id): Path<i64>,
) -> ApiResult {
    match st.store.toggle_user(id).map_err(|e| bad(&e))? {
        Some(enabled) => {
            st.store.audit(auth.id, "toggle", "users", id);
            Ok(Json(json!({ "id": id, "enabled": enabled })))
        }
        None => Err(not_found()),
    }
}

// ---------- audit + settings ----------

async fn audit_h(
    State(st): State<Arc<AppState>>,
    _auth: AuthUser,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult {
    let limit: i64 = q
        .get("limit")
        .and_then(|v| v.parse().ok())
        .unwrap_or(96)
        .clamp(1, 900);
    let items = st.store.audit_list(limit).map_err(|e| bad(&e))?;
    Ok(Json(json!(items)))
}

async fn settings_get_h(State(st): State<Arc<AppState>>, _auth: AuthUser) -> ApiResult {
    Ok(Json(st.store.settings_get().map_err(|e| bad(&e))?))
}

async fn settings_put_h(
    State(st): State<Arc<AppState>>,
    auth: AuthUser,
    Json(body): Json<Value>,
) -> ApiResult {
    if !body.is_object() {
        return Err(bad("settings must be a JSON object"));
    }
    st.store.settings_put(&body).map_err(|e| bad(&e))?;
    st.store.audit(auth.id, "update", "settings", 0);
    Ok(Json(body))
}

// ---------- router ----------

fn resource(router: Router<Arc<AppState>>, base: &str, kind: Kind) -> Router<Arc<AppState>> {
    router
        .route(
            base,
            get({
                let k = kind;
                move |st, a| list_h(st, a, k)
            })
            .post({
                let k = kind;
                move |st, a, b| create_h(st, a, k, b)
            }),
        )
        .route(
            &format!("{base}/:id"),
            get({
                let k = kind;
                move |st, a, p| get_h(st, a, k, p)
            })
            .put({
                let k = kind;
                move |st, a, p, b| update_h(st, a, k, p, b)
            })
            .delete({
                let k = kind;
                move |st, a, p| delete_h(st, a, k, p)
            }),
        )
        .route(
            &format!("{base}/:id/toggle"),
            post({
                let k = kind;
                move |st, a, p| toggle_h(st, a, k, p)
            }),
        )
}

pub fn router(state: Arc<AppState>) -> Router {
    let mut r = Router::new()
        .route("/api/setup", post(setup_h))
        .route("/api/auth/login", post(login_h))
        .route("/api/auth/me", get(me_h))
        .route("/api/dashboard", get(dashboard_h))
        .route("/api/users", get(users_list_h).post(user_create_h))
        .route(
            "/api/users/:id",
            get(user_get_h).put(user_update_h).delete(user_delete_h),
        )
        .route("/api/users/:id/toggle", post(user_toggle_h))
        .route("/api/audit-log", get(audit_h))
        .route("/api/settings", get(settings_get_h).put(settings_put_h));
    r = resource(r, "/api/proxy-hosts", Kind::ProxyHosts);
    r = resource(r, "/api/redirection-hosts", Kind::RedirectionHosts);
    r = resource(r, "/api/dead-hosts", Kind::DeadHosts);
    r = resource(r, "/api/streams", Kind::Streams);
    r = resource(r, "/api/certificates", Kind::Certificates);
    r = resource(r, "/api/access-lists", Kind::AccessLists);
    r.with_state(state)
}

pub async fn serve(state: Arc<AppState>, addr: &str) -> Result<(), String> {
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| e.to_string())?;
    log::info!("admin api listening on {addr}");
    axum::serve(listener, router(state))
        .await
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_days() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 1, 1), 10957);
        assert_eq!(iso_date_days("2027-03-09T00:00:00Z"), Some(days_from_civil(2027, 3, 9)));
        assert_eq!(iso_date_days("garbage"), None);
    }
}
