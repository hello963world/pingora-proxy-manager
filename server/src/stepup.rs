//! TOTP step-up state and the sensitive-route gate matrix.
//!
//! A successful step-up is deliberately server-side state keyed by user
//! id (not a claim the client can mint or extend): after proving the
//! second factor once, sensitive operations are allowed for five
//! minutes. The state is process-local; a restart simply asks for the
//! code again, which fails closed.
//!
//! Session-token versions live in the settings document under an
//! internal key that the settings API strips on read and preserves on
//! write. Bumping a user's version (password change/reset) revokes
//! every previously issued JWT for that user, including across process
//! restarts, without a schema migration.

use crate::store::Store;
use axum::http::Method;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Mutex;

pub const STEP_UP_TTL_SECS: i64 = 5 * 60;
pub const SESSION_VERSIONS_KEY: &str = "__session_versions";

#[derive(Default)]
pub struct StepUpState {
    active_until: Mutex<HashMap<i64, i64>>,
}

impl StepUpState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Mark `user_id` stepped-up until `now + STEP_UP_TTL_SECS`.
    /// Returns the expiry (unix seconds).
    pub fn mark(&self, user_id: i64, now: i64) -> i64 {
        let until = now + STEP_UP_TTL_SECS;
        self.active_until.lock().unwrap().insert(user_id, until);
        until
    }

    /// The live step-up expiry for a user, pruning an expired entry.
    pub fn active_until(&self, user_id: i64, now: i64) -> Option<i64> {
        let mut map = self.active_until.lock().unwrap();
        match map.get(&user_id).copied() {
            Some(until) if until > now => Some(until),
            Some(_) => {
                map.remove(&user_id);
                None
            }
            None => None,
        }
    }

    pub fn is_active(&self, user_id: i64, now: i64) -> bool {
        self.active_until(user_id, now).is_some()
    }

    pub fn clear(&self, user_id: i64) {
        self.active_until.lock().unwrap().remove(&user_id);
    }
}

/// Current session-token version for a user (0 when never revoked).
/// A corrupt/unreadable settings document fails closed with
/// `i64::MAX`: treating it as {} would reset every version to 0 and
/// resurrect tokens that revocation had killed.
pub fn session_version(store: &Store, user_id: i64) -> i64 {
    let doc = match store.settings_get() {
        Ok(doc) => doc,
        Err(_) => return i64::MAX,
    };
    doc.get(SESSION_VERSIONS_KEY)
        .and_then(|v| v.get(user_id.to_string()))
        .and_then(|v| v.as_i64())
        .unwrap_or(0)
}

/// Revoke every session token issued so far for `user_id` by bumping
/// the persisted token version. Returns the new version, which the
/// caller embeds in a freshly issued token when the current session
/// should survive (own password change).
pub fn revoke_sessions(store: &Store, user_id: i64) -> Result<i64, String> {
    let mut next = 0i64;
    store.settings_mutate(|doc| {
        let obj = doc.as_object_mut().expect("settings doc is an object");
        let versions = obj
            .entry(SESSION_VERSIONS_KEY.to_string())
            .or_insert_with(|| json!({}));
        if !versions.is_object() {
            *versions = json!({});
        }
        let versions = versions.as_object_mut().expect("checked object above");
        next = versions
            .get(&user_id.to_string())
            .and_then(|v| v.as_i64())
            .unwrap_or(0)
            + 1;
        versions.insert(user_id.to_string(), json!(next));
        Ok(())
    })?;
    Ok(next)
}

/// Whether a route is sensitive enough to require step-up for
/// TOTP-enabled users. Reads are never gated, with one deliberate
/// exception: certificate download returns a private key.
///
/// `POST /api/ai/chat/confirm` is handled by the caller, which peeks
/// at the body: only `approve: true` is gated, rejecting a proposed
/// change must always be possible.
pub fn is_gated_route(method: &Method, path: &str) -> bool {
    let seg: Vec<&str> = path.trim_matches('/').split('/').collect();
    match (method.as_str(), seg.as_slice()) {
        // User management: create / update / delete / toggle.
        ("POST", ["api", "users"]) => true,
        ("PUT" | "DELETE", ["api", "users", _]) => true,
        ("POST", ["api", "users", _, "toggle"]) => true,
        // Panel-wide configuration.
        ("PUT", ["api", "settings"]) => true,
        ("PUT" | "DELETE", ["api", "panel-domain"]) => true,
        ("POST", ["api", "cache", "clear"]) => true,
        // Checklist apply mutates hosts/settings/Cloudflare in bulk.
        ("POST", ["api", "checklists", _, "apply"]) => true,
        ("POST", ["api", "ddos", "unban"]) => true,
        ("POST", ["api", "geoip", "update"]) => true,
        ("POST", ["api", "bot", "update"]) => true,
        // Cloudflare credential + every Cloudflare write (DNS,
        // zone settings, cache settings, purge, Origin CA).
        ("PUT" | "DELETE", ["api", "cloudflare", "token"]) => true,
        ("POST", ["api", "cloudflare", "zones", _, "dns"]) => true,
        ("PUT" | "DELETE", ["api", "cloudflare", "zones", _, "dns", _]) => true,
        ("PATCH", ["api", "cloudflare", "zones", _, "settings", _]) => true,
        ("PATCH", ["api", "cloudflare", "zones", _, "cache-settings"]) => true,
        ("POST", ["api", "cloudflare", "zones", _, "purge"]) => true,
        ("POST", ["api", "cloudflare", "zones", _, "origin-certificates"]) => true,
        ("DELETE", ["api", "cloudflare", "origin-certificates", _]) => true,
        // AI provider credentials + conversation deletion.
        ("POST", ["api", "ai", "providers"]) => true,
        ("PUT" | "DELETE", ["api", "ai", "providers", _]) => true,
        ("POST", ["api", "ai", "providers", _, "test"]) => true,
        ("DELETE", ["api", "ai", "conversations", _]) => true,
        // Performance test generates outbound traffic on demand.
        ("POST", ["api", "perf", "test"]) => true,
        // Certificate actions that mutate or probe.
        ("POST", ["api", "certificates", _, "renew"]) => true,
        // One-click SSL creates/attaches a certificate and can
        // flip Force SSL: same sensitivity as a host update.
        ("POST", ["api", "proxy-hosts", _, "ssl"]) => true,
        ("POST", ["api", "certificates", _, "validate"]) => true,
        ("POST", ["api", "certificates", _, "test-http"]) => true,
        // Self-service credential changes (password / 2FA lifecycle).
        // Profile name/email PUT is body-dependent and gated by the
        // caller only when the email actually changes.
        ("PUT", ["api", "auth", "password"]) => true,
        ("POST", ["api", "auth", "2fa", "setup"]) => true,
        ("POST", ["api", "auth", "2fa", "enable"]) => true,
        ("POST", ["api", "auth", "2fa", "disable"]) => true,
        ("POST", ["api", "auth", "2fa", "recovery", "regenerate"]) => true,
        // Certificate private-key download (GET included on purpose).
        ("GET" | "HEAD" | "POST", ["api", "certificates", _, "download"]) => true,
        // Resource mutations: create / update / toggle / delete for
        // every managed resource (audit S6 — previously only deletes
        // were gated, so a stolen session could reroute traffic).
        (
            "POST",
            ["api", "proxy-hosts" | "redirection-hosts" | "dead-hosts" | "streams" | "certificates"
            | "access-lists"],
        ) => true,
        (
            "PUT" | "DELETE",
            ["api", "proxy-hosts" | "redirection-hosts" | "dead-hosts" | "streams" | "certificates"
            | "access-lists", _],
        ) => true,
        (
            "POST",
            ["api", "proxy-hosts" | "redirection-hosts" | "dead-hosts" | "streams" | "certificates"
            | "access-lists", _, "toggle"],
        ) => true,
        _ => false,
    }
}

/// The AI confirmation route, gated only when approving.
pub fn is_ai_confirm_route(method: &Method, path: &str) -> bool {
    *method == Method::POST && path == "/api/ai/chat/confirm"
}

/// True when an AI-confirm request body approves a pending action.
pub fn ai_confirm_approves(body: &[u8]) -> bool {
    serde_json::from_slice::<Value>(body)
        .map(|v| v["approve"].as_bool() == Some(true))
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn step_up_window_expires_and_clears() {
        let st = StepUpState::new();
        assert!(!st.is_active(7, 1_000));
        let until = st.mark(7, 1_000);
        assert_eq!(until, 1_000 + STEP_UP_TTL_SECS);
        assert!(st.is_active(7, 1_000));
        assert!(st.is_active(7, until - 1));
        assert!(!st.is_active(7, until));
        assert_eq!(st.active_until(7, until), None);
        // Other users are unaffected; clear drops a live window.
        st.mark(8, 1_000);
        assert!(st.is_active(8, 1_100));
        st.clear(8);
        assert!(!st.is_active(8, 1_100));
    }

    #[test]
    fn gated_route_matrix() {
        let gated = [
            ("POST", "/api/users"),
            ("PUT", "/api/users/3"),
            ("DELETE", "/api/users/3"),
            ("POST", "/api/users/3/toggle"),
            ("PUT", "/api/settings"),
            ("PUT", "/api/panel-domain"),
            ("DELETE", "/api/panel-domain"),
            ("PUT", "/api/cloudflare/token"),
            ("DELETE", "/api/cloudflare/token"),
            ("POST", "/api/cloudflare/zones/z1/purge"),
            ("POST", "/api/cloudflare/zones/z1/origin-certificates"),
            ("DELETE", "/api/cloudflare/origin-certificates/c1"),
            ("DELETE", "/api/certificates/3"),
            ("GET", "/api/certificates/3/download"),
            ("POST", "/api/certificates/3/download"),
            ("DELETE", "/api/proxy-hosts/3"),
            ("DELETE", "/api/redirection-hosts/3"),
            ("DELETE", "/api/dead-hosts/3"),
            ("DELETE", "/api/streams/3"),
            ("DELETE", "/api/access-lists/3"),
            ("POST", "/api/cache/clear"),
            ("POST", "/api/checklists/security/apply"),
            ("POST", "/api/ddos/unban"),
            ("POST", "/api/geoip/update"),
            ("POST", "/api/bot/update"),
            ("POST", "/api/proxy-hosts"),
            ("PUT", "/api/proxy-hosts/3"),
            ("POST", "/api/proxy-hosts/3/toggle"),
            ("POST", "/api/redirection-hosts"),
            ("PUT", "/api/dead-hosts/3"),
            ("POST", "/api/streams"),
            ("PUT", "/api/streams/3"),
            ("POST", "/api/certificates"),
            ("PUT", "/api/access-lists/3"),
            ("POST", "/api/certificates/3/renew"),
            ("POST", "/api/proxy-hosts/3/ssl"),
            ("POST", "/api/certificates/3/validate"),
            ("POST", "/api/certificates/3/test-http"),
            ("POST", "/api/ai/providers"),
            ("PUT", "/api/ai/providers/3"),
            ("DELETE", "/api/ai/providers/3"),
            ("POST", "/api/ai/providers/3/test"),
            ("DELETE", "/api/ai/conversations/3"),
            ("POST", "/api/perf/test"),
            ("POST", "/api/cloudflare/zones/z1/dns"),
            ("PUT", "/api/cloudflare/zones/z1/dns/r1"),
            ("DELETE", "/api/cloudflare/zones/z1/dns/r1"),
            ("PATCH", "/api/cloudflare/zones/z1/settings/ssl"),
            ("PATCH", "/api/cloudflare/zones/z1/cache-settings"),
            ("PUT", "/api/auth/password"),
            ("POST", "/api/auth/2fa/setup"),
            ("POST", "/api/auth/2fa/enable"),
            ("POST", "/api/auth/2fa/disable"),
            ("POST", "/api/auth/2fa/recovery/regenerate"),
        ];
        for (m, p) in gated {
            assert!(
                is_gated_route(&Method::from_bytes(m.as_bytes()).unwrap(), p),
                "{m} {p} must be gated"
            );
        }
        let open = [
            ("GET", "/api/users"),
            ("GET", "/api/users/3"),
            ("GET", "/api/settings"),
            ("GET", "/api/panel-domain"),
            ("GET", "/api/cloudflare/status"),
            ("GET", "/api/cloudflare/zones/z1/origin-certificates"),
            ("GET", "/api/proxy-hosts"),
            ("GET", "/api/proxy-hosts/3"),
            ("GET", "/api/certificates/3/acme"),
            ("POST", "/api/auth/step-up"),
            ("GET", "/api/auth/step-up"),
            ("GET", "/api/auth/me"),
            ("GET", "/api/checklists"),
            ("GET", "/api/bot/status"),
            ("GET", "/api/checklists/security"),
            ("POST", "/api/ai/chat"),
            ("GET", "/api/ai/providers"),
            ("GET", "/api/cloudflare/zones/z1/dns"),
            ("GET", "/api/cloudflare/zones/z1/settings"),
            ("GET", "/api/perf/runs"),
        ];
        for (m, p) in open {
            assert!(
                !is_gated_route(&Method::from_bytes(m.as_bytes()).unwrap(), p),
                "{m} {p} must not be gated"
            );
        }
        // AI confirm: approve gated, reject always allowed.
        assert!(is_ai_confirm_route(&Method::POST, "/api/ai/chat/confirm"));
        assert!(ai_confirm_approves(br#"{"approve":true}"#));
        assert!(!ai_confirm_approves(br#"{"approve":false}"#));
        assert!(!ai_confirm_approves(b"not json"));
    }
}
