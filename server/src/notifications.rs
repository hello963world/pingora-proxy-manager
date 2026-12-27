//! Server-side panel notifications: one derivation shared by the
//! bell UI and the AI assistant, with per-user read/dismissed state
//! persisted in settings (`__notif_state`). A notification's `sig`
//! is a content signature: read/dismissed sticks while content is
//! unchanged and reappears when the underlying condition changes.

use crate::store::{Kind, Store};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub const STATE_KEY: &str = "__notif_state";

fn sig(parts: &[&str]) -> String {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p.as_bytes());
        h.update(b"|");
    }
    format!("{:x}", h.finalize())[..16].to_string()
}

fn notif(id: &str, severity: &str, title: &str, subtitle: String, to: &str, sig_parts: &[&str]) -> Value {
    json!({
        "id": id,
        "severity": severity,
        "title": title,
        "subtitle": subtitle,
        "to": to,
        "sig": sig(sig_parts),
    })
}

/// Derive current notifications from live panel state.
pub fn derive(store: &Store, now: i64) -> Vec<Value> {
    let mut out = Vec::new();
    // Certificates: expired / expiring within 30 days.
    if let Ok(certs) = store.list(Kind::Certificates) {
        for c in certs {
            let id = c["id"].as_i64().unwrap_or(0);
            let domains = c["domain_names"].as_array().map(|a| a.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>().join(", ")).unwrap_or_default();
            if let Some(exp) = c["expires_at"].as_str() {
                if let Some(ts) = crate::acme::iso_to_unix(exp) {
                    let days = (ts - now) / 86400;
                    if ts <= now {
                        out.push(notif(&format!("cert-expired-{id}"), "danger", "certificate_expired",
                            domains.clone(), "/certificates", &[&id.to_string(), exp, "expired"]));
                    } else if days <= 30 {
                        out.push(notif(&format!("cert-expiring-{id}"), "warning", "certificate_expiring",
                            format!("{domains} ({days}d)"), "/certificates", &[&id.to_string(), exp, &days.to_string()]));
                    }
                }
            }
            if let Some(err) = c["pending_ssl_error"].as_str().filter(|e| !e.is_empty()) {
                out.push(notif(&format!("cert-error-{id}"), "danger", "certificate_error",
                    format!("{domains}: {err}"), "/certificates", &[&id.to_string(), err]));
            }
        }
    }
    // Panel domain failure.
    let pd = crate::panel::panel_domain_status(store);
    if pd["status"].as_str() == Some("failed") {
        let domain = pd["domain"].as_str().unwrap_or("").to_string();
        let error = pd["error"].as_str().unwrap_or("").to_string();
        out.push(notif("panel-domain-failed", "danger", "panel_domain_failed",
            format!("{domain}: {error}"), "/settings", &[&domain, &error]));
    }
    // Failed 2FA logins in the last 24h (audit).
    if let Ok(count) = store.audit_action_count_since("login_2fa_failed", now - 86400) {
        if count > 0 {
            out.push(notif("failed-2fa", "warning", "failed_2fa_logins",
                count.to_string(), "/audit-log", &[&count.to_string(), &(now / 86400).to_string()]));
        }
    }
    // DDoS bans (recent events from status).
    let ddos = crate::ddos::status();
    if let Some(events) = ddos["active_bans"].as_array() {
        for (i, ev) in events.iter().take(5).enumerate() {
            let ip = ev["ip"].as_str().unwrap_or("").to_string();
            if ip.is_empty() { continue; }
            out.push(notif(&format!("ddos-ban-{i}"), "warning", "ddos_ban",
                ip.clone(), "/security", &[&ip, &ev.to_string()]));
        }
    }
    // Disk pressure from system stats is derived in the UI health
    // poll; the assistant reads /api/system via its system tool.
    out
}

fn state_map(store: &Store, user_id: i64) -> serde_json::Map<String, Value> {
    let doc = store.settings_get().unwrap_or_else(|_| json!({}));
    doc[STATE_KEY][user_id.to_string()].as_object().cloned().unwrap_or_default()
}

/// Notifications annotated with this user's read/dismissed state.
/// Dismissed items are omitted unless `include_dismissed`.
pub fn list_for_user(store: &Store, user_id: i64, now: i64, include_dismissed: bool) -> Vec<Value> {
    let state = state_map(store, user_id);
    derive(store, now).into_iter().filter_map(|mut n| {
        let s = n["sig"].as_str().unwrap_or("").to_string();
        let st = state.get(&s).and_then(|v| v.as_str()).unwrap_or("");
        if st == "dismissed" && !include_dismissed { return None; }
        n["read"] = json!(st == "read" || st == "dismissed");
        n["dismissed"] = json!(st == "dismissed");
        Some(n)
    }).collect()
}

/// Set state ("read" | "dismissed" | "" to clear) for one sig, or
/// every current sig when `sig` is "*". Returns affected count.
pub fn set_state(store: &Store, user_id: i64, sig: &str, value: &str, now: i64) -> Result<usize, String> {
    let _guard = store.lock_mutations();
    let mut doc = store.settings_get()?;
    if !doc.is_object() { doc = json!({}); }
    let obj = doc.as_object_mut().unwrap();
    let all = obj.entry(STATE_KEY).or_insert_with(|| json!({}));
    let user = all.as_object_mut().ok_or("notif state corrupt")?
        .entry(user_id.to_string()).or_insert_with(|| json!({}));
    let user = user.as_object_mut().ok_or("notif state corrupt")?;
    let sigs: Vec<String> = if sig == "*" {
        derive(store, now).iter().filter_map(|n| n["sig"].as_str().map(str::to_string)).collect()
    } else {
        vec![sig.to_string()]
    };
    let count = sigs.len();
    for s in sigs {
        if value.is_empty() { user.remove(&s); } else { user.insert(s, json!(value)); }
    }
    // Prune stale sigs beyond 500 entries.
    while user.len() > 500 {
        if let Some(k) = user.keys().next().cloned() { user.remove(&k); } else { break; }
    }
    store.settings_put(&doc)?;
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sig_changes_with_content() {
        assert_ne!(sig(&["a", "1"]), sig(&["a", "2"]));
        assert_eq!(sig(&["a", "1"]), sig(&["a", "1"]));
    }
}
