//! Minimal JSON-over-HTTP client for the panel API.
//!
//! Wraps a shared `ureq` agent. Every method returns the decoded JSON
//! body on 2xx; on any other status the server's flat `{"error": msg}`
//! text becomes the error message. Authenticated calls send the session
//! token as a Bearer header; `post_no_auth` is for login/setup.

use anyhow::{anyhow, Context, Result};
use serde_json::Value;
use std::time::Duration;
use ureq::Agent;

/// Settings keys the server protects: it strips/preserves them on
/// PUT, so writing them through the generic settings document is a
/// silent no-op. CLI and MCP refuse them up front with a clear error
/// instead of reporting a misleading success (audit D1). The
/// Cloudflare token has its own endpoint (`ppm cloudflare connect`);
/// `__*` keys are internal server state (session versions, token
/// HMAC companions, key-check proofs).
pub fn check_settings_key(key: &str) -> Result<()> {
    if key == "cf_api_token" {
        return Err(anyhow!(
            "settings key 'cf_api_token' is protected and cannot be set here; \
             use `ppm cloudflare connect` to store a Cloudflare API token"
        ));
    }
    if key.starts_with("__") {
        return Err(anyhow!(
            "settings key '{key}' is internal server state and cannot be set"
        ));
    }
    Ok(())
}

/// Validate and percent-encode one Cloudflare identifier used as a URL
/// path segment (zone id, DNS record id, setting key, Origin CA
/// certificate id). Cloudflare ids are alphanumeric; setting keys add
/// underscores. Anything outside the unreserved set — slashes, `..`,
/// query/fragment markers, whitespace, control characters — is refused
/// outright instead of being spliced into the panel API path, and the
/// accepted value is percent-encoded as a second line of defense.
pub fn cf_segment(kind: &str, id: &str) -> Result<String> {
    let id = id.trim();
    if id.is_empty() || id.len() > 128 {
        return Err(anyhow!("invalid {kind}: must be 1-128 characters"));
    }
    if id == "." || id == ".." || id.starts_with('.') {
        return Err(anyhow!("invalid {kind}: {id:?}"));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~'))
    {
        return Err(anyhow!(
            "invalid {kind}: only letters, digits, '-', '_', '.' and '~' are allowed"
        ));
    }
    let mut out = String::with_capacity(id.len());
    for b in id.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    Ok(out)
}

pub struct Client {
    base: String,
    token: Option<String>,
    agent: Agent,
    /// Long-timeout agent for slow operations (perf tests run up to
    /// 30s server-side; GeoIP/bot database updates download files).
    slow_agent: Agent,
}

impl Client {
    /// `base` is normalized: trailing slashes are stripped so paths can
    /// always be joined as `{base}/api/...`.
    pub fn new(base: String, token: Option<String>) -> Client {
        let agent: Agent = Agent::config_builder()
            // Status handling is done here so the server's error body
            // can be read and surfaced.
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(30)))
            .build()
            .into();
        let slow_agent: Agent = Agent::config_builder()
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(180)))
            .build()
            .into();
        Client {
            base: base.trim_end_matches('/').to_string(),
            token,
            agent,
            slow_agent,
        }
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    pub fn has_token(&self) -> bool {
        self.token.is_some()
    }

    fn request(&self, method: &str, path: &str, body: Option<Value>, auth: bool) -> Result<Value> {
        self.request_agent(&self.agent, method, path, body, auth)
    }

    fn request_agent(
        &self,
        agent: &Agent,
        method: &str,
        path: &str,
        body: Option<Value>,
        auth: bool,
    ) -> Result<Value> {
        let url = format!("{}{}", self.base, path);
        let bearer = if auth {
            self.token.as_deref().map(|t| format!("Bearer {t}"))
        } else {
            None
        };
        // ureq has two builder types: WithBody (POST/PUT) and
        // WithoutBody (GET/DELETE). This client's callers only ever
        // pair POST/PUT with a body and GET/DELETE without one.
        let mut resp = match (method, body) {
            ("POST", Some(b)) | ("PUT", Some(b)) | ("PATCH", Some(b)) => {
                let mut req = match method {
                    "POST" => agent.post(&url),
                    "PUT" => agent.put(&url),
                    _ => agent.patch(&url),
                };
                if let Some(h) = &bearer {
                    req = req.header("Authorization", h);
                }
                req.header("Content-Type", "application/json")
                    .send(b.to_string())
                    .with_context(|| format!("cannot reach {} at {}", path, self.base))?
            }
            ("GET", None) | ("DELETE", None) => {
                let mut req = if method == "GET" {
                    agent.get(&url)
                } else {
                    agent.delete(&url)
                };
                if let Some(h) = &bearer {
                    req = req.header("Authorization", h);
                }
                req.call()
                    .with_context(|| format!("cannot reach {} at {}", path, self.base))?
            }
            (other, _) => return Err(anyhow!("unsupported HTTP method {other}")),
        };
        let status = resp.status().as_u16();
        let text = resp.body_mut().read_to_string().unwrap_or_default();
        if (200..300).contains(&status) {
            if text.trim().is_empty() {
                return Ok(Value::Null);
            }
            return serde_json::from_str(&text)
                .with_context(|| format!("invalid JSON in response from {path}"));
        }
        let msg = serde_json::from_str::<Value>(&text)
            .ok()
            .and_then(|v| v["error"].as_str().map(str::to_string))
            .unwrap_or_else(|| {
                if text.trim().is_empty() {
                    format!("HTTP {status}")
                } else {
                    text.trim().to_string()
                }
            });
        if msg == "step_up_required" {
            // Sensitive operation on a 2FA-enabled account: tell the
            // operator exactly how to unlock it. MCP tool errors
            // surface this same text through the client.
            return Err(anyhow!(
                "step_up_required: this operation needs a fresh TOTP step-up; run `ppm step-up` and retry (HTTP {status})"
            ));
        }
        Err(anyhow!("{msg} (HTTP {status})"))
    }

    pub fn get(&self, path: &str) -> Result<Value> {
        self.request("GET", path, None, true)
    }

    pub fn post(&self, path: &str, body: Value) -> Result<Value> {
        self.request("POST", path, Some(body), true)
    }

    pub fn put(&self, path: &str, body: Value) -> Result<Value> {
        self.request("PUT", path, Some(body), true)
    }

    /// PATCH — used by the Cloudflare settings endpoints, which the
    /// server exposes as HTTP PATCH.
    pub fn patch(&self, path: &str, body: Value) -> Result<Value> {
        self.request("PATCH", path, Some(body), true)
    }

    pub fn delete(&self, path: &str) -> Result<Value> {
        self.request("DELETE", path, None, true)
    }

    /// POST with the long timeout (perf test, database updates).
    pub fn post_slow(&self, path: &str, body: Value) -> Result<Value> {
        self.request_agent(&self.slow_agent, "POST", path, Some(body), true)
    }

    /// POST without the Authorization header (login, setup).
    pub fn post_no_auth(&self, path: &str, body: Value) -> Result<Value> {
        self.request("POST", path, Some(body), false)
    }
}

#[cfg(test)]
mod tests {
    use super::check_settings_key;

    #[test]
    fn cloudflare_segments_are_validated() {
        use super::cf_segment;
        assert_eq!(cf_segment("zone id", "abc123").unwrap(), "abc123");
        assert_eq!(
            cf_segment("setting key", "always_use_https").unwrap(),
            "always_use_https"
        );
        for bad in ["", "../etc", "a/b", "a?x=1", "a#frag", "a b", "..", ".hidden", "a%2fb"] {
            assert!(cf_segment("zone id", bad).is_err(), "{bad:?} must be refused");
        }
    }

    #[test]
    fn protected_settings_keys_are_refused() {
        assert!(check_settings_key("cf_api_token").is_err());
        assert!(check_settings_key("__session_versions").is_err());
        assert!(check_settings_key("__anything").is_err());
        assert!(check_settings_key("ddos_enabled").is_ok());
        assert!(check_settings_key("allow_private_upstreams").is_ok());
    }
}
