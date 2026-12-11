//! Shared entity models — the fixed cross-track API contract lives here.
//! Field names are contractual; do not rename.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Location {
    pub path: String,
    pub forward_scheme: String,
    pub forward_host: String,
    pub forward_port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyHost {
    pub id: i64,
    pub domain_names: Vec<String>,
    pub forward_scheme: String,
    pub forward_host: String,
    pub forward_port: u16,
    pub certificate_id: Option<i64>,
    pub ssl_forced: bool,
    pub http2_support: bool,
    pub hsts_enabled: bool,
    pub block_exploits: bool,
    pub websocket_support: bool,
    pub access_list_id: Option<i64>,
    #[serde(default)]
    pub locations: Vec<Location>,
    pub enabled: bool,
    #[serde(default)]
    pub created_at: i64,
    #[serde(default)]
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedirectionHost {
    pub id: i64,
    pub domain_names: Vec<String>,
    pub forward_scheme: String,
    pub forward_domain: String,
    pub status_code: u16,
    pub preserve_path: bool,
    pub certificate_id: Option<i64>,
    pub ssl_forced: bool,
    pub enabled: bool,
    #[serde(default)]
    pub created_at: i64,
    #[serde(default)]
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeadHost {
    pub id: i64,
    pub domain_names: Vec<String>,
    pub certificate_id: Option<i64>,
    pub ssl_forced: bool,
    pub enabled: bool,
    #[serde(default)]
    pub created_at: i64,
    #[serde(default)]
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Stream {
    pub id: i64,
    pub incoming_port: u16,
    #[serde(default = "default_protocol")]
    pub protocol: String,
    pub forward_host: String,
    pub forward_port: u16,
    pub certificate_id: Option<i64>,
    #[serde(default)]
    pub ssl_enabled: bool,
    pub enabled: bool,
    #[serde(default)]
    pub created_at: i64,
    #[serde(default)]
    pub updated_at: i64,
}

fn default_protocol() -> String {
    "tcp".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Certificate {
    pub id: i64,
    pub domain_names: Vec<String>,
    /// "letsencrypt" | "custom"
    pub provider: String,
    /// Upload-only fields: accepted on create, never stored in the doc,
    /// never returned by GET. The API layer writes them to
    /// /data/certs/<id>.crt|.key and strips them before persisting.
    #[serde(default, skip_serializing)]
    pub cert_pem: Option<String>,
    #[serde(default, skip_serializing)]
    pub key_pem: Option<String>,
    pub expires_at: Option<String>,
    pub auto_renew: bool,
    #[serde(default)]
    pub created_at: i64,
    #[serde(default)]
    pub updated_at: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AccessClient {
    pub address: String,
    /// "allow" | "deny"
    pub directive: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessAuthItem {
    pub username: String,
    /// On input: plaintext, hashed with bcrypt by the API layer before
    /// storage. In stored docs this field always holds a bcrypt hash.
    pub password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessList {
    pub id: i64,
    pub name: String,
    pub satisfy_any: bool,
    pub pass_auth: bool,
    #[serde(default)]
    pub clients: Vec<AccessClient>,
    #[serde(default)]
    pub auth_items: Vec<AccessAuthItem>,
    #[serde(default)]
    pub created_at: i64,
    #[serde(default)]
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    pub id: i64,
    pub email: String,
    pub name: String,
    #[serde(default)]
    pub roles: Vec<String>,
    pub enabled: bool,
    #[serde(default)]
    pub created_at: i64,
    #[serde(default)]
    pub updated_at: i64,
}

/// Everything the data plane needs, in one atomically-swapped document.
/// Written by the API after every mutation, polled by the data plane.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Snapshot {
    #[serde(default)]
    pub proxy_hosts: Vec<ProxyHost>,
    #[serde(default)]
    pub redirection_hosts: Vec<RedirectionHost>,
    #[serde(default)]
    pub dead_hosts: Vec<DeadHost>,
    #[serde(default)]
    pub certificates: Vec<Certificate>,
    #[serde(default)]
    pub access_lists: Vec<AccessList>,
}

impl Snapshot {
    pub fn proxy_host_for(&self, host: &str) -> Option<&ProxyHost> {
        let host = host.to_lowercase();
        self.proxy_hosts
            .iter()
            .filter(|h| h.enabled)
            .find(|h| h.domain_names.iter().any(|d| domain_matches(d, &host)))
    }

    pub fn redirection_host_for(&self, host: &str) -> Option<&RedirectionHost> {
        let host = host.to_lowercase();
        self.redirection_hosts
            .iter()
            .filter(|h| h.enabled)
            .find(|h| h.domain_names.iter().any(|d| domain_matches(d, &host)))
    }

    pub fn dead_host_for(&self, host: &str) -> Option<&DeadHost> {
        let host = host.to_lowercase();
        self.dead_hosts
            .iter()
            .filter(|h| h.enabled)
            .find(|h| h.domain_names.iter().any(|d| domain_matches(d, &host)))
    }

    pub fn access_list(&self, id: i64) -> Option<&AccessList> {
        self.access_lists.iter().find(|l| l.id == id)
    }

    /// Certificate id that should terminate TLS for `host`, if any enabled
    /// host (proxy/redirection/dead) with a certificate matches it.
    pub fn certificate_id_for(&self, host: &str) -> Option<i64> {
        if let Some(h) = self.proxy_host_for(host) {
            return h.certificate_id;
        }
        if let Some(h) = self.redirection_host_for(host) {
            return h.certificate_id;
        }
        if let Some(h) = self.dead_host_for(host) {
            return h.certificate_id;
        }
        None
    }
}

/// Exact match, or single-label wildcard ("*.example.com").
pub fn domain_matches(pattern: &str, host: &str) -> bool {
    let pattern = pattern.to_lowercase();
    if pattern == host {
        return true;
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        if let Some(rest) = host.strip_suffix(suffix) {
            let label = rest.strip_suffix('.').unwrap_or("");
            return !label.is_empty() && !label.contains('.');
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_matching() {
        assert!(domain_matches("example.com", "example.com"));
        assert!(domain_matches("*.example.com", "a.example.com"));
        assert!(!domain_matches("*.example.com", "a.b.example.com"));
        assert!(!domain_matches("*.example.com", "example.com"));
        assert!(!domain_matches("example.com", "other.com"));
    }
}
