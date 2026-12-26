//! Outbound proxy settings (SOCKS5 / HTTP / HTTPS) selectable per
//! section (AI assistant, ACME/SSL issuance, Cloudflare API), each
//! with its own enable toggle. Stored in settings doc; passwords are
//! redacted on read and preserved on blank write (api.rs).
use serde_json::{json, Value};
use std::sync::RwLock;
use std::time::Duration;

#[derive(Clone, Debug, PartialEq)]
pub struct ProxyCfg {
    pub id: String,
    pub name: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
}
impl ProxyCfg {
    pub fn url(&self) -> String {
        if self.username.is_empty() {
            format!("{}://{}:{}", self.scheme, self.host, self.port)
        } else {
            format!(
                "{}://{}:{}@{}:{}",
                self.scheme,
                urlencode(&self.username),
                urlencode(&self.password),
                self.host,
                self.port
            )
        }
    }
    pub fn redacted(&self) -> Value {
        json!({"id":self.id,"name":self.name,"scheme":self.scheme,"host":self.host,
               "port":self.port,"username":self.username,"password":"",
               "has_password":!self.password.is_empty()})
    }
}
fn urlencode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

#[derive(Clone, Default)]
pub struct OutboundConfig {
    pub proxies: Vec<ProxyCfg>,
    pub ai_enabled: bool,
    pub ai_id: String,
    pub acme_enabled: bool,
    pub acme_id: String,
    pub cloudflare_enabled: bool,
    pub cloudflare_id: String,
}
impl OutboundConfig {
    pub fn selected(&self, section: &str) -> Option<&ProxyCfg> {
        let (on, id) = match section {
            "ai" => (self.ai_enabled, &self.ai_id),
            "acme" => (self.acme_enabled, &self.acme_id),
            "cloudflare" => (self.cloudflare_enabled, &self.cloudflare_id),
            _ => return None,
        };
        if !on {
            return None;
        }
        self.proxies.iter().find(|p| &p.id == id)
    }
}

static CONFIG: RwLock<Option<OutboundConfig>> = RwLock::new(None);
pub fn refresh_from_settings(doc: &Value) {
    if let Ok(cfg) = parse(doc) {
        *CONFIG.write().unwrap() = Some(cfg);
    }
}
pub fn current() -> OutboundConfig {
    CONFIG.read().unwrap().clone().unwrap_or_default()
}

pub fn parse(doc: &Value) -> Result<OutboundConfig, String> {
    let mut cfg = OutboundConfig {
        ai_enabled: doc["proxy_ai_enabled"].as_bool().unwrap_or(false),
        ai_id: doc["proxy_ai_id"].as_str().unwrap_or("").to_string(),
        acme_enabled: doc["proxy_acme_enabled"].as_bool().unwrap_or(false),
        acme_id: doc["proxy_acme_id"].as_str().unwrap_or("").to_string(),
        cloudflare_enabled: doc["proxy_cloudflare_enabled"].as_bool().unwrap_or(false),
        cloudflare_id: doc["proxy_cloudflare_id"].as_str().unwrap_or("").to_string(),
        ..Default::default()
    };
    if let Some(arr) = doc["outbound_proxies"].as_array() {
        if arr.len() > 32 {
            return Err("outbound_proxies: too many".into());
        }
        for (i, p) in arr.iter().enumerate() {
            let scheme = p["scheme"].as_str().unwrap_or("socks5").to_lowercase();
            if !["socks5", "socks5h", "http", "https"].contains(&scheme.as_str()) {
                return Err(format!("outbound_proxies[{i}].scheme invalid"));
            }
            let host = p["host"].as_str().unwrap_or("").trim().to_string();
            if host.is_empty()
                || host.len() > 255
                || host.chars().any(|c| c.is_whitespace() || "/@:?#".contains(c))
            {
                return Err(format!("outbound_proxies[{i}].host invalid"));
            }
            let port = p["port"].as_u64().unwrap_or(0);
            if !(1..=65535).contains(&port) {
                return Err(format!("outbound_proxies[{i}].port invalid"));
            }
            cfg.proxies.push(ProxyCfg {
                id: p["id"].as_str().filter(|s| !s.is_empty()).map(str::to_string)
                    .unwrap_or_else(|| format!("proxy-{}", i + 1)),
                name: p["name"].as_str().unwrap_or("").trim().chars().take(80).collect(),
                scheme,
                host,
                port: port as u16,
                username: p["username"].as_str().unwrap_or("").to_string(),
                password: p["password"].as_str().unwrap_or("").to_string(),
            });
        }
    }
    Ok(cfg)
}

/// reqwest client for a section: proxied when enabled+selected, else direct.
pub fn client_for(section: &str, timeout: Duration, no_redirect: bool) -> reqwest::Client {
    let mut b = reqwest::Client::builder().timeout(timeout);
    if no_redirect {
        b = b.redirect(reqwest::redirect::Policy::none());
    }
    if let Some(p) = current().selected(section).cloned() {
        match reqwest::Proxy::all(p.url()) {
            Ok(proxy) => b = b.proxy(proxy),
            Err(e) => log::warn!("outbound proxy {} invalid: {e}", p.id),
        }
    }
    b.build().unwrap_or_else(|_| reqwest::Client::new())
}
pub fn direct_client(timeout: Duration, no_redirect: bool) -> reqwest::Client {
    let mut b = reqwest::Client::builder().timeout(timeout).no_proxy();
    if no_redirect {
        b = b.redirect(reqwest::redirect::Policy::none());
    }
    b.build().unwrap_or_else(|_| reqwest::Client::new())
}
pub fn proxy_active(section: &str) -> bool {
    current().selected(section).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parse_select_redact() {
        let doc = json!({"outbound_proxies":[{"id":"p1","name":"A","scheme":"socks5","host":"127.0.0.1","port":1080,"username":"u@x","password":"secret"}],
            "proxy_ai_enabled":true,"proxy_ai_id":"p1","proxy_acme_enabled":false,"proxy_acme_id":"p1"});
        let cfg = parse(&doc).unwrap();
        assert!(cfg.selected("ai").is_some());
        assert!(cfg.selected("acme").is_none());
        assert_eq!(cfg.proxies[0].url(), "socks5://u%40x:secret@127.0.0.1:1080");
        assert_eq!(cfg.proxies[0].redacted()["password"], "");
        assert_eq!(cfg.proxies[0].redacted()["has_password"], true);
        assert!(parse(&json!({"outbound_proxies":[{"scheme":"ftp","host":"h","port":1}]})).is_err());
    }
}
