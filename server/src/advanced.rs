//! Phase 5 parts 4-14 shared primitives: pure, unit-tested helpers
//! for header/redirect/rewrite/CORS/WAF/geo rules, PROXY protocol,
//! request IDs, circuit breaking and DNS service discovery.
//! Everything here is opt-in at the call site; defaults in model.rs
//! preserve pre-0.2.0 behaviour exactly.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Parse `Name: value` lines (custom headers). Blank lines and
/// `#` comments are skipped; a leading `-Name` removes a header.
pub fn parse_header_lines(text: &str) -> Vec<(String, Option<String>)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(name) = line.strip_prefix('-') {
            let name = name.trim();
            if valid_header_name(name) {
                out.push((name.to_ascii_lowercase(), None));
            }
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            let (name, value) = (name.trim(), value.trim());
            if valid_header_name(name) && !value.chars().any(|c| c.is_control()) {
                out.push((name.to_ascii_lowercase(), Some(value.to_string())));
            }
        }
    }
    out
}

pub fn valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// Redirect rules, one per line: `/from /to [status]` or
/// `/from https://example.com/to [status]`. Longest prefix wins;
/// the unmatched suffix and query are preserved for path targets.
pub fn redirect_for(rules: &str, path: &str, query: Option<&str>) -> Option<(u16, String)> {
    let mut best: Option<(usize, u16, String)> = None;
    for line in rules.lines() {
        let mut parts = line.split_whitespace().filter(|p| *p != "->");
        let (Some(from), Some(to)) = (parts.next(), parts.next()) else {
            continue;
        };
        if !from.starts_with('/') || !(to.starts_with('/') || to.starts_with("http")) {
            continue;
        }
        let status = parts
            .next()
            .and_then(|s| s.parse::<u16>().ok())
            .filter(|s| [301, 302, 303, 307, 308].contains(s))
            .unwrap_or(302);
        if path == from || path.starts_with(&format!("{}/", from.trim_end_matches('/'))) {
            let suffix = &path[from.trim_end_matches('/').len()..];
            let mut target = format!("{}{}", to.trim_end_matches('/'), suffix);
            if target.is_empty() {
                target = "/".into();
            }
            if let Some(q) = query.filter(|q| !q.is_empty()) {
                target.push('?');
                target.push_str(q);
            }
            if best.as_ref().map(|(len, _, _)| from.len() > *len).unwrap_or(true) {
                best = Some((from.len(), status, target));
            }
        }
    }
    best.map(|(_, status, target)| (status, target))
}

/// Rewrite/strip-prefix applied to the upstream path only.
pub fn rewrite_path(path: &str, from: &str, to: &str, strip_prefix: &str) -> String {
    let mut out = path.to_string();
    if !strip_prefix.is_empty() {
        if let Some(rest) = out.strip_prefix(strip_prefix.trim_end_matches('/')) {
            out = if rest.is_empty() {
                "/".into()
            } else if rest.starts_with('/') {
                rest.to_string()
            } else {
                format!("/{rest}")
            };
        }
    }
    if !from.is_empty() {
        if let Some(rest) = out.strip_prefix(from.trim_end_matches('/')) {
            let base = to.trim_end_matches('/');
            out = if base.is_empty() && rest.is_empty() {
                "/".into()
            } else {
                format!("{base}{rest}")
            };
            if !out.starts_with('/') {
                out = format!("/{out}");
            }
        }
    }
    out
}

fn csv(text: &str) -> Vec<String> {
    text.split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// CORS decision: returns response headers to add, or None when the
/// Origin is not allowed. `*` never combines with credentials.
pub fn cors_headers(
    origin: Option<&str>,
    allow_origins: &str,
    allow_methods: &str,
    allow_headers: &str,
    expose_headers: &str,
    credentials: bool,
    max_age_secs: u32,
    preflight: bool,
) -> Option<Vec<(String, String)>> {
    let origin = origin?;
    let origins = csv(allow_origins);
    let allowed = origins.iter().any(|o| o == "*" || o.eq_ignore_ascii_case(origin));
    if !allowed {
        return None;
    }
    let star = origins.iter().any(|o| o == "*") && !credentials;
    let mut out = vec![(
        "Access-Control-Allow-Origin".into(),
        if star { "*".into() } else { origin.to_string() },
    )];
    if !star {
        out.push(("Vary".into(), "Origin".into()));
    }
    if credentials {
        out.push(("Access-Control-Allow-Credentials".into(), "true".into()));
    }
    if preflight {
        let methods = if allow_methods.trim().is_empty() {
            "GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS".into()
        } else {
            allow_methods.trim().to_string()
        };
        out.push(("Access-Control-Allow-Methods".into(), methods));
        if !allow_headers.trim().is_empty() {
            out.push((
                "Access-Control-Allow-Headers".into(),
                allow_headers.trim().to_string(),
            ));
        }
        if max_age_secs > 0 {
            out.push(("Access-Control-Max-Age".into(), max_age_secs.to_string()));
        }
    }
    if !expose_headers.trim().is_empty() {
        out.push((
            "Access-Control-Expose-Headers".into(),
            expose_headers.trim().to_string(),
        ));
    }
    Some(out)
}

/// Geo decision: allow-list (when set) wins; block-list denies.
pub fn geo_allowed(country: Option<&str>, block: &str, allow: &str) -> bool {
    let allow = csv(allow);
    if !allow.is_empty() {
        return country
            .map(|c| allow.iter().any(|a| a.eq_ignore_ascii_case(c)))
            .unwrap_or(false);
    }
    let block = csv(block);
    !country
        .map(|c| block.iter().any(|b| b.eq_ignore_ascii_case(c)))
        .unwrap_or(false)
}

/// Custom WAF rules, one per line:
/// `block <status> <field> <contains|equals|prefix> <value...>`
/// fields: method, path, query, uri, user-agent, host, header:<name>.
/// First matching block rule wins; malformed lines are ignored here
/// and rejected at save time by validate_waf_rules.
pub fn waf_block_status(
    rules: &str,
    method: &str,
    path: &str,
    query: &str,
    headers: &dyn Fn(&str) -> Option<String>,
) -> Option<u16> {
    for line in rules.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(5, char::is_whitespace);
        let (Some(action), Some(status), Some(field), Some(op), Some(value)) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            continue;
        };
        if !action.eq_ignore_ascii_case("block") {
            continue;
        }
        let Ok(status) = status.parse::<u16>() else { continue };
        if !(400..=599).contains(&status) {
            continue;
        }
        let value = value.trim();
        let hay = match field.to_ascii_lowercase().as_str() {
            "method" => Some(method.to_string()),
            "path" => Some(path.to_string()),
            "query" => Some(query.to_string()),
            "uri" => Some(format!("{path}?{query}")),
            "user-agent" => headers("user-agent"),
            "host" => headers("host"),
            other => other
                .strip_prefix("header:")
                .and_then(|name| headers(name)),
        };
        let Some(hay) = hay else { continue };
        let (hay_l, val_l) = (hay.to_ascii_lowercase(), value.to_ascii_lowercase());
        let hit = match op.to_ascii_lowercase().as_str() {
            "contains" => hay_l.contains(&val_l),
            "equals" => hay_l == val_l,
            "prefix" => hay_l.starts_with(&val_l),
            _ => false,
        };
        if hit {
            return Some(status);
        }
    }
    None
}

pub fn validate_waf_rules(rules: &str) -> Result<(), String> {
    if rules.len() > 16_384 {
        return Err("waf_rules: at most 16384 chars".into());
    }
    for line in rules.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.splitn(5, char::is_whitespace).collect();
        if parts.len() < 5
            || !parts[0].eq_ignore_ascii_case("block")
            || parts[1].parse::<u16>().map(|s| !(400..=599).contains(&s)).unwrap_or(true)
            || !matches!(
                parts[3].to_ascii_lowercase().as_str(),
                "contains" | "equals" | "prefix"
            )
        {
            return Err(format!(
                "waf_rules: bad rule {line:?} (want: block <status> <field> <contains|equals|prefix> <value>)"
            ));
        }
    }
    Ok(())
}

/// Stable FNV-1a hash for LB hash keys (random/fnv_hash algorithms).
pub fn fnv_hash(key: &str) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for &b in key.as_bytes() {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

static REQUEST_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Request ID: time + counter + hash, hex, no external entropy
/// dependency. Uniqueness within the process is guaranteed by the
/// counter; the time/hash parts make cross-process collisions
/// negligible for log correlation.
pub fn new_request_id() -> String {
    let n = REQUEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    format!("{:016x}{:016x}", now ^ fnv_hash(&n.to_string()), n)
}

pub fn valid_request_id(value: &str) -> bool {
    (8..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
}

// ---------- PROXY protocol (v1 text + v2 binary) ----------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyProtocolInfo {
    pub source: Option<SocketAddr>,
    pub destination: Option<SocketAddr>,
}

/// Parse a PROXY v1 line (without CRLF). `PROXY UNKNOWN` yields
/// no addresses.
pub fn parse_proxy_v1(line: &str) -> Option<ProxyProtocolInfo> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.first() != Some(&"PROXY") {
        return None;
    }
    if parts.get(1) == Some(&"UNKNOWN") {
        return Some(ProxyProtocolInfo { source: None, destination: None });
    }
    if parts.len() != 6 {
        return None;
    }
    let src_ip: IpAddr = parts[2].parse().ok()?;
    let dst_ip: IpAddr = parts[3].parse().ok()?;
    let src_port: u16 = parts[4].parse().ok()?;
    let dst_port: u16 = parts[5].parse().ok()?;
    Some(ProxyProtocolInfo {
        source: Some(SocketAddr::new(src_ip, src_port)),
        destination: Some(SocketAddr::new(dst_ip, dst_port)),
    })
}

pub const PROXY_V2_SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";

/// Parse a PROXY v2 header; returns (info, header length).
pub fn parse_proxy_v2(buf: &[u8]) -> Option<(ProxyProtocolInfo, usize)> {
    if buf.len() < 16 || &buf[..12] != PROXY_V2_SIGNATURE {
        return None;
    }
    let version_command = buf[12];
    if version_command >> 4 != 2 {
        return None;
    }
    let family_protocol = buf[13];
    let len = u16::from_be_bytes([buf[14], buf[15]]) as usize;
    let total = 16 + len;
    if buf.len() < total {
        return None;
    }
    let body = &buf[16..total];
    let info = match family_protocol >> 4 {
        0 => ProxyProtocolInfo { source: None, destination: None },
        1 if body.len() >= 12 => {
            let src = IpAddr::from([body[0], body[1], body[2], body[3]]);
            let dst = IpAddr::from([body[4], body[5], body[6], body[7]]);
            ProxyProtocolInfo {
                source: Some(SocketAddr::new(src, u16::from_be_bytes([body[8], body[9]]))),
                destination: Some(SocketAddr::new(dst, u16::from_be_bytes([body[10], body[11]]))),
            }
        }
        2 if body.len() >= 36 => {
            let mut s = [0u8; 16];
            let mut d = [0u8; 16];
            s.copy_from_slice(&body[..16]);
            d.copy_from_slice(&body[16..32]);
            ProxyProtocolInfo {
                source: Some(SocketAddr::new(IpAddr::from(s), u16::from_be_bytes([body[32], body[33]]))),
                destination: Some(SocketAddr::new(IpAddr::from(d), u16::from_be_bytes([body[34], body[35]]))),
            }
        }
        _ => return None,
    };
    Some((info, total))
}

pub fn build_proxy_v1(source: SocketAddr, destination: SocketAddr) -> String {
    let proto = if source.is_ipv4() { "TCP4" } else { "TCP6" };
    format!(
        "PROXY {proto} {} {} {} {}\r\n",
        source.ip(),
        destination.ip(),
        source.port(),
        destination.port()
    )
}

pub fn build_proxy_v2(source: SocketAddr, destination: SocketAddr) -> Vec<u8> {
    let mut out = Vec::with_capacity(52);
    out.extend_from_slice(PROXY_V2_SIGNATURE);
    out.push(0x21); // version 2, PROXY command
    match (source.ip(), destination.ip()) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            out.push(0x11); // IPv4 + stream
            out.extend_from_slice(&12u16.to_be_bytes());
            out.extend_from_slice(&s.octets());
            out.extend_from_slice(&d.octets());
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            out.push(0x21);
            out.extend_from_slice(&36u16.to_be_bytes());
            out.extend_from_slice(&s.octets());
            out.extend_from_slice(&d.octets());
        }
        _ => {
            out.push(0x00);
            out.extend_from_slice(&0u16.to_be_bytes());
            return out;
        }
    }
    out.extend_from_slice(&source.port().to_be_bytes());
    out.extend_from_slice(&destination.port().to_be_bytes());
    out
}

// ---------- circuit breaker ----------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BreakerState {
    Closed,
    Open,
    HalfOpen,
}

struct Breaker {
    state: BreakerState,
    consecutive_failures: u32,
    opened_at: Option<Instant>,
    half_open_inflight: u32,
}

fn breakers() -> &'static Mutex<HashMap<i64, Breaker>> {
    static MAP: std::sync::OnceLock<Mutex<HashMap<i64, Breaker>>> = std::sync::OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Ask permission for one request. Open breakers reject until the
/// cooldown passes, then admit a single half-open probe.
pub fn breaker_allow(host_id: i64, cooldown_secs: u32) -> bool {
    let mut map = breakers().lock().unwrap();
    let b = map.entry(host_id).or_insert(Breaker {
        state: BreakerState::Closed,
        consecutive_failures: 0,
        opened_at: None,
        half_open_inflight: 0,
    });
    match b.state {
        BreakerState::Closed => true,
        BreakerState::Open => {
            let cooled = b
                .opened_at
                .map(|t| t.elapsed() >= Duration::from_secs(cooldown_secs.max(1) as u64))
                .unwrap_or(true);
            if cooled {
                b.state = BreakerState::HalfOpen;
                b.half_open_inflight = 1;
                true
            } else {
                false
            }
        }
        BreakerState::HalfOpen => {
            if b.half_open_inflight == 0 {
                b.half_open_inflight = 1;
                true
            } else {
                false
            }
        }
    }
}

pub fn breaker_record(host_id: i64, success: bool, threshold: u32) {
    let mut map = breakers().lock().unwrap();
    let Some(b) = map.get_mut(&host_id) else { return };
    if success {
        b.state = BreakerState::Closed;
        b.consecutive_failures = 0;
        b.opened_at = None;
        b.half_open_inflight = 0;
    } else {
        b.consecutive_failures += 1;
        b.half_open_inflight = 0;
        if b.state == BreakerState::HalfOpen
            || b.consecutive_failures >= threshold.max(1)
        {
            b.state = BreakerState::Open;
            b.opened_at = Some(Instant::now());
        }
    }
}

pub fn breaker_state(host_id: i64) -> &'static str {
    match breakers().lock().unwrap().get(&host_id).map(|b| b.state) {
        Some(BreakerState::Open) => "open",
        Some(BreakerState::HalfOpen) => "half_open",
        _ => "closed",
    }
}

// ---------- service discovery (DNS A/AAAA refresh) ----------

struct DiscoveryEntry {
    addresses: Vec<IpAddr>,
    refreshed_at: Instant,
}

fn discovery_cache() -> &'static Mutex<HashMap<String, DiscoveryEntry>> {
    static MAP: std::sync::OnceLock<Mutex<HashMap<String, DiscoveryEntry>>> =
        std::sync::OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Cached discovered addresses for a name (empty until first
/// refresh). The refresh itself is async DNS in proxy.rs; this
/// cache is what candidate building reads synchronously.
pub fn discovered_addresses(name: &str) -> Vec<IpAddr> {
    discovery_cache()
        .lock()
        .unwrap()
        .get(&name.to_ascii_lowercase())
        .map(|e| e.addresses.clone())
        .unwrap_or_default()
}

pub fn discovery_stale(name: &str, interval_secs: u32) -> bool {
    discovery_cache()
        .lock()
        .unwrap()
        .get(&name.to_ascii_lowercase())
        .map(|e| e.refreshed_at.elapsed() >= Duration::from_secs(interval_secs.max(5) as u64))
        .unwrap_or(true)
}

pub fn store_discovered(name: &str, addresses: Vec<IpAddr>) {
    if addresses.is_empty() {
        return; // keep last good set on resolution failure
    }
    discovery_cache().lock().unwrap().insert(
        name.to_ascii_lowercase(),
        DiscoveryEntry { addresses, refreshed_at: Instant::now() },
    );
}

/// Happy Eyeballs ordering: interleave IPv6/IPv4 (RFC 8305 prefers
/// IPv6 first) instead of trying every address of one family.
pub fn happy_eyeballs_order(ips: &[IpAddr]) -> Vec<IpAddr> {
    let v6: Vec<IpAddr> = ips.iter().copied().filter(|i| i.is_ipv6()).collect();
    let v4: Vec<IpAddr> = ips.iter().copied().filter(|i| i.is_ipv4()).collect();
    let mut out = Vec::with_capacity(ips.len());
    for i in 0..v6.len().max(v4.len()) {
        if let Some(ip) = v6.get(i) {
            out.push(*ip);
        }
        if let Some(ip) = v4.get(i) {
            out.push(*ip);
        }
    }
    out
}

/// HSTS header value from per-host settings; defaults reproduce
/// the historical fixed value.
pub fn hsts_value(max_age_secs: u32, subdomains: bool, preload: bool, configured: bool) -> String {
    if !configured {
        return "max-age=31536000; includeSubDomains".into();
    }
    let mut v = format!("max-age={}", if max_age_secs == 0 { 31536000 } else { max_age_secs });
    if subdomains {
        v.push_str("; includeSubDomains");
    }
    if preload {
        v.push_str("; preload");
    }
    v
}

pub const DEFAULT_SECURITY_HEADERS: &str = "X-Content-Type-Options: nosniff\nX-Frame-Options: SAMEORIGIN\nReferrer-Policy: strict-origin-when-cross-origin\nPermissions-Policy: camera=(), microphone=(), geolocation=()";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_lines_parse_and_remove() {
        let h = parse_header_lines("X-A: 1\n# c\n-X-B\nBad Name: x\nX-C: a:b");
        assert_eq!(
            h,
            vec![
                ("x-a".into(), Some("1".into())),
                ("x-b".into(), None),
                ("x-c".into(), Some("a:b".into())),
            ]
        );
    }

    #[test]
    fn redirects_longest_prefix_and_query() {
        let rules = "/old /new 301\n/old/deep https://example.com/x 308";
        assert_eq!(
            redirect_for(rules, "/old/page", Some("a=1")),
            Some((301, "/new/page?a=1".into()))
        );
        assert_eq!(
            redirect_for(rules, "/old/deep/y", None),
            Some((308, "https://example.com/x/y".into()))
        );
        assert_eq!(redirect_for(rules, "/older", None), None);
    }

    #[test]
    fn rewrite_and_strip() {
        assert_eq!(rewrite_path("/api/v1/x", "", "", "/api"), "/v1/x");
        assert_eq!(rewrite_path("/old/x", "/old", "/new", ""), "/new/x");
        assert_eq!(rewrite_path("/api", "", "", "/api"), "/");
    }

    #[test]
    fn cors_star_never_with_credentials() {
        let h = cors_headers(Some("https://a.example"), "*", "", "", "", true, 0, false).unwrap();
        assert!(h.iter().any(|(k, v)| k == "Access-Control-Allow-Origin" && v == "https://a.example"));
        assert!(cors_headers(Some("https://evil.example"), "https://a.example", "", "", "", false, 0, false).is_none());
    }

    #[test]
    fn geo_and_waf() {
        assert!(!geo_allowed(Some("IR"), "IR,CN", ""));
        assert!(geo_allowed(Some("FI"), "IR", ""));
        assert!(!geo_allowed(None, "", "FI"));
        let rules = "block 403 path contains /admin\nblock 451 header:x-test equals bad";
        let headers = |name: &str| (name == "x-test").then(|| "bad".to_string());
        assert_eq!(waf_block_status(rules, "GET", "/x/admin", "", &headers), Some(403));
        assert_eq!(waf_block_status(rules, "GET", "/ok", "", &headers), Some(451));
        assert!(validate_waf_rules("block nope path contains x").is_err());
    }

    #[test]
    fn proxy_protocol_roundtrip() {
        let src: SocketAddr = "203.0.113.7:1234".parse().unwrap();
        let dst: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let v1 = build_proxy_v1(src, dst);
        assert_eq!(parse_proxy_v1(v1.trim()).unwrap().source, Some(src));
        let v2 = build_proxy_v2(src, dst);
        let (info, len) = parse_proxy_v2(&v2).unwrap();
        assert_eq!(info.source, Some(src));
        assert_eq!(len, v2.len());
        let src6: SocketAddr = "[2001:db8::1]:9".parse().unwrap();
        let dst6: SocketAddr = "[2001:db8::2]:443".parse().unwrap();
        assert_eq!(parse_proxy_v2(&build_proxy_v2(src6, dst6)).unwrap().0.destination, Some(dst6));
    }

    #[test]
    fn breaker_opens_and_half_opens() {
        let id = 987_654;
        assert!(breaker_allow(id, 1));
        breaker_record(id, false, 2);
        assert!(breaker_allow(id, 1));
        breaker_record(id, false, 2);
        assert_eq!(breaker_state(id), "open");
        assert!(!breaker_allow(id, 3600));
        breaker_record(id, true, 2);
        assert_eq!(breaker_state(id), "closed");
    }

    #[test]
    fn happy_eyeballs_interleaves() {
        let ips: Vec<IpAddr> = ["192.0.2.1", "192.0.2.2", "2001:db8::1"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        let ordered = happy_eyeballs_order(&ips);
        assert!(ordered[0].is_ipv6() && ordered[1].is_ipv4());
    }
}

pub fn ip_in_cidr(ip: IpAddr, cidr: &str) -> bool {
    let cidr=cidr.trim();
    if let Ok(exact)=cidr.parse::<IpAddr>() { return ip.to_canonical()==exact.to_canonical(); }
    let Some((addr,prefix))=cidr.split_once('/') else { return false };
    let Ok(network)=addr.parse::<IpAddr>() else { return false };
    let Ok(prefix)=prefix.parse::<u32>() else { return false };
    match (ip.to_canonical(),network.to_canonical()) {
        (IpAddr::V4(a),IpAddr::V4(n)) if prefix<=32 => {
            let mask=if prefix==0 {0} else {u32::MAX << (32-prefix)};
            (u32::from(a)&mask)==(u32::from(n)&mask)
        }
        (IpAddr::V6(a),IpAddr::V6(n)) if prefix<=128 => {
            let mask=if prefix==0 {0} else {u128::MAX << (128-prefix)};
            (u128::from(a)&mask)==(u128::from(n)&mask)
        }
        _=>false
    }
}
fn proxy_assertions() -> &'static Mutex<HashMap<SocketAddr,(SocketAddr,Instant)>> {
    static R: std::sync::OnceLock<Mutex<HashMap<SocketAddr,(SocketAddr,Instant)>>> = std::sync::OnceLock::new();
    R.get_or_init(|| Mutex::new(HashMap::new()))
}
pub fn remember_proxy_source(real_peer: SocketAddr, asserted: SocketAddr) {
    let mut map=proxy_assertions().lock().unwrap();
    map.retain(|_,(_,at)| at.elapsed()<Duration::from_secs(3600));
    if map.len()>10000 { map.clear(); }
    map.insert(real_peer,(asserted,Instant::now()));
}
pub fn proxy_source(real_peer: SocketAddr) -> Option<SocketAddr> {
    proxy_assertions().lock().unwrap().get(&real_peer).filter(|(_,at)| at.elapsed()<Duration::from_secs(3600)).map(|(a,_)| *a)
}
