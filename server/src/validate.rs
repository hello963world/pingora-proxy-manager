//! Strict input validation. The admin panel is network-root equivalent
//! (SSRF surface), so every value that can reach the data plane is checked.

use std::net::IpAddr;

pub type VResult = Result<(), String>;

fn err(msg: &str) -> String {
    msg.to_string()
}

/// A DNS domain name, optionally with a single leading wildcard label.
pub fn domain_name(raw: &str) -> VResult {
    let name = raw.trim().to_lowercase();
    if name.is_empty() || name.len() > 253 {
        return Err(err("domain: empty or too long"));
    }
    let name = name.strip_prefix("*.").unwrap_or(&name);
    if !name.contains('.') {
        return Err(err("domain: must contain a dot"));
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(err("domain: bad label length"));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(err("domain: label starts/ends with hyphen"));
        }
        if !label
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return Err(err("domain: invalid characters"));
        }
    }
    Ok(())
}

pub fn domain_names(names: &[String]) -> VResult {
    if names.is_empty() {
        return Err(err("domain_names: at least one required"));
    }
    for n in names {
        domain_name(n)?;
    }
    Ok(())
}

/// A forward target: DNS name (no wildcard) or an IP literal.
pub fn forward_host(raw: &str) -> VResult {
    let host = raw.trim();
    if host.is_empty() || host.len() > 253 {
        return Err(err("forward_host: empty or too long"));
    }
    if host.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    if host.contains('*') {
        return Err(err("forward_host: wildcard not allowed"));
    }
    domain_name(host)
}

/// SSRF guard: is this IP in a range the data plane must never connect to
/// unless the operator explicitly opted in (`allow_private_upstreams`)?
/// Covers loopback, RFC1918 private, link-local (including the cloud
/// metadata address 169.254.169.254), CGNAT shared space, IPv6 ULA and
/// link-local, and the unspecified addresses.
pub fn ip_is_blocked(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                // 100.64.0.0/10 — CGNAT shared address space (RFC 6598).
                || (o[0] == 100 && (o[1] & 0xC0) == 0x40)
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                // fe80::/10 — link-local.
                || (seg[0] & 0xFFC0) == 0xFE80
                // fc00::/7 — unique local.
                || (seg[0] & 0xFE00) == 0xFC00
        }
    }
}

/// Full forward-target check used at validation time (and mirrored at
/// connect time in the data plane). A literal IP is checked directly; a
/// DNS name is resolved and rejected when *any* resolved address is
/// blocked (a name that returns both public and private addresses must
/// not smuggle the private one through). Unresolvable names pass here —
/// they fail at connect time, where the same check runs again.
/// Returns Some(error message) when the target is rejected.
pub fn forward_target_error(host: &str, allow_private: bool) -> Option<String> {
    if allow_private {
        return None;
    }
    let host = host.trim();
    if let Ok(ip) = host.parse::<IpAddr>() {
        if ip_is_blocked(ip) {
            return Some(format!(
                "forward_host: {host} is a loopback/private/link-local address; \
                 enable allow_private_upstreams in settings to permit internal targets"
            ));
        }
        return None;
    }
    use std::net::ToSocketAddrs;
    if let Ok(addrs) = (host, 0u16).to_socket_addrs() {
        for addr in addrs {
            if ip_is_blocked(addr.ip()) {
                return Some(format!(
                    "forward_host: {host} resolves to a loopback/private/link-local address; \
                     enable allow_private_upstreams in settings to permit internal targets"
                ));
            }
        }
    }
    None
}

pub fn port(p: u32) -> VResult {
    if (1..=65535).contains(&p) {
        Ok(())
    } else {
        Err(err("port: must be 1-65535"))
    }
}

pub fn scheme(s: &str) -> VResult {
    match s {
        "http" | "https" => Ok(()),
        _ => Err(err("scheme: only http/https")),
    }
}

/// An IPv4/IPv6 address or CIDR range ("all" is also accepted as a wildcard).
pub fn ip_or_cidr(raw: &str) -> VResult {
    let s = raw.trim();
    if s == "all" {
        return Ok(());
    }
    let (addr, prefix) = match s.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (s, None),
    };
    let ip: IpAddr = addr
        .parse()
        .map_err(|_| err("address: not a valid IP"))?;
    if let Some(p) = prefix {
        let bits: u32 = p.parse().map_err(|_| err("cidr: bad prefix"))?;
        let max = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if bits > max {
            return Err(err("cidr: prefix too large"));
        }
    }
    Ok(())
}

/// Does `ip` fall inside the IP-or-CIDR rule `rule`?
pub fn ip_matches(rule: &str, ip: IpAddr) -> bool {
    if rule.trim() == "all" {
        return true;
    }
    let (addr, prefix) = match rule.split_once('/') {
        Some((a, p)) => (a, p.parse::<u32>().ok()),
        None => (rule, None),
    };
    let net: IpAddr = match addr.trim().parse() {
        Ok(v) => v,
        Err(_) => return false,
    };
    match (net, ip) {
        (IpAddr::V4(n), IpAddr::V4(i)) => {
            let bits = prefix.unwrap_or(32).min(32);
            if bits == 0 {
                return true;
            }
            let mask = u32::MAX << (32 - bits);
            (u32::from(n) & mask) == (u32::from(i) & mask)
        }
        (IpAddr::V6(n), IpAddr::V6(i)) => {
            let bits = prefix.unwrap_or(128).min(128);
            if bits == 0 {
                return true;
            }
            let mask = u128::MAX << (128 - bits);
            (u128::from(n) & mask) == (u128::from(i) & mask)
        }
        _ => false,
    }
}

pub fn email(raw: &str) -> VResult {
    let e = raw.trim();
    let parts: Vec<&str> = e.split('@').collect();
    if parts.len() != 2 || parts[0].is_empty() || !parts[1].contains('.') || e.len() > 254 {
        return Err(err("email: invalid"));
    }
    if e.chars().any(|c| c.is_whitespace()) {
        return Err(err("email: whitespace"));
    }
    Ok(())
}

pub fn password(raw: &str) -> VResult {
    // 9 = minimum length, per the owner's 3-6-9 design numbers.
    if raw.chars().count() < 9 {
        return Err(err("password: at least 9 characters"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domains() {
        assert!(domain_name("example.com").is_ok());
        assert!(domain_name("*.example.com").is_ok());
        assert!(domain_name("a.b.example.co.uk").is_ok());
        assert!(domain_name("localhost").is_err());
        assert!(domain_name("-bad.com").is_err());
        assert!(domain_name("bad-.com").is_err());
        assert!(domain_name("bad_domain.com").is_err());
        assert!(domain_name("exa mple.com").is_err());
        assert!(domain_name("").is_err());
    }

    #[test]
    fn ports_and_schemes() {
        assert!(port(1).is_ok());
        assert!(port(65535).is_ok());
        assert!(port(0).is_err());
        assert!(port(65536).is_err());
        assert!(scheme("http").is_ok());
        assert!(scheme("https").is_ok());
        assert!(scheme("ftp").is_err());
        assert!(scheme("ws").is_err());
    }

    #[test]
    fn cidrs() {
        assert!(ip_or_cidr("10.0.0.0/8").is_ok());
        assert!(ip_or_cidr("192.168.1.5").is_ok());
        assert!(ip_or_cidr("2001:db8::/32").is_ok());
        assert!(ip_or_cidr("all").is_ok());
        assert!(ip_or_cidr("10.0.0.0/33").is_err());
        assert!(ip_or_cidr("999.1.1.1").is_err());
        assert!(ip_or_cidr("10.0.0.0/x").is_err());
    }

    #[test]
    fn cidr_matching() {
        let ip: IpAddr = "10.3.6.9".parse().unwrap();
        assert!(ip_matches("10.0.0.0/8", ip));
        assert!(!ip_matches("192.168.0.0/16", ip));
        assert!(ip_matches("10.3.6.9", ip));
        assert!(ip_matches("all", ip));
        assert!(ip_matches("0.0.0.0/0", ip));
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        assert!(ip_matches("2001:db8::/32", v6));
        assert!(!ip_matches("10.0.0.0/8", v6));
    }

    #[test]
    fn forward_hosts() {
        assert!(forward_host("127.0.0.1").is_ok());
        assert!(forward_host("backend.internal.example.com").is_ok());
        assert!(forward_host("::1").is_ok());
        assert!(forward_host("*.example.com").is_err());
        assert!(forward_host("http://x.com").is_err());
    }

    #[test]
    fn ssrf_blocked_ranges() {
        for s in [
            "127.0.0.1",
            "10.0.0.5",
            "172.16.3.4",
            "192.168.1.1",
            "169.254.169.254",
            "169.254.0.1",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fe80::1",
            "fd00::1",
            "::",
        ] {
            let ip: IpAddr = s.parse().unwrap();
            assert!(ip_is_blocked(ip), "{s} must be blocked");
        }
        for s in ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"] {
            let ip: IpAddr = s.parse().unwrap();
            assert!(!ip_is_blocked(ip), "{s} must be allowed");
        }
    }

    #[test]
    fn forward_target_guard() {
        // Literal private/metadata addresses are rejected by default...
        assert!(forward_target_error("169.254.169.254", false).is_some());
        assert!(forward_target_error("127.0.0.1", false).is_some());
        assert!(forward_target_error("10.1.2.3", false).is_some());
        assert!(forward_target_error("::1", false).is_some());
        // ...and permitted only with the explicit opt-in.
        assert!(forward_target_error("169.254.169.254", true).is_none());
        assert!(forward_target_error("127.0.0.1", true).is_none());
        // Public literals pass.
        assert!(forward_target_error("8.8.8.8", false).is_none());
        // "localhost" resolves to loopback on any sane host -> rejected.
        assert!(forward_target_error("localhost", false).is_some());
        assert!(forward_target_error("localhost", true).is_none());
    }
}
