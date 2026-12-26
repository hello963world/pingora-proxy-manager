//! Strict input validation. The admin panel is network-root equivalent
//! (SSRF surface), so every value that can reach the data plane is checked.

use std::net::{IpAddr, Ipv4Addr};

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
        if !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err(err("domain: invalid characters"));
        }
    }
    Ok(())
}

pub fn domain_names(names: &[String]) -> VResult {
    if names.is_empty() {
        return Err(err("domain_names: at least one required"));
    }
    if names.len() > 100 {
        return Err(err("domain_names: at most 100"));
    }
    for n in names {
        domain_name(n)?;
    }
    Ok(())
}

/// Canonical form of a domain name for storage/comparison: trimmed,
/// lowercased, one trailing root dot stripped. Callers must still run
/// `domain_name` on the result (normalization is not validation).
pub fn normalize_domain(raw: &str) -> String {
    let name = raw.trim().to_ascii_lowercase();
    name.strip_suffix('.').unwrap_or(&name).to_string()
}

pub fn normalize_domains(names: &[String]) -> Vec<String> {
    names.iter().map(|n| normalize_domain(n)).collect()
}

/// Canonical form of a forward host: trimmed; IP literals in their
/// standard text form, DNS names lowercased with the root dot stripped.
pub fn normalize_forward_host(raw: &str) -> String {
    let host = raw.trim();
    if let Ok(ip) = host.parse::<IpAddr>() {
        return normalize_mapped(ip).to_string();
    }
    normalize_domain(host)
}

/// A URL path that will be placed on an upstream request line
/// (location prefix, health-check path): must start with `/`, be
/// bounded, and carry no whitespace/control characters — a CR/LF here
/// would be request smuggling against the upstream.
pub fn http_path(raw: &str) -> VResult {
    if raw.is_empty() || raw.len() > 2048 {
        return Err(err("path: empty or too long"));
    }
    if !raw.starts_with('/') {
        return Err(err("path: must start with /"));
    }
    if raw
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
    {
        return Err(err("path: control/whitespace/backslash not allowed"));
    }
    Ok(())
}

/// A human display name (user, access list, provider): required after
/// trimming, bounded, no control characters (log/terminal injection).
pub fn display_name(raw: &str) -> VResult {
    let name = raw.trim();
    if name.is_empty() || name.chars().count() > 120 {
        return Err(err("name: required, at most 120 characters"));
    }
    if name.chars().any(|c| c.is_control()) {
        return Err(err("name: control characters not allowed"));
    }
    Ok(())
}

/// A basic-auth username: required after trimming, bounded, no
/// control characters or colon (the `user:pass` separator).
pub fn username(raw: &str) -> VResult {
    let name = raw.trim();
    if name.is_empty() || name.chars().count() > 64 {
        return Err(err("username: required, at most 64 characters"));
    }
    if name.chars().any(|c| c.is_control() || c == ':') {
        return Err(err("username: control characters/colon not allowed"));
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

/// IPv4 leg of the SSRF guard: every non-globally-routable range.
fn ipv4_is_blocked(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_loopback() // 127.0.0.0/8
        || v4.is_private() // RFC1918
        || v4.is_link_local() // 169.254.0.0/16 (incl. cloud metadata)
        || v4.is_unspecified() // 0.0.0.0
        || v4.is_multicast() // 224.0.0.0/4
        || v4.is_broadcast() // 255.255.255.255
        // 0.0.0.0/8 — "this network" (RFC 791); 0.x can reach localhost
        // on several stacks.
        || o[0] == 0
        // 100.64.0.0/10 — CGNAT shared address space (RFC 6598).
        || (o[0] == 100 && (o[1] & 0xC0) == 0x40)
        // 192.0.0.0/24 — IETF protocol assignments (RFC 6890).
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        // 198.18.0.0/15 — benchmarking (RFC 2544).
        || (o[0] == 198 && (o[1] & 0xFE) == 18)
        // 240.0.0.0/4 — reserved for future use (RFC 1112).
        || (o[0] & 0xF0) == 240
        // Documentation ranges (RFC 5737): TEST-NET-1/2/3.
        || (o[0] == 192 && o[1] == 0 && o[2] == 2)
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
}

/// Unwrap an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`, either spelling)
/// to the IPv4 address it carries. Other addresses pass through unchanged.
pub fn normalize_mapped(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => ip,
        },
        IpAddr::V4(_) => ip,
    }
}

/// SSRF guard: is this IP in a range the data plane must never connect to
/// unless the operator explicitly opted in (`allow_private_upstreams`)?
/// Covers loopback, RFC1918 private, link-local (including the cloud
/// metadata address 169.254.169.254), CGNAT shared space, IPv6 ULA and
/// link-local, the unspecified addresses, and the reserved/documentation/
/// transition ranges. IPv4-mapped and IPv4-compatible IPv6 forms are
/// unwrapped and judged by the embedded IPv4 address, so `::ffff:127.0.0.1`
/// (or its hex spelling `::ffff:7f00:1`) cannot smuggle a private target
/// past the IPv4 checks.
pub fn ip_is_blocked(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => ipv4_is_blocked(v4),
        IpAddr::V6(v6) => {
            // ::ffff:a.b.c.d (mapped) and ::a.b.c.d (compatible, incl.
            // ::1 and ::): judge the embedded IPv4 address.
            if let Some(v4) = v6.to_ipv4() {
                return ipv4_is_blocked(v4);
            }
            let seg = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast() // ff00::/8
                // fe80::/10 — link-local.
                || (seg[0] & 0xFFC0) == 0xFE80
                // fc00::/7 — unique local.
                || (seg[0] & 0xFE00) == 0xFC00
                // 2001:db8::/32 — documentation (RFC 3849).
                || (seg[0] == 0x2001 && seg[1] == 0x0DB8)
                // 2001::/32 — Teredo (RFC 4380): embeds an IPv4 endpoint
                // behind obfuscation; block the whole range.
                || (seg[0] == 0x2001 && seg[1] == 0x0000)
                // NAT64 well-known prefix 64:ff9b::/96 (RFC 6052) and
                // local-use 64:ff9b:1::/48 (RFC 8215): the embedded IPv4
                // is translated by a NAT64 gateway, so the whole range is
                // blocked rather than trusting the embedded address.
                || (seg[0] == 0x0064
                    && seg[1] == 0xFF9B
                    && seg[2] == 0
                    && seg[3] == 0
                    && seg[4] == 0
                    && seg[5] == 0)
                || (seg[0] == 0x0064 && seg[1] == 0xFF9B && seg[2] == 0x0001)
                // 6to4 2002::/16 (RFC 3056): the relay IPv4 sits in bits
                // 16..48; block when that embedded address is itself
                // private/reserved, allow a public one.
                || (seg[0] == 0x2002
                    && ipv4_is_blocked(Ipv4Addr::new(
                        (seg[1] >> 8) as u8,
                        (seg[1] & 0xFF) as u8,
                        (seg[2] >> 8) as u8,
                        (seg[2] & 0xFF) as u8,
                    )))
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
    let ip: IpAddr = addr.parse().map_err(|_| err("address: not a valid IP"))?;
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
/// IPv4-mapped IPv6 forms are unwrapped on both sides, so a client seen as
/// `::ffff:10.1.2.3` matches the IPv4 rule `10.0.0.0/8` (and vice versa).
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
    if ip_matches_raw(net, prefix, ip) {
        return true;
    }
    // Retry with mapped forms unwrapped: a mapped rule prefix counts the
    // 96 mapped bits (e.g. ::ffff:10.0.0.0/104 is 10.0.0.0/8).
    let net_unwrapped = normalize_mapped(net);
    let ip_unwrapped = normalize_mapped(ip);
    if net_unwrapped == net && ip_unwrapped == ip {
        return false;
    }
    let prefix_unwrapped = match (net, net_unwrapped, prefix) {
        (IpAddr::V6(_), IpAddr::V4(_), Some(p)) => Some(p.saturating_sub(96)),
        _ => prefix,
    };
    ip_matches_raw(net_unwrapped, prefix_unwrapped, ip_unwrapped)
}

fn ip_matches_raw(net: IpAddr, prefix: Option<u32>, ip: IpAddr) -> bool {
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
    if parts.len() != 2 || parts[0].is_empty() || parts[0].len() > 64 || e.len() > 254 {
        return Err(err("email: invalid"));
    }
    if e.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(err("email: whitespace/control"));
    }
    let local = parts[0];
    if local.starts_with('.') || local.ends_with('.') || local.contains("..") {
        return Err(err("email: invalid local part"));
    }
    // The domain half must be a real DNS name (labels, hyphens, dots),
    // not just "contains a dot" — `a@.com` / `a@b..com` are refused.
    domain_name(parts[1]).map_err(|_| err("email: invalid domain"))?;
    Ok(())
}

pub fn password(raw: &str) -> VResult {
    // bcrypt silently truncates past 72 bytes, so a longer password would
    // not mean what the user typed; reject it instead of truncating.
    if raw.len() > 72 {
        return Err(err("password: at most 72 bytes (bcrypt limit)"));
    }
    if raw.chars().count() < 10 {
        return Err(err("password: at least 10 characters"));
    }
    // A single repeated character ("aaaaaaaaaa") has near-zero entropy
    // regardless of length.
    let mut chars = raw.chars();
    if let Some(first) = chars.next() {
        if chars.all(|c| c == first) {
            return Err(err("password: must not be a single repeated character"));
        }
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
    fn cidr_matching_mapped_ipv6() {
        // Mapped client against IPv4 rules (dotted and hex spellings).
        let mapped: IpAddr = "::ffff:10.9.1.1".parse().unwrap();
        let mapped_hex: IpAddr = "::ffff:a09:101".parse().unwrap();
        assert_eq!(mapped, mapped_hex);
        assert!(ip_matches("10.0.0.0/8", mapped));
        assert!(ip_matches("10.9.0.0/16", mapped));
        assert!(ip_matches("10.9.1.1", mapped));
        assert!(!ip_matches("192.168.0.0/16", mapped));
        assert!(ip_matches("all", mapped));
        // IPv4 client against a mapped rule; /104 counts the mapped bits.
        let v4: IpAddr = "10.9.1.1".parse().unwrap();
        assert!(ip_matches("::ffff:10.0.0.0/104", v4));
        assert!(ip_matches("::ffff:10.9.1.1", v4));
        assert!(!ip_matches("::ffff:192.168.0.0/112", v4));
        // Mapped client against a mapped-prefix rule.
        assert!(ip_matches("::ffff:0:0/96", mapped));
        // A genuine IPv6 client still does not match IPv4 rules.
        let v6: IpAddr = "2606:4700:4700::1111".parse().unwrap();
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
            "100.127.255.255",
            "0.0.0.0",
            // 0.0.0.0/8
            "0.0.0.1",
            "0.1.2.3",
            // 192.0.0.0/24 protocol assignments
            "192.0.0.0",
            "192.0.0.170",
            // 198.18.0.0/15 benchmarking (both halves)
            "198.18.0.1",
            "198.19.255.1",
            // 240.0.0.0/4 reserved + broadcast + multicast
            "240.0.0.1",
            "255.255.255.254",
            "255.255.255.255",
            "224.0.0.1",
            "239.1.2.3",
            // Documentation TEST-NET-1/2/3
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
            "::1",
            "fe80::1",
            "febf::1",
            "fd00::1",
            "fc00::1",
            "::",
            "ff02::1",
            // 2001:db8::/32 documentation
            "2001:db8::1",
            "2001:db8:ffff::1",
        ] {
            let ip: IpAddr = s.parse().unwrap();
            assert!(ip_is_blocked(ip), "{s} must be blocked");
        }
        for s in [
            "8.8.8.8",
            "1.1.1.1",
            "2606:4700:4700::1111",
            // Just outside the blocked ranges above.
            "100.128.0.1",
            "192.0.1.1",
            "198.20.0.1",
            "223.255.255.1",
            "2001:db9::1",
        ] {
            let ip: IpAddr = s.parse().unwrap();
            assert!(!ip_is_blocked(ip), "{s} must be allowed");
        }
    }

    #[test]
    fn ssrf_mapped_and_compatible_ipv6() {
        for s in [
            // IPv4-mapped, dotted spelling
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:192.168.1.1",
            "::ffff:0.0.0.1",
            "::ffff:100.64.0.1",
            // IPv4-mapped, hex spelling (a9fe:a9fe = 169.254.169.254)
            "::ffff:a9fe:a9fe",
            "::ffff:7f00:1",
            "::ffff:c0a8:101",
            // IPv4-compatible
            "::127.0.0.1",
            "::10.0.0.1",
            "::a9fe:a9fe",
        ] {
            let ip: IpAddr = s.parse().unwrap();
            assert!(ip_is_blocked(ip), "{s} must be blocked");
        }
        for s in ["::ffff:8.8.8.8", "::ffff:808:808", "::8.8.8.8"] {
            let ip: IpAddr = s.parse().unwrap();
            assert!(!ip_is_blocked(ip), "{s} must be allowed");
        }
    }

    #[test]
    fn ssrf_transition_ranges() {
        for s in [
            // NAT64 well-known 64:ff9b::/96 — whole range, even with a
            // public embedded address.
            "64:ff9b::a9fe:a9fe",
            "64:ff9b::10.0.0.1",
            "64:ff9b::8.8.8.8",
            // NAT64 local-use 64:ff9b:1::/48
            "64:ff9b:1::a9fe:a9fe",
            "64:ff9b:1:2:3:4:5:6",
            // Teredo 2001::/32
            "2001::1",
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
            // 6to4 2002::/16 with private/reserved embedded IPv4
            "2002:0a00:0001::1",
            "2002:a9fe:a9fe::1",
            "2002:7f00:0001::1",
            "2002:c0a8:0101::1",
            "2002:0000:0001::1",
        ] {
            let ip: IpAddr = s.parse().unwrap();
            assert!(ip_is_blocked(ip), "{s} must be blocked");
        }
        for s in [
            // 6to4 with a public embedded IPv4 passes.
            "2002:0808:0808::1",
            "2002:0101:0101::1",
            // Neighbours of Teredo/documentation stay public.
            "2001:1::1",
            "2003::1",
        ] {
            let ip: IpAddr = s.parse().unwrap();
            assert!(!ip_is_blocked(ip), "{s} must be allowed");
        }
    }

    #[test]
    fn password_policy() {
        assert!(password("correct horse").is_ok());
        assert!(password("1234567890").is_ok());
        // Minimum is 10 characters now (9 used to pass).
        assert!(password("123456789").is_err());
        assert!(password("short").is_err());
        assert!(password("").is_err());
        // Single repeated character, any length.
        assert!(password("aaaaaaaaaa").is_err());
        assert!(password("aaaaaaaaaaaaaaaaaaaa").is_err());
        // 72-byte bcrypt ceiling: 72 passes, 73 is rejected, and the
        // limit counts bytes, not characters.
        assert!(password(&"a".repeat(71)).is_err()); // repeated char
        assert!(password(&format!("{}b", "a".repeat(71))).is_ok());
        assert!(password(&format!("{}b", "a".repeat(72))).is_err());
        assert!(password(&"é".repeat(36)).is_err()); // 72 bytes, repeated
        assert!(password(&format!("{}x", "é".repeat(35))).is_ok()); // 71 bytes
        assert!(password(&format!("{}x", "é".repeat(36))).is_err()); // 73 bytes
                                                                     // Error messages name the rule.
        assert!(password("123456789").unwrap_err().contains("10"));
        assert!(password(&"x".repeat(73)).unwrap_err().contains("72"));
    }

    #[test]
    fn normalization_and_caps() {
        assert_eq!(normalize_domain("  App.Example.COM. "), "app.example.com");
        assert_eq!(normalize_domain("*.Example.com"), "*.example.com");
        assert_eq!(
            normalize_forward_host(" Backend.Example.COM. "),
            "backend.example.com"
        );
        assert_eq!(normalize_forward_host("::ffff:127.0.0.1"), "127.0.0.1");
        assert!(http_path("/api/v1").is_ok());
        assert!(http_path("/ok?x=1").is_ok());
        for bad in ["api", "", "/a\r\nInjected: 1", "/a b", "/a\\b", "/\u{7f}"] {
            assert!(http_path(bad).is_err(), "{bad:?} must be refused");
        }
        assert!(display_name("  Alice  ").is_ok());
        assert!(display_name("").is_err());
        assert!(display_name(&"x".repeat(121)).is_err());
        assert!(display_name("a\nb").is_err());
        assert!(username("bob").is_ok());
        assert!(username("").is_err());
        assert!(username(&"x".repeat(65)).is_err());
        assert!(username("a:b").is_err());
        assert!(email("a@example.com").is_ok());
        for bad in [
            "a@.com",
            "a@b..com",
            ".a@example.com",
            "a.@example.com",
            "a..b@example.com",
            "a b@example.com",
            "a@example",
        ] {
            assert!(email(bad).is_err(), "{bad} must be refused");
        }
        assert!(email(&format!("{}@example.com", "x".repeat(65))).is_err());
    }

    #[test]
    fn forward_target_guard() {
        // Literal private/metadata addresses are rejected by default...
        assert!(forward_target_error("169.254.169.254", false).is_some());
        assert!(forward_target_error("127.0.0.1", false).is_some());
        assert!(forward_target_error("10.1.2.3", false).is_some());
        assert!(forward_target_error("::1", false).is_some());
        assert!(forward_target_error("::ffff:169.254.169.254", false).is_some());
        assert!(forward_target_error("::ffff:a9fe:a9fe", false).is_some());
        assert!(forward_target_error("::ffff:8.8.8.8", false).is_none());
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
