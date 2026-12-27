//! Network diagnostics for the AI assistant: real `ping`, `dig` and
//! `curl` equivalents implemented in-process (the assembled image
//! ships no iputils/bind-tools/curl binaries, so shelling out would
//! silently break in production).
//!
//! Guards, mirroring the data-plane SSRF policy:
//! - Arguments are validated strictly (hostname/IP, record type,
//!   http(s) URL without embedded credentials, bounded counts).
//!   Nothing is ever passed to a shell.
//! - Every target is resolved first and refused when any resolved
//!   address is loopback/private/link-local, unless the operator
//!   enabled `allow_private_upstreams` (same opt-in as upstreams).
//! - `curl` pins the validated IP into the HTTP client, so a DNS
//!   rebind between check and connect cannot smuggle a private
//!   address; redirects are re-validated per hop.
//! - Hard timeouts and output caps on every tool.

use crate::validate::ip_is_blocked;
use serde_json::{json, Value};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

const MAX_HOST_LEN: usize = 253;
const PING_TIMEOUT: Duration = Duration::from_secs(2);
const DIG_TIMEOUT: Duration = Duration::from_secs(3);
const CURL_TIMEOUT: Duration = Duration::from_secs(10);
const CURL_BODY_CAP: usize = 64 * 1024;
const CURL_PREVIEW_CAP: usize = 4 * 1024;

/// Validate a hostname or IP literal argument. Returns the trimmed
/// host. Rejects whitespace, shell/URL metacharacters, empty labels
/// and over-long names — the value is only ever used as a DNS name
/// or socket address, never in a shell.
pub fn validate_host(raw: &str) -> Result<String, String> {
    let host = raw.trim().trim_end_matches('.');
    if host.is_empty() || host.len() > MAX_HOST_LEN {
        return Err("host: required, max 253 characters".into());
    }
    if host.parse::<IpAddr>().is_ok() {
        return Ok(host.to_string());
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(format!("host: invalid hostname {host:?}"));
        }
    }
    Ok(host.to_string())
}

/// Resolve `host` and apply the SSRF guard: when `allow_private` is
/// false, any resolved loopback/private/link-local address refuses
/// the whole target (same rule as `validate::forward_target_error`).
pub async fn resolve_guarded(
    host: &str,
    allow_private: bool,
) -> Result<Vec<IpAddr>, String> {
    let ips: Vec<IpAddr> = if let Ok(ip) = host.parse::<IpAddr>() {
        vec![ip]
    } else {
        let addrs = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::net::lookup_host((host, 0u16)),
        )
        .await
        .map_err(|_| format!("host: DNS resolution of {host} timed out"))?
        .map_err(|e| format!("host: cannot resolve {host}: {e}"))?;
        let mut ips: Vec<IpAddr> = addrs.map(|a| a.ip()).collect();
        ips.sort();
        ips.dedup();
        ips
    };
    if ips.is_empty() {
        return Err(format!("host: {host} resolved to no addresses"));
    }
    if !allow_private {
        if let Some(ip) = ips.iter().find(|ip| ip_is_blocked(**ip)) {
            return Err(format!(
                "host: {host} resolves to {ip}, a loopback/private/link-local address; \
                 enable allow_private_upstreams in settings to permit internal targets"
            ));
        }
    }
    Ok(ips)
}

// ---------- ping (ICMP echo over a datagram ping socket) ----------

fn icmp_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let [last] = chunks.remainder() {
        sum += (*last as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// One ICMP echo probe. Returns round-trip milliseconds.
fn ping_once(ip: IpAddr, seq: u16) -> Result<f64, String> {
    let (family, proto, echo_type, reply_type) = match ip {
        IpAddr::V4(_) => (libc::AF_INET, libc::IPPROTO_ICMP, 8u8, 0u8),
        IpAddr::V6(_) => (libc::AF_INET6, libc::IPPROTO_ICMPV6, 128u8, 129u8),
    };
    let fd = unsafe { libc::socket(family, libc::SOCK_DGRAM, proto) };
    if fd < 0 {
        return Err(format!(
            "ping: cannot open ICMP socket: {}",
            std::io::Error::last_os_error()
        ));
    }
    let _guard = scopeguard_close(fd);
    let tv = libc::timeval {
        tv_sec: PING_TIMEOUT.as_secs() as libc::time_t,
        tv_usec: 0,
    };
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }
    // Echo request: type, code, checksum, id, seq, payload. The
    // kernel rewrites id/checksum on datagram ping sockets; the
    // payload carries our sequence for reply matching.
    let mut packet = vec![0u8; 8 + 32];
    packet[0] = echo_type;
    packet[4..6].copy_from_slice(&((std::process::id() & 0xFFFF) as u16).to_be_bytes());
    packet[6..8].copy_from_slice(&seq.to_be_bytes());
    for (i, b) in packet[8..].iter_mut().enumerate() {
        *b = (i as u8).wrapping_add(seq as u8);
    }
    if matches!(ip, IpAddr::V4(_)) {
        let csum = icmp_checksum(&packet);
        packet[2..4].copy_from_slice(&csum.to_be_bytes());
    }
    let (addr, addr_len) = sockaddr(ip);
    let started = Instant::now();
    let sent = unsafe {
        libc::sendto(
            fd,
            packet.as_ptr() as *const libc::c_void,
            packet.len(),
            0,
            &addr as *const _ as *const libc::sockaddr,
            addr_len,
        )
    };
    if sent < 0 {
        return Err(format!(
            "ping: send failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut buf = [0u8; 2048];
    loop {
        let n = unsafe {
            libc::recv(
                fd,
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                0,
            )
        };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::WouldBlock
                || e.kind() == std::io::ErrorKind::TimedOut
            {
                return Err("timeout".into());
            }
            return Err(format!("ping: receive failed: {e}"));
        }
        let data = &buf[..n as usize];
        // IPv4 datagram ping sockets deliver the ICMP message only;
        // some kernels include the IP header — skip it when present.
        let icmp = if matches!(ip, IpAddr::V4(_)) && data.len() > 20 && data[0] >> 4 == 4 {
            let ihl = ((data[0] & 0x0F) as usize) * 4;
            if data.len() > ihl {
                &data[ihl..]
            } else {
                data
            }
        } else {
            data
        };
        if icmp.len() >= 8 && icmp[0] == reply_type {
            return Ok(started.elapsed().as_secs_f64() * 1000.0);
        }
        if started.elapsed() > PING_TIMEOUT {
            return Err("timeout".into());
        }
        // Unrelated ICMP message: keep waiting for our reply.
    }
}

struct CloseFd(libc::c_int);
impl Drop for CloseFd {
    fn drop(&mut self) {
        unsafe { libc::close(self.0) };
    }
}
fn scopeguard_close(fd: libc::c_int) -> CloseFd {
    CloseFd(fd)
}

fn sockaddr(ip: IpAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let len = match ip {
        IpAddr::V4(v4) => {
            let sin = unsafe { &mut *(&mut storage as *mut _ as *mut libc::sockaddr_in) };
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_addr.s_addr = u32::from_ne_bytes(v4.octets());
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t
        }
        IpAddr::V6(v6) => {
            let sin6 = unsafe { &mut *(&mut storage as *mut _ as *mut libc::sockaddr_in6) };
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_addr.s6_addr = v6.octets();
            std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t
        }
    };
    (storage, len)
}

pub async fn ping(host: &str, count: u64, allow_private: bool) -> Result<Value, String> {
    let host = validate_host(host)?;
    let count = count.clamp(1, 5);
    let ips = resolve_guarded(&host, allow_private).await?;
    let ip = ips[0];
    let mut replies = Vec::new();
    let mut errors = Vec::new();
    for seq in 1..=count as u16 {
        match tokio::task::spawn_blocking(move || ping_once(ip, seq)).await {
            Ok(Ok(ms)) => replies.push(json!({ "seq": seq, "time_ms": (ms * 100.0).round() / 100.0 })),
            Ok(Err(e)) => errors.push(json!({ "seq": seq, "error": e })),
            Err(e) => errors.push(json!({ "seq": seq, "error": e.to_string() })),
        }
    }
    let times: Vec<f64> = replies
        .iter()
        .filter_map(|r| r["time_ms"].as_f64())
        .collect();
    let stats = if times.is_empty() {
        Value::Null
    } else {
        let min = times.iter().cloned().fold(f64::INFINITY, f64::min);
        let max = times.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
        let avg = times.iter().sum::<f64>() / times.len() as f64;
        json!({
            "min_ms": (min * 100.0).round() / 100.0,
            "avg_ms": (avg * 100.0).round() / 100.0,
            "max_ms": (max * 100.0).round() / 100.0,
        })
    };
    Ok(json!({
        "tool": "ping",
        "host": host,
        "ip": ip.to_string(),
        "transmitted": count,
        "received": replies.len(),
        "loss_percent": (count as usize - replies.len()) * 100 / count as usize,
        "replies": replies,
        "errors": errors,
        "rtt": stats,
    }))
}

// ---------- dig (minimal DNS client over UDP) ----------

pub const RECORD_TYPES: &[(&str, u16)] = &[
    ("A", 1),
    ("NS", 2),
    ("CNAME", 5),
    ("SOA", 6),
    ("PTR", 12),
    ("MX", 15),
    ("TXT", 16),
    ("AAAA", 28),
    ("SRV", 33),
    ("CAA", 257),
];

fn record_type_code(name: &str) -> Result<u16, String> {
    let upper = name.trim().to_ascii_uppercase();
    RECORD_TYPES
        .iter()
        .find(|(n, _)| *n == upper)
        .map(|(_, c)| *c)
        .ok_or_else(|| {
            format!(
                "type: unsupported record type {name:?}; use one of {}",
                RECORD_TYPES
                    .iter()
                    .map(|(n, _)| *n)
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        })
}

fn type_name(code: u16) -> String {
    RECORD_TYPES
        .iter()
        .find(|(_, c)| *c == code)
        .map(|(n, _)| n.to_string())
        .unwrap_or_else(|| format!("TYPE{code}"))
}

fn build_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut q = Vec::with_capacity(64);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    q.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    q.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // AN/NS/AR
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() {
            continue;
        }
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes()); // IN
    q
}

/// Read a (possibly compressed) DNS name at `offset`.
/// Returns (name, offset_after_name_in_original_stream).
fn read_name(msg: &[u8], mut offset: usize) -> Result<(String, usize), String> {
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut after = offset;
    let mut hops = 0;
    loop {
        let len = *msg.get(offset).ok_or("dns: truncated name")? as usize;
        if len == 0 {
            if !jumped {
                after = offset + 1;
            }
            break;
        }
        if len & 0xC0 == 0xC0 {
            let b2 = *msg.get(offset + 1).ok_or("dns: truncated pointer")? as usize;
            if !jumped {
                after = offset + 2;
            }
            offset = ((len & 0x3F) << 8) | b2;
            jumped = true;
            hops += 1;
            if hops > 16 {
                return Err("dns: compression pointer loop".into());
            }
            continue;
        }
        if len & 0xC0 != 0 {
            return Err("dns: invalid label type".into());
        }
        let start = offset + 1;
        let end = start + len;
        let label = msg.get(start..end).ok_or("dns: truncated label")?;
        labels.push(String::from_utf8_lossy(label).into_owned());
        offset = end;
        if labels.len() > 64 {
            return Err("dns: too many labels".into());
        }
    }
    Ok((labels.join("."), after))
}

fn format_rdata(msg: &[u8], rtype: u16, rdata: &[u8], offset: usize) -> String {
    match rtype {
        1 if rdata.len() == 4 => {
            IpAddr::V4(std::net::Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]))
                .to_string()
        }
        28 if rdata.len() == 16 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(rdata);
            IpAddr::V6(std::net::Ipv6Addr::from(octets)).to_string()
        }
        2 | 5 | 12 => read_name(msg, offset)
            .map(|(n, _)| n)
            .unwrap_or_else(|_| "<bad name>".into()),
        15 if rdata.len() > 2 => {
            let pref = u16::from_be_bytes([rdata[0], rdata[1]]);
            let name = read_name(msg, offset + 2)
                .map(|(n, _)| n)
                .unwrap_or_else(|_| "<bad name>".into());
            format!("{pref} {name}")
        }
        16 => {
            let mut parts = Vec::new();
            let mut i = 0;
            while i < rdata.len() {
                let len = rdata[i] as usize;
                let end = (i + 1 + len).min(rdata.len());
                parts.push(String::from_utf8_lossy(&rdata[i + 1..end]).into_owned());
                i = end;
            }
            parts.join("")
        }
        33 if rdata.len() > 6 => {
            let prio = u16::from_be_bytes([rdata[0], rdata[1]]);
            let weight = u16::from_be_bytes([rdata[2], rdata[3]]);
            let port = u16::from_be_bytes([rdata[4], rdata[5]]);
            let name = read_name(msg, offset + 6)
                .map(|(n, _)| n)
                .unwrap_or_else(|_| "<bad name>".into());
            format!("{prio} {weight} {port} {name}")
        }
        257 if rdata.len() > 2 => {
            let flags = rdata[0];
            let tag_len = rdata[1] as usize;
            let tag_end = (2 + tag_len).min(rdata.len());
            let tag = String::from_utf8_lossy(&rdata[2..tag_end]).into_owned();
            let value = String::from_utf8_lossy(&rdata[tag_end..]).into_owned();
            format!("{flags} {tag} \"{value}\"")
        }
        6 => read_name(msg, offset)
            .map(|(n, _)| n)
            .unwrap_or_else(|_| "<soa>".into()),
        _ => rdata
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(""),
    }
}

fn parse_response(msg: &[u8], expect_id: u16) -> Result<Value, String> {
    if msg.len() < 12 {
        return Err("dns: truncated response".into());
    }
    let id = u16::from_be_bytes([msg[0], msg[1]]);
    if id != expect_id {
        return Err("dns: response id mismatch".into());
    }
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    let rcode = flags & 0x000F;
    let qd = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let an = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    let mut offset = 12;
    for _ in 0..qd {
        let (_, after) = read_name(msg, offset)?;
        offset = after + 4;
        if offset > msg.len() {
            return Err("dns: truncated question".into());
        }
    }
    let mut answers = Vec::new();
    for _ in 0..an.min(50) {
        let (name, after) = read_name(msg, offset)?;
        offset = after;
        if offset + 10 > msg.len() {
            return Err("dns: truncated answer".into());
        }
        let rtype = u16::from_be_bytes([msg[offset], msg[offset + 1]]);
        let ttl = u32::from_be_bytes([
            msg[offset + 4],
            msg[offset + 5],
            msg[offset + 6],
            msg[offset + 7],
        ]);
        let rdlen = u16::from_be_bytes([msg[offset + 8], msg[offset + 9]]) as usize;
        let rdata_start = offset + 10;
        let rdata_end = rdata_start + rdlen;
        let rdata = msg
            .get(rdata_start..rdata_end)
            .ok_or("dns: truncated rdata")?;
        let value: String = format_rdata(msg, rtype, rdata, rdata_start)
            .chars()
            .take(512)
            .collect();
        answers.push(json!({
            "name": name,
            "type": type_name(rtype),
            "ttl": ttl,
            "value": value,
        }));
        offset = rdata_end;
    }
    let status = match rcode {
        0 => "NOERROR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        5 => "REFUSED",
        _ => "ERROR",
    };
    Ok(json!({ "status": status, "rcode": rcode, "answers": answers }))
}

fn system_resolver() -> Option<IpAddr> {
    let text = std::fs::read_to_string("/etc/resolv.conf").ok()?;
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() == Some("nameserver") {
            if let Some(ip) = parts.next().and_then(|s| s.parse::<IpAddr>().ok()) {
                return Some(ip);
            }
        }
    }
    None
}

pub async fn dig(
    name: &str,
    record_type: &str,
    server: Option<&str>,
    allow_private: bool,
) -> Result<Value, String> {
    let name = validate_host(name)?;
    let qtype = record_type_code(record_type)?;
    let server_ip = match server {
        Some(s) => {
            let s = validate_host(s)?;
            resolve_guarded(&s, allow_private).await?[0]
        }
        // The system resolver is operator-configured infrastructure,
        // not a model-chosen target, so it is used as-is.
        None => system_resolver().unwrap_or_else(|| "1.1.1.1".parse().unwrap()),
    };
    let id = (std::process::id() & 0xFFFF) as u16 ^ (name.len() as u16) << 4;
    let query = build_query(id, &name, qtype);
    let bind: SocketAddr = if server_ip.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let socket = tokio::net::UdpSocket::bind(bind)
        .await
        .map_err(|e| format!("dig: socket failed: {e}"))?;
    let started = Instant::now();
    socket
        .send_to(&query, SocketAddr::new(server_ip, 53))
        .await
        .map_err(|e| format!("dig: send failed: {e}"))?;
    let mut buf = vec![0u8; 4096];
    let (n, from) = tokio::time::timeout(DIG_TIMEOUT, socket.recv_from(&mut buf))
        .await
        .map_err(|_| format!("dig: no response from {server_ip} within 3s"))?
        .map_err(|e| format!("dig: receive failed: {e}"))?;
    if from.ip() != server_ip {
        return Err("dig: response from unexpected server".into());
    }
    let mut result = parse_response(&buf[..n], id)?;
    result["tool"] = json!("dig");
    result["name"] = json!(name);
    result["type"] = json!(record_type.trim().to_ascii_uppercase());
    result["server"] = json!(server_ip.to_string());
    result["query_time_ms"] = json!((started.elapsed().as_secs_f64() * 100.0).round() / 100.0);
    Ok(result)
}

// ---------- curl (HTTP/HTTPS fetch with pinned, guarded IP) ----------

pub fn validate_curl_url(raw: &str) -> Result<reqwest::Url, String> {
    let url = reqwest::Url::parse(raw.trim()).map_err(|e| format!("url: invalid URL: {e}"))?;
    if url.scheme() != "http" && url.scheme() != "https" {
        return Err("url: only http:// and https:// are allowed".into());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("url: embedded credentials are not allowed".into());
    }
    let host = url.host_str().ok_or("url: missing host")?;
    validate_host(host)?;
    Ok(url)
}

pub async fn curl(
    raw_url: &str,
    method: &str,
    follow_redirects: bool,
    allow_private: bool,
) -> Result<Value, String> {
    let method = method.trim().to_ascii_uppercase();
    if method != "GET" && method != "HEAD" {
        return Err("method: only GET and HEAD are allowed".into());
    }
    let mut url = validate_curl_url(raw_url)?;
    let started = Instant::now();
    let mut hops = Vec::new();
    loop {
        let host = url.host_str().unwrap_or("").to_string();
        let ips = resolve_guarded(&host, allow_private).await?;
        let port = url
            .port()
            .unwrap_or(if url.scheme() == "https" { 443 } else { 80 });
        // Pin the validated address: the client connects to exactly
        // the IP that passed the guard (no DNS-rebind window), while
        // Host header and TLS SNI keep the original hostname.
        let mut builder = reqwest::Client::builder()
            .timeout(CURL_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("PingoraProxyManager-assistant/0.1.9");
        if host.parse::<IpAddr>().is_err() {
            builder = builder.resolve(&host, SocketAddr::new(ips[0], port));
        }
        let client = builder
            .build()
            .map_err(|e| format!("curl: client failed: {e}"))?;
        let req = if method == "HEAD" {
            client.head(url.clone())
        } else {
            client.get(url.clone())
        };
        let resp = req
            .send()
            .await
            .map_err(|e| format!("curl: request to {url} failed: {e}"))?;
        let status = resp.status();
        let mut headers = serde_json::Map::new();
        for (name, value) in resp.headers().iter().take(30) {
            let v = if name.as_str().eq_ignore_ascii_case("set-cookie") {
                "<redacted>".to_string()
            } else {
                value.to_str().unwrap_or("<binary>").chars().take(200).collect()
            };
            headers.insert(name.as_str().to_string(), json!(v));
        }
        let location = resp
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let is_redirect = status.is_redirection() && location.is_some();
        if follow_redirects && is_redirect && hops.len() < 3 {
            let next = url
                .join(location.as_deref().unwrap())
                .map_err(|e| format!("curl: bad redirect location: {e}"))?;
            // Re-validate the hop target from scratch (scheme,
            // credentials, host guard on the next iteration).
            let next = validate_curl_url(next.as_str())?;
            hops.push(json!({
                "url": url.to_string(),
                "status": status.as_u16(),
                "location": next.to_string(),
            }));
            url = next;
            continue;
        }
        let mut body = Vec::new();
        let mut resp = resp;
        while body.len() < CURL_BODY_CAP {
            match resp.chunk().await {
                Ok(Some(chunk)) => {
                    let take = (CURL_BODY_CAP - body.len()).min(chunk.len());
                    body.extend_from_slice(&chunk[..take]);
                }
                Ok(None) => break,
                Err(e) => return Err(format!("curl: reading body failed: {e}")),
            }
        }
        let preview: String = String::from_utf8_lossy(&body)
            .chars()
            .take(CURL_PREVIEW_CAP)
            .collect();
        return Ok(json!({
            "tool": "curl",
            "url": url.to_string(),
            "method": method,
            "status": status.as_u16(),
            "headers": headers,
            "body_preview": preview,
            "body_bytes_read": body.len(),
            "body_truncated": body.len() >= CURL_BODY_CAP,
            "redirects": hops,
            "time_ms": (started.elapsed().as_secs_f64() * 100.0).round() / 100.0,
        }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_validation_rejects_metacharacters() {
        for bad in [
            "",
            "a b.com",
            "example.com; rm -rf /",
            "example.com|cat",
            "$(id).com",
            "http://example.com",
            "-bad.com",
            "bad-.com",
            "a..b",
            "exam ple.com",
        ] {
            assert!(validate_host(bad).is_err(), "{bad:?} must be refused");
        }
        assert_eq!(validate_host("www.nastaro.pl.").unwrap(), "www.nastaro.pl");
        assert_eq!(validate_host("127.0.0.1").unwrap(), "127.0.0.1");
        assert_eq!(validate_host("::1").unwrap(), "::1");
    }

    #[tokio::test]
    async fn guarded_resolution_blocks_private() {
        for host in ["127.0.0.1", "10.0.0.5", "169.254.169.254", "::1", "192.168.1.1"] {
            let err = resolve_guarded(host, false).await.unwrap_err();
            assert!(err.contains("allow_private_upstreams"), "{host}: {err}");
            assert!(resolve_guarded(host, true).await.is_ok(), "{host}");
        }
    }

    #[test]
    fn curl_url_validation() {
        for bad in [
            "file:///etc/passwd",
            "ftp://example.com/",
            "https://user:pass@example.com/",
            "gopher://example.com",
            "not a url",
            "https://exa mple.com/",
        ] {
            assert!(validate_curl_url(bad).is_err(), "{bad:?} must be refused");
        }
        assert!(validate_curl_url("https://www.nastaro.pl/path?q=1").is_ok());
    }

    #[test]
    fn dig_query_and_parse_roundtrip() {
        // Hand-built response: one A answer via compression pointer.
        let query = build_query(0x1234, "www.example.com", 1);
        assert_eq!(&query[0..2], &[0x12, 0x34]);
        let mut msg = query.clone();
        msg[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        msg[6..8].copy_from_slice(&1u16.to_be_bytes()); // ANCOUNT
        msg.extend_from_slice(&[0xC0, 0x0C]); // name pointer to question
        msg.extend_from_slice(&1u16.to_be_bytes()); // A
        msg.extend_from_slice(&1u16.to_be_bytes()); // IN
        msg.extend_from_slice(&300u32.to_be_bytes()); // TTL
        msg.extend_from_slice(&4u16.to_be_bytes()); // RDLEN
        msg.extend_from_slice(&[93, 184, 216, 34]);
        let parsed = parse_response(&msg, 0x1234).unwrap();
        assert_eq!(parsed["status"], "NOERROR");
        assert_eq!(parsed["answers"][0]["name"], "www.example.com");
        assert_eq!(parsed["answers"][0]["value"], "93.184.216.34");
        assert_eq!(parsed["answers"][0]["ttl"], 300);
        assert!(parse_response(&msg, 0x9999).is_err());
    }

    #[test]
    fn dig_record_type_allowlist() {
        assert_eq!(record_type_code("a").unwrap(), 1);
        assert_eq!(record_type_code("MX").unwrap(), 15);
        assert!(record_type_code("ANY").is_err());
        assert!(record_type_code("A; DROP").is_err());
    }

    #[test]
    fn icmp_checksum_known_vector() {
        // RFC 1071 example.
        let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(icmp_checksum(&data), 0x220d);
    }
}
