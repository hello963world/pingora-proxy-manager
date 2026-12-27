//! Certificate inspection and readiness, shared by the API, the ACME
//! publish path, the panel-domain logic, checklists and the data
//! plane's Force-SSL decision.
//!
//! "Ready" always means the files on disk: the chain parses, every
//! certificate is inside its validity window, each link is really
//! issued by the next certificate (signature + issuer checks via
//! `X509_check_issued`, which also enforces issuer basic-constraints
//! / key-usage), the leaf's extended-key-usage (when present) allows
//! server authentication, the private key matches the leaf, and the
//! leaf SANs cover the domains in question. A stored `expires_at`
//! alone never proves readiness — the file may be missing, replaced
//! or broken while the record still claims a future expiry.

use crate::auth::now_unix;
use serde_json::{json, Value};
use std::path::Path;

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

/// Inverse of days_from_civil (Howard Hinnant's civil_from_days).
pub fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

pub(crate) fn iso_from_unix(ts: i64) -> String {
    let days = ts.div_euclid(86400);
    let secs = ts.rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// Parse the BoringSSL ASN1_TIME_print form ("Mar  9 00:00:00 2027 GMT")
/// into a unix timestamp.
pub(crate) fn asn1_print_to_unix(s: &str) -> Option<i64> {
    let parts: Vec<&str> = s.split_whitespace().collect();
    if parts.len() < 4 {
        return None;
    }
    let month = match parts[0] {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let day: i64 = parts[1].parse().ok()?;
    let mut t = parts[2].split(':');
    let hh: i64 = t.next()?.parse().ok()?;
    let mm: i64 = t.next()?.parse().ok()?;
    let ss: i64 = t.next()?.parse().ok()?;
    let year: i64 = parts[3].parse().ok()?;
    Some(days_from_civil(year, month, day) * 86400 + hh * 3600 + mm * 60 + ss)
}

// ---------- minimal DER walk for extensions (EKU / KU / BC) ----------
// BoringSSL's safe bindings expose no extended-key-usage accessor, so
// the leaf DER is walked directly. The parser is total: any shape it
// does not understand yields None and the check fails closed only
// when an extension is present but unreadable.

struct Tlv<'a> {
    tag: u8,
    content: &'a [u8],
}

fn parse_tlv(data: &[u8]) -> Option<(Tlv<'_>, usize)> {
    let tag = *data.first()?;
    // Multi-byte tags never occur in the certificate structure walked
    // here; refuse them rather than misparse.
    if tag & 0x1f == 0x1f {
        return None;
    }
    let first_len = *data.get(1)?;
    let (len, header) = if first_len & 0x80 == 0 {
        (first_len as usize, 2)
    } else {
        let n = (first_len & 0x7f) as usize;
        if n == 0 || n > 4 || data.len() < 2 + n {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | data[2 + i] as usize;
        }
        (len, 2 + n)
    };
    let end = header.checked_add(len)?;
    if end > data.len() {
        return None;
    }
    Some((
        Tlv {
            tag,
            content: &data[header..end],
        },
        end,
    ))
}

fn children(content: &[u8]) -> Option<Vec<Tlv<'_>>> {
    let mut out = Vec::new();
    let mut rest = content;
    while !rest.is_empty() {
        let (tlv, used) = parse_tlv(rest)?;
        out.push(tlv);
        rest = &rest[used..];
    }
    Some(out)
}

fn oid_string(content: &[u8]) -> Option<String> {
    let first = *content.first()?;
    let mut parts = vec![(first / 40) as u64, (first % 40) as u64];
    let mut value: u64 = 0;
    let mut in_value = false;
    for &b in &content[1..] {
        in_value = true;
        value = value.checked_shl(7)?.checked_add((b & 0x7f) as u64)?;
        if b & 0x80 == 0 {
            parts.push(value);
            value = 0;
            in_value = false;
        }
    }
    if in_value {
        return None;
    }
    Some(
        parts
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join("."),
    )
}

/// (oid, value-bytes) for every extension in one certificate's DER.
fn extensions(der: &[u8]) -> Option<Vec<(String, Vec<u8>)>> {
    let (cert, _) = parse_tlv(der)?;
    if cert.tag != 0x30 {
        return None;
    }
    let cert_children = children(cert.content)?;
    let tbs = cert_children.first()?;
    if tbs.tag != 0x30 {
        return None;
    }
    let tbs_children = children(tbs.content)?;
    // Extensions live in the [3] explicit wrapper, when present.
    let Some(wrapper) = tbs_children.iter().find(|c| c.tag == 0xa3) else {
        return Some(Vec::new());
    };
    let (seq, _) = parse_tlv(wrapper.content)?;
    if seq.tag != 0x30 {
        return None;
    }
    let mut out = Vec::new();
    for ext in children(seq.content)? {
        if ext.tag != 0x30 {
            return None;
        }
        let parts = children(ext.content)?;
        if parts.len() < 2 || parts[0].tag != 0x06 {
            return None;
        }
        let oid = oid_string(parts[0].content)?;
        // Last element is the OCTET STRING value (a BOOLEAN critical
        // flag may sit between OID and value).
        let value = parts.last()?;
        if value.tag != 0x04 {
            return None;
        }
        out.push((oid, value.content.to_vec()));
    }
    Some(out)
}

/// Leaf purpose check: extended key usage (2.5.29.37), when present,
/// must allow serverAuth (1.3.6.1.5.5.7.3.1) or anyEKU
/// (2.5.29.37.0); key usage (2.5.29.15), when present, must allow
/// digitalSignature or keyEncipherment (the two TLS server uses).
/// Absent extensions impose no restriction (RFC 5280). A present but
/// unparseable extension fails closed.
/// Client-authentication purpose (phase 4): EKU, when present,
/// must allow clientAuth (1.3.6.1.5.5.7.3.2) or anyEKU; KU, when
/// present, must allow digitalSignature (the TLS client use).
/// Absent extensions impose no restriction. This never makes a
/// certificate usable as a *server* certificate — readiness()
/// keeps judging that by leaf_purpose_ok alone.
fn leaf_client_purpose_ok(der: &[u8]) -> bool {
    let Some(exts) = extensions(der) else {
        return false;
    };
    for (oid, value) in &exts {
        match oid.as_str() {
            "2.5.29.37" => {
                let Some((seq, _)) = parse_tlv(value) else {
                    return false;
                };
                if seq.tag != 0x30 {
                    return false;
                }
                let Some(oids) = children(seq.content) else {
                    return false;
                };
                let allowed = oids.iter().any(|o| {
                    o.tag == 0x06
                        && matches!(
                            oid_string(o.content).as_deref(),
                            Some("1.3.6.1.5.5.7.3.2") | Some("2.5.29.37.0")
                        )
                });
                if !allowed {
                    return false;
                }
            }
            "2.5.29.15" => {
                let Some((bits, _)) = parse_tlv(value) else {
                    return false;
                };
                if bits.tag != 0x03 || bits.content.len() < 2 {
                    return false;
                }
                if bits.content[1] & 0x80 == 0 {
                    return false;
                }
            }
            _ => {}
        }
    }
    true
}

/// Basic-constraints CA:TRUE on the leaf (2.5.29.19). A CA
/// certificate may be uploaded without its private key (phase 4
/// client-cert verification needs only the CA certificate; the
/// key must never have to leave the CA).
fn leaf_is_ca(der: &[u8]) -> bool {
    let Some(exts) = extensions(der) else {
        return false;
    };
    for (oid, value) in &exts {
        if oid == "2.5.29.19" {
            // SEQUENCE { BOOLEAN cA DEFAULT FALSE, INTEGER pathLen OPTIONAL }
            let Some((seq, _)) = parse_tlv(value) else {
                return false;
            };
            if seq.tag != 0x30 {
                return false;
            }
            let Some(parts) = children(seq.content) else {
                return false;
            };
            return parts
                .first()
                .map(|b| b.tag == 0x01 && b.content.iter().any(|&v| v != 0))
                .unwrap_or(false);
        }
    }
    false
}

fn leaf_purpose_ok(der: &[u8]) -> bool {
    let Some(exts) = extensions(der) else {
        return false;
    };
    for (oid, value) in &exts {
        match oid.as_str() {
            "2.5.29.37" => {
                let Some((seq, _)) = parse_tlv(value) else {
                    return false;
                };
                if seq.tag != 0x30 {
                    return false;
                }
                let Some(oids) = children(seq.content) else {
                    return false;
                };
                let allowed = oids.iter().any(|o| {
                    o.tag == 0x06
                        && matches!(
                            oid_string(o.content).as_deref(),
                            Some("1.3.6.1.5.5.7.3.1") | Some("2.5.29.37.0")
                        )
                });
                if !allowed {
                    return false;
                }
            }
            "2.5.29.15" => {
                // BIT STRING: first content byte = unused-bit count.
                let Some((bits, _)) = parse_tlv(value) else {
                    return false;
                };
                if bits.tag != 0x03 || bits.content.len() < 2 {
                    return false;
                }
                let first = bits.content[1];
                let digital_signature = first & 0x80 != 0;
                let key_encipherment = first & 0x20 != 0;
                if !digital_signature && !key_encipherment {
                    return false;
                }
            }
            _ => {}
        }
    }
    true
}

/// Real X.509 inspection: parse the chain, check every certificate's
/// validity window, verify each link really was issued by the next
/// certificate (signature, issuer name, issuer CA/key-usage via
/// `X509_check_issued`), check the leaf purpose (EKU/KU), and (when a
/// key is supplied) that the key matches the leaf. Returns a JSON
/// report; `expires_at` is the leaf's notAfter from the certificate
/// itself.
pub(crate) fn inspect_certificate(cert_pem: &str, key_pem: Option<&str>) -> Result<Value, String> {
    use pingora::tls::{pkey::PKey, x509::X509};
    let chain = X509::stack_from_pem(cert_pem.as_bytes())
        .map_err(|_| "certificate file: invalid PEM".to_string())?;
    if chain.is_empty() {
        return Err("certificate file: empty chain".into());
    }
    let now = now_unix();
    let leaf = &chain[0];
    let not_before = asn1_print_to_unix(&leaf.not_before().to_string());
    let not_after = asn1_print_to_unix(&leaf.not_after().to_string());

    let mut all_within_validity = true;
    for cert in chain.iter() {
        let nb = asn1_print_to_unix(&cert.not_before().to_string());
        let na = asn1_print_to_unix(&cert.not_after().to_string());
        match (nb, na) {
            (Some(nb), Some(na)) if now >= nb && now <= na => {}
            _ => all_within_validity = false,
        }
    }

    // Chain links: cert[i] must verify against cert[i+1]'s key AND
    // cert[i+1] must check out as cert[i]'s issuer (issuer name,
    // authority key id, issuer basic-constraints CA:TRUE and
    // keyCertSign usage when those extensions are present). The last
    // certificate is checked for self-signedness as information only
    // (a public root is normally not shipped in the file at all).
    let mut chain_signatures_ok = true;
    for i in 0..chain.len().saturating_sub(1) {
        let signature_ok = match chain[i + 1].public_key() {
            Ok(issuer_key) => matches!(chain[i].verify(&issuer_key), Ok(true)),
            Err(_) => false,
        };
        let issued_ok = chain[i + 1].issued(&chain[i]).is_ok();
        if !signature_ok || !issued_ok {
            chain_signatures_ok = false;
        }
    }
    let self_signed = match leaf.public_key() {
        Ok(own) => leaf.verify(&own).unwrap_or(false),
        Err(_) => false,
    };
    let purpose_ok = leaf
        .to_der()
        .map(|der| leaf_purpose_ok(&der))
        .unwrap_or(false);
    let client_purpose_ok = leaf
        .to_der()
        .map(|der| leaf_client_purpose_ok(&der))
        .unwrap_or(false);
    let is_ca = leaf.to_der().map(|der| leaf_is_ca(&der)).unwrap_or(false);

    let key_match = match key_pem {
        Some(kp) if !kp.is_empty() => {
            let parsed = PKey::private_key_from_pem(kp.as_bytes())
                .map_err(|_| "key file: invalid PEM private key".to_string())?;
            let leaf_der = leaf
                .public_key()
                .and_then(|p| p.public_key_to_der())
                .map_err(|_| "could not extract leaf public key".to_string())?;
            let key_der = parsed
                .public_key_to_der()
                .map_err(|_| "could not extract key public part".to_string())?;
            Some(leaf_der == key_der)
        }
        _ => None,
    };

    let sans: Vec<String> = leaf
        .subject_alt_names()
        .map(|stack| {
            stack
                .iter()
                .filter_map(|n| n.dnsname().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();

    let expires_at = not_after.map(iso_from_unix);
    let valid =
        all_within_validity && chain_signatures_ok && purpose_ok && key_match != Some(false);
    Ok(json!({
        "valid": valid,
        "expires_at": expires_at,
        "not_before": not_before.map(iso_from_unix),
        "not_after": not_after.map(iso_from_unix),
        "days_remaining": not_after.map(|na| (na - now) / 86400),
        "chain_length": chain.len(),
        "self_signed": self_signed,
        "subject_alt_names": sans,
        "checks": {
            "parsed": true,
            "within_validity_window": all_within_validity,
            "chain_signatures": chain_signatures_ok,
            "server_purpose": purpose_ok,
            "client_purpose": client_purpose_ok,
            "is_ca": is_ca,
            "key_match": key_match,
        },
    }))
}

pub fn san_covers(sans: &[String], domain: &str) -> bool {
    let domain = domain.to_ascii_lowercase();
    sans.iter().any(|san| {
        let san = san.to_ascii_lowercase();
        if san == domain {
            return true;
        }
        // Wildcard SAN covers exactly one label.
        if let Some(suffix) = san.strip_prefix("*.") {
            if let Some(label) = domain
                .strip_suffix(suffix)
                .and_then(|p| p.strip_suffix('.'))
            {
                return !label.is_empty() && !label.contains('.');
            }
        }
        false
    })
}

/// Readiness of a stored certificate for immediate attachment,
/// judged from the actual files (see module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertReadiness {
    /// Valid and outside the renewal window: attach, queue nothing.
    Ready { expires_at: Option<String> },
    /// Valid now but inside the renewal window: attach today, and
    /// queue a renewal when an ACME contact exists.
    ValidDue { expires_at: Option<String> },
    /// Missing / expired / broken / wrong purpose / SANs do not
    /// cover: never attach, never force SSL onto it.
    NotValid,
}

impl CertReadiness {
    pub fn is_valid_now(&self) -> bool {
        !matches!(self, CertReadiness::NotValid)
    }
    pub fn expires_at(&self) -> Option<&str> {
        match self {
            CertReadiness::Ready { expires_at } | CertReadiness::ValidDue { expires_at } => {
                expires_at.as_deref()
            }
            CertReadiness::NotValid => None,
        }
    }
}

/// Short-lived readiness cache for the data-plane Force-SSL gate:
/// keyed by file stamps (len+mtime of both files), domains, renewal
/// window and the current minute, so a replaced/expired certificate
/// is re-judged immediately on file change and within a minute on
/// time alone. Bounded: cleared when full.
type ReadinessCache = std::collections::HashMap<
    (
        std::path::PathBuf,
        String,
        i64,
        Option<(u64, i64, u32)>,
        Option<(u64, i64, u32)>,
        i64,
    ),
    CertReadiness,
>;
static READINESS_CACHE: std::sync::Mutex<Option<ReadinessCache>> = std::sync::Mutex::new(None);

fn file_stamp(path: &Path) -> Option<(u64, i64, u32)> {
    let meta = std::fs::metadata(path).ok()?;
    let mtime = meta
        .modified()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    Some((meta.len(), mtime.as_secs() as i64, mtime.subsec_nanos()))
}

pub fn readiness(
    data_dir: &Path,
    cert_id: i64,
    domains: &[String],
    renewal_window_secs: i64,
) -> CertReadiness {
    let crt = data_dir.join(format!("certs/{cert_id}.crt"));
    let key = data_dir.join(format!("certs/{cert_id}.key"));
    let cache_key = (
        crt.clone(),
        domains.join(","),
        renewal_window_secs,
        file_stamp(&crt),
        file_stamp(&key),
        now_unix() / 60,
    );
    if let Ok(cache) = READINESS_CACHE.lock() {
        if let Some(hit) = cache.as_ref().and_then(|c| c.get(&cache_key)) {
            return hit.clone();
        }
    }
    let result = readiness_uncached(&crt, &key, domains, renewal_window_secs);
    if let Ok(mut cache) = READINESS_CACHE.lock() {
        let cache = cache.get_or_insert_with(Default::default);
        if cache.len() >= 512 {
            cache.clear();
        }
        cache.insert(cache_key, result.clone());
    }
    result
}

fn readiness_uncached(
    crt: &Path,
    key: &Path,
    domains: &[String],
    renewal_window_secs: i64,
) -> CertReadiness {
    let (Ok(cert_pem), Ok(key_pem)) = (std::fs::read_to_string(crt), std::fs::read_to_string(key))
    else {
        return CertReadiness::NotValid;
    };
    let Ok(report) = inspect_certificate(&cert_pem, Some(&key_pem)) else {
        return CertReadiness::NotValid;
    };
    if report["valid"].as_bool() != Some(true)
        || report["checks"]["key_match"].as_bool() != Some(true)
    {
        return CertReadiness::NotValid;
    }
    let sans: Vec<String> = report["subject_alt_names"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    if !domains.iter().all(|d| san_covers(&sans, d)) {
        return CertReadiness::NotValid;
    }
    let expires_at = report["expires_at"].as_str().map(str::to_string);
    let remaining = report["not_after"]
        .as_str()
        .and_then(crate::acme::iso_to_unix)
        .map(|exp| exp - now_unix());
    match remaining {
        Some(r) if r > renewal_window_secs => CertReadiness::Ready { expires_at },
        Some(r) if r > 0 => CertReadiness::ValidDue { expires_at },
        _ => CertReadiness::NotValid,
    }
}

/// Convenience for the data plane / checklist Force-SSL gate: is the
/// attached certificate really usable for this one host name right
/// now (renewal window irrelevant — a due-but-valid cert still
/// terminates TLS correctly today)?
pub fn usable_for(data_dir: &Path, cert_id: Option<i64>, host: &str) -> bool {
    match cert_id {
        Some(id) => readiness(data_dir, id, &[host.to_string()], 0).is_valid_now(),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oid_and_extension_walk() {
        assert_eq!(
            oid_string(&[0x55, 0x1d, 0x25]).as_deref(),
            Some("2.5.29.37")
        );
        assert_eq!(
            oid_string(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]).as_deref(),
            Some("1.3.6.1.5.5.7.3.1")
        );
        assert_eq!(oid_string(&[0x2b, 0x86]), None);
    }

    #[test]
    fn fixture_leaf_purpose_and_readiness() {
        // Fixture A: self-signed CA:TRUE leaf, no EKU/KU — purpose is
        // unrestricted, SAN covers a.example.com only.
        let report =
            inspect_certificate(crate::fixtures::CERT_A, Some(crate::fixtures::KEY_A)).unwrap();
        assert_eq!(report["valid"], true, "{report}");
        assert_eq!(report["checks"]["server_purpose"], true);
        assert_eq!(report["checks"]["chain_signatures"], true);
        // Mismatched key: invalid.
        let report =
            inspect_certificate(crate::fixtures::CERT_A, Some(crate::fixtures::KEY_B)).unwrap();
        assert_eq!(report["valid"], false);
        assert_eq!(report["checks"]["key_match"], false);
        // Chain of A followed by B: B did not issue A.
        let chain = format!("{}{}", crate::fixtures::CERT_A, crate::fixtures::CERT_B);
        let report = inspect_certificate(&chain, Some(crate::fixtures::KEY_A)).unwrap();
        assert_eq!(report["checks"]["chain_signatures"], false, "{report}");
        assert_eq!(report["valid"], false);
    }

    #[test]
    fn readiness_judges_files_not_records() {
        let dir = std::env::temp_dir().join(format!("ppm-certs-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("certs")).unwrap();
        // No files at all: not valid however future the record claims.
        assert_eq!(
            readiness(&dir, 9, &["a.example.com".into()], 30 * 86400),
            CertReadiness::NotValid
        );
        std::fs::write(dir.join("certs/9.crt"), crate::fixtures::CERT_A).unwrap();
        std::fs::write(dir.join("certs/9.key"), crate::fixtures::KEY_A).unwrap();
        assert!(matches!(
            readiness(&dir, 9, &["a.example.com".into()], 30 * 86400),
            CertReadiness::Ready { .. }
        ));
        // SAN does not cover another domain.
        assert_eq!(
            readiness(&dir, 9, &["b.example.com".into()], 30 * 86400),
            CertReadiness::NotValid
        );
        assert!(usable_for(&dir, Some(9), "a.example.com"));
        assert!(!usable_for(&dir, Some(9), "b.example.com"));
        assert!(!usable_for(&dir, None, "a.example.com"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
