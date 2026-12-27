//! OCSP stapling: build a DER OCSPRequest for the leaf certificate,
//! fetch the responder's signed response in the background, cache it
//! and staple it in the TLS certificate callback. Fail-open: a
//! responder outage never breaks the handshake (no staple is served
//! until a valid response is cached).

use sha1::{Digest, Sha1};
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

fn der_len(out: &mut Vec<u8>, len: usize) {
    if len < 128 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let first = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len() - 1);
        let n = bytes.len() - first;
        out.push(0x80 | n as u8);
        out.extend_from_slice(&bytes[first..]);
    }
}
fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    der_len(&mut out, body.len());
    out.extend_from_slice(body);
    out
}
fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

/// Read one DER TLV at `pos`; returns (tag, content_start, total_len).
fn read_tlv(buf: &[u8], pos: usize) -> Option<(u8, usize, usize)> {
    let tag = *buf.get(pos)?;
    let first_len = *buf.get(pos + 1)?;
    let (len, header) = if first_len & 0x80 == 0 {
        (first_len as usize, 2)
    } else {
        let n = (first_len & 0x7f) as usize;
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | *buf.get(pos + 2 + i)? as usize;
        }
        (len, 2 + n)
    };
    if pos + header + len > buf.len() {
        return None;
    }
    Some((tag, pos + header, header + len))
}

/// Children TLV ranges (start,total_len) inside a constructed content.
fn children(buf: &[u8], start: usize, end: usize) -> Option<Vec<(usize, usize)>> {
    let mut out = Vec::new();
    let mut pos = start;
    while pos < end {
        let (_, _, total) = read_tlv(buf, pos)?;
        out.push((pos, total));
        pos += total;
    }
    (pos == end).then_some(out)
}

/// Extract (issuer_name_der, issuer_public_key_bytes, serial_der_content)
/// from leaf+issuer DER. TBSCertificate fields: [0] version?, serial,
/// signature, issuer, validity, subject, SPKI...
fn cert_parts(leaf_der: &[u8], issuer_der: &[u8]) -> Option<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let (_, cert_content, _) = read_tlv(leaf_der, 0)?;
    let cert_children = children(leaf_der, cert_content, leaf_der.len())?;
    let (tbs_start, tbs_len) = *cert_children.first()?;
    let (_, tbs_content, _) = read_tlv(leaf_der, tbs_start)?;
    let tbs = children(leaf_der, tbs_content, tbs_start + tbs_len)?;
    let mut idx = 0;
    if leaf_der[tbs[0].0] == 0xa0 {
        idx = 1;
    }
    let (serial_start, serial_len) = *tbs.get(idx)?;
    let (_, serial_content, _) = read_tlv(leaf_der, serial_start)?;
    let serial = leaf_der[serial_content..serial_start + serial_len].to_vec();
    let (issuer_start, issuer_len) = *tbs.get(idx + 2)?;
    let issuer_name = leaf_der[issuer_start..issuer_start + issuer_len].to_vec();

    let (_, icert_content, _) = read_tlv(issuer_der, 0)?;
    let icert_children = children(issuer_der, icert_content, issuer_der.len())?;
    let (itbs_start, itbs_len) = *icert_children.first()?;
    let (_, itbs_content, _) = read_tlv(issuer_der, itbs_start)?;
    let itbs = children(issuer_der, itbs_content, itbs_start + itbs_len)?;
    let mut iidx = 0;
    if issuer_der[itbs[0].0] == 0xa0 {
        iidx = 1;
    }
    let (spki_start, spki_len) = *itbs.get(iidx + 5)?;
    let (_, spki_content, _) = read_tlv(issuer_der, spki_start)?;
    let spki = children(issuer_der, spki_content, spki_start + spki_len)?;
    let (bit_start, bit_len) = *spki.get(1)?;
    let (_, bit_content, _) = read_tlv(issuer_der, bit_start)?;
    // BIT STRING content: unused-bits byte, then the public key bytes.
    let pubkey = issuer_der[bit_content + 1..bit_start + bit_len].to_vec();
    Some((issuer_name, pubkey, serial))
}

pub fn build_ocsp_request(leaf_der: &[u8], issuer_der: &[u8]) -> Option<Vec<u8>> {
    let (issuer_name, pubkey, serial) = cert_parts(leaf_der, issuer_der)?;
    let name_hash = Sha1::digest(&issuer_name);
    let key_hash = Sha1::digest(&pubkey);
    // AlgorithmIdentifier: sha1 OID 1.3.14.3.2.26 + NULL
    let alg = seq(&[tlv(0x06, &[0x2b, 0x0e, 0x03, 0x02, 0x1a]), tlv(0x05, &[])]);
    let cert_id = seq(&[
        alg,
        tlv(0x04, &name_hash),
        tlv(0x04, &key_hash),
        tlv(0x02, &serial),
    ]);
    let request = seq(&[cert_id]);
    let tbs = seq(&[seq(&[request])]);
    Some(seq(&[tbs]))
}

struct Cached {
    response: Vec<u8>,
    fetched_at: Instant,
    refreshing: bool,
}
fn cache() -> &'static Mutex<HashMap<i64, Cached>> {
    static C: OnceLock<Mutex<HashMap<i64, Cached>>> = OnceLock::new();
    C.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Staple bytes for a certificate if cached and fresh (<12h); kicks a
/// background refresh when stale/missing. `responder` is the AIA OCSP
/// URL from the leaf; `leaf_der`/`issuer_der` build the request.
pub fn staple_for(cert_id: i64, responder: &str, leaf_der: Vec<u8>, issuer_der: Vec<u8>) -> Option<Vec<u8>> {
    let (cached, need_refresh) = {
        let mut map = cache().lock().unwrap();
        match map.get_mut(&cert_id) {
            Some(entry) => {
                let fresh = entry.fetched_at.elapsed() < Duration::from_secs(12 * 3600);
                let need = !fresh && !entry.refreshing;
                if need {
                    entry.refreshing = true;
                }
                (Some(entry.response.clone()), need)
            }
            None => {
                map.insert(
                    cert_id,
                    Cached { response: Vec::new(), fetched_at: Instant::now() - Duration::from_secs(86400), refreshing: true },
                );
                (None, true)
            }
        }
    };
    if need_refresh && !responder.is_empty() {
        let responder = responder.to_string();
        std::thread::spawn(move || {
            let result = fetch(&responder, &leaf_der, &issuer_der);
            let mut map = cache().lock().unwrap();
            if let Some(entry) = map.get_mut(&cert_id) {
                entry.refreshing = false;
                if let Some(bytes) = result {
                    entry.response = bytes;
                    entry.fetched_at = Instant::now();
                }
            }
        });
    }
    cached.filter(|b| !b.is_empty())
}

fn fetch(responder: &str, leaf_der: &[u8], issuer_der: &[u8]) -> Option<Vec<u8>> {
    let request = build_ocsp_request(leaf_der, issuer_der)?;
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().ok()?;
    rt.block_on(async {
        let client = crate::outbound::direct_client(Duration::from_secs(10), true);
        let resp = client
            .post(responder)
            .header("Content-Type", "application/ocsp-request")
            .header("Accept", "application/ocsp-response")
            .body(request)
            .send()
            .await
            .ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let bytes = resp.bytes().await.ok()?;
        if bytes.len() < 16 || bytes.len() > 1_048_576 {
            return None;
        }
        // OCSPResponse ::= SEQUENCE { responseStatus ENUMERATED(0), ... }
        let (_, content, _) = read_tlv(&bytes, 0)?;
        let kids = children(&bytes, content, bytes.len())?;
        let (status_start, status_len) = *kids.first()?;
        let (_, status_content, _) = read_tlv(&bytes, status_start)?;
        if bytes.get(status_content..status_start + status_len) != Some(&[0u8][..]) {
            return None;
        }
        Some(bytes.to_vec())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn request_der_shape() {
        // Minimal synthetic certs are hard to hand-build; verify the
        // TLV helpers and that garbage input fails closed.
        assert_eq!(tlv(0x02, &[1]), vec![2, 1, 1]);
        assert!(build_ocsp_request(b"junk", b"junk").is_none());
        let long = tlv(0x04, &vec![0u8; 300]);
        assert_eq!(&long[..4], &[4, 0x82, 0x01, 0x2c]);
    }
}
