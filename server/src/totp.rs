//! TOTP two-factor authentication (Google Authenticator compatible):
//! RFC 4226 HOTP + RFC 6238 TOTP with HMAC-SHA1, 30-second step, 6 digits.
//! Also owns recovery codes: 16 lowercase hex chars (64 bits) shown as
//! xxxx-xxxx-xxxx-xxxx, stored only as a salted, iterated SHA-256 hash
//! (`v2$salt$iterations$hash`) of the normalized code. Legacy codes
//! (10 hex chars, plain SHA-256 hex at rest) remain verifiable so an
//! upgrade never locks out an existing enrollment.
//! Secrets and codes are never logged anywhere in this crate.

use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256};

type HmacSha1 = Hmac<Sha1>;

pub const TOTP_STEP_SECS: i64 = 30;
pub const TOTP_DIGITS: u32 = 6;
pub const RECOVERY_CODE_COUNT: usize = 8;
pub const ISSUER: &str = "Pingora Proxy Manager";

/// Random bytes from the OS CSPRNG — the same source the store uses for
/// the JWT secret (store.rs), so no extra RNG dependency is introduced.
fn random_bytes(n: usize) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let mut buf = vec![0u8; n];
    let mut f = std::fs::File::open("/dev/urandom").map_err(|e| e.to_string())?;
    f.read_exact(&mut buf).map_err(|e| e.to_string())?;
    Ok(buf)
}

/// A fresh shared secret: 20 random bytes, base32 (no padding) — 32 chars.
pub fn generate_secret() -> Result<String, String> {
    let bytes = random_bytes(20)?;
    Ok(BASE32_NOPAD.encode(&bytes))
}

pub fn decode_secret(secret_base32: &str) -> Result<Vec<u8>, String> {
    BASE32_NOPAD
        .decode(secret_base32.trim().to_uppercase().as_bytes())
        .map_err(|_| "invalid base32 secret".to_string())
}

/// RFC 4226 HOTP: HMAC-SHA1 over the 8-byte big-endian counter, dynamic
/// truncation, result modulo 10^digits.
pub fn hotp(secret: &[u8], counter: u64, digits: u32) -> u32 {
    let mut mac = HmacSha1::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let binary = ((u32::from(digest[offset]) & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    binary % 10u32.pow(digits)
}

/// RFC 6238 TOTP for a unix timestamp.
pub fn totp(secret: &[u8], unix_time: i64, digits: u32) -> u32 {
    let counter = (unix_time / TOTP_STEP_SECS).max(0) as u64;
    hotp(secret, counter, digits)
}

fn format_code(value: u32, digits: u32) -> String {
    format!("{:0width$}", value, width = digits as usize)
}

/// Constant-time-ish string equality: XOR-folds every byte pair so the
/// comparison does not short-circuit on the first difference. Lengths are
/// compared first (both sides are fixed-length codes/hashes in practice).
fn ct_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.bytes().zip(b.bytes()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Verify a user-entered 6-digit code against a base32 secret, accepting
/// the previous, current and next 30-second steps (clock skew window).
/// Anything that is not exactly 6 ASCII digits is rejected up front.
pub fn verify(secret_base32: &str, code: &str, now: i64) -> bool {
    verify_counter(secret_base32, code, now).is_some()
}

/// Like `verify`, but returns the matched time-step counter so the
/// caller can reject replay of the same code inside its validity
/// window (audit S5): a counter at or below the last accepted one
/// for the user must never be accepted again.
pub fn verify_counter(secret_base32: &str, code: &str, now: i64) -> Option<i64> {
    let code = code.trim();
    if code.len() != TOTP_DIGITS as usize || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let secret = decode_secret(secret_base32).ok()?;
    for step in [-1i64, 0, 1] {
        let t = now + step * TOTP_STEP_SECS;
        let candidate = format_code(totp(&secret, t, TOTP_DIGITS), TOTP_DIGITS);
        if ct_eq(&candidate, code) {
            return Some(t.div_euclid(TOTP_STEP_SECS));
        }
    }
    None
}

fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// The otpauth:// URL an authenticator app consumes (label + query are
/// percent-encoded; the secret is base32 and needs no encoding).
pub fn otpauth_url(issuer: &str, account: &str, secret_base32: &str) -> String {
    format!(
        "otpauth://totp/{}:{}?secret={}&issuer={}&algorithm=SHA1&digits={}&period={}",
        percent_encode(issuer),
        percent_encode(account),
        secret_base32,
        percent_encode(issuer),
        TOTP_DIGITS,
        TOTP_STEP_SECS,
    )
}

/// Render an otpauth URL as a standalone SVG string. An explicit white
/// background rect is inserted behind the modules so the code also scans
/// when the panel is in dark mode.
pub fn qr_svg(otpauth: &str) -> Result<String, String> {
    let code = qrcode::QrCode::new(otpauth.as_bytes()).map_err(|e| e.to_string())?;
    let svg = code
        .render::<qrcode::render::svg::Color>()
        .min_dimensions(200, 200)
        .quiet_zone(true)
        .dark_color(qrcode::render::svg::Color("#000000"))
        .light_color(qrcode::render::svg::Color("#ffffff"))
        .build();
    // The renderer emits an XML declaration, then `<svg ...>` followed
    // by the module paths; slip the background rect in immediately after
    // the svg opening tag (a rect before <svg> would be invalid).
    match svg
        .find("<svg")
        .and_then(|start| svg[start..].find('>').map(|e| start + e))
    {
        Some(idx) => {
            let (head, tail) = svg.split_at(idx + 1);
            Ok(format!(
                "{head}<rect width=\"100%\" height=\"100%\" fill=\"#ffffff\"/>{tail}"
            ))
        }
        None => Ok(svg),
    }
}

// ---------- recovery codes ----------

/// Normalize a user-entered recovery code for hashing/comparison:
/// dashes and spaces removed, lowercased.
pub fn normalize_recovery_code(code: &str) -> String {
    code.chars()
        .filter(|c| *c != '-' && *c != ' ')
        .collect::<String>()
        .to_lowercase()
}

/// Iterations for the v2 recovery-code hash. With 64-bit codes the
/// salt alone defeats precomputation; iteration additionally slows
/// offline guessing against a leaked database by ~4 orders of
/// magnitude while staying well under login latency (8 stored codes
/// are checked per attempt).
pub const RECOVERY_HASH_ITERATIONS: u32 = 50_000;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

fn iterated_hash(salt: &[u8], normalized: &str, iterations: u32) -> String {
    let mut digest = {
        let mut h = Sha256::new();
        h.update(salt);
        h.update(normalized.as_bytes());
        h.finalize()
    };
    for _ in 1..iterations.max(1) {
        digest = Sha256::digest(digest);
    }
    hex(&digest)
}

/// Salted, iterated hash of a recovery code — the only form stored
/// for newly minted codes: `v2$<salt hex>$<iterations>$<hash hex>`.
/// A fresh 16-byte salt per code. Random-source failure is an error,
/// never a predictable fallback salt.
pub fn hash_recovery_code(code: &str) -> Result<String, String> {
    let salt = random_bytes(16)?;
    let normalized = normalize_recovery_code(code);
    Ok(format!(
        "v2${}${}${}",
        hex(&salt),
        RECOVERY_HASH_ITERATIONS,
        iterated_hash(&salt, &normalized, RECOVERY_HASH_ITERATIONS)
    ))
}

/// Legacy storage form (plain SHA-256 hex), kept only so codes minted
/// before the v2 format remain verifiable until regenerated.
fn legacy_hash_recovery_code(code: &str) -> String {
    let normalized = normalize_recovery_code(code);
    hex(&Sha256::digest(normalized.as_bytes()))
}

fn recovery_code_matches(stored: &str, code: &str) -> bool {
    if let Some(rest) = stored.strip_prefix("v2$") {
        let mut parts = rest.split('$');
        let (Some(salt_hex), Some(iter_s), Some(hash)) = (parts.next(), parts.next(), parts.next())
        else {
            return false;
        };
        if parts.next().is_some() {
            return false;
        }
        let (Some(salt), Ok(iterations)) = (unhex(salt_hex), iter_s.parse::<u32>()) else {
            return false;
        };
        // Bound work from a tampered stored value.
        if salt.is_empty() || salt.len() > 64 || iterations == 0 || iterations > 1_000_000 {
            return false;
        }
        let candidate = iterated_hash(&salt, &normalize_recovery_code(code), iterations);
        ct_eq(hash, &candidate)
    } else {
        ct_eq(stored, &legacy_hash_recovery_code(code))
    }
}

fn display_recovery_code(raw_hex16: &str) -> String {
    format!(
        "{}-{}-{}-{}",
        &raw_hex16[..4],
        &raw_hex16[4..8],
        &raw_hex16[8..12],
        &raw_hex16[12..]
    )
}

/// Generate `RECOVERY_CODE_COUNT` fresh plaintext recovery codes,
/// formatted xxxx-xxxx-xxxx-xxxx (16 lowercase hex chars = 64 bits
/// from the CSPRNG; the legacy 40-bit codes are no longer minted).
pub fn generate_recovery_codes() -> Result<Vec<String>, String> {
    let bytes = random_bytes(RECOVERY_CODE_COUNT * 8)?;
    let (chunks, _) = bytes.as_chunks::<8>();
    let mut out = Vec::with_capacity(RECOVERY_CODE_COUNT);
    for chunk in chunks {
        out.push(display_recovery_code(&hex(chunk)));
    }
    Ok(out)
}

/// Index of the stored hash matching `code`, if any. Every entry is
/// checked (no early exit on a match) so timing does not reveal the
/// position. The caller must remove that entry atomically — codes
/// are single-use (see Store::user_consume_recovery_code).
pub fn recovery_code_index(stored_hashes: &[String], code: &str) -> Option<usize> {
    let mut found = None;
    for (i, h) in stored_hashes.iter().enumerate() {
        if recovery_code_matches(h, code) {
            found = Some(i);
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6238 Appendix B test secret: ASCII "12345678901234567890".
    const RFC_SECRET: &[u8] = b"12345678901234567890";

    #[test]
    fn rfc6238_sha1_vectors() {
        // (unix time, 8-digit code), RFC 6238 Appendix B, SHA-1 column.
        // NOTE: the values below are the RFC's HMAC-SHA-1 column; they
        // were re-verified against two independent implementations
        // (Python hashlib and OpenSSL) — the SHA-256 column of the same
        // table (46119246, 68084774, ...) is a common transcription trap.
        let vectors: [(i64, u32); 6] = [
            (59, 94287082),
            (1111111109, 7081804), // 07081804
            (1111111111, 14050471),
            (1234567890, 89005924),
            (2000000000, 69279037),
            (20000000000, 65353130),
        ];
        for (t, expected) in vectors {
            assert_eq!(totp(RFC_SECRET, t, 8), expected, "TOTP at {t}");
        }
    }

    #[test]
    fn base32_round_trip() {
        let secret = generate_secret().unwrap();
        assert_eq!(secret.len(), 32);
        let decoded = decode_secret(&secret).unwrap();
        assert_eq!(decoded.len(), 20);
        assert_eq!(BASE32_NOPAD.encode(&decoded), secret);
        // The RFC secret encodes to a known base32 string.
        assert_eq!(
            BASE32_NOPAD.encode(RFC_SECRET),
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        );
        assert_eq!(
            decode_secret("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap(),
            RFC_SECRET
        );
        assert!(decode_secret("not*base32").is_err());
    }

    #[test]
    fn verify_window_and_format() {
        let secret_b32 = BASE32_NOPAD.encode(RFC_SECRET);
        let now = 1234567890i64;
        let code_now = format_code(totp(RFC_SECRET, now, 6), 6);
        let code_prev = format_code(totp(RFC_SECRET, now - TOTP_STEP_SECS, 6), 6);
        let code_next = format_code(totp(RFC_SECRET, now + TOTP_STEP_SECS, 6), 6);
        let code_far = format_code(totp(RFC_SECRET, now + 3 * TOTP_STEP_SECS, 6), 6);
        assert!(verify(&secret_b32, &code_now, now));
        assert!(
            verify(&secret_b32, &code_prev, now),
            "previous step accepted"
        );
        assert!(verify(&secret_b32, &code_next, now), "next step accepted");
        assert!(
            !verify(&secret_b32, &code_far, now),
            "outside window rejected"
        );
        // Format gate: exactly 6 digits.
        assert!(!verify(&secret_b32, "12345", now));
        assert!(!verify(&secret_b32, "1234567", now));
        assert!(!verify(&secret_b32, "abcdef", now));
        assert!(!verify(&secret_b32, "", now));
        assert!(!verify("garbage-secret", &code_now, now));
    }

    #[test]
    fn otpauth_url_shape() {
        let url = otpauth_url(ISSUER, "a@b.com", "GEZDGNBVGY3TQOJQ");
        assert!(url.starts_with("otpauth://totp/Pingora%20Proxy%20Manager:a%40b.com?"));
        assert!(url.contains("secret=GEZDGNBVGY3TQOJQ"));
        assert!(url.contains("issuer=Pingora%20Proxy%20Manager"));
        assert!(url.contains("digits=6"));
        assert!(url.contains("period=30"));
    }

    #[test]
    fn qr_svg_renders_with_background() {
        let url = otpauth_url(ISSUER, "a@b.com", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        let svg = qr_svg(&url).unwrap();
        assert!(svg.contains("<svg"));
        assert!(svg.contains("<rect width=\"100%\" height=\"100%\" fill=\"#ffffff\"/>"));
        assert!(svg.contains("<path"));
    }

    #[test]
    fn recovery_codes_shape_hash_and_single_match() {
        let codes = generate_recovery_codes().unwrap();
        assert_eq!(codes.len(), RECOVERY_CODE_COUNT);
        for c in &codes {
            assert_eq!(c.len(), 19, "xxxx-xxxx-xxxx-xxxx is 19 chars: {c}");
            assert_eq!(c.matches('-').count(), 3);
            assert!(c
                .chars()
                .all(|ch| ch == '-' || ch.is_ascii_hexdigit() && !ch.is_ascii_uppercase()));
        }
        let hashes: Vec<String> = codes
            .iter()
            .map(|c| hash_recovery_code(c).unwrap())
            .collect();
        // v2 storage: salted (same code hashes differently twice),
        // iterated, and never the plaintext or a plain SHA-256.
        assert!(hashes.iter().all(|h| h.starts_with("v2$")));
        assert_ne!(
            hash_recovery_code(&codes[0]).unwrap(),
            hash_recovery_code(&codes[0]).unwrap()
        );
        assert!(!hashes.contains(&codes[0]));
        assert!(!hashes.contains(&legacy_hash_recovery_code(&codes[0])));
        // Entry is case/dash-insensitive on input.
        let typed = codes[3].to_uppercase();
        assert_eq!(recovery_code_index(&hashes, &typed), Some(3));
        assert_eq!(recovery_code_index(&hashes, "0000-0000-0000-0000"), None);
        // Legacy 10-hex codes with plain SHA-256 storage still verify.
        let legacy = vec![legacy_hash_recovery_code("abcde-12345")];
        assert_eq!(recovery_code_index(&legacy, "ABCDE12345"), Some(0));
        assert_eq!(recovery_code_index(&legacy, "abcde-12346"), None);
        // Tampered v2 values never match and cannot force huge work.
        for bad in [
            "v2$zz$50000$abcd",
            "v2$00$999999999$abcd",
            "v2$00$0$abcd",
            "v2$onlyonepart",
        ] {
            assert_eq!(recovery_code_index(&[bad.to_string()], &codes[0]), None);
        }
    }
}
