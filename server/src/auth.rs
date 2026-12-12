//! Password hashing (bcrypt) and JWT issue/verify.
//! Passwords and hashes are never logged anywhere in this crate.

use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};

pub const BCRYPT_COST: u32 = 12;
/// Token lifetime: 9 hours (3-6-9 design numbers).
pub const TOKEN_TTL_SECS: i64 = 9 * 3600;

#[derive(Debug, Serialize, Deserialize)]
pub struct Claims {
    pub sub: i64,
    pub email: String,
    pub exp: i64,
    /// Issued-at (unix seconds). Defaulted so pre-hardening tokens
    /// still parse; they are then judged by `ver` alone.
    #[serde(default)]
    pub iat: i64,
    /// Per-user session-token version. Bumped on password
    /// change/reset (see stepup::revoke_sessions); tokens carrying an
    /// older version are rejected by the auth extractor.
    #[serde(default)]
    pub ver: i64,
}

pub fn hash_password(plain: &str) -> Result<String, String> {
    bcrypt::hash(plain, BCRYPT_COST).map_err(|e| e.to_string())
}

pub fn verify_password(plain: &str, hash: &str) -> bool {
    bcrypt::verify(plain, hash).unwrap_or(false)
}

pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn issue_token(
    secret: &str,
    user_id: i64,
    email: &str,
    version: i64,
) -> Result<String, String> {
    let now = now_unix();
    let claims = Claims {
        sub: user_id,
        email: email.to_string(),
        exp: now + TOKEN_TTL_SECS,
        iat: now,
        ver: version,
    };
    // jsonwebtoken 12: key constructors are fallible (return Result).
    let key = EncodingKey::from_secret(secret.as_bytes()).map_err(|e| e.to_string())?;
    encode(&Header::default(), &claims, &key).map_err(|e| e.to_string())
}

pub fn verify_token(secret: &str, token: &str) -> Result<Claims, String> {
    let key = DecodingKey::from_secret(secret.as_bytes()).map_err(|e| e.to_string())?;
    decode::<Claims>(token, &key, &Validation::default())
        .map(|d| d.claims)
        .map_err(|e| e.to_string())
}

// ---------- 2FA login challenge ----------

/// Lifetime of the post-password 2FA challenge token: 5 minutes.
pub const CHALLENGE_TTL_SECS: i64 = 300;
pub const CHALLENGE_PURPOSE: &str = "2fa_challenge";

/// Short-lived JWT issued after a successful password check for a
/// TOTP-enabled user. It is NOT a session token: it carries no email (so
/// `verify_token` rejects it) and its purpose claim is verified on use.
#[derive(Debug, Serialize, Deserialize)]
pub struct ChallengeClaims {
    pub sub: i64,
    pub purpose: String,
    pub exp: i64,
}

pub fn issue_challenge(secret: &str, user_id: i64) -> Result<String, String> {
    let claims = ChallengeClaims {
        sub: user_id,
        purpose: CHALLENGE_PURPOSE.to_string(),
        exp: now_unix() + CHALLENGE_TTL_SECS,
    };
    let key = EncodingKey::from_secret(secret.as_bytes()).map_err(|e| e.to_string())?;
    encode(&Header::default(), &claims, &key).map_err(|e| e.to_string())
}

/// Verify a challenge token. The error string distinguishes expiry
/// ("expired") from every other failure so the API can answer
/// `challenge_expired` precisely.
pub fn verify_challenge(secret: &str, token: &str) -> Result<ChallengeClaims, String> {
    let key = DecodingKey::from_secret(secret.as_bytes()).map_err(|e| e.to_string())?;
    let data = decode::<ChallengeClaims>(token, &key, &Validation::default()).map_err(|e| {
        if e.kind() == &jsonwebtoken::errors::ErrorKind::ExpiredSignature {
            "expired".to_string()
        } else {
            e.to_string()
        }
    })?;
    if data.claims.purpose != CHALLENGE_PURPOSE {
        return Err("wrong purpose".to_string());
    }
    Ok(data.claims)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bcrypt_roundtrip() {
        let h = hash_password("correct horse 9").unwrap();
        assert!(h.starts_with("$2"));
        assert!(verify_password("correct horse 9", &h));
        assert!(!verify_password("wrong password", &h));
    }

    #[test]
    fn challenge_roundtrip_and_separation() {
        let secret = "test-secret-36-bytes-0123456789abcdef";
        let ch = issue_challenge(secret, 7).unwrap();
        let claims = verify_challenge(secret, &ch).unwrap();
        assert_eq!(claims.sub, 7);
        assert_eq!(claims.purpose, CHALLENGE_PURPOSE);
        // A challenge is not a session token and vice versa.
        assert!(verify_token(secret, &ch).is_err());
        let session = issue_token(secret, 7, "a@b.com", 0).unwrap();
        assert!(verify_challenge(secret, &session).is_err());
        assert!(verify_challenge("other-secret", &ch).is_err());
        assert!(verify_challenge(secret, "not-a-token").is_err());
    }

    #[test]
    fn jwt_roundtrip() {
        let secret = "test-secret-36-bytes-0123456789abcdef";
        let tok = issue_token(secret, 3, "a@b.com", 2).unwrap();
        let claims = verify_token(secret, &tok).unwrap();
        assert_eq!(claims.sub, 3);
        assert_eq!(claims.email, "a@b.com");
        assert_eq!(claims.ver, 2);
        assert!(claims.iat > 0);
        assert!(verify_token("other-secret", &tok).is_err());
        assert!(verify_token(secret, "not-a-token").is_err());
    }
}
