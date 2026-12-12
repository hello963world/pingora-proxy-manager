//! At-rest encryption and integrity for assistant chats and stored
//! secrets (Wave J).
//!
//! Layer 1 is transport TLS (the panel domain; nothing here changes
//! or downgrades it). This module is layers 2 and 3:
//!
//! * Layer 2: AES-256-GCM encryption at rest. Stored values have the
//!   form `enc:v1:<base64(nonce || ciphertext)>`; the field context is
//!   bound as GCM additional authenticated data, so a ciphertext moved
//!   to another field does not decrypt there.
//! * Layer 3: HMAC-SHA256 integrity tags (`hmac:v1:<base64>`) computed
//!   over the ciphertext and its row context with a separately derived
//!   key. Tampering is detected before the plaintext is trusted.
//!
//! The 32-byte master key comes from `PPM_ENCRYPTION_KEY` (base64) or
//! `<data_dir>/encryption.key` (raw 32 bytes, mode 0600, generated on
//! first boot). Encryption and MAC subkeys are derived from it with
//! HMAC-SHA256 under distinct domain-separation labels; the master key
//! itself is never used directly and never logged.
//!
//! This is deliberately not end-to-end encryption: the server must
//! read chats and provider keys to call AI providers. What it does
//! guarantee is that a copied database (or a tampered one) does not
//! expose or silently alter chats and secrets without the key file.

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::Engine;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::path::Path;

type HmacSha256 = Hmac<Sha256>;

pub const ENCRYPTED_PREFIX: &str = "enc:v1:";
pub const HMAC_PREFIX: &str = "hmac:v1:";
pub const KEY_FILE: &str = "encryption.key";
pub const KEY_ENV: &str = "PPM_ENCRYPTION_KEY";

const ENC_LABEL: &[u8] = b"pingora-proxy-manager:v1:encryption-subkey";
const MAC_LABEL: &[u8] = b"pingora-proxy-manager:v1:integrity-subkey";
const KEY_CHECK_LABEL: &[u8] = b"pingora-proxy-manager:v1:key-check";

#[derive(Clone)]
pub struct Crypto {
    enc_key: [u8; 32],
    mac_key: [u8; 32],
}

impl std::fmt::Debug for Crypto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Crypto(<redacted>)")
    }
}

fn derive(master: &[u8; 32], label: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(master).expect("HMAC accepts any key length");
    mac.update(label);
    mac.finalize().into_bytes().into()
}

fn random_bytes<const N: usize>() -> Result<[u8; N], String> {
    use std::io::Read;
    let mut buf = [0u8; N];
    let mut f = std::fs::File::open("/dev/urandom")
        .map_err(|e| format!("encryption: cannot open /dev/urandom: {e}"))?;
    f.read_exact(&mut buf)
        .map_err(|e| format!("encryption: cannot read randomness: {e}"))?;
    Ok(buf)
}

impl Crypto {
    pub fn from_master(master: [u8; 32]) -> Crypto {
        Crypto {
            enc_key: derive(&master, ENC_LABEL),
            mac_key: derive(&master, MAC_LABEL),
        }
    }

    /// Load the key from the environment or key file if either is
    /// present. `Ok(None)` means neither exists yet. A present but
    /// malformed key is always an error — never a silent fallback.
    pub fn load_existing(data_dir: &Path) -> Result<Option<Crypto>, String> {
        if let Ok(raw) = std::env::var(KEY_ENV) {
            let raw = raw.trim();
            if !raw.is_empty() {
                let decoded = base64::engine::general_purpose::STANDARD
                    .decode(raw)
                    .map_err(|_| {
                        format!("{KEY_ENV} must be base64 encoding exactly 32 bytes")
                    })?;
                let master: [u8; 32] = decoded.try_into().map_err(|_| {
                    format!("{KEY_ENV} must be base64 encoding exactly 32 bytes")
                })?;
                return Ok(Some(Crypto::from_master(master)));
            }
        }
        let path = data_dir.join(KEY_FILE);
        match std::fs::read(&path) {
            Ok(bytes) => {
                let master: [u8; 32] = bytes.try_into().map_err(|_| {
                    format!(
                        "encryption key file {} must contain exactly 32 raw bytes; \
                         refusing to start with a malformed key",
                        path.display()
                    )
                })?;
                normalize_key_permissions(&path);
                Ok(Some(Crypto::from_master(master)))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!(
                "cannot read encryption key file {}: {e}",
                path.display()
            )),
        }
    }

    /// Load the key, generating and persisting a fresh one when
    /// `allow_create` is set and none exists. Callers pass
    /// `allow_create = false` when the database already contains
    /// encrypted rows: generating a new key there would orphan them,
    /// so a missing key must be a loud error instead.
    pub fn load_or_create(data_dir: &Path, allow_create: bool) -> Result<Crypto, String> {
        if let Some(crypto) = Crypto::load_existing(data_dir)? {
            return Ok(crypto);
        }
        if !allow_create {
            return Err(format!(
                "encryption key missing: the database contains encrypted data but neither \
                 {KEY_ENV} nor {} exists; restore the original key file (or set {KEY_ENV}) \
                 and restart — refusing to generate a replacement key",
                data_dir.join(KEY_FILE).display()
            ));
        }
        std::fs::create_dir_all(data_dir)
            .map_err(|e| format!("encryption: cannot create data dir: {e}"))?;
        let master = random_bytes::<32>()?;
        let path = data_dir.join(KEY_FILE);
        write_new_key_file(&path, &master)?;
        log::info!("generated new at-rest encryption key at {}", path.display());
        Ok(Crypto::from_master(master))
    }

    pub fn is_encrypted(value: &str) -> bool {
        value.starts_with(ENCRYPTED_PREFIX)
    }

    /// Encrypt one field. `context` names the field (e.g.
    /// `ai_messages.content`) and is bound as GCM AAD.
    pub fn encrypt(&self, context: &str, plaintext: &str) -> Result<String, String> {
        let cipher = Aes256Gcm::new_from_slice(&self.enc_key)
            .map_err(|_| "encryption: invalid derived key".to_string())?;
        let nonce_bytes = random_bytes::<12>()?;
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext.as_bytes(),
                    aad: context.as_bytes(),
                },
            )
            .map_err(|_| "encryption failed".to_string())?;
        let mut packed = Vec::with_capacity(nonce_bytes.len() + ciphertext.len());
        packed.extend_from_slice(&nonce_bytes);
        packed.extend_from_slice(&ciphertext);
        Ok(format!(
            "{ENCRYPTED_PREFIX}{}",
            base64::engine::general_purpose::STANDARD.encode(packed)
        ))
    }

    /// Decrypt one field. Plaintext (unprefixed) input is an error:
    /// callers that accept legacy plaintext must say so explicitly via
    /// `decrypt_or_legacy`, so encrypted rows can never silently fall
    /// back to being treated as plaintext.
    pub fn decrypt(&self, context: &str, stored: &str) -> Result<String, String> {
        let encoded = stored.strip_prefix(ENCRYPTED_PREFIX).ok_or_else(|| {
            format!("encryption: value in {context} is not in enc:v1 format")
        })?;
        let packed = base64::engine::general_purpose::STANDARD
            .decode(encoded.trim())
            .map_err(|_| format!("encryption: value in {context} is not valid base64"))?;
        if packed.len() < 12 + 16 {
            return Err(format!("encryption: value in {context} is truncated"));
        }
        let (nonce_bytes, ciphertext) = packed.split_at(12);
        let cipher = Aes256Gcm::new_from_slice(&self.enc_key)
            .map_err(|_| "encryption: invalid derived key".to_string())?;
        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(nonce_bytes),
                Payload {
                    msg: ciphertext,
                    aad: context.as_bytes(),
                },
            )
            .map_err(|_| {
                format!(
                    "encryption: cannot decrypt {context} — wrong encryption key \
                     or the stored value was tampered with"
                )
            })?;
        String::from_utf8(plaintext)
            .map_err(|_| format!("encryption: decrypted {context} is not UTF-8"))
    }

    /// Migration/read helper for fields that may still hold legacy
    /// plaintext: encrypted values decrypt (errors propagate),
    /// unprefixed values pass through unchanged.
    pub fn decrypt_or_legacy(&self, context: &str, stored: &str) -> Result<String, String> {
        if Crypto::is_encrypted(stored) {
            self.decrypt(context, stored)
        } else {
            Ok(stored.to_string())
        }
    }

    fn mac(&self, context: &str, parts: &[&[u8]]) -> HmacSha256 {
        let mut mac =
            <HmacSha256 as Mac>::new_from_slice(&self.mac_key).expect("HMAC accepts any key length");
        // Length-prefixed framing so part boundaries can never be
        // shifted to forge a tag for different field values.
        mac.update(&(context.len() as u64).to_be_bytes());
        mac.update(context.as_bytes());
        for part in parts {
            mac.update(&(part.len() as u64).to_be_bytes());
            mac.update(part);
        }
        mac
    }

    /// Integrity tag over `parts` in `context` (encrypt-then-MAC: pass
    /// ciphertexts, not plaintexts, plus row-binding identifiers).
    pub fn hmac(&self, context: &str, parts: &[&[u8]]) -> String {
        let tag = self.mac(context, parts).finalize().into_bytes();
        format!(
            "{HMAC_PREFIX}{}",
            base64::engine::general_purpose::STANDARD.encode(tag)
        )
    }

    pub fn verify_hmac(&self, context: &str, parts: &[&[u8]], stored: Option<&str>) -> bool {
        let Some(stored) = stored else {
            return false;
        };
        let Some(encoded) = stored.strip_prefix(HMAC_PREFIX) else {
            return false;
        };
        let Ok(tag) = base64::engine::general_purpose::STANDARD.decode(encoded.trim()) else {
            return false;
        };
        self.mac(context, parts).verify_slice(&tag).is_ok()
    }

    /// A stored proof that this key is the one the database was
    /// encrypted with. Checked at boot so a wrong key fails loudly at
    /// startup instead of surfacing as scattered decrypt errors.
    pub fn key_check(&self) -> String {
        self.hmac("key-check", &[KEY_CHECK_LABEL])
    }

    pub fn verify_key_check(&self, stored: &str) -> bool {
        self.verify_hmac("key-check", &[KEY_CHECK_LABEL], Some(stored))
    }
}

fn normalize_key_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(path) {
            if meta.permissions().mode() & 0o777 != 0o600 {
                let _ = std::fs::set_permissions(
                    path,
                    std::fs::Permissions::from_mode(0o600),
                );
            }
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn write_new_key_file(path: &Path, master: &[u8; 32]) -> Result<(), String> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|e| {
        format!(
            "encryption: cannot create key file {}: {e}",
            path.display()
        )
    })?;
    file.write_all(master)
        .and_then(|_| file.sync_all())
        .map_err(|e| {
            format!(
                "encryption: cannot write key file {}: {e}",
                path.display()
            )
        })?;
    normalize_key_permissions(path);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_crypto() -> Crypto {
        Crypto::from_master([7u8; 32])
    }

    #[test]
    fn round_trip_and_context_binding() {
        let crypto = test_crypto();
        let stored = crypto
            .encrypt("ai_messages.content", "hello — سلام")
            .unwrap();
        assert!(stored.starts_with(ENCRYPTED_PREFIX));
        assert!(!stored.contains("hello"));
        assert_eq!(
            crypto.decrypt("ai_messages.content", &stored).unwrap(),
            "hello — سلام"
        );
        // A ciphertext moved to another field must not decrypt there.
        assert!(crypto.decrypt("ai_providers.api_key", &stored).is_err());
        // Legacy plaintext only passes through the explicit helper.
        assert!(crypto.decrypt("ai_messages.content", "plain").is_err());
        assert_eq!(
            crypto
                .decrypt_or_legacy("ai_messages.content", "plain")
                .unwrap(),
            "plain"
        );
        // Fresh nonce per write: same plaintext, different ciphertext.
        let again = crypto
            .encrypt("ai_messages.content", "hello — سلام")
            .unwrap();
        assert_ne!(stored, again);
    }

    #[test]
    fn tamper_and_wrong_key_are_errors() {
        let crypto = test_crypto();
        let stored = crypto.encrypt("settings.cf_api_token", "tok").unwrap();
        let mut bytes = stored.into_bytes();
        let last = bytes.len() - 2;
        bytes[last] = if bytes[last] == b'A' { b'B' } else { b'A' };
        let tampered = String::from_utf8(bytes).unwrap();
        assert!(crypto.decrypt("settings.cf_api_token", &tampered).is_err());

        let other = Crypto::from_master([9u8; 32]);
        let stored = crypto.encrypt("settings.cf_api_token", "tok").unwrap();
        let err = other.decrypt("settings.cf_api_token", &stored).unwrap_err();
        assert!(err.contains("wrong encryption key"), "{err}");
        assert!(!other.verify_key_check(&crypto.key_check()));
        assert!(crypto.verify_key_check(&crypto.key_check()));
    }

    #[test]
    fn hmac_binds_context_and_parts() {
        let crypto = test_crypto();
        let tag = crypto.hmac("ai_messages", &[b"1", b"enc:v1:abc"]);
        assert!(tag.starts_with(HMAC_PREFIX));
        assert!(crypto.verify_hmac("ai_messages", &[b"1", b"enc:v1:abc"], Some(&tag)));
        // Row swap, ciphertext swap, context swap, missing tag: all fail.
        assert!(!crypto.verify_hmac("ai_messages", &[b"2", b"enc:v1:abc"], Some(&tag)));
        assert!(!crypto.verify_hmac("ai_messages", &[b"1", b"enc:v1:abd"], Some(&tag)));
        assert!(!crypto.verify_hmac("ai_providers", &[b"1", b"enc:v1:abc"], Some(&tag)));
        assert!(!crypto.verify_hmac("ai_messages", &[b"1", b"enc:v1:abc"], None));
        assert!(!crypto.verify_hmac("ai_messages", &[b"1", b"enc:v1:abc"], Some("garbage")));
    }

    #[test]
    fn key_file_lifecycle() {
        let dir = std::env::temp_dir().join(format!(
            "ppm-crypto-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        // Missing key + creation forbidden: loud error, no file made.
        assert!(Crypto::load_or_create(&dir, false).is_err());
        assert!(!dir.join(KEY_FILE).exists());
        // Create, then reload: same key, 32 raw bytes, mode 0600.
        let created = Crypto::load_or_create(&dir, true).unwrap();
        let raw = std::fs::read(dir.join(KEY_FILE)).unwrap();
        assert_eq!(raw.len(), 32);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join(KEY_FILE))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let loaded = Crypto::load_or_create(&dir, false).unwrap();
        assert!(loaded.verify_key_check(&created.key_check()));
        // Malformed key file: error, never a regenerated replacement.
        std::fs::write(dir.join(KEY_FILE), b"short").unwrap();
        assert!(Crypto::load_existing(&dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
