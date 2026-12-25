//! AES-256-GCM Application-Level Encryption at Rest (ISM-0459 / ISM-1080).
//!
//! Protects sensitive SQLite columns (`user_mfa.secret_b32`, `siem_sinks.config_json`,
//! `sso_providers.data`) and sharded filestore blobs using hardware-accelerated `aws-lc-rs`
//! AES-256-GCM with random 96-bit nonces and domain-separated AAD binding each ciphertext to
//! its exact database row or SHA-256 content-address.

use std::path::Path;
use std::sync::Arc;

use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use rand::Rng;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::datastore::{master_key_used_in, RESTORE_MASTER_KEY};
use crate::error::{StoreError, StoreResult};

/// Whether this binary was compiled with the AWS-LC FIPS 140-3 cryptographic module (`--features fips`).
pub const fn is_fips_mode() -> bool {
    cfg!(feature = "fips")
}

/// Report the active external/local custody source for the AES-256-GCM at-rest master key
/// without ever revealing key material.
pub fn master_key_custody_source() -> &'static str {
    if std::env::var("GANTRY_MASTER_KEY")
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false)
    {
        "env"
    } else if std::env::var("GANTRY_MASTER_KEY_FILE")
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false)
    {
        "external_file"
    } else {
        "data_dir"
    }
}

const STRING_ENVELOPE_PREFIX: &str = "enc:v1:";
const BLOB_MAGIC: &[u8; 5] = b"GNTE1";
const BLOB_KEY_ID_LEN: usize = 8;
const NONCE_LEN: usize = 12;
const BLOB_HEADER_LEN: usize = BLOB_MAGIC.len() + BLOB_KEY_ID_LEN + NONCE_LEN;
const AES_GCM_TAG_LEN: usize = 16;

/// AES-256-GCM envelope cipher for encrypting secrets and filestore blobs at rest.
#[derive(Clone)]
pub struct AtRestCipher {
    key_bytes: Arc<Zeroizing<[u8; 32]>>,
    key_id: String,
    key_id_raw: [u8; BLOB_KEY_ID_LEN],
}

impl std::fmt::Debug for AtRestCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AtRestCipher")
            .field("key_id", &self.key_id)
            .finish()
    }
}

impl AtRestCipher {
    /// Construct an `AtRestCipher` from a 32-byte AES-256 key.
    pub fn from_raw_bytes(key: [u8; 32]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(b"gantry-at-rest-v1:");
        hasher.update(key);
        let digest = hasher.finalize();
        let mut key_id_raw = [0u8; BLOB_KEY_ID_LEN];
        key_id_raw.copy_from_slice(&digest[..BLOB_KEY_ID_LEN]);
        let key_id = hex::encode(key_id_raw);
        Self {
            key_bytes: Arc::new(Zeroizing::new(key)),
            key_id,
            key_id_raw,
        }
    }

    /// Generate a fresh random 256-bit master key from the OS CSPRNG.
    pub fn generate() -> Self {
        let mut key = [0u8; 32];
        UnwrapErr(SysRng).fill_bytes(&mut key);
        Self::from_raw_bytes(key)
    }

    /// Parse a 32-byte key from either 64-character hex or standard Base64.
    pub fn parse_key_material(raw: &str) -> StoreResult<Self> {
        let trimmed = raw.trim();
        if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            let decoded = hex::decode(trimmed)
                .map_err(|e| StoreError::Crypto(format!("invalid hex master key: {e}")))?;
            if decoded.len() == 32 {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&decoded);
                return Ok(Self::from_raw_bytes(arr));
            }
        }
        let decoded = STANDARD.decode(trimmed).map_err(|_| {
            StoreError::Crypto(
                "master key must be 64 hex chars or 32-byte standard base64".to_string(),
            )
        })?;
        if decoded.len() != 32 {
            return Err(StoreError::Crypto(format!(
                "master key must decode to exactly 32 bytes (got {})",
                decoded.len()
            )));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&decoded);
        Ok(Self::from_raw_bytes(arr))
    }

    /// Resolve an `AtRestCipher` from `GANTRY_MASTER_KEY`, `GANTRY_MASTER_KEY_FILE`, or
    /// `{data_dir}/gantry.master.key` (creating a `0600` key file automatically when
    /// `auto_create_if_enabled` is `true` or `GANTRY_ENCRYPT_AT_REST=true`).
    pub fn from_env_or_file(
        data_dir: &Path,
        auto_create_if_enabled: bool,
    ) -> StoreResult<Option<Self>> {
        Self::from_env_or_file_with(data_dir, auto_create_if_enabled, false)
    }

    /// Like `from_env_or_file`, and with `accept_new_key` also creates a key if the data in
    /// `data_dir` is encrypted with one that is missing.
    pub fn from_env_or_file_with(
        data_dir: &Path,
        auto_create_if_enabled: bool,
        accept_new_key: bool,
    ) -> StoreResult<Option<Self>> {
        if let Ok(raw) = std::env::var("GANTRY_MASTER_KEY") {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Ok(Some(Self::parse_key_material(trimmed)?));
            }
        }

        if let Ok(path_str) = std::env::var("GANTRY_MASTER_KEY_FILE") {
            let trimmed = path_str.trim();
            if !trimmed.is_empty() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let mode = std::fs::metadata(trimmed)?.permissions().mode() & 0o777;
                    if mode & 0o077 != 0 {
                        return Err(StoreError::Crypto(format!(
                            "Refusing to load GANTRY_MASTER_KEY_FILE '{trimmed}' with overly permissive mode {:04o} (expected 0600 or 0400)",
                            mode
                        )));
                    }
                }
                let content = std::fs::read_to_string(trimmed)?;
                return Ok(Some(Self::parse_key_material(&content)?));
            }
        }

        let default_key_path = data_dir.join("gantry.master.key");
        if default_key_path.try_exists()? {
            let content = std::fs::read_to_string(&default_key_path)?;
            return Ok(Some(Self::parse_key_material(&content)?));
        }

        let env_enabled = std::env::var("GANTRY_ENCRYPT_AT_REST")
            .ok()
            .map(|v| {
                matches!(
                    v.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes" | "on"
                )
            })
            .unwrap_or(false);

        if auto_create_if_enabled || env_enabled {
            if !accept_new_key {
                if let Some(used) = master_key_used_in(&data_dir.join("gantry.db"))? {
                    return Err(StoreError::Crypto(format!(
                        "this data is encrypted with master key '{used}', which is missing: there is no {}. {RESTORE_MASTER_KEY}",
                        default_key_path.display()
                    )));
                }
            }
            std::fs::create_dir_all(data_dir)?;
            let mut key = Zeroizing::new([0u8; 32]);
            UnwrapErr(SysRng).fill_bytes(&mut *key);
            let encoded = Zeroizing::new(hex::encode(key.as_slice()));
            let tmp_path = data_dir.join(format!(
                ".gantry.master.key.{}.tmp",
                uuid::Uuid::new_v4().simple()
            ));
            {
                use std::io::Write;
                let mut opts = std::fs::OpenOptions::new();
                opts.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600);
                }
                let mut f = opts.open(&tmp_path)?;
                f.write_all(encoded.as_bytes())?;
                f.write_all(b"\n")?;
                f.sync_all()?;
            }
            // Unlike a rename, a link does not replace a key that another process has just made.
            let linked = std::fs::hard_link(&tmp_path, &default_key_path);
            let _ = std::fs::remove_file(&tmp_path);
            match linked {
                Ok(()) => return Ok(Some(Self::from_raw_bytes(*key))),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    let content = std::fs::read_to_string(&default_key_path)?;
                    return Ok(Some(Self::parse_key_material(&content)?));
                }
                Err(e) => return Err(StoreError::Io(e)),
            }
        }

        Ok(None)
    }

    /// Deterministic non-secret 16-hex-character key fingerprint for audit & rotation tracking.
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Overhead in bytes added to encrypted filestore blobs (header + GCM authentication tag).
    pub const fn blob_envelope_overhead() -> usize {
        BLOB_HEADER_LEN + AES_GCM_TAG_LEN
    }

    fn less_safe_key(&self) -> StoreResult<LessSafeKey> {
        let unbound = UnboundKey::new(&AES_256_GCM, &self.key_bytes[..])
            .map_err(|_| StoreError::Crypto("failed initializing AES-256-GCM key".to_string()))?;
        Ok(LessSafeKey::new(unbound))
    }

    /// Encrypt a UTF-8 secret string into `enc:v1:<key_id>:<nonce_b64>:<ct_b64>`, binding
    /// authentication to `context_aad` (e.g. `"user_mfa:alice"`).
    pub fn encrypt_string(&self, context_aad: &str, plaintext: &str) -> StoreResult<String> {
        let key = self.less_safe_key()?;
        let mut nonce_bytes = [0u8; NONCE_LEN];
        UnwrapErr(SysRng).fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let mut in_out = plaintext.as_bytes().to_vec();
        key.seal_in_place_append_tag(nonce, Aad::from(context_aad.as_bytes()), &mut in_out)
            .map_err(|_| StoreError::Crypto("AES-256-GCM string encryption failed".to_string()))?;
        Ok(format!(
            "{STRING_ENVELOPE_PREFIX}{}:{}:{}",
            self.key_id,
            STANDARD.encode(nonce_bytes),
            STANDARD.encode(in_out)
        ))
    }

    /// Decrypt an `enc:v1:...` string envelope, or return legacy plaintext unchanged when not
    /// prefixed with `enc:v1:`. Fails closed on tamper, wrong key, or swapped AAD context.
    pub fn decrypt_string(&self, context_aad: &str, stored: &str) -> StoreResult<String> {
        let Some(rest) = stored.strip_prefix(STRING_ENVELOPE_PREFIX) else {
            return Ok(stored.to_string());
        };
        let mut parts = rest.splitn(3, ':');
        let stored_key_id = parts.next().unwrap_or("");
        let nonce_b64 = parts.next().unwrap_or("");
        let ct_b64 = parts.next().unwrap_or("");
        if stored_key_id != self.key_id {
            return Err(StoreError::Crypto(format!(
                "at-rest key_id mismatch (stored '{stored_key_id}', active '{}')",
                self.key_id
            )));
        }
        let nonce_vec = STANDARD
            .decode(nonce_b64)
            .map_err(|e| StoreError::Crypto(format!("invalid encrypted nonce base64: {e}")))?;
        let nonce_arr: [u8; NONCE_LEN] = nonce_vec
            .try_into()
            .map_err(|_| StoreError::Crypto("invalid AES-GCM nonce length".to_string()))?;
        let mut ct = STANDARD
            .decode(ct_b64)
            .map_err(|e| StoreError::Crypto(format!("invalid ciphertext base64: {e}")))?;
        let key = self.less_safe_key()?;
        let nonce = Nonce::assume_unique_for_key(nonce_arr);
        let plain = key
            .open_in_place(nonce, Aad::from(context_aad.as_bytes()), &mut ct)
            .map_err(|_| {
                StoreError::Crypto(
                    "AES-256-GCM string decryption failed (tampered or wrong AAD/key)".to_string(),
                )
            })?;
        String::from_utf8(plain.to_vec())
            .map_err(|e| StoreError::Crypto(format!("decrypted secret is not valid UTF-8: {e}")))
    }

    /// Encrypt a binary filestore blob into a `GNTE1` AES-256-GCM envelope bound to `sha256`.
    pub fn encrypt_blob(&self, sha256: &str, plaintext: &[u8]) -> StoreResult<Vec<u8>> {
        let key = self.less_safe_key()?;
        let mut nonce_bytes = [0u8; NONCE_LEN];
        UnwrapErr(SysRng).fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let aad_str = format!("blob:{}", sha256.trim().to_ascii_lowercase());
        let mut ct = plaintext.to_vec();
        key.seal_in_place_append_tag(nonce, Aad::from(aad_str.as_bytes()), &mut ct)
            .map_err(|_| StoreError::Crypto("AES-256-GCM blob encryption failed".to_string()))?;

        let mut out = Vec::with_capacity(BLOB_HEADER_LEN + ct.len());
        out.extend_from_slice(BLOB_MAGIC);
        out.extend_from_slice(&self.key_id_raw);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Decrypt a `GNTE1` encrypted filestore blob, or return legacy unencrypted bytes unchanged.
    /// Fails closed on tamper, wrong key, or blob substitution under a different SHA-256 key.
    pub fn decrypt_blob(&self, sha256: &str, stored: &[u8]) -> StoreResult<Vec<u8>> {
        if !stored.starts_with(BLOB_MAGIC) {
            return Ok(stored.to_vec());
        }
        if stored.len() < BLOB_HEADER_LEN + AES_GCM_TAG_LEN {
            return Err(StoreError::Crypto(
                "truncated GNTE1 encrypted blob envelope".to_string(),
            ));
        }
        let stored_key_id = &stored[BLOB_MAGIC.len()..BLOB_MAGIC.len() + BLOB_KEY_ID_LEN];
        if stored_key_id != self.key_id_raw {
            return Err(StoreError::Crypto(format!(
                "blob encryption key_id mismatch (stored '{}', active '{}')",
                hex::encode(stored_key_id),
                self.key_id
            )));
        }
        let nonce_start = BLOB_MAGIC.len() + BLOB_KEY_ID_LEN;
        let nonce_arr: [u8; NONCE_LEN] = stored[nonce_start..BLOB_HEADER_LEN]
            .try_into()
            .map_err(|_| StoreError::Crypto("invalid blob nonce slice".to_string()))?;
        let mut ct = stored[BLOB_HEADER_LEN..].to_vec();
        let key = self.less_safe_key()?;
        let nonce = Nonce::assume_unique_for_key(nonce_arr);
        let aad_str = format!("blob:{}", sha256.trim().to_ascii_lowercase());
        let plain = key
            .open_in_place(nonce, Aad::from(aad_str.as_bytes()), &mut ct)
            .map_err(|_| {
                StoreError::Crypto(
                    "AES-256-GCM blob decryption failed (tampered or wrong SHA-256 AAD)"
                        .to_string(),
                )
            })?;
        Ok(plain.to_vec())
    }
}

/// Returns `true` if `stored` is an `enc:v1:...` encrypted string envelope.
pub fn is_encrypted_string(stored: &str) -> bool {
    stored.starts_with(STRING_ENVELOPE_PREFIX)
}

/// The fingerprint of the master key that an `enc:v1:...` envelope was made with.
pub(crate) fn encrypted_string_key_id(stored: &str) -> Option<&str> {
    let (key_id, _) = stored
        .strip_prefix(STRING_ENVELOPE_PREFIX)?
        .split_once(':')?;
    Some(key_id)
}

/// The fingerprint of the master key that a `GNTE1` envelope was made with. The start of it is
/// enough.
pub fn blob_key_id(stored: &[u8]) -> Option<String> {
    let id = stored.strip_prefix(BLOB_MAGIC)?.get(..BLOB_KEY_ID_LEN)?;
    Some(hex::encode(id))
}

/// Returns `true` if `stored` begins with the `GNTE1` encrypted blob magic.
pub fn is_encrypted_blob(stored: &[u8]) -> bool {
    stored.starts_with(BLOB_MAGIC)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes_256_gcm_string_and_blob_roundtrip_and_aad_tamper_rejection() {
        let cipher = AtRestCipher::generate();
        let wrong = AtRestCipher::generate();

        let enc = cipher
            .encrypt_string("user_mfa:alice", "JBSWY3DPEHPK3PXP")
            .unwrap();
        assert!(is_encrypted_string(&enc));
        assert!(!enc.contains("JBSWY3DPEHPK3PXP"));
        assert_eq!(
            cipher.decrypt_string("user_mfa:alice", &enc).unwrap(),
            "JBSWY3DPEHPK3PXP"
        );
        // Swapped row AAD must fail closed
        assert!(cipher.decrypt_string("user_mfa:bob", &enc).is_err());
        // Wrong key must fail closed
        assert!(wrong.decrypt_string("user_mfa:alice", &enc).is_err());
        // Legacy plaintext passes through transparently
        assert_eq!(
            cipher
                .decrypt_string("user_mfa:alice", "LEGACY_PLAIN")
                .unwrap(),
            "LEGACY_PLAIN"
        );

        let sha = "a".repeat(64);
        let blob_plain = b"classified payload bytes for quarantine";
        let blob_enc = cipher.encrypt_blob(&sha, blob_plain).unwrap();
        assert!(is_encrypted_blob(&blob_enc));
        assert!(!blob_enc
            .windows(b"classified".len())
            .any(|w| w == b"classified"));
        assert_eq!(cipher.decrypt_blob(&sha, &blob_enc).unwrap(), blob_plain);
        // Substituted SHA-256 key AAD must fail closed
        assert!(cipher.decrypt_blob(&"b".repeat(64), &blob_enc).is_err());
        // Bitflip tamper must fail closed
        let mut tampered = blob_enc.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(cipher.decrypt_blob(&sha, &tampered).is_err());
    }
}
