//! Pure-Rust Ed25519 agency signing and verification for Gantry:
//! - Optional digital signatures on tamper-evident audit log exports.
//! - Signed release receipts and cross-domain transfer bundles (ISM-0664, ISM-0675).
//! - Signed one-way data-diode manifests with sequence verification.

use std::path::Path;

use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use ed25519_dalek::pkcs8::spki::der::pem::LineEnding;
use ed25519_dalek::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Managed Ed25519 agency signing keypair.
#[derive(Clone)]
pub struct AgencySigningKey {
    signing: SigningKey,
    key_id: String,
    public_pem: String,
}

// TRUSTED: intentionally redacts private signing key material from Debug formatting; never called by verified directional/SSRF predicates.
impl std::fmt::Debug for AgencySigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgencySigningKey")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

impl AgencySigningKey {
    /// Generate a fresh cryptographically random Ed25519 keypair.
    pub fn generate() -> Result<Self> {
        // ed25519-dalek 3 uses rand_core 0.10; seed from the workspace OS CSPRNG directly.
        let mut seed = zeroize::Zeroizing::new([0u8; ed25519_dalek::SECRET_KEY_LENGTH]);
        UnwrapErr(SysRng).fill_bytes(seed.as_mut());
        Self::from_signing_key(SigningKey::from_bytes(&seed))
    }

    fn from_signing_key(signing: SigningKey) -> Result<Self> {
        let verifying = signing.verifying_key();
        let public_pem = verifying
            .to_public_key_pem(LineEnding::LF)
            .map_err(|e| anyhow!("Failed encoding Ed25519 public key PEM: {e}"))?;
        let key_id = compute_key_id(verifying.as_bytes());
        Ok(Self {
            signing,
            key_id,
            public_pem,
        })
    }

    /// Parse an Ed25519 private key from PKCS#8 PEM.
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self> {
        let signing = SigningKey::from_pkcs8_pem(pem.trim())
            .map_err(|e| anyhow!("Invalid Ed25519 PKCS#8 PEM key: {e}"))?;
        Self::from_signing_key(signing)
    }

    /// Encode this signing key as PKCS#8 PEM.
    pub fn to_pkcs8_pem(&self) -> Result<String> {
        let zeroizing = self
            .signing
            .to_pkcs8_pem(LineEnding::LF)
            .map_err(|e| anyhow!("Failed encoding Ed25519 private key PEM: {e}"))?;
        Ok(zeroizing.to_string())
    }

    /// Load agency signing key from `GANTRY_SIGNING_KEY_PEM`, `GANTRY_SIGNING_KEY_FILE`,
    /// or `{data_dir}/agency_signing_key.pem` (auto-generating with `0600` permissions if absent).
    pub fn load_or_create(data_dir: &Path) -> Result<Self> {
        if let Ok(raw_pem) = std::env::var("GANTRY_SIGNING_KEY_PEM") {
            let trimmed = raw_pem.trim();
            if !trimmed.is_empty() {
                return Self::from_pkcs8_pem(trimmed);
            }
        }
        if let Ok(key_path) = std::env::var("GANTRY_SIGNING_KEY_FILE") {
            let trimmed = key_path.trim();
            if !trimmed.is_empty() {
                let pem = std::fs::read_to_string(trimmed).with_context(|| {
                    format!("Failed reading GANTRY_SIGNING_KEY_FILE '{trimmed}'")
                })?;
                return Self::from_pkcs8_pem(&pem);
            }
        }

        let default_path = data_dir.join("agency_signing_key.pem");
        if default_path.exists() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&default_path)?.permissions().mode() & 0o777;
                if mode & 0o077 != 0 {
                    bail!(
                        "Refusing to load agency signing key '{}' with overly permissive mode {:04o} (expected 0600)",
                        default_path.display(),
                        mode
                    );
                }
            }
            let pem = std::fs::read_to_string(&default_path).with_context(|| {
                format!(
                    "Failed reading agency signing key at '{}'",
                    default_path.display()
                )
            })?;
            return Self::from_pkcs8_pem(&pem);
        }

        let key = Self::generate()?;
        if let Some(parent) = default_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let pem = key.to_pkcs8_pem()?;
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&default_path)
                .with_context(|| {
                    format!(
                        "Failed atomically creating agency signing key at '{}'",
                        default_path.display()
                    )
                })?;
            file.write_all(pem.as_bytes())?;
            file.sync_all()?;
        }
        #[cfg(not(unix))]
        {
            std::fs::write(&default_path, pem.as_bytes()).with_context(|| {
                format!(
                    "Failed writing agency signing key to '{}'",
                    default_path.display()
                )
            })?;
        }
        Ok(key)
    }

    /// Stable 16-hex-char fingerprint of the public key.
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// SPKI PEM representation of the verifying public key.
    pub fn public_key_pem(&self) -> &str {
        &self.public_pem
    }

    /// Sign arbitrary bytes and return a standard base64-encoded Ed25519 signature.
    pub fn sign_bytes(&self, payload: &[u8]) -> String {
        let sig = self.signing.sign(payload);
        STANDARD.encode(sig.to_bytes())
    }
}

/// Compute a stable 16-character SHA-256 hex key identifier from raw public key bytes.
pub fn compute_key_id(public_key_bytes: &[u8]) -> String {
    let digest = Sha256::digest(public_key_bytes);
    hex::encode(&digest[..8])
}

/// Verify a base64-encoded Ed25519 signature against `payload` using an SPKI PEM public key.
pub fn verify_bytes(public_key_pem: &str, payload: &[u8], signature_b64: &str) -> Result<()> {
    let verifying = VerifyingKey::from_public_key_pem(public_key_pem.trim())
        .map_err(|e| anyhow!("Invalid Ed25519 public key PEM: {e}"))?;
    let sig_raw = STANDARD
        .decode(signature_b64.trim())
        .map_err(|e| anyhow!("Invalid base64 Ed25519 signature: {e}"))?;
    let sig_arr: [u8; 64] = sig_raw
        .try_into()
        .map_err(|_| anyhow!("Ed25519 signature must be exactly 64 bytes"))?;
    let sig = Signature::from_bytes(&sig_arr);
    verifying
        .verify_strict(payload, &sig)
        .map_err(|_| anyhow!("Ed25519 strict signature verification failed"))
}

/// Signed transfer release receipt manifest (ISM-0664, ISM-0675).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseReceiptManifest {
    pub schema_version: String,
    pub transfer_id: String,
    #[serde(default)]
    pub sequence_number: Option<u64>,
    /// Diode channel the bundle was sealed for, so it cannot be replayed on another one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_id: Option<String>,
    pub filename: String,
    pub input_sha256: String,
    pub output_sha256: String,
    pub output_size_bytes: u64,
    pub source_domain: String,
    pub target_domain: String,
    pub source_classification: String,
    pub target_classification: String,
    pub policy_name: String,
    pub profile_name: String,
    pub submitter: String,
    pub approvers: Vec<String>,
    pub verdicts: serde_json::Value,
    #[serde(default)]
    pub cdr_applied: bool,
    #[serde(default)]
    pub urgent_override: bool,
    pub issued_at: DateTime<Utc>,
    #[serde(default)]
    pub detached_file_signature_b64: Option<String>,
}

/// Envelope wrapping a canonical JSON `ReleaseReceiptManifest` with its Ed25519 signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedReleaseReceipt {
    pub algorithm: String,
    pub key_id: String,
    pub public_key_pem: String,
    pub canonical_manifest_json: String,
    pub signature_b64: String,
    pub manifest: ReleaseReceiptManifest,
}

/// Sign a `ReleaseReceiptManifest` (and optionally create a detached signature over `released_file_bytes`).
pub fn sign_release_receipt(
    key: &AgencySigningKey,
    mut manifest: ReleaseReceiptManifest,
    released_file_bytes: Option<&[u8]>,
) -> Result<SignedReleaseReceipt> {
    if let Some(file_bytes) = released_file_bytes {
        let actual_sha = hex::encode(Sha256::digest(file_bytes));
        if !actual_sha.eq_ignore_ascii_case(&manifest.output_sha256) {
            bail!(
                "Cannot sign receipt: released file SHA-256 ({actual_sha}) does not match manifest output_sha256 ({})",
                manifest.output_sha256
            );
        }
        manifest.detached_file_signature_b64 = Some(key.sign_bytes(file_bytes));
    }
    let canonical_manifest_json = serde_json::to_string(&manifest)
        .map_err(|e| anyhow!("Failed serializing release manifest: {e}"))?;
    let signature_b64 = key.sign_bytes(canonical_manifest_json.as_bytes());
    Ok(SignedReleaseReceipt {
        algorithm: "Ed25519".to_string(),
        key_id: key.key_id().to_string(),
        public_key_pem: key.public_key_pem().to_string(),
        canonical_manifest_json,
        signature_b64,
        manifest,
    })
}

/// Verify a `SignedReleaseReceipt` strictly against an explicitly trusted agency public key PEM
/// (NEVER trusting an unauthenticated key embedded in the receipt itself), checking `key_id`,
/// Ed25519 `verify_strict`, canonical manifest equality, and optional released file SHA-256 +
/// detached signature.
pub fn verify_signed_release_receipt(
    receipt: &SignedReleaseReceipt,
    trusted_public_key_pem: &str,
    released_file_bytes: Option<&[u8]>,
) -> Result<ReleaseReceiptManifest> {
    if receipt.algorithm != "Ed25519" {
        bail!(
            "Unsupported receipt signature algorithm '{}'",
            receipt.algorithm
        );
    }
    let verifying = VerifyingKey::from_public_key_pem(trusted_public_key_pem.trim())
        .map_err(|e| anyhow!("Invalid trusted Ed25519 public key PEM: {e}"))?;
    let expected_key_id = compute_key_id(verifying.as_bytes());
    if !receipt.key_id.eq_ignore_ascii_case(&expected_key_id) {
        bail!(
            "Receipt key_id '{}' does not match trusted agency key '{}'",
            receipt.key_id,
            expected_key_id
        );
    }
    verify_bytes(
        trusted_public_key_pem,
        receipt.canonical_manifest_json.as_bytes(),
        &receipt.signature_b64,
    )?;

    let parsed: ReleaseReceiptManifest = serde_json::from_str(&receipt.canonical_manifest_json)
        .map_err(|e| anyhow!("Signed canonical manifest JSON is invalid: {e}"))?;

    if parsed != receipt.manifest {
        bail!("Receipt manifest object does not match signed canonical_manifest_json");
    }

    if let Some(file_bytes) = released_file_bytes {
        let actual_sha = hex::encode(Sha256::digest(file_bytes));
        if !actual_sha.eq_ignore_ascii_case(&parsed.output_sha256) {
            bail!(
                "Released file SHA-256 mismatch: expected {}, got {actual_sha}",
                parsed.output_sha256
            );
        }
        if let Some(ref detached_sig) = parsed.detached_file_signature_b64 {
            verify_bytes(trusted_public_key_pem, file_bytes, detached_sig)
                .context("Detached released-file Ed25519 signature verification failed")?;
        }
    }

    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_sign_and_verify_release_receipt_and_tamper_detection() {
        let key = AgencySigningKey::generate().unwrap();
        let file_bytes = b"%PDF-1.4\nclean released document\n%%EOF\n";
        let out_sha = hex::encode(Sha256::digest(file_bytes));

        let manifest = ReleaseReceiptManifest {
            schema_version: "1.0".to_string(),
            transfer_id: "tx-001".to_string(),
            sequence_number: Some(42),
            channel_id: None,
            filename: "brief.pdf".to_string(),
            input_sha256: "a".repeat(64),
            output_sha256: out_sha,
            output_size_bytes: file_bytes.len() as u64,
            source_domain: "OFFICIAL".to_string(),
            target_domain: "PROTECTED".to_string(),
            source_classification: "OFFICIAL".to_string(),
            target_classification: "PROTECTED".to_string(),
            policy_name: "one-way-low-to-high".to_string(),
            profile_name: "zero-trust".to_string(),
            submitter: "alice".to_string(),
            approvers: vec!["bob".to_string()],
            verdicts: serde_json::json!({ "cdr": "sanitised", "dlp": "clean" }),
            cdr_applied: true,
            urgent_override: false,
            issued_at: Utc::now(),
            detached_file_signature_b64: None,
        };

        let receipt = sign_release_receipt(&key, manifest, Some(file_bytes)).unwrap();
        assert!(receipt.manifest.detached_file_signature_b64.is_some());

        let verified =
            verify_signed_release_receipt(&receipt, key.public_key_pem(), Some(file_bytes))
                .unwrap();
        assert_eq!(verified.transfer_id, "tx-001");

        // Tampering with file bytes must fail
        assert!(verify_signed_release_receipt(
            &receipt,
            key.public_key_pem(),
            Some(b"tampered bytes")
        )
        .is_err());

        // Verifying with wrong agency key must fail
        let other_key = AgencySigningKey::generate().unwrap();
        assert!(verify_signed_release_receipt(
            &receipt,
            other_key.public_key_pem(),
            Some(file_bytes)
        )
        .is_err());
    }
}
