use std::io::SeekFrom;
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use tokio::fs;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use uuid::Uuid;
use vstd::prelude::*;

use crate::crypto::{is_encrypted_blob, AtRestCipher};
use crate::error::{StoreError, StoreResult};

verus! {

/// Whether `b` is an ASCII hexadecimal digit (`0-9`, `a-f`, `A-F`).
pub open spec fn is_ascii_hex_byte_spec(b: u8) -> bool {
    (b >= b'0' && b <= b'9')
        || (b >= b'a' && b <= b'f')
        || (b >= b'A' && b <= b'F')
}

/// Whether `b` is an allowed filestore key character (`[A-Za-z0-9_.-]`).
pub open spec fn is_allowed_key_byte_spec(b: u8) -> bool {
    (b >= b'0' && b <= b'9')
        || (b >= b'a' && b <= b'z')
        || (b >= b'A' && b <= b'Z')
        || b == b'_'
        || b == b'-'
        || b == b'.'
}

/// Whether `bytes` contains two adjacent ASCII dots (`".."`).
pub open spec fn contains_dot_dot_spec(bytes: Seq<u8>) -> bool {
    exists|i: int|
        0 <= i && i + 1 < bytes.len() && (#[trigger] bytes[i]) == b'.' && bytes[i + 1] == b'.'
}

/// Formal specification of a valid 64-byte ASCII hexadecimal SHA-256 blob key.
pub open spec fn is_sha256_hex_bytes_spec(bytes: Seq<u8>) -> bool {
    bytes.len() == 64
        && forall|i: int| 0 <= i < bytes.len() ==> is_ascii_hex_byte_spec(#[trigger] bytes[i])
}

/// Formal specification of a path-traversal-safe filestore key.
///
/// Every accepted key is non-empty, never `"."`, contains no `".."` parent-traversal sequence,
/// and consists exclusively of ASCII `[A-Za-z0-9_.-]` (hence zero `/`, `\`, or NUL bytes).
pub open spec fn is_safe_filestore_key_spec(bytes: Seq<u8>) -> bool {
    bytes.len() > 0
        && !(bytes.len() == 1 && bytes[0] == b'.')
        && !contains_dot_dot_spec(bytes)
        && forall|i: int| 0 <= i < bytes.len() ==> is_allowed_key_byte_spec(#[trigger] bytes[i])
}

/// Proof: no safe filestore key can ever contain `/`, `\`, or NUL bytes.
pub proof fn lemma_safe_key_forbids_path_separators_and_nul(bytes: Seq<u8>)
    requires
        is_safe_filestore_key_spec(bytes),
    ensures
        forall|i: int|
            0 <= i < bytes.len() ==> (#[trigger] bytes[i]) != b'/'
                && bytes[i] != b'\\'
                && bytes[i] != 0u8,
{
}

/// Proof: every valid 64-byte hex SHA-256 key is automatically a safe filestore key and guarantees
/// all 4 shard prefix bytes (`0..4`) are in bounds and strictly ASCII hex (valid UTF-8 segments).
pub proof fn lemma_sha256_hex_is_always_safe_key(bytes: Seq<u8>)
    requires
        is_sha256_hex_bytes_spec(bytes),
    ensures
        is_safe_filestore_key_spec(bytes),
        bytes.len() >= 4,
        forall|i: int| 0 <= i < 4 ==> (#[trigger] bytes[i]) < 128u8,
{
    assert(!contains_dot_dot_spec(bytes)) by {
        if contains_dot_dot_spec(bytes) {
            let i = choose|i: int|
                0 <= i && i + 1 < bytes.len()
                    && (#[trigger] bytes[i]) == b'.'
                    && bytes[i + 1] == b'.';
            assert(is_ascii_hex_byte_spec(bytes[i]));
        }
    };
}

#[allow(clippy::manual_range_contains)]
fn is_ascii_hex_byte(b: u8) -> (ok: bool)
    ensures
        // True iff b is in 0-9, a-f, or A-F.
        ok == is_ascii_hex_byte_spec(b),
{
    (b >= b'0' && b <= b'9') || (b >= b'a' && b <= b'f') || (b >= b'A' && b <= b'F')
}

#[allow(clippy::manual_range_contains)]
fn is_allowed_key_byte(b: u8) -> (ok: bool)
    ensures
        // True iff b is in [A-Za-z0-9_.-].
        ok == is_allowed_key_byte_spec(b),
{
    (b >= b'0' && b <= b'9')
        || (b >= b'a' && b <= b'z')
        || (b >= b'A' && b <= b'Z')
        || b == b'_'
        || b == b'-'
        || b == b'.'
}

    /// Returns `true` iff `bytes` is a 64-byte ASCII hexadecimal SHA-256 digest.
pub fn is_sha256_hex_bytes(bytes: &[u8]) -> (ok: bool)
    ensures
        // True iff bytes has length 64 and every byte is an ASCII hex digit.
        ok == is_sha256_hex_bytes_spec(bytes@),
{
    if bytes.len() != 64 {
        return false;
    }
    let mut i: usize = 0;
    while i < bytes.len()
        invariant
            // Loop index stays within the 64-byte slice.
            i <= bytes.len(),
            bytes.len() == 64,
            // All checked bytes are valid ASCII hex digits.
            forall|k: int| 0 <= k < i ==> is_ascii_hex_byte_spec(#[trigger] bytes@[k]),
        decreases bytes.len() - i,
    {
        if !is_ascii_hex_byte(bytes[i]) {
            return false;
        }
        i += 1;
    }
    true
}

/// Returns `true` iff `bytes` is a path-traversal-safe filestore key.
pub fn is_safe_filestore_key_bytes(bytes: &[u8]) -> (ok: bool)
    ensures
        // True iff bytes is non-empty, not ".", contains no "..", and uses only [A-Za-z0-9_.-].
        ok == is_safe_filestore_key_spec(bytes@),
{
    if bytes.is_empty() {
        return false;
    }
    if bytes.len() == 1 && bytes[0] == b'.' {
        return false;
    }
    let mut i: usize = 0;
    while i < bytes.len()
        invariant
            // Loop index stays within bounds.
            i <= bytes.len(),
            // All checked bytes belong to the safe ASCII allow-list.
            forall|k: int| 0 <= k < i ==> is_allowed_key_byte_spec(#[trigger] bytes@[k]),
            // No adjacent ".." pair has been observed in the checked prefix.
            forall|k: int|
                0 <= k && k + 1 < i ==> !((#[trigger] bytes@[k]) == b'.' && bytes@[k + 1] == b'.'),
        decreases bytes.len() - i,
    {
        if !is_allowed_key_byte(bytes[i]) {
            return false;
        }
        if i > 0 && bytes[i - 1] == b'.' && bytes[i] == b'.' {
            return false;
        }
        i += 1;
    }
    true
}

/// Exact byte-for-byte equality specification over two byte sequences.
pub open spec fn bytes_eq_spec(a: Seq<u8>, b: Seq<u8>) -> bool {
    a.len() == b.len() && forall|i: int| 0 <= i < a.len() ==> (#[trigger] a[i]) == b[i]
}

/// Formal specification of a single tamper-evident audit hash-chain verification step:
/// - Strict sequence-ID monotonicity (`entry_id > prev_id` whenever a prior entry exists)
/// - Both stored `prev_hash` and `entry_hash` are valid 64-byte hex SHA-256 digests
/// - Exact linkage (`stored_prev == expected_prev`)
/// - Exact payload integrity (`stored_hash == recomputed_hash`)
pub open spec fn audit_chain_step_valid_spec(
    has_prev_id: bool,
    prev_id: i64,
    entry_id: i64,
    stored_prev: Seq<u8>,
    expected_prev: Seq<u8>,
    stored_hash: Seq<u8>,
    recomputed_hash: Seq<u8>,
) -> bool {
    (!has_prev_id || entry_id > prev_id)
        && is_sha256_hex_bytes_spec(stored_prev)
        && is_sha256_hex_bytes_spec(stored_hash)
        && bytes_eq_spec(stored_prev, expected_prev)
        && bytes_eq_spec(stored_hash, recomputed_hash)
}

/// Proof: reordered or duplicate audit entry IDs unconditionally fail verification.
pub proof fn lemma_audit_step_rejects_non_monotonic_id(
    prev_id: i64,
    entry_id: i64,
    stored_prev: Seq<u8>,
    expected_prev: Seq<u8>,
    stored_hash: Seq<u8>,
    recomputed_hash: Seq<u8>,
)
    requires
        entry_id <= prev_id,
    ensures
        !audit_chain_step_valid_spec(
            true,
            prev_id,
            entry_id,
            stored_prev,
            expected_prev,
            stored_hash,
            recomputed_hash,
        ),
{
}

/// Proof: any broken `prev_hash` linkage (e.g., deleted or spliced entry) fails verification.
pub proof fn lemma_audit_step_rejects_prev_hash_mismatch(
    has_prev_id: bool,
    prev_id: i64,
    entry_id: i64,
    stored_prev: Seq<u8>,
    expected_prev: Seq<u8>,
    stored_hash: Seq<u8>,
    recomputed_hash: Seq<u8>,
)
    requires
        !bytes_eq_spec(stored_prev, expected_prev),
    ensures
        !audit_chain_step_valid_spec(
            has_prev_id,
            prev_id,
            entry_id,
            stored_prev,
            expected_prev,
            stored_hash,
            recomputed_hash,
        ),
{
}

/// Proof: any mutated payload hash (`stored_hash != recomputed_hash`) fails verification.
pub proof fn lemma_audit_step_rejects_payload_hash_tamper(
    has_prev_id: bool,
    prev_id: i64,
    entry_id: i64,
    stored_prev: Seq<u8>,
    expected_prev: Seq<u8>,
    stored_hash: Seq<u8>,
    recomputed_hash: Seq<u8>,
)
    requires
        !bytes_eq_spec(stored_hash, recomputed_hash),
    ensures
        !audit_chain_step_valid_spec(
            has_prev_id,
            prev_id,
            entry_id,
            stored_prev,
            expected_prev,
            stored_hash,
            recomputed_hash,
        ),
{
}

fn bytes_eq_slice(a: &[u8], b: &[u8]) -> (eq: bool)
    ensures
        eq == bytes_eq_spec(a@, b@),
{
    if a.len() != b.len() {
        return false;
    }
    let mut i: usize = 0;
    while i < a.len()
        invariant
            i <= a.len(),
            a.len() == b.len(),
            forall|k: int| 0 <= k < i ==> (#[trigger] a@[k]) == b@[k],
        decreases a.len() - i,
    {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Verify a single tamper-evident SHA-256 audit hash-chain link.
#[allow(clippy::too_many_arguments)]
pub fn audit_chain_step_valid_bytes(
    has_prev_id: bool,
    prev_id: i64,
    entry_id: i64,
    stored_prev: &[u8],
    expected_prev: &[u8],
    stored_hash: &[u8],
    recomputed_hash: &[u8],
) -> (valid: bool)
    ensures
        valid == audit_chain_step_valid_spec(
            has_prev_id,
            prev_id,
            entry_id,
            stored_prev@,
            expected_prev@,
            stored_hash@,
            recomputed_hash@,
        ),
{
    if has_prev_id && entry_id <= prev_id {
        return false;
    }
    if !is_sha256_hex_bytes(stored_prev) || !is_sha256_hex_bytes(stored_hash) {
        return false;
    }
    bytes_eq_slice(stored_prev, expected_prev) && bytes_eq_slice(stored_hash, recomputed_hash)
}

} // verus!

/// Abstract content-addressed binary blob store.
#[async_trait]
pub trait BlobStore: Send + Sync {
    /// Store `data` under `sha256` (deduplicated; atomic write).
    async fn put(&self, sha256: &str, data: &[u8]) -> StoreResult<()>;

    /// Fetch the complete blob for `sha256`, or `None` if absent.
    async fn get(&self, sha256: &str) -> StoreResult<Option<Vec<u8>>>;

    /// Check whether a blob exists for `sha256`.
    async fn exists(&self, sha256: &str) -> StoreResult<bool>;

    /// Delete the blob for `sha256`. Returns `true` if a file was removed.
    async fn delete(&self, sha256: &str) -> StoreResult<bool>;

    /// Return the byte size of the blob for `sha256`, or `None` if absent.
    async fn size(&self, sha256: &str) -> StoreResult<Option<u64>>;

    /// Return the total size in bytes of all stored blobs.
    async fn total_bytes(&self) -> StoreResult<u64>;

    /// Read a byte range `[offset, offset + length)` from `sha256` for hex viewers.
    /// Returns `Ok(Some((bytes, total_size)))` if the file exists, or `Ok(None)` if missing.
    async fn get_range(
        &self,
        sha256: &str,
        offset: u64,
        length: usize,
    ) -> StoreResult<Option<(Vec<u8>, u64)>>;
}

/// Content-addressed local filesystem blob store using 4-level SHA-256 hex sharding
/// (`{root}/{a}/{b}/{c}/{d}/{sha256}`), atomic temp-file + rename writes, deduplication,
/// byte-range reads, and empty shard directory cleanup.
#[derive(Debug, Clone)]
pub struct LocalFileStore {
    root: PathBuf,
    cipher: Option<AtRestCipher>,
    /// When each blob was last stored by this process. A blob is written before the row that
    /// references it, so housekeeping must leave recent ones alone.
    recent_puts:
        std::sync::Arc<std::sync::Mutex<std::collections::HashMap<String, std::time::Instant>>>,
    /// Held for reading while storing and for writing while deleting, so a blob cannot be removed
    /// between a writer seeing it on disk and recording its use.
    gc_lock: std::sync::Arc<tokio::sync::RwLock<()>>,
    /// Blobs that were due for deletion while still protected; retried on the next pass.
    deferred: std::sync::Arc<std::sync::Mutex<std::collections::BTreeSet<String>>>,
}

/// How long a stored blob is protected before something must reference it. Longer than any scan.
const PUT_LEASE: std::time::Duration = std::time::Duration::from_secs(15 * 60);

impl LocalFileStore {
    /// Create or open a `LocalFileStore` rooted at `root`.
    pub fn new(root: impl Into<PathBuf>) -> StoreResult<Self> {
        Self::new_with_cipher(root, None)
    }

    /// Create or open a `LocalFileStore` with optional AES-256-GCM at-rest encryption.
    pub fn new_with_cipher(
        root: impl Into<PathBuf>,
        cipher: Option<AtRestCipher>,
    ) -> StoreResult<Self> {
        let root = root.into();
        std::fs::create_dir_all(&root)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(Self {
            root,
            cipher,
            recent_puts: Default::default(),
            gc_lock: Default::default(),
            deferred: Default::default(),
        })
    }

    /// Returns `true` when AES-256-GCM at-rest encryption is active on this filestore.
    pub fn is_encrypted(&self) -> bool {
        self.cipher.is_some()
    }

    /// Return the root directory path.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Resolve a blob key into its safe on-disk path.
    ///
    /// For 64-character hex SHA-256 keys, applies Assemblyline's 4-level sharding:
    /// `{root}/{a}/{b}/{c}/{d}/{sha256}`.
    /// For other safe keys (e.g. cache keys containing only `[a-zA-Z0-9_.-]`), stores
    /// directly under `{root}/{key}` after strict path-traversal rejection.
    pub fn shard_path(&self, key: &str) -> StoreResult<PathBuf> {
        let trimmed = key.trim();
        if !is_safe_filestore_key_bytes(trimmed.as_bytes()) {
            return Err(StoreError::InvalidKey(format!(
                "invalid filestore key: {key:?}"
            )));
        }

        if is_sha256_hex_bytes(trimmed.as_bytes()) {
            let lower = trimmed.to_ascii_lowercase();
            let bytes = lower.as_bytes();
            let mut path = self.root.clone();
            path.push(std::str::from_utf8(&bytes[0..1]).unwrap());
            path.push(std::str::from_utf8(&bytes[1..2]).unwrap());
            path.push(std::str::from_utf8(&bytes[2..3]).unwrap());
            path.push(std::str::from_utf8(&bytes[3..4]).unwrap());
            path.push(&lower);
            return Ok(path);
        }

        Ok(self.root.join(trimmed))
    }

    fn is_sharded_sha256(key: &str) -> bool {
        is_sha256_hex_bytes(key.trim().as_bytes())
    }
}

impl LocalFileStore {
    /// Delete a blob unless it was stored recently. Returns `false` if it is still protected and the
    /// caller should try again later.
    pub async fn delete_unless_recent(&self, sha256: &str) -> StoreResult<bool> {
        let _exclusive = self.gc_lock.write().await;
        let key = sha256.trim().to_ascii_lowercase();
        let is_recent = self
            .recent_puts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .is_some_and(|at| at.elapsed() < PUT_LEASE);
        if is_recent {
            return Ok(false);
        }
        self.delete(sha256).await?;
        Ok(true)
    }

    /// Take the blobs whose deletion was postponed.
    pub(crate) fn take_deferred_deletes(&self) -> std::collections::BTreeSet<String> {
        std::mem::take(&mut *self.deferred.lock().unwrap_or_else(|e| e.into_inner()))
    }

    pub(crate) fn defer_delete(&self, sha256: String) {
        self.deferred
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(sha256);
    }

    /// Drop the protection of recently stored blobs, as if they had been stored long ago.
    pub fn forget_recent_puts(&self) {
        self.recent_puts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    fn note_put(&self, sha256: &str) {
        let mut recent = self.recent_puts.lock().unwrap_or_else(|e| e.into_inner());
        if recent.len() > 4096 {
            recent.retain(|_, at| at.elapsed() < PUT_LEASE);
        }
        recent.insert(
            sha256.trim().to_ascii_lowercase(),
            std::time::Instant::now(),
        );
    }
}

pub(crate) fn content_matches_key(key: &str, bytes: &[u8]) -> bool {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(bytes)).eq_ignore_ascii_case(key.trim())
}

/// Check content against its key. Large files are hashed away from the async workers.
async fn verify_content(key: &str, bytes: Vec<u8>) -> StoreResult<Vec<u8>> {
    const INLINE_LIMIT: usize = 1024 * 1024;
    let (bytes, matches) = if bytes.len() <= INLINE_LIMIT {
        let matches = content_matches_key(key, &bytes);
        (bytes, matches)
    } else {
        let key = key.to_string();
        tokio::task::spawn_blocking(move || {
            let matches = content_matches_key(&key, &bytes);
            (bytes, matches)
        })
        .await
        .map_err(|e| StoreError::Io(std::io::Error::other(e.to_string())))?
    };
    if matches {
        Ok(bytes)
    } else {
        Err(StoreError::Damaged(format!(
            "the copy of '{key}' on disk no longer has that SHA-256 digest"
        )))
    }
}

#[async_trait]
impl BlobStore for LocalFileStore {
    async fn put(&self, sha256: &str, data: &[u8]) -> StoreResult<()> {
        let _shared = self.gc_lock.read().await;
        self.note_put(sha256);
        let target = self.shard_path(sha256)?;

        // Deduplication: skip rewrite if already stored on disk. A copy of another length was cut
        // short, and this one can replace it.
        match self.size(sha256).await? {
            Some(stored) if stored == data.len() as u64 => return Ok(()),
            Some(_) if !content_matches_key(sha256, data) => return Ok(()),
            _ => {}
        }

        let parent = target.parent().ok_or_else(|| {
            StoreError::InvalidKey(format!("could not determine parent dir for {sha256:?}"))
        })?;
        fs::create_dir_all(parent).await?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(rel) = parent.strip_prefix(&self.root) {
                let mut cur = self.root.clone();
                for comp in rel.components() {
                    cur.push(comp);
                    let _ = fs::set_permissions(&cur, std::fs::Permissions::from_mode(0o700)).await;
                }
            }
        }

        let tmp_name = format!(
            ".{}.{}.tmp",
            target
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("blob"),
            Uuid::new_v4().simple()
        );
        let tmp_path = parent.join(tmp_name);

        let on_disk_bytes: std::borrow::Cow<'_, [u8]> = if let Some(ref cipher) = self.cipher {
            std::borrow::Cow::Owned(cipher.encrypt_blob(sha256, data)?)
        } else {
            std::borrow::Cow::Borrowed(data)
        };

        let write_result: std::io::Result<()> = async {
            let mut open_opts = fs::OpenOptions::new();
            open_opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                open_opts.mode(0o600);
            }
            let mut file = open_opts.open(&tmp_path).await?;
            file.write_all(&on_disk_bytes).await?;
            file.sync_data().await?;
            drop(file);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600)).await?;
            }
            fs::rename(&tmp_path, &target).await
        }
        .await;

        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path).await;
            // If another concurrent writer won the race and persisted the blob, treat as success.
            if fs::try_exists(&target).await.unwrap_or(false) {
                return Ok(());
            }
            return Err(StoreError::Io(err));
        }

        Ok(())
    }

    async fn get(&self, sha256: &str) -> StoreResult<Option<Vec<u8>>> {
        let path = self.shard_path(sha256)?;
        match fs::read(&path).await {
            Ok(bytes) => {
                if is_encrypted_blob(&bytes) {
                    let opened = match self.cipher {
                        // The key is part of what is authenticated, so this checks the content too.
                        Some(ref cipher) => cipher.decrypt_blob(sha256, &bytes),
                        None => Err(StoreError::Crypto(
                            "encrypted GNTE1 blob cannot be read without master key".to_string(),
                        )),
                    };
                    // A user's own file may start with the same marker. If it hashes to its key, it
                    // is that file and not ciphertext.
                    match opened {
                        Err(_) if content_matches_key(sha256, &bytes) => Ok(Some(bytes)),
                        opened => opened.map(Some),
                    }
                } else if Self::is_sharded_sha256(sha256) {
                    verify_content(sha256, bytes).await.map(Some)
                } else {
                    Ok(Some(bytes))
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(StoreError::Io(e)),
        }
    }

    async fn exists(&self, sha256: &str) -> StoreResult<bool> {
        let path = self.shard_path(sha256)?;
        match fs::metadata(&path).await {
            Ok(meta) => Ok(meta.is_file()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(StoreError::Io(e)),
        }
    }

    async fn delete(&self, sha256: &str) -> StoreResult<bool> {
        let path = self.shard_path(sha256)?;
        match fs::remove_file(&path).await {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(StoreError::Io(e)),
        }

        // Clean up empty shard directories (at most 4 levels, never removing `self.root`).
        if Self::is_sharded_sha256(sha256) {
            let mut current = path.parent();
            for _ in 0..4 {
                let Some(dir) = current else { break };
                if dir == self.root {
                    break;
                }
                if fs::remove_dir(dir).await.is_err() {
                    // Directory is non-empty or already removed; stop climbing.
                    break;
                }
                current = dir.parent();
            }
        }

        Ok(true)
    }

    async fn size(&self, sha256: &str) -> StoreResult<Option<u64>> {
        let path = self.shard_path(sha256)?;
        match fs::metadata(&path).await {
            Ok(meta) if meta.is_file() => {
                let raw_len = meta.len();
                if self.cipher.is_some() && raw_len >= AtRestCipher::blob_envelope_overhead() as u64
                {
                    if let Ok(mut f) = fs::File::open(&path).await {
                        let mut magic = [0u8; 5];
                        if f.read_exact(&mut magic).await.is_ok() && is_encrypted_blob(&magic) {
                            return Ok(Some(
                                raw_len - AtRestCipher::blob_envelope_overhead() as u64,
                            ));
                        }
                    }
                }
                Ok(Some(raw_len))
            }
            Ok(_) => Ok(None),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(StoreError::Io(e)),
        }
    }

    async fn total_bytes(&self) -> StoreResult<u64> {
        let root = self.root.clone();
        tokio::task::spawn_blocking(move || dir_size_bytes(&root))
            .await
            .map_err(|e| StoreError::Io(std::io::Error::other(e.to_string())))?
    }

    async fn get_range(
        &self,
        sha256: &str,
        offset: u64,
        length: usize,
    ) -> StoreResult<Option<(Vec<u8>, u64)>> {
        if self.cipher.is_some() {
            let Some(plain) = self.get(sha256).await? else {
                return Ok(None);
            };
            let total_size = plain.len() as u64;
            if offset >= total_size || length == 0 {
                return Ok(Some((Vec::new(), total_size)));
            }
            let start = offset as usize;
            let end = start.saturating_add(length).min(plain.len());
            return Ok(Some((plain[start..end].to_vec(), total_size)));
        }
        let path = self.shard_path(sha256)?;
        let mut file = match fs::File::open(&path).await {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(StoreError::Io(e)),
        };

        let total_size = file.metadata().await?.len();
        if offset >= total_size || length == 0 {
            return Ok(Some((Vec::new(), total_size)));
        }

        let remaining = (total_size - offset) as usize;
        let to_read = remaining.min(length);
        file.seek(SeekFrom::Start(offset)).await?;

        let mut buf = vec![0u8; to_read];
        let mut read_total = 0;
        while read_total < to_read {
            let n = file.read(&mut buf[read_total..]).await?;
            if n == 0 {
                break;
            }
            read_total += n;
        }
        buf.truncate(read_total);

        Ok(Some((buf, total_size)))
    }
}

fn dir_size_bytes(root: &Path) -> StoreResult<u64> {
    if !root.exists() {
        return Ok(0);
    }
    let mut total: u64 = 0;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(StoreError::Io(e)),
        };
        for entry in entries {
            let entry = match entry {
                Ok(e) => e,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(StoreError::Io(e)),
            };
            let path = entry.path();
            let file_type = match entry.file_type() {
                Ok(ft) => ft,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(StoreError::Io(e)),
            };
            if file_type.is_dir() {
                stack.push(path);
            } else if file_type.is_file() {
                // Skip in-flight atomic temp files.
                if path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.ends_with(".tmp") && n.starts_with('.'))
                {
                    continue;
                }
                if let Ok(meta) = entry.metadata() {
                    total = total.saturating_add(meta.len());
                }
            }
        }
    }
    Ok(total)
}

#[cfg(test)]
#[allow(clippy::byte_char_slices)]
mod spots {
    use super::*;
    use vstd::pervasive::runtime_assert;

    verus! {

    /// pdd_spot: safe alphanumeric cache key with dots/hyphens is accepted.
    #[test]
    fn spot_safe_filestore_key_accepted() {
        let key: [u8; 7] = [b'c', b'a', b'c', b'h', b'e', b'-', b'1'];
        let ok = is_safe_filestore_key_bytes(&key);
        runtime_assert(ok);
    }

    /// pdd_spot: traversal keys ("..", "/", "\\", ".", NUL, empty) are all rejected.
    #[test]
    fn spot_traversal_keys_rejected() {
        let dotdot: [u8; 2] = [b'.', b'.'];
        let slash: [u8; 3] = [b'a', b'/', b'b'];
        let backslash: [u8; 3] = [b'a', b'\\', b'b'];
        let dot: [u8; 1] = [b'.'];
        let empty: [u8; 0] = [];
        let nul: [u8; 3] = [b'a', 0u8, b'b'];
        let k1 = is_safe_filestore_key_bytes(&dotdot);
        let k2 = is_safe_filestore_key_bytes(&slash);
        let k3 = is_safe_filestore_key_bytes(&backslash);
        let k4 = is_safe_filestore_key_bytes(&dot);
        let k5 = is_safe_filestore_key_bytes(&empty);
        let k6 = is_safe_filestore_key_bytes(&nul);
        proof {
            assert(dotdot@[0] == b'.' && dotdot@[1] == b'.');
            assert(contains_dot_dot_spec(dotdot@));
            assert(!is_allowed_key_byte_spec(slash@[1]));
            assert(!is_allowed_key_byte_spec(backslash@[1]));
            assert(!is_allowed_key_byte_spec(nul@[1]));
        }
        runtime_assert(!k1 && !k2 && !k3 && !k4 && !k5 && !k6);
    }

    /// pdd_refute: parent-directory traversal ("../a") must never be accepted as safe.
    #[cfg(pdd_refute = "traversal_key_accepted")]
    #[test]
    fn refute_traversal_key_accepted() {
        let key: [u8; 4] = [b'.', b'.', b'/', b'a'];
        let ok = is_safe_filestore_key_bytes(&key);
        runtime_assert(ok);
    }

    /// pdd_refute: single-dot key "." must never be accepted as safe.
    #[cfg(pdd_refute = "dot_key_accepted")]
    #[test]
    fn refute_dot_key_accepted() {
        let key: [u8; 1] = [b'.'];
        let ok = is_safe_filestore_key_bytes(&key);
        runtime_assert(ok);
    }

    /// pdd_spot: 64-byte hex digest is recognized as a valid sharded SHA-256 key.
    #[test]
    fn spot_sha256_hex_accepted() {
        let digest: [u8; 64] = [b'a'; 64];
        let ok = is_sha256_hex_bytes(&digest);
        runtime_assert(ok);
    }

    /// pdd_refute: short non-64-byte key cannot pass SHA-256 hex check.
    #[cfg(pdd_refute = "short_sha256_accepted")]
    #[test]
    fn refute_short_sha256_accepted() {
        let short: [u8; 4] = [b'd', b'e', b'a', b'd'];
        let ok = is_sha256_hex_bytes(&short);
        runtime_assert(ok);
    }

    /// pdd_spot: monotonic valid SHA-256 audit chain link passes verification.
    #[test]
    fn spot_audit_chain_valid_link() {
        let prev: [u8; 64] = [b'0'; 64];
        let hash: [u8; 64] = [b'f'; 64];
        let ok = audit_chain_step_valid_bytes(true, 1, 2, &prev, &prev, &hash, &hash);
        runtime_assert(ok);
    }

    /// pdd_refute: reordered or duplicate audit entry IDs must never verify.
    #[cfg(pdd_refute = "reordered_audit_id_verified")]
    #[test]
    fn refute_reordered_audit_id_verified() {
        let prev: [u8; 64] = [b'0'; 64];
        let hash: [u8; 64] = [b'f'; 64];
        let ok = audit_chain_step_valid_bytes(true, 5, 5, &prev, &prev, &hash, &hash);
        runtime_assert(ok);
    }

    /// pdd_refute: broken prev_hash linkage must never verify.
    #[cfg(pdd_refute = "broken_audit_prev_hash_verified")]
    #[test]
    fn refute_broken_audit_prev_hash_verified() {
        let stored_prev: [u8; 64] = [b'0'; 64];
        let expected_prev: [u8; 64] = [b'1'; 64];
        let hash: [u8; 64] = [b'f'; 64];
        let ok = audit_chain_step_valid_bytes(
            true,
            1,
            2,
            &stored_prev,
            &expected_prev,
            &hash,
            &hash,
        );
        runtime_assert(ok);
    }

    /// pdd_refute: mutated entry_hash must never verify.
    #[cfg(pdd_refute = "tampered_audit_hash_verified")]
    #[test]
    fn refute_tampered_audit_hash_verified() {
        let prev: [u8; 64] = [b'0'; 64];
        let stored_hash: [u8; 64] = [b'a'; 64];
        let recomputed_hash: [u8; 64] = [b'b'; 64];
        let ok = audit_chain_step_valid_bytes(
            true,
            1,
            2,
            &prev,
            &prev,
            &stored_hash,
            &recomputed_hash,
        );
        runtime_assert(ok);
    }

    } // verus!
}
