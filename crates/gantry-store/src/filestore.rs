use std::io::SeekFrom;
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use tokio::fs;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use uuid::Uuid;

use crate::crypto::{is_encrypted_blob, AtRestCipher};
use crate::error::{StoreError, StoreResult};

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
}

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
        Ok(Self { root, cipher })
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
        if trimmed.is_empty()
            || trimmed.contains('/')
            || trimmed.contains('\\')
            || trimmed.contains('\0')
            || trimmed.contains("..")
            || trimmed == "."
        {
            return Err(StoreError::InvalidKey(format!(
                "invalid filestore key: {key:?}"
            )));
        }

        if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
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

        if !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        {
            return Err(StoreError::InvalidKey(format!(
                "filestore key contains disallowed characters: {key:?}"
            )));
        }

        Ok(self.root.join(trimmed))
    }

    fn is_sharded_sha256(key: &str) -> bool {
        let trimmed = key.trim();
        trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
    }
}

#[async_trait]
impl BlobStore for LocalFileStore {
    async fn put(&self, sha256: &str, data: &[u8]) -> StoreResult<()> {
        let target = self.shard_path(sha256)?;

        // Deduplication: skip rewrite if already stored on disk.
        if fs::try_exists(&target).await? {
            return Ok(());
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
                    let Some(ref cipher) = self.cipher else {
                        return Err(StoreError::Crypto(
                            "encrypted GNTE1 blob cannot be read without master key".to_string(),
                        ));
                    };
                    Ok(Some(cipher.decrypt_blob(sha256, &bytes)?))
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
