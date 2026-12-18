use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use sha2::{Digest, Sha256};
use tokio::fs;
use tokio::io::AsyncWriteExt;
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::error::{StoreError, StoreResult};

/// Content-addressed immutable message body storage.
#[async_trait]
pub trait BlobStore: Send + Sync + std::fmt::Debug {
    /// Stores `data` and returns its content-addressed ID (SHA-256 hex digest).
    async fn put(&self, data: Bytes) -> StoreResult<String>;

    /// Fetches blob bytes by ID.
    async fn get(&self, blob_id: &str) -> StoreResult<Bytes>;

    /// Deletes a blob by ID (idempotent).
    async fn delete(&self, blob_id: &str) -> StoreResult<()>;

    /// Checks whether a blob exists.
    async fn exists(&self, blob_id: &str) -> StoreResult<bool>;
}

/// Computes the SHA-256 hex digest of a byte slice.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// Fast in-memory [`BlobStore`] for unit and integration tests.
#[derive(Debug, Default, Clone)]
pub struct MemoryBlobStore {
    blobs: Arc<RwLock<HashMap<String, Bytes>>>,
}

impl MemoryBlobStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl BlobStore for MemoryBlobStore {
    async fn put(&self, data: Bytes) -> StoreResult<String> {
        let id = sha256_hex(&data);
        self.blobs.write().await.entry(id.clone()).or_insert(data);
        Ok(id)
    }

    async fn get(&self, blob_id: &str) -> StoreResult<Bytes> {
        self.blobs
            .read()
            .await
            .get(blob_id)
            .cloned()
            .ok_or_else(|| StoreError::BlobNotFound(blob_id.to_string()))
    }

    async fn delete(&self, blob_id: &str) -> StoreResult<()> {
        self.blobs.write().await.remove(blob_id);
        Ok(())
    }

    async fn exists(&self, blob_id: &str) -> StoreResult<bool> {
        Ok(self.blobs.read().await.contains_key(blob_id))
    }
}

/// Content-addressed filesystem [`BlobStore`] using Maildir-style atomic writes
/// (`tmp/` -> `blobs/<aa>/<bb>/<sha256>.eml`).
#[derive(Debug, Clone)]
pub struct FsBlobStore {
    root: PathBuf,
}

impl FsBlobStore {
    /// Opens or creates a filesystem blob store at `root`.
    pub async fn open(root: impl AsRef<Path>) -> StoreResult<Self> {
        let root = root.as_ref().to_path_buf();
        fs::create_dir_all(root.join("tmp")).await?;
        fs::create_dir_all(root.join("blobs")).await?;
        Ok(Self { root })
    }

    fn blob_path(&self, blob_id: &str) -> StoreResult<PathBuf> {
        if blob_id.len() < 4 || !blob_id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(StoreError::InvalidArgument(format!(
                "invalid blob id: {blob_id}"
            )));
        }
        Ok(self
            .root
            .join("blobs")
            .join(&blob_id[0..2])
            .join(&blob_id[2..4])
            .join(format!("{blob_id}.eml")))
    }
}

#[async_trait]
impl BlobStore for FsBlobStore {
    async fn put(&self, data: Bytes) -> StoreResult<String> {
        let id = sha256_hex(&data);
        let final_path = self.blob_path(&id)?;
        if fs::try_exists(&final_path).await? {
            return Ok(id);
        }

        if let Some(parent) = final_path.parent() {
            fs::create_dir_all(parent).await?;
        }

        let tmp_path = self
            .root
            .join("tmp")
            .join(format!("{}.tmp", Uuid::new_v4()));
        let mut file = fs::File::create(&tmp_path).await?;
        file.write_all(&data).await?;
        file.sync_all().await?;
        drop(file);

        fs::rename(&tmp_path, &final_path).await?;
        Ok(id)
    }

    async fn get(&self, blob_id: &str) -> StoreResult<Bytes> {
        let path = self.blob_path(blob_id)?;
        match fs::read(&path).await {
            Ok(bytes) => Ok(Bytes::from(bytes)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                Err(StoreError::BlobNotFound(blob_id.to_string()))
            }
            Err(err) => Err(StoreError::Io(err)),
        }
    }

    async fn delete(&self, blob_id: &str) -> StoreResult<()> {
        let path = self.blob_path(blob_id)?;
        match fs::remove_file(&path).await {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(StoreError::Io(err)),
        }
    }

    async fn exists(&self, blob_id: &str) -> StoreResult<bool> {
        let path = self.blob_path(blob_id)?;
        Ok(fs::try_exists(path).await?)
    }
}
