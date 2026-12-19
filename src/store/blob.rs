use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::fs;
use tokio::io::AsyncWriteExt;
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::store::error::{StoreError, StoreResult};

const GZIP_MAGIC: [u8; 2] = [0x1f, 0x8b];
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];

/// Computes the lowercase hex SHA-256 digest of a byte slice.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// Compression codec for on-disk blobs in `FsBlobStore`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CompressionMode {
    /// Store raw uncompressed RFC 5322 bytes.
    #[default]
    None,
    /// Compress blobs with gzip.
    Gzip,
    /// Compress blobs with Zstandard (level 3).
    Zstd,
}

fn encode_blob(data: &[u8], mode: CompressionMode) -> StoreResult<Vec<u8>> {
    match mode {
        CompressionMode::None => Ok(data.to_vec()),
        CompressionMode::Gzip => {
            let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
            encoder.write_all(data)?;
            Ok(encoder.finish()?)
        }
        CompressionMode::Zstd => Ok(zstd::stream::encode_all(data, 3)?),
    }
}

fn decode_blob(data: &[u8]) -> StoreResult<Vec<u8>> {
    if data.starts_with(&ZSTD_MAGIC) {
        return Ok(zstd::stream::decode_all(data)?);
    }
    if data.starts_with(&GZIP_MAGIC) {
        let mut decoder = GzDecoder::new(data);
        let mut out = Vec::new();
        decoder.read_to_end(&mut out)?;
        return Ok(out);
    }
    Ok(data.to_vec())
}

/// Content-addressed immutable message body blob store.
#[async_trait]
pub trait BlobStore: Send + Sync + std::fmt::Debug {
    /// Stores data and returns its content-addressed SHA-256 hex key.
    async fn put(&self, data: Bytes) -> StoreResult<String>;

    /// Retrieves raw message bytes by SHA-256 hex key.
    async fn get(&self, blob_id: &str) -> StoreResult<Bytes>;

    /// Deletes a blob by SHA-256 hex key.
    async fn delete(&self, blob_id: &str) -> StoreResult<()>;

    /// Checks whether a blob exists.
    async fn exists(&self, blob_id: &str) -> StoreResult<bool>;
}

/// In-memory content-addressed `BlobStore` ideal for tests and ephemeral runs.
#[derive(Debug, Default, Clone)]
pub struct InMemoryBlobStore {
    blobs: Arc<RwLock<HashMap<String, Bytes>>>,
}

impl InMemoryBlobStore {
    /// Creates an empty in-memory blob store.
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl BlobStore for InMemoryBlobStore {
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

/// Filesystem content-addressed `BlobStore` using atomic temp-file renames,
/// 2-level hex sharding (blobs/<aa>/<bb>/<sha256>.eml), and optional gzip/zstd compression.
#[derive(Debug, Clone)]
pub struct FsBlobStore {
    root: PathBuf,
    compression: CompressionMode,
}

impl FsBlobStore {
    /// Initializes a filesystem blob store at root without compression.
    pub async fn new(root: impl AsRef<Path>) -> StoreResult<Self> {
        Self::with_compression(root, CompressionMode::None).await
    }

    /// Initializes a filesystem blob store at root with the given `CompressionMode`.
    pub async fn with_compression(
        root: impl AsRef<Path>,
        compression: CompressionMode,
    ) -> StoreResult<Self> {
        let root = root.as_ref().to_path_buf();
        fs::create_dir_all(root.join("blobs")).await?;
        fs::create_dir_all(root.join("tmp")).await?;
        Ok(Self { root, compression })
    }

    /// Returns the configured compression mode.
    pub fn compression(&self) -> CompressionMode {
        self.compression
    }

    fn blob_path(&self, blob_id: &str) -> StoreResult<PathBuf> {
        if blob_id.len() < 4 || !blob_id.chars().all(|c| c.is_ascii_hexdigit()) {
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

        let payload = encode_blob(&data, self.compression)?;
        let tmp_path = self
            .root
            .join("tmp")
            .join(format!("{}.tmp", Uuid::new_v4()));
        let mut file = fs::File::create(&tmp_path).await?;
        file.write_all(&payload).await?;
        file.sync_all().await?;
        drop(file);

        fs::rename(&tmp_path, &final_path).await?;
        Ok(id)
    }

    async fn get(&self, blob_id: &str) -> StoreResult<Bytes> {
        let path = self.blob_path(blob_id)?;
        match fs::read(&path).await {
            Ok(bytes) => {
                let decoded = decode_blob(&bytes)?;
                Ok(Bytes::from(decoded))
            }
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

/// Alias for `InMemoryBlobStore` for backward compatibility.
pub type MemoryBlobStore = InMemoryBlobStore;
