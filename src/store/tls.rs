use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::ServerConfig;

use crate::store::error::{StoreError, StoreResult};

/// Ensures the ring crypto provider is installed as the process default for rustls.
#[allow(deprecated)]
pub fn ensure_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Builds a rustls `ServerConfig` from PEM-encoded certificate chain and private key files.
pub fn load_tls_server_config(
    cert_path: impl AsRef<Path>,
    key_path: impl AsRef<Path>,
) -> StoreResult<Arc<ServerConfig>> {
    ensure_crypto_provider();

    let cert_file = File::open(cert_path.as_ref())?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| StoreError::InvalidArgument(format!("invalid TLS certificate PEM: {e}")))?;

    if certs.is_empty() {
        return Err(StoreError::InvalidArgument(
            "TLS certificate PEM contains no certificates".into(),
        ));
    }

    let key_file = File::open(key_path.as_ref())?;
    let mut key_reader = BufReader::new(key_file);
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| StoreError::InvalidArgument(format!("invalid TLS private key PEM: {e}")))?
        .ok_or_else(|| {
            StoreError::InvalidArgument("TLS private key PEM contains no private key".into())
        })?;

    build_tls_server_config(certs, key)
}

/// Builds a rustls `ServerConfig` from PEM-encoded certificate chain and private key bytes.
pub fn load_tls_server_config_from_pem(
    cert_pem: &[u8],
    key_pem: &[u8],
) -> StoreResult<Arc<ServerConfig>> {
    ensure_crypto_provider();

    let mut cert_reader = std::io::Cursor::new(cert_pem);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| StoreError::InvalidArgument(format!("invalid TLS certificate PEM: {e}")))?;

    if certs.is_empty() {
        return Err(StoreError::InvalidArgument(
            "TLS certificate PEM contains no certificates".into(),
        ));
    }

    let mut key_reader = std::io::Cursor::new(key_pem);
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| StoreError::InvalidArgument(format!("invalid TLS private key PEM: {e}")))?
        .ok_or_else(|| {
            StoreError::InvalidArgument("TLS private key PEM contains no private key".into())
        })?;

    build_tls_server_config(certs, key)
}

/// Builds a rustls `ServerConfig` directly from DER certificates and private key.
#[allow(deprecated)]
pub fn build_tls_server_config(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> StoreResult<Arc<ServerConfig>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| StoreError::InvalidArgument(format!("failed to select TLS versions: {e}")))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| StoreError::InvalidArgument(format!("failed to build TLS config: {e}")))?;
    Ok(Arc::new(cfg))
}
