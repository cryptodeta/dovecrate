use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use dovecrate_store::DEFAULT_QUOTA_BYTES;
use serde::Deserialize;

/// Root configuration loaded from `dovecrate.toml`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub storage: StorageConfig,
    #[serde(default)]
    pub imap: ImapSection,
    #[serde(default)]
    pub lmtp: LmtpSection,
    #[serde(default)]
    pub managesieve: ManageSieveSection,
    #[serde(default)]
    pub jmap: JmapSection,
    #[serde(default)]
    pub accounts: Vec<BootstrapAccount>,
}

impl Config {
    /// Loads configuration from a TOML file, or returns defaults if `path` is `None`.
    pub fn load(path: Option<&Path>) -> Result<Self, Box<dyn std::error::Error>> {
        match path {
            Some(p) => {
                let raw = std::fs::read_to_string(p)?;
                let cfg: Self = toml::from_str(&raw)?;
                Ok(cfg)
            }
            None => Ok(Self::default()),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct StorageConfig {
    #[serde(default = "default_blob_dir")]
    pub blob_dir: PathBuf,
    #[serde(default = "default_fts_dir")]
    pub fts_dir: PathBuf,
    #[serde(default)]
    pub postgres_url: Option<String>,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            blob_dir: default_blob_dir(),
            fts_dir: default_fts_dir(),
            postgres_url: None,
        }
    }
}

fn default_blob_dir() -> PathBuf {
    PathBuf::from("./data/blobs")
}

fn default_fts_dir() -> PathBuf {
    PathBuf::from("./data/fts")
}

#[derive(Debug, Clone, Deserialize)]
pub struct ImapSection {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_imap_addr")]
    pub bind_addr: SocketAddr,
    #[serde(default = "default_imap_greeting")]
    pub greeting: String,
}

impl Default for ImapSection {
    fn default() -> Self {
        Self {
            enabled: true,
            bind_addr: default_imap_addr(),
            greeting: default_imap_greeting(),
        }
    }
}

fn default_imap_addr() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 1143))
}

fn default_imap_greeting() -> String {
    "dovecrate IMAP4rev2 ready".into()
}

#[derive(Debug, Clone, Deserialize)]
pub struct LmtpSection {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_lmtp_addr")]
    pub bind_addr: SocketAddr,
    #[serde(default = "default_hostname")]
    pub hostname: String,
    #[serde(default = "default_max_msg_size")]
    pub max_message_size: usize,
}

impl Default for LmtpSection {
    fn default() -> Self {
        Self {
            enabled: true,
            bind_addr: default_lmtp_addr(),
            hostname: default_hostname(),
            max_message_size: default_max_msg_size(),
        }
    }
}

fn default_lmtp_addr() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 2424))
}

fn default_hostname() -> String {
    "localhost".into()
}

fn default_max_msg_size() -> usize {
    50 * 1024 * 1024
}

#[derive(Debug, Clone, Deserialize)]
pub struct ManageSieveSection {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_sieve_addr")]
    pub bind_addr: SocketAddr,
}

impl Default for ManageSieveSection {
    fn default() -> Self {
        Self {
            enabled: true,
            bind_addr: default_sieve_addr(),
        }
    }
}

fn default_sieve_addr() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 4190))
}

#[derive(Debug, Clone, Deserialize)]
pub struct JmapSection {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_jmap_addr")]
    pub bind_addr: SocketAddr,
    #[serde(default = "default_jmap_base_url")]
    pub base_url: String,
}

impl Default for JmapSection {
    fn default() -> Self {
        Self {
            enabled: true,
            bind_addr: default_jmap_addr(),
            base_url: default_jmap_base_url(),
        }
    }
}

fn default_jmap_addr() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 8080))
}

fn default_jmap_base_url() -> String {
    "http://127.0.0.1:8080".into()
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
pub struct BootstrapAccount {
    pub email: String,
    pub password: String,
    #[serde(default = "default_quota")]
    pub quota_bytes: u64,
}

fn default_quota() -> u64 {
    DEFAULT_QUOTA_BYTES
}
