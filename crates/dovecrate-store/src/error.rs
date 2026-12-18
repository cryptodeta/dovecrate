use thiserror::Error;

/// Result alias for storage operations.
pub type StoreResult<T> = Result<T, StoreError>;

/// Errors returned by `MailStore` and `BlobStore` implementations.
#[derive(Debug, Error)]
pub enum StoreError {
    #[error("account not found: {0}")]
    AccountNotFound(String),

    #[error("mailbox not found: {0}")]
    MailboxNotFound(String),

    #[error("mailbox already exists: {0}")]
    MailboxAlreadyExists(String),

    #[error("message not found: uid {0}")]
    MessageNotFound(u32),

    #[error("message not found by id: {0}")]
    MessageIdNotFound(String),

    #[error("blob not found: {0}")]
    BlobNotFound(String),

    #[error("quota exceeded: used {used} + requested {requested} > limit {limit}")]
    QuotaExceeded {
        used: u64,
        requested: u64,
        limit: u64,
    },

    #[error("permission denied: {0}")]
    PermissionDenied(String),

    #[error("script not found: {0}")]
    ScriptNotFound(String),

    #[error("script already exists: {0}")]
    ScriptAlreadyExists(String),

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("database error: {0}")]
    Database(String),

    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
}

impl From<sqlx::Error> for StoreError {
    fn from(err: sqlx::Error) -> Self {
        Self::Database(err.to_string())
    }
}
