use thiserror::Error;

/// Result alias for store operations.
pub type StoreResult<T> = Result<T, StoreError>;

/// Errors returned by [`crate::MailStore`] and [`crate::BlobStore`].
#[derive(Debug, Error)]
pub enum StoreError {
    #[error("account not found: {0}")]
    AccountNotFound(String),

    #[error("authentication failed for account: {0}")]
    AuthenticationFailed(String),

    #[error("mailbox not found: {0}")]
    MailboxNotFound(String),

    #[error("mailbox already exists: {0}")]
    MailboxAlreadyExists(String),

    #[error("mailbox cannot be deleted: {0}")]
    ProtectedMailbox(String),

    #[error("message not found: uid {0}")]
    MessageNotFound(u32),

    #[error("blob not found: {0}")]
    BlobNotFound(String),

    #[error("quota exceeded: used {used} + incoming {incoming} > limit {limit}")]
    QuotaExceeded {
        used: u64,
        incoming: u64,
        limit: u64,
    },

    #[error("sieve script not found: {0}")]
    SieveScriptNotFound(String),

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}
