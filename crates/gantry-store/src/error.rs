use thiserror::Error;

/// Unified error type for `gantry-store` filestore, datastore, query parser, and auth operations.
#[derive(Debug, Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Database(#[from] rusqlite::Error),

    #[error("connection pool error: {0}")]
    Pool(#[from] r2d2::Error),

    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("classification error: {0}")]
    Markings(#[from] gantry_markings::MarkingsError),

    #[error("invalid query: {0}")]
    InvalidQuery(String),

    #[error("invalid key: {0}")]
    InvalidKey(String),

    #[error("invalid index: {0}")]
    InvalidIndex(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("conflict: {0}")]
    Conflict(String),

    #[error("crypto error: {0}")]
    Crypto(String),
}

pub type StoreResult<T> = Result<T, StoreError>;
