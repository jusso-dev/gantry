use thiserror::Error;

/// Unified error type for `gantry-store` filestore, datastore, query parser, and auth operations.
// TRUSTED(core::convert::From<rusqlite::Error>): thiserror-derived error wrapper used only by unverified datastore code; never called by verified filestore key predicates.
// TRUSTED(core::convert::From<r2d2::Error>): thiserror-derived error wrapper used only by unverified connection pool code; never called by verified filestore key predicates.
// TRUSTED(core::convert::From<serde_json::Error>): thiserror-derived error wrapper used only by unverified JSON serialization code; never called by verified filestore key predicates.
// TRUSTED(core::convert::From<std::io::Error>): thiserror-derived error wrapper used only by unverified filesystem I/O code; never called by verified filestore key predicates.
// TRUSTED(core::convert::From<gantry_markings::MarkingsError>): thiserror-derived error wrapper used only by unverified datastore classification lookups; never called by verified filestore key predicates.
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

    #[error("stored file is damaged: {0}")]
    Damaged(String),
}

pub type StoreResult<T> = Result<T, StoreError>;
