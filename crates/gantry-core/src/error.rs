use gantry_markings::MarkingsError;
use gantry_store::StoreError;
use thiserror::Error;

/// Unified error type for `gantry-core` orchestration operations.
// TRUSTED(core::convert::From<StoreError>): thiserror-derived error wrapper used only by unverified async orchestration code; never called by verified directional/SSRF predicates.
// TRUSTED(core::convert::From<MarkingsError>): thiserror-derived error wrapper used only by unverified async orchestration code; never called by verified directional/SSRF predicates.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("storage error: {0}")]
    Store(#[from] StoreError),

    #[error("classification error: {0}")]
    Markings(#[from] MarkingsError),

    #[error("invalid input: {0}")]
    InvalidInput(String),

    #[error("classification access denied: {0}")]
    ClassificationDenied(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("file size {size} exceeds maximum allowed size {max_size}")]
    FileTooLarge { size: u64, max_size: u64 },

    #[error("service error: {0}")]
    Service(String),

    /// There is no room for more work now. The same request can be sent again later.
    #[error("{0}")]
    Busy(String),

    #[error("workflow error: {0}")]
    Workflow(String),

    #[error("submission timed out waiting for completion")]
    Timeout,

    #[error("internal error: {0}")]
    Internal(String),
}

pub type CoreResult<T> = Result<T, CoreError>;
