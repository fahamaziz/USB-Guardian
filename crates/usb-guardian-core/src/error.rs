//! Typed error definitions for USB Guardian core operations.

use thiserror::Error;

/// Unified error type returned by `usb-guardian-core` operations.
#[derive(Debug, Error)]
pub enum GuardianError {
    /// Failed to read or write persistent storage or audit log files.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Failed to serialize or deserialize JSON state or audit entries.
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    /// Requested device identifier does not exist in active state.
    #[error("device not found: {0}")]
    DeviceNotFound(String),

    /// Requested rule identifier does not exist in the rule store.
    #[error("rule not found: {0}")]
    RuleNotFound(String),

    /// Permission request failed validation checks.
    #[error("invalid permission request: {0}")]
    InvalidPermission(String),

    /// Attempted a mutation on a read-only host device while no privileged backend is active.
    #[error(
        "operation not permitted on read-only host device without an active privileged daemon"
    )]
    ReadOnlyHostDevice,

    /// Unable to resolve a platform configuration/data directory.
    #[error("could not determine application data directory")]
    MissingDataDirectory,
}

/// Convenience result alias using [`GuardianError`].
pub type Result<T> = std::result::Result<T, GuardianError>;
