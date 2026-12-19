use thiserror::Error;

/// Unified error type for the mxshield engine.
#[derive(Debug, Error)]
pub enum MxShieldError {
    /// Failed to parse an email message or MIME structure.
    #[error("mime parse error: {0}")]
    MimeParse(String),

    /// Configuration loading or validation failed.
    #[error("configuration error: {0}")]
    Config(String),

    /// DNS resolution or network lookup failed.
    #[error("dns error: {0}")]
    Dns(String),

    /// Backing store (in-memory or Valkey/Redis) error.
    #[error("store error: {0}")]
    Store(String),

    /// External scanner (e.g. `ClamAV`) communication error.
    #[error("scanner error: {0}")]
    Scanner(String),

    /// Underlying I/O error.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}
