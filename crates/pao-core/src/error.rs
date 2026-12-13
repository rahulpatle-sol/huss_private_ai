use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("wrong passphrase or corrupted vault")]
    BadPassphrase,
    #[error("record not found: {0}")]
    NotFound(String),
    #[error("decryption failed (tampered, moved or wrong key)")]
    Decrypt,
    #[error("unknown domain: {0} (expected 'personal' or 'work')")]
    BadDomain(String),
    #[error("consent denied: {0}")]
    Denied(String),
    #[error("unknown pending request or release id: {0}")]
    UnknownId(String),
    #[error("policy: {0}")]
    Policy(String),
    #[error("network: {0}")]
    Http(String),
    #[error("invalid input: {0}")]
    Input(String),
    #[error("crypto error: {0}")]
    Crypto(String),
    #[error("storage error: {0}")]
    Storage(#[from] rusqlite::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}
