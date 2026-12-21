use gl_crypto::CryptoError;
use gl_store::StoreError;

/// Why something could not be done.
#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    /// Ghostline is locked.
    #[error("Ghostline is locked")]
    Locked,
    /// The core has shut down.
    #[error("Ghostline has shut down")]
    Stopped,
    /// The action makes no sense right now.
    #[error("{0}")]
    NotAllowed(&'static str),
    /// Unusable input.
    #[error("invalid {0}")]
    Invalid(&'static str),
    /// Could not use the network.
    #[error("network error: {0}")]
    Network(std::io::Error),
    /// Encryption, passphrase or contact card problem.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// Storage problem.
    #[error(transparent)]
    Store(StoreError),
}

impl From<StoreError> for CoreError {
    fn from(err: StoreError) -> Self {
        match err {
            StoreError::Locked => Self::Locked,
            err => Self::Store(err),
        }
    }
}

impl From<gl_proto::CodecError> for CoreError {
    fn from(err: gl_proto::CodecError) -> Self {
        Self::Crypto(err.into())
    }
}
