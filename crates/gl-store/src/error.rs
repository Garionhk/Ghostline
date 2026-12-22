/// Storage failure.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// The operation needs the store to be unlocked.
    #[error("storage is locked")]
    Locked,
    /// Another Ghostline is using this data folder.
    #[error("this data folder is in use by another Ghostline")]
    InUse,
    /// The database was written by a newer Ghostline.
    #[error("this data was written by a newer version of Ghostline")]
    NewerVersion,
    /// No such row.
    #[error("not found")]
    NotFound,
    /// A contact with this identity already exists.
    #[error("contact already exists")]
    DuplicateContact,
    /// Another contact already uses this encryption key or address.
    #[error("the keys or the address belong to another contact")]
    KeyInUse,
    /// New keys belong to someone else than the stored contact.
    #[error("the keys belong to a different identity")]
    IdentityMismatch,
    /// Too many frames are waiting for an unlock.
    #[error("too many messages are waiting for unlock")]
    PendingFull,
    /// Attachment exceeds the protocol limit.
    #[error("file is too large")]
    TooLarge,
    /// Stored data does not make sense.
    #[error("stored data is damaged: {0}")]
    Damaged(&'static str),
    /// Database error.
    #[error("database error: {0}")]
    Sqlite(rusqlite::Error),
    /// File error.
    #[error("file error: {0}")]
    Io(#[from] std::io::Error),
    /// Encryption, decryption or verification error.
    #[error(transparent)]
    Crypto(#[from] gl_crypto::CryptoError),
}

impl From<rusqlite::Error> for StoreError {
    fn from(err: rusqlite::Error) -> Self {
        match err.sqlite_error_code() {
            Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked) => {
                Self::InUse
            }
            _ if matches!(err, rusqlite::Error::QueryReturnedNoRows) => Self::NotFound,
            _ => Self::Sqlite(err),
        }
    }
}

impl From<gl_proto::CodecError> for StoreError {
    fn from(err: gl_proto::CodecError) -> Self {
        Self::Crypto(err.into())
    }
}
