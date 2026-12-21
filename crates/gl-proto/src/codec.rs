use serde::{Serialize, de::DeserializeOwned};

/// Encoding, decoding or validation failure.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CodecError {
    /// The value could not be encoded.
    #[error("could not encode message")]
    Encode,
    /// The bytes are not a valid encoding of the expected type.
    #[error("malformed message")]
    Malformed,
    /// Bytes were left over after a complete value.
    #[error("trailing bytes after message")]
    Trailing,
    /// The frame uses a protocol version we do not speak.
    #[error("unsupported protocol version {0}")]
    Version(u8),
    /// The message is larger than the protocol allows.
    #[error("message too large")]
    TooLarge,
    /// A field is out of range.
    #[error("invalid field: {0}")]
    Invalid(&'static str),
}

/// Encode a value with postcard.
pub fn to_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, CodecError> {
    postcard::to_allocvec(value).map_err(|_| CodecError::Encode)
}

/// Decode a value, rejecting trailing bytes.
pub fn from_bytes<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, CodecError> {
    let (value, rest) = postcard::take_from_bytes(bytes).map_err(|_| CodecError::Malformed)?;
    if rest.is_empty() {
        Ok(value)
    } else {
        Err(CodecError::Trailing)
    }
}
