use gl_proto::CodecError;

/// Anything that can go wrong in this crate.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CryptoError {
    /// Authentication failed: wrong key, or the data was altered.
    #[error("decryption failed")]
    Decrypt,
    /// The passphrase does not open the key store (or the store was altered).
    #[error("wrong passphrase")]
    WrongPassphrase,
    /// The key store is not in a format we understand.
    #[error("key store is damaged or from an unsupported version")]
    BadKeystore,
    /// A signature did not verify.
    #[error("invalid signature")]
    BadSignature,
    /// A public key is malformed or weak.
    #[error("invalid public key")]
    BadKey,
    /// The frame claims a different sender than the session's peer.
    #[error("frame is from a different sender")]
    WrongSender,
    /// The message was already decrypted, or its key has been discarded.
    #[error("message was already received")]
    Duplicate,
    /// A session-opening message was replayed.
    #[error("replayed session handshake")]
    Replay,
    /// The peer used a session we do not have.
    #[error("unknown session")]
    UnknownSession,
    /// The peer used a prekey we no longer have.
    #[error("unknown prekey {0}")]
    UnknownPrekey(u32),
    /// More messages were skipped than we are willing to track.
    #[error("too many skipped messages")]
    TooManySkipped,
    /// The sending chain is exhausted.
    #[error("message counter exhausted")]
    Exhausted,
    /// Padding is malformed.
    #[error("invalid padding")]
    BadPadding,
    /// The text is not a Ghostline contact card.
    #[error("not a valid contact card")]
    BadCard,
    /// The roster breaks a rule.
    #[error("invalid roster: {0}")]
    BadRoster(&'static str),
    /// Encoding or decoding failed.
    #[error(transparent)]
    Codec(#[from] CodecError),
}
