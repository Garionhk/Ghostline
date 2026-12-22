//! The plaintext carried inside an encrypted frame.

use serde::{Deserialize, Serialize};

use crate::{
    CHUNK_SIZE, CodecError, KeyBundle, MAX_ATTACHMENT_SIZE, MAX_NAME_LEN, RosterBody, Signed,
    from_bytes, to_bytes,
};

/// Random message identifier.
pub type MsgId = [u8; 16];
/// Random group identifier.
pub type GroupId = [u8; 16];

/// A decrypted message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    /// Unique per message; used for receipts and duplicate suppression.
    pub id: MsgId,
    /// Sender's clock, Unix seconds.
    pub ts: u64,
    /// Disappearing-message lifetime in seconds.
    pub ttl: Option<u32>,
    /// Set when the message belongs to a group thread.
    pub group: Option<GroupId>,
    /// What the message says.
    pub content: Content,
}

/// Message kinds. Append only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Content {
    /// A text message.
    Text(String),
    /// Announces an attachment; its bytes follow as [`Content::Chunk`]s.
    Media(MediaInfo),
    /// One slice of an attachment.
    Chunk {
        /// Id of the announcing [`Content::Media`] message.
        parent: MsgId,
        /// Zero-based position.
        index: u32,
        /// Raw bytes, at most [`CHUNK_SIZE`].
        #[serde(with = "serde_bytes")]
        data: Vec<u8>,
    },
    /// Confirms delivery of a message.
    Receipt(MsgId),
    /// The sender rotated their prekey.
    KeyUpdate(Signed<KeyBundle>),
    /// Admin invites the recipient to a group.
    GroupInvite(Signed<RosterBody>),
    /// Recipient accepts an invite.
    GroupAccept(GroupId),
    /// Recipient declines an invite.
    GroupDecline(GroupId),
    /// Admin publishes a new roster.
    GroupRoster(Signed<RosterBody>),
    /// A member leaves.
    GroupLeave(GroupId),
    /// Asks the admin to forward a frame the admin cannot read.
    GroupRelay {
        /// Group both ends belong to.
        group: GroupId,
        /// Recipient's Ed25519 identity key.
        to: [u8; 32],
        /// Encoded [`crate::Frame`] for the recipient.
        #[serde(with = "serde_bytes")]
        frame: Vec<u8>,
    },
    /// The admin passes on a frame from another member.
    GroupForward {
        /// Group both ends belong to.
        group: GroupId,
        /// Encoded [`crate::Frame`] from the author.
        #[serde(with = "serde_bytes")]
        frame: Vec<u8>,
    },
    /// The recipient has not agreed to an attachment yet: keep its chunks until
    /// [`Content::MediaSend`]. This and what follows is understood by peers
    /// with [`crate::FEATURE_HOLD`].
    MediaHold(MsgId),
    /// The recipient wants an attachment that was put on hold.
    MediaSend(MsgId),
    /// The recipient does not want an attachment.
    MediaDecline(MsgId),
}

/// How an attachment is presented.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MediaKind {
    /// Shown inline.
    Image,
    /// Played in the app.
    Audio,
    /// Offered for saving.
    File,
}

/// Attachment description.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaInfo {
    /// Presentation hint.
    pub kind: MediaKind,
    /// Original file name, without any directory.
    pub filename: String,
    /// MIME type.
    pub mime: String,
    /// Size in bytes.
    pub size: u64,
    /// SHA-256 of the whole file.
    pub sha256: [u8; 32],
}

/// Characters that make text look different from what it is, for example by
/// showing `gpj.exe` as `exe.jpg`.
pub fn is_deceptive(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{2028}' | '\u{2029}'
        )
        || matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// A file name without characters that could disguise it.
pub fn honest_file_name(name: &str) -> String {
    let name: String = name.chars().filter(|c| !is_deceptive(*c)).collect();
    match name.trim() {
        "" => "file".into(),
        _ => name,
    }
}

impl MediaInfo {
    /// Number of chunks that make up the file (none if it is empty).
    pub fn chunks(&self) -> u32 {
        u32::try_from(self.size.div_ceil(CHUNK_SIZE as u64)).unwrap_or(u32::MAX)
    }

    fn validate(&self) -> Result<(), CodecError> {
        if self.size > MAX_ATTACHMENT_SIZE {
            return Err(CodecError::TooLarge);
        }
        let name = &self.filename;
        if name.is_empty()
            || name.len() > MAX_NAME_LEN
            || name == "."
            || name == ".."
            || name.contains(['/', '\\', ':'])
            || name.chars().any(is_deceptive)
        {
            return Err(CodecError::Invalid("filename"));
        }
        if self.mime.len() > MAX_NAME_LEN {
            return Err(CodecError::Invalid("mime"));
        }
        Ok(())
    }
}

impl Envelope {
    /// Validate and encode.
    pub fn encode(&self) -> Result<Vec<u8>, CodecError> {
        self.validate()?;
        to_bytes(self)
    }

    /// Decode and validate. Signed contents are NOT verified here.
    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        let mut envelope: Self = from_bytes(bytes)?;
        if let Content::Media(info) = &mut envelope.content {
            // Not refused: older versions send such names in good faith.
            info.filename = honest_file_name(&info.filename);
        }
        envelope.validate()?;
        Ok(envelope)
    }

    fn validate(&self) -> Result<(), CodecError> {
        match &self.content {
            Content::Media(info) => info.validate(),
            Content::Chunk { data, .. } if data.is_empty() || data.len() > CHUNK_SIZE => {
                Err(CodecError::Invalid("chunk size"))
            }
            _ => Ok(()),
        }
    }
}
