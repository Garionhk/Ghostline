use gl_net::TorStatus;
use gl_store::{ContactId, GroupKey, MessageKey, Thread};

/// Something a UI may want to show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A message, ours or theirs, was added to a conversation. Attachments are
    /// reported once complete.
    Message(Thread, MessageKey),
    /// An attachment is arriving: how many bytes of it we have. The first
    /// report, with none, is its announcement.
    Receiving(MessageKey, u64),
    /// The delivery state of one of our messages changed.
    MessageChanged(MessageKey),
    /// Messages were deleted or expired.
    MessagesDeleted,
    /// A contact came online or went offline.
    Presence(ContactId, bool),
    /// A contact was added, changed or removed.
    ContactChanged(ContactId),
    /// A group was added, changed or removed.
    GroupChanged(GroupKey),
    /// Tor's state changed.
    Tor(TorStatus),
    /// Content can be read now.
    Unlocked,
    /// Keys were forgotten.
    Locked,
    /// All data was destroyed.
    Wiped,
}
