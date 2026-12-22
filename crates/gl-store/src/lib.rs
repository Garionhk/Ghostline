//! Ghostline local storage: an SQLite database plus encrypted attachment files.
//!
//! Everything a user wrote or received, and who they talk to, is encrypted
//! before it reaches the disk. See `docs/STORAGE.md` for what stays visible.
//!
//! A [`Store`] starts locked. While locked it can hold incoming frames, purge
//! expired messages and wipe itself; everything else needs [`Store::unlock`].
#![forbid(unsafe_code)]

mod contacts;
mod error;
mod files;
mod groups;
mod messages;
mod outbox;
mod schema;
mod settings;
mod store;

pub use contacts::{Contact, ContactId, ContactSource, NewContact};
pub use error::StoreError;
pub use files::FileId;
pub use groups::{Group, GroupKey, GroupStatus};
pub use messages::{
    Body, ChunkOutcome, Hold, Known, Message, MessageKey, NewMessage, Status, Thread,
};
pub use outbox::{NewOutboxEntry, OutboxEntry, OutboxId, OutboxItem};
pub use settings::Settings;
pub use store::{PendingFrame, Store};

/// File name of the SQLite database inside the data directory.
pub const DB_FILE_NAME: &str = "ghostline.sqlite3";

/// Sub-directory (inside the data directory) holding encrypted attachments.
pub const ATTACHMENTS_DIR: &str = "attachments";
