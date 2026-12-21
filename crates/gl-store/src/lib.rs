//! Ghostline local storage.
//!
//! Phase 2 fills this crate in: the SQLite schema and migrations, encrypted
//! columns, outbox, ratchet sessions, groups, attachments, secure delete and
//! panic wipe.
#![forbid(unsafe_code)]

/// File name of the SQLite database inside the data directory.
pub const DB_FILE_NAME: &str = "ghostline.sqlite3";

/// Sub-directory (inside the data directory) holding encrypted attachments.
pub const ATTACHMENTS_DIR: &str = "attachments";
