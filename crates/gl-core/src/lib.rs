//! Ghostline application core, independent of any UI toolkit.
//!
//! [`Core`] runs everything in the background. A UI calls [`Engine`] methods
//! through [`Core::call`] and listens for [`Event`]s, so the same core can back
//! the desktop app, the command-line peer and (later) Android.
#![forbid(unsafe_code)]

mod core;
mod engine;
mod error;
mod event;
mod groups;
mod metadata;
mod passphrase;
pub mod paths;
mod work;

pub use crate::core::Core;
pub use engine::Engine;
pub use error::CoreError;
pub use event::Event;
pub use passphrase::{MIN_PASSPHRASE, passphrase_is_strong};
// What a UI needs to work with the core.
pub use gl_crypto::{CryptoError, KdfParams};
pub use gl_net::{NetConfig, NetEvent, TorProgram, TorStatus};
pub use gl_proto::{MediaInfo, MediaKind, Proxy, ProxyKind};
pub use gl_store::{
    Body, Contact, ContactId, ContactSource, Group, GroupKey, GroupStatus, Hold, Message,
    MessageKey, Settings, Status, Store, StoreError, Thread,
};

/// Application name used for windows, data directories and logs.
pub const APP_NAME: &str = "Ghostline";

/// Crate version, shared by every binary.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
