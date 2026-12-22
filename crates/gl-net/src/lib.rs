//! Ghostline networking: encrypted connections to contacts.
//!
//! [`Network`] listens, finds contacts on the LAN, keeps connections to them
//! open and reports [`NetEvent`]s. It does not understand the frames it
//! carries. Contacts are reached directly on the LAN if possible, and through Tor
//! otherwise.
#![forbid(unsafe_code)]

mod discovery;
mod link;
mod network;
mod tor;

pub use network::{NetConfig, NetContact, NetEvent, NetIdentity, NetTor, Network};
pub use tor::{Access, TorProgram, TorStatus, valid_bridge};
