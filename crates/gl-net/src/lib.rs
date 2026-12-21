//! Ghostline networking: encrypted connections to contacts.
//!
//! [`Network`] listens, finds contacts on the LAN, keeps connections to them
//! open and reports [`NetEvent`]s. It does not understand the frames it
//! carries. Phase 4 adds Tor as another way to reach the same listener.
#![forbid(unsafe_code)]

mod discovery;
mod link;
mod network;

pub use network::{NetConfig, NetEvent, NetIdentity, Network};
