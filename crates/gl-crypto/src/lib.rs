//! Ghostline cryptography. Pure functions and types, no I/O.
//!
//! The design is specified in `docs/PROTOCOL.md`. Everything fails closed: an
//! error means nothing was accepted and no state changed.
#![forbid(unsafe_code)]

mod atrest;
mod card;
mod channel;
mod discovery;
mod error;
mod identity;
mod keystore;
mod onion;
mod padding;
mod primitives;
mod ratchet;
mod roster;
mod session;

pub use atrest::{AtRestKeys, Purpose};
pub use card::{Card, valid_name};
pub use channel::{ChannelKey, Handshake, KemKeys, KemOffer, Opener, Sealer};
pub use discovery::{DISCOVERY_PERIOD_SECS, DiscoveryKey};
pub use error::CryptoError;
pub use identity::{Fingerprint, Identity, PeerKeys};
pub use keystore::{KdfParams, UnlockKey, create_keystore, unlock_keystore};
pub use onion::{OnionAuth, OnionKey};
pub use padding::{pad, unpad};
pub use primitives::random;
pub use roster::Roster;
pub use session::PeerSessions;

/// Root domain-separation label. Every KDF/signature label in the protocol is
/// derived from this so Ghostline keys can never be confused with another
/// application's.
pub const DOMAIN: &str = "Ghostline/v1";

/// Build a domain-separated label, e.g. `label("fp")` -> `"Ghostline/v1/fp"`.
pub fn label(purpose: &str) -> String {
    format!("{DOMAIN}/{purpose}")
}
