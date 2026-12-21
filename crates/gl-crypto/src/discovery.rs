//! LAN discovery tags that only contacts can recognise.

use crate::{
    PeerKeys,
    primitives::{Secret32, hkdf32, hmac},
};

/// How long one tag stays in use.
pub const DISCOVERY_PERIOD_SECS: u64 = 3600;

/// Derives a user's rotating LAN tag. Computable by anyone who has the user's
/// contact card or shares a group with them, and by nobody else.
#[derive(Debug, Clone)]
pub struct DiscoveryKey(Secret32);

impl DiscoveryKey {
    /// Key for a user (ourselves or a contact).
    pub fn new(keys: &PeerKeys) -> Self {
        let bundle = keys.bundle();
        let ikm = [bundle.verify_key, bundle.dh_key].concat();
        Self(hkdf32(&[], &ikm, "discovery"))
    }

    /// The tag to advertise at `now` (Unix seconds).
    pub fn tag(&self, now: u64) -> [u8; 16] {
        self.tag_for(now / DISCOVERY_PERIOD_SECS)
    }

    /// Whether `tag` is this user's, allowing for clocks one period apart.
    pub fn matches(&self, tag: &[u8; 16], now: u64) -> bool {
        let period = now / DISCOVERY_PERIOD_SECS;
        (period.saturating_sub(1)..=period.saturating_add(1)).any(|p| self.tag_for(p) == *tag)
    }

    fn tag_for(&self, period: u64) -> [u8; 16] {
        let mut tag = [0; 16];
        tag.copy_from_slice(&hmac(&self.0, &period.to_be_bytes()).0[..16]);
        tag
    }
}
