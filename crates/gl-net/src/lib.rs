//! Ghostline networking.
//!
//! Phase 3 adds the LAN transport (WebSocket + mDNS) and the outbox drainer;
//! phase 4 adds the Tor transport behind a `TorBackend` trait.
#![forbid(unsafe_code)]

/// Which transports the user has enabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TransportMode {
    /// LAN only (mDNS discovery + direct WebSocket).
    Lan,
    /// Internet only (Tor onion service).
    Internet,
    /// Both; LAN is preferred when a peer is discovered locally.
    #[default]
    Both,
}

impl TransportMode {
    /// Whether LAN discovery/advertising should run.
    pub fn lan(self) -> bool {
        matches!(self, Self::Lan | Self::Both)
    }

    /// Whether the Tor transport should run.
    pub fn internet(self) -> bool {
        matches!(self, Self::Internet | Self::Both)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_mode_enables_both() {
        let m = TransportMode::default();
        assert!(m.lan() && m.internet());
        assert!(!TransportMode::Lan.internet());
    }
}
