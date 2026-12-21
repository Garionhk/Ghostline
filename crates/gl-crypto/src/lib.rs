//! Ghostline cryptography. Pure functions and types, no I/O.
//!
//! Phase 1 fills this crate in: identity keys, the Argon2id key store, at-rest
//! keys, signed contact cards, fingerprints, the X3DH-lite bootstrap, the Double
//! Ratchet, plaintext padding and signed group rosters. See `docs/PROTOCOL.md`.
#![forbid(unsafe_code)]

/// Root domain-separation label. Every KDF/signature label in the protocol is
/// derived from this so Ghostline keys can never be confused with another
/// application's.
pub const DOMAIN: &str = "Ghostline/v1";

/// Build a domain-separated label, e.g. `label("fp")` -> `"Ghostline/v1/fp"`.
pub fn label(purpose: &str) -> String {
    format!("{DOMAIN}/{purpose}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_are_domain_separated() {
        assert_eq!(label("fp"), "Ghostline/v1/fp");
        assert_ne!(label("atrest/messages"), label("atrest/files"));
    }
}
