//! Tor onion-service keys and addresses (version 3).

use data_encoding::{BASE32_NOPAD, BASE64};
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha512};
use sha3::Sha3_256;
use zeroize::Zeroizing;

use crate::{Identity, primitives::Secret32};

const VERSION: u8 = 3;

/// The key of our onion service, in the form tor wants it. Wiped on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct OnionKey {
    address: String,
    secret: Zeroizing<String>,
}

impl std::fmt::Debug for OnionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "OnionKey({})", self.address)
    }
}

impl OnionKey {
    fn new(seed: &Secret32) -> Self {
        // Tor takes the expanded key of RFC 8032 section 5.1.5.
        let mut expanded = Zeroizing::new(<[u8; 64]>::from(Sha512::digest(seed.0)));
        expanded[0] &= 0xF8;
        expanded[31] &= 0x3F;
        expanded[31] |= 0x40;
        Self {
            address: address(&SigningKey::from_bytes(&seed.0).verifying_key().to_bytes()),
            secret: Zeroizing::new(BASE64.encode(expanded.as_slice())),
        }
    }

    /// `<56 characters>.onion`
    pub fn address(&self) -> &str {
        &self.address
    }

    /// Key blob for tor's `ADD_ONION ED25519-V3:` command.
    pub fn secret(&self) -> &str {
        &self.secret
    }
}

impl Identity {
    /// Our onion-service key. The address never changes.
    pub fn onion(&self) -> Option<OnionKey> {
        self.onion_seed().map(|seed| OnionKey::new(&seed))
    }
}

fn checksum(key: &[u8]) -> [u8; 2] {
    let hash = Sha3_256::new_with_prefix(b".onion checksum")
        .chain_update(key)
        .chain_update([VERSION])
        .finalize();
    [hash[0], hash[1]]
}

fn address(key: &[u8; 32]) -> String {
    let bytes = [&key[..], &checksum(key), &[VERSION]].concat();
    format!("{}.onion", BASE32_NOPAD.encode(&bytes).to_lowercase())
}

/// Whether this is a well-formed address, including its checksum.
pub(crate) fn valid_onion(address: &str) -> bool {
    let Some(host) = address.strip_suffix(".onion") else {
        return false;
    };
    if host.len() != 56 || host.bytes().any(|b| b.is_ascii_uppercase()) {
        return false;
    }
    let bytes = BASE32_NOPAD.decode(host.to_uppercase().as_bytes());
    bytes.is_ok_and(|b| b.len() == 35 && b[34] == VERSION && b[32..34] == checksum(&b[..32]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_addresses_are_valid() {
        // The Tor Project's and DuckDuckGo's onion sites.
        for site in [
            "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion",
            "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion",
        ] {
            assert!(valid_onion(site), "{site}");
            assert!(!valid_onion(&site.replacen('g', "h", 1)));
            assert!(!valid_onion(&site.to_uppercase()));
        }
    }

    #[test]
    fn our_address_is_valid_and_stable() {
        let key = OnionKey::new(&Secret32([7; 32]));
        assert!(valid_onion(key.address()));
        assert_eq!(key, OnionKey::new(&Secret32([7; 32])));
        assert_eq!(BASE64.decode(key.secret().as_bytes()).unwrap().len(), 64);
        assert!(!format!("{key:?}").contains(key.secret()));
    }
}
