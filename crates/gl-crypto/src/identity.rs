//! The local user's keys, and verified public keys of peers.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use gl_proto::{KeyBundle, Signed, to_bytes};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256, Sha512};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    AtRestKeys, CryptoError, label,
    primitives::{Secret32, random},
};

const BUNDLE_LABEL: &str = "sign/bundle";

/// SHA-256 over a user's identity keys: the stable id of a contact.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Fingerprint(pub [u8; 32]);

impl std::fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

impl std::fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Fingerprint({self})")
    }
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct Prekey {
    id: u32,
    secret: Secret32,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct IdentitySecrets {
    signing: Secret32,
    dh: Secret32,
    /// Newest last; never empty.
    prekeys: Vec<Prekey>,
    /// Random key everything stored on disk is derived from.
    data: Secret32,
    /// 32 bytes; absent in identities made before phase 4.
    onion: Option<Vec<u8>>,
    name: String,
}

/// The unlocked local user. Private keys are wiped from memory on drop.
pub struct Identity {
    secrets: IdentitySecrets,
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Identity({})", self.keys().fingerprint())
    }
}

impl Identity {
    /// Create a new identity with fresh keys.
    pub fn generate(name: &str) -> Self {
        Self {
            secrets: IdentitySecrets {
                signing: Secret32::random(),
                dh: Secret32::random(),
                prekeys: vec![Prekey {
                    id: 1,
                    secret: Secret32::random(),
                }],
                data: Secret32::random(),
                onion: Some(random::<32>().to_vec()),
                name: name.to_owned(),
            },
        }
    }

    /// Display name shared in the contact card.
    pub fn name(&self) -> &str {
        &self.secrets.name
    }

    /// Change the display name.
    pub fn set_name(&mut self, name: &str) {
        self.secrets.name = name.to_owned();
    }

    /// Give an identity made before phase 4 an onion address. Returns whether
    /// that was needed; the identity must then be saved.
    pub fn ensure_onion(&mut self) -> bool {
        let missing = self.onion_seed().is_none();
        if missing {
            self.renew_onion();
        }
        missing
    }

    /// Move to a new onion address. The identity must then be saved.
    pub fn renew_onion(&mut self) {
        let new = random::<32>().to_vec();
        if let Some(mut old) = self.secrets.onion.replace(new) {
            old.zeroize();
        }
    }

    pub(crate) fn onion_seed(&self) -> Option<Secret32> {
        let seed = self.secrets.onion.as_deref()?;
        Some(Secret32(seed.try_into().ok()?))
    }

    /// Our own public keys.
    pub fn keys(&self) -> PeerKeys {
        let prekey = self.current_prekey();
        PeerKeys(KeyBundle {
            verify_key: self.signing_key().verifying_key().to_bytes(),
            dh_key: self.secrets.dh.public(),
            prekey_id: prekey.id,
            prekey: prekey.secret.public(),
        })
    }

    /// Our public keys, signed, ready to share.
    pub fn bundle(&self) -> Result<Signed<KeyBundle>, CryptoError> {
        self.sign(BUNDLE_LABEL, &self.keys().0)
    }

    /// Start using a new prekey, keeping the `keep` most recent old ones so
    /// peers holding an older card can still open a session.
    pub fn rotate_prekey(&mut self, keep: usize) {
        let id = self.current_prekey().id.wrapping_add(1);
        let excess = self.secrets.prekeys.len().saturating_sub(keep);
        self.secrets.prekeys.drain(..excess);
        self.secrets.prekeys.push(Prekey {
            id,
            secret: Secret32::random(),
        });
    }

    /// Keys for encrypting local storage.
    pub fn at_rest_keys(&self) -> AtRestKeys {
        AtRestKeys::derive(&self.secrets.data)
    }

    pub(crate) fn sign<T: Serialize + DeserializeOwned>(
        &self,
        purpose: &str,
        body: &T,
    ) -> Result<Signed<T>, CryptoError> {
        let payload = to_bytes(body)?;
        let sig = self.signing_key().sign(&signed_message(purpose, &payload));
        Ok(Signed::from_parts(payload, sig.to_bytes()))
    }

    pub(crate) fn dh_secret(&self) -> &Secret32 {
        &self.secrets.dh
    }

    pub(crate) fn prekey(&self, id: u32) -> Option<&Secret32> {
        let prekey = self.secrets.prekeys.iter().find(|p| p.id == id)?;
        Some(&prekey.secret)
    }

    fn current_prekey(&self) -> &Prekey {
        self.secrets.prekeys.last().expect("never empty")
    }

    fn signing_key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.secrets.signing.0)
    }

    pub(crate) fn to_secret_bytes(&self) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        Ok(Zeroizing::new(to_bytes(&self.secrets)?))
    }

    pub(crate) fn from_secret_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let secrets: IdentitySecrets = gl_proto::from_bytes(bytes)?;
        if secrets.prekeys.is_empty() {
            return Err(CryptoError::BadKeystore);
        }
        Ok(Self { secrets })
    }
}

fn signed_message(purpose: &str, payload: &[u8]) -> Vec<u8> {
    // The zero byte ends the label, so no label can run into a payload.
    [label(purpose).as_bytes(), &[0], payload].concat()
}

/// Check a signature and only then decode the payload.
pub(crate) fn verify<T: DeserializeOwned>(
    purpose: &str,
    signer: &[u8; 32],
    signed: &Signed<T>,
) -> Result<T, CryptoError> {
    let key = VerifyingKey::from_bytes(signer).map_err(|_| CryptoError::BadKey)?;
    key.verify_strict(
        &signed_message(purpose, &signed.payload),
        &Signature::from_bytes(&signed.sig),
    )
    .map_err(|_| CryptoError::BadSignature)?;
    Ok(signed.peek()?)
}

/// A user's public keys whose signature has been checked.
///
/// This proves the keys belong together, not who owns them; users confirm that
/// by comparing [`PeerKeys::safety_number`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerKeys(KeyBundle);

impl PeerKeys {
    /// Verify a bundle received from anywhere.
    pub fn verify(signed: &Signed<KeyBundle>) -> Result<Self, CryptoError> {
        let claimed = signed.peek()?;
        verify(BUNDLE_LABEL, &claimed.verify_key, signed).map(Self)
    }

    /// The verified keys.
    pub fn bundle(&self) -> &KeyBundle {
        &self.0
    }

    /// Whether both belong to the same identity (prekeys may differ). Check
    /// this before replacing a contact's stored keys with an update.
    pub fn same_identity(&self, other: &Self) -> bool {
        self.0.verify_key == other.0.verify_key && self.0.dh_key == other.0.dh_key
    }

    /// Stable contact id.
    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint(
            Sha256::new_with_prefix(label("fingerprint"))
                .chain_update(self.0.verify_key)
                .chain_update(self.0.dh_key)
                .finalize()
                .into(),
        )
    }

    /// Sixty digits in groups of five, for users to compare in person.
    pub fn safety_number(&self) -> String {
        let hash = Sha512::new_with_prefix(label("safety-number"))
            .chain_update(self.0.verify_key)
            .chain_update(self.0.dh_key)
            .finalize();
        let groups: Vec<String> = hash
            .as_chunks::<5>()
            .0
            .iter()
            .take(12)
            .map(|chunk| {
                let n = chunk.iter().fold(0u64, |n, &b| n << 8 | u64::from(b));
                format!("{:05}", n % 100_000)
            })
            .collect();
        groups.join(" ")
    }
}
