//! Bodies that travel with an Ed25519 signature.

use std::marker::PhantomData;

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_big_array::BigArray;

use crate::{CodecError, GroupId, from_bytes};

/// An encoded `T` and a signature over exactly those bytes.
///
/// The payload stays encoded so a verifier checks the bytes the signer signed
/// and never has to re-create them. Use `gl-crypto` to verify; [`Signed::peek`]
/// decodes without checking anything.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(bound = "")]
pub struct Signed<T> {
    /// Postcard encoding of `T`.
    #[serde(with = "serde_bytes")]
    pub payload: Vec<u8>,
    /// Ed25519 signature over the type's domain label and `payload`.
    #[serde(with = "BigArray")]
    pub sig: [u8; 64],
    #[serde(skip)]
    marker: PhantomData<fn() -> T>,
}

impl<T: DeserializeOwned> Signed<T> {
    /// Combine an encoded payload with its signature.
    pub fn from_parts(payload: Vec<u8>, sig: [u8; 64]) -> Self {
        Self {
            payload,
            sig,
            marker: PhantomData,
        }
    }

    /// Decode the payload WITHOUT verifying the signature.
    pub fn peek(&self) -> Result<T, CodecError> {
        from_bytes(&self.payload)
    }
}

/// A user's public keys, signed by `verify_key`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyBundle {
    /// Ed25519 identity key.
    pub verify_key: [u8; 32],
    /// X25519 identity key.
    pub dh_key: [u8; 32],
    /// Identifies `prekey` among the owner's current and past prekeys.
    pub prekey_id: u32,
    /// X25519 prekey used to start sessions.
    pub prekey: [u8; 32],
}

/// Contact card contents, signed by the key inside `bundle`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardBody {
    /// Display name chosen by the owner.
    pub name: String,
    /// The owner's signed keys.
    pub bundle: Signed<KeyBundle>,
    /// `<56 characters>.onion`, if the owner is reachable over Tor.
    pub onion: Option<String>,
}

/// One member of a group. Addresses are deliberately absent: only the admin
/// knows how to reach each member.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RosterMember {
    /// Name as the admin knows it.
    pub name: String,
    /// Keys signed by the member, so the admin cannot alter them.
    pub bundle: Signed<KeyBundle>,
    /// Unix seconds.
    pub joined_ts: u64,
}

/// Group membership, signed by the admin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RosterBody {
    /// Random group identifier.
    pub group: GroupId,
    /// Group name.
    pub name: String,
    /// Admin's Ed25519 key; also present among `members`.
    pub admin: [u8; 32],
    /// Increases with every change.
    pub epoch: u64,
    /// Active members, admin included.
    pub members: Vec<RosterMember>,
}
