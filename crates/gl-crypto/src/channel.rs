//! Encrypted connections between two devices.
//!
//! This is the Noise protocol (<https://noiseprotocol.org/>), pattern XK: the
//! caller already knows who it is calling, and tells only them who it is. It
//! hides who is talking from the local network. Messages inside are encrypted
//! again end to end.
//!
//! Once connected, both sides agree on a second key with ML-KEM-768 (FIPS 203)
//! and encrypt everything with that as well. Someone who records the traffic
//! today would have to break both to read it with a quantum computer later.

use std::sync::Arc;

use ml_kem::{
    Ciphertext, DecapsulationKey, EncapsulationKey, MlKem768,
    kem::{Decapsulate, Encapsulate, Kem, KeyExport, TryKeyInit},
};
use sha2::{Digest, Sha256};
use snow::{Builder, HandshakeState, StatelessTransportState};
use zeroize::Zeroizing;

use crate::{
    CryptoError, Identity, PeerKeys, label,
    primitives::{Secret32, hkdf32, open, seal},
};

const PATTERN: &str = "Noise_XK_25519_ChaChaPoly_SHA256";
const TAG: usize = 16;
/// Largest encrypted unit.
const MAX_MESSAGE: usize = 65535;

/// The key that proves our identity on connections. Wiped on drop.
#[derive(Debug, Clone)]
pub struct ChannelKey(pub(crate) Secret32);

impl Identity {
    /// Key for answering and making connections.
    pub fn channel_key(&self) -> ChannelKey {
        ChannelKey(self.dh_secret().clone())
    }
}

/// A connection being set up. The caller writes first, then both take turns
/// until [`Handshake::is_finished`].
pub struct Handshake(Box<HandshakeState>);

impl std::fmt::Debug for Handshake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Handshake(..)")
    }
}

impl Handshake {
    /// Call `peer`. Fails later if anyone else answers.
    pub fn call(key: &ChannelKey, peer: &PeerKeys) -> Result<Self, CryptoError> {
        Self::new(key, Some(&peer.bundle().dh_key))
    }

    /// Answer a call from someone not known yet.
    pub fn answer(key: &ChannelKey) -> Result<Self, CryptoError> {
        Self::new(key, None)
    }

    fn new(key: &ChannelKey, peer: Option<&[u8; 32]>) -> Result<Self, CryptoError> {
        let prologue = label("channel");
        let build = || {
            let builder = Builder::new(PATTERN.parse()?)
                .local_private_key(&key.0.0)?
                .prologue(prologue.as_bytes())?;
            match peer {
                Some(peer) => builder.remote_public_key(peer)?.build_initiator(),
                None => builder.build_responder(),
            }
        };
        let state = build().map_err(|_| CryptoError::BadKey)?;
        Ok(Self(Box::new(state)))
    }

    /// Whether we send the next handshake message.
    pub fn is_my_turn(&self) -> bool {
        self.0.is_my_turn()
    }

    /// Whether the handshake is complete.
    pub fn is_finished(&self) -> bool {
        self.0.is_handshake_finished()
    }

    /// Produce the next handshake message.
    pub fn write(&mut self) -> Result<Vec<u8>, CryptoError> {
        let mut out = vec![0; 256];
        let len = self
            .0
            .write_message(&[], &mut out)
            .map_err(|_| CryptoError::Decrypt)?;
        out.truncate(len);
        Ok(out)
    }

    /// Process the peer's handshake message.
    pub fn read(&mut self, message: &[u8]) -> Result<(), CryptoError> {
        let mut payload = vec![0; MAX_MESSAGE];
        let len = self
            .0
            .read_message(message, &mut payload)
            .map_err(|_| CryptoError::Decrypt)?;
        if len > 0 {
            return Err(CryptoError::Decrypt);
        }
        Ok(())
    }

    /// The other side's proven X25519 identity key and the two directions of
    /// the connection.
    pub fn finish(self) -> Result<([u8; 32], Sealer, Opener), CryptoError> {
        let peer = self
            .0
            .get_remote_static()
            .and_then(|key| key.try_into().ok())
            .ok_or(CryptoError::BadKey)?;
        let state = self
            .0
            .into_stateless_transport_mode()
            .map_err(|_| CryptoError::Decrypt)?;
        let state = Arc::new(state);
        let sealer = Sealer {
            state: state.clone(),
            next: 0,
            inner: None,
        };
        let opener = Opener {
            state,
            next: 0,
            inner: None,
        };
        Ok((peer, sealer, opener))
    }
}

/// The caller's half of the quantum-resistant key agreement.
pub struct KemOffer {
    secret: DecapsulationKey<MlKem768>,
    public: Vec<u8>,
}

impl std::fmt::Debug for KemOffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KemOffer(..)")
    }
}

/// The keys both sides end up with, one per direction.
#[derive(Debug)]
pub struct KemKeys {
    from_caller: Secret32,
    from_answerer: Secret32,
}

impl KemKeys {
    fn new(public: &[u8], ciphertext: &[u8], shared: &[u8]) -> Self {
        // Binds the keys to exactly this exchange.
        let salt = Sha256::new()
            .chain_update(public)
            .chain_update(ciphertext)
            .finalize();
        Self {
            from_caller: hkdf32(&salt, shared, "channel/kem/caller"),
            from_answerer: hkdf32(&salt, shared, "channel/kem/answerer"),
        }
    }
}

impl KemOffer {
    /// Make a key pair for one connection.
    pub fn new() -> Self {
        let (secret, public) = MlKem768::generate_keypair();
        let public = public.to_bytes().to_vec();
        Self { secret, public }
    }

    /// What to send to the answering side.
    pub fn public(&self) -> &[u8] {
        &self.public
    }

    /// Finish with the other side's answer.
    pub fn accept(self, answer: &[u8]) -> Result<KemKeys, CryptoError> {
        let ciphertext =
            Ciphertext::<MlKem768>::try_from(answer).map_err(|_| CryptoError::BadKey)?;
        let shared = self.secret.decapsulate(&ciphertext);
        Ok(KemKeys::new(&self.public, answer, &shared))
    }

    /// Answer a caller's offer: what to send back, and the keys.
    pub fn answer(offer: &[u8]) -> Result<(Vec<u8>, KemKeys), CryptoError> {
        let public =
            EncapsulationKey::<MlKem768>::new_from_slice(offer).map_err(|_| CryptoError::BadKey)?;
        let (ciphertext, shared) = public.encapsulate();
        let keys = KemKeys::new(offer, &ciphertext, &shared);
        Ok((ciphertext.to_vec(), keys))
    }
}

impl Default for KemOffer {
    fn default() -> Self {
        Self::new()
    }
}

/// Encrypts one direction of a connection.
pub struct Sealer {
    state: Arc<StatelessTransportState>,
    next: u64,
    /// The quantum-resistant layer, inside the Noise one.
    inner: Option<Secret32>,
}

/// Decrypts one direction of a connection.
pub struct Opener {
    state: Arc<StatelessTransportState>,
    next: u64,
    inner: Option<Secret32>,
}

/// Every message has its own number, and every direction its own key.
fn inner_nonce(number: u64) -> [u8; 24] {
    let mut nonce = [0; 24];
    nonce[16..].copy_from_slice(&number.to_be_bytes());
    nonce
}

impl std::fmt::Debug for Sealer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Sealer(..)")
    }
}

impl std::fmt::Debug for Opener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Opener(..)")
    }
}

impl Sealer {
    /// Most plaintext bytes per message.
    pub const MAX_PLAIN: usize = MAX_MESSAGE - 2 * TAG;

    /// Add the quantum-resistant layer to everything from now on.
    pub fn strengthen(&mut self, keys: &KemKeys, caller: bool) {
        let key = if caller {
            &keys.from_caller
        } else {
            &keys.from_answerer
        };
        self.inner = Some(key.clone());
    }

    /// Encrypt the next message.
    pub fn seal(&mut self, plain: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if plain.len() > Self::MAX_PLAIN {
            return Err(CryptoError::Decrypt);
        }
        let inner = self
            .inner
            .as_ref()
            .map(|key| seal(&key.0, &inner_nonce(self.next), &[], plain));
        let plain = inner.as_deref().unwrap_or(plain);
        let mut out = vec![0; plain.len() + TAG];
        let len = self
            .state
            .write_message(self.next, plain, &mut out)
            .map_err(|_| CryptoError::Decrypt)?;
        self.next += 1;
        out.truncate(len);
        Ok(out)
    }
}

impl Opener {
    /// Expect the quantum-resistant layer from now on.
    pub fn strengthen(&mut self, keys: &KemKeys, caller: bool) {
        // What we open is what the other side sealed.
        let key = if caller {
            &keys.from_answerer
        } else {
            &keys.from_caller
        };
        self.inner = Some(key.clone());
    }

    /// Decrypt the next message. Lost, repeated or reordered messages fail.
    pub fn open(&mut self, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let mut out = Zeroizing::new(vec![0; sealed.len()]);
        let len = self
            .state
            .read_message(self.next, sealed, &mut out)
            .map_err(|_| CryptoError::Decrypt)?;
        out.truncate(len);
        if let Some(key) = &self.inner {
            out = open(&key.0, &inner_nonce(self.next), &[], &out)?;
        }
        self.next += 1;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(mut a: Handshake, mut b: Handshake) -> Result<(Handshake, Handshake), CryptoError> {
        while !a.is_finished() {
            let (from, to) = if a.is_my_turn() {
                (&mut a, &mut b)
            } else {
                (&mut b, &mut a)
            };
            let message = from.write()?;
            to.read(&message)?;
        }
        assert!(b.is_finished());
        Ok((a, b))
    }

    #[test]
    fn both_sides_learn_who_they_talk_to() {
        let (ann, bob) = (Identity::generate("Ann"), Identity::generate("Bob"));
        let call = Handshake::call(&ann.channel_key(), &bob.keys()).unwrap();
        let answer = Handshake::answer(&bob.channel_key()).unwrap();
        let (a, b) = run(call, answer).unwrap();
        let (peer_of_a, mut a_seal, mut a_open) = a.finish().unwrap();
        let (peer_of_b, mut b_seal, mut b_open) = b.finish().unwrap();
        assert_eq!(peer_of_a, bob.keys().bundle().dh_key);
        assert_eq!(peer_of_b, ann.keys().bundle().dh_key);

        let (one, two) = (a_seal.seal(b"one").unwrap(), a_seal.seal(b"two").unwrap());
        assert!(b_open.open(&two).is_err()); // out of order
        assert_eq!(*b_open.open(&one).unwrap(), b"one");
        assert!(b_open.open(&one).is_err()); // repeated
        assert_eq!(*b_open.open(&two).unwrap(), b"two");
        let largest = vec![7; Sealer::MAX_PLAIN];
        let sealed = b_seal.seal(&largest).unwrap();
        assert_eq!(*a_open.open(&sealed).unwrap(), largest);
        assert!(b_seal.seal(&[0; Sealer::MAX_PLAIN + 1]).is_err());

        // Both directions keep working once strengthened, and only then can
        // the other side read them.
        let offer = KemOffer::new();
        let (answer, b_keys) = KemOffer::answer(offer.public()).unwrap();
        let a_keys = offer.accept(&answer).unwrap();
        a_seal.strengthen(&a_keys, true);
        b_seal.strengthen(&b_keys, false);
        let sealed = a_seal.seal(b"strong").unwrap();
        assert_ne!(*b_open.open(&sealed).unwrap(), b"strong");
        b_open.strengthen(&b_keys, false);
        a_open.strengthen(&a_keys, true);
        let sealed = a_seal.seal(&largest).unwrap();
        assert_eq!(*b_open.open(&sealed).unwrap(), largest);
        let sealed = b_seal.seal(b"back").unwrap();
        assert_eq!(*a_open.open(&sealed).unwrap(), b"back");
        let weak = Sealer {
            state: a_seal.state.clone(),
            next: a_seal.next,
            inner: None,
        }
        .seal(b"without the layer");
        assert!(b_open.open(&weak.unwrap()).is_err());
    }

    #[test]
    fn calling_the_wrong_device_fails() {
        let (ann, bob) = (Identity::generate("Ann"), Identity::generate("Bob"));
        let eve = Identity::generate("Eve");
        let call = Handshake::call(&ann.channel_key(), &bob.keys()).unwrap();
        let answer = Handshake::answer(&eve.channel_key()).unwrap();
        assert!(run(call, answer).is_err());
    }

    #[test]
    fn a_different_exchange_gives_different_keys() {
        let (one, two) = (KemOffer::new(), KemOffer::new());
        let (answer, keys) = KemOffer::answer(one.public()).unwrap();
        let wrong = two.accept(&answer).unwrap();
        assert_ne!(wrong.from_caller.0, keys.from_caller.0);
        assert_ne!(keys.from_answerer.0, keys.from_caller.0);
        assert!(one.accept(&answer[1..]).is_err());
        assert!(KemOffer::answer(&[0; 10]).is_err());
        assert!(KemOffer::answer(&[0xFF; 1184]).is_err());
    }
}
