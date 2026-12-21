//! Encrypted connections between two devices.
//!
//! This is the Noise protocol (<https://noiseprotocol.org/>), pattern XK: the
//! caller already knows who it is calling, and tells only them who it is. It
//! hides who is talking from the local network. Messages inside are encrypted
//! again end to end.

use std::sync::Arc;

use snow::{Builder, HandshakeState, StatelessTransportState};
use zeroize::Zeroizing;

use crate::{CryptoError, Identity, PeerKeys, label, primitives::Secret32};

const PATTERN: &str = "Noise_XK_25519_ChaChaPoly_SHA256";
const TAG: usize = 16;
/// Largest encrypted unit.
const MAX_MESSAGE: usize = 65535;

/// The key that proves our identity on connections. Wiped on drop.
#[derive(Debug, Clone)]
pub struct ChannelKey(Secret32);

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
        };
        Ok((peer, sealer, Opener { state, next: 0 }))
    }
}

/// Encrypts one direction of a connection.
pub struct Sealer {
    state: Arc<StatelessTransportState>,
    next: u64,
}

/// Decrypts one direction of a connection.
pub struct Opener {
    state: Arc<StatelessTransportState>,
    next: u64,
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
    pub const MAX_PLAIN: usize = MAX_MESSAGE - TAG;

    /// Encrypt the next message.
    pub fn seal(&mut self, plain: &[u8]) -> Result<Vec<u8>, CryptoError> {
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
    /// Decrypt the next message. Lost, repeated or reordered messages fail.
    pub fn open(&mut self, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let mut out = Zeroizing::new(vec![0; sealed.len()]);
        let len = self
            .state
            .read_message(self.next, sealed, &mut out)
            .map_err(|_| CryptoError::Decrypt)?;
        self.next += 1;
        out.truncate(len);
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
    }

    #[test]
    fn calling_the_wrong_device_fails() {
        let (ann, bob) = (Identity::generate("Ann"), Identity::generate("Bob"));
        let eve = Identity::generate("Eve");
        let call = Handshake::call(&ann.channel_key(), &bob.keys()).unwrap();
        let answer = Handshake::answer(&eve.channel_key()).unwrap();
        assert!(run(call, answer).is_err());
    }
}
