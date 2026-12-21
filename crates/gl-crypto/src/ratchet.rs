//! The Double Ratchet (<https://signal.org/docs/specifications/doubleratchet/>).
//!
//! Every message has its own key, deleted after use. Each change of direction
//! mixes in a fresh Diffie-Hellman exchange.

use gl_proto::RatchetHeader;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    CryptoError, label,
    primitives::{Secret32, dh, hkdf, hmac, open, seal},
};

/// Most messages that may be skipped within one chain.
const MAX_SKIP: u32 = 1000;
/// Most skipped-message keys kept per session; the oldest are dropped first.
const MAX_STORED: usize = 2000;

#[derive(Clone, Serialize, Deserialize)]
struct SkippedKey {
    dh: [u8; 32],
    n: u32,
    key: Secret32,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Ratchet {
    /// Our current ratchet key pair.
    dh_self: Secret32,
    /// The peer's current ratchet public key.
    dh_peer: Option<[u8; 32]>,
    root: Secret32,
    send: Option<Secret32>,
    recv: Option<Secret32>,
    n_send: u32,
    n_recv: u32,
    prev_send: u32,
    skipped: Vec<SkippedKey>,
}

impl Ratchet {
    /// Start as the side that sends first, to the peer's prekey.
    pub(crate) fn initiator(
        shared: &Secret32,
        peer_prekey: &[u8; 32],
    ) -> Result<Self, CryptoError> {
        let dh_self = Secret32::random();
        let (root, send) = step_root(shared, &dh(&dh_self, peer_prekey)?);
        Ok(Self {
            dh_self,
            dh_peer: Some(*peer_prekey),
            root,
            send: Some(send),
            recv: None,
            n_send: 0,
            n_recv: 0,
            prev_send: 0,
            skipped: Vec::new(),
        })
    }

    /// Start as the side whose prekey was used.
    pub(crate) fn responder(shared: Secret32, prekey: Secret32) -> Self {
        Self {
            dh_self: prekey,
            dh_peer: None,
            root: shared,
            send: None,
            recv: None,
            n_send: 0,
            n_recv: 0,
            prev_send: 0,
            skipped: Vec::new(),
        }
    }

    pub(crate) fn encrypt(
        &mut self,
        ad: &[u8],
        plain: &[u8],
    ) -> Result<(RatchetHeader, Vec<u8>), CryptoError> {
        let chain = self.send.as_ref().ok_or(CryptoError::UnknownSession)?;
        let next_n = self.n_send.checked_add(1).ok_or(CryptoError::Exhausted)?;
        let (next_chain, message_key) = step_chain(chain);
        let header = RatchetHeader {
            dh: self.dh_self.public(),
            pn: self.prev_send,
            n: self.n_send,
        };
        let (key, nonce) = cipher_params(&message_key);
        let ciphertext = seal(&key, &nonce, &associated(ad, &header), plain);
        self.send = Some(next_chain);
        self.n_send = next_n;
        Ok((header, ciphertext))
    }

    /// Decrypt a message. On error the state is unchanged.
    pub(crate) fn decrypt(
        &mut self,
        ad: &[u8],
        header: &RatchetHeader,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let aad = associated(ad, header);

        let known = |s: &SkippedKey| s.n == header.n && s.dh == header.dh;
        if let Some(i) = self.skipped.iter().position(known) {
            let plain = open_with(&self.skipped[i].key, &aad, ciphertext)?;
            self.skipped.remove(i);
            return Ok(plain);
        }

        // Work on a copy and commit only once the message has authenticated.
        // The stored keys stay behind; `next.skipped` collects the new ones.
        let mut next = Self {
            skipped: Vec::new(),
            dh_self: self.dh_self.clone(),
            root: self.root.clone(),
            send: self.send.clone(),
            recv: self.recv.clone(),
            ..*self
        };
        if next.dh_peer != Some(header.dh) {
            next.skip_to(header.pn)?;
            next.turn(header.dh)?;
        } else if header.n < next.n_recv {
            return Err(CryptoError::Duplicate);
        }
        next.skip_to(header.n)?;
        let chain = next.recv.as_ref().ok_or(CryptoError::Decrypt)?;
        let (next_chain, message_key) = step_chain(chain);
        let plain = open_with(&message_key, &aad, ciphertext)?;
        next.recv = Some(next_chain);
        next.n_recv = next.n_recv.checked_add(1).ok_or(CryptoError::Exhausted)?;

        let mut skipped = std::mem::take(&mut self.skipped);
        skipped.append(&mut next.skipped);
        let excess = skipped.len().saturating_sub(MAX_STORED);
        skipped.drain(..excess);
        next.skipped = skipped;
        *self = next;
        Ok(plain)
    }

    /// Store the keys of messages before `until` in the receiving chain.
    fn skip_to(&mut self, until: u32) -> Result<(), CryptoError> {
        let (Some(mut chain), Some(dh)) = (self.recv.clone(), self.dh_peer) else {
            return Ok(());
        };
        if until.saturating_sub(self.n_recv) > MAX_SKIP {
            return Err(CryptoError::TooManySkipped);
        }
        while self.n_recv < until {
            let (next, key) = step_chain(&chain);
            self.skipped.push(SkippedKey {
                dh,
                n: self.n_recv,
                key,
            });
            chain = next;
            self.n_recv += 1;
        }
        self.recv = Some(chain);
        Ok(())
    }

    /// The peer moved to a new ratchet key: derive new chains both ways.
    fn turn(&mut self, peer: [u8; 32]) -> Result<(), CryptoError> {
        let (root, recv) = step_root(&self.root, &dh(&self.dh_self, &peer)?);
        self.dh_self = Secret32::random();
        let (root, send) = step_root(&root, &dh(&self.dh_self, &peer)?);
        self.dh_peer = Some(peer);
        self.root = root;
        self.recv = Some(recv);
        self.send = Some(send);
        self.prev_send = self.n_send;
        self.n_send = 0;
        self.n_recv = 0;
        Ok(())
    }
}

/// (new root key, chain key)
fn step_root(root: &Secret32, dh_out: &Secret32) -> (Secret32, Secret32) {
    split(&hkdf::<64>(&root.0, &dh_out.0, "ratchet/root"))
}

/// (next chain key, message key)
fn step_chain(chain: &Secret32) -> (Secret32, Secret32) {
    (hmac(chain, &[2]), hmac(chain, &[1]))
}

/// Each message key is used once, so the nonce can be derived with the key.
fn cipher_params(message_key: &Secret32) -> (Zeroizing<[u8; 32]>, [u8; 24]) {
    let okm = hkdf::<56>(&[], &message_key.0, "ratchet/message");
    let mut key = Zeroizing::new([0; 32]);
    let mut nonce = [0; 24];
    key.copy_from_slice(&okm[..32]);
    nonce.copy_from_slice(&okm[32..]);
    (key, nonce)
}

fn open_with(
    message_key: &Secret32,
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let (key, nonce) = cipher_params(message_key);
    open(&key, &nonce, aad, ciphertext)
}

fn split(okm: &[u8; 64]) -> (Secret32, Secret32) {
    let mut halves = (Secret32([0; 32]), Secret32([0; 32]));
    halves.0.0.copy_from_slice(&okm[..32]);
    halves.1.0.copy_from_slice(&okm[32..]);
    halves
}

/// `ad` has a fixed length, so plain concatenation is unambiguous.
fn associated(ad: &[u8], header: &RatchetHeader) -> Vec<u8> {
    [
        label("message").as_bytes(),
        ad,
        &header.dh,
        &header.pn.to_be_bytes(),
        &header.n.to_be_bytes(),
    ]
    .concat()
}
