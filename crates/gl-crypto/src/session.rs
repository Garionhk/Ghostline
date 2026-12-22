//! Sessions with one peer: handshake, ratchets and simultaneous initiation.
//!
//! The handshake is X3DH (<https://signal.org/docs/specifications/x3dh/>)
//! without one-time prekeys, since there is no server to hand them out.

use gl_proto::{Frame, Initial, from_bytes, to_bytes};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    AtRestKeys, CryptoError, Identity, PeerKeys, Purpose, pad,
    primitives::{Secret32, dh, hkdf},
    ratchet::Ratchet,
    unpad,
};

/// Sessions kept per peer. Older ones can still receive late messages.
const MAX_SESSIONS: usize = 5;
/// Handshakes remembered per peer to reject replays.
const MAX_SEEN: usize = 1000;

#[derive(Serialize, Deserialize)]
struct Session {
    id: [u8; 16],
    ratchet: Ratchet,
    /// Set while we started this session and the peer has not answered on it.
    unconfirmed: Option<Initial>,
}

/// Everything needed to exchange messages with one peer.
#[derive(Default, Serialize, Deserialize)]
pub struct PeerSessions {
    /// The first is used for sending.
    sessions: Vec<Session>,
    /// Ephemeral keys of handshakes we accepted, oldest first.
    seen: Vec<[u8; 32]>,
}

impl std::fmt::Debug for PeerSessions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PeerSessions({} sessions)", self.sessions.len())
    }
}

impl PeerSessions {
    /// Pad and encrypt a message, starting a session if there is none.
    pub fn encrypt(
        &mut self,
        me: &Identity,
        peer: &PeerKeys,
        plain: &[u8],
    ) -> Result<Frame, CryptoError> {
        // An unanswered session made with a prekey the peer has since replaced
        // may be unreadable to them, so start over with the new one.
        let outdated = |s: &Session| {
            let initial = s.unconfirmed.as_ref();
            initial.is_some_and(|i| i.prekey_id != peer.bundle().prekey_id)
        };
        if self.sessions.first().is_none_or(outdated) {
            self.sessions.insert(0, initiate(me, peer)?);
            self.sessions.truncate(MAX_SESSIONS);
        }
        let session = &mut self.sessions[0];
        let mine = me.keys();
        let ad = associated(&mine, peer, &session.id);
        let (header, ciphertext) = session.ratchet.encrypt(&ad, &pad(plain))?;
        Ok(Frame {
            from: mine.bundle().verify_key,
            session: session.id,
            initial: session.unconfirmed.clone(),
            header,
            ciphertext,
        })
    }

    /// Start a new session, because the peer's messages can no longer be read
    /// with the current one. The old ones stay for what is still on its way.
    pub fn restart(&mut self, me: &Identity, peer: &PeerKeys) -> Result<(), CryptoError> {
        self.sessions.insert(0, initiate(me, peer)?);
        self.sessions.truncate(MAX_SESSIONS);
        Ok(())
    }

    /// Use the session the peer just wrote with, even if ours would normally
    /// win. For when they told us that they cannot read ours.
    pub fn follow(&mut self) {
        let unanswered = |s: &Session| s.unconfirmed.is_some();
        if self.sessions.len() > 1
            && unanswered(&self.sessions[0])
            && !unanswered(&self.sessions[1])
        {
            self.sessions.swap(0, 1);
        }
    }

    /// Decrypt a message. A forged, altered or replayed frame changes nothing.
    pub fn decrypt(
        &mut self,
        me: &Identity,
        peer: &PeerKeys,
        frame: &Frame,
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        if frame.from != peer.bundle().verify_key {
            return Err(CryptoError::WrongSender);
        }
        let mine = me.keys();
        let ad = associated(peer, &mine, &frame.session);
        let index = self.sessions.iter().position(|s| s.id == frame.session);

        let (index, padded) = if let Some(index) = index {
            let session = &mut self.sessions[index];
            let plain = session
                .ratchet
                .decrypt(&ad, &frame.header, &frame.ciphertext)?;
            (index, plain)
        } else {
            let initial = frame.initial.as_ref().ok_or(CryptoError::UnknownSession)?;
            if self.seen.contains(&initial.ephemeral) {
                return Err(CryptoError::Replay);
            }
            let mut session = respond(me, peer, initial)?;
            if session.id != frame.session {
                return Err(CryptoError::Decrypt);
            }
            let plain = session
                .ratchet
                .decrypt(&ad, &frame.header, &frame.ciphertext)?;
            self.seen.push(initial.ephemeral);
            let excess = self.seen.len().saturating_sub(MAX_SEEN);
            self.seen.drain(..excess);
            self.sessions.push(session);
            (self.sessions.len() - 1, plain)
        };

        self.received_on(index, &mine, peer);
        unpad(&padded)
    }

    /// Follow the peer to the session it uses, so both end up on the same one.
    /// If both started a session at once, the smaller identity key's wins.
    fn received_on(&mut self, index: usize, mine: &PeerKeys, peer: &PeerKeys) {
        let i_win = mine.bundle().verify_key < peer.bundle().verify_key;
        self.sessions[index].unconfirmed = None;
        let keep_mine = self.sessions[0].unconfirmed.is_some() && i_win;
        let target = usize::from(keep_mine);
        let session = self.sessions.remove(index);
        self.sessions.insert(target, session);
        self.sessions.truncate(MAX_SESSIONS);
    }

    /// Encrypt for storage, bound to this peer.
    pub fn seal(&self, keys: &AtRestKeys, peer: &PeerKeys) -> Result<Vec<u8>, CryptoError> {
        let plain = Zeroizing::new(to_bytes(self)?);
        Ok(keys.seal(Purpose::Sessions, &peer.fingerprint().0, &plain))
    }

    /// Inverse of [`PeerSessions::seal`].
    pub fn open(keys: &AtRestKeys, peer: &PeerKeys, sealed: &[u8]) -> Result<Self, CryptoError> {
        let plain = keys.open(Purpose::Sessions, &peer.fingerprint().0, sealed)?;
        Ok(from_bytes(&plain)?)
    }
}

fn initiate(me: &Identity, peer: &PeerKeys) -> Result<Session, CryptoError> {
    let theirs = peer.bundle();
    let ephemeral = Secret32::random();
    let (id, shared) = agree(
        &dh(me.dh_secret(), &theirs.prekey)?,
        &dh(&ephemeral, &theirs.dh_key)?,
        &dh(&ephemeral, &theirs.prekey)?,
    );
    Ok(Session {
        id,
        ratchet: Ratchet::initiator(&shared, &theirs.prekey)?,
        unconfirmed: Some(Initial {
            ephemeral: ephemeral.public(),
            prekey_id: theirs.prekey_id,
        }),
    })
}

fn respond(me: &Identity, peer: &PeerKeys, initial: &Initial) -> Result<Session, CryptoError> {
    let prekey = me
        .prekey(initial.prekey_id)
        .ok_or(CryptoError::UnknownPrekey(initial.prekey_id))?;
    let (id, shared) = agree(
        &dh(prekey, &peer.bundle().dh_key)?,
        &dh(me.dh_secret(), &initial.ephemeral)?,
        &dh(prekey, &initial.ephemeral)?,
    );
    Ok(Session {
        id,
        ratchet: Ratchet::responder(shared, prekey.clone()),
        unconfirmed: None,
    })
}

/// Combine the three exchanges into a session id and shared secret.
fn agree(dh1: &Secret32, dh2: &Secret32, dh3: &Secret32) -> ([u8; 16], Secret32) {
    // X3DH prefixes 0xFF bytes so the input can never look like a public key.
    let ikm = Zeroizing::new([[0xFF; 32], dh1.0, dh2.0, dh3.0].concat());
    let okm = hkdf::<48>(&[], &ikm, "handshake");
    let mut id = [0; 16];
    let mut shared = Secret32([0; 32]);
    id.copy_from_slice(&okm[..16]);
    shared.0.copy_from_slice(&okm[16..]);
    (id, shared)
}

/// Bind every message to both identities, its direction and its session.
fn associated(from: &PeerKeys, to: &PeerKeys, session: &[u8; 16]) -> Vec<u8> {
    let (from, to) = (from.bundle(), to.bundle());
    [
        &from.verify_key[..],
        &from.dh_key,
        &to.verify_key,
        &to.dh_key,
        session,
    ]
    .concat()
}
