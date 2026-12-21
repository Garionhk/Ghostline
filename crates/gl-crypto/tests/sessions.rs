#![allow(clippy::unwrap_used)]

use gl_crypto::*;
use gl_proto::Frame;
use proptest::prelude::*;

struct User {
    id: Identity,
    sessions: PeerSessions,
}

impl User {
    fn new(name: &str) -> Self {
        Self {
            id: Identity::generate(name),
            sessions: PeerSessions::default(),
        }
    }

    fn send(&mut self, to: &PeerKeys, text: &[u8]) -> Frame {
        self.sessions.encrypt(&self.id, to, text).unwrap()
    }

    fn receive(&mut self, from: &PeerKeys, frame: &Frame) -> Result<Vec<u8>, CryptoError> {
        let plain = self.sessions.decrypt(&self.id, from, frame)?;
        Ok(plain.to_vec())
    }

    /// Copy of the session state, as a thief of the unlocked device would get.
    fn stolen_sessions(&self, peer: &PeerKeys) -> PeerSessions {
        let keys = self.id.at_rest_keys();
        PeerSessions::open(&keys, peer, &self.sessions.seal(&keys, peer).unwrap()).unwrap()
    }
}

/// Two users; `a` has the smaller identity key and so wins ties.
fn pair() -> (User, User, PeerKeys, PeerKeys) {
    let (a, b) = (User::new("a"), User::new("b"));
    let (ka, kb) = (a.id.keys(), b.id.keys());
    if ka.bundle().verify_key < kb.bundle().verify_key {
        (a, b, ka, kb)
    } else {
        (b, a, kb, ka)
    }
}

/// Two users who have already exchanged a message each way.
fn connected() -> (User, User, PeerKeys, PeerKeys) {
    let (mut a, mut b, ka, kb) = pair();
    let f = a.send(&kb, b"hello");
    b.receive(&ka, &f).unwrap();
    let f = b.send(&ka, b"hi");
    a.receive(&kb, &f).unwrap();
    (a, b, ka, kb)
}

#[test]
fn conversation_works_and_handshake_data_stops_after_the_reply() {
    let (mut a, mut b, ka, kb) = pair();
    for text in [&b"one"[..], b"two"] {
        let f = a.send(&kb, text);
        assert!(f.initial.is_some());
        assert_eq!(b.receive(&ka, &f).unwrap(), text);
    }
    let f = b.send(&ka, b"three");
    assert!(f.initial.is_none());
    assert_eq!(a.receive(&kb, &f).unwrap(), b"three");
    assert!(a.send(&kb, b"four").initial.is_none());
}

#[test]
fn out_of_order_and_lost_messages() {
    let (mut a, mut b, ka, kb) = connected();
    let old: Vec<_> = (0..5u8).map(|i| a.send(&kb, &[i])).collect();
    b.receive(&ka, &old[3]).unwrap();
    // A full turn of the ratchet while messages 0, 1, 2 and 4 are in flight.
    let f = b.send(&ka, b"reply");
    a.receive(&kb, &f).unwrap();
    let newer = a.send(&kb, b"new chain");
    assert_eq!(b.receive(&ka, &newer).unwrap(), b"new chain");
    for i in [4u8, 0, 2] {
        assert_eq!(b.receive(&ka, &old[usize::from(i)]).unwrap(), [i]);
    }
}

#[test]
fn duplicates_and_replays_are_rejected() {
    let (mut a, mut b, ka, kb) = pair();
    let first = a.send(&kb, b"first");
    b.receive(&ka, &first).unwrap();
    assert_eq!(b.receive(&ka, &first), Err(CryptoError::Duplicate));

    // Push the original session out of memory, then replay its handshake.
    for _ in 0..5 {
        a.sessions = PeerSessions::default();
        let f = a.send(&kb, b"restarted");
        b.receive(&ka, &f).unwrap();
    }
    assert_eq!(b.receive(&ka, &first), Err(CryptoError::Replay));
}

#[test]
fn tampering_is_rejected_and_leaves_the_session_usable() {
    let (mut a, mut b, ka, kb) = connected();
    let good = a.send(&kb, b"pay 10");
    let tampered = |change: fn(&mut Frame)| {
        let mut f = good.clone();
        change(&mut f);
        f
    };
    for bad in [
        tampered(|f| f.ciphertext[0] ^= 1),
        tampered(|f| *f.ciphertext.last_mut().unwrap() ^= 1),
        tampered(|f| f.ciphertext.clear()),
        tampered(|f| f.header.n += 1),
        tampered(|f| f.header.pn += 1),
        tampered(|f| f.header.dh[0] ^= 1),
        tampered(|f| f.header.dh = [0; 32]),
        tampered(|f| f.header.n = u32::MAX),
        tampered(|f| f.session[0] ^= 1),
        tampered(|f| f.from[0] ^= 1),
    ] {
        assert!(b.receive(&ka, &bad).is_err());
    }
    assert_eq!(b.receive(&ka, &good).unwrap(), b"pay 10");
}

#[test]
fn strangers_cannot_impersonate_a_contact() {
    let (_, mut b, ka, kb) = pair();
    let mut mallory = User::new("mallory");
    let mut forged = mallory.send(&kb, b"hi, it's a");
    assert_eq!(b.receive(&ka, &forged), Err(CryptoError::WrongSender));
    forged.from = ka.bundle().verify_key;
    assert_eq!(b.receive(&ka, &forged), Err(CryptoError::Decrypt));
}

#[test]
fn a_frame_cannot_be_reflected_to_its_sender() {
    let (mut a, _, _, kb) = connected();
    let mut f = a.send(&kb, b"echo");
    f.from = kb.bundle().verify_key;
    assert!(a.receive(&kb, &f).is_err());
}

#[test]
fn skipping_is_bounded() {
    let (mut a, mut b, ka, kb) = connected();
    let frames: Vec<_> = (0..1002).map(|_| a.send(&kb, b"x")).collect();
    assert_eq!(
        b.receive(&ka, &frames[1001]),
        Err(CryptoError::TooManySkipped)
    );
    b.receive(&ka, &frames[1000]).unwrap();
    b.receive(&ka, &frames[0]).unwrap();
}

/// Forward secrecy: keys stolen today do not open yesterday's messages.
#[test]
fn stolen_state_cannot_decrypt_past_messages() {
    let (mut a, mut b, ka, kb) = connected();
    let past = a.send(&kb, b"past");
    b.receive(&ka, &past).unwrap();
    // The thief has the identity AND the session state.
    let mut thief = b.stolen_sessions(&ka);
    assert!(thief.decrypt(&b.id, &ka, &past).is_err());
    assert!(PeerSessions::default().decrypt(&b.id, &ka, &past).is_err());
}

/// The first messages, sent before any reply, are the exception: they stay
/// readable to someone who steals the recipient's identity until the prekey
/// they used is deleted.
#[test]
fn opening_messages_are_protected_once_the_prekey_is_gone() {
    let (mut a, mut b, ka, kb) = pair();
    let opening = a.send(&kb, b"opening");
    b.receive(&ka, &opening).unwrap();
    let steal = |b: &User| {
        PeerSessions::default()
            .decrypt(&b.id, &ka, &opening)
            .is_ok()
    };
    assert!(steal(&b));
    b.id.rotate_prekey(1);
    assert!(steal(&b));
    b.id.rotate_prekey(1);
    assert!(!steal(&b));
}

/// Post-compromise security: a passive thief is locked out after a round trip.
#[test]
fn stolen_state_stops_working_after_a_round_trip() {
    let (mut a, mut b, ka, kb) = connected();
    let mut thief = b.stolen_sessions(&ka);

    let f = a.send(&kb, b"still exposed");
    b.receive(&ka, &f).unwrap();
    assert!(thief.decrypt(&b.id, &ka, &f).is_ok());

    let f = b.send(&ka, b"fresh key");
    a.receive(&kb, &f).unwrap();
    let f = a.send(&kb, b"healed");
    assert_eq!(b.receive(&ka, &f).unwrap(), b"healed");
    assert!(thief.decrypt(&b.id, &ka, &f).is_err());
}

#[test]
fn simultaneous_start_loses_nothing_and_settles_on_the_smaller_keys_session() {
    let (mut a, mut b, ka, kb) = pair();
    let from_a = a.send(&kb, b"from a");
    let from_b = b.send(&ka, b"from b");
    assert_eq!(a.receive(&kb, &from_b).unwrap(), b"from b");
    assert_eq!(b.receive(&ka, &from_a).unwrap(), b"from a");
    assert_eq!(a.send(&kb, b"").session, from_a.session);
    assert_eq!(b.send(&ka, b"").session, from_a.session);
}

#[test]
fn prekey_rotation() {
    let (mut a, mut b, ka, old_kb) = pair();
    b.id.rotate_prekey(1);
    let new_kb = b.id.keys();
    assert!(new_kb.same_identity(&old_kb));
    assert_eq!(new_kb.fingerprint(), old_kb.fingerprint());

    let f = a.send(&old_kb, b"old card");
    assert_eq!(b.receive(&ka, &f).unwrap(), b"old card");
    b.id.rotate_prekey(1);
    // The established session is unaffected; starting anew needs a newer card.
    let f = a.send(&old_kb, b"same session");
    b.receive(&ka, &f).unwrap();
    a.sessions = PeerSessions::default();
    let f = a.send(&old_kb, b"too old");
    assert_eq!(b.receive(&ka, &f), Err(CryptoError::UnknownPrekey(1)));
}

#[test]
fn an_unanswered_session_is_restarted_with_newer_keys() {
    let (mut a, mut b, ka, old_kb) = pair();
    let first = a.send(&old_kb, b"unread");
    b.id.rotate_prekey(0);
    assert!(b.receive(&ka, &first).is_err());
    let new_kb = b.id.keys();
    let f = a.send(&new_kb, b"hello");
    assert_eq!(b.receive(&ka, &f).unwrap(), b"hello");
    // Once answered, later rotations do not matter.
    let f = b.send(&ka, b"hi");
    a.receive(&new_kb, &f).unwrap();
    b.id.rotate_prekey(0);
    assert!(a.send(&b.id.keys(), b"").initial.is_none());
}

#[test]
fn recovers_when_one_side_loses_its_sessions() {
    let (mut a, mut b, ka, kb) = connected();
    b.sessions = PeerSessions::default();
    let f = a.send(&kb, b"lost");
    assert_eq!(b.receive(&ka, &f), Err(CryptoError::UnknownSession));
    let f = b.send(&ka, b"starting over");
    assert_eq!(a.receive(&kb, &f).unwrap(), b"starting over");
    let f = a.send(&kb, b"ok");
    assert_eq!(b.receive(&ka, &f).unwrap(), b"ok");
}

#[test]
fn stored_sessions_are_bound_to_peer_and_owner() {
    let (mut a, mut b, ka, kb) = connected();
    let keys = a.id.at_rest_keys();
    let sealed = a.sessions.seal(&keys, &kb).unwrap();
    assert!(PeerSessions::open(&keys, &ka, &sealed).is_err());
    assert!(PeerSessions::open(&b.id.at_rest_keys(), &kb, &sealed).is_err());
    a.sessions = PeerSessions::open(&keys, &kb, &sealed).unwrap();
    let f = a.send(&kb, b"after restart");
    assert_eq!(b.receive(&ka, &f).unwrap(), b"after restart");
}

#[test]
fn short_messages_are_indistinguishable_by_size() {
    let (mut a, _, _, kb) = connected();
    let len = |f: Frame| f.encode().unwrap().len();
    assert_eq!(len(a.send(&kb, b"")), len(a.send(&kb, &[7; 250])));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(300))]

    /// Whatever the timing, every delivered message decrypts correctly, and
    /// both sides end up on one session once the network settles.
    #[test]
    fn any_interleaving_converges(ops in proptest::collection::vec((0..6u8, any::<prop::sample::Index>()), 0..60)) {
        let (a, b, ka, kb) = pair();
        let mut users = [a, b];
        let keys = [ka, kb];
        let mut in_flight: [Vec<(Vec<u8>, Frame)>; 2] = Default::default(); // by sender
        let mut counter = 0u32;

        for (op, pick) in ops {
            let from = usize::from(op % 2);
            let to = 1 - from;
            if op < 2 {
                counter += 1;
                let text = counter.to_be_bytes().to_vec();
                let frame = users[from].send(&keys[to], &text);
                in_flight[from].push((text, frame));
            } else if !in_flight[from].is_empty() {
                let i = pick.index(in_flight[from].len());
                let (text, frame) = in_flight[from].remove(i);
                // `4` and `5` deliver, `2` and `3` mostly deliver and sometimes lose.
                if op >= 4 || i % 3 != 2 {
                    prop_assert_eq!(users[to].receive(&keys[from], &frame).unwrap(), text);
                }
            }
        }
        for from in 0..2 {
            for (text, frame) in in_flight[from].drain(..) {
                prop_assert_eq!(users[1 - from].receive(&keys[from], &frame).unwrap(), text);
            }
        }
        let mut last = Vec::new();
        for turn in 0..4 {
            let (from, to) = (turn % 2, 1 - turn % 2);
            let frame = users[from].send(&keys[to], b"settle");
            users[to].receive(&keys[from], &frame).unwrap();
            last.push(frame.session);
        }
        prop_assert_eq!(last[2], last[3]);
    }
}
