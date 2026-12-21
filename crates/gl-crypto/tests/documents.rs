//! Cards, rosters, the key store, at-rest encryption and discovery tags.

#![allow(clippy::unwrap_used)]

use gl_crypto::*;
use gl_proto::{RosterBody, RosterMember};
use proptest::prelude::*;

const FAST: KdfParams = KdfParams {
    memory_kib: 64,
    passes: 1,
    lanes: 1,
};

fn onion() -> String {
    format!("{}.onion", "a2".repeat(28))
}

#[test]
fn card_round_trip() {
    let id = Identity::generate("小明 🦊");
    let text = Card::export(&id, Some(&onion())).unwrap();
    assert!(text.starts_with("GL1:"));
    // Must stay comfortably scannable as a QR code.
    assert!(text.len() < 700, "{}", text.len());

    let wrapped = format!("  {}\r\n {}\n", &text[..90], &text[90..]);
    for form in [&text, &wrapped] {
        let card = Card::import(form).unwrap();
        assert_eq!(card.name, "小明 🦊");
        assert_eq!(card.keys, id.keys());
        assert_eq!(card.onion, Some(onion()));
    }
}

#[test]
fn any_change_to_a_card_is_rejected() {
    let text = Card::export(&Identity::generate("Ann"), None).unwrap();
    for i in 0..text.len() {
        let mut bytes = text.clone().into_bytes();
        bytes[i] = if bytes[i] == b'A' { b'B' } else { b'A' };
        assert!(Card::import(&String::from_utf8(bytes).unwrap()).is_err());
    }
    for bad in [
        "",
        "GL1:",
        "DDM1:abc",
        &text[..text.len() - 4],
        &"x".repeat(9999),
    ] {
        assert!(Card::import(bad).is_err());
    }
}

#[test]
fn deceptive_cards_cannot_be_made() {
    for name in ["", "  ", "a\nb", "abc\u{202E}gpj.exe", &"x".repeat(256)] {
        assert_eq!(
            Card::export(&Identity::generate(name), None),
            Err(CryptoError::BadCard)
        );
    }
    let id = Identity::generate("Ann");
    for address in ["evil.com", "short.onion", &onion().to_uppercase()] {
        assert!(Card::export(&id, Some(address)).is_err());
    }
}

#[test]
fn safety_numbers() {
    let (a, b) = (
        Identity::generate("a").keys(),
        Identity::generate("b").keys(),
    );
    assert_ne!(a.safety_number(), b.safety_number());
    let groups: Vec<_> = a.safety_number().split(' ').map(str::to_owned).collect();
    assert_eq!(groups.len(), 12);
    assert!(
        groups
            .iter()
            .all(|g| g.len() == 5 && g.parse::<u32>().is_ok())
    );
    assert_eq!(a.fingerprint().to_string().len(), 64);
}

fn roster(admin: &Identity, others: &[&Identity], epoch: u64) -> RosterBody {
    RosterBody {
        group: [9; 16],
        name: "Friends".into(),
        admin: admin.keys().bundle().verify_key,
        epoch,
        members: std::iter::once(&admin)
            .chain(others)
            .map(|id| RosterMember {
                name: id.name().into(),
                bundle: id.bundle().unwrap(),
                joined_ts: 1,
            })
            .collect(),
    }
}

#[test]
fn roster_updates() {
    let (admin, bob) = (Identity::generate("admin"), Identity::generate("bob"));
    let keys = admin.keys();
    let signed = Roster::sign(&admin, &roster(&admin, &[&bob], 5)).unwrap();

    let verified = Roster::verify_invite(&signed, &keys).unwrap();
    let members: Vec<_> = verified
        .members()
        .map(|(m, k)| (&*m.name, k.clone()))
        .collect();
    assert_eq!(members, [("admin", keys.clone()), ("bob", bob.keys())]);

    assert!(Roster::verify_update(&signed, &keys, &[9; 16], 4).is_ok());
    assert!(Roster::verify_update(&signed, &keys, &[9; 16], 5).is_err()); // replay
    assert!(Roster::verify_update(&signed, &keys, &[8; 16], 4).is_err()); // other group
    assert!(Roster::verify_update(&signed, &bob.keys(), &[9; 16], 4).is_err()); // other admin

    let mut altered = signed.clone();
    altered.payload[20] ^= 1;
    assert_eq!(
        Roster::verify_invite(&altered, &keys),
        Err(CryptoError::BadSignature)
    );
}

#[test]
fn roster_rules() {
    let (admin, bob) = (Identity::generate("admin"), Identity::generate("bob"));
    let rejected = |body: &RosterBody| {
        assert!(matches!(
            Roster::sign(&admin, body),
            Err(CryptoError::BadRoster(_) | CryptoError::BadSignature)
        ));
    };
    rejected(&roster(&bob, &[&admin], 1)); // signer is not the admin
    rejected(&roster(&admin, &[&bob, &bob], 1)); // duplicate
    let mut body = roster(&admin, &[&bob], 1);
    body.members.remove(0); // admin missing
    rejected(&body);
    let many: Vec<_> = (0..30).map(|_| Identity::generate("m")).collect();
    rejected(&roster(&admin, &many.iter().collect::<Vec<_>>(), 1));
    // The admin cannot swap a member's prekey for its own.
    let mut body = roster(&admin, &[&bob], 1);
    let last = body.members[1].bundle.payload.len() - 1;
    body.members[1].bundle.payload[last] ^= 1;
    rejected(&body);
}

#[test]
fn keystore_round_trip_and_wrong_passphrase() {
    let mut id = Identity::generate("Ann");
    let (blob, unlock) = create_keystore(&id, "正確 passphrase", FAST).unwrap();
    assert_eq!(
        unlock_keystore(&blob, "wrong").unwrap_err(),
        CryptoError::WrongPassphrase
    );

    // Saving changes while unlocked needs no passphrase.
    id.set_onion_key(b"onion secret".to_vec());
    id.rotate_prekey(1);
    let blob = unlock.seal(&id).unwrap();
    let (opened, _) = unlock_keystore(&blob, "正確 passphrase").unwrap();
    assert_eq!(opened.keys(), id.keys());
    assert_eq!(opened.name(), "Ann");
    assert_eq!(opened.onion_key(), Some(&b"onion secret"[..]));
}

#[test]
fn changing_the_passphrase_keeps_stored_data_readable() {
    let id = Identity::generate("Ann");
    let sealed = id.at_rest_keys().seal(Purpose::Files, b"f", b"photo");
    let (blob, _) = create_keystore(&id, "old", FAST).unwrap();
    let (id, _) = unlock_keystore(&blob, "old").unwrap();
    let (blob, _) = create_keystore(&id, "new", FAST).unwrap();
    assert!(unlock_keystore(&blob, "old").is_err());
    let (id, _) = unlock_keystore(&blob, "new").unwrap();
    let plain = id
        .at_rest_keys()
        .open(Purpose::Files, b"f", &sealed)
        .unwrap();
    assert_eq!(*plain, b"photo");
}

#[test]
fn damaged_keystore_is_rejected() {
    let (blob, _) = create_keystore(&Identity::generate("Ann"), "p", FAST).unwrap();
    assert!(unlock_keystore(&[], "p").is_err());
    // Skip the cost settings (bytes 1..=4): changing them only changes the key.
    for i in (0..1).chain(5..blob.len()) {
        let mut bad = blob.clone();
        bad[i] ^= 1;
        assert!(unlock_keystore(&bad, "p").is_err(), "byte {i}");
    }
}

#[test]
fn default_cost_works() {
    let id = Identity::generate("Ann");
    let (blob, _) = create_keystore(&id, "p", KdfParams::default()).unwrap();
    assert!(unlock_keystore(&blob, "p").is_ok());
}

#[test]
fn at_rest_values_are_bound_to_purpose_and_place() {
    let keys = Identity::generate("Ann").at_rest_keys();
    let sealed = keys.seal(Purpose::Messages, b"messages/body/1", b"secret");
    assert!(!sealed.windows(6).any(|w| w == b"secret"));
    assert_eq!(
        *keys
            .open(Purpose::Messages, b"messages/body/1", &sealed)
            .unwrap(),
        b"secret"
    );
    assert!(
        keys.open(Purpose::Messages, b"messages/body/2", &sealed)
            .is_err()
    );
    assert!(
        keys.open(Purpose::Files, b"messages/body/1", &sealed)
            .is_err()
    );
    let other = Identity::generate("Bob").at_rest_keys();
    assert!(
        other
            .open(Purpose::Messages, b"messages/body/1", &sealed)
            .is_err()
    );
}

#[test]
fn discovery_tags_rotate_and_identify() {
    let ann = Identity::generate("Ann").keys();
    let key = DiscoveryKey::new(&ann);
    let bob = DiscoveryKey::new(&Identity::generate("Bob").keys());
    let now = 1_800_000_000;
    let tag = key.tag(now);
    assert!(DiscoveryKey::new(&ann).matches(&tag, now + DISCOVERY_PERIOD_SECS));
    assert!(!key.matches(&tag, now + 2 * DISCOVERY_PERIOD_SECS));
    assert!(!bob.matches(&tag, now));
    assert_ne!(tag, key.tag(now + DISCOVERY_PERIOD_SECS));
}

#[test]
fn secrets_are_not_printed() {
    let mut id = Identity::generate("Ann");
    id.set_onion_key(b"onion secret".to_vec());
    let (_, unlock) = create_keystore(&id, "p", FAST).unwrap();
    let printed = format!("{id:?} {unlock:?} {:?}", id.at_rest_keys());
    assert_eq!(printed.matches("(..)").count(), 4, "{printed}");
    assert!(!printed.contains("onion"));
}

proptest! {
    #[test]
    fn padding_round_trips(data in proptest::collection::vec(any::<u8>(), 0..40_000)) {
        let padded = pad(&data);
        prop_assert_eq!(&*unpad(&padded).unwrap(), &data);
    }

    #[test]
    fn hostile_input_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..400), text: String) {
        let _ = unpad(&bytes);
        let _ = Card::import(&text);
        let _ = Card::import(&format!("GL1:{text}"));
        let _ = Identity::generate("x").at_rest_keys().open(Purpose::Files, b"", &bytes);
    }
}
