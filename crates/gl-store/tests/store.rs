#![allow(clippy::unwrap_used)]

use std::{collections::HashSet, fs, path::Path};

use gl_crypto::{CryptoError, Identity, KdfParams, Roster, create_keystore, random};
use gl_proto::{CHUNK_SIZE, MAX_ATTACHMENT_SIZE, MediaInfo, MediaKind, RosterBody, RosterMember};
use gl_store::*;
use rusqlite::Connection;
use tempfile::TempDir;

const NOW: u64 = 1_800_000_000;

struct Setup {
    dir: TempDir,
    me: Identity,
}

impl Setup {
    fn new() -> Self {
        Self {
            dir: TempDir::new().unwrap(),
            me: Identity::generate("Me"),
        }
    }

    fn open(&self) -> Store {
        let mut store = Store::open(self.dir.path()).unwrap();
        store.unlock(self.me.at_rest_keys()).unwrap();
        store
    }

    fn files(&self) -> usize {
        fs::read_dir(self.dir.path().join(ATTACHMENTS_DIR))
            .unwrap()
            .count()
    }

    /// Every byte in the data directory. The store must be closed.
    fn raw(&self) -> Vec<u8> {
        fn read(dir: &Path, out: &mut Vec<u8>) {
            for entry in fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                out.extend(path.to_string_lossy().as_bytes());
                if path.is_dir() {
                    read(&path, out);
                } else {
                    out.extend(fs::read(path).unwrap());
                }
            }
        }
        let mut out = Vec::new();
        read(self.dir.path(), &mut out);
        out
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn contact(id: &Identity) -> NewContact {
    NewContact {
        name: id.name().into(),
        bundle: id.bundle().unwrap(),
        onion: None,
        verified: false,
        source: ContactSource::Direct,
        disappear_secs: None,
    }
}

fn text(thread: Thread, author: Option<ContactId>, body: &str) -> NewMessage {
    NewMessage {
        msg_id: random(),
        thread,
        author,
        ts: NOW,
        now: NOW,
        ttl: None,
        body: Body::Text(body.into()),
    }
}

fn media(info: MediaInfo) -> Body {
    Body::Media(info)
}

fn info(size: u64, sha256: [u8; 32]) -> MediaInfo {
    MediaInfo {
        kind: MediaKind::File,
        filename: "tax-return.pdf".into(),
        mime: "application/pdf".into(),
        size,
        sha256,
    }
}

fn group(admin: &Identity, name: &str) -> Group {
    let body = RosterBody {
        group: random(),
        name: name.into(),
        admin: admin.keys().bundle().verify_key,
        epoch: 1,
        members: vec![RosterMember {
            name: admin.name().into(),
            bundle: admin.bundle().unwrap(),
            joined_ts: NOW,
        }],
    };
    Group {
        id: body.group,
        status: GroupStatus::Active,
        roster: Roster::sign(admin, &body).unwrap(),
        invited: vec![],
        joined_ts: Some(NOW),
    }
}

fn texts(store: &Store, thread: Thread) -> Vec<String> {
    let messages = store.messages(thread, None, 100).unwrap();
    messages
        .into_iter()
        .map(|m| match m.body {
            Body::Text(text) => text,
            Body::Media(info) => info.filename,
        })
        .collect()
}

// ---- opening and locking ----

#[test]
fn keystore_survives_restarts() {
    let setup = Setup::new();
    let mut store = Store::open(setup.dir.path()).unwrap();
    assert_eq!(store.load_keystore().unwrap(), None);
    store.save_keystore(b"first").unwrap();
    store.save_keystore(b"second").unwrap();
    drop(store);
    let store = Store::open(setup.dir.path()).unwrap();
    assert_eq!(store.load_keystore().unwrap().unwrap(), b"second");
}

#[test]
fn a_second_instance_is_kept_out() {
    let setup = Setup::new();
    let store = setup.open();
    let second = Store::open(setup.dir.path());
    assert!(matches!(second, Err(StoreError::InUse)), "{second:?}");
    drop(store);
    setup.open();
}

#[test]
fn data_from_a_newer_version_is_refused() {
    let setup = Setup::new();
    drop(setup.open());
    let conn = Connection::open(setup.dir.path().join(DB_FILE_NAME)).unwrap();
    conn.pragma_update(None, "user_version", 99).unwrap();
    drop(conn);
    let opened = Store::open(setup.dir.path());
    assert!(matches!(opened, Err(StoreError::NewerVersion)));
}

#[test]
fn locked_store_reveals_nothing() {
    let setup = Setup::new();
    let mut store = setup.open();
    let bob = Identity::generate("Bob");
    let id = store.add_contact(contact(&bob)).unwrap();
    let thread = Thread::Contact(id);
    store.add_message(&text(thread, None, "hi")).unwrap();
    store.lock();
    assert!(matches!(store.contacts().err(), Some(StoreError::Locked)));
    assert!(matches!(
        store.messages(thread, None, 10),
        Err(StoreError::Locked)
    ));
    assert!(matches!(
        store.add_message(&text(thread, None, "x")),
        Err(StoreError::Locked)
    ));
    // Someone else's keys do not open it.
    assert!(store.unlock(bob.at_rest_keys()).is_err());
    assert!(!store.is_unlocked());
    store.unlock(setup.me.at_rest_keys()).unwrap();
    assert_eq!(texts(&store, thread), ["hi"]);
}

#[test]
fn frames_wait_while_locked() {
    let setup = Setup::new();
    let mut store = Store::open(setup.dir.path()).unwrap();
    for frame in [&b"one"[..], b"two"] {
        store.push_pending(frame).unwrap();
    }
    drop(store);
    let mut store = setup.open();
    for expected in [&b"one"[..], b"two"] {
        let frame = store.next_pending().unwrap().unwrap();
        assert_eq!(frame.bytes, expected);
        store.remove_pending(&frame).unwrap();
    }
    assert_eq!(store.next_pending().unwrap(), None);

    let big = vec![0; 1024 * 1024];
    let accepted = (0..100).take_while(|_| store.push_pending(&big).is_ok());
    assert_eq!(accepted.count(), 64);
}

// ---- contacts, sessions, transactions ----

#[test]
fn contacts() {
    let setup = Setup::new();
    let mut store = setup.open();
    let mut bob = Identity::generate("Bob");
    let id = store.add_contact(contact(&bob)).unwrap();
    assert!(matches!(
        store.add_contact(contact(&bob)),
        Err(StoreError::DuplicateContact)
    ));

    bob.rotate_prekey(1);
    let mut changed = contact(&bob);
    changed.verified = true;
    changed.disappear_secs = Some(60);
    store.update_contact(id, changed.clone()).unwrap();
    let impostor = contact(&Identity::generate("Bob"));
    assert!(matches!(
        store.update_contact(id, impostor),
        Err(StoreError::IdentityMismatch)
    ));

    drop(store);
    let mut store = setup.open();
    let found = store.contact_by_key(&bob.keys().bundle().verify_key);
    let found = found.unwrap().unwrap();
    assert_eq!((found.id, &found.info), (id, &changed));
    assert_eq!(found.keys, bob.keys());

    store.delete_contact(id).unwrap();
    assert_eq!(store.contacts().unwrap().count(), 0);
    assert!(matches!(
        store.delete_contact(id),
        Err(StoreError::NotFound)
    ));
    drop(store);
    assert_eq!(setup.open().contacts().unwrap().count(), 0);
}

#[test]
fn a_failed_transaction_changes_nothing() {
    let setup = Setup::new();
    let mut store = setup.open();
    let (bob, eve) = (Identity::generate("Bob"), Identity::generate("Eve"));
    let id = store.add_contact(contact(&bob)).unwrap();
    let thread = Thread::Contact(id);
    let mut new = text(thread, None, "");
    new.body = media(info(0, [0; 32]));
    store.add_attachment(new, &mut &b"photo"[..]).unwrap();

    let result: Result<(), StoreError> = store.atomic(|s| {
        s.add_contact(contact(&eve))?;
        s.add_message(&text(thread, None, "draft"))?;
        // An inner success is undone along with the outer failure.
        s.atomic(|s| s.delete_contact(id))?;
        assert_eq!(s.contacts()?.count(), 1);
        Err(StoreError::NotFound)
    });
    assert!(result.is_err());
    let names: Vec<_> = store.contacts().unwrap().map(|c| &*c.info.name).collect();
    assert_eq!(names, ["Bob"]);
    // The cancelled deletion must not catch up with the file later either.
    store.add_message(&text(thread, None, "next")).unwrap();
    let messages = store.messages(thread, None, 10).unwrap();
    assert_eq!(messages.len(), 2);
    assert_eq!(*store.read_attachment(&messages[0]).unwrap(), b"photo");
}

#[test]
fn an_inner_failure_can_be_handled() {
    let setup = Setup::new();
    let mut store = setup.open();
    let bob = Identity::generate("Bob");
    let id = store.add_contact(contact(&bob)).unwrap();
    let thread = Thread::Contact(id);
    store
        .atomic(|s| {
            s.add_message(&text(thread, None, "kept"))?;
            let inner: Result<(), StoreError> = s.atomic(|s| {
                s.add_message(&text(thread, None, "dropped"))?;
                Err(StoreError::NotFound)
            });
            assert!(inner.is_err());
            Ok::<_, StoreError>(())
        })
        .unwrap();
    assert_eq!(texts(&store, thread), ["kept"]);
}

#[test]
fn a_message_is_not_lost_if_storing_it_fails() {
    let (ann, bob) = (Setup::new(), Setup::new());
    let (mut a, mut b) = (ann.open(), bob.open());
    let to_bob = a.add_contact(contact(&bob.me)).unwrap();
    let to_ann = b.add_contact(contact(&ann.me)).unwrap();
    let frame = a
        .with_sessions(to_bob, |s, peer| {
            Ok::<_, StoreError>(s.encrypt(&ann.me, peer, b"hello")?)
        })
        .unwrap();
    let receive = |b: &mut Store, fail: bool| {
        b.atomic(|b| {
            let plain = b.with_sessions(to_ann, |s, peer| {
                Ok::<_, StoreError>(s.decrypt(&bob.me, peer, &frame)?)
            })?;
            if fail {
                return Err(StoreError::Damaged("pretend the disk is full"));
            }
            Ok(plain.to_vec())
        })
    };
    assert!(receive(&mut b, true).is_err());
    assert_eq!(receive(&mut b, false).unwrap(), b"hello");
    drop(b);
    // The advanced session was saved, so the key is gone.
    let again = receive(&mut bob.open(), false);
    assert!(matches!(
        again,
        Err(StoreError::Crypto(CryptoError::Duplicate))
    ));
}

// ---- messages ----

#[test]
fn messages_are_ordered_and_paged() {
    let setup = Setup::new();
    let mut store = setup.open();
    let bob = Identity::generate("Bob");
    let id = store.add_contact(contact(&bob)).unwrap();
    let thread = Thread::Contact(id);
    for (ts, body) in [(3, "c"), (1, "a"), (2, "b1"), (2, "b2"), (u64::MAX, "z")] {
        let mut new = text(thread, Some(id), body);
        new.ts = ts;
        store.add_message(&new).unwrap().unwrap();
    }
    assert_eq!(texts(&store, thread), ["a", "b1", "b2", "c", "z"]);
    let page = store.messages(thread, None, 3).unwrap();
    let previous = store.messages(thread, Some(&page[0]), 3).unwrap();
    let bodies: Vec<_> = previous.iter().map(|m| m.body.clone()).collect();
    assert_eq!(bodies, ["a", "b1"].map(|t| Body::Text(t.into())));

    assert_eq!(store.unread(thread).unwrap(), 5);
    store.mark_read(thread).unwrap();
    assert_eq!(store.unread(thread).unwrap(), 0);
}

#[test]
fn duplicates_are_ignored_even_after_deletion() {
    let setup = Setup::new();
    let mut store = setup.open();
    let (bob, eve) = (Identity::generate("Bob"), Identity::generate("Eve"));
    let bob = store.add_contact(contact(&bob)).unwrap();
    let eve = store.add_contact(contact(&eve)).unwrap();
    let new = text(Thread::Contact(bob), Some(bob), "once");
    let key = store.add_message(&new).unwrap().unwrap();
    assert_eq!(store.add_message(&new).unwrap(), None);
    let known = |s: &Store| s.known(new.thread, bob, &new.msg_id).unwrap();
    assert_eq!(known(&store), Known::Stored(Status::Received));
    store.delete_messages(&[key]).unwrap();
    assert_eq!(known(&store), Known::Deleted);
    assert_eq!(store.add_message(&new).unwrap(), None);

    // Someone else reusing the id cannot block Bob's message, or vice versa.
    let mut other = new.clone();
    (other.thread, other.author) = (Thread::Contact(eve), Some(eve));
    assert!(store.add_message(&other).unwrap().is_some());
    // And nobody can write into another conversation.
    other.author = Some(bob);
    assert!(store.add_message(&other).is_err());
}

#[test]
fn receipts() {
    let setup = Setup::new();
    let mut store = setup.open();
    let ids = ["Bob", "Eve"].map(Identity::generate);
    let [bob, eve] = ids.map(|i| store.add_contact(contact(&i)).unwrap());
    let new = text(Thread::Contact(bob), None, "hi");
    let key = store.add_message(&new).unwrap().unwrap();
    store.enqueue(&entry(bob, Some(key), 1), NOW).unwrap();

    // Only the recipient can confirm.
    for thread in [Thread::Contact(eve), Thread::Contact(bob)] {
        assert_eq!(
            store.add_receipt(thread, eve, &new.msg_id, NOW).unwrap(),
            None
        );
    }
    assert_eq!(store.due(bob, false, NOW, 9).unwrap().len(), 1);
    for _ in 0..2 {
        let confirmed = store.add_receipt(Thread::Contact(bob), bob, &new.msg_id, NOW);
        assert_eq!(confirmed.unwrap(), Some(key));
    }
    assert!(store.due(bob, false, NOW, 9).unwrap().is_empty());
    store.set_status(key, Status::Failed).unwrap(); // too late
    assert!(!store.mark_sent(key).unwrap());
    let message = store.message(key).unwrap();
    assert_eq!(
        (message.status, message.delivered_to),
        (Status::Delivered, 1)
    );
}

#[test]
fn groups_and_their_receipts() {
    let setup = Setup::new();
    let mut store = setup.open();
    let ids = ["Bob", "Eve"].map(Identity::generate);
    let [bob, eve] = ids.map(|i| store.add_contact(contact(&i)).unwrap());
    let mut friends = group(&setup.me, "Friends");
    let key = store.save_group(&friends).unwrap();
    friends.status = GroupStatus::Left;
    assert_eq!(store.save_group(&friends).unwrap(), key);
    let thread = Thread::Group(key);

    let new = text(thread, None, "to all");
    let sent = store.add_message(&new).unwrap().unwrap();
    store.add_receipt(thread, bob, &new.msg_id, NOW).unwrap();
    store.add_receipt(thread, eve, &new.msg_id, NOW).unwrap();
    assert_eq!(store.message(sent).unwrap().delivered_to, 2);
    store.add_message(&text(thread, Some(bob), "yo")).unwrap();
    store
        .add_message(&text(Thread::Contact(bob), Some(bob), "private"))
        .unwrap();
    assert_eq!(texts(&store, thread), ["to all", "yo"]);
    assert_eq!(texts(&store, Thread::Contact(bob)), ["private"]);

    drop(store);
    let mut store = setup.open();
    let found = store.group_by_id(&friends.id).unwrap();
    assert_eq!(found, Some((key, friends)));
    store.delete_group(key).unwrap();
    assert!(store.groups().unwrap().is_empty());
    assert!(texts(&store, thread).is_empty());
    assert_eq!(texts(&store, Thread::Contact(bob)), ["private"]);
}

fn entry(to: ContactId, message: Option<MessageKey>, n: u8) -> NewOutboxEntry {
    NewOutboxEntry {
        contact: to,
        recipient: to,
        message,
        ack: [n; 16],
        urgent: false,
        item: OutboxItem::Envelope(vec![n]),
    }
}

#[test]
fn outbox_keeps_order_and_waits() {
    let setup = Setup::new();
    let mut store = setup.open();
    let ids = ["Bob", "Admin"].map(Identity::generate);
    let [bob, admin] = ids.map(|i| store.add_contact(contact(&i)).unwrap());
    let new = text(Thread::Contact(bob), None, "m");
    let message = store.add_message(&new).unwrap().unwrap();
    let first = store.enqueue(&entry(bob, None, 1), NOW).unwrap();
    store.enqueue(&entry(bob, Some(message), 2), NOW).unwrap();
    store.enqueue(&entry(bob, None, 3), NOW + 5).unwrap();
    let due = |s: &Store, now| -> Vec<_> {
        let entries = s.due(bob, false, now, 9).unwrap();
        entries.iter().map(|e| (e.new.ack[0], e.attempts)).collect()
    };
    assert_eq!(due(&store, NOW), [(1, 0), (2, 0)]);
    assert_eq!(store.in_flight(bob, NOW).unwrap(), 0);
    store.defer(first, NOW + 60).unwrap();
    assert_eq!(store.in_flight(bob, NOW).unwrap(), 1);
    assert_eq!(due(&store, NOW), [(2, 0)]);
    assert_eq!(due(&store, NOW + 60)[0], (1, 1));

    // Deleting an unsent message stops it from being sent.
    store.delete_messages(&[message]).unwrap();
    assert!(due(&store, NOW).is_empty());
    store.retry_now(bob, NOW).unwrap();
    assert_eq!(due(&store, NOW), [(1, 0), (3, 0)]);
    // Entries put aside for long stay aside.
    store.defer(first, NOW + 9999).unwrap();
    store.retry_now(bob, NOW).unwrap();
    assert_eq!(due(&store, NOW), [(3, 0)]);
    assert_eq!(store.in_flight(bob, NOW).unwrap(), 0);
    let waiting = store.awaiting(bob, &[1; 16]).unwrap();
    assert_eq!(waiting[0].new, entry(bob, None, 1));
    store.dequeue(first).unwrap();
    assert!(store.awaiting(bob, &[1; 16]).unwrap().is_empty());

    let mut receipt = entry(bob, None, 5);
    receipt.urgent = true;
    store.enqueue(&receipt, NOW).unwrap();
    assert_eq!(store.due(bob, true, NOW, 9).unwrap()[0].new, receipt);
    assert_eq!(due(&store, NOW), [(3, 0)]);

    // Relayed: handed to the admin, confirmed by the recipient.
    let mut relayed = entry(admin, None, 4);
    relayed.recipient = bob;
    store.enqueue(&relayed, NOW).unwrap();
    store.dequeue_received(admin, &[4; 16]).unwrap();
    assert_eq!(store.due(admin, false, NOW, 9).unwrap().len(), 1);
    assert!(store.queued_bytes(admin).unwrap() > 0);
    store.dequeue_received(bob, &[4; 16]).unwrap();
    assert!(store.due(admin, false, NOW, 9).unwrap().is_empty());
}

#[test]
fn settings_survive_restarts() {
    let setup = Setup::new();
    let mut store = setup.open();
    assert_eq!(store.settings().unwrap(), Settings::default());
    let settings = Settings {
        keep_secs: Some(5),
        prekey_rotated_at: NOW,
        tor: false,
        bridges: vec!["1.2.3.4:5".into()],
        lan: false,
        proxy: Some(gl_proto::Proxy {
            kind: gl_proto::ProxyKind::Http,
            host: "proxy.example".into(),
            port: 8080,
            user: "ann".into(),
            password: "a secret for the proxy".into(),
        }),
        web_ports_only: true,
    };
    store.save_settings(&settings).unwrap();
    drop(store);
    assert_eq!(setup.open().settings().unwrap(), settings);
    let file = std::fs::read(setup.dir.path().join(gl_store::DB_FILE_NAME)).unwrap();
    for text in ["proxy.example", "a secret for the proxy"] {
        assert!(!file.windows(text.len()).any(|w| w == text.as_bytes()));
    }
}

// ---- attachments ----

/// Send `data` from one store and return everything the receiver needs.
fn sent_attachment(data: &[u8]) -> (Setup, Store, Message, MediaInfo) {
    let setup = Setup::new();
    let mut store = setup.open();
    let bob = Identity::generate("Bob");
    let bob = store.add_contact(contact(&bob)).unwrap();
    let mut new = text(Thread::Contact(bob), None, "");
    new.body = media(info(0, [0; 32]));
    let (key, info) = store.add_attachment(new, &mut &*data).unwrap();
    let message = store.message(key).unwrap();
    (setup, store, message, info)
}

#[test]
fn attachments_arrive_in_any_order_across_restarts() {
    let data: Vec<u8> = (0..CHUNK_SIZE * 2 + 77).map(|i| (i / 7) as u8).collect();
    let (_ann, ann, sent, info) = sent_attachment(&data);
    assert_eq!(*ann.read_attachment(&sent).unwrap(), data);
    let chunk = |i| ann.read_chunk(&sent, i).unwrap();

    let setup = Setup::new();
    let mut store = setup.open();
    let from = Identity::generate("Ann");
    let from = store.add_contact(contact(&from)).unwrap();
    let thread = Thread::Contact(from);
    let mut new = text(thread, Some(from), "");
    new.body = media(info);
    let parent = new.msg_id;

    let add = |s: &mut Store, i, data: &[u8]| s.add_chunk(thread, from, &parent, i, data, NOW);
    assert_eq!(
        add(&mut store, 0, &chunk(0)).unwrap(),
        ChunkOutcome::Unexpected
    );
    let key = store.add_message(&new).unwrap().unwrap();
    assert_eq!(store.unread(thread).unwrap(), 0);
    assert_eq!(
        add(&mut store, 2, &chunk(2)).unwrap(),
        ChunkOutcome::Pending(key, chunk(2).len() as u64)
    );
    // Wrong length or position.
    for (i, bytes) in [
        (0, &b"short"[..]),
        (2, &chunk(1)),
        (3, b"x"),
        (u32::MAX, b"x"),
    ] {
        let outcome = add(&mut store, i, bytes).unwrap();
        assert_ne!(outcome, ChunkOutcome::Complete(key), "{i}");
    }
    drop(store);

    let mut store = setup.open();
    let message = store.message(key).unwrap();
    assert_eq!(message.status, Status::Receiving);
    assert!(store.read_attachment(&message).is_err());
    assert_eq!(
        add(&mut store, 0, &chunk(0)).unwrap(),
        ChunkOutcome::Pending(key, (chunk(0).len() + chunk(2).len()) as u64)
    );
    // A corrupt chunk is only noticed at the end; everything is asked for again.
    let mut bad = chunk(1).to_vec();
    bad[5] ^= 1;
    assert_eq!(
        add(&mut store, 1, &bad).unwrap(),
        ChunkOutcome::Mismatch(key)
    );
    let mut received = 0;
    for i in [1, 2] {
        received += chunk(i).len() as u64;
        assert_eq!(
            add(&mut store, i, &chunk(i)).unwrap(),
            ChunkOutcome::Pending(key, received)
        );
        assert_eq!(store.message(key).unwrap().received, Some(received));
    }
    assert_eq!(
        add(&mut store, 0, &chunk(0)).unwrap(),
        ChunkOutcome::Complete(key)
    );
    let message = store.message(key).unwrap();
    assert_eq!(message.status, Status::Received);
    assert_eq!(*store.read_attachment(&message).unwrap(), data);
    assert_eq!(store.unread(thread).unwrap(), 1);
}

#[test]
fn empty_and_oversized_attachments() {
    let (_setup, store, sent, info) = sent_attachment(b"");
    assert_eq!(info.chunks(), 0);
    assert!(store.read_attachment(&sent).unwrap().is_empty());

    let setup = Setup::new();
    let mut store = setup.open();
    let bob = Identity::generate("Bob");
    let bob = store.add_contact(contact(&bob)).unwrap();
    let mut new = text(Thread::Contact(bob), Some(bob), "");
    new.body = media(info.clone());
    let key = store.add_message(&new).unwrap().unwrap();
    assert_eq!(store.message(key).unwrap().status, Status::Received);

    let before = setup.files();
    let mut new = text(Thread::Contact(bob), None, "");
    new.body = media(info);
    let mut huge = std::io::Read::take(std::io::repeat(1), MAX_ATTACHMENT_SIZE + 1);
    let result = store.add_attachment(new, &mut huge);
    assert!(matches!(result, Err(StoreError::TooLarge)));
    assert_eq!(setup.files(), before);
}

#[test]
fn leftover_files_are_removed_at_start() {
    let (setup, store, sent, _) = sent_attachment(b"keep");
    drop(store);
    let files = setup.dir.path().join(ATTACHMENTS_DIR);
    fs::write(files.join("0".repeat(32)), b"orphan").unwrap();
    let store = setup.open();
    assert_eq!(setup.files(), 1);
    assert_eq!(*store.read_attachment(&sent).unwrap(), b"keep");
}

// ---- what is on the disk ----

#[test]
fn nothing_readable_reaches_the_disk() {
    let setup = Setup::new();
    let mut store = setup.open();
    let (blob, _) = create_keystore(
        &setup.me,
        "correct horse",
        KdfParams {
            memory_kib: 64,
            passes: 1,
            lanes: 1,
        },
    )
    .unwrap();
    store.save_keystore(&blob).unwrap();
    let bob = Identity::generate("Robert Tables");
    let mut card = contact(&bob);
    card.onion = Some("bobsaddress.onion".into());
    let id = store.add_contact(card).unwrap();
    let thread = Thread::Contact(id);
    let new = text(thread, Some(id), "meet at midnight");
    store.add_message(&new).unwrap();
    let mut file = text(thread, None, "");
    file.body = media(info(0, [0; 32]));
    let content = b"account 12345678 ".repeat(20);
    let (_, sent) = store.add_attachment(file, &mut &*content).unwrap();
    let friends = group(&setup.me, "Secret Society");
    store.save_group(&friends).unwrap();
    let mut queued = entry(id, None, 0);
    queued.item = OutboxItem::Envelope(b"queued words".to_vec());
    store.enqueue(&queued, NOW).unwrap();
    store
        .with_sessions(id, |s, peer| {
            s.encrypt(&setup.me, peer, b"").map_err(StoreError::from)
        })
        .unwrap();
    drop(store);

    let raw = setup.raw();
    let (bob, me) = (bob.keys(), setup.me.keys());
    let secrets: [&[u8]; 14] = [
        b"correct horse",
        b"Robert",
        b"bobsaddress",
        b"midnight",
        b"tax-return",
        b"application/pdf",
        b"account 1234",
        b"Secret Society",
        b"queued words",
        &sent.sha256,
        &friends.id,
        &bob.bundle().verify_key,
        &bob.bundle().dh_key,
        &me.bundle().verify_key,
    ];
    for secret in secrets {
        let shown = String::from_utf8_lossy(secret);
        assert!(!contains(&raw, secret), "found on disk: {shown}");
    }
    // The search itself works: these are documented as visible.
    assert!(contains(&raw, &new.msg_id));
    assert!(contains(&raw, b"CREATE TABLE"));
}

#[test]
fn deleted_data_leaves_the_files_even_in_encrypted_form() {
    let setup = Setup::new();
    let mut store = setup.open();
    let bob = Identity::generate("Bob");
    let id = store.add_contact(contact(&bob)).unwrap();
    let thread = Thread::Contact(id);
    for n in 0..40 {
        let body = format!("message {n} {}", "x".repeat(n * 100));
        store.add_message(&text(thread, Some(id), &body)).unwrap();
    }
    let mut file = text(thread, None, "");
    file.body = media(info(0, [0; 32]));
    store.add_attachment(file, &mut &b"photo"[..]).unwrap();
    drop(store);

    let conn = Connection::open(setup.dir.path().join(DB_FILE_NAME)).unwrap();
    let mut stmt = conn.prepare("SELECT body FROM messages").unwrap();
    let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0)).unwrap();
    // The first bytes hold the random nonce, so each prefix is unique.
    let bodies: HashSet<Vec<u8>> = rows.map(|b| b.unwrap()[..24].to_vec()).collect();
    drop(stmt);
    drop(conn);
    assert_eq!(bodies.len(), 41);
    let before = setup.raw();
    assert!(bodies.iter().all(|b| contains(&before, b)));

    let mut store = setup.open();
    store.delete_thread(thread).unwrap();
    assert_eq!(setup.files(), 0);
    drop(store);
    let after = setup.raw();
    assert!(!bodies.iter().any(|b| contains(&after, b)));
}

/// Deleted data must not linger in the journal while the app keeps running.
#[test]
fn the_journal_is_emptied_after_every_change() {
    let setup = Setup::new();
    let mut store = setup.open();
    let bob = Identity::generate("Bob");
    let id = store.add_contact(contact(&bob)).unwrap();
    let new = text(Thread::Contact(id), Some(id), "short-lived");
    let key = store.add_message(&new).unwrap().unwrap();
    store.delete_messages(&[key]).unwrap();
    let journal = setup.dir.path().join(format!("{DB_FILE_NAME}-journal"));
    assert_eq!(fs::metadata(&journal).map_or(0, |m| m.len()), 0);
    drop(store);
    assert!(!journal.exists() || fs::metadata(&journal).unwrap().len() == 0);
}

#[test]
fn purge_works_while_locked() {
    let setup = Setup::new();
    let mut store = setup.open();
    let bob = Identity::generate("Bob");
    let id = store.add_contact(contact(&bob)).unwrap();
    let thread = Thread::Contact(id);
    let mut add = |body: &str, now, ttl| {
        let mut new = text(thread, Some(id), body);
        // The author's clock is wrong; only ours counts.
        (new.ts, new.now, new.ttl) = (1, now, ttl);
        store.add_message(&new).unwrap().unwrap();
    };
    add("timer 10", NOW, Some(10));
    add("timer 100", NOW, Some(100));
    add("old", NOW - 1000, None);
    add("new", NOW, None);
    store.lock();
    assert_eq!(store.purge(NOW + 9, None).unwrap(), 0);
    assert_eq!(store.purge(NOW + 10, None).unwrap(), 1);
    assert_eq!(store.purge(NOW + 10, Some(500)).unwrap(), 1);
    store.unlock(setup.me.at_rest_keys()).unwrap();
    assert_eq!(texts(&store, thread), ["timer 100", "new"]);
}

/// Version 0.1.0 started the timer at once, even for undelivered messages.
#[test]
fn data_from_version_0_1_0_is_upgraded() {
    let setup = Setup::new();
    let mut store = setup.open();
    let id = store
        .add_contact(contact(&Identity::generate("Bob")))
        .unwrap();
    let thread = Thread::Contact(id);
    let mut add = |body: &str| {
        store
            .add_message(&text(thread, None, body))
            .unwrap()
            .unwrap()
    };
    let (waiting, delivered) = (add("waiting"), add("delivered"));
    let entry = NewOutboxEntry {
        contact: id,
        recipient: id,
        message: Some(waiting),
        ack: random(),
        urgent: false,
        item: OutboxItem::Chunk { index: 0 },
    };
    store.enqueue(&entry, NOW).unwrap();
    drop(store);
    let conn = Connection::open(setup.dir.path().join(DB_FILE_NAME)).unwrap();
    conn.execute_batch(
        "ALTER TABLE messages DROP COLUMN ttl;
         ALTER TABLE messages DROP COLUMN held;
         UPDATE messages SET expires_at = stored_at + 30;
         PRAGMA user_version = 1;",
    )
    .unwrap();
    drop(conn);

    let mut store = setup.open();
    let timer = |s: &Store, key| {
        let message = s.message(key).unwrap();
        (message.ttl, message.expires_at)
    };
    assert_eq!(timer(&store, waiting), (Some(30), None));
    assert_eq!(timer(&store, delivered), (None, Some(NOW + 30)));
    assert_eq!(store.purge(NOW + 60, Some(1)).unwrap(), 1);
    let id_of_waiting = store.message(waiting).unwrap().msg_id;
    for now in [NOW + 100, NOW + 120] {
        // A repeated confirmation does not start the timer again.
        store.add_receipt(thread, id, &id_of_waiting, now).unwrap();
        assert_eq!(timer(&store, waiting), (None, Some(NOW + 130)));
    }
    assert_eq!(store.purge(NOW + 130, None).unwrap(), 1);
}

#[test]
fn wipe_destroys_everything_even_while_locked() {
    let (setup, mut store, _, _) = sent_attachment(b"photo");
    store.save_keystore(b"encrypted keys").unwrap();
    store.push_pending(b"frame").unwrap();
    store.lock();
    store.wipe().unwrap();
    assert_eq!(setup.files(), 0);
    // Usable again at once, with nothing left of the old data.
    store.unlock(setup.me.at_rest_keys()).unwrap();
    assert_eq!(store.next_pending().unwrap(), None);
    assert_eq!(store.load_keystore().unwrap(), None);
    assert_eq!(store.contacts().unwrap().count(), 0);
}
