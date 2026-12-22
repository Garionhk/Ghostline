//! Complete Ghostlines talking over a simulated, unreliable network.

#![allow(clippy::unwrap_used)]

use std::{collections::BTreeSet, fs};

use ed25519_dalek::{Signer, SigningKey};
use gl_core::*;
use gl_proto::{CardBody, KeyBundle, Signed};
use proptest::{prelude::*, sample::Index};
use rusqlite::Connection;
use tempfile::TempDir;

const FAST: KdfParams = KdfParams {
    memory_kib: 64,
    passes: 1,
    lanes: 1,
};
const DAY: u64 = 24 * 3600;

struct Node {
    engine: Option<Engine>,
    dir: TempDir,
    fp: gl_crypto::Fingerprint,
    events: Vec<Event>,
}

struct World {
    nodes: Vec<Node>,
    links: BTreeSet<(usize, usize)>,
    /// Packets on the wire: from, to, content.
    wire: Vec<(usize, usize, Vec<u8>)>,
    now: u64,
}

impl World {
    /// `n` users who are all each other's verified contacts, not connected.
    fn new(n: usize) -> Self {
        let mut world = Self {
            nodes: Vec::new(),
            links: BTreeSet::new(),
            wire: Vec::new(),
            now: 1_800_000_000,
        };
        for i in 0..n {
            let dir = TempDir::new().unwrap();
            let store = Store::open(dir.path()).unwrap();
            store.unsafe_fast_for_tests().unwrap();
            let mut engine = Engine::new(store);
            engine.set_now(world.now);
            engine
                .create_identity(&format!("User{i}"), "pass", FAST)
                .unwrap();
            let card = engine.my_card().unwrap();
            let fp = gl_crypto::Card::import(&card).unwrap().keys.fingerprint();
            world.nodes.push(Node {
                engine: Some(engine),
                dir,
                fp,
                events: vec![],
            });
        }
        for a in 0..n {
            for b in (0..n).filter(|b| *b != a) {
                world.introduce(a, b);
            }
        }
        world
    }

    fn introduce(&mut self, a: usize, b: usize) {
        let card = self.at(b).my_card().unwrap();
        let id = self.at(a).add_contact(&card).unwrap();
        self.at(a).set_verified(id, true).unwrap();
    }

    fn at(&mut self, i: usize) -> &mut Engine {
        let now = self.now;
        let engine = self.nodes[i].engine.as_mut().unwrap();
        engine.set_now(now);
        engine
    }

    /// `a`'s contact entry for `b`.
    fn id(&mut self, a: usize, b: usize) -> ContactId {
        let fp = self.nodes[b].fp;
        let contacts = self.at(a).contacts().unwrap();
        let contact = contacts.iter().find(|c| c.keys.fingerprint() == fp);
        contact.unwrap().id
    }

    fn chat(&mut self, a: usize, b: usize) -> Thread {
        Thread::Contact(self.id(a, b))
    }

    fn connect(&mut self, a: usize, b: usize) {
        self.links.insert((a.min(b), a.max(b)));
        for (x, y) in [(a, b), (b, a)] {
            let peer = self.nodes[y].fp;
            self.at(x).on_net(NetEvent::Connected(peer)).unwrap();
        }
        self.collect();
    }

    fn disconnect(&mut self, a: usize, b: usize) {
        if !self.links.remove(&(a.min(b), a.max(b))) {
            return;
        }
        self.wire
            .retain(|(from, to, _)| (from.min(to), from.max(to)) != (&a.min(b), &a.max(b)));
        for (x, y) in [(a, b), (b, a)] {
            let peer = self.nodes[y].fp;
            self.at(x).on_net(NetEvent::Disconnected(peer)).unwrap();
        }
    }

    fn connect_all(&mut self) {
        for b in 0..self.nodes.len() {
            for a in 0..b {
                self.connect(a, b);
            }
        }
    }

    /// Move what the engines want to send onto the wire.
    fn collect(&mut self) {
        for from in 0..self.nodes.len() {
            for (peer, packet) in self.at(from).take_outgoing() {
                let to = self.nodes.iter().position(|n| n.fp == peer).unwrap();
                if self.links.contains(&(from.min(to), from.max(to))) {
                    self.wire.push((from, to, packet));
                }
            }
            let events = self.at(from).take_events();
            self.nodes[from].events.extend(events);
        }
    }

    fn deliver(&mut self, index: usize) {
        let (from, to, packet) = self.wire.remove(index);
        let peer = self.nodes[from].fp;
        let event = NetEvent::Packet(peer, packet);
        self.at(to).on_net(event).unwrap();
        self.collect();
    }

    /// Deliver everything, in order, until it is quiet.
    fn settle(&mut self) {
        self.collect();
        let mut delivered = 0;
        while !self.wire.is_empty() {
            self.deliver(0);
            delivered += 1;
            assert!(delivered < 20_000, "the network never becomes quiet");
        }
    }

    fn wait(&mut self, secs: u64) {
        self.now += secs;
        for i in 0..self.nodes.len() {
            self.at(i).tick().unwrap();
        }
        self.settle();
    }

    fn say(&mut self, from: usize, thread: Thread, text: &str) -> MessageKey {
        self.at(from).send_text(thread, text).unwrap()
    }

    fn texts(&mut self, at: usize, thread: Thread) -> Vec<String> {
        let messages = self.at(at).messages(thread, None, 1000).unwrap();
        let text = |m: Message| match m.body {
            Body::Text(text) => text,
            Body::Media(info) => format!("[{} {:?}]", info.filename, m.status),
        };
        messages.into_iter().map(text).collect()
    }

    fn status(&mut self, at: usize, key: MessageKey) -> Status {
        self.at(at).message(key).unwrap().status
    }

    fn file(&self, at: usize, name: &str, len: usize) -> (std::path::PathBuf, Vec<u8>) {
        let path = self.nodes[at].dir.path().join(name);
        let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        fs::write(&path, &data).unwrap();
        (path, data)
    }

    /// The file received in `thread`, if it is complete.
    fn received(&mut self, at: usize, thread: Thread) -> Option<Vec<u8>> {
        let messages = self.at(at).messages(thread, None, 1000).unwrap();
        let done = |m: &&Message| m.file.is_some() && m.status == Status::Received;
        let key = messages.iter().find(done)?.key;
        Some(self.at(at).read_attachment(key).unwrap())
    }

    /// A group of everyone, administered by user 0. Everybody is connected.
    fn group(&mut self) -> Vec<GroupKey> {
        self.connect_all();
        let key = self.at(0).create_group("Friends").unwrap();
        let mut keys = vec![key];
        for i in 1..self.nodes.len() {
            let id = self.id(0, i);
            self.at(0).invite(key, id).unwrap();
            self.settle();
            let (theirs, group) = self.at(i).groups().unwrap().pop().unwrap();
            assert_eq!(group.status, GroupStatus::Invited);
            self.at(i).answer_invite(theirs, true).unwrap();
            self.settle();
            keys.push(theirs);
        }
        keys
    }

    /// Disconnect and restart someone as if they had restored an old backup.
    fn lose_sessions(&mut self, at: usize) {
        for other in 0..self.nodes.len() {
            self.disconnect(at, other);
        }
        self.nodes[at].engine = None;
        let db = self.nodes[at].dir.path().join("ghostline.sqlite3");
        let conn = Connection::open(db).unwrap();
        assert!(conn.execute("DELETE FROM sessions", []).unwrap() > 0);
        drop(conn);
        let store = Store::open(self.nodes[at].dir.path()).unwrap();
        self.nodes[at].engine = Some(Engine::new(store));
        self.at(at).unlock("pass").unwrap();
    }

    fn members(&mut self, at: usize, key: GroupKey) -> usize {
        let groups = self.at(at).groups().unwrap();
        let group = &groups.iter().find(|(k, _)| *k == key).unwrap().1;
        group.roster.peek().unwrap().members.len()
    }

    fn group_status(&mut self, at: usize, key: GroupKey) -> GroupStatus {
        let groups = self.at(at).groups().unwrap();
        groups.iter().find(|(k, _)| *k == key).unwrap().1.status
    }
}

// ---- one to one ----

#[test]
fn messages_wait_for_a_connection_and_are_confirmed() {
    let mut w = World::new(2);
    let (to_b, to_a) = (w.chat(0, 1), w.chat(1, 0));
    let first = w.say(0, to_b, "one");
    w.say(0, to_b, "two");
    w.wait(100);
    assert_eq!(w.status(0, first), Status::Sending);
    w.connect(0, 1);
    assert_eq!(w.status(0, first), Status::Sent);
    w.settle();
    assert_eq!(w.status(0, first), Status::Delivered);
    assert_eq!(w.texts(1, to_a), ["one", "two"]);
    assert_eq!(w.at(1).unread(to_a).unwrap(), 2);
    w.say(1, to_a, "three");
    w.settle();
    assert_eq!(w.texts(0, to_b), ["one", "two", "three"]);
    // Everything was confirmed, so nothing is sent again.
    w.now += 10_000;
    for i in 0..2 {
        w.at(i).tick().unwrap();
        assert!(w.at(i).take_outgoing().is_empty());
    }
}

#[test]
fn lost_packets_are_sent_again_but_shown_once() {
    let mut w = World::new(2);
    let (to_b, to_a) = (w.chat(0, 1), w.chat(1, 0));
    w.connect(0, 1);
    let key = w.say(0, to_b, "hello");
    w.collect();
    w.wire.clear(); // the message is lost
    w.wait(59);
    assert_eq!(w.texts(1, to_a), [""; 0]);
    w.now += 1;
    w.at(0).tick().unwrap();
    w.collect();
    w.deliver(0);
    w.wire.clear(); // the confirmation is lost
    assert_eq!(w.status(0, key), Status::Sent);
    w.wait(120);
    assert_eq!(w.status(0, key), Status::Delivered);
    assert_eq!(w.texts(1, to_a), ["hello"]);
}

/// Both sides have a full window of unconfirmed messages. The confirmations
/// must still get through.
#[test]
fn a_backlog_on_both_sides_does_not_block() {
    let mut w = World::new(2);
    let (to_b, to_a) = (w.chat(0, 1), w.chat(1, 0));
    w.connect(0, 1);
    w.settle();
    for i in 0..20 {
        w.say(0, to_b, &format!("a{i}"));
        w.say(1, to_a, &format!("b{i}"));
    }
    w.settle();
    assert_eq!(w.texts(0, to_b).len(), 40);
    assert_eq!(w.texts(1, to_a).len(), 40);
}

#[test]
fn files_survive_interruptions() {
    let mut w = World::new(2);
    let (to_b, to_a) = (w.chat(0, 1), w.chat(1, 0));
    // Enough chunks that the sending window matters.
    let (path, data) = w.file(0, "photo.jpg", 12 * 256 * 1024 + 5);
    w.connect(0, 1);
    w.settle();
    let key = w.at(0).send_file(to_b, &path).unwrap();
    fs::remove_file(path).unwrap(); // the store has its own copy
    w.collect();
    assert_eq!(w.wire.len(), 4);
    for round in 0..5 {
        for _ in 0..3 {
            if !w.wire.is_empty() {
                w.deliver(0);
            }
        }
        assert_eq!(w.received(1, to_a), None, "round {round}");
        w.disconnect(0, 1);
        w.connect(0, 1);
    }
    assert_eq!(w.texts(1, to_a), ["[photo.jpg Receiving]"]);
    w.settle();
    assert_eq!(w.received(1, to_a).unwrap(), data);
    assert_eq!(w.status(0, key), Status::Delivered);

    let (path, _) = w.file(1, "empty.txt", 0);
    w.at(1).send_file(to_a, &path).unwrap();
    w.settle();
    assert_eq!(w.texts(0, to_b)[1], "[empty.txt Received]");
}

#[test]
fn disappearing_messages_go_on_both_sides() {
    let mut w = World::new(2);
    let (to_b, to_a) = (w.chat(0, 1), w.chat(1, 0));
    w.connect(0, 1);
    let id = w.id(0, 1);
    w.at(0).set_disappear(id, Some(30)).unwrap();
    w.say(0, to_b, "secret");
    w.settle();
    w.at(0).set_disappear(id, None).unwrap();
    w.say(0, to_b, "stays");
    w.wait(20);
    assert_eq!(w.texts(1, to_a), ["secret", "stays"]);
    w.at(1).lock();
    w.wait(20);
    assert_eq!(w.texts(0, to_b), ["stays"]);
    w.at(1).unlock("pass").unwrap();
    assert_eq!(w.texts(1, to_a), ["stays"]);

    w.at(1).set_keep_secs(Some(DAY)).unwrap();
    w.wait(DAY + 60);
    assert_eq!(w.texts(1, to_a), [""; 0]);
    assert_eq!(w.texts(0, to_b), ["stays"]);
}

#[test]
fn nothing_disappears_before_it_is_delivered() {
    let mut w = World::new(2);
    let (to_b, to_a) = (w.chat(0, 1), w.chat(1, 0));
    let id = w.id(0, 1);
    w.at(0).set_disappear(id, Some(30)).unwrap();
    w.at(0).set_keep_secs(Some(3600)).unwrap();
    w.say(0, to_b, "secret");
    let (path, data) = w.file(0, "photo.jpg", 12 * 256 * 1024);
    w.at(0).send_file(to_b, &path).unwrap();
    w.wait(20);
    w.wait(20);
    assert_eq!(w.texts(0, to_b).len(), 2);

    // The text arrives and the file does so only partly.
    w.connect(0, 1);
    for _ in 0..12 {
        w.deliver(0);
    }
    w.disconnect(0, 1);
    assert_eq!(w.texts(1, to_a), ["secret", "[photo.jpg Receiving]"]);
    w.wait(40);
    assert_eq!(w.texts(1, to_a), ["[photo.jpg Receiving]"]);
    assert_eq!(w.texts(0, to_b), ["[photo.jpg Sent]"]);

    w.connect(0, 1);
    w.settle();
    assert_eq!(w.received(1, to_a).unwrap(), data);
    w.wait(29);
    assert_eq!(w.texts(0, to_b), ["[photo.jpg Delivered]"]);
    assert_eq!(w.texts(1, to_a), ["[photo.jpg Received]"]);
    w.wait(11);
    assert_eq!(w.texts(0, to_b), [""; 0]);
    assert_eq!(w.texts(1, to_a), [""; 0]);

    // Progress was reported from the announcement on, without going back.
    let reported = w.nodes[1].events.iter().filter_map(|e| match e {
        Event::Receiving(_, received) => Some(*received),
        _ => None,
    });
    let reported: Vec<u64> = reported.collect();
    assert_eq!(reported[0], 0);
    assert!(reported.is_sorted(), "{reported:?}");
    assert_eq!(*reported.last().unwrap(), 11 * 256 * 1024);

    // The same for the general limit, here after days.
    w.at(0).set_disappear(id, None).unwrap();
    w.disconnect(0, 1);
    w.say(0, to_b, "late");
    w.wait(3 * DAY);
    assert_eq!(w.texts(0, to_b), ["late"]);
    w.connect(0, 1);
    w.settle();
    assert_eq!(w.texts(1, to_a), ["late"]);
    w.wait(11);
    assert_eq!(w.texts(0, to_b), [""; 0]);
}

#[test]
fn messages_received_while_locked_appear_after_unlock() {
    let mut w = World::new(2);
    let (to_b, to_a) = (w.chat(0, 1), w.chat(1, 0));
    w.connect(0, 1);
    w.at(1).lock();
    assert!(matches!(w.at(1).contacts(), Err(CoreError::Locked)));
    let key = w.say(0, to_b, "psst");
    w.settle();
    assert_eq!(w.status(0, key), Status::Sent);
    assert!(w.at(1).unlock("wrong").is_err());
    w.at(1).unlock("pass").unwrap();
    w.settle();
    assert_eq!(w.texts(1, to_a), ["psst"]);
    assert_eq!(w.status(0, key), Status::Delivered);

    w.at(1).change_passphrase("pass", "new", FAST).unwrap();
    w.at(1).lock();
    assert!(w.at(1).unlock("pass").is_err());
    w.at(1).unlock("new").unwrap();
    assert_eq!(w.texts(1, to_a), ["psst"]);
}

#[test]
fn conversations_recover_when_a_session_is_lost() {
    let mut w = World::new(2);
    let (to_b, to_a) = (w.chat(0, 1), w.chat(1, 0));
    w.connect(0, 1);
    w.say(0, to_b, "before");
    w.settle();
    w.say(1, to_a, "reply");
    w.settle();
    w.lose_sessions(1);
    w.connect(0, 1);

    let key = w.say(0, to_b, "after");
    w.settle();
    w.wait(60);
    assert_eq!(w.status(0, key), Status::Delivered);
    assert_eq!(w.texts(1, to_a), ["before", "reply", "after"]);
}

#[test]
fn old_cards_and_rotated_keys_keep_working() {
    let mut w = World::new(3);
    let (to_b, to_a) = (w.chat(0, 1), w.chat(1, 0));
    let prekey = |w: &mut World, a, b| {
        let id = w.id(a, b);
        let contact = w.at(a).contact(id).unwrap();
        contact.keys.bundle().prekey_id
    };
    // Users 0 and 1 hear of each other's new keys, user 2 is away for months.
    w.connect(0, 1);
    for _ in 0..10 {
        w.wait(7 * DAY);
    }
    assert_eq!(prekey(&mut w, 0, 1), 11);
    assert_eq!(prekey(&mut w, 2, 1), 1);
    w.say(0, to_b, "hi");
    w.settle();
    assert_eq!(w.texts(1, to_a), ["hi"]);

    // User 2's first message uses a key user 1 has long deleted.
    let thread = w.chat(2, 1);
    let key = w.say(2, thread, "remember me?");
    w.connect(1, 2);
    w.settle();
    w.wait(60);
    assert_eq!(w.status(2, key), Status::Delivered);
    assert_eq!(prekey(&mut w, 2, 1), 11);
}

#[test]
fn onion_addresses_are_kept_up_to_date() {
    let mut w = World::new(2);
    let known = |w: &mut World| {
        let id = w.id(0, 1);
        w.at(0).contact(id).unwrap().info.onion
    };
    let address = known(&mut w).unwrap();
    let _ = w.at(0).take_network_change();
    w.connect(0, 1);
    w.at(1).set_tor(false, vec![]).unwrap();
    w.settle();
    assert_eq!(known(&mut w), None);
    let network = w.at(0).take_network_change().unwrap().unwrap();
    assert_eq!(network.contacts[0].onion, None);
    let network = w.at(1).take_network_change().unwrap().unwrap();
    assert!(network.tor.is_none());
    let bridge = "Bridge obfs4 1.2.3.4:5 AB cert=x";
    w.at(1).set_tor(true, vec![bridge.into()]).unwrap();
    w.settle();
    assert_eq!(known(&mut w), Some(address));
    let network = w.at(1).take_network_change().unwrap().unwrap();
    assert_eq!(
        network.tor.unwrap().access.bridges,
        ["obfs4 1.2.3.4:5 AB cert=x"]
    );
    assert!(w.at(1).set_tor(true, vec!["a\nb".into()]).is_err());

    let mut proxy = Proxy {
        kind: ProxyKind::Socks5,
        host: " 127.0.0.1 ".into(),
        port: 1080,
        user: String::new(),
        password: String::new(),
    };
    w.at(1).set_restrictions(Some(proxy.clone()), true).unwrap();
    // Other changes keep it.
    w.at(1).set_tor(true, vec![]).unwrap();
    let access = w.at(1).take_network_change().unwrap().unwrap();
    let access = access.tor.unwrap().access;
    assert_eq!(access.proxy.unwrap().host, "127.0.0.1");
    assert!(access.web_ports_only);
    proxy.port = 0;
    assert!(w.at(1).set_restrictions(Some(proxy), true).is_err());
    let settings = w.at(1).settings().unwrap();
    assert_eq!(settings.proxy.unwrap().port, 1080);
}

#[test]
fn a_newer_card_updates_the_address_but_not_the_name() {
    let mut w = World::new(2);
    let id = w.id(0, 1);
    w.at(0).rename_contact(id, "Buddy").unwrap();
    let with = w.at(1).my_card().unwrap();
    w.connect(0, 1);
    w.at(1).set_tor(false, vec![]).unwrap();
    let without = w.at(1).my_card().unwrap();
    w.settle();
    assert_eq!(w.at(0).contact(id).unwrap().info.onion, None);
    assert!(w.at(0).add_contact(&without).is_err());
    assert_eq!(w.at(0).add_contact(&with).unwrap(), id);
    let info = w.at(0).contact(id).unwrap().info;
    assert!(info.onion.is_some() && info.verified);
    assert_eq!(info.name, "Buddy");
}

#[test]
fn writing_to_someone_offline_calls_them() {
    let mut w = World::new(2);
    w.at(0).take_calls();
    let to_b = w.chat(0, 1);
    w.say(0, to_b, "hello?");
    let peer = w.nodes[1].fp;
    assert!(w.at(0).take_calls().contains(&peer));
    w.connect(0, 1);
    w.say(0, to_b, "ah, there you are");
    assert!(w.at(0).take_calls().is_empty());
}

#[test]
fn wipe_leaves_a_fresh_start() {
    let mut w = World::new(2);
    w.connect(0, 1);
    w.at(1).lock();
    w.at(1).wipe().unwrap();
    assert!(!w.at(1).has_identity().unwrap());
    w.at(1).create_identity("New", "p", FAST).unwrap();
    assert!(w.at(1).contacts().unwrap().is_empty());
}

#[test]
fn input_is_checked() {
    let mut w = World::new(2);
    let thread = w.chat(0, 1);
    assert!(w.at(0).send_text(thread, " \n").is_err());
    assert!(w.at(0).send_text(thread, &"x".repeat(70_000)).is_err());
    let own = w.at(0).my_card().unwrap();
    assert!(w.at(0).add_contact(&own).is_err());
    let known = w.at(1).my_card().unwrap();
    assert!(w.at(0).add_contact(&known).is_err());
    let id = w.id(0, 1);
    assert!(w.at(0).rename_contact(id, "a\u{202E}b").is_err());
    w.at(0).rename_contact(id, " 小明 ").unwrap();
    assert_eq!(w.at(0).contact(id).unwrap().info.name, "小明");
    let stranger = NetEvent::Packet(gl_crypto::Fingerprint([1; 32]), vec![1, 2, 3]);
    w.at(0).on_net(stranger).unwrap();
}

/// 12 MB, more than what is received without asking.
const LARGE: usize = 12 * 1024 * 1024 + 7;

#[test]
fn large_files_wait_until_accepted() {
    let mut w = World::new(2);
    let (to_b, to_a) = (w.chat(0, 1), w.chat(1, 0));
    w.connect(0, 1);
    w.settle();
    let (path, data) = w.file(0, "film.bin", LARGE);
    let sent = w.at(0).send_file(to_b, &path).unwrap();
    w.settle();
    // Nothing is stored, and other messages get through.
    w.say(0, to_b, "did you get it?");
    w.settle();
    w.wait(3600);
    assert_eq!(
        w.texts(1, to_a),
        ["[film.bin Receiving]", "did you get it?"]
    );
    let waiting = w.at(1).messages(to_a, None, 9).unwrap().remove(0);
    assert_eq!((waiting.hold, waiting.received), (Hold::Told, Some(0)));
    assert_eq!(w.at(1).unread(to_a).unwrap(), 2);
    assert_eq!(w.status(0, sent), Status::Sent);
    // The answer reaches a sender who is away later.
    w.disconnect(0, 1);
    w.at(1).accept_file(waiting.key).unwrap();
    w.connect(0, 1);
    w.settle();
    assert_eq!(w.received(1, to_a).unwrap(), data);
    assert_eq!(w.status(0, sent), Status::Delivered);

    let refused = w.at(0).send_file(to_b, &path).unwrap();
    w.settle();
    let waiting = w.at(1).messages(to_a, None, 1).unwrap().remove(0);
    assert_eq!(waiting.hold, Hold::Told);
    w.at(1).delete_messages(&[waiting.key]).unwrap();
    w.settle();
    assert_eq!(w.status(0, refused), Status::Failed);
    w.wait(8 * DAY);
    assert_eq!(w.texts(1, to_a).len(), 2);
}

#[test]
fn a_contact_cannot_fill_the_disk() {
    let mut w = World::new(2);
    let (to_b, to_a) = (w.chat(0, 1), w.chat(1, 0));
    w.at(1).limit_space_for_tests(5_500_000);
    for i in 0..10 {
        let (path, _) = w.file(0, &format!("{i}.bin"), 900_000);
        w.at(0).send_file(to_b, &path).unwrap();
    }
    w.connect(0, 1);
    w.settle();
    let messages = w.at(1).messages(to_a, None, 100).unwrap();
    let held = messages.iter().filter(|m| m.hold != Hold::None).count();
    assert_eq!((messages.len(), held), (10, 5));
}

#[test]
fn large_files_in_groups_wait_too() {
    let mut w = World::new(3);
    let keys = w.group();
    let (path, data) = w.file(1, "film.bin", LARGE);
    let sent = w.at(1).send_file(Thread::Group(keys[1]), &path).unwrap();
    w.settle();
    for i in [0, 2] {
        let thread = Thread::Group(keys[i]);
        let waiting = w.at(i).messages(thread, None, 1).unwrap().remove(0);
        assert_eq!(waiting.hold, Hold::Told, "{i}");
        w.at(i).accept_file(waiting.key).unwrap();
        w.settle();
        assert_eq!(w.received(i, thread).unwrap(), data, "{i}");
    }
    assert_eq!(w.at(1).message(sent).unwrap().delivered_to, 2);
}

#[test]
fn photos_are_sent_without_their_details() {
    let mut w = World::new(2);
    let (to_b, to_a) = (w.chat(0, 1), w.chat(1, 0));
    let path = w.nodes[0].dir.path().join("a\u{202E}gnp.jpg");
    let photo = b"\xFF\xD8\xFF\xFE\0\x08SECRET\xFF\xD9";
    let named = path.is_file() || fs::write(&path, photo).is_ok();
    assert!(named);
    assert!(!Engine::may_reveal(&path).unwrap());
    w.connect(0, 1);
    w.at(0).send_file(to_b, &path).unwrap();
    w.settle();
    assert_eq!(w.received(1, to_a).unwrap(), b"\xFF\xD8\xFF\xD9");
    assert_eq!(w.texts(1, to_a), ["[agnp.jpg Received]"]);
}

/// A correctly signed card with any keys in it.
fn forge(signer: &SigningKey, dh_key: [u8; 32], onion: Option<String>) -> String {
    fn sign<T: serde::Serialize + serde::de::DeserializeOwned>(
        signer: &SigningKey,
        label: &str,
        body: &T,
    ) -> Signed<T> {
        let payload = gl_proto::to_bytes(body).unwrap();
        let label = gl_crypto::label(label);
        let message = [label.as_bytes(), &[0], &payload].concat();
        let sig = signer.sign(&message).to_bytes();
        Signed::from_parts(payload, sig)
    }
    let bundle = KeyBundle {
        verify_key: signer.verifying_key().to_bytes(),
        dh_key,
        prekey_id: 1,
        prekey: [9; 32],
    };
    let card = CardBody {
        name: "Eve".into(),
        bundle: sign(signer, "sign/bundle", &bundle),
        onion,
    };
    let card = gl_proto::to_bytes(&sign(signer, "sign/card", &card)).unwrap();
    format!("GL1:{}", data_encoding::BASE64URL_NOPAD.encode(&card))
}

/// Someone who has Bob's card builds one of their own with Bob's key in it.
#[test]
fn cards_with_the_keys_of_others_are_refused() {
    let mut w = World::new(2);
    let bob = gl_crypto::Card::import(&w.at(1).my_card().unwrap()).unwrap();
    let eve = SigningKey::from_bytes(&[7; 32]);
    let forged = |dh_key, onion| forge(&eve, dh_key, onion);
    let own_dh = [5; 32];
    let mine = gl_crypto::Card::import(&w.at(0).my_card().unwrap()).unwrap();
    for card in [
        forged(bob.keys.bundle().dh_key, None),
        forged(mine.keys.bundle().dh_key, None),
        forged(own_dh, bob.onion.clone()),
    ] {
        let result = w.at(0).add_contact(&card);
        assert!(
            matches!(result, Err(CoreError::Store(StoreError::KeyInUse))),
            "{result:?}"
        );
    }
    w.at(0).add_contact(&forged(own_dh, None)).unwrap();
}

#[test]
fn a_new_address_reaches_the_contacts() {
    let mut w = World::new(2);
    let old = w.at(0).my_onion().unwrap().unwrap();
    w.connect(0, 1);
    w.settle();
    w.at(0).renew_onion().unwrap();
    w.settle();
    let new = w.at(0).my_onion().unwrap().unwrap();
    assert_ne!(old, new);
    let id = w.id(1, 0);
    assert_eq!(w.at(1).contact(id).unwrap().info.onion, Some(new.clone()));
    // It survives locking.
    w.at(0).lock();
    w.at(0).unlock("pass").unwrap();
    assert_eq!(w.at(0).my_onion().unwrap().unwrap(), new);
}

// ---- groups ----

#[test]
fn group_messages_reach_everyone_through_the_admin() {
    let mut w = World::new(4);
    let keys = w.group();
    for (i, key) in keys.iter().enumerate() {
        assert_eq!(w.members(i, *key), 4);
    }
    // Members have no connection to each other.
    for (a, b) in [(1, 2), (1, 3), (2, 3)] {
        w.disconnect(a, b);
    }
    let chats: Vec<_> = keys.iter().map(|k| Thread::Group(*k)).collect();
    let from_member = w.say(1, chats[1], "from a member");
    w.settle();
    let from_admin = w.say(0, chats[0], "from the admin");
    w.settle();
    for (i, chat) in chats.iter().enumerate() {
        assert_eq!(
            w.texts(i, *chat),
            ["from a member", "from the admin"],
            "user {i}"
        );
    }
    for (i, key) in [(1, from_member), (0, from_admin)] {
        assert_eq!(w.at(i).message(key).unwrap().delivered_to, 3);
    }
    let shown = w.at(2).messages(chats[2], None, 9).unwrap();
    assert_eq!(shown[0].author, Some(w.id(2, 1)));
    let private = w.chat(2, 1);
    assert_eq!(w.texts(2, private), [""; 0]);
}

#[test]
fn group_files_and_absent_members() {
    let mut w = World::new(3);
    let keys = w.group();
    let chats: Vec<_> = keys.iter().map(|k| Thread::Group(*k)).collect();
    w.disconnect(1, 2);
    w.disconnect(0, 2);
    let (path, data) = w.file(1, "song.mp3", 3 * 256 * 1024);
    w.at(1).send_file(chats[1], &path).unwrap();
    w.say(1, chats[1], "enjoy");
    w.settle();
    assert_eq!(w.received(0, chats[0]).unwrap(), data);
    // The author leaves; the admin holds everything for the absent member.
    w.disconnect(0, 1);
    w.connect(0, 2);
    w.settle();
    assert_eq!(w.received(2, chats[2]).unwrap(), data);
    assert_eq!(w.texts(2, chats[2]), ["[song.mp3 Received]", "enjoy"]);
    // The confirmations find their way back.
    w.connect(0, 1);
    w.settle();
    let sent = w.at(1).messages(chats[1], None, 9).unwrap();
    assert!(sent.iter().all(|m| m.delivered_to == 2), "{sent:?}");
}

#[test]
fn conversations_recover_after_very_many_lost_packets() {
    // Whoever writes, and whether or not they have talked before.
    for (from, to, met) in [(0, 1, false), (1, 0, false), (0, 1, true), (1, 0, true)] {
        let mut w = World::new(2);
        let (there, here) = (w.chat(from, to), w.chat(to, from));
        w.connect(0, 1);
        w.settle();
        if met {
            w.say(from, there, "hello");
            w.say(to, here, "hello");
            w.settle();
        }
        let before = w.texts(to, here).len();
        for i in 0..4 {
            w.say(from, there, &format!("{i}"));
        }
        // Each connection sends the four again, and all of them are lost.
        for _ in 0..260 {
            w.disconnect(0, 1);
            w.connect(0, 1);
            w.wire.clear();
        }
        for _ in 0..4 {
            w.wait(301);
        }
        let got = w.texts(to, here).len() - before;
        assert_eq!(got, 4, "from {from}, met before: {met}");
    }
}

#[test]
fn members_who_are_contacts_do_not_need_the_admin() {
    let mut w = World::new(3);
    let keys = w.group();
    let chats: Vec<_> = keys.iter().map(|k| Thread::Group(*k)).collect();
    w.disconnect(0, 1);
    w.disconnect(0, 2);
    let (path, data) = w.file(1, "song.mp3", 3 * 256 * 1024);
    let file = w.at(1).send_file(chats[1], &path).unwrap();
    let text = w.say(1, chats[1], "the admin is asleep");
    w.settle();
    assert_eq!(w.received(2, chats[2]).unwrap(), data);
    assert_eq!(
        w.texts(2, chats[2]),
        ["[song.mp3 Received]", "the admin is asleep"]
    );
    for key in [file, text] {
        assert_eq!(w.at(1).message(key).unwrap().delivered_to, 1);
    }
    // One written while nobody was there goes to whoever comes first.
    w.disconnect(1, 2);
    w.say(2, chats[2], "anyone?");
    w.settle();
    w.connect(1, 2);
    w.settle();
    assert_eq!(w.texts(1, chats[1]).last().unwrap(), "anyone?");
    w.connect(0, 1);
    w.connect(0, 2);
    w.settle();
    for (i, chat) in chats.iter().enumerate() {
        assert_eq!(w.texts(i, *chat).len(), 3, "user {i}");
    }
    // Nothing is left that would be sent again.
    w.wait(7 * 3600);
    w.now += 7 * 3600;
    for i in 0..3 {
        w.at(i).tick().unwrap();
    }
    w.collect();
    assert_eq!(w.wire.len(), 0);
}

#[test]
fn a_member_who_is_away_does_not_hold_up_the_others() {
    let mut w = World::new(4);
    let keys = w.group();
    let chats: Vec<_> = keys.iter().map(|k| Thread::Group(*k)).collect();
    for (a, b) in [(1, 2), (1, 3), (2, 3), (0, 3)] {
        w.disconnect(a, b);
    }
    w.at(0).limit_forwarding_for_tests(200_000);
    for i in 0..5 {
        w.say(1, chats[1], &format!("{i}{}", "x".repeat(60_000)));
        w.settle();
    }
    // Many attempts later the admin has not collected copies of the same.
    for _ in 0..6 {
        w.wait(6 * 3600 + 1);
    }
    w.say(1, chats[1], "still there?");
    w.settle();
    assert_eq!(w.texts(2, chats[2]).last().unwrap(), "still there?");
    // The one who was away gets everything, also what the admin had no room for.
    w.connect(0, 3);
    w.settle();
    w.wait(6 * 3600 + 1);
    assert_eq!(w.texts(3, chats[3]).len(), 6);
}

#[test]
fn group_messages_recover_soon_when_a_session_is_lost() {
    let mut w = World::new(3);
    let keys = w.group();
    let chats: Vec<_> = keys.iter().map(|k| Thread::Group(*k)).collect();
    w.disconnect(1, 2);
    w.say(1, chats[1], "one");
    w.settle();
    w.lose_sessions(2);
    w.connect(0, 2);
    let text = w.say(1, chats[1], "two");
    w.settle();
    w.wait(120);
    assert_eq!(w.texts(2, chats[2]), ["one", "two"]);
    assert_eq!(w.at(1).message(text).unwrap().delivered_to, 2);
}

#[test]
fn the_admin_cannot_read_what_it_passes_on() {
    let mut w = World::new(3);
    let keys = w.group();
    w.say(1, Thread::Group(keys[1]), "for user 2 and the admin");
    // Follow only what user 1 sends for user 2: the admin gets two packets and
    // passes one on. It must not be able to open that one.
    w.collect();
    let store_has = |w: &mut World| w.texts(0, Thread::Group(keys[0])).len();
    let mut seen = Vec::new();
    while !w.wire.is_empty() {
        let relayed = w.wire[0].0 == 1 && w.wire[0].1 == 0;
        let before = store_has(&mut w);
        w.deliver(0);
        if relayed {
            seen.push(store_has(&mut w) - before);
        }
    }
    // One of them was addressed to the admin; no other added anything.
    assert_eq!(seen.iter().sum::<usize>(), 1);
    assert_eq!(w.texts(2, Thread::Group(keys[2])).len(), 1);
}

#[test]
fn removed_members_are_out() {
    let mut w = World::new(4);
    let keys = w.group();
    let chats: Vec<_> = keys.iter().map(|k| Thread::Group(*k)).collect();
    // User 1 has unsent messages when 3 is removed.
    w.disconnect(0, 1);
    w.say(1, chats[1], "queued");
    let id = w.id(0, 3);
    w.at(0).remove_member(keys[0], id).unwrap();
    w.settle();
    assert_eq!(w.group_status(3, keys[3]), GroupStatus::Removed);
    assert!(w.at(3).send_text(chats[3], "let me in").is_err());
    w.connect(0, 1);
    w.settle();
    w.say(0, chats[0], "without 3");
    w.settle();
    assert_eq!(w.members(2, keys[2]), 3);
    assert_eq!(w.texts(2, chats[2]), ["queued", "without 3"]);
    assert_eq!(w.texts(3, chats[3]), [""; 0]);

    // They can come back only by a new invitation.
    w.at(0).invite(keys[0], id).unwrap();
    w.settle();
    w.at(3).answer_invite(keys[3], true).unwrap();
    w.settle();
    w.say(3, chats[3], "back");
    w.settle();
    assert_eq!(w.texts(2, chats[2]).last().unwrap(), "back");
}

#[test]
fn leaving_declining_and_closing() {
    let mut w = World::new(3);
    let keys = w.group();
    w.at(2).leave_group(keys[2]).unwrap();
    w.settle();
    assert_eq!(w.members(0, keys[0]), 2);
    assert_eq!(w.members(1, keys[1]), 2);
    w.at(2).delete_group(keys[2]).unwrap();
    assert!(w.at(2).groups().unwrap().is_empty());

    let id = w.id(0, 2);
    w.at(0).invite(keys[0], id).unwrap();
    w.settle();
    let again = w.at(2).groups().unwrap()[0].0;
    w.at(2).answer_invite(again, false).unwrap();
    w.settle();
    assert!(w.at(0).groups().unwrap()[0].1.invited.is_empty());

    // The admin and a member need each other's address.
    let admin = w.id(1, 0);
    assert!(w.at(1).delete_contact(admin).is_err());
    w.at(0).leave_group(keys[0]).unwrap();
    w.settle();
    assert_eq!(w.group_status(1, keys[1]), GroupStatus::Removed);
    w.at(1).delete_contact(admin).unwrap();
}

#[test]
fn only_the_admin_decides_and_only_verified_contacts_join() {
    let mut w = World::new(4);
    w.connect_all();
    let key = w.at(0).create_group("G").unwrap();
    let id = w.id(0, 1);
    w.at(0).set_verified(id, false).unwrap();
    assert!(w.at(0).invite(key, id).is_err());
    w.at(0).set_verified(id, true).unwrap();
    w.at(0).invite(key, id).unwrap();
    w.settle();
    let theirs = w.at(1).groups().unwrap()[0].0;
    // Not yet a member.
    assert!(w.at(1).send_text(Thread::Group(theirs), "x").is_err());
    w.at(1).answer_invite(theirs, true).unwrap();
    assert!(w.at(1).send_text(Thread::Group(theirs), "x").is_err());
    w.settle();
    w.say(1, Thread::Group(theirs), "now");
    let (admin, other) = (w.id(1, 0), w.id(1, 2));
    assert!(w.at(1).invite(theirs, other).is_err());
    assert!(w.at(1).remove_member(theirs, admin).is_err());
}

#[test]
fn members_who_are_not_contacts() {
    // Users 1 and 2 only know the admin.
    let mut w = World::new(3);
    for (a, b) in [(1, 2), (2, 1)] {
        let id = w.id(a, b);
        w.at(a).delete_contact(id).unwrap();
    }
    let keys = {
        w.connect(0, 1);
        w.connect(0, 2);
        let key = w.at(0).create_group("G").unwrap();
        let mut keys = vec![key];
        for i in [1, 2] {
            let id = w.id(0, i);
            w.at(0).invite(key, id).unwrap();
            w.settle();
            let theirs = w.at(i).groups().unwrap()[0].0;
            w.at(i).answer_invite(theirs, true).unwrap();
            w.settle();
            keys.push(theirs);
        }
        keys
    };
    w.say(1, Thread::Group(keys[1]), "hello stranger");
    w.settle();
    assert_eq!(w.texts(2, Thread::Group(keys[2])), ["hello stranger"]);
    let id = w.id(2, 1);
    let contact = w.at(2).contact(id).unwrap();
    assert_eq!(contact.info.source, ContactSource::Group);
    assert!(w.at(2).send_text(Thread::Contact(id), "hi").is_err());
    // Adding their card turns them into a contact.
    w.introduce(2, 1);
    assert_eq!(w.id(2, 1), id);
    w.say(2, Thread::Contact(id), "hi");
}

// ---- everything at once ----

#[derive(Debug, Clone)]
enum Step {
    Say(usize, usize),
    SayGroup(usize),
    Deliver(Index),
    Lose(Index),
    Cut(usize, usize),
    Join(usize, usize),
    Lock(usize),
    Unlock(usize),
    Wait(u64),
}

fn step() -> impl Strategy<Value = Step> {
    let user = 0..3usize;
    let pair = (0..3usize, 1..3usize).prop_map(|(a, d)| (a, (a + d) % 3));
    prop_oneof![
        4 => pair.clone().prop_map(|(a, b)| Step::Say(a, b)),
        4 => user.clone().prop_map(Step::SayGroup),
        20 => any::<Index>().prop_map(Step::Deliver),
        3 => any::<Index>().prop_map(Step::Lose),
        1 => pair.clone().prop_map(|(a, b)| Step::Cut(a, b)),
        2 => pair.prop_map(|(a, b)| Step::Join(a, b)),
        1 => user.clone().prop_map(Step::Lock),
        2 => user.prop_map(Step::Unlock),
        2 => (1..200u64).prop_map(Step::Wait),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    /// Whatever goes wrong on the way, once the network works again everyone
    /// has every message exactly once.
    #[test]
    fn nothing_is_lost_or_doubled(steps in proptest::collection::vec(step(), 0..120)) {
        let mut w = World::new(3);
        let keys = w.group();
        let mut private = vec![Vec::new(); 9];
        let mut group = Vec::new();
        let mut n = 0;
        for step in steps {
            match step {
                Step::Say(a, b) if w.at(a).is_unlocked() => {
                    n += 1;
                    let thread = w.chat(a, b);
                    w.say(a, thread, &format!("m{n}"));
                    private[a * 3 + b].push(format!("m{n}"));
                }
                Step::SayGroup(a) if w.at(a).is_unlocked() => {
                    n += 1;
                    w.say(a, Thread::Group(keys[a]), &format!("m{n}"));
                    group.push(format!("m{n}"));
                }
                Step::Deliver(i) if !w.wire.is_empty() => {
                    let i = i.index(w.wire.len());
                    w.deliver(i);
                }
                Step::Lose(i) if !w.wire.is_empty() => {
                    let i = i.index(w.wire.len());
                    w.wire.remove(i);
                }
                Step::Cut(a, b) => w.disconnect(a, b),
                Step::Join(a, b) if !w.links.contains(&(a.min(b), a.max(b))) => w.connect(a, b),
                Step::Lock(a) => w.at(a).lock(),
                Step::Unlock(a) => w.at(a).unlock("pass").unwrap(),
                Step::Wait(secs) => {
                    w.now += secs;
                    for i in 0..3 {
                        w.at(i).tick().unwrap();
                    }
                }
                _ => {}
            }
            w.collect();
        }
        for a in 0..3 {
            w.at(a).unlock("pass").unwrap();
        }
        for (a, b) in [(0, 1), (0, 2), (1, 2)] {
            w.disconnect(a, b);
            w.connect(a, b);
        }
        w.settle();
        // Long enough for relayed messages to be tried again.
        for _ in 0..5 {
            w.wait(6 * 3600 + 1);
            w.wait(301);
        }
        group.sort();
        for (i, key) in keys.iter().enumerate() {
            let mut got = w.texts(i, Thread::Group(*key));
            got.sort();
            prop_assert_eq!(&got, &group, "group of user {}", i);
        }
        for a in 0..3 {
            for b in (0..3).filter(|b| *b != a) {
                let mut expected = [private[a * 3 + b].clone(), private[b * 3 + a].clone()].concat();
                expected.sort();
                let thread = w.chat(a, b);
                let mut got = w.texts(a, thread);
                got.sort();
                prop_assert_eq!(got, expected, "user {} with {}", a, b);
            }
        }
    }
}
