#![allow(clippy::unwrap_used)]

use std::time::Duration;

use gl_crypto::{Fingerprint, Identity};
use gl_net::*;
use gl_proto::MAX_PACKET_SIZE;
use tokio::{io::AsyncWriteExt, net::TcpStream, sync::mpsc, time::timeout};

struct Node {
    id: Identity,
    net: Network,
    events: mpsc::Receiver<NetEvent>,
}

impl Node {
    async fn new(name: &str, discovery: bool) -> Self {
        let (tx, events) = mpsc::channel(64);
        let config = NetConfig {
            port: 0,
            loopback: !discovery,
            discovery,
            tor: None,
        };
        Self {
            id: Identity::generate(name),
            net: Network::start(config, tx).await.unwrap(),
            events,
        }
    }

    fn fp(&self) -> Fingerprint {
        self.id.keys().fingerprint()
    }

    fn contact(&self) -> NetContact {
        NetContact {
            keys: self.id.keys(),
            onion: None,
        }
    }

    fn know(&self, contacts: &[&Node]) {
        self.net.set_identity(Some(NetIdentity {
            key: self.id.channel_key(),
            me: self.id.keys(),
            contacts: contacts.iter().map(|c| c.contact()).collect(),
            tor: None,
            lan: true,
        }));
    }

    fn call(&self, other: &Node) {
        let address = ([127, 0, 0, 1], other.net.port()).into();
        self.net.add_address(other.fp(), address);
    }

    async fn next(&mut self) -> NetEvent {
        timeout(Duration::from_secs(20), self.events.recv())
            .await
            .expect("no event in time")
            .unwrap()
    }

    async fn quiet(&mut self) {
        let event = timeout(Duration::from_millis(700), self.events.recv()).await;
        assert!(event.is_err(), "{event:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn contacts_connect_and_talk_both_ways() {
    let (mut a, mut b) = (Node::new("a", false).await, Node::new("b", false).await);
    a.know(&[&b]);
    b.know(&[&a]);
    a.call(&b);
    assert_eq!(a.next().await, NetEvent::Connected(b.fp()));
    assert_eq!(b.next().await, NetEvent::Connected(a.fp()));
    // Large enough to need many encrypted messages.
    for packet in [vec![1], vec![2; 65519], vec![3; MAX_PACKET_SIZE]] {
        a.net.send(b.fp(), packet.clone());
        assert_eq!(b.next().await, NetEvent::Packet(a.fp(), packet.clone()));
        b.net.send(a.fp(), packet.clone());
        assert_eq!(a.next().await, NetEvent::Packet(b.fp(), packet));
    }
    let b_fp = b.fp();
    drop(b);
    assert_eq!(a.next().await, NetEvent::Disconnected(b_fp));
}

#[tokio::test(flavor = "multi_thread")]
async fn strangers_are_refused_until_added() {
    let (mut a, mut b) = (Node::new("a", false).await, Node::new("b", false).await);
    a.know(&[&b]);
    b.know(&[]);
    a.call(&b);
    a.quiet().await;
    b.quiet().await;
    b.know(&[&a]);
    // The caller keeps trying.
    assert_eq!(a.next().await, NetEvent::Connected(b.fp()));
    assert_eq!(b.next().await, NetEvent::Connected(a.fp()));

    // Removing a contact ends the connection.
    b.know(&[]);
    assert_eq!(b.next().await, NetEvent::Disconnected(a.fp()));
    assert_eq!(a.next().await, NetEvent::Disconnected(b.fp()));
}

#[tokio::test(flavor = "multi_thread")]
async fn locking_keeps_connections_but_accepts_no_new_ones() {
    let (mut a, mut b) = (Node::new("a", false).await, Node::new("b", false).await);
    let mut c = Node::new("c", false).await;
    a.know(&[&b]);
    b.know(&[&a, &c]);
    c.know(&[&b]);
    a.call(&b);
    a.next().await;
    b.next().await;
    b.net.set_identity(None);
    a.net.send(b.fp(), vec![1]);
    assert_eq!(b.next().await, NetEvent::Packet(a.fp(), vec![1]));
    c.call(&b);
    c.quiet().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn garbage_does_no_harm() {
    let (mut a, mut b) = (Node::new("a", false).await, Node::new("b", false).await);
    a.know(&[&b]);
    b.know(&[&a]);
    // More than the number of parallel handshakes, some left hanging.
    let mut open = Vec::new();
    for i in 0..40u8 {
        let mut s = TcpStream::connect(("127.0.0.1", b.net.port()))
            .await
            .unwrap();
        let _ = s.write_all(&vec![i; usize::from(i) * 50]).await;
        if i % 4 != 0 {
            open.push(s);
        }
    }
    drop(open);
    a.call(&b);
    assert_eq!(a.next().await, NetEvent::Connected(b.fp()));
    assert_eq!(b.next().await, NetEvent::Connected(a.fp()));
}

/// Needs a network interface that supports multicast, so CI does not run it.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a real network interface"]
async fn contacts_find_each_other_on_the_lan() {
    let (mut a, mut b) = (Node::new("a", true).await, Node::new("b", true).await);
    a.know(&[&b]);
    b.know(&[&a]);
    assert_eq!(a.next().await, NetEvent::Connected(b.fp()));
    assert_eq!(b.next().await, NetEvent::Connected(a.fp()));
}

/// Blocking every place for callers must not keep contacts out.
#[tokio::test(flavor = "multi_thread")]
async fn silent_callers_do_not_block_contacts() {
    let (mut a, mut b) = (Node::new("a", false).await, Node::new("b", false).await);
    a.know(&[&b]);
    b.know(&[&a]);
    let mut open = Vec::new();
    for _ in 0..200 {
        let address = ("127.0.0.1", b.net.port());
        open.push(TcpStream::connect(address).await.unwrap());
    }
    a.call(&b);
    let start = std::time::Instant::now();
    assert_eq!(a.next().await, NetEvent::Connected(b.fp()));
    assert_eq!(b.next().await, NetEvent::Connected(a.fp()));
    // Sooner than any of the silent ones is given up on.
    assert!(start.elapsed() < Duration::from_secs(10));
    drop(open);
}

/// A malicious contact's card may contain the encryption key of another.
#[tokio::test(flavor = "multi_thread")]
async fn a_key_claimed_by_two_contacts_is_refused() {
    let (mut a, mut b) = (Node::new("a", false).await, Node::new("b", false).await);
    a.know(&[&b]);
    b.know(&[&a, &a]);
    a.call(&b);
    a.quiet().await;
    b.quiet().await;
}

/// Turning the local network off, or locking, leaves nothing to be seen.
#[tokio::test(flavor = "multi_thread")]
async fn the_local_network_is_open_only_while_wanted() {
    let (tx, _events) = mpsc::channel(64);
    let config = NetConfig {
        port: 0,
        loopback: false,
        discovery: false,
        tor: None,
    };
    let net = Network::start(config, tx).await.unwrap();
    let id = Identity::generate("me");
    let identity = |lan| {
        Some(NetIdentity {
            key: id.channel_key(),
            me: id.keys(),
            contacts: Vec::new(),
            tor: None,
            lan,
        })
    };
    let settle = || tokio::time::sleep(Duration::from_millis(300));
    settle().await;
    assert_eq!(net.lan_port(), None);
    for off in [identity(false), None] {
        net.set_identity(identity(true));
        settle().await;
        let port = net.lan_port().unwrap();
        assert!(TcpStream::connect(("127.0.0.1", port)).await.is_ok());
        net.set_identity(off);
        settle().await;
        assert_eq!(net.lan_port(), None);
        assert!(TcpStream::connect(("127.0.0.1", port)).await.is_err());
    }
}
