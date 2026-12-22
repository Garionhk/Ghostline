//! Keeps connections to contacts.

use std::{
    collections::{BTreeMap, HashMap},
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU16, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use gl_crypto::{ChannelKey, DiscoveryKey, Fingerprint, OnionAuth, OnionKey, PeerKeys, random};
use gl_proto::ONION_PORT;
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot, watch},
    time::{Instant, MissedTickBehavior, interval, timeout},
};
use tokio_socks::tcp::Socks5Stream;
use tracing::{debug, warn};

use crate::{
    discovery::{Discovery, Sighting},
    link::{self, Connection, LinkError, Stream},
    tor::{self, Access, State, TorProgram, TorStatus, Wish},
};

/// Generous, because Tor can take seconds for each step.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
const LAN_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Time to find a contact's onion service and build a path to it.
const TOR_CONNECT_TIMEOUT: Duration = Duration::from_secs(120);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Callers allowed to be mid-handshake at once, separately for the local
/// network and for Tor.
const MAX_STRANGERS: usize = 32;
/// The same for a single device on the local network.
const MAX_STRANGERS_PER_IP: usize = 4;
/// Wait before trying again to open the local network.
const LAN_RETRY: Duration = Duration::from_secs(30);
/// Both sides may call each other at the same time; more is a leftover.
const MAX_LINKS_PER_PEER: usize = 2;
const RETRY_MIN: Duration = Duration::from_secs(2);
const RETRY_MAX: Duration = Duration::from_secs(60);
/// Each attempt over Tor is costly, and contacts call us when they come online.
const TOR_RETRY_MAX: Duration = Duration::from_secs(300);

/// How to run the network.
#[derive(Debug, Clone)]
pub struct NetConfig {
    /// TCP port to listen on for the local network, or on loopback with
    /// `loopback`; 0 picks a free one.
    pub port: u16,
    /// Never listen on the local network, only on loopback (for tests).
    pub loopback: bool,
    /// Find contacts on the LAN with mDNS.
    pub discovery: bool,
    /// How to run Tor, if it is installed.
    pub tor: Option<TorProgram>,
}

/// Who we are and who may connect.
#[derive(Debug, Clone)]
pub struct NetIdentity {
    /// Proves our identity on connections.
    pub key: ChannelKey,
    /// Our public keys.
    pub me: PeerKeys,
    /// Everyone we talk to directly. Nobody else can connect.
    pub contacts: Vec<NetContact>,
    /// Set to use Tor.
    pub tor: Option<NetTor>,
    /// Advertise on the local network and accept connections from it.
    pub lan: bool,
}

/// Someone we talk to directly.
#[derive(Debug, Clone)]
pub struct NetContact {
    /// Their public keys.
    pub keys: PeerKeys,
    /// Their onion address.
    pub onion: Option<String>,
}

/// How to use Tor.
#[derive(Debug, Clone)]
pub struct NetTor {
    /// Our own onion service.
    pub onion: OnionKey,
    /// How to reach the Tor network.
    pub access: Access,
}

/// What happened on the network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetEvent {
    /// A contact can now be reached.
    Connected(Fingerprint),
    /// The last connection to a contact ended.
    Disconnected(Fingerprint),
    /// A contact sent something.
    Packet(Fingerprint, Vec<u8>),
    /// Tor's state changed.
    Tor(TorStatus),
}

enum Command {
    Identity(Option<Arc<NetIdentity>>),
    Send(Fingerprint, Vec<u8>),
    Address(Fingerprint, SocketAddr),
    CallNow(Fingerprint),
    StopTor {
        erase: bool,
        done: oneshot::Sender<()>,
    },
}

/// Handle to the running network. Dropping it closes everything.
#[derive(Debug, Clone)]
pub struct Network {
    commands: mpsc::UnboundedSender<Command>,
    port: u16,
    lan_port: Arc<AtomicU16>,
}

impl Network {
    /// Start, reachable only from this computer. Nobody can connect, and
    /// nothing is visible to the local network, until
    /// [`Network::set_identity`].
    pub async fn start(config: NetConfig, events: mpsc::Sender<NetEvent>) -> io::Result<Self> {
        // Our own tor process hands over its callers here.
        let port = if config.loopback { config.port } else { 0 };
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await?;
        let port = listener.local_addr()?.port();
        let lan_port = Arc::new(AtomicU16::new(0));
        let (commands, command_rx) = mpsc::unbounded_channel();
        let (internal, internal_rx) = mpsc::channel(64);
        let (wish, wish_rx) = watch::channel(Wish::default());
        let missing = config.tor.is_none();
        let first = if missing {
            TorStatus::Missing
        } else {
            TorStatus::Off
        };
        let (tor_tx, tor_rx) = watch::channel(State::new(first));
        if let Some(program) = config.tor {
            tokio::spawn(tor::supervise(program, port, wish_rx, tor_tx));
        }
        let manager = Manager {
            events,
            internal,
            lan: None,
            lan_allowed: !config.loopback,
            lan_wanted_port: config.port,
            lan_port: lan_port.clone(),
            lan_retry: Instant::now(),
            discovery: config.discovery,
            lan_strangers: Strangers::default(),
            tor_strangers: Strangers::default(),
            identity: None,
            links: HashMap::new(),
            next_link: 0,
            routes: HashMap::new(),
            services: HashMap::new(),
            tor_missing: missing,
            wish,
            tor: State::new(TorStatus::Off),
            stopping: Vec::new(),
        };
        tokio::spawn(manager.run(listener, command_rx, internal_rx, tor_rx));
        Ok(Self {
            commands,
            port,
            lan_port,
        })
    }

    /// The TCP port we listen on for this computer only.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The TCP port open to the local network, if it is.
    pub fn lan_port(&self) -> Option<u16> {
        Some(self.lan_port.load(Ordering::Relaxed)).filter(|port| *port != 0)
    }

    /// Change who we are and who may connect. With `None` existing connections
    /// stay open, but no new ones are made, and the local network neither sees
    /// us nor finds an open port.
    pub fn set_identity(&self, identity: Option<NetIdentity>) {
        let _ = self
            .commands
            .send(Command::Identity(identity.map(Arc::new)));
    }

    /// Send to a connected contact. Silently dropped if they are not.
    pub fn send(&self, to: Fingerprint, packet: Vec<u8>) {
        let _ = self.commands.send(Command::Send(to, packet));
    }

    /// Try to reach a contact at this address, now and whenever disconnected.
    pub fn add_address(&self, contact: Fingerprint, address: SocketAddr) {
        let _ = self.commands.send(Command::Address(contact, address));
    }

    /// Try to reach a contact now instead of waiting for the next attempt.
    pub fn call_now(&self, contact: Fingerprint) {
        let _ = self.commands.send(Command::CallNow(contact));
    }

    /// Stop Tor and wait until it has ended. With `erase` its data is destroyed
    /// as well. It starts again with the next [`Network::set_identity`].
    pub async fn stop_tor(&self, erase: bool) {
        let (done, stopped) = oneshot::channel();
        if self.commands.send(Command::StopTor { erase, done }).is_ok() {
            let _ = stopped.await;
        }
    }
}

type LinkId = u64;

/// How a connection was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Via {
    /// From this computer, or to an address the user entered.
    Direct,
    /// Found through the local network.
    Lan,
    Tor,
}

/// Callers who have not proven yet that they are a contact.
#[derive(Default)]
struct Strangers(Vec<(IpAddr, oneshot::Sender<()>)>);

impl Strangers {
    /// Make room for a new caller. If too many are waiting, a random one has to
    /// go: someone who blocks us has to keep up with every honest caller,
    /// instead of only once taking all places. The result ends early if that
    /// happens to the new caller.
    fn admit(&mut self, from: IpAddr, per_ip: usize) -> oneshot::Receiver<()> {
        self.0.retain(|(_, evict)| !evict.is_closed());
        let same: Vec<_> = (0..self.0.len()).filter(|i| self.0[*i].0 == from).collect();
        let pick = |n: usize| usize::from(u16::from_be_bytes(random())) % n;
        if same.len() >= per_ip {
            self.0.swap_remove(same[pick(same.len())]);
        } else if self.0.len() >= MAX_STRANGERS {
            self.0.swap_remove(pick(self.0.len()));
        }
        let (evict, evicted) = oneshot::channel();
        self.0.push((from, evict));
        evicted
    }
}

/// Everything the local network can see of us.
struct Lan {
    listener: TcpListener,
    port: u16,
    discovery: Option<Discovery>,
}

impl Lan {
    async fn open(port: u16, discover: bool) -> io::Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, port)).await?;
        let port = listener.local_addr()?.port();
        let discovery = discover.then(Discovery::start).and_then(|result| {
            result
                .inspect_err(|err| warn!("LAN discovery is unavailable: {err}"))
                .ok()
        });
        Ok(Self {
            listener,
            port,
            discovery,
        })
    }
}

enum Internal {
    Linked {
        peer: Fingerprint,
        id: LinkId,
        /// Dropping this closes the link.
        queue: mpsc::UnboundedSender<Vec<u8>>,
        via: Via,
    },
    Unlinked {
        peer: Fingerprint,
        id: LinkId,
    },
    Packet {
        peer: Fingerprint,
        id: LinkId,
        packet: Vec<u8>,
    },
    CallFailed(Fingerprint),
}

struct Link {
    id: LinkId,
    queue: mpsc::UnboundedSender<Vec<u8>>,
    via: Via,
}

impl Link {
    /// Not through Tor.
    fn is_direct(&self) -> bool {
        self.via != Via::Tor
    }
}

/// How to reach a contact.
struct Route {
    /// Entered by the user.
    fixed: Option<SocketAddr>,
    /// Seen on the LAN.
    found: Vec<SocketAddr>,
    calling: bool,
    next_try: Instant,
    delay: Duration,
}

impl Default for Route {
    fn default() -> Self {
        Self {
            fixed: None,
            found: Vec::new(),
            calling: false,
            next_try: Instant::now(),
            delay: RETRY_MIN,
        }
    }
}

impl Route {
    fn try_now(&mut self) {
        self.next_try = Instant::now();
        self.delay = RETRY_MIN;
    }
}

struct Manager {
    events: mpsc::Sender<NetEvent>,
    internal: mpsc::Sender<Internal>,
    /// Open only while unlocked and wanted by the user.
    lan: Option<Lan>,
    lan_allowed: bool,
    lan_wanted_port: u16,
    lan_port: Arc<AtomicU16>,
    lan_retry: Instant,
    /// Whether to use mDNS on the local network.
    discovery: bool,
    lan_strangers: Strangers,
    tor_strangers: Strangers,
    identity: Option<Arc<NetIdentity>>,
    links: HashMap<Fingerprint, Vec<Link>>,
    next_link: LinkId,
    routes: HashMap<Fingerprint, Route>,
    /// Ghostline services seen on the LAN.
    services: HashMap<String, ([u8; 16], Vec<SocketAddr>)>,
    tor_missing: bool,
    wish: watch::Sender<Wish>,
    tor: State,
    /// Waiting for tor to end.
    stopping: Vec<oneshot::Sender<()>>,
}

impl Manager {
    async fn run(
        mut self,
        listener: TcpListener,
        mut commands: mpsc::UnboundedReceiver<Command>,
        mut internal: mpsc::Receiver<Internal>,
        mut tor: watch::Receiver<State>,
    ) {
        let mut tick = interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                command = commands.recv() => match command {
                    Some(command) => self.command(command).await,
                    None => return,
                },
                Some(event) = internal.recv() => self.internal(event).await,
                accepted = listener.accept() => match accepted {
                    Ok((stream, from)) => self.answer(stream, from.ip(), false),
                    // For example too many open files; do not spin.
                    Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
                },
                accepted = lan_caller(self.lan.as_ref()) => match accepted {
                    Ok((stream, from)) => self.answer(stream, from.ip(), true),
                    Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
                },
                sighting = sighting(self.lan.as_ref()) => self.sighted(sighting),
                Ok(()) = tor.changed() => {
                    let state = tor.borrow_and_update().clone();
                    self.tor_changed(state).await;
                }
                _ = tick.tick() => {}
            }
            self.open_or_close_lan().await;
            self.advertise();
            self.call_contacts();
        }
    }

    async fn command(&mut self, command: Command) {
        match command {
            Command::Identity(identity) => {
                self.identity = identity;
                self.wish_for_tor().await;
                if let Some(identity) = self.identity.clone() {
                    let known: Vec<_> = identity
                        .contacts
                        .iter()
                        .map(|c| c.keys.fingerprint())
                        .collect();
                    self.routes.retain(|peer, _| known.contains(peer));
                    let gone: Vec<_> = self
                        .links
                        .keys()
                        .filter(|peer| !known.contains(peer))
                        .copied()
                        .collect();
                    for peer in gone {
                        self.links.remove(&peer);
                        self.emit(NetEvent::Disconnected(peer)).await;
                    }
                    if !identity.lan {
                        self.leave_lan().await;
                    }
                    self.match_services();
                }
            }
            Command::Send(to, packet) => {
                let links = self.links.get(&to).map_or(&[][..], |links| links);
                let direct = links.iter().rev().find(|link| link.is_direct());
                if let Some(link) = direct.or(links.last()) {
                    let _ = link.queue.send(packet);
                }
            }
            Command::Address(contact, address) => {
                let route = self.routes.entry(contact).or_default();
                route.fixed = Some(address);
                route.try_now();
            }
            Command::CallNow(contact) => {
                if let Some(route) = self.routes.get_mut(&contact) {
                    route.try_now();
                }
            }
            Command::StopTor { erase, done } => {
                if self.tor_missing {
                    let _ = done.send(());
                    return;
                }
                self.stopping.push(done);
                self.wish.send_replace(Wish {
                    erase,
                    ..Wish::default()
                });
            }
        }
    }

    async fn internal(&mut self, event: Internal) {
        match event {
            Internal::Linked {
                peer,
                id,
                queue,
                via,
            } => {
                let route = self.routes.entry(peer).or_default();
                route.calling = false;
                route.try_now();
                // The contact may have been removed, or we locked, meanwhile.
                let welcome = self
                    .identity
                    .as_ref()
                    .is_some_and(|me| me.contacts.iter().any(|c| c.keys.fingerprint() == peer));
                let allowed = via != Via::Lan || self.identity.as_ref().is_some_and(|me| me.lan);
                if !welcome || !allowed {
                    return;
                }
                let links = self.links.entry(peer).or_default();
                let first = links.is_empty();
                links.push(Link { id, queue, via });
                if links.len() > MAX_LINKS_PER_PEER {
                    let slow = links.iter().position(|link| !link.is_direct());
                    links.remove(slow.unwrap_or(0));
                }
                if first {
                    self.emit(NetEvent::Connected(peer)).await;
                }
            }
            Internal::Unlinked { peer, id } => {
                let Some(links) = self.links.get_mut(&peer) else {
                    return;
                };
                let before = links.len();
                links.retain(|link| link.id != id);
                if links.is_empty() {
                    self.links.remove(&peer);
                    self.routes.entry(peer).or_default().try_now();
                    self.emit(NetEvent::Disconnected(peer)).await;
                } else if links.len() < before {
                    // What was queued on the broken link is lost. Reporting a
                    // new connection makes the core send it again.
                    self.emit(NetEvent::Connected(peer)).await;
                }
            }
            Internal::Packet { peer, id, packet } => {
                let links = self.links.get(&peer);
                if links.is_some_and(|links| links.iter().any(|link| link.id == id)) {
                    self.emit(NetEvent::Packet(peer, packet)).await;
                }
            }
            Internal::CallFailed(peer) => {
                if let Some(route) = self.routes.get_mut(&peer) {
                    route.calling = false;
                    let only_tor = route.fixed.is_none() && route.found.is_empty();
                    let max = if only_tor { TOR_RETRY_MAX } else { RETRY_MAX };
                    route.next_try = Instant::now() + route.delay;
                    route.delay = (route.delay * 2).min(max);
                }
            }
        }
    }

    async fn emit(&self, event: NetEvent) {
        let _ = self.events.send(event).await;
    }

    // ---- Tor ----

    /// Tell the Tor task what we need. While locked our onion service is
    /// withdrawn, but tor keeps running for the connections that are open.
    async fn wish_for_tor(&mut self) {
        let wanted = self.identity.as_ref().map(|me| me.tor.clone());
        if self.tor_missing {
            let status = match wanted.flatten() {
                Some(_) => TorStatus::Missing,
                None => TorStatus::Off,
            };
            self.tor_changed(State::new(status)).await;
            return;
        }
        let keys = self.identity.as_ref().filter(|me| me.tor.is_some());
        let (visitors, keys) = keys.map(|me| onion_keys(me)).unwrap_or_default();
        self.wish.send_if_modified(|wish| {
            let new = match wanted {
                None => Wish {
                    onion: None,
                    visitors,
                    keys,
                    ..wish.clone()
                },
                Some(tor) => Wish {
                    onion: tor.as_ref().map(|tor| tor.onion.clone()),
                    visitors,
                    keys,
                    access: tor.map(|tor| tor.access),
                    erase: false,
                },
            };
            let changed = *wish != new;
            *wish = new;
            changed
        });
    }

    async fn tor_changed(&mut self, state: State) {
        if state.status == TorStatus::Off {
            for done in self.stopping.drain(..) {
                let _ = done.send(());
            }
        }
        if state == self.tor {
            return;
        }
        let ready = state.socks.is_some() && self.tor.socks != state.socks;
        self.tor = state;
        if ready {
            for route in self.routes.values_mut() {
                route.try_now();
            }
        }
        self.emit(NetEvent::Tor(self.tor.status.clone())).await;
    }

    // ---- connecting ----

    fn answer(&mut self, stream: TcpStream, from: IpAddr, lan: bool) {
        let Some(identity) = self.identity.clone() else {
            return;
        };
        let id = self.new_link_id();
        let internal = self.internal.clone();
        let (via, evicted, patience) = if lan {
            let evicted = self.lan_strangers.admit(from, MAX_STRANGERS_PER_IP);
            (Via::Lan, evicted, LAN_HANDSHAKE_TIMEOUT)
        } else {
            // Callers through Tor arrive from our own tor process.
            let via = match identity.tor {
                Some(_) => Via::Tor,
                None => Via::Direct,
            };
            let evicted = self.tor_strangers.admit(from, MAX_STRANGERS);
            (via, evicted, HANDSHAKE_TIMEOUT)
        };
        tokio::spawn(async move {
            let _ = stream.set_nodelay(true);
            let contacts = identity.contacts.iter().map(|c| &c.keys);
            let call = link::answer(stream, &identity.key, contacts);
            let result = tokio::select! {
                result = timeout(patience, call) => result,
                _ = evicted => {
                    debug!("too many callers, dropped one");
                    return;
                }
            };
            match result {
                Ok(Ok((peer, connection))) => {
                    serve(peer.fingerprint(), id, via, connection, internal).await;
                }
                Ok(Err(err)) => debug!("refused a caller: {err}"),
                Err(_) => debug!("a caller was too slow"),
            }
        });
    }

    fn call_contacts(&mut self) {
        let Some(identity) = self.identity.clone() else {
            return;
        };
        let now = Instant::now();
        for contact in &identity.contacts {
            let peer = contact.keys.fingerprint();
            let links = self.links.get(&peer).map_or(&[][..], |links| links);
            let onion = contact.onion.clone().zip(self.tor.socks);
            // A connection through Tor is replaced once a direct one works.
            let onion = onion.filter(|_| links.is_empty());
            let mut addresses = Vec::new();
            if !links.iter().any(|link| link.is_direct()) {
                let route = self.routes.get(&peer);
                let known = route.map(|r| {
                    let fixed = r.fixed.iter().map(|address| (*address, Via::Direct));
                    let found = r.found.iter().filter(|_| identity.lan);
                    fixed.chain(found.map(|address| (*address, Via::Lan)))
                });
                addresses.extend(known.into_iter().flatten());
            }
            if addresses.is_empty() && onion.is_none() {
                continue;
            }
            let route = self.routes.entry(peer).or_default();
            if route.calling || route.next_try > now {
                continue;
            }
            route.calling = true;
            let id = self.new_link_id();
            let internal = self.internal.clone();
            let (identity, keys) = (identity.clone(), contact.keys.clone());
            tokio::spawn(async move {
                for (address, via) in addresses {
                    match call(address, &identity.key, &keys).await {
                        Ok(connection) => {
                            return serve(peer, id, via, connection, internal).await;
                        }
                        Err(err) => debug!("could not reach a contact directly: {err}"),
                    }
                }
                if let Some((onion, socks)) = onion {
                    match call_onion(&onion, socks, &identity.key, &keys).await {
                        Ok(connection) => {
                            return serve(peer, id, Via::Tor, connection, internal).await;
                        }
                        Err(err) => debug!("could not reach a contact over Tor: {err}"),
                    }
                }
                let _ = internal.send(Internal::CallFailed(peer)).await;
            });
        }
    }

    fn new_link_id(&mut self) -> LinkId {
        self.next_link += 1;
        self.next_link
    }

    // ---- local network ----

    /// The port and mDNS are open only while they are wanted, so that turning
    /// the local network off, or locking, makes us silent.
    async fn open_or_close_lan(&mut self) {
        let wanted = self.lan_allowed && self.identity.as_ref().is_some_and(|me| me.lan);
        if !wanted && self.lan.is_some() {
            self.lan = None;
            self.lan_port.store(0, Ordering::Relaxed);
            self.lan_retry = Instant::now();
            self.services.clear();
            for route in self.routes.values_mut() {
                route.found.clear();
            }
        } else if wanted && self.lan.is_none() && self.lan_retry <= Instant::now() {
            match Lan::open(self.lan_wanted_port, self.discovery).await {
                Ok(lan) => {
                    self.lan_port.store(lan.port, Ordering::Relaxed);
                    self.lan = Some(lan);
                }
                Err(err) => {
                    warn!("cannot open the local network: {err}");
                    self.lan_retry = Instant::now() + LAN_RETRY;
                }
            }
        }
    }

    /// Close the connections that were made through the local network.
    async fn leave_lan(&mut self) {
        let mut gone = Vec::new();
        self.links.retain(|peer, links| {
            links.retain(|link| link.via != Via::Lan);
            if links.is_empty() {
                gone.push(*peer);
            }
            !links.is_empty()
        });
        for peer in gone {
            self.routes.entry(peer).or_default().try_now();
            self.emit(NetEvent::Disconnected(peer)).await;
        }
    }

    fn advertise(&mut self) {
        let Some(lan) = &mut self.lan else {
            return;
        };
        let Some(discovery) = &mut lan.discovery else {
            return;
        };
        let tag = self
            .identity
            .as_ref()
            .filter(|me| me.lan)
            .map(|me| DiscoveryKey::new(&me.me).tag(unix_time()));
        if let Err(err) = discovery.advertise(tag, lan.port) {
            warn!("could not advertise on the LAN: {err}");
        }
    }

    fn sighted(&mut self, sighting: Sighting) {
        match sighting {
            Sighting::Appeared {
                service,
                tag,
                addresses,
            } => {
                self.services.insert(service, (tag, addresses));
            }
            Sighting::Gone { service } => {
                self.services.remove(&service);
            }
        }
        self.match_services();
    }

    /// Work out which services on the LAN belong to contacts.
    fn match_services(&mut self) {
        let Some(identity) = &self.identity else {
            return;
        };
        let now = unix_time();
        for contact in &identity.contacts {
            let key = DiscoveryKey::new(&contact.keys);
            let mut found: Vec<_> = self
                .services
                .values()
                .filter(|(tag, _)| key.matches(tag, now))
                .flat_map(|(_, addresses)| addresses.clone())
                .collect();
            found.sort_unstable();
            found.dedup();
            let peer = contact.keys.fingerprint();
            if found.is_empty() && !self.routes.contains_key(&peer) {
                continue;
            }
            let route = self.routes.entry(peer).or_default();
            if route.found != found {
                route.found = found;
                route.try_now();
            }
        }
    }
}

/// For our onion service: who may find it. For calling: which key opens which
/// contact's onion service.
fn onion_keys(me: &NetIdentity) -> (Vec<String>, BTreeMap<String, OnionAuth>) {
    let mut visitors = Vec::new();
    let mut keys = BTreeMap::new();
    for contact in &me.contacts {
        if let Ok(auth) = OnionAuth::new(&me.key, &contact.keys, &me.me) {
            visitors.push(auth.public());
        }
        if let Some(onion) = &contact.onion
            && let Ok(auth) = OnionAuth::new(&me.key, &contact.keys, &contact.keys)
        {
            keys.entry(onion.clone()).or_insert(auth);
        }
    }
    (visitors, keys)
}

async fn lan_caller(lan: Option<&Lan>) -> io::Result<(TcpStream, SocketAddr)> {
    match lan {
        Some(lan) => lan.listener.accept().await,
        None => std::future::pending().await,
    }
}

async fn sighting(lan: Option<&Lan>) -> Sighting {
    match lan.and_then(|lan| lan.discovery.as_ref()) {
        Some(discovery) => discovery.next().await,
        None => std::future::pending().await,
    }
}

async fn call(
    address: SocketAddr,
    key: &ChannelKey,
    contact: &PeerKeys,
) -> Result<Connection<TcpStream>, LinkError> {
    let stream = timeout(CONNECT_TIMEOUT, TcpStream::connect(address)).await??;
    let _ = stream.set_nodelay(true);
    timeout(HANDSHAKE_TIMEOUT, link::call(stream, key, contact)).await?
}

async fn call_onion(
    onion: &str,
    socks: SocketAddr,
    key: &ChannelKey,
    contact: &PeerKeys,
) -> Result<Connection<Socks5Stream<TcpStream>>, LinkError> {
    // Tor resolves the name. A different user name per contact makes it use
    // separate paths, so that nobody can tell our contacts belong together.
    let isolation = contact.fingerprint().to_string();
    let connect = Socks5Stream::connect_with_password(socks, (onion, ONION_PORT), &isolation, "x");
    let stream = timeout(TOR_CONNECT_TIMEOUT, connect)
        .await?
        .map_err(io::Error::other)?;
    timeout(HANDSHAKE_TIMEOUT, link::call(stream, key, contact)).await?
}

/// Run an established connection until it ends.
async fn serve<S: Stream>(
    peer: Fingerprint,
    id: LinkId,
    via: Via,
    connection: Connection<S>,
    internal: mpsc::Sender<Internal>,
) {
    let Connection {
        reader,
        writer,
        early,
    } = connection;
    let (queue, queued) = mpsc::unbounded_channel();
    let linked = Internal::Linked {
        peer,
        id,
        queue,
        via,
    };
    if internal.send(linked).await.is_err() {
        return;
    }
    if let Some(packet) = early.filter(|packet| !packet.is_empty()) {
        let _ = internal.send(Internal::Packet { peer, id, packet }).await;
    }
    let read = reader.run(|packet| {
        let event = Internal::Packet { peer, id, packet };
        let internal = &internal;
        async move { internal.send(event).await.map_err(|_| LinkError::Closed) }
    });
    if let Err(err) = tokio::try_join!(read, writer.run(queued)) {
        debug!("connection ended: {err}");
    }
    let _ = internal.send(Internal::Unlinked { peer, id }).await;
}

fn unix_time() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
