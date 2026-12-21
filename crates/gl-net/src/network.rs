//! Keeps connections to contacts.

use std::{
    collections::HashMap,
    io,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use gl_crypto::{ChannelKey, DiscoveryKey, Fingerprint, PeerKeys};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{Semaphore, mpsc},
    time::{Instant, MissedTickBehavior, interval, timeout},
};
use tracing::{debug, warn};

use crate::{
    discovery::{Discovery, Sighting},
    link::{self, LinkError, Reader, Stream, Writer},
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Callers allowed to be mid-handshake at once.
const MAX_STRANGERS: usize = 32;
/// Both sides may call each other at the same time; more is a leftover.
const MAX_LINKS_PER_PEER: usize = 2;
const RETRY_MIN: Duration = Duration::from_secs(2);
const RETRY_MAX: Duration = Duration::from_secs(60);

/// How to run the network.
#[derive(Debug, Clone, Copy)]
pub struct NetConfig {
    /// TCP port to listen on; 0 picks a free one.
    pub port: u16,
    /// Listen on loopback only (for tests).
    pub loopback: bool,
    /// Find contacts on the LAN with mDNS.
    pub discovery: bool,
}

/// Who we are and who may connect.
#[derive(Debug, Clone)]
pub struct NetIdentity {
    /// Proves our identity on connections.
    pub key: ChannelKey,
    /// Our public keys.
    pub me: PeerKeys,
    /// Everyone we talk to directly. Nobody else can connect.
    pub contacts: Vec<PeerKeys>,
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
}

enum Command {
    Identity(Option<NetIdentity>),
    Send(Fingerprint, Vec<u8>),
    Address(Fingerprint, SocketAddr),
}

/// Handle to the running network. Dropping it closes everything.
#[derive(Debug, Clone)]
pub struct Network {
    commands: mpsc::UnboundedSender<Command>,
    port: u16,
}

impl Network {
    /// Start listening. Nobody can connect until [`Network::set_identity`].
    pub async fn start(config: NetConfig, events: mpsc::Sender<NetEvent>) -> io::Result<Self> {
        let ip = if config.loopback {
            Ipv4Addr::LOCALHOST
        } else {
            Ipv4Addr::UNSPECIFIED
        };
        let listener = TcpListener::bind((ip, config.port)).await?;
        let port = listener.local_addr()?.port();
        let discovery = if config.discovery {
            Discovery::start()
                .inspect_err(|err| warn!("LAN discovery is unavailable: {err}"))
                .ok()
        } else {
            None
        };
        let (commands, command_rx) = mpsc::unbounded_channel();
        let (internal, internal_rx) = mpsc::channel(64);
        let manager = Manager {
            port,
            events,
            internal,
            discovery,
            strangers: Arc::new(Semaphore::new(MAX_STRANGERS)),
            identity: None,
            links: HashMap::new(),
            next_link: 0,
            routes: HashMap::new(),
            services: HashMap::new(),
        };
        tokio::spawn(manager.run(listener, command_rx, internal_rx));
        Ok(Self { commands, port })
    }

    /// The TCP port we listen on.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Change who we are and who may connect. With `None` existing connections
    /// stay open, but no new ones are made and we stop advertising.
    pub fn set_identity(&self, identity: Option<NetIdentity>) {
        let _ = self.commands.send(Command::Identity(identity));
    }

    /// Send to a connected contact. Silently dropped if they are not.
    pub fn send(&self, to: Fingerprint, packet: Vec<u8>) {
        let _ = self.commands.send(Command::Send(to, packet));
    }

    /// Try to reach a contact at this address, now and whenever disconnected.
    pub fn add_address(&self, contact: Fingerprint, address: SocketAddr) {
        let _ = self.commands.send(Command::Address(contact, address));
    }
}

type LinkId = u64;

enum Internal {
    Linked {
        peer: Fingerprint,
        id: LinkId,
        /// Dropping this closes the link.
        queue: mpsc::UnboundedSender<Vec<u8>>,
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
    port: u16,
    events: mpsc::Sender<NetEvent>,
    internal: mpsc::Sender<Internal>,
    discovery: Option<Discovery>,
    strangers: Arc<Semaphore>,
    identity: Option<Arc<NetIdentity>>,
    links: HashMap<Fingerprint, Vec<Link>>,
    next_link: LinkId,
    routes: HashMap<Fingerprint, Route>,
    /// Ghostline services seen on the LAN.
    services: HashMap<String, ([u8; 16], Vec<SocketAddr>)>,
}

impl Manager {
    async fn run(
        mut self,
        listener: TcpListener,
        mut commands: mpsc::UnboundedReceiver<Command>,
        mut internal: mpsc::Receiver<Internal>,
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
                    Ok((stream, _)) => self.answer(stream),
                    // For example too many open files; do not spin.
                    Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
                },
                sighting = sighting(self.discovery.as_ref()) => self.sighted(sighting),
                _ = tick.tick() => {}
            }
            self.advertise();
            self.call_contacts();
        }
    }

    async fn command(&mut self, command: Command) {
        match command {
            Command::Identity(identity) => {
                self.identity = identity.map(Arc::new);
                if let Some(identity) = self.identity.clone() {
                    let known: Vec<_> = identity.contacts.iter().map(|c| c.fingerprint()).collect();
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
                    self.match_services();
                }
            }
            Command::Send(to, packet) => {
                if let Some(link) = self.links.get(&to).and_then(|links| links.last()) {
                    let _ = link.queue.send(packet);
                }
            }
            Command::Address(contact, address) => {
                let route = self.routes.entry(contact).or_default();
                route.fixed = Some(address);
                route.try_now();
            }
        }
    }

    async fn internal(&mut self, event: Internal) {
        match event {
            Internal::Linked { peer, id, queue } => {
                let route = self.routes.entry(peer).or_default();
                route.calling = false;
                route.try_now();
                // The contact may have been removed, or we locked, meanwhile.
                let welcome = self
                    .identity
                    .as_ref()
                    .is_some_and(|me| me.contacts.iter().any(|c| c.fingerprint() == peer));
                if !welcome {
                    return;
                }
                let links = self.links.entry(peer).or_default();
                let first = links.is_empty();
                links.push(Link { id, queue });
                if links.len() > MAX_LINKS_PER_PEER {
                    links.remove(0);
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
                    route.next_try = Instant::now() + route.delay;
                    route.delay = (route.delay * 2).min(RETRY_MAX);
                }
            }
        }
    }

    async fn emit(&self, event: NetEvent) {
        let _ = self.events.send(event).await;
    }

    // ---- connecting ----

    fn answer(&mut self, stream: TcpStream) {
        let (Some(identity), Ok(permit)) = (
            self.identity.clone(),
            self.strangers.clone().try_acquire_owned(),
        ) else {
            return;
        };
        let id = self.new_link_id();
        let internal = self.internal.clone();
        tokio::spawn(async move {
            let _ = stream.set_nodelay(true);
            let call = link::answer(stream, &identity.key, &identity.contacts);
            match timeout(HANDSHAKE_TIMEOUT, call).await {
                Ok(Ok((peer, reader, writer))) => {
                    drop(permit);
                    serve(peer.fingerprint(), id, reader, writer, internal).await;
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
            let peer = contact.fingerprint();
            let connected = self.links.contains_key(&peer);
            let Some(route) = self.routes.get_mut(&peer) else {
                continue;
            };
            let addresses: Vec<_> = route.fixed.iter().chain(&route.found).copied().collect();
            if connected || route.calling || route.next_try > now || addresses.is_empty() {
                continue;
            }
            route.calling = true;
            let id = self.new_link_id();
            let internal = self.internal.clone();
            let (identity, contact) = (identity.clone(), contact.clone());
            tokio::spawn(async move {
                for address in addresses {
                    match call(address, &identity.key, &contact).await {
                        Ok((reader, writer)) => {
                            return serve(peer, id, reader, writer, internal).await;
                        }
                        Err(err) => debug!("could not reach a contact: {err}"),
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

    // ---- discovery ----

    fn advertise(&mut self) {
        let Some(discovery) = &mut self.discovery else {
            return;
        };
        let tag = self
            .identity
            .as_ref()
            .map(|me| DiscoveryKey::new(&me.me).tag(unix_time()));
        if let Err(err) = discovery.advertise(tag, self.port) {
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
            let key = DiscoveryKey::new(contact);
            let mut found: Vec<_> = self
                .services
                .values()
                .filter(|(tag, _)| key.matches(tag, now))
                .flat_map(|(_, addresses)| addresses.clone())
                .collect();
            found.sort_unstable();
            found.dedup();
            let peer = contact.fingerprint();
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

async fn sighting(discovery: Option<&Discovery>) -> Sighting {
    match discovery {
        Some(discovery) => discovery.next().await,
        None => std::future::pending().await,
    }
}

type Halves<S> = (Reader<S>, Writer<S>);

async fn call(
    address: SocketAddr,
    key: &ChannelKey,
    contact: &PeerKeys,
) -> Result<Halves<TcpStream>, LinkError> {
    let stream = timeout(CONNECT_TIMEOUT, TcpStream::connect(address)).await??;
    let _ = stream.set_nodelay(true);
    timeout(HANDSHAKE_TIMEOUT, link::call(stream, key, contact)).await?
}

/// Run an established connection until it ends.
async fn serve<S: Stream>(
    peer: Fingerprint,
    id: LinkId,
    reader: Reader<S>,
    writer: Writer<S>,
    internal: mpsc::Sender<Internal>,
) {
    let (queue, queued) = mpsc::unbounded_channel();
    let linked = Internal::Linked { peer, id, queue };
    if internal.send(linked).await.is_err() {
        return;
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
