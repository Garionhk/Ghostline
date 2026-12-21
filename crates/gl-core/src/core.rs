//! Runs an [`Engine`] with a real network and clock.

use std::{
    net::SocketAddr,
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use gl_net::{NetConfig, NetEvent, Network};
use gl_store::{ContactId, Store};
use tokio::{
    runtime::Handle,
    sync::{mpsc, oneshot},
    time::{MissedTickBehavior, interval},
};
use tracing::error;

use crate::{CoreError, Engine, Event};

type Job = Box<dyn FnOnce(&mut Engine) + Send>;

/// Handle to a running Ghostline.
#[derive(Debug)]
pub struct Core {
    jobs: mpsc::UnboundedSender<Job>,
    network: Network,
    stopped: oneshot::Receiver<()>,
}

impl Core {
    /// Open the data in `dir` and start, locked. Must be called on a Tokio
    /// runtime.
    pub async fn start(
        dir: &Path,
        config: NetConfig,
    ) -> Result<(Self, mpsc::UnboundedReceiver<Event>), CoreError> {
        let engine = Engine::new(Store::open(dir)?);
        // The bound makes a flood of packets wait on the network side.
        let (net_tx, net_rx) = mpsc::channel(64);
        let network = Network::start(config, net_tx)
            .await
            .map_err(CoreError::Network)?;
        let (jobs, jobs_rx) = mpsc::unbounded_channel();
        let (events, events_rx) = mpsc::unbounded_channel();
        let (done, stopped) = oneshot::channel();
        let runner = Runner {
            engine,
            network: network.clone(),
            events,
        };
        // The engine reads and writes files, so it gets a thread of its own.
        let runtime = Handle::current();
        std::thread::Builder::new()
            .name("ghostline-core".into())
            .spawn(move || {
                runtime.block_on(runner.run(jobs_rx, net_rx));
                let _ = done.send(());
            })
            .map_err(CoreError::Network)?;
        let core = Self {
            jobs,
            network,
            stopped,
        };
        Ok((core, events_rx))
    }

    /// Run something on the engine and return its result.
    pub async fn call<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Engine) -> Result<T, CoreError> + Send + 'static,
    ) -> Result<T, CoreError> {
        let (reply, result) = oneshot::channel();
        let job: Job = Box::new(|engine| {
            let _ = reply.send(f(engine));
        });
        self.jobs.send(job).map_err(|_| CoreError::Stopped)?;
        result.await.map_err(|_| CoreError::Stopped)?
    }

    /// The TCP port contacts connect to.
    pub fn port(&self) -> u16 {
        self.network.port()
    }

    /// Try to reach a contact at this address, for networks where automatic
    /// discovery does not work. Forgotten when Ghostline closes.
    pub async fn add_address(
        &self,
        contact: ContactId,
        address: SocketAddr,
    ) -> Result<(), CoreError> {
        let contact = self.call(move |e| e.contact(contact)).await?;
        self.network
            .add_address(contact.keys.fingerprint(), address);
        Ok(())
    }

    /// Stop and wait until the data directory is released.
    pub async fn shutdown(self) {
        drop(self.jobs);
        let _ = self.stopped.await;
    }
}

struct Runner {
    engine: Engine,
    network: Network,
    events: mpsc::UnboundedSender<Event>,
}

impl Runner {
    async fn run(
        mut self,
        mut jobs: mpsc::UnboundedReceiver<Job>,
        mut net: mpsc::Receiver<NetEvent>,
    ) {
        let mut tick = interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            let result = tokio::select! {
                job = jobs.recv() => {
                    let Some(job) = job else { return };
                    self.engine.set_now(unix_time());
                    job(&mut self.engine);
                    Ok(())
                }
                Some(event) = net.recv() => {
                    self.engine.set_now(unix_time());
                    self.engine.on_net(event)
                }
                _ = tick.tick() => {
                    self.engine.set_now(unix_time());
                    self.engine.tick()
                }
            };
            if let Err(err) = result {
                error!("{err}");
            }
            if let Some(identity) = self.engine.take_network_change() {
                self.network.set_identity(identity);
            }
            for contact in self.engine.take_calls() {
                self.network.call_now(contact);
            }
            for (to, packet) in self.engine.take_outgoing() {
                self.network.send(to, packet);
            }
            for event in self.engine.take_events() {
                if event == Event::Wiped {
                    self.network.erase_tor().await;
                }
                let _ = self.events.send(event);
            }
        }
    }
}

fn unix_time() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
