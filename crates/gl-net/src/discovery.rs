//! Finding contacts on the local network with mDNS.
//!
//! We advertise a rotating tag that only contacts recognise. The service and
//! host names are random and change with it.

use std::net::SocketAddr;

use gl_proto::LAN_SERVICE_TYPE;
use mdns_sd::{IfKind, Receiver, ServiceDaemon, ServiceEvent, ServiceInfo};

const TAG_KEY: &str = "t";

pub(crate) struct Discovery {
    daemon: ServiceDaemon,
    events: Receiver<ServiceEvent>,
    advertised: Option<([u8; 16], String)>,
}

pub(crate) enum Sighting {
    Appeared {
        service: String,
        tag: [u8; 16],
        addresses: Vec<SocketAddr>,
    },
    Gone {
        service: String,
    },
}

impl Discovery {
    pub(crate) fn start() -> mdns_sd::Result<Self> {
        let daemon = ServiceDaemon::new()?;
        daemon.disable_interface(IfKind::IPv6)?;
        let events = daemon.browse(LAN_SERVICE_TYPE)?;
        Ok(Self {
            daemon,
            events,
            advertised: None,
        })
    }

    /// Advertise `tag`, or nothing. Does nothing if that is already so.
    pub(crate) fn advertise(&mut self, tag: Option<[u8; 16]>, port: u16) -> mdns_sd::Result<()> {
        if self.advertised.as_ref().map(|(tag, _)| *tag) == tag {
            return Ok(());
        }
        if let Some((_, name)) = self.advertised.take() {
            self.daemon.unregister(&name)?;
        }
        if let Some(tag) = tag {
            let properties = [(TAG_KEY, hex(&tag))];
            let service = ServiceInfo::new(
                LAN_SERVICE_TYPE,
                &hex(&gl_crypto::random::<8>()),
                &format!("{}.local.", hex(&gl_crypto::random::<8>())),
                "",
                port,
                &properties[..],
            )?
            .enable_addr_auto();
            let name = service.get_fullname().to_owned();
            self.daemon.register(service)?;
            self.advertised = Some((tag, name));
        }
        Ok(())
    }

    /// The next change on the network. Never returns if mDNS has stopped.
    pub(crate) async fn next(&self) -> Sighting {
        loop {
            match self.events.recv_async().await {
                Ok(ServiceEvent::ServiceResolved(service)) => {
                    let Some(tag) = service.get_property_val_str(TAG_KEY).and_then(unhex) else {
                        continue;
                    };
                    let port = service.get_port();
                    let addresses = service.get_addresses_v4();
                    return Sighting::Appeared {
                        service: service.get_fullname().to_owned(),
                        tag,
                        addresses: addresses.into_iter().map(|ip| (ip, port).into()).collect(),
                    };
                }
                Ok(ServiceEvent::ServiceRemoved(_, service)) => return Sighting::Gone { service },
                Ok(_) => {}
                Err(_) => std::future::pending().await,
            }
        }
    }
}

impl Drop for Discovery {
    fn drop(&mut self) {
        let _ = self.daemon.shutdown();
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Option<[u8; 16]> {
    if text.len() != 32 || !text.is_ascii() {
        return None;
    }
    let mut out = [0; 16];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}
