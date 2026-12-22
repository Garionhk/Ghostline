//! One connection: handshake, framing and keep-alive.
//!
//! Every encrypted message is preceded by its length (2 bytes, big-endian).
//! Inside, packets are preceded by theirs (4 bytes) and may span several
//! messages. An empty packet keeps the connection alive.
//!
//! Directly after the handshake the caller offers to add a quantum-resistant
//! layer. Versions before 0.1.2 ignore the offer, and we carry on without it.
//! All of this happens inside the encrypted connection, so only the contact
//! themselves could prevent it.

use std::{io, time::Duration};

use gl_crypto::{ChannelKey, CryptoError, Handshake, KemOffer, Opener, PeerKeys, Sealer};
use gl_proto::{MAX_PACKET_SIZE, PACKET_KEM_ANSWER, PACKET_KEM_OFFER};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf, split},
    sync::mpsc,
    time::timeout,
};
use zeroize::Zeroizing;

pub(crate) const KEEP_ALIVE: Duration = Duration::from_secs(30);
/// Silence after which the peer is considered gone.
const DEAD_AFTER: Duration = Duration::from_secs(90);
const WRITE_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, thiserror::Error)]
pub(crate) enum LinkError {
    #[error("connection failed: {0}")]
    Io(#[from] io::Error),
    #[error("encryption failed: {0}")]
    Crypto(#[from] CryptoError),
    #[error("timed out")]
    Timeout(#[from] tokio::time::error::Elapsed),
    #[error("the peer broke the protocol")]
    Protocol,
    #[error("the caller is not a contact")]
    Stranger,
    #[error("closed by us")]
    Closed,
}

pub(crate) trait Stream: AsyncRead + AsyncWrite + Send + Unpin + 'static {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin + 'static> Stream for T {}

pub(crate) struct Reader<S> {
    io: ReadHalf<S>,
    opener: Opener,
}

pub(crate) struct Writer<S> {
    io: WriteHalf<S>,
    sealer: Sealer,
}

/// An established connection.
pub(crate) struct Connection<S> {
    pub(crate) reader: Reader<S>,
    pub(crate) writer: Writer<S>,
    /// A packet that has already arrived.
    pub(crate) early: Option<Vec<u8>>,
}

/// Call a known contact and wait until they have accepted us.
pub(crate) async fn call<S: Stream>(
    stream: S,
    key: &ChannelKey,
    peer: &PeerKeys,
) -> Result<Connection<S>, LinkError> {
    let (_, mut reader, mut writer) = shake(stream, Handshake::call(key, peer)?).await?;
    let offer = KemOffer::new();
    let packet = [&[PACKET_KEM_OFFER], offer.public()].concat();
    writer.packet(&packet).await?;
    // Contacts greet with an empty packet; anyone else hangs up.
    if !reader.packet().await?.is_empty() {
        return Err(LinkError::Protocol);
    }
    let first = reader.packet().await?;
    let early = match first.split_first() {
        Some((&PACKET_KEM_ANSWER, answer)) => {
            let keys = offer.accept(answer)?;
            writer.sealer.strengthen(&keys, true);
            reader.opener.strengthen(&keys, true);
            None
        }
        _ => Some(first),
    };
    Ok(Connection {
        reader,
        writer,
        early,
    })
}

/// Answer a call. Only contacts get a reply.
pub(crate) async fn answer<'a, S: Stream>(
    stream: S,
    key: &ChannelKey,
    contacts: impl IntoIterator<Item = &'a PeerKeys>,
) -> Result<(&'a PeerKeys, Connection<S>), LinkError> {
    let (dh_key, mut reader, mut writer) = shake(stream, Handshake::answer(key)?).await?;
    let peer = {
        let mut same = contacts.into_iter().filter(|c| c.bundle().dh_key == dh_key);
        match (same.next(), same.next()) {
            (Some(peer), None) => peer,
            // If two contacts claim this key, one of them is lying.
            _ => return Err(LinkError::Stranger),
        }
    };
    writer.packet(&[]).await?;
    let first = reader.packet().await?;
    let early = match first.split_first() {
        Some((&PACKET_KEM_OFFER, offer)) => {
            let (answer, keys) = KemOffer::answer(offer)?;
            let packet = [&[PACKET_KEM_ANSWER][..], &answer].concat();
            writer.packet(&packet).await?;
            writer.sealer.strengthen(&keys, false);
            reader.opener.strengthen(&keys, false);
            None
        }
        _ => Some(first),
    };
    let connection = Connection {
        reader,
        writer,
        early,
    };
    Ok((peer, connection))
}

async fn shake<S: Stream>(
    mut stream: S,
    mut handshake: Handshake,
) -> Result<([u8; 32], Reader<S>, Writer<S>), LinkError> {
    while !handshake.is_finished() {
        if handshake.is_my_turn() {
            let mut out = Vec::new();
            push_message(&mut out, &handshake.write()?);
            stream.write_all(&out).await?;
        } else {
            handshake.read(&read_message(&mut stream).await?)?;
        }
    }
    let (peer, sealer, opener) = handshake.finish()?;
    let (read, write) = split(stream);
    Ok((
        peer,
        Reader { io: read, opener },
        Writer { io: write, sealer },
    ))
}

fn push_message(out: &mut Vec<u8>, message: &[u8]) {
    let len = u16::try_from(message.len()).expect("messages fit by construction");
    out.extend(len.to_be_bytes());
    out.extend(message);
}

async fn read_message(io: &mut (impl AsyncRead + Unpin)) -> Result<Vec<u8>, LinkError> {
    let len = io.read_u16().await?;
    let mut message = vec![0; usize::from(len)];
    io.read_exact(&mut message).await?;
    Ok(message)
}

impl<S: Stream> Reader<S> {
    async fn message(&mut self) -> Result<Zeroizing<Vec<u8>>, LinkError> {
        let sealed = timeout(DEAD_AFTER, read_message(&mut self.io)).await??;
        Ok(self.opener.open(&sealed)?)
    }

    pub(crate) async fn packet(&mut self) -> Result<Vec<u8>, LinkError> {
        let first = self.message().await?;
        let (len, start) = first.split_first_chunk().ok_or(LinkError::Protocol)?;
        let len = u32::from_be_bytes(*len) as usize;
        if len > MAX_PACKET_SIZE {
            return Err(LinkError::Protocol);
        }
        let mut packet = start.to_vec();
        while packet.len() < len {
            let more = self.message().await?;
            if more.is_empty() {
                return Err(LinkError::Protocol);
            }
            packet.extend_from_slice(&more);
        }
        if packet.len() > len {
            return Err(LinkError::Protocol);
        }
        Ok(packet)
    }

    /// Deliver packets to `on_packet` until the connection ends.
    pub(crate) async fn run<F: Future<Output = Result<(), LinkError>>>(
        mut self,
        on_packet: impl Fn(Vec<u8>) -> F,
    ) -> Result<(), LinkError> {
        loop {
            let packet = self.packet().await?;
            if !packet.is_empty() {
                on_packet(packet).await?;
            }
        }
    }
}

impl<S: Stream> Writer<S> {
    async fn packet(&mut self, packet: &[u8]) -> Result<(), LinkError> {
        let len = u32::try_from(packet.len()).map_err(|_| LinkError::Protocol)?;
        let plain = [&len.to_be_bytes()[..], packet].concat();
        let mut out = Vec::with_capacity(plain.len() + 64);
        for part in plain.chunks(Sealer::MAX_PLAIN) {
            push_message(&mut out, &self.sealer.seal(part)?);
        }
        timeout(WRITE_TIMEOUT, async {
            self.io.write_all(&out).await?;
            self.io.flush().await
        })
        .await??;
        Ok(())
    }

    /// Send queued packets until the queue is dropped.
    pub(crate) async fn run(
        mut self,
        mut queue: mpsc::UnboundedReceiver<Vec<u8>>,
    ) -> Result<(), LinkError> {
        loop {
            match timeout(KEEP_ALIVE, queue.recv()).await {
                Ok(Some(packet)) => self.packet(&packet).await?,
                Ok(None) => {
                    let _ = timeout(Duration::from_secs(1), self.io.shutdown()).await;
                    return Err(LinkError::Closed);
                }
                Err(_) => self.packet(&[]).await?,
            }
        }
    }
}
