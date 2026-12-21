//! The outer, network-visible frame.

use serde::{Deserialize, Serialize};

use crate::{CardBody, CodecError, MAX_FRAME_SIZE, Signed, WIRE_VERSION, from_bytes, to_bytes};

/// Handshake data attached until the peer has answered on a new session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Initial {
    /// Sender's X25519 ephemeral key.
    pub ephemeral: [u8; 32],
    /// Which of the recipient's prekeys was used.
    pub prekey_id: u32,
}

/// Double Ratchet header. Sent in the clear, authenticated by the ciphertext.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RatchetHeader {
    /// Sender's current ratchet public key.
    pub dh: [u8; 32],
    /// Length of the previous sending chain.
    pub pn: u32,
    /// Message number in the current chain.
    pub n: u32,
}

/// What travels directly between two connected devices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Packet {
    /// An encrypted message.
    Frame(Frame),
    /// The sender's current contact card, exchanged on every connection.
    Card(Signed<CardBody>),
}

const PACKET_FRAME: u8 = 0;
// 1 was a bare key bundle during development.
const PACKET_CARD: u8 = 2;

impl Packet {
    /// Kind byte followed by the content.
    pub fn encode(&self) -> Result<Vec<u8>, CodecError> {
        let (kind, body) = match self {
            Self::Frame(frame) => (PACKET_FRAME, frame.encode()?),
            Self::Card(card) => (PACKET_CARD, to_bytes(card)?),
        };
        let mut out = vec![kind];
        out.extend(body);
        Ok(out)
    }

    /// Inverse of [`Packet::encode`].
    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        match bytes.split_first() {
            Some((&PACKET_FRAME, body)) => Ok(Self::Frame(Frame::decode(body)?)),
            Some((&PACKET_CARD, body)) => Ok(Self::Card(from_bytes(body)?)),
            _ => Err(CodecError::Malformed),
        }
    }
}

/// One encrypted message as it crosses the network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Frame {
    /// Sender's Ed25519 identity key. A lookup hint; decryption proves it.
    pub from: [u8; 32],
    /// Session this message belongs to.
    pub session: [u8; 16],
    /// Present until the session is confirmed.
    pub initial: Option<Initial>,
    /// Ratchet header.
    pub header: RatchetHeader,
    /// Padded, encrypted [`crate::Envelope`].
    #[serde(with = "serde_bytes")]
    pub ciphertext: Vec<u8>,
}

impl Frame {
    /// Version byte followed by the encoded frame.
    pub fn encode(&self) -> Result<Vec<u8>, CodecError> {
        let mut out = vec![WIRE_VERSION];
        out.extend_from_slice(&to_bytes(self)?);
        if out.len() > MAX_FRAME_SIZE {
            return Err(CodecError::TooLarge);
        }
        Ok(out)
    }

    /// Inverse of [`Frame::encode`].
    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        if bytes.len() > MAX_FRAME_SIZE {
            return Err(CodecError::TooLarge);
        }
        match bytes.split_first() {
            None => Err(CodecError::Malformed),
            Some((&WIRE_VERSION, body)) => from_bytes(body),
            Some((&other, _)) => Err(CodecError::Version(other)),
        }
    }
}
