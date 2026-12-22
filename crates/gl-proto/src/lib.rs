//! Ghostline wire protocol: frame types, versioning and binary encoding.
//!
//! Everything here is plain data. Signing, encryption and verification live in
//! `gl-crypto`. The format is specified in `docs/PROTOCOL.md`.
//!
//! Enum variants are encoded by position: only ever append new ones.
#![forbid(unsafe_code)]

mod codec;
mod envelope;
mod frame;
mod proxy;
mod signed;

pub use codec::{CodecError, from_bytes, to_bytes};
pub use envelope::{
    Content, Envelope, GroupId, MediaInfo, MediaKind, MsgId, honest_file_name, is_deceptive,
};
pub use frame::{
    FEATURE_HOLD, Frame, Initial, PACKET_KEM_ANSWER, PACKET_KEM_OFFER, Packet, RatchetHeader,
};
pub use proxy::{Proxy, ProxyKind};
pub use signed::{CardBody, KeyBundle, RosterBody, RosterMember, Signed};

/// Wire protocol version, the first byte of every frame.
pub const WIRE_VERSION: u8 = 1;

/// Prefix of the textual contact-card form (`GL1:...`), also used in QR codes.
pub const CARD_PREFIX: &str = "GL1:";

/// mDNS service type used for LAN discovery.
pub const LAN_SERVICE_TYPE: &str = "_ghostline._tcp.local.";

/// Virtual port the Tor onion service exposes.
pub const ONION_PORT: u16 = 8420;

/// Attachment chunk size (raw bytes per chunk frame).
pub const CHUNK_SIZE: usize = 256 * 1024;

/// Largest attachment accepted.
pub const MAX_ATTACHMENT_SIZE: u64 = 50 * 1024 * 1024;

/// Largest single WebSocket message accepted (a chunk plus framing/padding).
pub const MAX_FRAME_SIZE: usize = 4 * CHUNK_SIZE;

/// Longest display, group or file name accepted, in bytes.
pub const MAX_NAME_LEN: usize = 255;

/// Largest group, admin included.
pub const MAX_GROUP_MEMBERS: usize = 30;

/// Largest [`Packet`].
pub const MAX_PACKET_SIZE: usize = MAX_FRAME_SIZE + 1;

// A frame must always be able to carry a full chunk plus its overhead.
const _: () = assert!(MAX_FRAME_SIZE > CHUNK_SIZE);
