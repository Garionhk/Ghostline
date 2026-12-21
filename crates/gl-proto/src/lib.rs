//! Ghostline wire protocol: frame types, versioning and binary encoding.
//!
//! Phase 1 defines the frames (postcard-encoded) described in `docs/PROTOCOL.md`.
#![forbid(unsafe_code)]

/// Wire protocol version carried in every frame header.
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

// A frame must always be able to carry a full chunk plus its overhead.
const _: () = assert!(MAX_FRAME_SIZE > CHUNK_SIZE);
