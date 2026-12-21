//! Ghostline application core, independent of any UI toolkit.
//!
//! The UI talks to the core with [`Command`]s and receives [`Event`]s, so the
//! same core can back the desktop app, the CLI test peer and (later) Android.
#![forbid(unsafe_code)]

pub mod paths;

/// Application name used for windows, data directories and logs.
pub const APP_NAME: &str = "Ghostline";

/// Crate version, shared by every binary.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Requests from a UI to the core. Phase 3 grows this into the full API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Stop networking and shut down cleanly.
    Shutdown,
}

/// Notifications from the core to a UI. Phase 3 grows this into the full set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The core has stopped.
    Stopped,
}
