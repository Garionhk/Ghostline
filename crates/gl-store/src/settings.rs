//! Preferences and bookkeeping that belong to the identity.

use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};

use crate::{Store, StoreError, messages::damaged};

/// Stored encrypted. New fields are only ever appended, by a migration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    /// Delete all messages after this many seconds.
    pub keep_secs: Option<u64>,
    /// When our prekey was last replaced, Unix seconds.
    pub prekey_rotated_at: u64,
}

impl Store {
    /// The settings, or defaults if none were saved.
    pub fn settings(&self) -> Result<Settings, StoreError> {
        let mut stmt = self.conn.prepare_cached("SELECT data FROM settings")?;
        let sealed: Option<Result<Vec<u8>, _>> = stmt
            .query_row([], |r| Ok(r.get_ref(0)?.as_blob().map(<[u8]>::to_vec)))
            .optional()?;
        match sealed {
            Some(sealed) => self.unseal("settings", &sealed.map_err(damaged)?),
            None => Ok(Settings::default()),
        }
    }

    /// Replace the settings.
    pub fn save_settings(&mut self, settings: &Settings) -> Result<(), StoreError> {
        let sealed = self.seal("settings", settings)?;
        self.conn.execute(
            "INSERT INTO settings VALUES (1, ?1) ON CONFLICT (id) DO UPDATE SET data = ?1",
            [sealed],
        )?;
        Ok(())
    }
}
