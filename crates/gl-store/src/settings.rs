//! Preferences and bookkeeping that belong to the identity.

use gl_proto::Proxy;
use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};

use crate::{Store, StoreError, messages::damaged};

/// Stored encrypted. When adding a field, keep the old layout below so that
/// existing data can be read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    /// Delete all messages after this many seconds.
    pub keep_secs: Option<u64>,
    /// When our prekey was last replaced, Unix seconds.
    pub prekey_rotated_at: u64,
    /// Use Tor to reach contacts who are not on the same network.
    pub tor: bool,
    /// Bridges to reach the Tor network through.
    pub bridges: Vec<String>,
    /// Find and connect to contacts on the local network. Off unless chosen,
    /// because contacts there learn our IP address.
    pub lan: bool,
    /// Proxy to reach the Tor network through.
    pub proxy: Option<Proxy>,
    /// Use only Tor relays on the ports of websites.
    pub web_ports_only: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            keep_secs: None,
            prekey_rotated_at: 0,
            tor: true,
            bridges: Vec::new(),
            lan: false,
            proxy: None,
            web_ports_only: false,
        }
    }
}

/// Layout before proxies.
#[derive(Serialize, Deserialize)]
struct SettingsV3 {
    keep_secs: Option<u64>,
    prekey_rotated_at: u64,
    tor: bool,
    bridges: Vec<String>,
    lan: bool,
}

impl From<SettingsV3> for Settings {
    fn from(old: SettingsV3) -> Self {
        Self {
            keep_secs: old.keep_secs,
            prekey_rotated_at: old.prekey_rotated_at,
            tor: old.tor,
            bridges: old.bridges,
            lan: old.lan,
            ..Self::default()
        }
    }
}

/// Layout before the local network could be turned off.
#[derive(Serialize, Deserialize)]
struct SettingsV2 {
    keep_secs: Option<u64>,
    prekey_rotated_at: u64,
    tor: bool,
    bridges: Vec<String>,
}

impl From<SettingsV2> for Settings {
    fn from(old: SettingsV2) -> Self {
        Self {
            keep_secs: old.keep_secs,
            prekey_rotated_at: old.prekey_rotated_at,
            tor: old.tor,
            bridges: old.bridges,
            ..Self::default()
        }
    }
}

/// Layout before Tor support.
#[derive(Serialize, Deserialize)]
struct SettingsV1 {
    keep_secs: Option<u64>,
    prekey_rotated_at: u64,
}

impl From<SettingsV1> for Settings {
    fn from(old: SettingsV1) -> Self {
        Self {
            keep_secs: old.keep_secs,
            prekey_rotated_at: old.prekey_rotated_at,
            ..Self::default()
        }
    }
}

impl Store {
    /// The settings, or defaults if none were saved.
    pub fn settings(&self) -> Result<Settings, StoreError> {
        let mut stmt = self.conn.prepare_cached("SELECT data FROM settings")?;
        let sealed: Option<Result<Vec<u8>, _>> = stmt
            .query_row([], |r| Ok(r.get_ref(0)?.as_blob().map(<[u8]>::to_vec)))
            .optional()?;
        let Some(sealed) = sealed else {
            return Ok(Settings::default());
        };
        let sealed = sealed.map_err(damaged)?;
        self.unseal("settings", &sealed)
            .or_else(|_| Ok(self.unseal::<SettingsV3>("settings", &sealed)?.into()))
            .or_else(|_: StoreError| Ok(self.unseal::<SettingsV2>("settings", &sealed)?.into()))
            .or_else(|_: StoreError| Ok(self.unseal::<SettingsV1>("settings", &sealed)?.into()))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_from_before_tor_are_understood() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(dir.path()).unwrap();
        let me = gl_crypto::Identity::generate("Me");
        store.unlock(me.at_rest_keys()).unwrap();
        let old = SettingsV1 {
            keep_secs: Some(7),
            prekey_rotated_at: 1_800_000_000,
        };
        let sealed = store.seal("settings", &old).unwrap();
        let sql = "INSERT INTO settings VALUES (1, ?1)";
        store.conn.execute(sql, [sealed]).unwrap();
        let settings = store.settings().unwrap();
        assert_eq!((settings.keep_secs, settings.tor), (Some(7), true));
        let old = SettingsV2 {
            keep_secs: None,
            prekey_rotated_at: 1_800_000_000,
            tor: false,
            bridges: vec!["1.2.3.4:5".into()],
        };
        let sealed = store.seal("settings", &old).unwrap();
        store
            .conn
            .execute("UPDATE settings SET data = ?1", [sealed])
            .unwrap();
        let settings = store.settings().unwrap();
        assert_eq!((settings.tor, settings.lan), (false, false));
        assert_eq!(settings.bridges, ["1.2.3.4:5"]);
        let old = SettingsV3 {
            keep_secs: Some(9),
            prekey_rotated_at: 1_800_000_000,
            tor: false,
            bridges: vec!["1.2.3.4:5".into()],
            lan: true,
        };
        let sealed = store.seal("settings", &old).unwrap();
        store
            .conn
            .execute("UPDATE settings SET data = ?1", [sealed])
            .unwrap();
        let settings = store.settings().unwrap();
        assert_eq!((settings.keep_secs, settings.tor), (Some(9), false));
        assert!(settings.lan && settings.proxy.is_none() && !settings.web_ports_only);
        assert_eq!(settings.bridges, ["1.2.3.4:5"]);
        store.save_settings(&settings).unwrap();
        assert_eq!(store.settings().unwrap(), settings);
    }
}
