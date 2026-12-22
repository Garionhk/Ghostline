//! Preferences needed before unlocking. Not encrypted, so nothing private.

use std::{fs, io, path::Path};

use serde::{Deserialize, Serialize};

const FILE: &str = "app.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Prefs {
    /// `en`, `zh-Hant` or `zh-Hans`; follows the system until chosen.
    pub locale: Option<String>,
    /// Lock after this many minutes without input; 0 is never.
    pub auto_lock_minutes: u32,
}

impl Default for Prefs {
    fn default() -> Self {
        Self {
            locale: None,
            auto_lock_minutes: 15,
        }
    }
}

impl Prefs {
    /// Damaged or missing preferences are not worth an error.
    pub fn load(dir: &Path) -> Self {
        let text = fs::read_to_string(dir.join(FILE)).unwrap_or_default();
        serde_json::from_str(&text).unwrap_or_default()
    }

    pub fn save(&self, dir: &Path) -> io::Result<()> {
        fs::write(dir.join(FILE), serde_json::to_string_pretty(self)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preferences_survive_and_damage_is_tolerated() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(Prefs::load(dir.path()), Prefs::default());
        let prefs = Prefs {
            locale: Some("zh-Hant".into()),
            auto_lock_minutes: 5,
        };
        prefs.save(dir.path()).unwrap();
        assert_eq!(Prefs::load(dir.path()), prefs);
        fs::write(dir.path().join(FILE), "{ nonsense").unwrap();
        assert_eq!(Prefs::load(dir.path()), Prefs::default());
    }
}
