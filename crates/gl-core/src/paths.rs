//! Per-user data locations.
//!
//! | OS      | Default                                   |
//! |---------|-------------------------------------------|
//! | Windows | `%APPDATA%\Ghostline`                     |
//! | macOS   | `~/Library/Application Support/Ghostline` |
//! | Linux   | `$XDG_DATA_HOME/ghostline` (`~/.local/share/ghostline`) |
//!
//! `GHOSTLINE_DATA_DIR` overrides the location, which also lets two instances
//! run side by side on one machine for testing.

use std::path::{Path, PathBuf};

/// Environment variable that overrides the data directory.
pub const DATA_DIR_ENV: &str = "GHOSTLINE_DATA_DIR";

/// Errors resolving or creating the data directory.
#[derive(Debug, thiserror::Error)]
pub enum PathError {
    /// No home directory could be determined for this user.
    #[error("could not determine the user's data directory")]
    NoHome,
    /// The directory could not be created.
    #[error("could not create {path}: {source}")]
    Create {
        /// Directory that failed.
        path: PathBuf,
        /// Underlying I/O error.
        source: std::io::Error,
    },
}

/// Resolve the data directory without touching the filesystem.
pub fn resolve_data_dir() -> Result<PathBuf, PathError> {
    resolve_with(std::env::var_os(DATA_DIR_ENV).map(PathBuf::from))
}

fn resolve_with(override_dir: Option<PathBuf>) -> Result<PathBuf, PathError> {
    if let Some(dir) = override_dir.filter(|d| !d.as_os_str().is_empty()) {
        return Ok(dir);
    }
    let base = directories::BaseDirs::new().ok_or(PathError::NoHome)?;
    let name = if cfg!(any(target_os = "windows", target_os = "macos")) {
        crate::APP_NAME
    } else {
        "ghostline"
    };
    Ok(base.data_dir().join(name))
}

/// Resolve the data directory and create it if needed.
pub fn data_dir() -> Result<PathBuf, PathError> {
    let dir = resolve_data_dir()?;
    ensure_dir(&dir)?;
    Ok(dir)
}

fn ensure_dir(dir: &Path) -> Result<(), PathError> {
    std::fs::create_dir_all(dir).map_err(|source| PathError::Create {
        path: dir.to_path_buf(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn override_wins() {
        let dir = PathBuf::from("some/test/dir");
        assert_eq!(resolve_with(Some(dir.clone())).unwrap(), dir);
    }

    #[test]
    fn empty_override_is_ignored() {
        let resolved = resolve_with(Some(PathBuf::new())).unwrap();
        assert!(!resolved.as_os_str().is_empty());
    }

    #[test]
    fn default_ends_with_app_folder() {
        let resolved = resolve_with(None).unwrap();
        let last = resolved
            .file_name()
            .unwrap()
            .to_string_lossy()
            .to_lowercase();
        assert_eq!(last, "ghostline");
    }
}
