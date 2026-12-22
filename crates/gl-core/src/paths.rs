//! Where Ghostline keeps its data.
//!
//! Ghostline is portable: everything is in a folder named `data` next to the
//! program, so it can run from a USB stick and leaves nothing in the user's
//! profile. It never falls back to another place by itself; if the folder
//! cannot be written to, that is an error the user has to know about.
//!
//! `GHOSTLINE_DATA_DIR` overrides the location, which also lets two instances
//! run side by side on one machine for testing.

use std::{
    env, fs, io,
    path::{Path, PathBuf},
};

/// Environment variable that overrides the data directory.
pub const DATA_DIR_ENV: &str = "GHOSTLINE_DATA_DIR";

/// Name of the data folder next to the program.
pub const DATA_DIR_NAME: &str = "data";

/// Errors resolving or creating the data directory.
#[derive(Debug, thiserror::Error)]
pub enum PathError {
    /// The operating system does not say where the program is.
    #[error("could not find out where the program is: {0}")]
    NoProgram(io::Error),
    /// The directory cannot be used.
    #[error(
        "Ghostline keeps its data next to the program, but cannot write to {path} ({source}). \
         Move the Ghostline folder to a place where you can change files."
    )]
    NotWritable {
        /// Directory that failed.
        path: PathBuf,
        /// Underlying I/O error.
        source: io::Error,
    },
}

/// The folder the user sees the program in.
pub fn program_dir() -> Result<PathBuf, PathError> {
    // An AppImage runs from a temporary mount and says where its file is.
    let image = env::var_os("APPIMAGE").filter(|_| cfg!(target_os = "linux"));
    let program = match image {
        Some(image) => PathBuf::from(image),
        None => env::current_exe().map_err(PathError::NoProgram)?,
    };
    Ok(folder_of(&program))
}

fn folder_of(program: &Path) -> PathBuf {
    let is_bundle = |p: &&Path| p.extension().is_some_and(|e| e == "app");
    // On macOS the program is deep inside what the user sees as one file.
    let visible = match program.ancestors().skip(1).find(is_bundle) {
        Some(bundle) if cfg!(target_os = "macos") => bundle,
        _ => program,
    };
    visible.parent().unwrap_or(Path::new("")).to_owned()
}

/// Resolve the data directory without touching the filesystem.
pub fn resolve_data_dir() -> Result<PathBuf, PathError> {
    match env::var_os(DATA_DIR_ENV).filter(|dir| !dir.is_empty()) {
        Some(dir) => Ok(dir.into()),
        None => Ok(program_dir()?.join(DATA_DIR_NAME)),
    }
}

/// Resolve the data directory, create it if needed and check that it can be
/// written to.
pub fn data_dir() -> Result<PathBuf, PathError> {
    let dir = resolve_data_dir()?;
    prepare(&dir).map_err(|source| PathError::NotWritable {
        path: dir.clone(),
        source,
    })?;
    Ok(dir)
}

fn prepare(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    let probe = dir.join(".write-test");
    fs::write(&probe, b"")?;
    fs::remove_file(probe)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_is_next_to_the_program() {
        let exe = env::current_exe().unwrap();
        assert_eq!(program_dir().unwrap(), exe.parent().unwrap());
        assert_eq!(folder_of(Path::new("usb/Ghostline")), Path::new("usb"));
        let bundled = folder_of(Path::new("usb/Ghostline.app/Contents/MacOS/ghostline"));
        if cfg!(target_os = "macos") {
            assert_eq!(bundled, Path::new("usb"));
        }
    }

    #[test]
    fn unusable_folders_are_reported() {
        let dir = tempfile::tempdir().unwrap();
        prepare(&dir.path().join("new/data")).unwrap();
        assert_eq!(
            fs::read_dir(dir.path().join("new/data")).unwrap().count(),
            0
        );
        let file = dir.path().join("file");
        fs::write(&file, "in the way").unwrap();
        assert!(prepare(&file).is_err());
    }
}
