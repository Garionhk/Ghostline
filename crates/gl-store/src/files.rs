//! Encrypted attachment files.
//!
//! A file is a row of independently encrypted chunks of fixed size, so chunks
//! can be written as they arrive, in any order, and read without decrypting
//! the rest. Each chunk is bound to its file and position.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

use gl_crypto::{AtRestKeys, Purpose, random};
use gl_proto::{CHUNK_SIZE, MAX_ATTACHMENT_SIZE, MediaInfo};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{StoreError, store::random_name};

/// Version byte, nonce and authentication tag added to every chunk.
const OVERHEAD: usize = 1 + 24 + 16;
const STRIDE: u64 = (CHUNK_SIZE + OVERHEAD) as u64;

/// Random name of an attachment file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileId(String);

impl FileId {
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    /// Accepts only names we could have generated, never a path.
    pub(crate) fn parse(name: &str) -> Option<Self> {
        let ok = name.len() == 32 && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        ok.then(|| Self(name.to_owned()))
    }
}

pub(crate) struct FileStore {
    dir: PathBuf,
}

impl FileStore {
    pub(crate) fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    fn path(&self, id: &FileId) -> PathBuf {
        self.dir.join(&id.0)
    }

    /// Create an empty file to be filled with [`FileStore::write_chunk`].
    pub(crate) fn create(&self) -> Result<FileId, StoreError> {
        let id = FileId(random_name());
        File::create_new(self.path(&id))?;
        Ok(id)
    }

    /// Encrypt everything from `source` into a new file.
    pub(crate) fn import(
        &self,
        keys: &AtRestKeys,
        source: &mut dyn Read,
    ) -> Result<(FileId, u64, [u8; 32]), StoreError> {
        let id = self.create()?;
        let result = (|| {
            let mut out = OpenOptions::new().write(true).open(self.path(&id))?;
            let mut hash = Sha256::new();
            let mut size = 0;
            for index in 0.. {
                let mut chunk = Zeroizing::new(Vec::with_capacity(CHUNK_SIZE));
                source.take(CHUNK_SIZE as u64).read_to_end(&mut chunk)?;
                if chunk.is_empty() {
                    break;
                }
                size += chunk.len() as u64;
                if size > MAX_ATTACHMENT_SIZE {
                    return Err(StoreError::TooLarge);
                }
                hash.update(&*chunk);
                out.write_all(&keys.seal(Purpose::Files, &context(&id, index), &chunk))?;
            }
            out.sync_all()?;
            Ok((size, hash.finalize().into()))
        })();
        match result {
            Ok((size, sha256)) => Ok((id, size, sha256)),
            Err(err) => {
                let _ = self.shred(&id);
                Err(err)
            }
        }
    }

    pub(crate) fn write_chunk(
        &self,
        keys: &AtRestKeys,
        id: &FileId,
        index: u32,
        data: &[u8],
    ) -> Result<(), StoreError> {
        let mut file = OpenOptions::new().write(true).open(self.path(id))?;
        file.seek(SeekFrom::Start(u64::from(index) * STRIDE))?;
        file.write_all(&keys.seal(Purpose::Files, &context(id, index), data))?;
        file.sync_all()?;
        Ok(())
    }

    pub(crate) fn read_chunk(
        &self,
        keys: &AtRestKeys,
        id: &FileId,
        info: &MediaInfo,
        index: u32,
    ) -> Result<Zeroizing<Vec<u8>>, StoreError> {
        let len = chunk_len(info, index).ok_or(StoreError::NotFound)?;
        let mut file = File::open(self.path(id))?;
        file.seek(SeekFrom::Start(u64::from(index) * STRIDE))?;
        let mut sealed = vec![0; len + OVERHEAD];
        file.read_exact(&mut sealed)?;
        Ok(keys.open(Purpose::Files, &context(id, index), &sealed)?)
    }

    /// Whether the content matches the hash the sender announced.
    pub(crate) fn matches(
        &self,
        keys: &AtRestKeys,
        id: &FileId,
        info: &MediaInfo,
    ) -> Result<bool, StoreError> {
        let mut hash = Sha256::new();
        for index in 0..info.chunks() {
            hash.update(&*self.read_chunk(keys, id, info, index)?);
        }
        Ok(<[u8; 32]>::from(hash.finalize()) == info.sha256)
    }

    /// Size on disk; nothing if it does not exist.
    pub(crate) fn len(&self, id: &FileId) -> u64 {
        fs::metadata(self.path(id)).map_or(0, |data| data.len())
    }

    pub(crate) fn list(&self) -> io::Result<Vec<FileId>> {
        let mut ids = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            ids.extend(entry?.file_name().to_str().and_then(FileId::parse));
        }
        Ok(ids)
    }

    pub(crate) fn shred(&self, id: &FileId) -> io::Result<()> {
        shred(&self.path(id))
    }

    pub(crate) fn shred_all(&self) -> io::Result<()> {
        // Try every file even if one fails, then report the first failure.
        let results: Vec<_> = self.list()?.iter().map(|id| self.shred(id)).collect();
        results.into_iter().collect()
    }
}

/// Plaintext size of a chunk, or `None` if the file has no such chunk.
pub(crate) fn chunk_len(info: &MediaInfo, index: u32) -> Option<usize> {
    let start = u64::from(index) * CHUNK_SIZE as u64;
    let left = info.size.checked_sub(start).filter(|&left| left > 0)?;
    Some(left.min(CHUNK_SIZE as u64) as usize)
}

fn context(id: &FileId, index: u32) -> Vec<u8> {
    format!("files/{}/{index}", id.0).into_bytes()
}

/// Overwrite a file with random bytes and delete it. Missing files are fine.
///
/// SSDs and copy-on-write file systems may keep old copies of the overwritten
/// blocks; those still hold only encrypted data.
pub(crate) fn shred(path: &Path) -> io::Result<()> {
    let overwrite = || {
        let mut file = OpenOptions::new().write(true).open(path)?;
        let mut left = file.metadata()?.len();
        while left > 0 {
            let block = random::<4096>();
            let n = left.min(block.len() as u64);
            file.write_all(&block[..n as usize])?;
            left -= n;
        }
        file.sync_all()
    };
    let overwritten = overwrite();
    match fs::remove_file(path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
        Ok(()) => overwritten,
    }
}
