use std::{
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
    time::Duration,
};

use gl_crypto::{AtRestKeys, Purpose, random};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Serialize, de::DeserializeOwned};
use zeroize::Zeroizing;

use crate::{
    ATTACHMENTS_DIR, Contact, ContactId, DB_FILE_NAME, FileId, StoreError,
    files::{FileStore, shred},
    schema,
};

/// Most bytes of frames kept while locked. Nothing can be authenticated then,
/// so this bounds what a stranger can make us store.
const MAX_PENDING_BYTES: i64 = 64 * 1024 * 1024;

pub(crate) struct Unlocked {
    pub(crate) keys: AtRestKeys,
    /// All contacts, decrypted. Kept in step with the database.
    pub(crate) contacts: BTreeMap<ContactId, Contact>,
}

/// The local database and attachment files of one data directory.
pub struct Store {
    pub(crate) conn: Connection,
    pub(crate) files: FileStore,
    pub(crate) unlocked: Option<Unlocked>,
    /// Files to destroy once the current transaction commits.
    pub(crate) doomed: Vec<FileId>,
    /// Whether the cached contacts differ from the last commit.
    pub(crate) contacts_changed: bool,
    /// Contacts we are connected to, as a JSON list for SQLite.
    pub(crate) nearby: String,
    depth: u32,
    dir: PathBuf,
}

/// A frame that arrived while locked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingFrame {
    id: i64,
    /// The encoded frame.
    pub bytes: Vec<u8>,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Store({})", self.dir.display())
    }
}

impl Store {
    /// Open or create the storage in `dir`. Only one `Store` can have a
    /// directory open at a time.
    pub fn open(dir: &Path) -> Result<Self, StoreError> {
        create_private_dir(dir)?;
        create_private_dir(&dir.join(ATTACHMENTS_DIR))?;
        let mut conn = Connection::open(dir.join(DB_FILE_NAME))?;
        conn.busy_timeout(Duration::from_millis(500))?;
        // EXCLUSIVE keeps a second instance out: two of them would reuse
        // ratchet keys. EXTRA makes every commit survive a power cut, which
        // the ratchet also depends on.
        conn.execute_batch(
            "PRAGMA locking_mode = EXCLUSIVE;
             PRAGMA journal_mode = TRUNCATE;
             PRAGMA synchronous = EXTRA;
             PRAGMA secure_delete = ON;
             PRAGMA temp_store = MEMORY;
             PRAGMA foreign_keys = ON;
             BEGIN EXCLUSIVE; COMMIT;",
        )?;
        schema::migrate(&mut conn)?;
        restrict(&dir.join(DB_FILE_NAME), 0o600);
        let store = Self {
            files: FileStore::new(dir.join(ATTACHMENTS_DIR)),
            conn,
            unlocked: None,
            doomed: Vec::new(),
            contacts_changed: false,
            nearby: "[]".to_owned(),
            depth: 0,
            dir: dir.to_owned(),
        };
        store.sweep_files()?;
        Ok(store)
    }

    /// Skip waiting for the disk. Only for tests: after a power cut, ratchet
    /// keys could be used twice.
    #[doc(hidden)]
    pub fn unsafe_fast_for_tests(&self) -> Result<(), StoreError> {
        self.sql("PRAGMA synchronous = OFF; PRAGMA journal_mode = MEMORY")
    }

    // ---- key store ----

    /// The encrypted key store, or `None` before an identity was created.
    pub fn load_keystore(&self) -> Result<Option<Vec<u8>>, StoreError> {
        let mut stmt = self.conn.prepare_cached("SELECT blob FROM keystore")?;
        Ok(stmt.query_row([], |r| r.get(0)).optional()?)
    }

    /// Replace the encrypted key store.
    pub fn save_keystore(&mut self, blob: &[u8]) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT INTO keystore VALUES (1, ?1) ON CONFLICT (id) DO UPDATE SET blob = ?1",
            [blob],
        )?;
        Ok(())
    }

    // ---- locking ----

    /// Give the store the keys it needs to read and write content.
    pub fn unlock(&mut self, keys: AtRestKeys) -> Result<(), StoreError> {
        let contacts = self.load_contacts(&keys)?;
        self.unlocked = Some(Unlocked { keys, contacts });
        Ok(())
    }

    /// Forget the keys and everything decrypted with them.
    pub fn lock(&mut self) {
        self.unlocked = None;
    }

    /// Whether content can be read.
    pub fn is_unlocked(&self) -> bool {
        self.unlocked.is_some()
    }

    pub(crate) fn state(&self) -> Result<&Unlocked, StoreError> {
        self.unlocked.as_ref().ok_or(StoreError::Locked)
    }

    // ---- transactions ----

    /// Run `f` so that either all of its changes are kept or none are.
    ///
    /// Use this to receive a message: decrypting it, storing it and saving the
    /// advanced session must not come apart if the app stops half-way. Calls
    /// may be nested.
    pub fn atomic<T, E: From<StoreError>>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<T, E>,
    ) -> Result<T, E> {
        let doomed = self.doomed.len();
        self.sql("SAVEPOINT ghostline")?;
        self.depth += 1;
        let result = f(self).and_then(|value| {
            self.sql("RELEASE ghostline")?;
            Ok(value)
        });
        self.depth -= 1;
        if result.is_err() {
            self.doomed.truncate(doomed);
            // If this fails SQLite has already rolled everything back itself.
            let _ = self.sql("ROLLBACK TO ghostline; RELEASE ghostline");
            if self.contacts_changed
                && let Some(state) = self.unlocked.take()
            {
                self.unlock(state.keys)?;
            }
        } else if self.depth == 0 {
            for file in std::mem::take(&mut self.doomed) {
                // A file that cannot be removed now is caught at the next start.
                let _ = self.files.shred(&file);
            }
        }
        if self.depth == 0 {
            self.contacts_changed = false;
        }
        result
    }

    fn sql(&self, sql: &str) -> Result<(), StoreError> {
        Ok(self.conn.execute_batch(sql)?)
    }

    // ---- frames received while locked ----

    /// Keep an encoded frame until the store is unlocked.
    pub fn push_pending(&mut self, frame: &[u8]) -> Result<(), StoreError> {
        let used: i64 =
            self.conn
                .query_row("SELECT total(length(frame)) FROM pending", [], |r| {
                    r.get::<_, f64>(0).map(|total| total as i64)
                })?;
        if used + frame.len() as i64 > MAX_PENDING_BYTES {
            return Err(StoreError::PendingFull);
        }
        self.conn
            .execute("INSERT INTO pending (frame) VALUES (?1)", [frame])?;
        Ok(())
    }

    /// The oldest waiting frame. Remove it once it has been processed.
    pub fn next_pending(&self) -> Result<Option<PendingFrame>, StoreError> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT id, frame FROM pending ORDER BY id LIMIT 1")?;
        let row = stmt.query_row([], |r| {
            Ok(PendingFrame {
                id: r.get(0)?,
                bytes: r.get(1)?,
            })
        });
        Ok(row.optional()?)
    }

    /// Drop a frame returned by [`Store::next_pending`].
    pub fn remove_pending(&mut self, frame: &PendingFrame) -> Result<(), StoreError> {
        self.conn
            .execute("DELETE FROM pending WHERE id = ?1", [frame.id])?;
        Ok(())
    }

    // ---- wiping ----

    /// Destroy everything this store holds, leaving it new and empty. Works
    /// while locked.
    ///
    /// The key store goes first, because without it the rest is unreadable
    /// even if the process is killed or a file cannot be removed. Later steps
    /// run even if earlier ones fail; the first error is returned.
    pub fn wipe(&mut self) -> Result<(), StoreError> {
        self.lock();
        let destroy_keys = self
            .conn
            .execute("UPDATE keystore SET blob = randomblob(length(blob))", [])
            .and_then(|_| self.conn.execute("DELETE FROM keystore", []))
            .map_err(StoreError::from)
            .map(drop);
        let placeholder = Connection::open_in_memory()?;
        let conn = std::mem::replace(&mut self.conn, placeholder);
        let close = conn.close().map_err(|(_, err)| err.into());
        let db = self.dir.join(DB_FILE_NAME);
        let journal = self.dir.join(format!("{DB_FILE_NAME}-journal"));
        let steps = [
            destroy_keys,
            close,
            shred(&db).map_err(Into::into),
            shred(&journal).map_err(Into::into),
            self.files.shred_all().map_err(Into::into),
        ];
        *self = Self::open(&self.dir.clone())?;
        steps.into_iter().collect()
    }

    // ---- helpers ----

    pub(crate) fn seal<T: Serialize>(
        &self,
        context: &str,
        value: &T,
    ) -> Result<Vec<u8>, StoreError> {
        let plain = Zeroizing::new(gl_proto::to_bytes(value)?);
        let keys = &self.state()?.keys;
        Ok(keys.seal(Purpose::Messages, context.as_bytes(), &plain))
    }

    pub(crate) fn unseal<T: DeserializeOwned>(
        &self,
        context: &str,
        sealed: &[u8],
    ) -> Result<T, StoreError> {
        unseal(&self.state()?.keys, context, sealed)
    }

    /// Insert a row whose encrypted `data` is bound to its own row id.
    pub(crate) fn insert_sealed<T: Serialize>(
        &mut self,
        table: &str,
        value: &T,
    ) -> Result<i64, StoreError> {
        self.atomic(|s| {
            s.conn
                .execute(&format!("INSERT INTO {table} (data) VALUES (x'')"), [])?;
            let id = s.conn.last_insert_rowid();
            s.update_sealed(table, id, value)?;
            Ok(id)
        })
    }

    pub(crate) fn update_sealed<T: Serialize>(
        &mut self,
        table: &str,
        id: i64,
        value: &T,
    ) -> Result<(), StoreError> {
        let data = self.seal(&format!("{table}/{id}"), value)?;
        let sql = format!("UPDATE {table} SET data = ?1 WHERE id = ?2");
        match self.conn.execute(&sql, params![data, id])? {
            0 => Err(StoreError::NotFound),
            _ => Ok(()),
        }
    }

    /// Remove attachments no message refers to, left behind by a crash.
    fn sweep_files(&self) -> Result<(), StoreError> {
        let mut stmt = self
            .conn
            .prepare("SELECT 1 FROM messages WHERE file = ?1 LIMIT 1")?;
        for file in self.files.list()? {
            if !stmt.exists([file.as_str()])? {
                let _ = self.files.shred(&file);
            }
        }
        Ok(())
    }
}

pub(crate) fn unseal<T: DeserializeOwned>(
    keys: &AtRestKeys,
    context: &str,
    sealed: &[u8],
) -> Result<T, StoreError> {
    let plain = keys.open(Purpose::Messages, context.as_bytes(), sealed)?;
    Ok(gl_proto::from_bytes(&plain)?)
}

/// Times come from peers as `u64`; SQLite stores `i64`.
pub(crate) fn sql_time(secs: u64) -> i64 {
    i64::try_from(secs).unwrap_or(i64::MAX)
}

pub(crate) fn from_sql_time(secs: i64) -> u64 {
    u64::try_from(secs).unwrap_or(0)
}

pub(crate) fn random_name() -> String {
    random::<16>().iter().map(|b| format!("{b:02x}")).collect()
}

fn create_private_dir(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    restrict(dir, 0o700);
    Ok(())
}

/// Keep other users out where the file system can. The formats usual on USB
/// sticks have no owners, so failing is normal; the content is encrypted anyway.
#[cfg_attr(not(unix), allow(unused_variables))]
fn restrict(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
    }
}
