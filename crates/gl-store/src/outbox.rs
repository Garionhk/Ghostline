//! Messages waiting to be delivered.

use gl_proto::MsgId;
use rusqlite::params;
use serde::{Deserialize, Serialize};

use crate::{ContactId, FileId, MessageKey, Store, StoreError, messages::damaged, store::sql_time};

/// Local number of a queue entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OutboxId(i64);

/// What to deliver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum OutboxItem {
    /// An encoded envelope, to be encrypted when it is sent.
    Envelope(#[serde(with = "serde_bytes")] Vec<u8>),
    /// A finished frame, forwarded unchanged for a group.
    Frame(#[serde(with = "serde_bytes")] Vec<u8>),
    /// One chunk of an attachment, read from its file when it is sent.
    Chunk {
        /// Message announcing the attachment.
        parent: MsgId,
        /// The attachment file.
        file: FileId,
        /// Zero-based position.
        index: u32,
    },
}

/// A queue entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxEntry {
    /// Local number.
    pub id: OutboxId,
    /// Message whose delivery this entry tracks, if any.
    pub message: Option<MessageKey>,
    /// Delivery attempts so far.
    pub attempts: u32,
    /// What to deliver.
    pub item: OutboxItem,
}

impl Store {
    /// Queue something for a contact, due immediately. An entry tied to a
    /// message disappears with it.
    pub fn enqueue(
        &mut self,
        contact: ContactId,
        message: Option<MessageKey>,
        item: &OutboxItem,
        now: u64,
    ) -> Result<OutboxId, StoreError> {
        self.atomic(|s| {
            s.conn.execute(
                "INSERT INTO outbox (contact, message, next_retry, data) VALUES (?1, ?2, ?3, x'')",
                params![contact.0, message.map(|m| m.0), sql_time(now)],
            )?;
            let id = s.conn.last_insert_rowid();
            s.update_sealed("outbox", id, item)?;
            Ok(OutboxId(id))
        })
    }

    /// Contacts with something due.
    pub fn due_contacts(&self, now: u64) -> Result<Vec<ContactId>, StoreError> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT DISTINCT contact FROM outbox WHERE next_retry <= ?1 ORDER BY contact",
        )?;
        let rows = stmt.query_map([sql_time(now)], |r| r.get(0).map(ContactId))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Up to `limit` due entries for a contact, in the order they were queued.
    pub fn due(
        &self,
        contact: ContactId,
        now: u64,
        limit: u32,
    ) -> Result<Vec<OutboxEntry>, StoreError> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT id, message, attempts, data FROM outbox
             WHERE contact = ?1 AND next_retry <= ?2 ORDER BY id LIMIT ?3",
        )?;
        let mut rows = stmt.query(params![contact.0, sql_time(now), limit])?;
        let mut entries = Vec::new();
        while let Some(row) = rows.next()? {
            let id: i64 = row.get(0)?;
            let sealed = row.get_ref(3)?.as_blob().map_err(damaged)?;
            entries.push(OutboxEntry {
                id: OutboxId(id),
                message: row.get::<_, Option<i64>>(1)?.map(MessageKey),
                attempts: row.get(2)?,
                item: self.unseal(&format!("outbox/{id}"), sealed)?,
            });
        }
        Ok(entries)
    }

    /// Count an attempt and wait until `next_retry` before the next one.
    pub fn defer(&mut self, id: OutboxId, next_retry: u64) -> Result<(), StoreError> {
        self.conn.execute(
            "UPDATE outbox SET attempts = attempts + 1, next_retry = ?2 WHERE id = ?1",
            params![id.0, sql_time(next_retry)],
        )?;
        Ok(())
    }

    /// Make waiting entries due now, for one contact or for everyone.
    pub fn retry_now(&mut self, contact: Option<ContactId>) -> Result<(), StoreError> {
        self.conn.execute(
            "UPDATE outbox SET attempts = 0, next_retry = 0 WHERE ?1 IS NULL OR contact = ?1",
            [contact.map(|c| c.0)],
        )?;
        Ok(())
    }

    /// Remove a delivered entry.
    pub fn dequeue(&mut self, id: OutboxId) -> Result<(), StoreError> {
        self.conn
            .execute("DELETE FROM outbox WHERE id = ?1", [id.0])?;
        Ok(())
    }
}
