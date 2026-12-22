//! Messages waiting to be delivered.

use gl_proto::MsgId;
use rusqlite::{Params, params};
use serde::{Deserialize, Serialize};

use crate::{
    ContactId, GroupKey, MessageKey, Store, StoreError, messages::damaged, store::sql_time,
};

/// Entries waiting longer than this were not merely sent a moment ago; they
/// were put aside on purpose.
const ASIDE_SECS: u64 = 600;

/// Local number of a queue entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OutboxId(i64);

/// What to deliver. It is encrypted for the network when it is sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum OutboxItem {
    /// An encoded envelope.
    Envelope(#[serde(with = "serde_bytes")] Vec<u8>),
    /// One chunk of the attachment of the tracked message.
    Chunk {
        /// Zero-based position.
        index: u32,
    },
}

/// Something to queue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewOutboxEntry {
    /// Who to hand it to: the recipient, or a group's admin who passes it on.
    pub contact: ContactId,
    /// Who it is for in the end.
    pub recipient: ContactId,
    /// Message it belongs to. The entry disappears with the message.
    pub message: Option<MessageKey>,
    /// Id that `contact` will confirm.
    pub ack: MsgId,
    /// This is itself a confirmation. It does not count as in flight and must
    /// not wait behind entries that wait for one, or both sides could wait for
    /// each other forever.
    pub urgent: bool,
    /// What to deliver.
    pub item: OutboxItem,
}

/// A queue entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxEntry {
    /// Local number.
    pub id: OutboxId,
    /// Delivery attempts so far.
    pub attempts: u32,
    /// What was queued.
    pub new: NewOutboxEntry,
}

impl Store {
    /// Queue something, due immediately.
    pub fn enqueue(&mut self, new: &NewOutboxEntry, now: u64) -> Result<OutboxId, StoreError> {
        self.atomic(|s| {
            s.conn.execute(
                "INSERT INTO outbox (contact, recipient, message, ack, urgent, next_retry, data)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, x'')",
                params![
                    new.contact.0,
                    new.recipient.0,
                    new.message.map(|m| m.0),
                    new.ack,
                    new.urgent,
                    sql_time(now)
                ],
            )?;
            let id = s.conn.last_insert_rowid();
            s.update_sealed("outbox", id, &new.item)?;
            Ok(OutboxId(id))
        })
    }

    /// Say which contacts we are connected to. What would pass through a
    /// group's admin then goes straight to its recipient if possible.
    pub fn set_nearby(&mut self, contacts: &[ContactId]) {
        let ids: Vec<_> = contacts.iter().map(|id| id.0.to_string()).collect();
        self.nearby = format!("[{}]", ids.join(","));
    }

    /// Up to `limit` due entries to hand to a contact, in the order they were
    /// queued: either the urgent ones or the others.
    ///
    /// An entry for the admin to pass on is first tried directly. If that is
    /// not confirmed, perhaps because the recipient does not know yet that we
    /// are in the group, it takes the way through the admin.
    pub fn due(
        &self,
        contact: ContactId,
        urgent: bool,
        now: u64,
        limit: u32,
    ) -> Result<Vec<OutboxEntry>, StoreError> {
        self.query_outbox(
            "((contact = ?1 AND NOT (recipient <> ?1 AND attempts = 0
                 AND recipient IN (SELECT value FROM json_each(?5))))
              OR (recipient = ?1 AND contact <> ?1 AND (attempts = 0
                 OR contact NOT IN (SELECT value FROM json_each(?5)))))
             AND urgent = ?2 AND next_retry <= ?3 ORDER BY id LIMIT ?4",
            params![contact.0, urgent, sql_time(now), limit, self.nearby],
        )
    }

    /// Entries that `contact` confirms with `ack`.
    pub fn awaiting(
        &self,
        contact: ContactId,
        ack: &MsgId,
    ) -> Result<Vec<OutboxEntry>, StoreError> {
        self.query_outbox("contact = ?1 AND ack = ?2", params![contact.0, ack])
    }

    fn query_outbox(
        &self,
        filter: &str,
        params: impl Params,
    ) -> Result<Vec<OutboxEntry>, StoreError> {
        let sql = format!(
            "SELECT id, contact, recipient, message, ack, attempts, data, urgent
             FROM outbox WHERE {filter}"
        );
        let mut stmt = self.conn.prepare_cached(&sql)?;
        let mut rows = stmt.query(params)?;
        let mut entries = Vec::new();
        while let Some(row) = rows.next()? {
            let id: i64 = row.get(0)?;
            let sealed = row.get_ref(6)?.as_blob().map_err(damaged)?;
            entries.push(OutboxEntry {
                id: OutboxId(id),
                attempts: row.get(5)?,
                new: NewOutboxEntry {
                    contact: ContactId(row.get(1)?),
                    recipient: ContactId(row.get(2)?),
                    message: row.get::<_, Option<i64>>(3)?.map(MessageKey),
                    ack: row.get(4)?,
                    urgent: row.get(7)?,
                    item: self.unseal(&format!("outbox/{id}"), sealed)?,
                },
            });
        }
        Ok(entries)
    }

    /// Entries sent to a contact that they have not confirmed yet. Direct
    /// attempts that failed once do not count, so they block nothing.
    pub fn in_flight(&self, contact: ContactId, now: u64) -> Result<u32, StoreError> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT count(*) FROM outbox
             WHERE ((contact = ?1 AND NOT (recipient <> ?1 AND attempts = 1
                     AND recipient IN (SELECT value FROM json_each(?4))))
                 OR (recipient = ?1 AND contact <> ?1 AND attempts = 1))
               AND NOT urgent AND attempts > 0 AND next_retry > ?2 AND next_retry <= ?3",
        )?;
        let until = sql_time(now + ASIDE_SECS);
        let window = params![contact.0, sql_time(now), until, self.nearby];
        Ok(stmt.query_row(window, |r| r.get(0))?)
    }

    /// Bytes queued for a contact, not counting attachments of our own.
    pub fn queued_bytes(&self, contact: ContactId) -> Result<u64, StoreError> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT ifnull(sum(length(data)), 0) FROM outbox WHERE contact = ?1")?;
        let bytes: i64 = stmt.query_row([contact.0], |r| r.get(0))?;
        Ok(bytes.unsigned_abs())
    }

    /// Count an attempt and wait until `next_retry` before the next one.
    pub fn defer(&mut self, id: OutboxId, next_retry: u64) -> Result<(), StoreError> {
        self.conn.execute(
            "UPDATE outbox SET attempts = attempts + 1, next_retry = ?2 WHERE id = ?1",
            params![id.0, sql_time(next_retry)],
        )?;
        Ok(())
    }

    /// Do not send an entry before `until`. It no longer counts as in flight.
    pub fn put_aside(&mut self, id: OutboxId, until: u64) -> Result<(), StoreError> {
        self.conn.execute(
            "UPDATE outbox SET attempts = 0, next_retry = ?2 WHERE id = ?1",
            params![id.0, sql_time(until)],
        )?;
        Ok(())
    }

    /// Send what `recipient` has not confirmed again now, whichever way it
    /// goes, except entries put aside until after `limit`.
    pub fn retry_for(&mut self, recipient: ContactId, limit: u64) -> Result<(), StoreError> {
        self.conn.execute(
            "UPDATE outbox SET attempts = 0, next_retry = 0
             WHERE recipient = ?1 AND next_retry <= ?2",
            params![recipient.0, sql_time(limit)],
        )?;
        Ok(())
    }

    /// Try entries for connected contacts directly that are with an admin we
    /// are not connected to, except those put aside until after `limit`.
    pub fn retry_nearby(&mut self, limit: u64) -> Result<(), StoreError> {
        self.conn.execute(
            "UPDATE outbox SET attempts = 0, next_retry = 0
             WHERE contact <> recipient AND next_retry <= ?2
               AND recipient IN (SELECT value FROM json_each(?1))
               AND contact NOT IN (SELECT value FROM json_each(?1))",
            params![self.nearby, sql_time(limit)],
        )?;
        Ok(())
    }

    /// Send a contact's unconfirmed entries again now, except those put aside
    /// for longer than ten minutes.
    pub fn retry_now(&mut self, contact: ContactId, now: u64) -> Result<(), StoreError> {
        self.conn.execute(
            "UPDATE outbox SET attempts = 0, next_retry = 0
             WHERE contact = ?1 AND next_retry <= ?2",
            params![contact.0, sql_time(now + ASIDE_SECS)],
        )?;
        Ok(())
    }

    /// Remove a delivered entry.
    pub fn dequeue(&mut self, id: OutboxId) -> Result<(), StoreError> {
        self.conn
            .execute("DELETE FROM outbox WHERE id = ?1", [id.0])?;
        Ok(())
    }

    /// Remove what is queued for a member of a group.
    pub fn dequeue_group(&mut self, group: GroupKey, member: ContactId) -> Result<(), StoreError> {
        self.conn.execute(
            "DELETE FROM outbox WHERE recipient = ?1
             AND message IN (SELECT id FROM messages WHERE grp = ?2)",
            [member.0, group.0],
        )?;
        Ok(())
    }

    /// Remove an entry its final recipient confirmed.
    pub fn dequeue_received(
        &mut self,
        recipient: ContactId,
        ack: &MsgId,
    ) -> Result<(), StoreError> {
        self.conn.execute(
            "DELETE FROM outbox WHERE recipient = ?1 AND ack = ?2",
            params![recipient.0, ack],
        )?;
        Ok(())
    }
}
