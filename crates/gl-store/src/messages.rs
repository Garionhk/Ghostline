//! Messages, receipts and attachments.

use std::io::Read;

use gl_proto::{CHUNK_SIZE, MediaInfo, MsgId};
use rusqlite::{OptionalExtension, Params, Row, params};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    ContactId, FileId, GroupKey, Store, StoreError,
    files::chunk_len,
    store::{from_sql_time, sql_time},
};

/// How long a deleted message is remembered to ignore re-deliveries.
const TOMBSTONE_SECS: i64 = 30 * 24 * 3600;

/// Local number of a message.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub struct MessageKey(pub(crate) i64);

/// A conversation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Thread {
    /// One to one.
    Contact(ContactId),
    /// A group.
    Group(GroupKey),
}

/// Delivery state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Ours, not sent yet.
    Sending = 0,
    /// Ours, handed to the network.
    Sent = 1,
    /// Ours, confirmed by the recipient.
    Delivered = 2,
    /// Ours, could not be sent so far.
    Failed = 3,
    /// Theirs, attachment incomplete.
    Receiving = 4,
    /// Theirs, complete.
    Received = 5,
}

impl Status {
    fn from_sql(value: i64) -> Result<Self, StoreError> {
        use Status::{Delivered, Failed, Received, Receiving, Sending, Sent};
        [Sending, Sent, Delivered, Failed, Receiving, Received]
            .into_iter()
            .find(|s| *s as i64 == value)
            .ok_or(StoreError::Damaged("message status"))
    }
}

/// What a message shows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Body {
    /// Text.
    Text(String),
    /// An attachment, stored separately.
    Media(MediaInfo),
}

/// A message to store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewMessage {
    /// Id chosen by the author.
    pub msg_id: MsgId,
    /// Conversation it belongs to.
    pub thread: Thread,
    /// Who wrote it; `None` for our own.
    pub author: Option<ContactId>,
    /// Author's clock, Unix seconds.
    pub ts: u64,
    /// Our clock, Unix seconds.
    pub now: u64,
    /// Seconds until it disappears, counted from when it has arrived.
    pub ttl: Option<u32>,
    /// Content.
    pub body: Body,
}

/// A stored message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// Local number.
    pub key: MessageKey,
    /// Id chosen by the author.
    pub msg_id: MsgId,
    /// Conversation it belongs to.
    pub thread: Thread,
    /// Who wrote it; `None` for our own.
    pub author: Option<ContactId>,
    /// Delivery state.
    pub status: Status,
    /// Whether the user has seen it.
    pub read: bool,
    /// Author's clock, Unix seconds.
    pub ts: u64,
    /// When it disappears, Unix seconds.
    pub expires_at: Option<u64>,
    /// Seconds it will stay once it has arrived, if it is still on its way.
    pub ttl: Option<u32>,
    /// How many recipients confirmed it (ours only).
    pub delivered_to: u32,
    /// Whether an incoming attachment waits for the user to accept it.
    pub hold: Hold,
    /// Attachment file.
    pub file: Option<FileId>,
    /// Bytes of the attachment we have, if it is still incomplete.
    pub received: Option<u64>,
    /// Content.
    pub body: Body,
}

/// Whether an incoming attachment waits for the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hold {
    /// No.
    None = 0,
    /// Yes. What arrives of it is thrown away.
    Waiting = 1,
    /// Yes, and its sender knows.
    Told = 2,
}

/// What we know about an incoming message id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Known {
    /// Never seen.
    New,
    /// Stored, in this state.
    Stored(Status),
    /// Received and deleted since.
    Deleted,
}

/// Result of storing an attachment chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChunkOutcome {
    /// We are not waiting for this chunk.
    Unexpected,
    /// Stored; more are needed. Contains the number of bytes we have.
    Pending(MessageKey, u64),
    /// All chunks arrived and the content is correct.
    Complete(MessageKey),
    /// All chunks arrived but the content does not match the announced hash.
    /// Everything has to be sent again.
    Mismatch(MessageKey),
}

const COLUMNS: &str =
    "id, msg_id, contact, grp, outgoing, status, read, ts, expires_at, file, body,
    (SELECT count(*) FROM receipts WHERE message = messages.id), ttl, have, held";

/// Messages still on their way: ours that someone has not confirmed yet, and
/// attachments we have only partly. They are never deleted on their own.
const ON_THE_WAY: &str =
    "(status = 4 OR EXISTS (SELECT 1 FROM outbox WHERE message = messages.id))";
const _: () = assert!(Status::Receiving as i64 == 4);

impl Store {
    /// Store a text message, or announce an incoming attachment. Returns `None`
    /// if we already have it or deleted it.
    pub fn add_message(&mut self, new: &NewMessage) -> Result<Option<MessageKey>, StoreError> {
        let incoming_media = match &new.body {
            Body::Media(info) if new.author.is_some() => Some(info),
            Body::Media(_) => return Err(StoreError::Damaged("own attachment without a file")),
            Body::Text(_) => None,
        };
        self.atomic(|s| {
            if s.is_known(new)? {
                return Ok(None);
            }
            let Some(info) = incoming_media else {
                return s.insert(new, None).map(Some);
            };
            let file = s.files.create()?;
            let key = s.insert(new, Some(&file))?;
            let complete = info.chunks() == 0 && s.files.matches(&s.state()?.keys, &file, info)?;
            if !complete {
                s.conn.execute(
                    "UPDATE messages SET status = ?2, have = zeroblob(?3), ttl = ?4,
                                         expires_at = NULL
                     WHERE id = ?1",
                    params![key.0, Status::Receiving as i64, info.chunks(), new.ttl],
                )?;
            }
            Ok(Some(key))
        })
    }

    /// Store our own attachment, encrypting a copy of `source`. The size and
    /// hash in `new.body` are ignored and filled in from the content.
    pub fn add_attachment(
        &mut self,
        mut new: NewMessage,
        source: &mut dyn Read,
    ) -> Result<(MessageKey, MediaInfo), StoreError> {
        let (Body::Media(info), None) = (&mut new.body, new.author) else {
            return Err(StoreError::Damaged("not an attachment of ours"));
        };
        let (file, size, sha256) = self.files.import(&self.state()?.keys, source)?;
        info.size = size;
        info.sha256 = sha256;
        let info = info.clone();
        match self.insert(&new, Some(&file)) {
            Ok(key) => Ok((key, info)),
            Err(err) => {
                let _ = self.files.shred(&file);
                Err(err)
            }
        }
    }

    fn is_known(&self, new: &NewMessage) -> Result<bool, StoreError> {
        columns(new)?;
        if let Some(author) = new.author {
            return Ok(self.known(new.thread, author, &new.msg_id)? != Known::New);
        }
        let (filter, id) = thread_filter(new.thread);
        let sql = format!("SELECT 1 FROM messages WHERE {filter} AND outgoing AND msg_id = ?2");
        Ok(self
            .conn
            .prepare_cached(&sql)?
            .exists(params![id, new.msg_id])?)
    }

    /// Whether we received a message before.
    pub fn known(
        &self,
        thread: Thread,
        author: ContactId,
        msg_id: &MsgId,
    ) -> Result<Known, StoreError> {
        let (filter, id) = thread_filter(thread);
        let sql = format!(
            "SELECT status FROM messages
             WHERE {filter} AND contact = ?2 AND NOT outgoing AND msg_id = ?3"
        );
        let status: Option<i64> = self
            .conn
            .prepare_cached(&sql)?
            .query_row(params![id, author.0, msg_id], |r| r.get(0))
            .optional()?;
        if let Some(status) = status {
            return Ok(Known::Stored(Status::from_sql(status)?));
        }
        let grp = match thread {
            Thread::Contact(_) => 0,
            Thread::Group(key) => key.0,
        };
        let deleted = self
            .conn
            .prepare_cached(
                "SELECT 1 FROM tombstones WHERE msg_id = ?1 AND contact = ?2 AND grp = ?3",
            )?
            .exists(params![msg_id, author.0, grp])?;
        Ok(if deleted { Known::Deleted } else { Known::New })
    }

    fn insert(
        &mut self,
        new: &NewMessage,
        file: Option<&FileId>,
    ) -> Result<MessageKey, StoreError> {
        let (contact, grp) = columns(new)?;
        let outgoing = new.author.is_none();
        let status = if outgoing {
            Status::Sending
        } else {
            Status::Received
        };
        let context = body_context(contact, grp, outgoing, &new.msg_id);
        let body = self.seal(&context, &new.body)?;
        // The timer of our own messages starts when they are delivered.
        let waiting = new.ttl.filter(|_| outgoing);
        let expires_at = new
            .ttl
            .filter(|_| !outgoing)
            .map(|ttl| sql_time(new.now.saturating_add(u64::from(ttl))));
        self.conn.execute(
            "INSERT INTO messages (msg_id, contact, grp, outgoing, status, read, ts, stored_at,
                                   expires_at, file, body, ttl)
             VALUES (?1, ?2, ?3, ?4, ?5, ?4, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                new.msg_id,
                contact,
                grp,
                outgoing,
                status as i64,
                sql_time(new.ts),
                sql_time(new.now),
                expires_at,
                file.map(FileId::as_str),
                body,
                waiting
            ],
        )?;
        Ok(MessageKey(self.conn.last_insert_rowid()))
    }

    /// One message.
    pub fn message(&self, key: MessageKey) -> Result<Message, StoreError> {
        let sql = format!("SELECT {COLUMNS} FROM messages WHERE id = ?1");
        self.query_messages(&sql, [key.0])?
            .pop()
            .ok_or(StoreError::NotFound)
    }

    /// The latest `limit` messages of a conversation, oldest first. Pass the
    /// first message of one page as `before` to get the previous page.
    pub fn messages(
        &self,
        thread: Thread,
        before: Option<&Message>,
        limit: u32,
    ) -> Result<Vec<Message>, StoreError> {
        let (filter, id) = thread_filter(thread);
        let (ts, key) = before.map_or((i64::MAX, i64::MAX), |m| (sql_time(m.ts), m.key.0));
        let sql = format!(
            "SELECT {COLUMNS} FROM messages WHERE {filter} AND (ts, id) < (?2, ?3)
             ORDER BY ts DESC, id DESC LIMIT ?4"
        );
        let mut messages = self.query_messages(&sql, params![id, ts, key, limit])?;
        messages.reverse();
        Ok(messages)
    }

    fn query_messages(&self, sql: &str, params: impl Params) -> Result<Vec<Message>, StoreError> {
        let mut stmt = self.conn.prepare_cached(sql)?;
        let mut rows = stmt.query(params)?;
        let mut messages = Vec::new();
        while let Some(row) = rows.next()? {
            messages.push(self.read_message(row)?);
        }
        Ok(messages)
    }

    fn read_message(&self, row: &Row<'_>) -> Result<Message, StoreError> {
        let msg_id: MsgId = row.get(1)?;
        let (contact, grp): (Option<i64>, Option<i64>) = (row.get(2)?, row.get(3)?);
        let outgoing: bool = row.get(4)?;
        let file: Option<String> = row.get(9)?;
        let context = body_context(contact, grp, outgoing, &msg_id);
        let thread = match (contact, grp) {
            (_, Some(grp)) => Thread::Group(GroupKey(grp)),
            (Some(contact), None) => Thread::Contact(ContactId(contact)),
            (None, None) => return Err(StoreError::Damaged("message without conversation")),
        };
        let status = Status::from_sql(row.get(5)?)?;
        let body = self.unseal(&context, row.get_ref(10)?.as_blob().map_err(damaged)?)?;
        let have: Option<Vec<u8>> = row.get(13)?;
        let received = match (&body, status) {
            (Body::Media(info), Status::Receiving) => {
                Some(received_bytes(info, &have.unwrap_or_default()))
            }
            _ => None,
        };
        Ok(Message {
            key: MessageKey(row.get(0)?),
            msg_id,
            thread,
            author: contact.filter(|_| !outgoing).map(ContactId),
            status,
            received,
            read: row.get(6)?,
            ts: from_sql_time(row.get(7)?),
            expires_at: row.get::<_, Option<i64>>(8)?.map(from_sql_time),
            file: file
                .map(|f| FileId::parse(&f).ok_or(StoreError::Damaged("file name")))
                .transpose()?,
            body,
            hold: match row.get(14)? {
                0i64 => Hold::None,
                1 => Hold::Waiting,
                _ => Hold::Told,
            },
            delivered_to: row.get(11)?,
            ttl: row.get(12)?,
        })
    }

    /// Start the timer of a message that has arrived, unless it is running.
    fn start_timer(&mut self, key: MessageKey, now: u64) -> Result<(), StoreError> {
        self.conn.execute(
            "UPDATE messages SET expires_at = ?2 + ttl, ttl = NULL
             WHERE id = ?1 AND ttl IS NOT NULL",
            params![key.0, sql_time(now)],
        )?;
        Ok(())
    }

    /// Change the delivery state of one of our messages. A confirmed message
    /// stays confirmed.
    pub fn set_status(&mut self, key: MessageKey, status: Status) -> Result<(), StoreError> {
        self.conn.execute(
            "UPDATE messages SET status = ?2 WHERE id = ?1 AND outgoing AND status <> ?3",
            params![key.0, status as i64, Status::Delivered as i64],
        )?;
        Ok(())
    }

    /// Note that one of our messages was handed to the network. Returns
    /// whether that is new.
    pub fn mark_sent(&mut self, key: MessageKey) -> Result<bool, StoreError> {
        let changed = self.conn.execute(
            "UPDATE messages SET status = ?2 WHERE id = ?1 AND status = ?3",
            [key.0, Status::Sent as i64, Status::Sending as i64],
        )?;
        Ok(changed > 0)
    }

    /// Note that `from` confirmed one of our messages in `thread` and stop
    /// sending it to them. Its timer starts at `now`. Returns `None` if there is no such message. The
    /// caller must have checked that `from` belongs to the group.
    pub fn add_receipt(
        &mut self,
        thread: Thread,
        from: ContactId,
        msg_id: &MsgId,
        now: u64,
    ) -> Result<Option<MessageKey>, StoreError> {
        let Some(MessageKey(key)) = self.own_message(thread, from, msg_id)? else {
            return Ok(None);
        };
        self.atomic(|s| {
            s.conn.execute(
                "INSERT OR IGNORE INTO receipts VALUES (?1, ?2)",
                [key, from.0],
            )?;
            s.conn.execute(
                "DELETE FROM outbox WHERE message = ?1 AND recipient = ?2",
                [key, from.0],
            )?;
            if matches!(thread, Thread::Contact(_)) {
                s.set_status(MessageKey(key), Status::Delivered)?;
                s.start_timer(MessageKey(key), now)?;
            }
            Ok(Some(MessageKey(key)))
        })
    }

    /// One of our messages in `thread`, as named by its recipient `from`.
    fn own_message(
        &self,
        thread: Thread,
        from: ContactId,
        msg_id: &MsgId,
    ) -> Result<Option<MessageKey>, StoreError> {
        if matches!(thread, Thread::Contact(id) if id != from) {
            return Ok(None);
        }
        let (filter, id) = thread_filter(thread);
        let sql = format!("SELECT id FROM messages WHERE {filter} AND outgoing AND msg_id = ?2");
        let key = self
            .conn
            .query_row(&sql, params![id, msg_id], |r| r.get(0))
            .optional()?;
        Ok(key.map(MessageKey))
    }

    /// `from` wants our attachment only later: do not send it before `until`,
    /// or send it now.
    pub fn delay_attachment(
        &mut self,
        thread: Thread,
        from: ContactId,
        msg_id: &MsgId,
        until: Option<u64>,
    ) -> Result<(), StoreError> {
        if let Some(key) = self.own_message(thread, from, msg_id)? {
            self.conn.execute(
                "UPDATE outbox SET attempts = 0, next_retry = ?3
                 WHERE message = ?1 AND recipient = ?2",
                params![key.0, from.0, sql_time(until.unwrap_or(0))],
            )?;
        }
        Ok(())
    }

    /// `from` does not want our attachment: stop sending it to them.
    pub fn attachment_declined(
        &mut self,
        thread: Thread,
        from: ContactId,
        msg_id: &MsgId,
        now: u64,
    ) -> Result<Option<MessageKey>, StoreError> {
        let Some(key) = self.own_message(thread, from, msg_id)? else {
            return Ok(None);
        };
        self.atomic(|s| {
            s.unqueue(key, from)?;
            if matches!(thread, Thread::Contact(_)) {
                s.set_status(key, Status::Failed)?;
                s.start_timer(key, now)?;
            }
            Ok(Some(key))
        })
    }

    /// Remove what is queued for `recipient` about a message.
    pub fn unqueue(&mut self, key: MessageKey, recipient: ContactId) -> Result<(), StoreError> {
        self.conn.execute(
            "DELETE FROM outbox WHERE message = ?1 AND recipient = ?2",
            [key.0, recipient.0],
        )?;
        Ok(())
    }

    /// Change whether an incoming attachment waits for the user.
    pub fn set_hold(&mut self, key: MessageKey, hold: Hold) -> Result<(), StoreError> {
        self.conn.execute(
            "UPDATE messages SET held = ?2 WHERE id = ?1 AND NOT outgoing",
            [key.0, hold as i64],
        )?;
        Ok(())
    }

    /// An attachment from `from` that is not complete.
    pub fn incoming(
        &self,
        thread: Thread,
        from: ContactId,
        msg_id: &MsgId,
    ) -> Result<Option<Message>, StoreError> {
        let (filter, id) = thread_filter(thread);
        let sql = format!(
            "SELECT {COLUMNS} FROM messages
             WHERE {filter} AND contact = ?2 AND NOT outgoing AND msg_id = ?3 AND status = 4"
        );
        let mut found = self.query_messages(&sql, params![id, from.0, msg_id])?;
        Ok(found.pop())
    }

    /// Space used by the attachments a contact has sent us, or will use once
    /// those that were accepted are complete.
    pub fn space_used_by(&self, contact: ContactId) -> Result<u64, StoreError> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT file, ifnull(length(have), 0) FROM messages
             WHERE contact = ?1 AND NOT outgoing AND file IS NOT NULL AND held = 0",
        )?;
        let rows = stmt.query_map([contact.0], |r| Ok((r.get(0)?, r.get(1)?)))?;
        let mut sum = 0u64;
        for row in rows {
            let (file, chunks): (String, i64) = row?;
            let expected = chunks.unsigned_abs() * CHUNK_SIZE as u64;
            let actual = FileId::parse(&file).map_or(0, |file| self.files.len(&file));
            sum = sum.saturating_add(actual.max(expected));
        }
        Ok(sum)
    }

    /// Number of messages the user has not seen.
    pub fn unread(&self, thread: Thread) -> Result<u32, StoreError> {
        let (filter, id) = thread_filter(thread);
        let sql = format!(
            "SELECT count(*) FROM messages
             WHERE {filter} AND NOT read AND (status <> {} OR held <> 0)",
            Status::Receiving as i64
        );
        let mut stmt = self.conn.prepare_cached(&sql)?;
        Ok(stmt.query_row([id], |r| r.get(0))?)
    }

    /// Mark a whole conversation as seen.
    pub fn mark_read(&mut self, thread: Thread) -> Result<(), StoreError> {
        let (filter, id) = thread_filter(thread);
        let sql = format!(
            "UPDATE messages SET read = 1
             WHERE {filter} AND NOT read AND (status <> {} OR held <> 0)",
            Status::Receiving as i64
        );
        self.conn.execute(&sql, [id])?;
        Ok(())
    }

    // ---- attachments ----

    /// Store a chunk of an attachment announced by `from`. Works in any order
    /// and continues after a restart. When it is complete, its timer starts at
    /// `now`.
    pub fn add_chunk(
        &mut self,
        thread: Thread,
        from: ContactId,
        parent: &MsgId,
        index: u32,
        data: &[u8],
        now: u64,
    ) -> Result<ChunkOutcome, StoreError> {
        let (filter, id) = thread_filter(thread);
        let sql = format!(
            "SELECT id, have FROM messages
             WHERE {filter} AND contact = ?2 AND NOT outgoing AND msg_id = ?3 AND status = ?4
               AND held = 0"
        );
        let wanted = params![id, from.0, parent, Status::Receiving as i64];
        let waiting: Option<(i64, Vec<u8>)> = self
            .conn
            .query_row(&sql, wanted, |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
        let Some((key, mut have)) = waiting else {
            return Ok(ChunkOutcome::Unexpected);
        };
        let message = self.message(MessageKey(key))?;
        let (Some(file), Body::Media(info)) = (&message.file, &message.body) else {
            return Err(StoreError::Damaged("attachment without a file"));
        };
        let Some(slot) = have.get_mut(index as usize) else {
            return Ok(ChunkOutcome::Unexpected);
        };
        if chunk_len(info, index) != Some(data.len()) {
            return Ok(ChunkOutcome::Unexpected);
        }
        let keys = &self.state()?.keys;
        if *slot == 0 {
            self.files.write_chunk(keys, file, index, data)?;
            *slot = 1;
        }
        let (status, outcome) = if have.contains(&0) {
            {
                let received = received_bytes(info, &have);
                (
                    Status::Receiving,
                    ChunkOutcome::Pending(message.key, received),
                )
            }
        } else if self.files.matches(keys, file, info)? {
            (Status::Received, ChunkOutcome::Complete(message.key))
        } else {
            have.fill(0);
            (Status::Receiving, ChunkOutcome::Mismatch(message.key))
        };
        self.conn.execute(
            "UPDATE messages SET status = ?2, have = ?3 WHERE id = ?1",
            params![key, status as i64, have],
        )?;
        if status == Status::Received {
            self.start_timer(message.key, now)?;
        }
        Ok(outcome)
    }

    /// Decrypt one chunk of a stored attachment.
    pub fn read_chunk(
        &self,
        message: &Message,
        index: u32,
    ) -> Result<Zeroizing<Vec<u8>>, StoreError> {
        let (Some(file), Body::Media(info)) = (&message.file, &message.body) else {
            return Err(StoreError::NotFound);
        };
        self.files
            .read_chunk(&self.state()?.keys, file, info, index)
    }

    /// Decrypt a whole, completely received attachment into memory.
    pub fn read_attachment(&self, message: &Message) -> Result<Zeroizing<Vec<u8>>, StoreError> {
        let Body::Media(info) = &message.body else {
            return Err(StoreError::NotFound);
        };
        if message.status == Status::Receiving {
            return Err(StoreError::NotFound);
        }
        let mut all = Zeroizing::new(Vec::with_capacity(info.size as usize));
        for index in 0..info.chunks() {
            all.extend_from_slice(&self.read_chunk(message, index)?);
        }
        Ok(all)
    }

    // ---- deletion ----

    /// Delete messages with their attachments and queue entries. Works while
    /// locked.
    pub fn delete_messages(&mut self, keys: &[MessageKey]) -> Result<(), StoreError> {
        self.atomic(|s| {
            for key in keys {
                s.conn.execute(
                    "INSERT OR REPLACE INTO tombstones
                     SELECT msg_id, contact, ifnull(grp, 0), unixepoch() FROM messages
                     WHERE id = ?1 AND NOT outgoing",
                    [key.0],
                )?;
                let sql = "DELETE FROM messages WHERE id = ?1 RETURNING file";
                let file: Option<Option<String>> =
                    s.conn.query_row(sql, [key.0], |r| r.get(0)).optional()?;
                let file = file.flatten().as_deref().and_then(FileId::parse);
                s.doomed.extend(file);
            }
            Ok(())
        })
    }

    /// Delete every message of a conversation.
    pub fn delete_thread(&mut self, thread: Thread) -> Result<(), StoreError> {
        let (filter, id) = thread_filter(thread);
        let keys = self.message_keys(filter, [id])?;
        self.delete_messages(&keys)
    }

    /// Delete messages whose timer ran out and, if `keep_secs` is set, all
    /// messages stored longer ago than that. Messages still on their way are
    /// kept. Returns how many were deleted. Works while locked.
    pub fn purge(&mut self, now: u64, keep_secs: Option<u64>) -> Result<usize, StoreError> {
        let cutoff = keep_secs.map(|keep| sql_time(now.saturating_sub(keep)));
        let keys = self.message_keys(
            &format!("(expires_at <= ?1 OR stored_at < ?2) AND NOT {ON_THE_WAY}"),
            params![sql_time(now), cutoff],
        )?;
        self.atomic(|s| {
            s.delete_messages(&keys)?;
            s.conn.execute(
                "DELETE FROM tombstones WHERE deleted_at < unixepoch() - ?1",
                [TOMBSTONE_SECS],
            )?;
            Ok(keys.len())
        })
    }

    pub(crate) fn message_keys(
        &self,
        filter: &str,
        params: impl Params,
    ) -> Result<Vec<MessageKey>, StoreError> {
        let sql = format!("SELECT id FROM messages WHERE {filter}");
        let mut stmt = self.conn.prepare_cached(&sql)?;
        let rows = stmt.query_map(params, |r| r.get(0).map(MessageKey))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
}

/// Size of the chunks we have, given as one byte per chunk.
fn received_bytes(info: &MediaInfo, have: &[u8]) -> u64 {
    let present = (0..).zip(have).filter(|(_, have)| **have != 0);
    present
        .filter_map(|(index, _)| chunk_len(info, index))
        .map(|len| len as u64)
        .sum()
}

pub(crate) fn damaged(_: rusqlite::types::FromSqlError) -> StoreError {
    StoreError::Damaged("column type")
}

/// Names a message body for encryption, so it cannot be moved to another row.
fn body_context(contact: Option<i64>, grp: Option<i64>, outgoing: bool, id: &MsgId) -> String {
    let id: String = id.iter().map(|b| format!("{b:02x}")).collect();
    let (contact, grp) = (contact.unwrap_or(0), grp.unwrap_or(0));
    format!("messages/{contact}/{grp}/{outgoing}/{id}")
}

/// The `contact` and `grp` columns of a new message.
fn columns(new: &NewMessage) -> Result<(Option<i64>, Option<i64>), StoreError> {
    match (new.thread, new.author) {
        (Thread::Contact(id), Some(author)) if id != author => {
            Err(StoreError::Damaged("author is not in this conversation"))
        }
        (Thread::Contact(id), _) => Ok((Some(id.0), None)),
        (Thread::Group(key), author) => Ok((author.map(|a| a.0), Some(key.0))),
    }
}

/// SQL selecting a conversation, with its parameter `?1`.
fn thread_filter(thread: Thread) -> (&'static str, i64) {
    match thread {
        Thread::Contact(id) => ("grp IS NULL AND contact = ?1", id.0),
        Thread::Group(key) => ("grp = ?1", key.0),
    }
}
