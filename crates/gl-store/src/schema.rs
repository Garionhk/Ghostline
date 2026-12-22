use rusqlite::Connection;

use crate::StoreError;

/// `MIGRATIONS[n]` upgrades a database from version `n` to `n + 1`. Never edit
/// a migration that has been released; append a new one.
const MIGRATIONS: &[&str] = &[
    "
CREATE TABLE keystore (
    id    INTEGER PRIMARY KEY CHECK (id = 1),
    blob  BLOB NOT NULL
);
CREATE TABLE settings (
    id    INTEGER PRIMARY KEY CHECK (id = 1),
    data  BLOB NOT NULL                     -- encrypted
);
CREATE TABLE contacts (
    id    INTEGER PRIMARY KEY AUTOINCREMENT,
    data  BLOB NOT NULL                     -- encrypted
);
CREATE TABLE sessions (
    contact  INTEGER PRIMARY KEY REFERENCES contacts(id) ON DELETE CASCADE,
    data     BLOB NOT NULL                  -- encrypted
);
CREATE TABLE groups (
    id    INTEGER PRIMARY KEY AUTOINCREMENT,
    data  BLOB NOT NULL                     -- encrypted
);
CREATE TABLE messages (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    msg_id      BLOB NOT NULL,              -- random id chosen by the author
    contact     INTEGER REFERENCES contacts(id) ON DELETE CASCADE,
    grp         INTEGER REFERENCES groups(id) ON DELETE CASCADE,
    outgoing    INTEGER NOT NULL,
    status      INTEGER NOT NULL,
    read        INTEGER NOT NULL,
    ts          INTEGER NOT NULL,           -- author's clock
    stored_at   INTEGER NOT NULL,           -- our clock
    expires_at  INTEGER,
    file        TEXT,                       -- random attachment file name
    have        BLOB,                       -- chunks received so far, one byte each
    body        BLOB NOT NULL               -- encrypted
);
CREATE UNIQUE INDEX messages_unique
    ON messages (msg_id, outgoing, ifnull(contact, 0), ifnull(grp, 0));
CREATE INDEX messages_by_contact ON messages (contact, ts, id) WHERE grp IS NULL;
CREATE INDEX messages_by_group ON messages (grp, ts, id) WHERE grp IS NOT NULL;
CREATE INDEX messages_by_expiry ON messages (expires_at) WHERE expires_at IS NOT NULL;
-- Who confirmed delivery of an outgoing message.
CREATE TABLE receipts (
    message  INTEGER NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    contact  INTEGER NOT NULL REFERENCES contacts(id) ON DELETE CASCADE,
    PRIMARY KEY (message, contact)
) WITHOUT ROWID;
-- Incoming messages that were deleted here, so a re-delivery stays deleted.
CREATE TABLE tombstones (
    msg_id      BLOB NOT NULL,
    contact     INTEGER NOT NULL REFERENCES contacts(id) ON DELETE CASCADE,
    grp         INTEGER NOT NULL,           -- 0 outside groups
    deleted_at  INTEGER NOT NULL,
    PRIMARY KEY (msg_id, contact, grp)
) WITHOUT ROWID;
CREATE TABLE outbox (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    contact     INTEGER NOT NULL REFERENCES contacts(id) ON DELETE CASCADE, -- next hop
    recipient   INTEGER NOT NULL REFERENCES contacts(id) ON DELETE CASCADE,
    message     INTEGER REFERENCES messages(id) ON DELETE CASCADE,
    ack         BLOB NOT NULL,              -- random id the next hop confirms
    urgent      INTEGER NOT NULL,           -- a confirmation: goes first
    attempts    INTEGER NOT NULL DEFAULT 0,
    next_retry  INTEGER NOT NULL,
    data        BLOB NOT NULL               -- encrypted
);
CREATE INDEX outbox_by_contact ON outbox (contact, id);
CREATE INDEX outbox_by_message ON outbox (message);
CREATE INDEX outbox_by_recipient ON outbox (recipient, ack);
-- Frames that arrived while locked; still encrypted by their sender.
CREATE TABLE pending (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    frame  BLOB NOT NULL
);
",
    "
-- Seconds until a message disappears, while its timer has not started because
-- the message is still on its way. Afterwards expires_at is set instead.
ALTER TABLE messages ADD COLUMN ttl INTEGER;
UPDATE messages SET ttl = max(expires_at - stored_at, 0), expires_at = NULL
WHERE expires_at IS NOT NULL
  AND (status = 4 OR id IN (SELECT message FROM outbox WHERE message IS NOT NULL));
",
    "
-- An incoming attachment the user has not agreed to: 1, or 2 if its sender was
-- told to wait.
ALTER TABLE messages ADD COLUMN held INTEGER NOT NULL DEFAULT 0;
",
];

pub(crate) fn migrate(conn: &mut Connection) -> Result<(), StoreError> {
    let version: u32 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
    let todo = MIGRATIONS
        .get(version as usize..)
        .ok_or(StoreError::NewerVersion)?;
    for (next, sql) in (version + 1..).zip(todo) {
        let tx = conn.transaction()?;
        tx.execute_batch(sql)?;
        tx.pragma_update(None, "user_version", next)?;
        tx.commit()?;
    }
    Ok(())
}
