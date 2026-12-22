//! What the interface gets to see, as JSON.

use gl_core::{
    Body, Contact, ContactId, ContactSource, CoreError, CryptoError, Engine, Event, Group,
    GroupKey, GroupStatus, Hold, MediaKind, Message, MessageKey, Status, StoreError, Thread,
    TorStatus,
};
use serde::Serialize;
use serde_json::{Value, json};

type Result<T> = std::result::Result<T, CoreError>;

/// An error the interface can translate by its code.
#[derive(Debug, Serialize)]
pub struct Error {
    code: &'static str,
    /// English explanation, shown if there is no translation for the code.
    text: String,
}

impl Error {
    pub fn new(code: &'static str, text: impl ToString) -> Self {
        Self {
            code,
            text: text.to_string(),
        }
    }
}

impl From<CoreError> for Error {
    fn from(err: CoreError) -> Self {
        let code = match &err {
            CoreError::Locked => "locked",
            CoreError::Crypto(CryptoError::WrongPassphrase) => "wrong_passphrase",
            CoreError::Crypto(
                CryptoError::BadCard | CryptoError::BadSignature | CryptoError::BadKey,
            ) => "bad_card",
            CoreError::Store(StoreError::DuplicateContact) => "duplicate_contact",
            CoreError::Store(StoreError::KeyInUse) => "key_in_use",
            CoreError::Store(StoreError::TooLarge) => "too_large",
            // These are fixed sentences; translations are looked up by them.
            CoreError::NotAllowed(sentence) => sentence,
            CoreError::Invalid("name") => "bad_name",
            CoreError::Invalid("text") => "bad_text",
            CoreError::Invalid("bridge") => "bad_bridge",
            CoreError::Invalid("proxy") => "bad_proxy",
            _ => "other",
        };
        Self::new(code, err)
    }
}

pub fn tor(status: &TorStatus) -> Value {
    match status {
        TorStatus::Off => json!({ "state": "off" }),
        TorStatus::Missing => json!({ "state": "missing" }),
        TorStatus::Starting(percent) => json!({ "state": "starting", "percent": percent }),
        TorStatus::Ready => json!({ "state": "ready" }),
        TorStatus::Failed(text) => json!({ "state": "failed", "text": text }),
    }
}

pub fn event(event: &Event) -> Value {
    match event {
        Event::Message(thread, key) => json!({ "type": "message", "thread": thread, "key": key }),
        Event::Receiving(key, received) => {
            json!({ "type": "receiving", "key": key, "received": received })
        }
        Event::MessageChanged(key) => json!({ "type": "changed", "key": key }),
        Event::MessagesDeleted => json!({ "type": "deleted" }),
        Event::Presence(..) => json!({ "type": "presence" }),
        Event::ContactChanged(_) => json!({ "type": "contact" }),
        Event::GroupChanged(_) => json!({ "type": "group" }),
        Event::Tor(status) => json!({ "type": "tor", "tor": tor(status) }),
        Event::Unlocked => json!({ "type": "unlocked" }),
        Event::Locked => json!({ "type": "locked" }),
        Event::Wiped => json!({ "type": "wiped" }),
    }
}

/// One row of the conversation list, with all the chat header needs.
#[derive(Debug, Serialize)]
pub struct Chat {
    thread: Thread,
    name: String,
    unread: u32,
    last: Option<Last>,
    contact: Option<ContactView>,
    group: Option<GroupView>,
}

#[derive(Debug, Serialize)]
struct Last {
    ts: u64,
    mine: bool,
    /// Text, or `None` for an attachment.
    text: Option<String>,
    kind: &'static str,
}

#[derive(Debug, Serialize)]
pub struct ContactView {
    id: ContactId,
    name: String,
    online: bool,
    verified: bool,
    /// Added by the user, not just known from a group.
    direct: bool,
    disappear: Option<u32>,
}

#[derive(Debug, Serialize)]
pub struct GroupView {
    id: GroupKey,
    name: String,
    status: &'static str,
    admin: bool,
    /// Whether the admin has confirmed us, so that we can write.
    member: bool,
    members: Vec<Member>,
    invited: Vec<Member>,
}

#[derive(Debug, Serialize)]
struct Member {
    /// `None` for ourselves.
    contact: Option<ContactId>,
    name: String,
    admin: bool,
    verified: bool,
}

pub fn contact(engine: &Engine, contact: &Contact) -> ContactView {
    ContactView {
        id: contact.id,
        name: contact.info.name.clone(),
        online: engine.is_online(contact.id),
        verified: contact.info.verified,
        direct: contact.info.source == ContactSource::Direct,
        disappear: contact.info.disappear_secs,
    }
}

pub fn group(engine: &Engine, key: GroupKey, group: &Group) -> Result<GroupView> {
    let body = group.roster.peek()?;
    let me = engine.my_key()?;
    let contacts = engine.contacts()?;
    let member = |key: &[u8; 32], name: Option<&str>| {
        let contact = contacts.iter().find(|c| c.keys.bundle().verify_key == *key);
        Member {
            contact: contact.map(|c| c.id),
            name: match (contact, name) {
                (Some(contact), _) => contact.info.name.clone(),
                (None, name) => name.unwrap_or("?").to_owned(),
            },
            admin: *key == body.admin,
            verified: contact.is_some_and(|c| c.info.verified),
        }
    };
    let mut members = Vec::new();
    let mut confirmed = false;
    for entry in &body.members {
        let key = entry.bundle.peek()?.verify_key;
        confirmed |= key == me;
        members.push(member(&key, Some(&entry.name)));
    }
    Ok(GroupView {
        id: key,
        name: body.name.clone(),
        status: match group.status {
            GroupStatus::Invited => "invited",
            GroupStatus::Active => "active",
            GroupStatus::Left => "left",
            GroupStatus::Removed => "removed",
        },
        admin: body.admin == me,
        member: confirmed,
        members,
        invited: group.invited.iter().map(|key| member(key, None)).collect(),
    })
}

fn kind(body: &Body) -> &'static str {
    match body {
        Body::Text(_) => "text",
        Body::Media(info) => match info.kind {
            MediaKind::Image => "image",
            MediaKind::Audio => "audio",
            MediaKind::File => "file",
        },
    }
}

pub fn chats(engine: &Engine) -> Result<Vec<Chat>> {
    let last = |thread| -> Result<_> {
        let message = engine.messages(thread, None, 1)?.pop();
        Ok(message.map(|m| Last {
            ts: m.ts,
            mine: m.author.is_none(),
            kind: kind(&m.body),
            text: match m.body {
                Body::Text(text) => Some(text.chars().take(100).collect()),
                Body::Media(_) => None,
            },
        }))
    };
    let mut chats = Vec::new();
    for (key, g) in engine.groups()? {
        let thread = Thread::Group(key);
        let group = group(engine, key, &g)?;
        chats.push(Chat {
            thread,
            name: group.name.clone(),
            unread: engine.unread(thread)?,
            last: last(thread)?,
            contact: None,
            group: Some(group),
        });
    }
    for c in engine.contacts()? {
        if c.info.source == ContactSource::Direct {
            let thread = Thread::Contact(c.id);
            chats.push(Chat {
                thread,
                name: c.info.name.clone(),
                unread: engine.unread(thread)?,
                last: last(thread)?,
                contact: Some(contact(engine, &c)),
                group: None,
            });
        }
    }
    Ok(chats)
}

#[derive(Debug, Serialize)]
pub struct MessageView {
    key: MessageKey,
    thread: Thread,
    /// `None` for our own messages.
    author: Option<String>,
    ts: u64,
    expires: Option<u64>,
    /// It will disappear, but its timer has not started yet.
    timer: bool,
    status: &'static str,
    delivered_to: u32,
    kind: &'static str,
    /// Text, or the name of the attachment.
    text: String,
    mime: Option<String>,
    size: Option<u64>,
    /// Bytes we have of an incomplete attachment.
    received: Option<u64>,
    /// It is not received until the user agrees.
    held: bool,
}

pub fn message(engine: &Engine, message: Message) -> Result<MessageView> {
    let author = message.author.map(|id| engine.contact(id)).transpose()?;
    let kind = kind(&message.body);
    let (text, info) = match message.body {
        Body::Text(text) => (text, None),
        Body::Media(info) => (info.filename.clone(), Some(info)),
    };
    Ok(MessageView {
        key: message.key,
        thread: message.thread,
        author: author.map(|c| c.info.name),
        ts: message.ts,
        expires: message.expires_at,
        timer: message.ttl.is_some(),
        status: match message.status {
            Status::Sending => "sending",
            Status::Sent => "sent",
            Status::Delivered => "delivered",
            Status::Failed => "failed",
            Status::Receiving => "receiving",
            Status::Received => "received",
        },
        delivered_to: message.delivered_to,
        received: message.received,
        held: message.hold != Hold::None,
        kind,
        text,
        mime: info.as_ref().map(|i| i.mime.clone()),
        size: info.map(|i| i.size),
    })
}
