//! Changes made inside one storage transaction: queueing messages and
//! processing received ones.

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    io::Read,
};

use gl_crypto::{Card, CryptoError, Fingerprint, Identity, PeerKeys, random};
use gl_proto::{CardBody, Content, Envelope, Frame, KeyBundle, MediaInfo, MsgId, Packet, Signed};
use gl_store::{
    Body, ChunkOutcome, ContactId, Hold, Known, Message, MessageKey, NewMessage, NewOutboxEntry,
    OutboxItem, PendingFrame, Status, Store, StoreError, Thread,
};
use sha2::{Digest, Sha256};
use tracing::debug;

use crate::{CoreError, Event, engine::is_direct, groups::Room};

/// Seconds between complete repetitions because someone sent new keys.
const REPEAT_EVERY_SECS: u64 = 30;
/// Seconds between unasked key announcements to the same person.
const ANNOUNCE_EVERY_SECS: u64 = 60;
/// Once the admin has a relayed message, wait this long for the recipient's
/// own confirmation before trying again.
pub(crate) const RELAYED_RETRY_SECS: u64 = 6 * 3600;
/// Most bytes an admin holds for a member who is away.
pub(crate) const MAX_FORWARD_BYTES: u64 = 256 * 1024 * 1024;
/// Larger attachments are received only once the user agrees.
const ASK_ABOVE: u64 = 10 * 1024 * 1024;
/// So are all others once a contact's attachments take up this much.
pub(crate) const ASK_BEYOND: u64 = 500 * 1024 * 1024;
/// An attachment on hold is offered again after this long.
const HOLD_SECS: u64 = 7 * 24 * 3600;

pub(crate) struct Work<'a> {
    pub(crate) store: &'a mut Store,
    pub(crate) me: &'a Identity,
    pub(crate) now: u64,
    pub(crate) events: &'a mut Vec<Event>,
    pub(crate) announced: &'a mut HashMap<ContactId, u64>,
    /// When we last sent everything again because of new keys.
    pub(crate) repeated: &'a mut HashMap<ContactId, u64>,
    /// Contacts something was queued for.
    pub(crate) wanted: &'a mut BTreeSet<ContactId>,
    pub(crate) network_changed: &'a mut bool,
    /// Contacts whose Ghostline can wait with an attachment.
    pub(crate) patient: &'a HashSet<Fingerprint>,
    /// Normally [`ASK_BEYOND`].
    pub(crate) ask_beyond: u64,
    /// Normally [`MAX_FORWARD_BYTES`].
    pub(crate) forward_limit: u64,
}

impl Work<'_> {
    // ---- sending ----

    pub(crate) fn envelope(&self, content: Content) -> Envelope {
        Envelope {
            id: random(),
            ts: self.now,
            ttl: None,
            group: None,
            content,
        }
    }

    /// Queue an envelope. Group traffic takes the group's route.
    pub(crate) fn post(
        &mut self,
        to: ContactId,
        room: Option<&Room>,
        message: Option<MessageKey>,
        envelope: &Envelope,
    ) -> Result<(), CoreError> {
        let item = OutboxItem::Envelope(envelope.encode()?);
        let contact = self.next_hop(to, room)?;
        // The admin's own confirmation must not look like the recipient's.
        let shown = matches!(envelope.content, Content::Text(_) | Content::Media(_));
        let ack = if contact == to || !shown {
            envelope.id
        } else {
            random()
        };
        self.queue(contact, to, message, ack, item)
    }

    fn queue(
        &mut self,
        contact: ContactId,
        recipient: ContactId,
        message: Option<MessageKey>,
        ack: MsgId,
        item: OutboxItem,
    ) -> Result<(), CoreError> {
        let new = NewOutboxEntry {
            contact,
            recipient,
            message,
            ack,
            urgent: is_receipt(&item),
            item,
        };
        self.store.enqueue(&new, self.now)?;
        self.wanted.insert(contact);
        if is_direct(self.store.contact(recipient)?) {
            self.wanted.insert(recipient);
        }
        Ok(())
    }

    /// Members who are not contacts reach each other only through the admin.
    /// Contacts who are connected are tried directly first.
    fn next_hop(&self, to: ContactId, room: Option<&Room>) -> Result<ContactId, CoreError> {
        let Some(room) = room.filter(|room| !room.is_admin(self.me)) else {
            return Ok(to);
        };
        let admin = self.store.contact_by_key(&room.body.admin)?;
        Ok(admin.ok_or(StoreError::NotFound)?.id)
    }

    fn confirm(&mut self, to: ContactId, room: Option<&Room>, id: MsgId) -> Result<(), CoreError> {
        let mut envelope = self.envelope(Content::Receipt(id));
        envelope.group = room.map(|room| room.body.group);
        self.post(to, room, None, &envelope)
    }

    /// Recipients of a message of ours, and the group it goes through.
    fn audience(&self, thread: Thread) -> Result<(Vec<ContactId>, Option<Room>), CoreError> {
        match thread {
            Thread::Contact(id) => Ok((vec![id], None)),
            Thread::Group(key) => {
                let room = self.active_room(key)?;
                if !room.has(&self.me.keys().bundle().verify_key) {
                    return Err(CoreError::NotAllowed(
                        "the admin has not confirmed your membership yet",
                    ));
                }
                Ok((self.other_members(&room.body)?, Some(room)))
            }
        }
    }

    pub(crate) fn send_text(
        &mut self,
        new: &NewMessage,
        text: &str,
    ) -> Result<MessageKey, CoreError> {
        let (audience, room) = self.audience(new.thread)?;
        let key = self.store.add_message(new)?.ok_or(StoreError::NotFound)?;
        self.announce(
            new,
            key,
            &audience,
            room.as_ref(),
            Content::Text(text.into()),
        )?;
        Ok(key)
    }

    pub(crate) fn send_file(
        &mut self,
        new: NewMessage,
        source: &mut dyn Read,
    ) -> Result<MessageKey, CoreError> {
        let (audience, room) = self.audience(new.thread)?;
        let (key, info) = self.store.add_attachment(new.clone(), source)?;
        let chunks = info.chunks();
        self.announce(&new, key, &audience, room.as_ref(), Content::Media(info))?;
        for to in audience {
            let hop = self.next_hop(to, room.as_ref())?;
            for index in 0..chunks {
                self.queue(hop, to, Some(key), random(), OutboxItem::Chunk { index })?;
            }
        }
        Ok(key)
    }

    fn announce(
        &mut self,
        new: &NewMessage,
        key: MessageKey,
        audience: &[ContactId],
        room: Option<&Room>,
        content: Content,
    ) -> Result<(), CoreError> {
        let envelope = Envelope {
            id: new.msg_id,
            ts: new.ts,
            ttl: new.ttl,
            group: room.map(|room| room.body.group),
            content,
        };
        for to in audience {
            self.post(*to, room, Some(key), &envelope)?;
        }
        self.events.push(Event::Message(new.thread, key));
        Ok(())
    }

    /// Send our current keys, which also gives the peer a working session.
    pub(crate) fn send_keys(
        &mut self,
        to: ContactId,
        room: Option<&Room>,
    ) -> Result<(), CoreError> {
        let mut envelope = self.envelope(Content::KeyUpdate(self.me.bundle()?));
        envelope.group = room.map(|room| room.body.group);
        self.post(to, room, None, &envelope)
    }

    // ---- receiving ----

    /// Process a packet from a connected contact. What they get wrong is
    /// ignored; an error means we could not store something.
    pub(crate) fn receive(&mut self, from: ContactId, packet: &[u8]) -> Result<(), CoreError> {
        match Packet::decode(packet) {
            Ok(Packet::Frame(frame)) => self.open(from, &frame, None),
            Ok(Packet::Card(card)) => self.card_update(from, &card),
            Ok(Packet::Features(_)) => Ok(()), // the engine keeps them
            Err(err) => {
                debug!("ignored a packet: {err}");
                Ok(())
            }
        }
    }

    /// Process a packet that waited while we were locked.
    pub(crate) fn receive_pending(&mut self, pending: &PendingFrame) -> Result<(), CoreError> {
        self.store.remove_pending(pending)?;
        let author = match Packet::decode(&pending.bytes) {
            Ok(Packet::Frame(frame)) => frame.from,
            Ok(Packet::Card(card)) => match Card::verify(&card) {
                Ok(card) => card.keys.bundle().verify_key,
                Err(_) => return Ok(()),
            },
            Ok(Packet::Features(_)) | Err(_) => return Ok(()),
        };
        let contact = self.store.contact_by_key(&author)?;
        match contact.filter(|c| is_direct(c)).map(|c| c.id) {
            Some(id) => self.receive(id, &pending.bytes),
            None => Ok(()),
        }
    }

    /// Decrypt a frame and act on it. `via` is set if the group's admin passed
    /// it on.
    fn open(
        &mut self,
        author: ContactId,
        frame: &Frame,
        via: Option<&Room>,
    ) -> Result<(), CoreError> {
        let me = self.me;
        let plain = self.store.with_sessions(author, |sessions, peer| {
            sessions.decrypt(me, peer, frame).map_err(CoreError::from)
        });
        let plain = match plain {
            Ok(plain) => plain,
            Err(CoreError::Crypto(err)) => {
                debug!("could not decrypt a message: {err}");
                if matches!(
                    err,
                    CryptoError::UnknownSession
                        | CryptoError::UnknownPrekey(_)
                        | CryptoError::TooManySkipped
                ) {
                    self.repair(author, via, &err)?;
                }
                return Ok(());
            }
            Err(err) => return Err(err),
        };
        match Envelope::decode(&plain) {
            Ok(envelope) => self.handle(author, envelope, via),
            Err(err) => {
                debug!("ignored a message: {err}");
                Ok(())
            }
        }
    }

    /// The author used keys we no longer have. Give them ours; they will send
    /// what we did not confirm again.
    fn repair(
        &mut self,
        author: ContactId,
        via: Option<&Room>,
        problem: &CryptoError,
    ) -> Result<(), CoreError> {
        let last = self.announced.get(&author).copied().unwrap_or(0);
        if self.now >= last.saturating_add(ANNOUNCE_EVERY_SECS) {
            self.announced.insert(author, self.now);
            if matches!(problem, CryptoError::TooManySkipped) {
                // The old session cannot catch up any more.
                let me = self.me;
                self.store.with_sessions(author, |sessions, peer| {
                    sessions.restart(me, peer).map_err(CoreError::from)
                })?;
            }
            self.send_keys(author, via)?;
        }
        Ok(())
    }

    fn handle(
        &mut self,
        author: ContactId,
        envelope: Envelope,
        via: Option<&Room>,
    ) -> Result<(), CoreError> {
        if via.is_some_and(|room| envelope.group != Some(room.body.group)) {
            return Ok(());
        }
        // Group messages count only between current members.
        let room = match envelope.group {
            Some(group) => match self.room_with(&group, author)? {
                Some(room) => Some(room),
                None => return Ok(()),
            },
            None => None,
        };
        let id = envelope.id;
        let room = room.as_ref();
        match envelope.content {
            Content::Text(_) | Content::Media(_) | Content::Chunk { .. } => {
                return self.message(author, envelope, room);
            }
            Content::Receipt(id) => return self.receipt(author, room, via.is_some(), id),
            Content::KeyUpdate(bundle) => {
                self.key_update(author, bundle)?;
                self.store.with_sessions(author, |sessions, _| {
                    sessions.follow();
                    Ok::<_, CoreError>(())
                })?;
                // They could not read something, so what is on its way to them
                // through an admin may be unreadable as well.
                let last = self.repeated.get(&author).copied().unwrap_or(0);
                if self.now >= last.saturating_add(REPEAT_EVERY_SECS) {
                    self.repeated.insert(author, self.now);
                    let limit = self.now + RELAYED_RETRY_SECS;
                    self.store.retry_for(author, limit)?;
                }
            }
            Content::MediaHold(id) => {
                let until = Some(self.now + HOLD_SECS);
                let thread = thread_of(author, room);
                self.store.delay_attachment(thread, author, &id, until)?;
            }
            Content::MediaSend(id) => {
                let thread = thread_of(author, room);
                self.store.delay_attachment(thread, author, &id, None)?;
            }
            Content::MediaDecline(id) => {
                let thread = thread_of(author, room);
                let key = self
                    .store
                    .attachment_declined(thread, author, &id, self.now)?;
                self.events.extend(key.map(Event::MessageChanged));
            }
            // Everything else is between the admin and one member directly.
            _ if room.is_some() => return Ok(()),
            Content::GroupInvite(roster) => self.on_invite(author, roster)?,
            Content::GroupRoster(roster) => self.on_roster(author, roster)?,
            Content::GroupAccept(group) => self.on_accept(author, &group)?,
            Content::GroupDecline(group) => self.on_decline(author, &group)?,
            Content::GroupLeave(group) => self.on_leave(author, &group)?,
            Content::GroupRelay { group, to, frame } => {
                self.relay(author, id, &group, &to, frame)?;
            }
            Content::GroupForward { group, frame } => self.on_forward(author, &group, &frame)?,
        }
        self.confirm(author, room, id)
    }

    fn message(
        &mut self,
        author: ContactId,
        envelope: Envelope,
        room: Option<&Room>,
    ) -> Result<(), CoreError> {
        let thread = thread_of(author, room);
        let id = envelope.id;
        let new = |body| NewMessage {
            msg_id: id,
            thread,
            author: Some(author),
            // A clock that runs ahead must not pin a message to the end.
            ts: envelope.ts.min(self.now),
            now: self.now,
            ttl: envelope.ttl,
            body,
        };
        match envelope.content {
            Content::Text(text) => {
                if let Some(key) = self.store.add_message(&new(Body::Text(text)))? {
                    self.events.push(Event::Message(thread, key));
                }
                self.confirm(author, room, id)
            }
            Content::Media(info) => {
                let ask = self.should_ask(author, &info)?;
                let added = self.store.add_message(&new(Body::Media(info)))?;
                let known = self.store.known(thread, author, &id)?;
                // An attachment is confirmed once it is complete.
                if known == Known::Stored(Status::Receiving) {
                    if let Some(key) = added.filter(|_| ask) {
                        self.store.set_hold(key, Hold::Waiting)?;
                        self.events.push(Event::Message(thread, key));
                    }
                    let message = self.store.incoming(thread, author, &id)?;
                    if let Some(message) = message.filter(|m| m.hold != Hold::None) {
                        self.ask_to_wait(author, room, &message)?;
                    } else if let Some(key) = added {
                        self.events.push(Event::Receiving(key, 0));
                    }
                    return Ok(());
                }
                if let Some(key) = added {
                    self.events.push(Event::Message(thread, key));
                }
                self.confirm(author, room, id)
            }
            Content::Chunk {
                parent,
                index,
                data,
            } => {
                let outcome = self
                    .store
                    .add_chunk(thread, author, &parent, index, &data, self.now)?;
                match outcome {
                    ChunkOutcome::Pending(key, received) => {
                        self.events.push(Event::Receiving(key, received));
                        self.confirm(author, room, id)
                    }
                    ChunkOutcome::Complete(key) => {
                        self.events.push(Event::Message(thread, key));
                        self.confirm(author, room, parent)
                    }
                    ChunkOutcome::Mismatch(key) => {
                        // The sender's own copy is wrong; asking again is
                        // pointless.
                        self.store.delete_messages(&[key])?;
                        self.confirm(author, room, parent)
                    }
                    ChunkOutcome::Unexpected => match self.store.known(thread, author, &parent)? {
                        // The announcement will come first next time.
                        Known::New | Known::Stored(Status::Receiving) => Ok(()),
                        Known::Stored(_) | Known::Deleted => self.confirm(author, room, parent),
                    },
                }
            }
            _ => Ok(()),
        }
    }

    /// Whether an attachment has to wait until the user agrees. Otherwise a
    /// contact could fill our disk.
    fn should_ask(&self, author: ContactId, info: &MediaInfo) -> Result<bool, CoreError> {
        let used = self.store.space_used_by(author)?;
        Ok(info.size > ASK_ABOVE && self.is_patient(author)?
            || used.saturating_add(info.size) > self.ask_beyond)
    }

    /// Whether a contact understands [`Content::MediaHold`]. Everyone else
    /// would keep sending, and nothing they write would get through meanwhile.
    fn is_patient(&self, contact: ContactId) -> Result<bool, CoreError> {
        let peer = self.store.contact(contact)?.keys.fingerprint();
        Ok(self.patient.contains(&peer))
    }

    fn ask_to_wait(
        &mut self,
        author: ContactId,
        room: Option<&Room>,
        message: &Message,
    ) -> Result<(), CoreError> {
        if self.is_patient(author)? {
            self.store.unqueue(message.key, author)?;
            self.store.set_hold(message.key, Hold::Told)?;
            self.media_reply(author, room, message, Content::MediaHold(message.msg_id))?;
        }
        Ok(())
    }

    fn media_reply(
        &mut self,
        author: ContactId,
        room: Option<&Room>,
        message: &Message,
        content: Content,
    ) -> Result<(), CoreError> {
        let mut envelope = self.envelope(content);
        envelope.group = room.map(|room| room.body.group);
        let about = matches!(envelope.content, Content::MediaHold(_)).then_some(message.key);
        self.post(author, room, about, &envelope)
    }

    /// The user agreed to receive an attachment.
    pub(crate) fn accept_file(&mut self, key: MessageKey) -> Result<(), CoreError> {
        let message = self.store.message(key)?;
        let (Some(author), true) = (message.author, message.hold != Hold::None) else {
            return Ok(());
        };
        self.store.set_hold(key, Hold::None)?;
        // A late request to wait must not undo this.
        self.store.unqueue(key, author)?;
        if message.hold == Hold::Told {
            let room = self.room_of(message.thread)?;
            let reply = Content::MediaSend(message.msg_id);
            self.media_reply(author, room.as_ref(), &message, reply)?;
        }
        self.events.push(Event::MessageChanged(key));
        Ok(())
    }

    /// Delete messages. Senders of attachments that wait are told not to.
    pub(crate) fn delete_messages(&mut self, keys: &[MessageKey]) -> Result<(), CoreError> {
        for key in keys {
            let Ok(message) = self.store.message(*key) else {
                continue;
            };
            if let (Some(author), true) = (message.author, message.hold != Hold::None) {
                // We may have left the group since.
                let Ok(room) = self.room_of(message.thread) else {
                    continue;
                };
                let id = message.msg_id;
                let reply = match message.hold {
                    Hold::Told => Content::MediaDecline(id),
                    _ => Content::Receipt(id),
                };
                self.media_reply(author, room.as_ref(), &message, reply)?;
            }
        }
        self.store.delete_messages(keys)?;
        self.events.push(Event::MessagesDeleted);
        Ok(())
    }

    fn room_of(&self, thread: Thread) -> Result<Option<Room>, CoreError> {
        match thread {
            Thread::Contact(_) => Ok(None),
            Thread::Group(key) => Ok(Some(self.active_room(key)?)),
        }
    }

    fn receipt(
        &mut self,
        from: ContactId,
        room: Option<&Room>,
        relayed: bool,
        id: MsgId,
    ) -> Result<(), CoreError> {
        // Either way it is theirs; ids for the admin are different ones.
        self.store.dequeue_received(from, &id)?;
        if !relayed {
            for entry in self.store.awaiting(from, &id)? {
                if entry.new.recipient == from || is_receipt(&entry.new.item) {
                    self.store.dequeue(entry.id)?;
                } else {
                    // The admin has it. Keep our copy until the recipient does.
                    self.store
                        .put_aside(entry.id, self.now + RELAYED_RETRY_SECS)?;
                }
            }
        }
        let thread = thread_of(from, room);
        if let Some(key) = self.store.add_receipt(thread, from, &id, self.now)? {
            self.events.push(Event::MessageChanged(key));
        }
        Ok(())
    }

    /// A contact showed us their current card.
    fn card_update(&mut self, from: ContactId, card: &Signed<CardBody>) -> Result<(), CoreError> {
        let Ok(card) = Card::verify(card) else {
            return Ok(());
        };
        let contact = self.store.contact(from)?;
        if !contact.keys.same_identity(&card.keys) {
            return Ok(());
        }
        // The name stays as it is: the user may have changed it, and a contact
        // must not be able to pose as someone else later.
        let taken = self
            .store
            .contacts()?
            .any(|c| c.id != from && c.info.onion.is_some() && c.info.onion == card.onion);
        if taken {
            debug!("ignored an address that belongs to another contact");
        } else if contact.info.onion != card.onion {
            let mut info = contact.info.clone();
            info.onion = card.onion;
            self.store.update_contact(from, info)?;
            *self.network_changed = true;
        }
        self.update_keys(from, &card.keys, card.bundle)
    }

    fn key_update(
        &mut self,
        author: ContactId,
        bundle: Signed<KeyBundle>,
    ) -> Result<(), CoreError> {
        let Ok(keys) = PeerKeys::verify(&bundle) else {
            return Ok(());
        };
        self.update_keys(author, &keys, bundle)
    }

    /// Store newer keys of the same person.
    pub(crate) fn update_keys(
        &mut self,
        id: ContactId,
        keys: &PeerKeys,
        bundle: Signed<KeyBundle>,
    ) -> Result<(), CoreError> {
        let contact = self.store.contact(id)?;
        let newer = keys.bundle().prekey_id > contact.keys.bundle().prekey_id;
        if newer && contact.keys.same_identity(keys) {
            let mut info = contact.info.clone();
            info.bundle = bundle;
            self.store.update_contact(id, info)?;
            // What we sent with the old keys may have been unreadable.
            self.store.retry_now(id, self.now)?;
            self.refresh_rosters(keys)?;
        }
        Ok(())
    }

    // ---- passing on group traffic ----

    /// As admin: queue a member's frame for another member. If we have no room
    /// it is dropped. It is confirmed all the same: the author keeps it until
    /// the recipient has it, and would otherwise wait for us with everything.
    fn relay(
        &mut self,
        from: ContactId,
        id: MsgId,
        group: &[u8; 16],
        to: &[u8; 32],
        frame: Vec<u8>,
    ) -> Result<(), CoreError> {
        let room = self.room_with(group, from)?;
        let Some(room) = room.filter(|room| room.is_admin(self.me) && room.has(to)) else {
            return Ok(());
        };
        let to = match self.store.contact_by_key(to)? {
            Some(contact) if contact.id != from => contact.id,
            _ => return Ok(()),
        };
        // The author sends it again now and then. Keep only the latest copy,
        // which is the one the recipient can read if a session was lost.
        let author = self.store.contact(from)?.keys.fingerprint();
        let id = forward_id(&author, &id);
        let old = self.store.awaiting(to, &id)?;
        if old.is_empty() && self.store.queued_bytes(to)? > self.forward_limit {
            return Ok(());
        }
        for entry in old {
            self.store.dequeue(entry.id)?;
        }
        let mut forward = self.envelope(Content::GroupForward {
            group: room.body.group,
            frame,
        });
        forward.id = id;
        self.post(to, None, None, &forward)
    }

    /// As member: open a frame the admin passed on.
    fn on_forward(
        &mut self,
        admin: ContactId,
        group: &[u8; 16],
        frame: &[u8],
    ) -> Result<(), CoreError> {
        let Some(room) = self.room_with(group, admin)? else {
            return Ok(());
        };
        let admin_key = self.store.contact(admin)?.keys.bundle().verify_key;
        let Ok(frame) = Frame::decode(frame) else {
            return Ok(());
        };
        if room.body.admin != admin_key || !room.has(&frame.from) || frame.from == admin_key {
            return Ok(());
        }
        let Some(author) = self.store.contact_by_key(&frame.from)?.map(|c| c.id) else {
            return Ok(());
        };
        self.open(author, &frame, Some(&room))
    }
}

fn thread_of(author: ContactId, room: Option<&Room>) -> Thread {
    room.map_or(Thread::Contact(author), |room| Thread::Group(room.key))
}

/// The same for every copy of a relayed frame. Hashed, so that a member cannot
/// choose the id of another message and have it taken for confirmed.
fn forward_id(author: &Fingerprint, relayed: &MsgId) -> MsgId {
    let mut hash = Sha256::new();
    hash.update(b"ghostline/forward");
    hash.update(author.0);
    hash.update(relayed);
    let mut id = MsgId::default();
    let length = id.len();
    id.copy_from_slice(&hash.finalize()[..length]);
    id
}

pub(crate) fn is_receipt(item: &OutboxItem) -> bool {
    let OutboxItem::Envelope(bytes) = item else {
        return false;
    };
    let envelope = Envelope::decode(bytes);
    envelope.is_ok_and(|e| matches!(e.content, Content::Receipt(_)))
}
