//! The state of a running Ghostline, free of threads, sockets and clocks.
//!
//! Callers feed in user actions, network events and the time, and collect the
//! packets to send and the events to show. This makes every situation easy to
//! reproduce in a test.

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    fs::File,
    io::Read,
    path::Path,
};

use gl_crypto::{
    Card, Fingerprint, Identity, KdfParams, UnlockKey, create_keystore, random, unlock_keystore,
};
use gl_net::{Access, NetContact, NetEvent, NetIdentity, NetTor, TorStatus, valid_bridge};
use gl_proto::{
    Content, Envelope, FEATURE_HOLD, Frame, MAX_ATTACHMENT_SIZE, MediaInfo, MediaKind, Packet,
    Proxy, honest_file_name,
};
use gl_store::{
    Body, Contact, ContactId, ContactSource, Group, GroupKey, Message, MessageKey, NewContact,
    NewMessage, OutboxEntry, OutboxItem, Settings, Store, StoreError, Thread,
};
use tracing::{debug, warn};

use crate::{
    CoreError, Event,
    metadata::{self, Cleaned},
    work::{ASK_BEYOND, MAX_FORWARD_BYTES, RELAYED_RETRY_SECS, Work, is_receipt},
};

/// Unconfirmed packets allowed per contact.
const WINDOW: u32 = 4;
/// First wait for a confirmation; doubles with every attempt. Long enough for a
/// window of attachment chunks over a slow Tor path. A lost connection is
/// noticed sooner, and then everything is sent again at once.
const ACK_TIMEOUT_SECS: u64 = 60;
const ACK_TIMEOUT_MAX_SECS: u64 = 300;
/// Entries waiting longer than this were put aside on purpose.
const ASIDE_SECS: u64 = 600;
const PURGE_EVERY_SECS: u64 = 10;
/// A new prekey is made weekly. Messages that opened a conversation become
/// unreadable to a later thief once the prekey they used is gone.
const PREKEY_LIFE_SECS: u64 = 7 * 24 * 3600;
/// Old prekeys kept, for contacts who have not heard of the new one.
const OLD_PREKEYS: usize = 4;
const MAX_TEXT: usize = 64 * 1024;

struct User {
    identity: Identity,
    unlock: UnlockKey,
}

/// See the module documentation.
pub struct Engine {
    store: Store,
    user: Option<User>,
    now: u64,
    online: BTreeSet<Fingerprint>,
    /// Peers that can wait with an attachment.
    patient: HashSet<Fingerprint>,
    ask_beyond: u64,
    /// Normally [`MAX_FORWARD_BYTES`].
    forward_limit: u64,
    /// When we last sent our keys to a contact who seemed to need them.
    announced: HashMap<ContactId, u64>,
    /// When we last sent everything again to someone because of new keys.
    repeated: HashMap<ContactId, u64>,
    events: Vec<Event>,
    outgoing: Vec<(Fingerprint, Vec<u8>)>,
    /// Contacts to call because something is waiting for them.
    calls: BTreeSet<Fingerprint>,
    tor_status: TorStatus,
    network_changed: bool,
    /// Copy of the setting, so expired messages are deleted while locked.
    keep_secs: Option<u64>,
    next_purge: u64,
}

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Engine({:?})", self.store)
    }
}

impl Engine {
    /// Start locked.
    pub fn new(store: Store) -> Self {
        Self {
            store,
            user: None,
            now: 0,
            online: BTreeSet::new(),
            patient: HashSet::new(),
            ask_beyond: ASK_BEYOND,
            forward_limit: MAX_FORWARD_BYTES,
            announced: HashMap::new(),
            repeated: HashMap::new(),
            events: Vec::new(),
            outgoing: Vec::new(),
            calls: BTreeSet::new(),
            tor_status: TorStatus::Off,
            network_changed: false,
            keep_secs: None,
            next_purge: 0,
        }
    }

    /// Ask about every attachment once a contact's take up this many bytes.
    #[doc(hidden)]
    pub fn limit_space_for_tests(&mut self, bytes: u64) {
        self.ask_beyond = bytes;
    }

    /// Hold at most this many bytes for a group member who is away.
    #[doc(hidden)]
    pub fn limit_forwarding_for_tests(&mut self, bytes: u64) {
        self.forward_limit = bytes;
    }

    // ---- driving the engine ----

    /// Set the current time, Unix seconds. Call before anything else.
    pub fn set_now(&mut self, now: u64) {
        self.now = now;
    }

    /// Do what is due. Call about once a second.
    pub fn tick(&mut self) -> Result<(), CoreError> {
        if self.now >= self.next_purge {
            self.next_purge = self.now + PURGE_EVERY_SECS;
            if self.store.purge(self.now, self.keep_secs)? > 0 {
                self.events.push(Event::MessagesDeleted);
            }
        }
        if self.user.is_some() {
            self.rotate_prekey_if_due()?;
            self.flush()?;
        }
        Ok(())
    }

    /// React to the network.
    pub fn on_net(&mut self, event: NetEvent) -> Result<(), CoreError> {
        match event {
            NetEvent::Connected(peer) => {
                self.online.insert(peer);
                if self.user.is_some() {
                    self.greet(peer)?;
                    self.flush()?;
                }
            }
            NetEvent::Disconnected(peer) => {
                self.online.remove(&peer);
                if let Some(id) = self.contact_with(peer) {
                    self.events.push(Event::Presence(id, false));
                    self.look_around();
                    self.store.retry_nearby(self.now + RELAYED_RETRY_SECS)?;
                }
            }
            NetEvent::Tor(status) => {
                self.tor_status = status.clone();
                self.events.push(Event::Tor(status));
            }
            NetEvent::Packet(peer, packet)
                if let Ok(Packet::Features(f)) = Packet::decode(&packet) =>
            {
                if f & FEATURE_HOLD != 0 {
                    self.patient.insert(peer);
                } else {
                    self.patient.remove(&peer);
                }
            }
            NetEvent::Packet(_, packet) if self.user.is_none() => {
                // Not confirmed, so the sender keeps it if we have no room.
                self.store.push_pending(&packet)?;
            }
            NetEvent::Packet(peer, packet) => {
                if let Some(id) = self.contact_with(peer) {
                    self.work(|w| w.receive(id, &packet))?;
                }
            }
        }
        Ok(())
    }

    /// Packets to send since the last call.
    pub fn take_outgoing(&mut self) -> Vec<(Fingerprint, Vec<u8>)> {
        std::mem::take(&mut self.outgoing)
    }

    /// What happened since the last call.
    pub fn take_events(&mut self) -> Vec<Event> {
        std::mem::take(&mut self.events)
    }

    /// Contacts worth calling now, since the last call.
    pub fn take_calls(&mut self) -> BTreeSet<Fingerprint> {
        std::mem::take(&mut self.calls)
    }

    /// The network's new view of who we are, if it changed since the last call.
    pub fn take_network_change(&mut self) -> Option<Option<NetIdentity>> {
        if !std::mem::take(&mut self.network_changed) {
            return None;
        }
        Some(self.user.as_ref().and_then(|user| {
            let direct = self.store.contacts().ok()?.filter(|c| is_direct(c));
            let settings = self.store.settings().ok()?;
            let onion = user.identity.onion().filter(|_| settings.tor);
            Some(NetIdentity {
                key: user.identity.channel_key(),
                me: user.identity.keys(),
                contacts: direct
                    .map(|c| NetContact {
                        keys: c.keys.clone(),
                        onion: c.info.onion.clone(),
                    })
                    .collect(),
                lan: settings.lan,
                tor: onion.map(|onion| NetTor {
                    onion,
                    access: Access {
                        bridges: settings.bridges,
                        proxy: settings.proxy,
                        web_ports_only: settings.web_ports_only,
                    },
                }),
            })
        }))
    }

    // ---- identity ----

    /// Whether an identity has been created here.
    pub fn has_identity(&self) -> Result<bool, CoreError> {
        Ok(self.store.load_keystore()?.is_some())
    }

    /// Whether we are unlocked.
    pub fn is_unlocked(&self) -> bool {
        self.user.is_some()
    }

    /// Create an identity and unlock it.
    pub fn create_identity(
        &mut self,
        name: &str,
        passphrase: &str,
        params: KdfParams,
    ) -> Result<(), CoreError> {
        if self.has_identity()? {
            return Err(CoreError::NotAllowed("there already is an identity"));
        }
        let identity = Identity::generate(name.trim());
        Card::export(&identity, true).map_err(|_| CoreError::Invalid("name"))?;
        let (blob, unlock) = create_keystore(&identity, passphrase, params)?;
        self.store.unlock(identity.at_rest_keys())?;
        let settings = Settings {
            prekey_rotated_at: self.now,
            ..Settings::default()
        };
        self.store.atomic(|store| {
            store.save_keystore(&blob)?;
            store.save_settings(&settings)
        })?;
        self.user = Some(User { identity, unlock });
        self.after_unlock()
    }

    /// Unlock with the passphrase and catch up on what arrived meanwhile.
    pub fn unlock(&mut self, passphrase: &str) -> Result<(), CoreError> {
        if self.user.is_some() {
            return Ok(());
        }
        let blob = self.store.load_keystore()?;
        let blob = blob.ok_or(CoreError::NotAllowed("there is no identity yet"))?;
        let (mut identity, unlock) = unlock_keystore(&blob, passphrase)?;
        if identity.ensure_onion() {
            self.store.save_keystore(&unlock.seal(&identity)?)?;
        }
        self.store.unlock(identity.at_rest_keys())?;
        self.user = Some(User { identity, unlock });
        self.after_unlock()
    }

    fn after_unlock(&mut self) -> Result<(), CoreError> {
        self.network_changed = true;
        self.keep_secs = self.store.settings()?.keep_secs;
        self.events.push(Event::Unlocked);
        while let Some(frame) = self.store.next_pending()? {
            let result = self.work(|w| w.receive_pending(&frame));
            if let Err(err) = result {
                // Do not let one bad frame keep the user out.
                warn!("could not process a waiting message: {err}");
                self.store.remove_pending(&frame)?;
            }
        }
        for peer in self.online.clone() {
            self.greet(peer)?;
        }
        self.tick()
    }

    /// Forget all keys. Open connections stay, and what arrives on them waits
    /// for the next unlock.
    pub fn lock(&mut self) {
        self.user = None;
        self.store.lock();
        self.network_changed = true;
        self.events.push(Event::Locked);
    }

    /// Change the passphrase.
    pub fn change_passphrase(
        &mut self,
        old: &str,
        new: &str,
        params: KdfParams,
    ) -> Result<(), CoreError> {
        let blob = self.store.load_keystore()?.ok_or(CoreError::Locked)?;
        unlock_keystore(&blob, old)?;
        let user = self.user.as_mut().ok_or(CoreError::Locked)?;
        let (blob, unlock) = create_keystore(&user.identity, new, params)?;
        self.store.save_keystore(&blob)?;
        user.unlock = unlock;
        Ok(())
    }

    /// Destroy all data. Works while locked.
    pub fn wipe(&mut self) -> Result<(), CoreError> {
        self.user = None;
        self.network_changed = true;
        self.outgoing.clear();
        self.calls.clear();
        self.announced.clear();
        self.keep_secs = None;
        self.events.push(Event::Wiped);
        Ok(self.store.wipe()?)
    }

    fn me(&self) -> Result<&Identity, CoreError> {
        Ok(&self.user.as_ref().ok_or(CoreError::Locked)?.identity)
    }

    /// Our display name.
    pub fn my_name(&self) -> Result<&str, CoreError> {
        Ok(self.me()?.name())
    }

    /// Our Ed25519 identity key, as it appears on rosters.
    pub fn my_key(&self) -> Result<[u8; 32], CoreError> {
        Ok(self.me()?.keys().bundle().verify_key)
    }

    /// Our contact card, to give to others.
    pub fn my_card(&self) -> Result<String, CoreError> {
        Ok(Card::export(self.me()?, self.store.settings()?.tor)?)
    }

    /// The number others see when they verify us.
    pub fn my_safety_number(&self) -> Result<String, CoreError> {
        Ok(self.me()?.keys().safety_number())
    }

    fn rotate_prekey_if_due(&mut self) -> Result<(), CoreError> {
        let mut settings = self.store.settings()?;
        if self.now.saturating_sub(settings.prekey_rotated_at) < PREKEY_LIFE_SECS {
            return Ok(());
        }
        settings.prekey_rotated_at = self.now;
        let user = self.user.as_mut().ok_or(CoreError::Locked)?;
        user.identity.rotate_prekey(OLD_PREKEYS);
        let blob = user.unlock.seal(&user.identity)?;
        let result = self.work(|w| {
            w.store.save_keystore(&blob)?;
            w.store.save_settings(&settings)?;
            w.refresh_rosters(&w.me.keys())
        });
        if result.is_err() {
            // The stored identity no longer matches the one in memory.
            self.lock();
            return result;
        }
        for peer in self.online.clone() {
            self.show_card(peer)?;
        }
        Ok(())
    }

    // ---- settings ----

    /// Current settings.
    pub fn settings(&self) -> Result<Settings, CoreError> {
        Ok(self.store.settings()?)
    }

    /// Delete every message after this many seconds, or never.
    pub fn set_keep_secs(&mut self, keep_secs: Option<u64>) -> Result<(), CoreError> {
        let mut settings = self.store.settings()?;
        settings.keep_secs = keep_secs;
        self.store.save_settings(&settings)?;
        self.keep_secs = keep_secs;
        self.next_purge = 0;
        self.tick()
    }

    /// Turn the local network on or off, for example in a café.
    pub fn set_lan(&mut self, on: bool) -> Result<(), CoreError> {
        let mut settings = self.store.settings()?;
        settings.lan = on;
        self.store.save_settings(&settings)?;
        self.network_changed = true;
        Ok(())
    }

    /// Our onion address, if Tor is turned on.
    pub fn my_onion(&self) -> Result<Option<String>, CoreError> {
        let on = self.store.settings()?.tor;
        let onion = self.me()?.onion().filter(|_| on);
        Ok(onion.map(|key| key.address().to_owned()))
    }

    /// Move to a new onion address. Everyone who knows only the old one, such
    /// as people removed from the contacts, can no longer tell when we are
    /// online. Contacts learn the new one when we next reach them.
    pub fn renew_onion(&mut self) -> Result<(), CoreError> {
        let user = self.user.as_mut().ok_or(CoreError::Locked)?;
        user.identity.renew_onion();
        let blob = user.unlock.seal(&user.identity)?;
        if let Err(err) = self.store.save_keystore(&blob) {
            // The stored identity no longer matches the one in memory.
            self.lock();
            return Err(err.into());
        }
        self.network_changed = true;
        for peer in self.online.clone() {
            self.show_card(peer)?;
        }
        let contacts = self.store.contacts()?.filter(|c| is_direct(c));
        self.calls.extend(contacts.map(|c| c.keys.fingerprint()));
        Ok(())
    }

    /// How Tor is doing.
    pub fn tor_status(&self) -> &TorStatus {
        &self.tor_status
    }

    /// Turn Tor on or off and choose the bridges to use, as given by the Tor
    /// Project.
    pub fn set_tor(&mut self, on: bool, bridges: Vec<String>) -> Result<(), CoreError> {
        let mut settings = self.store.settings()?;
        settings.tor = on;
        settings.bridges = bridges
            .iter()
            .map(|b| b.trim().trim_start_matches("Bridge ").trim().to_owned())
            .collect();
        if !settings.bridges.iter().all(|b| valid_bridge(b)) {
            return Err(CoreError::Invalid("bridge"));
        }
        self.store.save_settings(&settings)?;
        self.network_changed = true;
        // Contacts learn whether our onion address works.
        for peer in self.online.clone() {
            self.show_card(peer)?;
        }
        Ok(())
    }

    /// Choose how Tor gets out of a restricted network: through a proxy, by the
    /// ports of websites only, or both. Local connections are not affected.
    pub fn set_restrictions(
        &mut self,
        proxy: Option<Proxy>,
        web_ports_only: bool,
    ) -> Result<(), CoreError> {
        let proxy = proxy.map(|mut proxy| {
            proxy.host = proxy.host.trim().to_owned();
            proxy
        });
        if proxy.as_ref().is_some_and(|proxy| !proxy.is_valid()) {
            return Err(CoreError::Invalid("proxy"));
        }
        let mut settings = self.store.settings()?;
        settings.proxy = proxy;
        settings.web_ports_only = web_ports_only;
        self.store.save_settings(&settings)?;
        self.network_changed = true;
        Ok(())
    }

    // ---- contacts ----

    /// Everyone we know, including people only known from groups.
    pub fn contacts(&self) -> Result<Vec<Contact>, CoreError> {
        Ok(self.store.contacts()?.cloned().collect())
    }

    /// One contact.
    pub fn contact(&self, id: ContactId) -> Result<Contact, CoreError> {
        Ok(self.store.contact(id)?.clone())
    }

    /// Whether a contact is connected right now.
    pub fn is_online(&self, id: ContactId) -> bool {
        let contact = self.store.contact(id);
        contact.is_ok_and(|c| self.online.contains(&c.keys.fingerprint()))
    }

    /// Add someone from their card. They must add us too. For someone we already
    /// have, this updates their address.
    pub fn add_contact(&mut self, card: &str) -> Result<ContactId, CoreError> {
        let card = Card::import(card)?;
        let mine = self.me()?.keys();
        if card.keys.same_identity(&mine) {
            return Err(CoreError::NotAllowed("this is your own card"));
        }
        // With parts of someone else's card, a contact could get in their way.
        let theirs = card.keys.bundle();
        let copied = self.store.contacts()?.any(|c| {
            let known = c.keys.bundle();
            known.verify_key != theirs.verify_key
                && (known.dh_key == theirs.dh_key
                    || c.info.onion.is_some() && c.info.onion == card.onion)
        });
        if copied || theirs.dh_key == mine.bundle().dh_key {
            return Err(StoreError::KeyInUse.into());
        }
        let info = NewContact {
            name: card.name,
            bundle: card.bundle,
            onion: card.onion,
            verified: false,
            source: ContactSource::Direct,
            disappear_secs: None,
        };
        let known = self
            .store
            .contact_by_key(&card.keys.bundle().verify_key)?
            .map(|c| (c.id, c.info.source));
        let id = match known {
            None => self.store.add_contact(info)?,
            // Someone from a group becomes a contact of our own.
            Some((id, ContactSource::Group)) => {
                self.store.update_contact(id, info)?;
                id
            }
            Some((id, ContactSource::Direct)) => {
                let old = self.store.contact(id)?;
                let newer = card.keys.bundle().prekey_id >= old.keys.bundle().prekey_id;
                if !newer || info.onion.is_none() || info.onion == old.info.onion {
                    return Err(StoreError::DuplicateContact.into());
                }
                let updated = NewContact {
                    bundle: info.bundle,
                    onion: info.onion,
                    ..old.info.clone()
                };
                self.store.update_contact(id, updated)?;
                id
            }
        };
        self.network_changed = true;
        self.events.push(Event::ContactChanged(id));
        Ok(id)
    }

    fn change_contact(
        &mut self,
        id: ContactId,
        change: impl FnOnce(&mut NewContact),
    ) -> Result<(), CoreError> {
        let mut info = self.store.contact(id)?.info.clone();
        change(&mut info);
        self.store.update_contact(id, info)?;
        self.events.push(Event::ContactChanged(id));
        Ok(())
    }

    /// Rename a contact on this device.
    pub fn rename_contact(&mut self, id: ContactId, name: &str) -> Result<(), CoreError> {
        let name = name.trim();
        if !gl_crypto::valid_name(name) {
            return Err(CoreError::Invalid("name"));
        }
        self.change_contact(id, |c| name.clone_into(&mut c.name))
    }

    /// Record whether the user compared safety numbers.
    pub fn set_verified(&mut self, id: ContactId, verified: bool) -> Result<(), CoreError> {
        self.change_contact(id, |c| c.verified = verified)
    }

    /// Let messages we send to a contact disappear on both sides.
    pub fn set_disappear(&mut self, id: ContactId, secs: Option<u32>) -> Result<(), CoreError> {
        self.change_contact(id, |c| c.disappear_secs = secs)
    }

    /// Remove a contact and the conversation. If we share a group, their keys
    /// are kept for that.
    pub fn delete_contact(&mut self, id: ContactId) -> Result<(), CoreError> {
        self.work(|w| w.delete_contact(id))?;
        self.network_changed = true;
        self.events.push(Event::ContactChanged(id));
        Ok(())
    }

    fn contact_with(&self, peer: Fingerprint) -> Option<ContactId> {
        let mut contacts = self.store.contacts().ok()?;
        let contact = contacts.find(|c| is_direct(c) && c.keys.fingerprint() == peer)?;
        Some(contact.id)
    }

    // ---- messages ----

    /// Send a text to a contact or group.
    pub fn send_text(&mut self, thread: Thread, text: &str) -> Result<MessageKey, CoreError> {
        if text.trim().is_empty() || text.len() > MAX_TEXT {
            return Err(CoreError::Invalid("text"));
        }
        let new = self.new_message(thread, Body::Text(text.to_owned()))?;
        self.work(|w| w.send_text(&new, text))
    }

    /// Send a file to a contact or group.
    pub fn send_file(&mut self, thread: Thread, path: &Path) -> Result<MessageKey, CoreError> {
        let filename = path.file_name().and_then(|n| n.to_str());
        let mime = mime_guess::from_path(path).first_or_octet_stream();
        let info = MediaInfo {
            kind: match mime.type_().as_str() {
                "image" => MediaKind::Image,
                "audio" => MediaKind::Audio,
                _ => MediaKind::File,
            },
            filename: honest_file_name(filename.ok_or(CoreError::Invalid("file name"))?),
            mime: mime.essence_str().to_owned(),
            size: 0,
            sha256: [0; 32],
        };
        let new = self.new_message(thread, Body::Media(info))?;
        let content = read_clean(path)?.bytes;
        self.work(|w| w.send_file(new, &mut content.as_slice()))
    }

    /// Whether sending this file could tell more than it shows, such as its
    /// author or a place. What photos and videos say about that is removed
    /// where possible, but there are formats we cannot clean.
    pub fn may_reveal(path: &Path) -> Result<bool, CoreError> {
        Ok(read_clean(path)?.may_reveal)
    }

    /// Receive an attachment that waits for the user's consent. To refuse it,
    /// delete the message.
    pub fn accept_file(&mut self, key: MessageKey) -> Result<(), CoreError> {
        self.work(|w| w.accept_file(key))
    }

    fn new_message(&self, thread: Thread, body: Body) -> Result<NewMessage, CoreError> {
        let ttl = match thread {
            Thread::Contact(id) => {
                let contact = self.store.contact(id)?;
                if !is_direct(contact) {
                    return Err(CoreError::NotAllowed("add this person as a contact first"));
                }
                contact.info.disappear_secs
            }
            Thread::Group(_) => None,
        };
        Ok(NewMessage {
            msg_id: random(),
            thread,
            author: None,
            ts: self.now,
            now: self.now,
            ttl,
            body,
        })
    }

    /// The latest messages of a conversation, oldest first. Pass the first one
    /// as `before` to page back.
    pub fn messages(
        &self,
        thread: Thread,
        before: Option<&Message>,
        limit: u32,
    ) -> Result<Vec<Message>, CoreError> {
        Ok(self.store.messages(thread, before, limit)?)
    }

    /// One message.
    pub fn message(&self, key: MessageKey) -> Result<Message, CoreError> {
        Ok(self.store.message(key)?)
    }

    /// Decrypt a message's attachment into memory.
    pub fn read_attachment(&self, key: MessageKey) -> Result<Vec<u8>, CoreError> {
        let message = self.store.message(key)?;
        Ok(self.store.read_attachment(&message)?.to_vec())
    }

    /// Number of unread messages.
    pub fn unread(&self, thread: Thread) -> Result<u32, CoreError> {
        Ok(self.store.unread(thread)?)
    }

    /// Mark a conversation as read.
    pub fn mark_read(&mut self, thread: Thread) -> Result<(), CoreError> {
        Ok(self.store.mark_read(thread)?)
    }

    /// Delete messages from this device.
    pub fn delete_messages(&mut self, keys: &[MessageKey]) -> Result<(), CoreError> {
        self.work(|w| w.delete_messages(keys))
    }

    // ---- groups ----

    /// All groups.
    pub fn groups(&self) -> Result<Vec<(GroupKey, Group)>, CoreError> {
        Ok(self.store.groups()?)
    }

    /// One group.
    pub fn group(&self, key: GroupKey) -> Result<Group, CoreError> {
        Ok(self.store.group(key)?)
    }

    /// Create a group with us as its admin.
    pub fn create_group(&mut self, name: &str) -> Result<GroupKey, CoreError> {
        self.work(|w| w.create_group(name.trim()))
    }

    /// Invite a verified contact to a group we administer.
    pub fn invite(&mut self, group: GroupKey, contact: ContactId) -> Result<(), CoreError> {
        self.work(|w| w.invite(group, contact))
    }

    /// Accept or decline an invitation.
    pub fn answer_invite(&mut self, group: GroupKey, accept: bool) -> Result<(), CoreError> {
        self.work(|w| w.answer_invite(group, accept))
    }

    /// Remove a member from a group we administer.
    pub fn remove_member(&mut self, group: GroupKey, member: ContactId) -> Result<(), CoreError> {
        self.work(|w| w.remove_member(group, member))
    }

    /// Leave a group. If we administer it, this ends it for everyone.
    pub fn leave_group(&mut self, group: GroupKey) -> Result<(), CoreError> {
        self.work(|w| w.leave_group(group))
    }

    /// Delete a group we are no longer in, with its messages.
    pub fn delete_group(&mut self, group: GroupKey) -> Result<(), CoreError> {
        self.work(|w| w.delete_group(group))
    }

    // ---- internals ----

    /// Make a change. Either all of it happens or nothing does.
    fn work<T>(
        &mut self,
        f: impl FnOnce(&mut Work<'_>) -> Result<T, CoreError>,
    ) -> Result<T, CoreError> {
        let me = &self.user.as_ref().ok_or(CoreError::Locked)?.identity;
        let mut events = Vec::new();
        let mut wanted = BTreeSet::new();
        let mut network_changed = false;
        let value = self.store.atomic(|store| {
            f(&mut Work {
                store,
                me,
                now: self.now,
                events: &mut events,
                announced: &mut self.announced,
                repeated: &mut self.repeated,
                wanted: &mut wanted,
                network_changed: &mut network_changed,
                patient: &self.patient,
                ask_beyond: self.ask_beyond,
                forward_limit: self.forward_limit,
            })
        })?;
        self.events.append(&mut events);
        self.network_changed |= network_changed;
        for id in wanted {
            let peer = self.store.contact(id).map(|c| c.keys.fingerprint());
            self.calls
                .extend(peer.ok().filter(|p| !self.online.contains(p)));
        }
        self.flush()?;
        Ok(value)
    }

    /// A contact connected: send again what they may have missed.
    fn greet(&mut self, peer: Fingerprint) -> Result<(), CoreError> {
        if let Some(id) = self.contact_with(peer) {
            self.look_around();
            self.store.retry_now(id, self.now)?;
            self.store.retry_for(id, self.now + ASIDE_SECS)?;
            self.store.retry_nearby(self.now + RELAYED_RETRY_SECS)?;
            self.events.push(Event::Presence(id, true));
            self.show_card(peer)?;
        }
        Ok(())
    }

    /// Make sure a connected contact has our current keys. Without this, two
    /// people who have not met for long could each hold only keys the other
    /// has already deleted. It also tells them our onion address.
    fn show_card(&mut self, peer: Fingerprint) -> Result<(), CoreError> {
        if self.contact_with(peer).is_some() {
            let features = Packet::Features(FEATURE_HOLD).encode()?;
            self.outgoing.push((peer, features));
            let card = Card::sign(self.me()?, self.store.settings()?.tor)?;
            self.outgoing.push((peer, Packet::Card(card).encode()?));
        }
        Ok(())
    }

    /// Tell the store who is connected.
    fn look_around(&mut self) {
        let peers = self.online.iter();
        let nearby: Vec<_> = peers.filter_map(|p| self.contact_with(*p)).collect();
        self.store.set_nearby(&nearby);
    }

    /// Hand due packets for connected contacts to the network.
    fn flush(&mut self) -> Result<(), CoreError> {
        self.look_around();
        for peer in self.online.clone() {
            let Some(id) = self.contact_with(peer) else {
                continue;
            };
            loop {
                // Confirmations first; they do not count towards the window.
                let mut entries = self.store.due(id, true, self.now, WINDOW)?;
                if entries.is_empty() {
                    let in_flight = self.store.in_flight(id, self.now)?;
                    let free = WINDOW.saturating_sub(in_flight);
                    entries = self.store.due(id, false, self.now, free)?;
                }
                if entries.is_empty() {
                    break;
                }
                for entry in entries {
                    // The session is saved before the packet can leave.
                    match self.prepare(&entry, id) {
                        Ok(packet) => self.outgoing.push((peer, packet)),
                        Err(err) => {
                            warn!("could not prepare a message: {err}");
                            let later = self.now + ACK_TIMEOUT_MAX_SECS;
                            self.store.defer(entry.id, later)?;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Encrypt a queue entry for `hop` and note that it was sent.
    fn prepare(&mut self, entry: &OutboxEntry, hop: ContactId) -> Result<Vec<u8>, CoreError> {
        let me = &self.user.as_ref().ok_or(CoreError::Locked)?.identity;
        let now = self.now;
        let new = &entry.new;
        let mut status_changed = false;
        let packet = self.store.atomic(|store| {
            let mut envelope = match &new.item {
                OutboxItem::Envelope(bytes) => Envelope::decode(bytes)?,
                OutboxItem::Chunk { index } => chunk(store, entry, *index, now)?,
            };
            if new.recipient != hop {
                // Pass it through the admin, who cannot read the inside.
                let to = store.contact(new.recipient)?.keys.bundle().verify_key;
                let group = envelope
                    .group
                    .ok_or(CoreError::Invalid("relayed message"))?;
                let frame = encrypt(store, me, new.recipient, &envelope)?.encode()?;
                envelope = Envelope {
                    id: new.ack,
                    ts: now,
                    ttl: None,
                    group: None,
                    content: Content::GroupRelay { group, to, frame },
                };
            }
            let frame = encrypt(store, me, hop, &envelope)?;
            let packet = Packet::Frame(frame).encode()?;
            // Recipients do not confirm confirmations; admins do.
            if new.recipient == hop && is_receipt(&new.item) {
                store.dequeue(entry.id)?;
            } else {
                store.defer(entry.id, now + ack_timeout(entry.attempts))?;
            }
            if let Some(key) = new.message {
                status_changed = store.mark_sent(key)?;
            }
            Ok::<_, CoreError>(packet)
        })?;
        if let Some(key) = new.message.filter(|_| status_changed) {
            self.events.push(Event::MessageChanged(key));
        }
        debug!("sent a packet of {} bytes", packet.len());
        Ok(packet)
    }
}

fn read_clean(path: &Path) -> Result<Cleaned, CoreError> {
    let mut content = Vec::new();
    let file = File::open(path).map_err(StoreError::from)?;
    file.take(MAX_ATTACHMENT_SIZE + 1)
        .read_to_end(&mut content)
        .map_err(StoreError::from)?;
    if content.len() as u64 > MAX_ATTACHMENT_SIZE {
        return Err(StoreError::TooLarge.into());
    }
    Ok(metadata::clean(content, path))
}

fn ack_timeout(attempts: u32) -> u64 {
    (ACK_TIMEOUT_SECS << attempts.min(8)).min(ACK_TIMEOUT_MAX_SECS)
}

pub(crate) fn is_direct(contact: &Contact) -> bool {
    contact.info.source == ContactSource::Direct
}

fn encrypt(
    store: &mut Store,
    me: &Identity,
    to: ContactId,
    envelope: &Envelope,
) -> Result<Frame, CoreError> {
    let plain = envelope.encode()?;
    store.with_sessions(to, |sessions, peer| {
        sessions.encrypt(me, peer, &plain).map_err(CoreError::from)
    })
}

fn chunk(store: &Store, entry: &OutboxEntry, index: u32, now: u64) -> Result<Envelope, CoreError> {
    let key = entry.new.message.ok_or(StoreError::NotFound)?;
    let message = store.message(key)?;
    let data = store.read_chunk(&message, index)?.to_vec();
    Ok(Envelope {
        id: entry.new.ack,
        ts: now,
        ttl: None,
        group: match message.thread {
            Thread::Contact(_) => None,
            Thread::Group(key) => Some(store.group(key)?.id),
        },
        content: Content::Chunk {
            parent: message.msg_id,
            index,
            data,
        },
    })
}
