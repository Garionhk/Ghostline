//! Contacts and their sessions.

use std::collections::BTreeMap;

use gl_crypto::{AtRestKeys, PeerKeys, PeerSessions};
use gl_proto::{KeyBundle, Signed};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::{Store, StoreError, messages::damaged, store::unseal};

/// Local number of a contact.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub struct ContactId(pub(crate) i64);

/// How we came to know a contact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ContactSource {
    /// The user added their card.
    Direct,
    /// Only known as a fellow group member.
    Group,
}

/// Details of a contact to add or change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewContact {
    /// Name shown to the user.
    pub name: String,
    /// Their signed keys.
    pub bundle: Signed<KeyBundle>,
    /// Their `.onion` address.
    pub onion: Option<String>,
    /// Whether the user compared safety numbers.
    pub verified: bool,
    /// How we know them.
    pub source: ContactSource,
    /// Disappearing-message timer in seconds for this conversation.
    pub disappear_secs: Option<u32>,
}

/// A stored contact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contact {
    /// Local number.
    pub id: ContactId,
    /// Their verified keys.
    pub keys: PeerKeys,
    /// Everything else.
    pub info: NewContact,
}

impl Contact {
    fn new(id: ContactId, info: NewContact) -> Result<Self, StoreError> {
        let keys = PeerKeys::verify(&info.bundle)?;
        Ok(Self { id, keys, info })
    }
}

impl Store {
    pub(crate) fn load_contacts(
        &self,
        keys: &AtRestKeys,
    ) -> Result<BTreeMap<ContactId, Contact>, StoreError> {
        let mut stmt = self.conn.prepare("SELECT id, data FROM contacts")?;
        let mut rows = stmt.query([])?;
        let mut contacts = BTreeMap::new();
        while let Some(row) = rows.next()? {
            let id: i64 = row.get(0)?;
            let sealed = row.get_ref(1)?.as_blob().map_err(damaged)?;
            let info = unseal(keys, &format!("contacts/{id}"), sealed)?;
            contacts.insert(ContactId(id), Contact::new(ContactId(id), info)?);
        }
        Ok(contacts)
    }

    /// All contacts, oldest first.
    pub fn contacts(&self) -> Result<impl Iterator<Item = &Contact>, StoreError> {
        Ok(self.state()?.contacts.values())
    }

    /// One contact.
    pub fn contact(&self, id: ContactId) -> Result<&Contact, StoreError> {
        self.state()?.contacts.get(&id).ok_or(StoreError::NotFound)
    }

    /// Find a contact by their Ed25519 identity key.
    pub fn contact_by_key(&self, verify_key: &[u8; 32]) -> Result<Option<&Contact>, StoreError> {
        Ok(self
            .contacts()?
            .find(|c| c.keys.bundle().verify_key == *verify_key))
    }

    /// Add a contact.
    pub fn add_contact(&mut self, info: NewContact) -> Result<ContactId, StoreError> {
        let keys = PeerKeys::verify(&info.bundle)?;
        if self.contact_by_key(&keys.bundle().verify_key)?.is_some() {
            return Err(StoreError::DuplicateContact);
        }
        // Whoever connects is recognised by this key, so a card that contains
        // someone else's could take over their connections.
        let dh_key = keys.bundle().dh_key;
        if self.contacts()?.any(|c| c.keys.bundle().dh_key == dh_key) {
            return Err(StoreError::KeyInUse);
        }
        let id = ContactId(self.insert_sealed("contacts", &info)?);
        self.cache(Contact { id, keys, info })?;
        Ok(id)
    }

    /// Change a contact's details. Their identity cannot change, but the bundle
    /// may carry a newer prekey.
    pub fn update_contact(&mut self, id: ContactId, info: NewContact) -> Result<(), StoreError> {
        let updated = Contact::new(id, info)?;
        if !self.contact(id)?.keys.same_identity(&updated.keys) {
            return Err(StoreError::IdentityMismatch);
        }
        self.update_sealed("contacts", id.0, &updated.info)?;
        self.cache(updated)
    }

    /// Delete a contact with their session, messages and queue. This includes
    /// what they wrote in groups.
    pub fn delete_contact(&mut self, id: ContactId) -> Result<(), StoreError> {
        self.atomic(|s| {
            s.contact(id)?;
            let messages = s.message_keys("contact = ?1", [id.0])?;
            s.delete_messages(&messages)?;
            s.conn
                .execute("DELETE FROM contacts WHERE id = ?1", [id.0])?;
            if let Some(state) = &mut s.unlocked {
                state.contacts.remove(&id);
            }
            s.contacts_changed = true;
            Ok(())
        })
    }

    fn cache(&mut self, contact: Contact) -> Result<(), StoreError> {
        let state = self.unlocked.as_mut().ok_or(StoreError::Locked)?;
        state.contacts.insert(contact.id, contact);
        self.contacts_changed = true;
        Ok(())
    }

    /// Use a contact's sessions. Changes are saved if `f` succeeds and
    /// discarded if it fails.
    ///
    /// Only send a frame after this has returned AND any surrounding
    /// [`Store::atomic`] has too. If a session that produced a frame could be
    /// rolled back, its key would encrypt two different messages.
    pub fn with_sessions<T, E: From<StoreError>>(
        &mut self,
        id: ContactId,
        f: impl FnOnce(&mut PeerSessions, &PeerKeys) -> Result<T, E>,
    ) -> Result<T, E> {
        self.atomic(|s| {
            let peer = s.contact(id)?.keys.clone();
            let mut sessions = s.load_sessions(id, &peer)?;
            let value = f(&mut sessions, &peer)?;
            s.save_sessions(id, &peer, &sessions)?;
            Ok(value)
        })
    }

    fn load_sessions(&self, id: ContactId, peer: &PeerKeys) -> Result<PeerSessions, StoreError> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT data FROM sessions WHERE contact = ?1")?;
        let sealed: Option<Vec<u8>> = stmt.query_row([id.0], |r| r.get(0)).optional()?;
        Ok(match sealed {
            Some(sealed) => PeerSessions::open(&self.state()?.keys, peer, &sealed)?,
            None => PeerSessions::default(),
        })
    }

    fn save_sessions(
        &self,
        id: ContactId,
        peer: &PeerKeys,
        sessions: &PeerSessions,
    ) -> Result<(), StoreError> {
        let sealed = sessions.seal(&self.state()?.keys, peer)?;
        self.conn.execute(
            "INSERT INTO sessions VALUES (?1, ?2) ON CONFLICT (contact) DO UPDATE SET data = ?2",
            params![id.0, sealed],
        )?;
        Ok(())
    }
}
