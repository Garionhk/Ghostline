//! Group membership. The admin signs every change; members follow.

use gl_crypto::{Identity, PeerKeys, Roster, random};
use gl_proto::{Content, GroupId, MAX_GROUP_MEMBERS, RosterBody, RosterMember, Signed};
use gl_store::{
    ContactId, ContactSource, Group, GroupKey, GroupStatus, NewContact, StoreError, Thread,
};

use tracing::warn;

use crate::{CoreError, Event, engine::is_direct, work::Work};

/// A stored group with its decoded roster.
pub(crate) struct Room {
    pub(crate) key: GroupKey,
    pub(crate) group: Group,
    pub(crate) body: RosterBody,
}

impl Room {
    fn new(key: GroupKey, group: Group) -> Result<Self, CoreError> {
        // Rosters are verified before they are stored.
        let body = group.roster.peek()?;
        Ok(Self { key, group, body })
    }

    pub(crate) fn is_admin(&self, me: &Identity) -> bool {
        self.body.admin == me.keys().bundle().verify_key
    }

    pub(crate) fn has(&self, verify_key: &[u8; 32]) -> bool {
        members(&self.body).any(|key| key == *verify_key)
    }
}

/// Identity keys on a roster.
fn members(body: &RosterBody) -> impl Iterator<Item = [u8; 32]> {
    let keys = body.members.iter().map(member_key);
    keys.flatten()
}

fn member_key(member: &RosterMember) -> Option<[u8; 32]> {
    Some(member.bundle.peek().ok()?.verify_key)
}

impl Work<'_> {
    // ---- lookups ----

    fn find_room(&self, id: &GroupId) -> Result<Option<Room>, CoreError> {
        let found = self.store.group_by_id(id)?;
        found.map(|(key, group)| Room::new(key, group)).transpose()
    }

    /// A group we are active in and that `member` belongs to.
    pub(crate) fn room_with(
        &self,
        id: &GroupId,
        member: ContactId,
    ) -> Result<Option<Room>, CoreError> {
        let key = self.store.contact(member)?.keys.bundle().verify_key;
        let room = self.find_room(id)?;
        Ok(room.filter(|room| room.group.status == GroupStatus::Active && room.has(&key)))
    }

    pub(crate) fn active_room(&self, key: GroupKey) -> Result<Room, CoreError> {
        let room = Room::new(key, self.store.group(key)?)?;
        if room.group.status != GroupStatus::Active {
            return Err(CoreError::NotAllowed("you are not a member of this group"));
        }
        Ok(room)
    }

    fn admin_room(&self, key: GroupKey) -> Result<Room, CoreError> {
        let room = self.active_room(key)?;
        if !room.is_admin(self.me) {
            return Err(CoreError::NotAllowed("only the admin can do this"));
        }
        Ok(room)
    }

    /// A group we administer, for messages from members.
    fn my_room(&self, id: &GroupId) -> Result<Option<Room>, CoreError> {
        let room = self.find_room(id)?;
        Ok(room.filter(|r| r.group.status == GroupStatus::Active && r.is_admin(self.me)))
    }

    pub(crate) fn other_members(&self, body: &RosterBody) -> Result<Vec<ContactId>, CoreError> {
        let mut ids = Vec::new();
        for key in members(body) {
            ids.extend(self.store.contact_by_key(&key)?.map(|c| c.id));
        }
        Ok(ids)
    }

    // ---- actions of the admin ----

    pub(crate) fn create_group(&mut self, name: &str) -> Result<GroupKey, CoreError> {
        let me = RosterMember {
            name: self.me.name().to_owned(),
            bundle: self.me.bundle()?,
            joined_ts: self.now,
        };
        let body = RosterBody {
            group: random(),
            name: name.to_owned(),
            admin: self.me.keys().bundle().verify_key,
            epoch: 1,
            members: vec![me],
        };
        let key = self.store.save_group(&Group {
            id: body.group,
            status: GroupStatus::Active,
            roster: Roster::sign(self.me, &body)?,
            invited: Vec::new(),
            joined_ts: Some(self.now),
        })?;
        self.events.push(Event::GroupChanged(key));
        Ok(key)
    }

    pub(crate) fn invite(&mut self, key: GroupKey, id: ContactId) -> Result<(), CoreError> {
        let mut room = self.admin_room(key)?;
        let contact = self.store.contact(id)?;
        if !is_direct(contact) || !contact.info.verified {
            return Err(CoreError::NotAllowed("verify this contact first"));
        }
        let invitee = contact.keys.bundle().verify_key;
        if room.has(&invitee) {
            return Err(CoreError::NotAllowed("already a member"));
        }
        if !room.group.invited.contains(&invitee) {
            room.group.invited.push(invitee);
        }
        if room.body.members.len() + room.group.invited.len() > MAX_GROUP_MEMBERS {
            return Err(CoreError::NotAllowed("the group is full"));
        }
        self.store.save_group(&room.group)?;
        let invite = self.envelope(Content::GroupInvite(room.group.roster));
        self.post(id, None, None, &invite)?;
        self.events.push(Event::GroupChanged(key));
        Ok(())
    }

    pub(crate) fn remove_member(&mut self, key: GroupKey, id: ContactId) -> Result<(), CoreError> {
        let room = self.admin_room(key)?;
        let member = self.store.contact(id)?.keys.bundle().verify_key;
        if !room.has(&member) && !room.group.invited.contains(&member) {
            return Err(CoreError::NotAllowed("not a member"));
        }
        self.drop_member(room, id, true)
    }

    /// Take someone off the roster. `tell` sends it to them as well, so they
    /// learn that they are out.
    fn drop_member(&mut self, mut room: Room, id: ContactId, tell: bool) -> Result<(), CoreError> {
        let member = self.store.contact(id)?.keys.bundle().verify_key;
        room.group.invited.retain(|key| *key != member);
        room.body.members.retain(|m| member_key(m) != Some(member));
        let also = if tell { vec![id] } else { vec![] };
        self.publish(room, also)
    }

    /// Sign the changed roster, store it and send it to everyone.
    fn publish(&mut self, mut room: Room, also: Vec<ContactId>) -> Result<(), CoreError> {
        // Members know each other's current keys only from here.
        for member in &mut room.body.members {
            let Some(key) = member_key(member) else {
                continue;
            };
            if key == room.body.admin {
                member.bundle = self.me.bundle()?;
            } else if let Some(contact) = self.store.contact_by_key(&key)? {
                member.bundle = contact.info.bundle.clone();
            }
        }
        let old = room.group.roster.peek()?;
        self.forget_absent(room.key, &old, &room.body)?;
        room.body.epoch += 1;
        room.group.roster = Roster::sign(self.me, &room.body)?;
        self.store.save_group(&room.group)?;
        let mut audience = self.other_members(&room.body)?;
        audience.extend(also);
        for id in audience {
            let update = self.envelope(Content::GroupRoster(room.group.roster.clone()));
            self.post(id, None, None, &update)?;
        }
        self.events.push(Event::GroupChanged(room.key));
        Ok(())
    }

    /// Someone has new keys: tell the groups we administer.
    pub(crate) fn refresh_rosters(&mut self, keys: &PeerKeys) -> Result<(), CoreError> {
        for (key, group) in self.store.groups()? {
            let room = Room::new(key, group)?;
            let active = room.group.status == GroupStatus::Active;
            if active && room.is_admin(self.me) && room.has(&keys.bundle().verify_key) {
                self.publish(room, vec![])?;
            }
        }
        Ok(())
    }

    pub(crate) fn on_accept(&mut self, from: ContactId, id: &GroupId) -> Result<(), CoreError> {
        let Some(mut room) = self.my_room(id)? else {
            return Ok(());
        };
        let contact = self.store.contact(from)?;
        let key = contact.keys.bundle().verify_key;
        if !room.group.invited.contains(&key) || room.has(&key) {
            return Ok(());
        }
        room.group.invited.retain(|k| *k != key);
        room.body.members.push(RosterMember {
            name: contact.info.name.clone(),
            bundle: contact.info.bundle.clone(),
            joined_ts: self.now,
        });
        self.publish(room, vec![])
    }

    pub(crate) fn on_decline(&mut self, from: ContactId, id: &GroupId) -> Result<(), CoreError> {
        let Some(mut room) = self.my_room(id)? else {
            return Ok(());
        };
        let key = self.store.contact(from)?.keys.bundle().verify_key;
        room.group.invited.retain(|k| *k != key);
        self.store.save_group(&room.group)?;
        self.events.push(Event::GroupChanged(room.key));
        Ok(())
    }

    pub(crate) fn on_leave(&mut self, from: ContactId, id: &GroupId) -> Result<(), CoreError> {
        let Some(room) = self.my_room(id)? else {
            return Ok(());
        };
        let key = self.store.contact(from)?.keys.bundle().verify_key;
        if room.has(&key) || room.group.invited.contains(&key) {
            self.drop_member(room, from, false)?;
        }
        Ok(())
    }

    // ---- actions of a member ----

    pub(crate) fn on_invite(
        &mut self,
        from: ContactId,
        signed: Signed<RosterBody>,
    ) -> Result<(), CoreError> {
        let admin = self.store.contact(from)?.keys.clone();
        let Ok(roster) = Roster::verify_invite(&signed, &admin) else {
            return Ok(());
        };
        if let Some(known) = self.find_room(&roster.body().group)? {
            let outdated = known.body.epoch > roster.body().epoch;
            if known.group.status == GroupStatus::Active
                || known.body.admin != roster.body().admin
                || outdated
            {
                return Ok(());
            }
        }
        let key = self.store.save_group(&Group {
            id: roster.body().group,
            status: GroupStatus::Invited,
            roster: signed,
            invited: Vec::new(),
            joined_ts: None,
        })?;
        self.events.push(Event::GroupChanged(key));
        Ok(())
    }

    pub(crate) fn answer_invite(&mut self, key: GroupKey, accept: bool) -> Result<(), CoreError> {
        let mut group = self.store.group(key)?;
        if group.status != GroupStatus::Invited {
            return Err(CoreError::NotAllowed("there is no invitation"));
        }
        let room = Room::new(key, group.clone())?;
        let admin = self.store.contact_by_key(&room.body.admin)?;
        let admin = admin.filter(|c| is_direct(c)).map(|c| c.id);
        let admin = admin.ok_or(CoreError::NotAllowed("the admin is not a contact"))?;
        let answer = if accept {
            group.status = GroupStatus::Active;
            group.joined_ts = Some(self.now);
            self.store.save_group(&group)?;
            self.learn_members(&Roster::verify_invite(
                &group.roster,
                &self.store.contact(admin)?.keys.clone(),
            )?)?;
            Content::GroupAccept(group.id)
        } else {
            self.store.delete_group(key)?;
            Content::GroupDecline(group.id)
        };
        let answer = self.envelope(answer);
        self.post(admin, None, None, &answer)?;
        self.events.push(Event::GroupChanged(key));
        Ok(())
    }

    pub(crate) fn on_roster(
        &mut self,
        from: ContactId,
        signed: Signed<RosterBody>,
    ) -> Result<(), CoreError> {
        let admin = self.store.contact(from)?.keys.clone();
        let Ok(claimed) = signed.peek() else {
            return Ok(());
        };
        let Some(mut room) = self.find_room(&claimed.group)? else {
            return Ok(());
        };
        if room.body.admin != admin.bundle().verify_key
            || matches!(room.group.status, GroupStatus::Left | GroupStatus::Removed)
        {
            return Ok(());
        }
        let id = room.body.group;
        let Ok(roster) = Roster::verify_update(&signed, &admin, &id, room.body.epoch) else {
            return Ok(());
        };
        room.group.roster = signed;
        self.forget_absent(room.key, &room.body, roster.body())?;
        let me = self.me.keys().bundle().verify_key;
        if members(roster.body()).any(|key| key == me) {
            self.learn_members(&roster)?;
        } else {
            // The admin sends us a roster without us only to say we are out.
            room.group.status = GroupStatus::Removed;
        }
        self.store.save_group(&room.group)?;
        self.events.push(Event::GroupChanged(room.key));
        Ok(())
    }

    /// Stop sending group messages to people who are no longer members.
    fn forget_absent(
        &mut self,
        key: GroupKey,
        old: &RosterBody,
        new: &RosterBody,
    ) -> Result<(), CoreError> {
        let staying = self.other_members(new)?;
        for id in self.other_members(old)? {
            if !staying.contains(&id) {
                self.store.dequeue_group(key, id)?;
            }
        }
        Ok(())
    }

    /// Remember the keys of fellow members so we can encrypt for them.
    fn learn_members(&mut self, roster: &Roster) -> Result<(), CoreError> {
        let me = self.me.keys();
        for (member, keys) in roster.members().filter(|(_, k)| !k.same_identity(&me)) {
            self.learn(member, keys)?;
        }
        Ok(())
    }

    fn learn(&mut self, member: &RosterMember, keys: &PeerKeys) -> Result<(), CoreError> {
        let known = self.store.contact_by_key(&keys.bundle().verify_key)?;
        if let Some(id) = known.map(|c| c.id) {
            return self.update_keys(id, keys, member.bundle.clone());
        }
        let added = self.store.add_contact(NewContact {
            name: member.name.clone(),
            bundle: member.bundle.clone(),
            onion: None,
            verified: false,
            source: ContactSource::Group,
            disappear_secs: None,
        });
        match added {
            // The admin invented a member with someone else's key. We never
            // write to them.
            Err(StoreError::KeyInUse) => {
                warn!("ignored a group member with the key of another contact");
                Ok(())
            }
            added => Ok(added.map(drop)?),
        }
    }

    pub(crate) fn leave_group(&mut self, key: GroupKey) -> Result<(), CoreError> {
        let mut room = self.active_room(key)?;
        if room.is_admin(self.me) {
            // Without its admin a group cannot work, so everyone is released.
            let me = room.body.admin;
            let everyone = self.other_members(&room.body)?;
            room.body.members.retain(|m| member_key(m) == Some(me));
            room.group.invited.clear();
            self.publish(room, everyone)?;
            room = self.active_room(key)?;
        } else {
            let admin = self.store.contact_by_key(&room.body.admin)?;
            let admin = admin.ok_or(StoreError::NotFound)?.id;
            let leave = self.envelope(Content::GroupLeave(room.body.group));
            self.post(admin, None, None, &leave)?;
        }
        for id in self.other_members(&room.body)? {
            self.store.dequeue_group(key, id)?;
        }
        room.group.status = GroupStatus::Left;
        self.store.save_group(&room.group)?;
        self.events.push(Event::GroupChanged(key));
        Ok(())
    }

    pub(crate) fn delete_group(&mut self, key: GroupKey) -> Result<(), CoreError> {
        match self.store.group(key)?.status {
            GroupStatus::Left | GroupStatus::Removed => {}
            GroupStatus::Active => return Err(CoreError::NotAllowed("leave the group first")),
            GroupStatus::Invited => return self.answer_invite(key, false),
        }
        self.store.delete_group(key)?;
        self.events.push(Event::GroupChanged(key));
        Ok(())
    }

    // ---- contacts ----

    pub(crate) fn delete_contact(&mut self, id: ContactId) -> Result<(), CoreError> {
        let contact = self.store.contact(id)?;
        let key = contact.keys.bundle().verify_key;
        let mut info = contact.info.clone();
        let mut shared = false;
        for (group_key, group) in self.store.groups()? {
            let room = Room::new(group_key, group)?;
            if room.group.status == GroupStatus::Active && room.has(&key) {
                if room.body.admin == key || room.is_admin(self.me) {
                    // Admin and member must be able to reach each other.
                    return Err(CoreError::NotAllowed("leave your shared group first"));
                }
                shared = true;
            }
        }
        if shared {
            self.store.delete_thread(Thread::Contact(id))?;
            info.source = ContactSource::Group;
            info.onion = None;
            info.verified = false;
            info.disappear_secs = None;
            self.store.update_contact(id, info)?;
        } else {
            self.store.delete_contact(id)?;
        }
        Ok(())
    }
}
