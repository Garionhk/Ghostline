//! Groups. Membership lives in the signed roster; members' keys are contacts.

use gl_proto::{GroupId, RosterBody, Signed};
use serde::{Deserialize, Serialize};

use crate::{Store, StoreError, Thread, messages::damaged};

/// Local number of a group.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub struct GroupKey(pub(crate) i64);

/// Our relationship to a group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GroupStatus {
    /// Waiting for the user to accept or decline.
    Invited,
    /// We are a member.
    Active,
    /// We left.
    Left,
    /// The admin removed us.
    Removed,
}

/// What is stored about a group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Group {
    /// Shared identifier.
    pub id: GroupId,
    /// Our status.
    pub status: GroupStatus,
    /// Latest roster. Verify it before storing it here.
    pub roster: Signed<RosterBody>,
    /// Identity keys the admin has invited and not heard from (admin only).
    pub invited: Vec<[u8; 32]>,
    /// When we joined, Unix seconds.
    pub joined_ts: Option<u64>,
}

impl Store {
    /// All groups, oldest first.
    pub fn groups(&self) -> Result<Vec<(GroupKey, Group)>, StoreError> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT id, data FROM groups ORDER BY id")?;
        let mut rows = stmt.query([])?;
        let mut groups = Vec::new();
        while let Some(row) = rows.next()? {
            let key: i64 = row.get(0)?;
            let sealed = row.get_ref(1)?.as_blob().map_err(damaged)?;
            let group = self.unseal(&format!("groups/{key}"), sealed)?;
            groups.push((GroupKey(key), group));
        }
        Ok(groups)
    }

    /// One group.
    pub fn group(&self, key: GroupKey) -> Result<Group, StoreError> {
        let mut groups = self.groups()?.into_iter();
        let found = groups.find(|(k, _)| *k == key);
        found.map(|(_, group)| group).ok_or(StoreError::NotFound)
    }

    /// Find a group by its shared identifier.
    pub fn group_by_id(&self, id: &GroupId) -> Result<Option<(GroupKey, Group)>, StoreError> {
        Ok(self.groups()?.into_iter().find(|(_, g)| g.id == *id))
    }

    /// Add a group, or replace what is stored under the same identifier.
    pub fn save_group(&mut self, group: &Group) -> Result<GroupKey, StoreError> {
        if let Some((key, _)) = self.group_by_id(&group.id)? {
            self.update_sealed("groups", key.0, group)?;
            return Ok(key);
        }
        Ok(GroupKey(self.insert_sealed("groups", group)?))
    }

    /// Delete a group and its messages.
    pub fn delete_group(&mut self, key: GroupKey) -> Result<(), StoreError> {
        self.atomic(|s| {
            s.delete_thread(Thread::Group(key))?;
            let sql = "DELETE FROM groups WHERE id = ?1";
            match s.conn.execute(sql, [key.0])? {
                0 => Err(StoreError::NotFound),
                _ => Ok(()),
            }
        })
    }
}
