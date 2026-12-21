//! Admin-signed group membership.

use std::collections::HashSet;

use gl_proto::{GroupId, MAX_GROUP_MEMBERS, RosterBody, RosterMember, Signed};

use crate::{CryptoError, Identity, PeerKeys, card::valid_name, identity::verify};

const ROSTER_LABEL: &str = "sign/roster";

/// A roster whose signatures and rules have been checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Roster {
    body: RosterBody,
    keys: Vec<PeerKeys>,
}

impl Roster {
    /// Sign a roster as its admin.
    pub fn sign(admin: &Identity, body: &RosterBody) -> Result<Signed<RosterBody>, CryptoError> {
        if body.admin != admin.keys().bundle().verify_key {
            return Err(CryptoError::BadRoster("signer is not the admin"));
        }
        check(body)?;
        admin.sign(ROSTER_LABEL, body)
    }

    /// Verify the roster in an invitation sent by `admin`.
    pub fn verify_invite(
        signed: &Signed<RosterBody>,
        admin: &PeerKeys,
    ) -> Result<Self, CryptoError> {
        let signer = &admin.bundle().verify_key;
        let body = verify(ROSTER_LABEL, signer, signed)?;
        if body.admin != *signer {
            return Err(CryptoError::BadRoster("signer is not the admin"));
        }
        let keys = check(&body)?;
        Ok(Self { body, keys })
    }

    /// Verify an update to a group we already know: same group, same admin,
    /// newer epoch.
    pub fn verify_update(
        signed: &Signed<RosterBody>,
        admin: &PeerKeys,
        group: &GroupId,
        current_epoch: u64,
    ) -> Result<Self, CryptoError> {
        let roster = Self::verify_invite(signed, admin)?;
        if roster.body.group != *group {
            return Err(CryptoError::BadRoster("different group"));
        }
        if roster.body.epoch <= current_epoch {
            return Err(CryptoError::BadRoster("stale epoch"));
        }
        Ok(roster)
    }

    /// The verified contents.
    pub fn body(&self) -> &RosterBody {
        &self.body
    }

    /// Members with their verified keys.
    pub fn members(&self) -> impl Iterator<Item = (&RosterMember, &PeerKeys)> {
        self.body.members.iter().zip(&self.keys)
    }
}

fn check(body: &RosterBody) -> Result<Vec<PeerKeys>, CryptoError> {
    if body.members.len() > MAX_GROUP_MEMBERS {
        return Err(CryptoError::BadRoster("too many members"));
    }
    if !valid_name(&body.name) || !body.members.iter().all(|m| valid_name(&m.name)) {
        return Err(CryptoError::BadRoster("invalid name"));
    }
    let keys: Vec<PeerKeys> = body
        .members
        .iter()
        .map(|m| PeerKeys::verify(&m.bundle))
        .collect::<Result<_, _>>()?;
    let unique: HashSet<_> = keys.iter().map(|k| k.bundle().verify_key).collect();
    if unique.len() != keys.len() {
        return Err(CryptoError::BadRoster("duplicate member"));
    }
    if !unique.contains(&body.admin) {
        return Err(CryptoError::BadRoster("admin is not a member"));
    }
    Ok(keys)
}
