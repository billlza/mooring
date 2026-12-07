// SPDX-License-Identifier: GPL-3.0-or-later

//! Spare users on the Mac (design §13.6): user ids drawn ahead of need,
//! each with its credentials on the nodes, so that `user add` changes
//! nothing a node's engines read only at their start. `user add` takes the
//! spare with the lowest id ([`new_user`]); the nightly apply job keeps
//! [`SPARE_USERS`] ready, inside its window ([`top_up`]), where the restart
//! their first apply needs is expected.

use std::collections::{BTreeMap, BTreeSet};

use mooring_keys::credentials;
use mooring_model::node::NodeLifecycle;
use mooring_model::secret::SecretEntry;
use mooring_model::{Deployment, NodeId, SPARE_USERS, SpareUser, UserId, UserNodePublic};

use crate::error::LocalError;

/// The most ids `user add` draws for a user whose source address inside
/// the nodes no user has (design §11.8): with 131,070 addresses and a few
/// users, a working random source needs a second draw about once in tens
/// of thousands of users.
const USER_ID_DRAWS: usize = 16;

/// A random user id whose source address inside the nodes
/// ([`mooring_agent_proto::user_source`]) no user of `deployment` has,
/// whatever their status, so the renderer never meets two served users
/// sharing one (`UserSourceCollision`).
fn fresh_user_id(deployment: &Deployment, pending: &[SpareUser]) -> Result<UserId, LocalError> {
    fresh_user_id_from(deployment, pending, || {
        credentials::user_id().map_err(LocalError::Keys)
    })
}

/// Draw an id whose routed source is free across existing users, reserved
/// spares and the other spares drawn in the same uncommitted top-up.
pub(crate) fn fresh_user_id_from(
    deployment: &Deployment,
    pending: &[SpareUser],
    mut draw: impl FnMut() -> Result<UserId, LocalError>,
) -> Result<UserId, LocalError> {
    let taken = deployment
        .users()
        .keys()
        .chain(deployment.spares().keys())
        .chain(pending.iter().map(|spare| &spare.id))
        .map(source)
        .collect::<Result<BTreeSet<_>, _>>()?;
    for _ in 0..USER_ID_DRAWS {
        let id = draw()?;
        if !deployment.forgotten().contains_key(&id) && !taken.contains(&source(&id)?) {
            return Ok(id);
        }
    }
    Err(LocalError::NoFreeUserSource)
}

fn source(user: &UserId) -> Result<std::net::Ipv4Addr, LocalError> {
    mooring_agent_proto::OpaqueUserId::new(user.as_str())
        .map(|opaque| mooring_agent_proto::user_source(&opaque))
        .map_err(|_| LocalError::NoFreeUserSource)
}

/// Spares drawn by versions before per-user source addresses may collide.
/// Keep the lowest usable ID, leaving every assigned user's identity intact.
fn usable_spares(deployment: &Deployment) -> Result<Vec<&SpareUser>, LocalError> {
    let mut taken = deployment
        .users()
        .keys()
        .map(source)
        .collect::<Result<BTreeSet<_>, _>>()?;
    let mut spares = Vec::new();
    for spare in deployment.spares().values() {
        if taken.insert(source(&spare.id)?) {
            spares.push(spare);
        }
    }
    Ok(spares)
}

/// The nodes a new identity gets credentials on: every node planned,
/// adopted or applied, none retiring. `user add` has always given a user
/// credentials on exactly these, so that the user holds every node it can
/// be served by.
pub(crate) fn eligible(deployment: &Deployment) -> impl Iterator<Item = &NodeId> {
    deployment
        .nodes()
        .values()
        .filter(|node| {
            matches!(
                node.lifecycle,
                NodeLifecycle::Planned
                    | NodeLifecycle::Adopted { .. }
                    | NodeLifecycle::Applied { .. }
            )
        })
        .map(|node| &node.id)
}

/// Fresh credentials for identity `id` on `node`, kept under `id`: a short
/// id, a VLESS UUID, a Hysteria 2 password and a loopback UUID.
fn mint(id: &UserId, node: &NodeId) -> Result<(UserNodePublic, [SecretEntry; 3]), LocalError> {
    let public = UserNodePublic {
        short_id: credentials::short_id().map_err(LocalError::Keys)?,
    };
    let secrets = [
        SecretEntry::UserVlessUuid(
            id.clone(),
            node.clone(),
            credentials::credential_uuid().map_err(LocalError::Keys)?,
        ),
        SecretEntry::UserHy2Password(
            id.clone(),
            node.clone(),
            credentials::password().map_err(LocalError::Keys)?,
        ),
        SecretEntry::UserLoopUuid(
            id.clone(),
            node.clone(),
            credentials::credential_uuid().map_err(LocalError::Keys)?,
        ),
    ];
    Ok((public, secrets))
}

/// A new user's id and credentials, before it is added.
#[derive(Debug)]
pub(crate) struct NewUser {
    /// Its id: the spare's it takes, or a fresh one.
    pub(crate) id: UserId,
    /// Whether it takes the spare with its id.
    pub(crate) takes_spare: bool,
    /// Number of distinct, usable spares left after this selection.
    pub(crate) remaining_spares: usize,
    /// Its credentials on each eligible node.
    pub(crate) per_node: BTreeMap<NodeId, UserNodePublic>,
    /// The secrets minted for it: on every node without a spare, else on
    /// the nodes the spare held none on.
    pub(crate) secrets: Vec<SecretEntry>,
    /// The nodes it holds fresh credentials on.
    pub(crate) fresh: BTreeSet<NodeId>,
}

/// The user `user add` adds to `deployment`: the spare with the lowest id,
/// with its credentials on each eligible node and fresh ones on any it
/// lacks (a node planned since the spare was drawn), or, with no spare
/// ready, a fresh id with fresh credentials on every eligible node. The
/// spare's credentials on a node no longer eligible (one retiring) are left
/// out, so the store deletes them.
pub(crate) fn new_user(deployment: &Deployment) -> Result<NewUser, LocalError> {
    let available = usable_spares(deployment)?;
    let spare = available.first().copied();
    let id = match spare {
        Some(spare) => spare.id.clone(),
        None => fresh_user_id(deployment, &[])?,
    };
    let mut new = NewUser {
        id,
        takes_spare: spare.is_some(),
        remaining_spares: available.len().saturating_sub(1),
        per_node: BTreeMap::new(),
        secrets: Vec::new(),
        fresh: BTreeSet::new(),
    };
    for node in eligible(deployment) {
        let held = spare.and_then(|spare| spare.per_node.get(node));
        let public = match held {
            Some(public) => *public,
            None => {
                let (public, secrets) = mint(&new.id, node)?;
                new.secrets.extend(secrets);
                new.fresh.insert(node.clone());
                public
            }
        };
        new.per_node.insert(node.clone(), public);
    }
    Ok(new)
}

/// The nightly top-up of a deployment's spare users.
#[derive(Debug)]
pub(crate) struct TopUp {
    /// Every spare user, as the top-up leaves them.
    pub(crate) spares: Vec<SpareUser>,
    /// The secrets minted.
    pub(crate) secrets: Vec<SecretEntry>,
    /// How many spare users it draws.
    pub(crate) drawn: usize,
    /// How many credentials it gives spares already drawn, one per spare
    /// and node.
    pub(crate) credentials: usize,
}

/// The top-up of `deployment`: each spare given credentials on every
/// eligible node it lacks them on, then new spares drawn, with credentials
/// on every eligible node, until [`SPARE_USERS`] are ready. `None` when
/// there is nothing to do, so that a run that changes nothing leaves the
/// generation as it is. A spare's credentials on a node no longer eligible
/// stay until the node is released.
pub(crate) fn top_up(deployment: &Deployment) -> Result<Option<TopUp>, LocalError> {
    let nodes: Vec<&NodeId> = eligible(deployment).collect();
    let mut secrets = Vec::new();
    let mut give = |spare: &mut SpareUser| -> Result<usize, LocalError> {
        let mut given = 0;
        for node in &nodes {
            if !spare.per_node.contains_key(*node) {
                let (public, minted) = mint(&spare.id, node)?;
                spare.per_node.insert((*node).clone(), public);
                secrets.extend(minted);
                given += 1;
            }
        }
        Ok(given)
    };
    let mut spares = Vec::new();
    let mut credentials_given = 0;
    for spare in usable_spares(deployment)? {
        let mut spare = spare.clone();
        credentials_given += give(&mut spare)?;
        spares.push(spare);
    }
    let mut drawn = 0;
    while spares.len() < SPARE_USERS {
        let mut spare = SpareUser {
            id: fresh_user_id(deployment, &spares)?,
            per_node: BTreeMap::new(),
        };
        give(&mut spare)?;
        spares.push(spare);
        drawn += 1;
    }
    Ok((drawn > 0 || credentials_given > 0).then_some(TopUp {
        spares,
        secrets,
        drawn,
        credentials: credentials_given,
    }))
}
