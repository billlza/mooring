// SPDX-License-Identifier: GPL-3.0-or-later

//! `watch.json`: the per-generation settings of `mooring-watch`, in the
//! agent protocol's own closed type ([`WatchConfig`]).

use mooring_agent_proto::{AbuseGuardVersion, Inbound, TargetHost, WatchConfig, WatchTarget};
use mooring_model::node::Node;
use mooring_model::target::TargetSpec;

use super::served::{Identity, Served, opaque};
use crate::error::{RenderError, WireField};

/// Builds `watch.json` for `node` with its REALITY `target`, the
/// accounting emails of the identities it `served`, written as `xray.json`
/// writes them, the abuse guard its rules carry, and the users the guard
/// covers: those with a way out of their own (`user_exits`, design §11.8).
pub(crate) fn config(
    node: &Node,
    target: &TargetSpec,
    served: &[Served],
) -> Result<WatchConfig, RenderError> {
    let keepalive_secs = node.wg.keepalive.non_zero_seconds();
    let host = TargetHost::new(target.host().as_str()).map_err(|_| RenderError::WireValue {
        field: WireField::TargetHost(node.id.clone()),
    })?;
    let emails = served
        .iter()
        .flat_map(|served| {
            Inbound::ALL
                .iter()
                .map(|inbound| served.identity.email(*inbound))
        })
        .collect::<Result<_, RenderError>>()?;
    Ok(WatchConfig {
        keepalive_secs,
        target: WatchTarget {
            host,
            ipv4: target.ipv4().get(),
        },
        abuse_guard: AbuseGuardVersion::CURRENT,
        guarded_users: served
            .iter()
            .filter_map(|entry| match &entry.identity {
                Identity::User(user) if entry.guarded => Some(opaque(user)),
                _ => None,
            })
            .collect::<Result<_, _>>()?,
        emails,
    })
}
