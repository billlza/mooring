// SPDX-License-Identifier: GPL-3.0-or-later

//! [`Request`]: everything the Mac can ask an agent (design §11.1).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::macros::closed_enum;
use crate::{
    AgentError, BlobLen, BundleHeader, ClearableHold, EventSeq, GateReason, Generation,
    MacReportV1, Restarts, Role, SeriesRange, Sha256Hex, ShutdownReason, SshEd25519Key, TargetHost,
    UsageMonth,
};

/// One request: the JSON line on the agent's stdin, as the agent reads it.
///
/// `PutBlob` is the one request whose line is followed by a payload, so it is
/// kept apart from the [`LineRequest`]s: [`crate::write_request`] takes only
/// a `LineRequest`, and only [`crate::write_put_blob`] writes a `PutBlob`,
/// with its payload. On the wire the two levels are invisible: `PutBlob` is
/// `{"PutBlob":{…}}` and every other request is encoded as its
/// `LineRequest`.
///
/// The encodings of `Hello`, `HaveBlobs`, `PutBlob`, `ActivateAgent` and
/// `Confirm` are the frozen upgrade core: they never change across protocol
/// versions, so any Mac release can upload and activate any agent. They are
/// pinned byte for byte by golden tests.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Request {
    /// Frozen. Store a blob; exactly `len` raw bytes follow the line.
    PutBlob {
        /// The digest the payload must hash to.
        sha256: Sha256Hex,
        /// The payload length.
        len: BlobLen,
    },
    /// Every other request: one line with nothing after it.
    #[serde(untagged)]
    Line(LineRequest),
}

impl From<LineRequest> for Request {
    fn from(line: LineRequest) -> Self {
        Self::Line(line)
    }
}

/// Every request except `PutBlob`: one JSON line, which
/// [`crate::write_request`] writes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum LineRequest {
    /// Frozen. Report the agent and host ([`crate::HelloInfo`]).
    Hello,
    /// Frozen. Which of these blobs are already stored?
    HaveBlobs {
        /// The blobs the Mac is about to need.
        blobs: BTreeSet<Sha256Hex>,
    },
    /// Frozen. Self-test the stored agent blob `sha`, switch the forced
    /// command to it and arm the 120 s revert timer.
    ActivateAgent {
        /// The new agent's digest.
        sha: Sha256Hex,
    },
    /// Frozen. Confirm the change awaiting confirmation under `generation`,
    /// from a new SSH session (which proves the change kept SSH working).
    Confirm {
        /// The generation reported by `AwaitingConfirm`.
        generation: Generation,
    },
    /// Bootstrap role only. Install packages, users, units, the host
    /// profile and the role-restricted `authorized_keys`, and regenerate the
    /// SSH host key.
    Bootstrap {
        /// The digest the running agent binary must have.
        expected_agent_sha: Sha256Hex,
        /// The bootstrap key itself, which keeps a line restricted to the
        /// bootstrap role until `RevokeBootstrap`: sshd does not tell the
        /// agent which key logged in, and every other line goes.
        bootstrap_pubkey: SshEd25519Key,
        /// The operations key to authorise.
        ops_pubkey: SshEd25519Key,
    },
    /// Remove the bootstrap key's `authorized_keys` line.
    RevokeBootstrap,
    /// Launch a transaction installing `bundle` (§11.2), restarting what it
    /// needs only as `restarts` allows (§13.6; protocol 3).
    Apply {
        /// The bundle's header.
        bundle: Box<BundleHeader>,
        /// Whether the transaction may restart what serves users.
        restarts: Restarts,
    },
    /// Report the state of the transaction for `generation`.
    TxnStatus {
        /// The transaction's generation.
        generation: Generation,
    },
    /// Revert the change awaiting confirmation now, exactly as the confirm
    /// timer would.
    Rollback,
    /// Report the node status ([`crate::StatusV1`]).
    Status,
    /// Ops only: inspect the actual watch process, without changing it.
    WatchRuntime,
    /// Ops only: restart a stale watch after a confirmed agent upgrade,
    /// then verify the actual executable. Holds and halt are preserved.
    RefreshWatch {
        /// The answering and running watch agent must match this digest.
        expected_agent_sha: Sha256Hex,
    },
    /// Report one month of accounting ([`crate::UsageV1`]).
    Usage {
        /// The month.
        month: UsageMonth,
    },
    /// Report the usage of every bin of a range ([`crate::UsageSeriesV1`]).
    /// On the wire the range is `{"from", "to", "resolution"}`.
    UsageSeries(SeriesRange),
    /// Report the journal from event `since` on ([`crate::EventsV1`]).
    Events {
        /// The first event number wanted: the last one read plus one, or
        /// [`EventSeq::FIRST`].
        since: EventSeq,
    },
    /// Measure a candidate REALITY target ([`crate::TargetFacts`]).
    TargetCheck {
        /// The target's name.
        host: TargetHost,
        /// The stored Xray blob that runs `xray tls ping`: a node is checked
        /// before its first `Apply`, when no generation holds an Xray yet.
        xray: Sha256Hex,
    },
    /// Close the gate and record a hold. There is no way to open it. The
    /// viewer role may send it for [`GateReason::Operator`] only
    /// ([`Role::may_close_gate_for`]).
    GateSet {
        /// Why.
        reason: GateReason,
    },
    /// Clear a hold that only an explicit request clears.
    ClearHold {
        /// The hold.
        hold: ClearableHold,
    },
    /// Halt the node: write the halt marker, close the gate, stop both
    /// engines.
    Shutdown {
        /// Why.
        reason: ShutdownReason,
    },
    /// Remove the halt marker and start the engines on the current
    /// generation, which must be `config_generation`.
    Resume {
        /// The generation the operator expects to be current.
        config_generation: Generation,
    },
    /// Store the Mac's latest report ([`MacReportV1`]) for remote viewers,
    /// replacing the one stored before. On the wire it is the report
    /// itself.
    PutMacReport(Box<MacReportV1>),
    /// Report the stored Mac report ([`crate::StoredMacReport`]); with none
    /// stored the agent answers [`AgentError::MacReportMissing`].
    MacReport,
    /// Report the users cut on the node and its abuse records from record
    /// `since` on ([`crate::AbuseRecordsV1`], design §11.8).
    AbuseRecords {
        /// The first record number wanted: the last one read plus one, or
        /// [`crate::AbuseSeq::FIRST`].
        since: crate::AbuseSeq,
    },
    /// Cut a user on the node at once, as the guard's own cut does, and
    /// record it as the operator's (design §11.8). A user already cut stays
    /// cut and nothing new is recorded.
    AbuseCut {
        /// The user, by the id the node knows.
        user: crate::OpaqueUserId,
    },
    /// Lift a user's cut and record it. A user who is not cut is answered
    /// with nothing recorded.
    AbuseClear {
        /// The user.
        user: crate::OpaqueUserId,
    },
}

closed_enum! {
    /// The variant of a [`Request`], without its data.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
    pub enum RequestKind {
        /// [`LineRequest::Hello`].
        Hello,
        /// [`LineRequest::HaveBlobs`].
        HaveBlobs,
        /// [`Request::PutBlob`].
        PutBlob,
        /// [`LineRequest::ActivateAgent`].
        ActivateAgent,
        /// [`LineRequest::Confirm`].
        Confirm,
        /// [`LineRequest::Bootstrap`].
        Bootstrap,
        /// [`LineRequest::RevokeBootstrap`].
        RevokeBootstrap,
        /// [`LineRequest::Apply`].
        Apply,
        /// [`LineRequest::TxnStatus`].
        TxnStatus,
        /// [`LineRequest::Rollback`].
        Rollback,
        /// [`LineRequest::Status`].
        Status,
        /// [`LineRequest::WatchRuntime`].
        WatchRuntime,
        /// [`LineRequest::RefreshWatch`].
        RefreshWatch,
        /// [`LineRequest::Usage`].
        Usage,
        /// [`LineRequest::UsageSeries`].
        UsageSeries,
        /// [`LineRequest::Events`].
        Events,
        /// [`LineRequest::TargetCheck`].
        TargetCheck,
        /// [`LineRequest::GateSet`].
        GateSet,
        /// [`LineRequest::ClearHold`].
        ClearHold,
        /// [`LineRequest::Shutdown`].
        Shutdown,
        /// [`LineRequest::Resume`].
        Resume,
        /// [`LineRequest::PutMacReport`].
        PutMacReport,
        /// [`LineRequest::MacReport`].
        MacReport,
        /// [`LineRequest::AbuseRecords`].
        AbuseRecords,
        /// [`LineRequest::AbuseCut`].
        AbuseCut,
        /// [`LineRequest::AbuseClear`].
        AbuseClear,
    }
}

impl RequestKind {
    /// Whether the request belongs to the frozen upgrade core.
    pub const fn is_frozen_core(self) -> bool {
        matches!(
            self,
            Self::Hello | Self::HaveBlobs | Self::PutBlob | Self::ActivateAgent | Self::Confirm
        )
    }
}

impl Request {
    /// The variant, without its data.
    pub const fn kind(&self) -> RequestKind {
        match self {
            Self::PutBlob { .. } => RequestKind::PutBlob,
            Self::Line(line) => line.kind(),
        }
    }

    /// Checks that `role` may send this request: first its kind
    /// ([`Role::permits`], else [`AgentError::RoleNotPermitted`]), then,
    /// for `GateSet`, its reason ([`Role::may_close_gate_for`], else
    /// [`AgentError::GateReasonNotPermitted`]). The agent applies it before
    /// acting.
    pub const fn authorize(&self, role: Role) -> Result<(), AgentError> {
        let request = self.kind();
        if !role.permits(request) {
            return Err(AgentError::RoleNotPermitted { role, request });
        }
        match self {
            Self::Line(LineRequest::GateSet { reason }) if !role.may_close_gate_for(*reason) => {
                Err(AgentError::GateReasonNotPermitted {
                    role,
                    reason: *reason,
                })
            }
            Self::PutBlob { .. } | Self::Line(_) => Ok(()),
        }
    }
}

impl LineRequest {
    /// The variant, without its data.
    pub const fn kind(&self) -> RequestKind {
        match self {
            Self::Hello => RequestKind::Hello,
            Self::HaveBlobs { .. } => RequestKind::HaveBlobs,
            Self::ActivateAgent { .. } => RequestKind::ActivateAgent,
            Self::Confirm { .. } => RequestKind::Confirm,
            Self::Bootstrap { .. } => RequestKind::Bootstrap,
            Self::RevokeBootstrap => RequestKind::RevokeBootstrap,
            Self::Apply { .. } => RequestKind::Apply,
            Self::TxnStatus { .. } => RequestKind::TxnStatus,
            Self::Rollback => RequestKind::Rollback,
            Self::Status => RequestKind::Status,
            Self::WatchRuntime => RequestKind::WatchRuntime,
            Self::RefreshWatch { .. } => RequestKind::RefreshWatch,
            Self::Usage { .. } => RequestKind::Usage,
            Self::UsageSeries(_) => RequestKind::UsageSeries,
            Self::Events { .. } => RequestKind::Events,
            Self::TargetCheck { .. } => RequestKind::TargetCheck,
            Self::GateSet { .. } => RequestKind::GateSet,
            Self::ClearHold { .. } => RequestKind::ClearHold,
            Self::Shutdown { .. } => RequestKind::Shutdown,
            Self::Resume { .. } => RequestKind::Resume,
            Self::PutMacReport(_) => RequestKind::PutMacReport,
            Self::MacReport => RequestKind::MacReport,
            Self::AbuseRecords { .. } => RequestKind::AbuseRecords,
            Self::AbuseCut { .. } => RequestKind::AbuseCut,
            Self::AbuseClear { .. } => RequestKind::AbuseClear,
        }
    }
}
