// SPDX-License-Identifier: GPL-3.0-or-later

//! The store's typed error taxonomy (design §14, domain `store`).

use std::collections::BTreeSet;
use std::fmt;
use std::io;
use std::path::PathBuf;

use mooring_model::collections::NonEmpty;
use mooring_model::counters::{ConfigGeneration, RuntimeRevision};
use mooring_model::error::ModelError;
use mooring_model::ids::{NodeId, UserId};
use mooring_model::node::LifecycleStage;
use mooring_model::secret::SecretRef;
use mooring_model::user::UserStatus;

use crate::allowed_networks::AllowedNetworksFault;
use crate::router_pin::RouterPinFault;
use crate::secrets::SecretStoreError;
use mooring_model::kinds;

/// Declares [`IoOp`] from one list of its operations, each with the
/// description an `Io` error gives it ("failed to …"), and, for the tests,
/// every operation from the same list, so that none is left out of them.
macro_rules! io_ops {
    ($( $(#[$doc:meta])* $variant:ident => $description:literal, )+) => {
        /// The filesystem operation that failed.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum IoOp {
            $( $(#[$doc])* $variant, )+
        }

        #[cfg(test)]
        impl IoOp {
            /// Every operation, in declaration order.
            pub(crate) const ALL: &'static [Self] = &[ $( Self::$variant, )+ ];
        }

        impl fmt::Display for IoOp {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(match self {
                    $( Self::$variant => $description, )+
                })
            }
        }
    };
}

io_ops! {
    /// Opening or creating `state.lock`.
    OpenLock => "open the lock file",
    /// Checking whether `state.json` exists.
    InspectState => "inspect the state file",
    /// Reading `state.json`.
    ReadState => "read the state file",
    /// Removing a temporary file left behind by an interrupted write.
    RemoveStaleTemp => "remove a stale temporary file",
    /// Creating a temporary file.
    CreateTemp => "create a temporary file",
    /// Writing a temporary file.
    WriteTemp => "write a temporary file",
    /// Flushing a temporary file to stable storage.
    SyncTemp => "sync a temporary file",
    /// Renaming a temporary file over its target.
    Rename => "rename a temporary file into place",
    /// Opening the store directory.
    OpenDir => "open the store directory",
    /// Flushing the store directory to stable storage.
    SyncDir => "sync the store directory",
    /// Opening or reading the router identity file.
    ReadRouterPin => "read the router identity file",
    /// Opening or reading the allowed-networks file.
    ReadAllowedNetworks => "read the allowed-networks file",
    /// Opening or reading the exit's latch.
    ReadLatch => "read the exit's latch",
    /// Removing the exit's latch.
    RemoveLatch => "remove the exit's latch",
    /// Opening or reading the daemon's record of the SIM's network.
    ReadSimNetwork => "read the record of the SIM's network",
    /// Opening or reading the SIM meter's document, or inspecting the
    /// usage directory to read it.
    ReadSimMeter => "read the SIM meter",
    /// Reading the daemon-owned per-user usage document.
    ReadUserUsage => "read collected user usage",
    /// Creating or inspecting the usage directory, to write the meter.
    CreateUsageDir => "create the usage directory",
    /// Creating or inspecting the radio history's directory, to append to
    /// a day file.
    CreateRadioDir => "create the radio directory",
    /// Opening, inspecting or creating a radio history day file, or
    /// inspecting the radio directory to read one.
    OpenRadioDay => "open a radio history day file",
    /// Reading a radio history day file.
    ReadRadioDay => "read a radio history day file",
    /// Writing, truncating or flushing a radio history day file.
    WriteRadioDay => "write a radio history day file",
    /// Inspecting the radio directory or listing its day files, to prune
    /// them.
    ListRadioDays => "list the radio history's day files",
    /// Removing a radio history day file.
    RemoveRadioDay => "remove a radio history day file",
    /// Creating or inspecting a level of the event journals' directory, to
    /// append to a day file.
    CreateEventsDir => "create the event journal directory",
    /// Opening, inspecting or creating an event journal day file, or
    /// inspecting a level of its directory to read one.
    OpenEventsDay => "open an event journal day file",
    /// Reading an event journal day file.
    ReadEventsDay => "read an event journal day file",
    /// Writing, truncating or flushing an event journal day file.
    WriteEventsDay => "write an event journal day file",
    /// Inspecting a level of the event journals' directory, or listing its
    /// day files or its nodes.
    ListEventsDays => "list the event journals' day files",
    /// Removing an event journal day file.
    RemoveEventsDay => "remove an event journal day file",
    /// Opening or reading the payment ledger, or inspecting its directory
    /// to read it.
    ReadPaymentLedger => "read the payment ledger",
    /// Reading the final live payment-page receipt.
    ReadPaymentCoverage => "read payment coverage",
    /// Creating or inspecting the payments directory, to write the ledger.
    CreatePaymentsDir => "create the payments directory",
    /// Opening or reading the payment pull's settings.
    ReadPaymentPull => "read the payment pull's settings",
    /// Opening or reading the daemon's record of pending applies.
    ReadPendingApplies => "read the record of pending applies",
    /// Opening or reading the daemon's record of direct-probe round trips.
    ReadRoundTrips => "read the record of direct-probe round trips",
    /// Opening or reading the Mac's copy of the nodes' abuse records, or
    /// inspecting the abuse directory to read it.
    ReadAbuseRecords => "read the abuse records",
    /// Creating or inspecting the abuse directory, to update the records.
    CreateAbuseDir => "create the abuse directory",
}

/// What is wrong with a radio history day file. `Copy`: no fault holds a
/// byte of the file. (Something other than a regular file where a day file
/// belongs is no fault of a day file: it is [`StoreError::NotRegularFile`],
/// as for every store file.)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RadioHistoryFault {
    /// The file is, or an append would make it, larger than the day bound.
    TooLarge,
}

impl fmt::Display for RadioHistoryFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => write!(
                f,
                "it is larger than {} bytes",
                crate::radio_history::MAX_RADIO_DAY_BYTES
            ),
        }
    }
}

/// A secret that could not be deleted after the state stopped referencing it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanupFailure {
    /// The secret that is now orphaned.
    pub secret_ref: SecretRef,
    /// Why deleting it failed.
    pub error: SecretStoreError,
}

/// A state or secret store operation failed.
///
/// Unless a variant says otherwise, nothing was committed: `state.json` is
/// unchanged. Errors never carry secret material; the state holds none.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// A filesystem operation failed.
    #[error("failed to {op} at {}", path.display())]
    Io {
        /// The operation.
        op: IoOp,
        /// The file or directory it acted on.
        path: PathBuf,
        /// The operating system's error.
        #[source]
        source: io::Error,
    },
    /// The exclusive or shared lock on `state.lock` could not be taken.
    #[error("failed to lock {}", path.display())]
    Lock {
        /// The lock file.
        path: PathBuf,
        /// The operating system's error.
        #[source]
        source: io::Error,
    },
    /// `state.json` does not exist yet.
    #[error("no state at {}; initialise the store first", path.display())]
    NotInitialized {
        /// The missing state file.
        path: PathBuf,
    },
    /// `state.json` already exists, so the store cannot be initialised again.
    #[error("state already exists at {}", path.display())]
    AlreadyInitialized {
        /// The existing state file.
        path: PathBuf,
    },
    /// `state.json` is not a valid state document of a version this build reads.
    #[error("state file {} is corrupt", path.display())]
    StateCorrupt {
        /// The state file.
        path: PathBuf,
        /// Why parsing or validation failed.
        #[source]
        source: serde_json::Error,
    },
    /// `state.json` was written by a newer build; it is never downgraded.
    #[error("state version {found} is newer than version {newest}, the newest this build reads")]
    DowngradeRefused {
        /// The version found on disk.
        found: u32,
        /// The newest version this build reads and writes.
        newest: u32,
    },
    /// A migration step could not lift the state to the next version; the
    /// document on disk is valid for its own version and unchanged.
    ///
    /// In this build `V1 → V2` fails with `StopPolicyUnchosen` for a
    /// version-1 SIM policy without a hard stop, which the lifted policy
    /// cannot keep (`mooring_model::v1`), and for a version-1 document that
    /// breaks a rule version 2 added; every explicit hard stop lifts. `V2 →
    /// V3` fails only for a revocation in the calendar's last month, whose
    /// nodes' records have no expiry inside the calendar.
    #[error("migrating the state from version {from} to {to} failed")]
    MigrationFailed {
        /// The version the step started from.
        from: u32,
        /// The version the step targets.
        to: u32,
        /// Why the step failed.
        #[source]
        source: ModelError,
    },
    /// The Mac's clock reads before 1970, so the lift of an older state
    /// cannot be dated (design §7, `Revoked{since}`); nothing is read or
    /// written.
    #[error("the Mac's clock reads before 1970, so the state cannot be lifted to version {to}")]
    Clock {
        /// The version the lift targets.
        to: u32,
    },
    /// The state could not be serialised.
    #[error("failed to encode a document for the store")]
    Encode {
        /// The serialiser's error.
        #[source]
        source: serde_json::Error,
    },
    /// The configuration generation changed since the caller read the state.
    #[error("config generation is {found}, expected {expected}; re-read the state and retry")]
    GenerationConflict {
        /// The generation the caller read.
        expected: ConfigGeneration,
        /// The generation on disk.
        found: ConfigGeneration,
    },
    /// The runtime revision changed since the caller read the state.
    #[error("runtime revision is {found}, expected {expected}; re-read the state and retry")]
    RevisionConflict {
        /// The revision the caller read.
        expected: RuntimeRevision,
        /// The revision on disk.
        found: RuntimeRevision,
    },
    /// A counter cannot be bumped any further.
    #[error("a state counter cannot be bumped")]
    CounterOverflow {
        /// The counter's overflow error.
        #[source]
        source: ModelError,
    },
    /// The change edited the configuration generation, which only the store sets.
    #[error("the change set config generation {returned}; only the store bumps it from {received}")]
    GenerationEdited {
        /// The generation the change received.
        received: ConfigGeneration,
        /// The generation the change returned.
        returned: ConfigGeneration,
    },
    /// The change set, replaced or lowered a node's confirmed generation,
    /// which only a `Bookkeeping::Applied` record sets (design §7). Moving
    /// a node on from `Applied` is not such an edit; moving it back to an
    /// earlier stage is `NodeLifecycleEdited`.
    #[error(
        "the change edited node {node}'s confirmed generation; only a Bookkeeping::Applied record sets it"
    )]
    AppliedEdited {
        /// The node whose confirmed generation the change edited.
        node: NodeId,
    },
    /// The change moved a node back to an earlier lifecycle stage, moved a
    /// planned node anywhere but to `Adopted`, or removed a node
    /// (`LifecycleStage::may_change_to`; design §7). A node only moves on,
    /// and retired nodes stay, so the id of a node that may have served is
    /// never reused: the usage collector takes a node it sees planned or
    /// adopted to have counted no client's bytes. A planned node is never
    /// retired, since the usage figures need records from every node past
    /// `Planned`: only the record `Bookkeeping::PlanCancelled` removes a
    /// node, and only a planned one. A move back into `Applied` is
    /// `AppliedEdited`. `to` is `None` when the change removed the node.
    #[error(
        "the change moved node {node} from {from:?} to {to:?}; a node's lifecycle only moves forward, a planned node only to adopted, and a configuration change removes no node"
    )]
    NodeLifecycleEdited {
        /// The node.
        node: NodeId,
        /// The node's stage before the change.
        from: LifecycleStage,
        /// The stage the change left; `None` if it removed the node.
        to: Option<LifecycleStage>,
    },
    /// The change moved a user's status outside the user transitions
    /// (`User::suspend`, `resume`, `revoke`; design §7), or removed a user
    /// who still holds credentials or is pending revocation: a revocation
    /// in progress settles only through `Bookkeeping` and never goes back.
    /// `to` is `None` when the change removed the user.
    #[error(
        "the change moved user {user} from {from:?} to {to:?}; a status changes only by suspend, resume and revoke, a revocation settles only through Bookkeeping, and a user is removed only by the record RevokedUserRemoved"
    )]
    UserStatusEdited {
        /// The user.
        user: UserId,
        /// The user's status before the change.
        from: UserStatus,
        /// The status the change left; `None` if it removed the user.
        to: Option<UserStatus>,
    },
    /// A configuration change edited the ids of removed users a node may
    /// still name (`Deployment::forgotten`), which only the records
    /// `RevokedUserRemoved` and `ForgottenExpired` set (design §15.7): a
    /// closure that added one would hide a node's entries for an unknown
    /// user, and one that dropped one early would make them refused.
    #[error(
        "the change edited the ids of removed users kept while a node may still name them; only the records RevokedUserRemoved and ForgottenExpired change them"
    )]
    ForgottenEdited,
    /// A change, or the initial deployment ([`crate::Store::init`]), breaks
    /// a model invariant.
    #[error("the new or changed deployment is invalid")]
    InvalidChange {
        /// The invariant that failed.
        #[source]
        source: ModelError,
    },
    /// A change that adds or removes secret references went through a write
    /// that cannot order secret writes; use
    /// [`update_config_with_secrets`](crate::update_config_with_secrets).
    #[error(
        "the change adds secrets [{}] and removes secrets [{}]; use the ordered secret update",
        RefList(added),
        RefList(removed)
    )]
    SecretRefsChanged {
        /// References the new state adds.
        added: BTreeSet<SecretRef>,
        /// References the new state drops.
        removed: BTreeSet<SecretRef>,
    },
    /// The secrets supplied are not exactly those the change newly references.
    #[error(
        "the change needs new secrets [{}] that were not supplied, and was given [{}] that it does not reference",
        RefList(missing),
        RefList(unreferenced)
    )]
    SecretPlanMismatch {
        /// Newly referenced secrets without supplied material.
        missing: BTreeSet<SecretRef>,
        /// Supplied secrets the new state does not newly reference.
        unreferenced: BTreeSet<SecretRef>,
    },
    /// The same secret was supplied twice.
    #[error("secret {secret_ref} was supplied twice")]
    DuplicateSecret {
        /// The duplicated reference.
        secret_ref: SecretRef,
    },
    /// Writing a new secret failed, so the state was not written. Secrets
    /// written earlier in the same update are orphaned (`doctor` lists them).
    #[error("writing secret {secret_ref} failed; the state is unchanged")]
    SecretWrite {
        /// The secret being written.
        secret_ref: SecretRef,
        /// The secret store's error.
        #[source]
        source: SecretStoreError,
    },
    /// Something other than a directory (a link included) is where one of
    /// the store's private directories (`usage/`, `radio/`, a level of
    /// `events/`) belongs; the writes, the reads and the prune refuse it
    /// alike, and nothing was read, written or removed through it.
    #[error("{} is not a directory", path.display())]
    DirNotDirectory {
        /// The directory's path.
        path: PathBuf,
    },
    /// Something other than a regular file is where one of the store's
    /// files belongs: a link, dangling or not, a directory, a FIFO, a
    /// socket or a device. Every open of a store file refuses it, the
    /// lock's included; nothing was read, written or locked through it,
    /// and it is never read as no file.
    #[error("{} is not a regular file", path.display())]
    NotRegularFile {
        /// The file's path.
        path: PathBuf,
    },
    /// A radio history day file cannot be used as one: see
    /// [`RadioHistoryFault`]. Nothing was read or written through it.
    #[error("radio history file {} is corrupt: {fault}", path.display())]
    RadioHistoryCorrupt {
        /// The day file.
        path: PathBuf,
        /// What is wrong with it.
        fault: RadioHistoryFault,
    },
    /// An event journal day file is larger than
    /// [`MAX_EVENTS_DAY_BYTES`](crate::MAX_EVENTS_DAY_BYTES), or an append
    /// would make it so (design §15.7). Nothing was read or written
    /// through it.
    #[error(
        "event journal file {} is larger than {} bytes",
        path.display(),
        crate::events::MAX_EVENTS_DAY_BYTES
    )]
    EventsDayTooLarge {
        /// The day file.
        path: PathBuf,
    },
    /// The exit's latch (`run/latch.json`) exists but is not a version-1
    /// latch; the daemon keeps the exit down rather than read it as none.
    #[error("the exit's latch {} is corrupt", path.display())]
    LatchCorrupt {
        /// The latch file.
        path: PathBuf,
    },
    /// The router identity file (`router-identity.json`) exists but is not
    /// a version-1 router identity; nothing was read from it.
    #[error("router identity file {} is corrupt: {fault}", path.display())]
    RouterPinCorrupt {
        /// The router identity file.
        path: PathBuf,
        /// What is wrong with it.
        fault: RouterPinFault,
    },
    /// The allowed-networks file (`allowed-networks.json`) exists but is
    /// not a version-1 declaration document; nothing was read from it, and
    /// the daemon treats the declarations as none (fail closed).
    #[error("allowed-networks file {} is corrupt: {fault}", path.display())]
    AllowedNetworksCorrupt {
        /// The allowed-networks file.
        path: PathBuf,
        /// What is wrong with it.
        fault: AllowedNetworksFault,
    },
    /// The state **was committed**, but deleting secrets it no longer
    /// references failed; those secrets are orphaned (`doctor` lists them).
    #[error(
        "state committed at config generation {committed}, but deleting secrets failed: {}",
        FailureList(failures)
    )]
    SecretCleanup {
        /// The generation that was committed.
        committed: ConfigGeneration,
        /// Every deletion that failed.
        failures: NonEmpty<CleanupFailure>,
    },
}

kinds! {
    /// The kind of a [`StoreError`], without its details.
    pub enum StoreErrorKind {
        /// See [`StoreError::Io`].
        Io,
        /// See [`StoreError::Lock`].
        Lock,
        /// See [`StoreError::NotInitialized`].
        NotInitialized,
        /// See [`StoreError::AlreadyInitialized`].
        AlreadyInitialized,
        /// See [`StoreError::StateCorrupt`].
        StateCorrupt,
        /// See [`StoreError::DowngradeRefused`].
        DowngradeRefused,
        /// See [`StoreError::MigrationFailed`].
        MigrationFailed,
        /// See [`StoreError::Clock`].
        Clock,
        /// See [`StoreError::Encode`].
        Encode,
        /// See [`StoreError::GenerationConflict`].
        GenerationConflict,
        /// See [`StoreError::RevisionConflict`].
        RevisionConflict,
        /// See [`StoreError::CounterOverflow`].
        CounterOverflow,
        /// See [`StoreError::GenerationEdited`].
        GenerationEdited,
        /// See [`StoreError::AppliedEdited`].
        AppliedEdited,
        /// See [`StoreError::NodeLifecycleEdited`].
        NodeLifecycleEdited,
        /// See [`StoreError::UserStatusEdited`].
        UserStatusEdited,
        /// See [`StoreError::ForgottenEdited`].
        ForgottenEdited,
        /// See [`StoreError::InvalidChange`].
        InvalidChange,
        /// See [`StoreError::SecretRefsChanged`].
        SecretRefsChanged,
        /// See [`StoreError::SecretPlanMismatch`].
        SecretPlanMismatch,
        /// See [`StoreError::DuplicateSecret`].
        DuplicateSecret,
        /// See [`StoreError::SecretWrite`].
        SecretWrite,
        /// See [`StoreError::SecretCleanup`].
        SecretCleanup,
        /// See [`StoreError::RouterPinCorrupt`].
        RouterPinCorrupt,
        /// See [`StoreError::AllowedNetworksCorrupt`].
        AllowedNetworksCorrupt,
        /// See [`StoreError::LatchCorrupt`].
        LatchCorrupt,
        /// See [`StoreError::DirNotDirectory`].
        DirNotDirectory,
        /// See [`StoreError::NotRegularFile`].
        NotRegularFile,
        /// See [`StoreError::RadioHistoryCorrupt`].
        RadioHistoryCorrupt,
        /// See [`StoreError::EventsDayTooLarge`].
        EventsDayTooLarge,
    }
}

impl StoreError {
    /// The kind of this error.
    #[must_use]
    pub const fn kind(&self) -> StoreErrorKind {
        match self {
            Self::Io { .. } => StoreErrorKind::Io,
            Self::Lock { .. } => StoreErrorKind::Lock,
            Self::NotInitialized { .. } => StoreErrorKind::NotInitialized,
            Self::AlreadyInitialized { .. } => StoreErrorKind::AlreadyInitialized,
            Self::StateCorrupt { .. } => StoreErrorKind::StateCorrupt,
            Self::DowngradeRefused { .. } => StoreErrorKind::DowngradeRefused,
            Self::MigrationFailed { .. } => StoreErrorKind::MigrationFailed,
            Self::Clock { .. } => StoreErrorKind::Clock,
            Self::Encode { .. } => StoreErrorKind::Encode,
            Self::GenerationConflict { .. } => StoreErrorKind::GenerationConflict,
            Self::RevisionConflict { .. } => StoreErrorKind::RevisionConflict,
            Self::CounterOverflow { .. } => StoreErrorKind::CounterOverflow,
            Self::GenerationEdited { .. } => StoreErrorKind::GenerationEdited,
            Self::AppliedEdited { .. } => StoreErrorKind::AppliedEdited,
            Self::NodeLifecycleEdited { .. } => StoreErrorKind::NodeLifecycleEdited,
            Self::UserStatusEdited { .. } => StoreErrorKind::UserStatusEdited,
            Self::ForgottenEdited => StoreErrorKind::ForgottenEdited,
            Self::InvalidChange { .. } => StoreErrorKind::InvalidChange,
            Self::SecretRefsChanged { .. } => StoreErrorKind::SecretRefsChanged,
            Self::SecretPlanMismatch { .. } => StoreErrorKind::SecretPlanMismatch,
            Self::DuplicateSecret { .. } => StoreErrorKind::DuplicateSecret,
            Self::SecretWrite { .. } => StoreErrorKind::SecretWrite,
            Self::SecretCleanup { .. } => StoreErrorKind::SecretCleanup,
            Self::RouterPinCorrupt { .. } => StoreErrorKind::RouterPinCorrupt,
            Self::AllowedNetworksCorrupt { .. } => StoreErrorKind::AllowedNetworksCorrupt,
            Self::LatchCorrupt { .. } => StoreErrorKind::LatchCorrupt,
            Self::DirNotDirectory { .. } => StoreErrorKind::DirNotDirectory,
            Self::NotRegularFile { .. } => StoreErrorKind::NotRegularFile,
            Self::RadioHistoryCorrupt { .. } => StoreErrorKind::RadioHistoryCorrupt,
            Self::EventsDayTooLarge { .. } => StoreErrorKind::EventsDayTooLarge,
        }
    }
}

/// A change to the state failed, either in the store or in the caller's
/// change function.
#[derive(Debug, thiserror::Error)]
pub enum ChangeError<E> {
    /// The store refused or failed the write; see [`StoreError`] for what
    /// was committed.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The caller's change function refused the change; nothing was written.
    #[error("the change was refused")]
    Refused(#[source] E),
}

kinds! {
    /// The kind of a [`ChangeError`], without its details.
    pub enum ChangeErrorKind {
        /// See [`ChangeError::Store`].
        Store,
        /// See [`ChangeError::Refused`].
        Refused,
    }
}

impl<E> ChangeError<E> {
    /// The kind of this error.
    #[must_use]
    pub const fn kind(&self) -> ChangeErrorKind {
        match self {
            Self::Store(_) => ChangeErrorKind::Store,
            Self::Refused(_) => ChangeErrorKind::Refused,
        }
    }
}

/// Displays secret references as a comma-separated list.
struct RefList<'a>(&'a BTreeSet<SecretRef>);

impl fmt::Display for RefList<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, secret_ref) in self.0.iter().enumerate() {
            if index > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{secret_ref}")?;
        }
        Ok(())
    }
}

/// Displays cleanup failures as a semicolon-separated list.
struct FailureList<'a>(&'a NonEmpty<CleanupFailure>);

impl fmt::Display for FailureList<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, failure) in self.0.iter().enumerate() {
            if index > 0 {
                f.write_str("; ")?;
            }
            write!(f, "{}: {}", failure.secret_ref, failure.error)?;
        }
        Ok(())
    }
}
