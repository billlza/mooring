// SPDX-License-Identifier: GPL-3.0-or-later

//! Mooring's persistent state and the secret store abstraction (design §7).
//!
//! # State
//!
//! [`Store`] keeps the non-secret state, `state.json`, in a directory the
//! caller passes in. Writes follow four rules:
//!
//! - an exclusive lock is taken on `state.lock` (`std::fs::File::lock`) for
//!   the whole read-modify-write;
//! - compare-and-swap on a counter: [`Store::update_config`] checks and
//!   bumps the `ConfigGeneration`, [`Store::set_exit_enabled`] the
//!   `RuntimeRevision` only, so enabling the exit never makes a node look
//!   stale; [`Store::record`] and [`record_with_secrets`] check the
//!   generation without bumping it, and accept only the model's typed
//!   `Bookkeeping` records, which change no rendered bundle or export, so
//!   every other change bumps it (design §7). Only a `Bookkeeping::Applied`
//!   record sets a node's confirmed generation: a configuration change
//!   that edits one is refused (`AppliedEdited`), and so is one that
//!   moves a node back to an earlier lifecycle stage or removes it
//!   (`NodeLifecycleEdited`): only a `Bookkeeping::PlanCancelled` record
//!   removes a node, a planned one;
//! - each write goes temp file → fsync → rename → directory fsync, with
//!   mode 0600, so `state.json` is never partially written;
//! - the CLI is the only writer.
//!
//! # Only regular files
//!
//! Every file the store opens by its path, to read it, to append to it or
//! to lock it, is opened with `O_NOFOLLOW` and `O_NONBLOCK` and checked on
//! the open descriptor: a link where a store file belongs, dangling or not,
//! a directory, a FIFO, a socket or a device is refused as
//! [`StoreError::NotRegularFile`], never followed, never waited on and never
//! read as no file, and `state.lock` is never made where a link leads. A
//! missing file is still no file. The writes rename a new file over the
//! path, which follows nothing (design §7).
//!
//! # Migrations
//!
//! `state.json` carries `{"version": N, …}`; this build writes version 4
//! and reads versions 1 to 4. A newer version is refused
//! (`DowngradeRefused`); an older one is lifted by
//! [`migrate`](fn@migrate), a chain of pure functions (`V1 → V2 → V4`,
//! `V3 → V4`), and the
//! first write after lifting backs up the original document to
//! `state.json.bak-<from>-<to>` (fsynced) before writing the new version. A
//! document the chain cannot lift is refused (`MigrationFailed`) and left
//! as it is.
//!
//! # The router identity
//!
//! Beside the state, [`write_router_pin`] records the M7 gateway's
//! link-layer address and the Mac's interface to it as
//! `router-identity.json` (same durable write, mode 0600, under the same
//! lock), and [`read_router_pin`] reads it back, a version-1 file without
//! the interface too (design §15.6 rule 4, §5.1).
//!
//! # The own networks
//!
//! Beside the state too, [`declare_allowed_network`] and
//! [`revoke_allowed_network`] keep the operator's own-network declarations
//! (design §10.2, P0-2) in `allowed-networks.json`, each a read-modify-write
//! under the same lock with the same durable write, and
//! [`read_allowed_networks`] reads them back without the lock, as the daemon
//! does every tick; an absent file is no declaration. The file is bounded
//! at 16 KiB on both sides: [`declare_allowed_network`] refuses a
//! declaration the file cannot hold (`Declaration::Full`) rather than write
//! a file its readers refuse, and [`allowed_networks_fit`] says beforehand
//! whether a set of declarations would be held.
//!
//! # The status snapshot
//!
//! [`write_status_snapshot`] replaces `status.json`, the daemon's copy of
//! its latest console status for diagnosis, with the same durable write
//! (design §10.1).
//!
//! # The SIM meter
//!
//! [`write_sim_meter`] replaces `usage/sim-meter.json`, the line's bytes per
//! UTC day, and [`read_sim_meter`] reads it back with a bound; the daemon
//! encodes and decodes it (design §10.1).
//!
//! # The SIM's network
//!
//! [`write_sim_network`] replaces `run/sim-network.json`, what the M7
//! reported of the SIM and its network when the carrier check and the
//! billing cycle were recorded and what it reports instead now, and
//! [`read_sim_network`] reads it back with a bound; the daemon encodes and
//! decodes it (design §10.2, §15.3).
//!
//! # The radio history
//!
//! [`append_radio_line`] appends one sample line to the UTC day's file,
//! `radio/<YYYY-MM-DD>.jsonl` (a torn last line is cut first, so no two
//! lines are ever glued), [`read_radio_day`] reads a day's whole lines
//! within a bound, and [`prune_radio_days`] keeps the newest day files; the
//! daemon encodes the lines and the CLI decodes them (design §15.6 rule 11,
//! §15.7). The daemon writes, the CLI reads: both through this crate, which
//! alone knows the directory, the names and the framing.
//!
//! # The event journals
//!
//! The Mac's journal, `events/mac/<YYYY-MM-DD>.jsonl`, and each node's
//! journal as the Mac read it, `events/nodes/<node>/<YYYY-MM-DD>.jsonl`, are
//! day files kept as the radio history's are: [`append_mac_events`] and
//! [`append_node_events`] append whole lines, [`read_mac_events`] and
//! [`read_node_events`] read a day's whole lines within a bound, the
//! listings give the days and [`event_nodes`] the nodes, and the prunes
//! remove the day files of the days before the oldest one kept, which the
//! daemon names (design §15.7).
//!
//! # The payment pull
//!
//! [`write_payment_ledger`] replaces `payments/ledger.json`, the daemon's
//! record of what the portal listed for payment and what Mooring did about
//! it, and [`read_payment_ledger`] reads it back with a bound;
//! [`update_payment_pull`] changes `payment-pull.json`, the pull's
//! settings, under the exclusive lock, and [`read_payment_pull`] reads them
//! without it. `daemon-core` encodes and decodes both (design §9.6).
//!
//! # Pending applies
//!
//! [`write_pending_applies`] replaces `run/pending-applies.json`, since when
//! each node has been behind the deployment's configuration generation, as
//! the daemon first saw it, and [`read_pending_applies`] reads it back with
//! a bound; the daemon encodes and decodes it (design §13.6, §15.3).
//!
//! # Round trips
//!
//! [`write_round_trips`] replaces `run/round-trips.json`, each node's
//! direct-probe round trips over the last day, whose 10th percentile is
//! the capacity monitor's idle reference, and [`read_round_trips`] reads it
//! back with a bound; the daemon encodes and decodes it (console spec
//! B.2.8, design §15.3).
//!
//! # Secrets
//!
//! The state holds no secrets. They live in a [`SecretStore`]; the
//! data-protection Keychain implementation is part of milestone M5 (until
//! then `mooringctl` implements it over the legacy login keychain for the
//! M7's admin password), and [`InMemorySecretStore`] serves development and
//! test lanes. The state
//! writes above refuse any change to the set of referenced secrets; such
//! changes go through [`update_config_with_secrets`], which writes new
//! secrets before the state that references them and deletes dropped ones
//! only after the state stops referencing them.

#![deny(missing_docs)]

mod abuse_records;
mod allowed_networks;
mod day_files;
mod durable;
mod error;
mod events;
mod latch;
mod migrate;
mod ordered;
mod payments;
mod pending_applies;
mod radio_history;
mod round_trips;
mod router_pin;
mod secrets;
mod sim_meter;
mod sim_network;
mod status_snapshot;
mod store;
#[cfg(test)]
mod tests;
mod user_usage;

pub use abuse_records::{
    ABUSE_DIRECTORY, ABUSE_RECORDS_FILE, read_abuse_records, update_abuse_records,
};
pub use allowed_networks::{
    ALLOWED_NETWORKS_FILE, AllowedNetworksFault, Declaration, MAX_ALLOWED_NETWORKS_BYTES,
    allowed_networks_fit, declare_allowed_network, read_allowed_networks, revoke_allowed_network,
};
pub use day_files::{DAY_FILE_SUFFIX, DayLines, Listed, Pruned};
pub use error::{
    ChangeError, ChangeErrorKind, CleanupFailure, IoOp, RadioHistoryFault, StoreError,
    StoreErrorKind,
};
pub use events::{
    EVENTS_DIRECTORY, EventNodes, MAC_EVENTS_DIRECTORY, MAX_EVENTS_DAY_BYTES,
    NODE_EVENTS_DIRECTORY, append_mac_events, append_node_events, event_nodes, list_mac_event_days,
    list_node_event_days, mac_events_path, node_events_path, prune_mac_events_before,
    prune_node_events_before, read_mac_events, read_node_events,
};
pub use latch::{LATCH_FILE, clear_latch, read_latch, write_latch};
pub use migrate::migrate;
pub use ordered::{record_with_secrets, update_config_with_secrets};
pub use payments::{
    PAYMENT_LEDGER_FILE, PAYMENT_PULL_FILE, PAYMENTS_DIRECTORY, read_payment_coverage,
    read_payment_ledger, read_payment_pull, update_payment_pull, write_payment_coverage,
    write_payment_ledger,
};
pub use pending_applies::{PENDING_APPLIES_FILE, read_pending_applies, write_pending_applies};
pub use radio_history::{
    MAX_RADIO_DAY_BYTES, RADIO_DIRECTORY, append_radio_line, prune_radio_days, radio_day_path,
    read_radio_day,
};
pub use round_trips::{ROUND_TRIPS_FILE, read_round_trips, write_round_trips};
pub use router_pin::{
    MAX_ROUTER_PIN_BYTES, ROUTER_PIN_FILE, RouterPin, RouterPinFault, StoredPin, read_router_pin,
    write_router_pin,
};
pub use secrets::{
    InMemorySecretStore, ReaderFault, SecretOp, SecretStore, SecretStoreError,
    SecretStoreErrorKind, SnapshotReadError, SnapshotReadErrorKind, read_snapshot,
};
pub use sim_meter::{SIM_METER_FILE, USAGE_DIRECTORY, read_sim_meter, write_sim_meter};
pub use sim_network::{SIM_NETWORK_FILE, read_sim_network, write_sim_network};
pub use status_snapshot::{STATUS_SNAPSHOT_FILE, write_status_snapshot};
pub use store::{LOCK_FILE, STATE_FILE, Store};

pub use user_usage::{USER_USAGE_FILE, read_user_usage, write_user_usage};
