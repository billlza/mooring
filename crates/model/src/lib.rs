// SPDX-License-Identifier: GPL-3.0-or-later

//! Pure Mooring domain types and invariants (design §7).
//!
//! Every newtype validates in its constructor and deserialises through the
//! same check, so an invalid value cannot be built or read. Invariants that
//! span entities are checked once, when a [`Deployment`] is built from its
//! [`DeploymentParts`]. Nothing here performs I/O, reads a clock or draws
//! randomness: producers in other crates pass entropy and times in.
//!
//! Secrets live only in [`secret::Secret`] and the typed materials of
//! [`secret`]; none of them implements `Serialize` or `Display`, and the
//! state types derive `Serialize`, so the state cannot hold a secret.

#![deny(missing_docs)]

mod encoding;
mod kinds;
#[cfg(test)]
mod testing;

pub mod abuse_guard;
pub mod alerting;
pub mod cert;
pub mod collections;
pub mod counters;
pub mod date;
pub mod deployment;
pub mod digest;
pub mod dns;
pub mod error;
pub mod exact;
pub mod exit;
pub mod ids;
pub mod iface;
pub mod ipv4;
pub mod keys;
pub mod node;
pub mod own_network;
pub mod portal;
pub mod ports;
pub mod quota;
pub mod removal;
pub mod revocation;
pub mod secret;
pub mod sim;
pub mod spare;
pub mod state;
pub mod target;
pub mod time;
pub mod user;
pub mod v1;
pub mod v2;
pub mod v3;
pub mod verdict;
pub mod viewer;
pub mod wg;

pub use abuse_guard::{ABUSE_GUARD_SINCE, AbuseGuardAgreement};
pub use alerting::{AlertSettings, PILOT_DIGEST_AT, WallClockTime, WallClockZone};
pub use cert::{CertPins, CertificatePem, Hy2Sni};
pub use collections::{NonEmpty, NonEmptySet};
pub use counters::{ConfigGeneration, RuntimeRevision};
pub use date::CalendarDate;
pub use deployment::{
    Bookkeeping, CapacityPolicy, Deployment, DeploymentInit, DeploymentParts, MAX_ACTIVE_NODES,
    PILOT_MAX_ACTIVE_USERS,
};
pub use digest::{Sha256Digest, SpkiSha256};
pub use dns::DnsName;
pub use error::{EntityId, ModelError, ModelErrorKind};
pub use exit::{
    EgressCheck, ExitSite, FlowCap, Pairing, ProbePolicy, TrafficPolicy, Uplink, UplinkBaseline,
};
pub use ids::{LocalLabel, NodeId, PublicAlias, ShortId, UserId, Uuid};
pub use iface::{InterfaceSelector, MacAddr, ResolvedInterfaces, RouterIdentity};
pub use ipv4::{CarrierPrefix, PublicIpv4, SPECIAL_V4, SpecialClass, classify};
pub use keys::{Ed25519Pub, WgKey, X25519Pub};
pub use node::{
    HostFacts, Hy2Server, Node, NodeAddress, NodeLifecycle, NodeRole, RealityServer, SshPin,
};
pub use own_network::{OwnNetwork, OwnNetworkKind, OwnNetworks, PERSONAL_HOTSPOT_ROUTER};
pub use portal::{
    NamedUsersError, NamedUsersErrorKind, PORTAL_AGREEMENT_SINCE, PortalAgreement,
    PortalNotCovered, named_users,
};
pub use ports::{HopInterval, Hy2Listener, Hy2Obfs, ListenerIdx, Port, PortPlan, PortRange};
pub use quota::{AutoQuotaPolicy, BudgetPercent, SimFactor};
pub use removal::{ForgottenUser, NODE_MONTH_TOTALS_DAYS, REVOKED_RETENTION_MONTHS};
pub use revocation::{EXPIRED_REVOCATION_MONTHS, EXPIRY_REVOCATION_SINCE, ExpiryRevocation};
pub use secret::{
    MAX_ROUTER_ADMIN_PASSWORD_BYTES, MAX_STRIPE_READ_KEY_BODY, MIN_STRIPE_READ_KEY_BODY,
    PORTAL_PULL_TOKEN_CHARS, PortalPullToken, RouterAdminPassword, STRIPE_READ_KEY_PREFIX, Secret,
    SecretEntry, SecretKind, SecretKindMismatch, SecretMaterial, SecretRef, SecretSnapshot,
    StripeKeyError, StripeReadKey,
};
pub use sim::{
    AfterAllowance, BillDay, Carrier, CycleRule, EvidenceRef, FairUseWindow,
    ONE_P_MOBILE_FAIR_USE_BYTES, ONE_P_MOBILE_PERIOD_DAYS, PILOT_SIM_HARD_STOP_BYTES,
    PILOT_SIM_WARN_BYTES, PeriodDays, PlanKind, SimPlan, SimPolicy, SimThresholds, StopPolicy,
};
pub use spare::{SPARE_USERS, SpareUser};
pub use state::{RuntimeIntent, StateFile, StateV4, StateVersion};
pub use target::{TargetAttestation, TargetSpec, qualify};
pub use time::UnixTime;
pub use user::{
    AgreementRecord, AgreementVersion, Capability, ClientLine, ClientProfile, QuotaAction,
    RecordedAgreement, SuspendReason, User, UserNodePublic, UserPolicy, UserQuota, UserStatus,
    WarnPercent,
};
pub use v1::StateV1;
pub use verdict::{Verdict, Violation};
pub use viewer::Viewer;
pub use wg::{Keepalive, WgIndex, WgLink};
