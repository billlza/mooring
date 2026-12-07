// SPDX-License-Identifier: GPL-3.0-or-later

//! The store keeps `config_generation` only for `Bookkeeping` records
//! (design §7), so each record must leave every node's bundle and every
//! user's export exactly as it was: a node that confirmed the generation
//! still serves exactly what the exports describe.

use std::collections::BTreeMap;
use std::num::NonZeroU64;

use mooring_agent_proto::ManagedFile;
use mooring_export::{ExportFormat, export_user};
use mooring_fixtures::{FIXTURE_NOW, Fixture};
use mooring_model::node::{AppliedConfig, NodeLifecycle};
use mooring_model::user::{QuotaAction, SuspendReason, UserQuota, UserStatus, WarnPercent};
use mooring_model::{
    AbuseGuardAgreement, AgreementRecord, AgreementVersion, Bookkeeping, CalendarDate, Deployment,
    ModelError, NodeId, Sha256Digest, UserId,
};

use crate::tests::support::{GUARD_CLOSED, GUARD_OPEN, edit, engines, node};
use crate::vps::bundle;
use mooring_model::UnixTime;

/// Everything a deployment renders that a generation stands for: the
/// bundle digest of every node that can be applied, and every export that
/// can be made, by user and format.
#[derive(Debug, PartialEq, Eq)]
struct Rendered {
    bundles: BTreeMap<NodeId, Sha256Digest>,
    exports: BTreeMap<(UserId, ExportFormat), Vec<u8>>,
}

/// What `deployment` renders, every served user under the abuse guard.
fn rendered(fixture: &Fixture, deployment: &Deployment) -> Rendered {
    rendered_under(fixture, deployment, GUARD_OPEN)
}

/// What `deployment` renders with the abuse guard covering whom `guard`
/// covers.
fn rendered_under(
    fixture: &Fixture,
    deployment: &Deployment,
    guard: AbuseGuardAgreement,
) -> Rendered {
    let catalog = engines();
    let bundles = deployment
        .nodes()
        .values()
        .filter(|node| node.apply_inputs().is_ok())
        .map(|node| {
            let bundle = bundle(deployment, &node.id, &fixture.secrets, &catalog, guard).unwrap();
            (node.id.clone(), bundle.digest())
        })
        .collect();
    let mut exports = BTreeMap::new();
    for user in deployment.users().keys() {
        for format in ExportFormat::ALL {
            if let Ok(document) =
                export_user(deployment, &fixture.secrets, user, format, FIXTURE_NOW)
            {
                exports.insert((user.clone(), format), document.expose_bytes().to_vec());
            }
        }
    }
    Rendered { bundles, exports }
}

/// Records `entry` on `before` and checks that the generation stayed, no
/// bundle changed, and every export that could be made before is byte for
/// byte the same after. Returns how many exports could be made before and
/// after, which every test states: an export refused for any reason (an
/// agreement, a status, a stage) must not make the comparison vacuous
/// unnoticed. (Retiring a node can make an export possible that was not: a
/// user who held credentials on the retiring node.)
///
/// The bundles are compared with the abuse guard's gate both closed and
/// open, since a record keeps the generation whichever gate the build
/// ships; an agreement record, which names its gate, under that gate,
/// which is the build's own.
fn assert_neutral(fixture: &Fixture, before: &Deployment, entry: Bookkeeping) -> (usize, usize) {
    let after = before.clone().record(entry.clone()).unwrap();
    assert_eq!(after.config_generation(), before.config_generation());
    assert_ne!(&after, before, "{entry:?} recorded nothing");
    let gates = match &entry {
        Bookkeeping::AgreementRecorded { guard, .. } => vec![*guard],
        _ => vec![GUARD_CLOSED, GUARD_OPEN],
    };
    let mut counts = None;
    for guard in gates {
        let old = rendered_under(fixture, before, guard);
        let new = rendered_under(fixture, &after, guard);
        assert_eq!(
            old.bundles, new.bundles,
            "{entry:?} changed a bundle under {guard:?}"
        );
        assert!(!old.bundles.is_empty());
        for (key, document) in &old.exports {
            assert_eq!(
                new.exports.get(key),
                Some(document),
                "{entry:?} changed the export {key:?}"
            );
        }
        counts = Some((old.exports.len(), new.exports.len()));
    }
    counts.unwrap()
}

#[test]
fn recording_an_apply_changes_no_bundle_and_no_export() {
    let fixture = mooring_fixtures::two_nodes_three_users().unwrap();
    // Three users, each in both formats.
    let exports = assert_neutral(
        &fixture,
        &fixture.deployment,
        Bookkeeping::Applied {
            node: node("ams1"),
            applied: AppliedConfig {
                config_generation: fixture.deployment.config_generation(),
                digest: Sha256Digest::from_bytes([0x42; 32]),
            },
        },
    );
    assert_eq!(exports, (6, 6));
}

#[test]
fn committing_a_revocation_changes_no_bundle_and_no_export() {
    let fixture = mooring_fixtures::two_nodes_three_users().unwrap();
    let revoking = edit(&fixture.deployment, |parts| {
        parts.users[2].status = UserStatus::RevokePending;
    });
    let user = revoking.users().keys().nth(2).unwrap().clone();
    // The revoking user exports nothing; the other two export both formats.
    let exports = assert_neutral(
        &fixture,
        &revoking,
        Bookkeeping::RevocationCommitted {
            user: user.clone(),
            node: node("lon1"),
            at: UnixTime::from_secs(1_791_417_600),
        },
    );
    assert_eq!(exports, (4, 4));
    // The last commit revokes the user, still without a rendered change.
    let one_left = revoking
        .record(Bookkeeping::RevocationCommitted {
            user: user.clone(),
            node: node("lon1"),
            at: UnixTime::from_secs(1_791_417_600),
        })
        .unwrap();
    let exports = assert_neutral(
        &fixture,
        &one_left,
        Bookkeeping::RevocationCommitted {
            user,
            node: node("ams1"),
            at: UnixTime::from_secs(1_791_417_600),
        },
    );
    assert_eq!(exports, (4, 4));
}

#[test]
fn shutting_down_a_retiring_node_changes_no_bundle_and_no_export() {
    let fixture = mooring_fixtures::two_nodes_three_users().unwrap();
    let retiring = edit(&fixture.deployment, |parts| {
        // The first user holds credentials on lon1 alone, so its exports can
        // be made before the shutdown and are compared after it.
        parts.users[0].per_node.remove(&node("ams1"));
        let ams1 = parts
            .nodes
            .iter_mut()
            .find(|candidate| candidate.id == node("ams1"))
            .unwrap();
        let site = ams1.lifecycle.site().unwrap().clone();
        ams1.lifecycle = NodeLifecycle::Retiring { site };
    });
    // The two users who hold credentials on the retiring node export nothing
    // before the shutdown, and both formats after it drops them.
    let exports = assert_neutral(
        &fixture,
        &retiring,
        Bookkeeping::RetirementShutDown {
            node: node("ams1"),
            at: UnixTime::from_secs(1_791_417_600),
        },
    );
    assert_eq!(exports, (2, 6));
}

/// Cancelling a planned node changes no bundle and no export that could be
/// made: a planned node renders nothing, and an export of a user holding
/// credentials on it is refused, so the cancel can only let one be made.
#[test]
fn cancelling_a_planned_node_changes_no_bundle_and_no_export() {
    let fixture = mooring_fixtures::two_nodes_three_users().unwrap();
    let planned = edit(&fixture.deployment, |parts| {
        // The first user holds credentials on lon1 alone, so its exports can
        // be made before the cancel and are compared after it.
        parts.users[0].per_node.remove(&node("ams1"));
        let ams1 = parts
            .nodes
            .iter_mut()
            .find(|candidate| candidate.id == node("ams1"))
            .unwrap();
        ams1.lifecycle = NodeLifecycle::Planned;
    });
    // The two users who hold credentials on the planned node export nothing
    // before the cancel, and both formats after it drops them.
    let exports = assert_neutral(
        &fixture,
        &planned,
        Bookkeeping::PlanCancelled {
            node: node("ams1"),
            at: UnixTime::from_secs(1_791_417_600),
        },
    );
    assert_eq!(exports, (2, 6));
}

/// Recording an agreement that leaves the abuse guard's coverage as it was
/// changes no bundle and no export that could be made: it only lets the
/// user's own export be made (decision F9).
#[test]
fn recording_an_agreement_changes_no_bundle_and_no_export() {
    let fixture = mooring_fixtures::two_nodes_three_users().unwrap();
    let unrecorded = edit(&fixture.deployment, |parts| {
        parts.users[0].agreement = None;
    });
    let user = unrecorded.users().keys().next().unwrap().clone();
    // The user without a record exports nothing before and both formats
    // after; the other two export both formats throughout.
    let exports = assert_neutral(
        &fixture,
        &unrecorded,
        Bookkeeping::AgreementRecorded {
            user,
            record: AgreementRecord {
                version: AgreementVersion::CURRENT,
                accepted_on: CalendarDate::parse("2026-10-18").unwrap(),
            },
            guard: GUARD_CLOSED,
        },
    );
    assert_eq!(exports, (4, 6));
}

/// An unpaid identity with credentials can have its guarded route staged
/// before it pays. Both ingress client lists and active watch coverage
/// must still exclude it until the paid activation.
#[test]
fn preparing_a_suspended_users_guard_never_admits_or_monitors_that_user() {
    let fixture = mooring_fixtures::two_nodes_three_users().unwrap();
    let unpaid = edit(&fixture.deployment, |parts| {
        parts.users[0].agreement = None;
        parts.users[0]
            .suspend(SuspendReason::Expired, FIXTURE_NOW)
            .unwrap();
        parts.users[0].policy.expires_at = Some(FIXTURE_NOW);
    });
    let id = unpaid.users().keys().next().unwrap().clone();
    let record = AgreementRecord {
        version: AgreementVersion::CURRENT,
        accepted_on: CalendarDate::parse("2026-11-25").unwrap(),
    };
    assert!(matches!(
        unpaid.clone().record(Bookkeeping::AgreementRecorded {
            user: id.clone(),
            record,
            guard: GUARD_OPEN
        }),
        Err(ModelError::AgreementStartsGuard { .. })
    ));
    let agreed = edit(&unpaid, |p| {
        p.users[0].accept_agreement(record).unwrap();
        p.config_generation = p.config_generation.next().unwrap();
    });
    for node in agreed.nodes().keys() {
        let build = |state| bundle(state, node, &fixture.secrets, &engines(), GUARD_OPEN).unwrap();
        let old = build(&unpaid);
        let new = build(&agreed);
        assert_ne!(old.digest(), new.digest());
        for file in ManagedFile::ALL {
            if *file != ManagedFile::XrayConfig {
                assert_eq!(
                    old.file(*file).expose_bytes(),
                    new.file(*file).expose_bytes()
                );
            }
        }
        let xray: serde_json::Value =
            serde_json::from_slice(new.file(ManagedFile::XrayConfig).expose_bytes()).unwrap();
        for inbound in ["reality-in", "hy2-loop-in"] {
            let entry = xray["inbounds"]
                .as_array()
                .unwrap()
                .iter()
                .find(|i| i["tag"] == inbound)
                .unwrap();
            assert!(
                entry["settings"]["clients"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|c| !c["email"].as_str().unwrap().starts_with(id.as_str()))
            );
        }
        let watch: mooring_agent_proto::WatchConfig =
            serde_json::from_slice(new.file(ManagedFile::WatchConfig).expose_bytes()).unwrap();
        assert!(
            watch
                .guarded_users
                .iter()
                .all(|u| u.as_str() != id.as_str())
        );
    }
}

/// An acceptance that brings a served user under the abuse guard changes
/// every bundle that serves the user (design §11.8), so it cannot keep the
/// generation: the model refuses it as bookkeeping, and the same
/// acceptance made as a configuration change renders other bundles.
#[test]
fn an_agreement_that_starts_the_abuse_guard_is_no_bookkeeping() {
    let fixture = mooring_fixtures::two_nodes_three_users().unwrap();
    let unrecorded = edit(&fixture.deployment, |parts| {
        parts.users[0].agreement = None;
    });
    let user = unrecorded.users().keys().next().unwrap().clone();
    let record = AgreementRecord {
        version: AgreementVersion::CURRENT,
        accepted_on: CalendarDate::parse("2026-11-15").unwrap(),
    };
    assert_eq!(
        unrecorded.clone().record(Bookkeeping::AgreementRecorded {
            user: user.clone(),
            record,
            guard: GUARD_OPEN,
        }),
        Err(ModelError::AgreementStartsGuard {
            user,
            revision: AgreementVersion::CURRENT,
        })
    );
    let accepted = edit(&unrecorded, |parts| {
        parts.users[0].accept_agreement(record).unwrap();
    });
    let (before, after) = (
        rendered_under(&fixture, &unrecorded, GUARD_OPEN),
        rendered_under(&fixture, &accepted, GUARD_OPEN),
    );
    assert_eq!(before.bundles.len(), 2);
    for (node, digest) in &before.bundles {
        assert_ne!(
            &after.bundles[node], digest,
            "{node} renders the user outside the guard"
        );
    }
    // With the gate closed, the same acceptance renders nothing new.
    assert_eq!(
        rendered_under(&fixture, &unrecorded, GUARD_CLOSED).bundles,
        rendered_under(&fixture, &accepted, GUARD_CLOSED).bundles
    );
}

/// A user's own quota (`QuotaRecorded`, `user set-quota`) is a record on the
/// Mac that the apply job reads (design §13.6): setting one, replacing it
/// and removing it change no bundle and no export, so the record needs no
/// `node apply` and every user's file stays the one delivered. Neither Mac
/// config changes either, which the daemon renders once per generation.
#[test]
fn recording_a_quota_changes_no_bundle_no_export_and_neither_mac_config() {
    let fixture = mooring_fixtures::two_nodes_three_users().unwrap();
    let user = fixture.deployment.users().keys().next().unwrap().clone();
    let limit = |bytes: u64, action| UserQuota {
        cycle_served_bytes: NonZeroU64::new(bytes).unwrap(),
        warn_percent: WarnPercent::new(80).unwrap(),
        action,
    };
    let record = |quota| Bookkeeping::QuotaRecorded {
        user: user.clone(),
        quota,
    };
    let first = Some(limit(100_000_000_000, QuotaAction::Suspend));
    // Every user exports both formats before and after each record.
    assert_eq!(
        assert_neutral(&fixture, &fixture.deployment, record(first)),
        (6, 6)
    );
    let limited = fixture.deployment.clone().record(record(first)).unwrap();
    for next in [
        Some(limit(1, QuotaAction::Suspend)),
        Some(limit(100_000_000_000, QuotaAction::Warn)),
        None,
    ] {
        assert_eq!(assert_neutral(&fixture, &limited, record(next)), (6, 6));
    }
    let exit = |deployment: &Deployment| {
        crate::mac::exit(deployment, &fixture.interfaces, &fixture.secrets).unwrap()
    };
    let prober = |deployment: &Deployment| {
        crate::mac::prober(deployment, &fixture.interfaces, &fixture.secrets).unwrap()
    };
    assert_eq!(exit(&limited), exit(&fixture.deployment));
    assert_eq!(
        prober(&limited).digest(),
        prober(&fixture.deployment).digest()
    );
}

/// Removing a revoked user (`RevokedUserRemoved`, design §15.7) changes no
/// bundle and no export: a revoked user is in neither. Its bare id stays
/// while a node may still name it, and the record that expires that id
/// changes none either.
#[test]
fn removing_a_revoked_user_changes_no_bundle_and_no_export() {
    let fixture = mooring_fixtures::two_nodes_three_users().unwrap();
    let revoked_at = UnixTime::from_secs(1_791_417_600);
    let revoked = edit(&fixture.deployment, |parts| {
        parts.users[2].per_node.clear();
        parts.users[2].status = UserStatus::Revoked { since: revoked_at };
    });
    let user = revoked.users().keys().nth(2).unwrap().clone();
    // The revoked user exports nothing; the other two export both formats.
    let exports = assert_neutral(
        &fixture,
        &revoked,
        Bookkeeping::RevokedUserRemoved {
            user: user.clone(),
            at: revoked_at,
        },
    );
    assert_eq!(exports, (4, 4));
    let removed = revoked
        .record(Bookkeeping::RevokedUserRemoved {
            user: user.clone(),
            at: revoked_at,
        })
        .unwrap();
    assert!(removed.forgotten().contains_key(&user));
    let exports = assert_neutral(
        &fixture,
        &removed,
        Bookkeeping::ForgottenExpired {
            at: removed.forgotten()[&user],
        },
    );
    assert_eq!(exports, (4, 4));
}

/// Recording the carrier check changes only the Mac's guard: no bundle and
/// no export carries it.
#[test]
fn recording_the_carrier_changes_no_bundle_and_no_export() {
    let fixture = mooring_fixtures::two_nodes_three_users().unwrap();
    let check = fixture.deployment.exit().egress_check.clone().unwrap();
    let unobserved = edit(&fixture.deployment, |parts| {
        parts.exit.egress_check = None;
    });
    let exports = assert_neutral(
        &fixture,
        &unobserved,
        Bookkeeping::CarrierRecorded { check },
    );
    assert_eq!(exports, (6, 6));
}

/// Suspending a user is not bookkeeping: every bundle the user was served
/// in changes, so it bumps the generation. The node keeps the user in the
/// files its engines read at start (design §13.6), so those are unchanged,
/// and the user's credentials stay referenced; resuming renders the
/// original bundles and exports again.
#[test]
fn suspending_a_user_changes_the_bundles_and_resuming_restores_them() {
    let fixture = mooring_fixtures::two_nodes_three_users().unwrap();
    let before = rendered(&fixture, &fixture.deployment);
    let user = fixture.deployment.users().keys().next().unwrap().clone();
    let suspended = edit(&fixture.deployment, |parts| {
        parts.users[0]
            .suspend(SuspendReason::AbuseReview, FIXTURE_NOW)
            .unwrap();
    });
    let during = rendered(&fixture, &suspended);
    assert_eq!(during.bundles.len(), before.bundles.len());
    let catalog = engines();
    for (node, digest) in &before.bundles {
        assert_ne!(
            &during.bundles[node], digest,
            "{node} still serves the user"
        );
        let file = |deployment: &Deployment, file: ManagedFile| {
            bundle(
                deployment,
                node,
                &fixture.secrets,
                &catalog,
                AbuseGuardAgreement::SHIPPED,
            )
            .unwrap()
            .file(file)
            .expose_bytes()
            .to_vec()
        };
        assert_eq!(
            file(&suspended, ManagedFile::Hy2Config),
            file(&fixture.deployment, ManagedFile::Hy2Config),
            "{node} keeps the user"
        );
        assert_ne!(
            file(&suspended, ManagedFile::XrayConfig),
            file(&fixture.deployment, ManagedFile::XrayConfig),
            "{node} has the user's clients"
        );
    }
    assert!(during.exports.keys().all(|(id, _)| *id != user));
    assert_eq!(during.exports.len(), before.exports.len() - 2);
    assert_eq!(
        suspended.required_secrets(),
        fixture.deployment.required_secrets()
    );
    let resumed = edit(&suspended, |parts| parts.users[0].resume().unwrap());
    assert_eq!(rendered(&fixture, &resumed), before);
}

/// Cancelling a planned node changes neither Mac config: the exit's and
/// the prober's cover applied nodes only, so the daemon, which renders
/// them once per generation, has nothing to render again after a record
/// that keeps the generation.
#[test]
fn cancelling_a_planned_node_changes_neither_mac_config() {
    let fixture = mooring_fixtures::two_nodes_three_users().unwrap();
    let planned = edit(&fixture.deployment, |parts| {
        let ams1 = parts
            .nodes
            .iter_mut()
            .find(|candidate| candidate.id == node("ams1"))
            .unwrap();
        ams1.lifecycle = NodeLifecycle::Planned;
    });
    let cancelled = planned
        .clone()
        .record(Bookkeeping::PlanCancelled {
            node: node("ams1"),
            at: UnixTime::from_secs(1_791_417_600),
        })
        .unwrap();
    let exit = |deployment: &Deployment| {
        crate::mac::exit(deployment, &fixture.interfaces, &fixture.secrets).unwrap()
    };
    let prober = |deployment: &Deployment| {
        crate::mac::prober(deployment, &fixture.interfaces, &fixture.secrets).unwrap()
    };
    assert_eq!(exit(&planned).nodes(), [node("lon1")]);
    assert_eq!(exit(&cancelled), exit(&planned));
    assert_eq!(prober(&cancelled).digest(), prober(&planned).digest());
    // The fixture, with ams1 applied, renders another exit config: the
    // comparison above is not one of two configs that hold no node.
    assert_ne!(exit(&fixture.deployment).digest(), exit(&planned).digest());
}
