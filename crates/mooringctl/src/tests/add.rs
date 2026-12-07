// SPDX-License-Identifier: GPL-3.0-or-later

//! `user add` against a state file and an in-memory keychain (design §7,
//! §9.4, §15.3): the user it adds, the credentials it writes before the
//! state that references them, and the refusals that change nothing.

use std::collections::BTreeSet;
use std::num::NonZeroU16;

use mooring_export::{ExportErrorKind, export_secret_refs};
use mooring_model::deployment::Bookkeeping;
use mooring_model::node::AppliedConfig;
use mooring_model::secret::SecretEntry;
use mooring_model::user::SuspendReason;
use mooring_model::{
    AbuseGuardAgreement, Capability, ClientLine, Deployment, DeploymentParts, NodeId,
    NodeLifecycle, SecretRef, Sha256Digest, UnixTime, User, UserId, UserPolicy, UserStatus,
};
use mooring_store::{InMemorySecretStore, SecretStore, Store, StoreError, record_with_secrets};

use super::apply::{confirmed_as_rendered, stand_in_pins};
use super::support::{
    CAP_RAISED_MEANWHILE, Harness, NOW, Refusals, change_the_configuration_meanwhile,
};
use super::user::{fixture, harness_with, state_bytes, store};
use crate::error::EXIT_LOCAL;

const LABEL: &str = "Cousin in Chengdu";

fn node(id: &str) -> NodeId {
    NodeId::parse(id).unwrap()
}

/// A harness holding `deployment`, with `label` typed at the prompt.
fn adding(deployment: Deployment, label: Option<&str>) -> Harness {
    let mut harness = harness_with(deployment);
    harness
        .console
        .lines
        .push_back(label.map(|label| label.as_bytes().to_vec()));
    harness
}

/// The one user `after` holds that `before` does not.
fn added(before: &Deployment, after: &Deployment) -> User {
    let mut new: Vec<&User> = after
        .users()
        .values()
        .filter(|user| !before.users().contains_key(&user.id))
        .collect();
    assert_eq!(new.len(), 1);
    new.remove(0).clone()
}

fn user_refs(user: &UserId, nodes: &[&str]) -> BTreeSet<SecretRef> {
    nodes
        .iter()
        .flat_map(|id| {
            [
                SecretRef::UserVlessUuid(user.clone(), node(id)),
                SecretRef::UserHy2Password(user.clone(), node(id)),
                SecretRef::UserLoopUuid(user.clone(), node(id)),
            ]
        })
        .collect()
}

/// `user add --unpaid` adds the user suspended at expiry, its expiry the
/// time it was added: it holds the credentials an active user would, no
/// node serves it, and the generation is bumped as for any user. Once a
/// payment lifts the suspension, the apply job resumes the user within the
/// hour, and the file it was given serves.
#[test]
fn an_unpaid_user_is_added_suspended_at_expiry_from_now() {
    let before = fixture(|_| {});
    let mut harness = adding(before.clone(), Some(LABEL));
    let outcome = harness.run(&["user", "add", "--unpaid"]);
    assert_eq!(outcome.code, 0, "{}", outcome.stderr);
    assert_eq!(outcome.stderr, "");
    let after = store(&harness).load().unwrap().deployment;
    let user = added(&before, &after);
    let now = UnixTime::from_secs(NOW);
    assert_eq!(
        user.status,
        UserStatus::Suspended {
            reason: SuspendReason::Expired,
            since: now,
        }
    );
    assert_eq!(
        user.policy,
        UserPolicy {
            expires_at: Some(now),
            quota: None,
        }
    );
    assert_eq!(user.label.as_str(), LABEL);
    assert_eq!(user.client.line, ClientLine::Cfm05);
    let held: Vec<&str> = user.per_node.keys().map(NodeId::as_str).collect();
    assert_eq!(held, ["ams1", "lon1"]);
    assert!(after.nodes().keys().all(|node| !user.is_served_on(node)));
    assert_eq!(
        harness.secrets.refs(),
        user_refs(&user.id, &["ams1", "lon1"])
    );
    assert_eq!(
        after.config_generation(),
        before.config_generation().next().unwrap()
    );
    assert_eq!(
        outcome.stdout,
        format!(
            "added user {id}: CFM 0.5, credentials on ams1, lon1 (no spare user was ready; the nightly apply job draws them in its window); suspended until paid (its expiry is the time it was added)\nams1: its next apply needs a restart, since the user's credentials there are new: `node apply` makes it only with `--restart`, the night's run in its window\nlon1: its next apply needs a restart, since the user's credentials there are new: `node apply` makes it only with `--restart`, the night's run in its window\nnext: `mooringctl user alias {id}`, then `user agree`, then `node apply` each of those nodes, after payment the next hourly apply can resume the user and their profile can be exported\n",
            id = user.id
        )
    );
}

/// A user added unpaid is not active, so the cap on active users does not
/// refuse it, as it refuses an active one: the apply job holds its resume
/// back until a place is free.
#[test]
fn the_cap_does_not_refuse_an_unpaid_user() {
    let full = fixture(|parts| parts.capacity.max_active_users = NonZeroU16::new(3));
    let mut harness = adding(full.clone(), Some(LABEL));
    let outcome = harness.run(&["user", "add", "--unpaid"]);
    assert_eq!(outcome.code, 0, "{}", outcome.stderr);
    let after = store(&harness).load().unwrap().deployment;
    assert!(matches!(
        added(&full, &after).status,
        UserStatus::Suspended {
            reason: SuspendReason::Expired,
            ..
        }
    ));
}

/// The new user is active on a CFM 0.5 client, holds credentials on every
/// active node, and has no alias and no agreement record; the keychain
/// gains exactly its credentials; the generation is bumped, so every node
/// must be applied before the user's file can be exported.
#[test]
fn add_creates_an_active_user_with_credentials_on_every_node() {
    let before = fixture(|_| {});
    let mut harness = adding(before.clone(), Some(LABEL));
    let outcome = harness.run(&["user", "add"]);
    assert_eq!(outcome.code, 0, "{}", outcome.stderr);
    assert_eq!(outcome.stderr, "");
    assert_eq!(
        harness.console.asked,
        ["Label for this user (kept on this Mac only): "]
    );
    let after = store(&harness).load().unwrap().deployment;
    let user = added(&before, &after);
    assert_eq!(user.label.as_str(), LABEL);
    assert!(
        !outcome.stdout.contains(LABEL),
        "the label is never printed"
    );
    assert_eq!(user.client.line, ClientLine::Cfm05);
    assert!(user.client.capabilities.is_empty());
    assert_eq!(user.status, UserStatus::Active);
    assert_eq!(user.policy, UserPolicy::NONE);
    assert_eq!(user.alias, None);
    assert_eq!(user.agreement, None);
    let held: Vec<&str> = user.per_node.keys().map(NodeId::as_str).collect();
    assert_eq!(held, ["ams1", "lon1"]);
    assert_eq!(
        harness.secrets.refs(),
        user_refs(&user.id, &["ams1", "lon1"])
    );
    for secret_ref in harness.secrets.refs() {
        let material = harness.secrets.get(&secret_ref).unwrap();
        assert_eq!(material.kind(), secret_ref.kind());
    }
    assert_eq!(
        after.config_generation(),
        before.config_generation().next().unwrap()
    );
    assert_eq!(
        outcome.stdout,
        format!(
            "added user {}: CFM 0.5, credentials on ams1, lon1 (no spare user was ready; the nightly apply job draws them in its window)\n\
             ams1: its next apply needs a restart, since the user's credentials there are new: `node apply` makes it only with `--restart`, the night's run in its window\n\
             lon1: its next apply needs a restart, since the user's credentials there are new: `node apply` makes it only with `--restart`, the night's run in its window\n\
             next: `mooringctl user alias {}`, then `user agree`, then `node apply` each of those nodes, then `user export`\n",
            user.id, user.id
        )
    );
    // No node has confirmed the new generation yet: each is stale until
    // `node apply`, and the export refuses the user until then.
    for node in after.nodes().values() {
        let applied = node.lifecycle.applied().unwrap();
        assert!(applied.config_generation < after.config_generation());
    }
    let refusal = export_secret_refs(&after, &user.id, UnixTime::from_secs(NOW)).unwrap_err();
    assert_eq!(refusal.kind(), ExportErrorKind::AgreementNotAccepted);
}

/// The next steps `user add` prints for an active user need one apply
/// before the export. Under the shipped gate, open from revision 2, the
/// user's `user agree` brings them under the abuse guard, a configuration
/// change (design §11.8), so it comes before `node apply`, which then
/// covers the add and the acceptance together: an acceptance taken after
/// the apply would put every node behind again. Followed as printed, with
/// every node confirming the generation for `node apply`, the export's
/// checks pass.
#[test]
fn an_active_users_next_steps_need_one_apply_before_the_export() {
    let before = fixture(|_| {});
    let mut harness = adding(before.clone(), Some(LABEL));
    assert_eq!(harness.abuse_guard, AbuseGuardAgreement::SHIPPED);
    let outcome = harness.run(&["user", "add"]);
    assert_eq!(outcome.code, 0, "{}", outcome.stderr);
    let id = added(&before, &store(&harness).load().unwrap().deployment).id;
    let (_, next) = outcome.stdout.split_once("next: ").unwrap();
    let at = |step: &str| {
        next.find(step)
            .unwrap_or_else(|| panic!("no {step} in {next}"))
    };
    assert!(
        at("`user agree`") < at("`node apply`") && at("`node apply`") < at("`user export`"),
        "{next}"
    );
    let agreed = harness.run(&["user", "agree", id.as_str()]);
    assert_eq!(agreed.code, 0, "{}", agreed.stderr);
    let saved = store(&harness);
    let generation = saved.load().unwrap().deployment.config_generation();
    assert_eq!(
        generation,
        before.config_generation().next().unwrap().next().unwrap()
    );
    for node in saved.load().unwrap().deployment.nodes().values() {
        let applied = *node.lifecycle.applied().unwrap();
        saved
            .record(
                generation,
                Bookkeeping::Applied {
                    node: node.id.clone(),
                    applied: AppliedConfig {
                        config_generation: generation,
                        ..applied
                    },
                },
            )
            .unwrap();
    }
    let after = saved.load().unwrap().deployment;
    export_secret_refs(&after, &id, UnixTime::from_secs(NOW)).unwrap();
}

#[test]
fn add_takes_the_client_line_and_the_mlkem_opt_in() {
    for (args, line, capabilities) in [
        (
            &["user", "add", "--client", "cfm04"][..],
            ClientLine::Cfm04,
            vec![],
        ),
        (
            &["user", "add", "--mlkem"][..],
            ClientLine::Cfm05,
            vec![Capability::RealityMlkemOptIn],
        ),
    ] {
        let before = fixture(|_| {});
        let mut harness = adding(before.clone(), Some(LABEL));
        let outcome = harness.run(args);
        assert_eq!(outcome.code, 0, "{}", outcome.stderr);
        let user = added(&before, &store(&harness).load().unwrap().deployment);
        assert_eq!(user.client.line, line);
        assert_eq!(
            user.client.capabilities.into_iter().collect::<Vec<_>>(),
            capabilities
        );
    }
}

/// A retiring node is on its way out: a new user gets no credentials there.
#[test]
fn add_skips_a_retiring_node() {
    let before = fixture(|parts| {
        for user in &mut parts.users {
            user.per_node.remove(&node("ams1"));
        }
        let ams1 = parts
            .nodes
            .iter_mut()
            .find(|candidate| candidate.id == node("ams1"))
            .unwrap();
        let site = ams1.lifecycle.site().unwrap().clone();
        ams1.lifecycle = NodeLifecycle::Retiring { site };
    });
    let mut harness = adding(before.clone(), Some(LABEL));
    assert_eq!(harness.run(&["user", "add"]).code, 0);
    let user = added(&before, &store(&harness).load().unwrap().deployment);
    let held: Vec<&str> = user.per_node.keys().map(NodeId::as_str).collect();
    assert_eq!(held, ["lon1"]);
    assert_eq!(harness.secrets.refs(), user_refs(&user.id, &["lon1"]));
}

/// With no node planned, adopted or applied, the user is added holding no
/// credentials, and the command says so.
#[test]
fn a_user_added_with_no_active_node_holds_no_credentials() {
    let before = fixture(|parts| {
        parts.nodes.clear();
        for user in &mut parts.users {
            user.per_node.clear();
        }
    });
    let mut harness = adding(before.clone(), Some(LABEL));
    let outcome = harness.run(&["user", "add"]);
    assert_eq!(outcome.code, 0, "{}", outcome.stderr);
    let user = added(&before, &store(&harness).load().unwrap().deployment);
    assert!(user.per_node.is_empty());
    assert!(harness.secrets.is_empty());
    assert!(
        outcome.stdout.starts_with(&format!(
            "added user {}: CFM 0.5, no credentials yet: no node is active (no spare user was ready; the nightly apply job draws them in its window)\nnext: ",
            user.id
        )),
        "{}",
        outcome.stdout
    );
}

/// The label is typed at the terminal, which waits as long as the operator
/// takes, so the nodes the user gets credentials on are read once it is
/// there. A planned node cancelled meanwhile (`node cancel` in another
/// terminal) leaves with a record that keeps the generation, which the
/// add's own compare-and-swap would not notice: read before the prompt,
/// the user would hold credentials on a node that is gone, and the store
/// would refuse it once the label was typed.
#[test]
fn a_node_cancelled_while_the_label_is_typed_is_not_one_the_user_is_added_to() {
    let before = fixture(|parts| {
        let ams1 = parts
            .nodes
            .iter_mut()
            .find(|candidate| candidate.id == node("ams1"))
            .unwrap();
        ams1.lifecycle = NodeLifecycle::Planned;
    });
    let mut harness = adding(before.clone(), Some(LABEL));
    let support = harness.support_dir();
    harness.console.meanwhile = Some(Box::new(move || {
        let store = Store::new(support);
        let generation = store.load().unwrap().deployment.config_generation();
        let cancelled = record_with_secrets(
            &store,
            &mut InMemorySecretStore::new(),
            generation,
            Bookkeeping::PlanCancelled {
                node: node("ams1"),
                at: UnixTime::from_secs(NOW),
            },
        );
        // Its keychain is not this one: the commit stands.
        assert!(
            matches!(cancelled, Err(StoreError::SecretCleanup { .. })),
            "{cancelled:?}"
        );
    }));
    let outcome = harness.run(&["user", "add"]);
    assert_eq!(outcome.code, 0, "{}", outcome.stderr);
    assert_eq!(outcome.stderr, "");
    assert!(harness.console.meanwhile.is_none());
    let after = store(&harness).load().unwrap().deployment;
    assert!(!after.nodes().contains_key(&node("ams1")));
    let user = added(&before, &after);
    let held: Vec<&str> = user.per_node.keys().map(NodeId::as_str).collect();
    assert_eq!(held, ["lon1"]);
    assert_eq!(harness.secrets.refs(), user_refs(&user.id, &["lon1"]));
    assert!(
        outcome.stdout.starts_with(&format!(
            "added user {}: CFM 0.5, credentials on lon1 (no spare user was ready; the nightly apply job draws them in its window)\n",
            user.id
        )),
        "{}",
        outcome.stdout
    );
    // The cancel kept the generation; the add is the one change since.
    assert_eq!(
        after.config_generation(),
        before.config_generation().next().unwrap()
    );
}

/// A configuration change made while the label is typed (another command
/// in another terminal) is in the state the add reads once the label is
/// there, so the add builds on it instead of being refused for a
/// generation it read before the prompt.
#[test]
fn a_configuration_change_made_while_the_label_is_typed_does_not_refuse_the_add() {
    let before = fixture(|_| {});
    let mut harness = adding(before.clone(), Some(LABEL));
    change_the_configuration_meanwhile(&mut harness);
    let outcome = harness.run(&["user", "add"]);
    assert_eq!(outcome.code, 0, "{}", outcome.stderr);
    assert!(harness.console.meanwhile.is_none());
    let after = store(&harness).load().unwrap().deployment;
    let user = added(&before, &after);
    let held: Vec<&str> = user.per_node.keys().map(NodeId::as_str).collect();
    assert_eq!(held, ["ams1", "lon1"]);
    assert_eq!(
        after.capacity().max_active_users,
        NonZeroU16::new(CAP_RAISED_MEANWHILE)
    );
    // The other command's change, then the add.
    assert_eq!(
        after.config_generation(),
        before.config_generation().next().unwrap().next().unwrap()
    );
}

/// A label typed in bytes that are not UTF-8 is refused like any other
/// label that is not one, and nothing is written.
#[test]
fn a_label_that_is_not_utf_8_is_refused() {
    let mut harness = harness_with(fixture(|_| {}));
    harness
        .console
        .lines
        .push_back(Some(vec![b'a', 0xff, b'b']));
    let before = state_bytes(&harness);
    let outcome = harness.run(&["user", "add"]);
    assert_eq!(outcome.code, EXIT_LOCAL);
    assert_eq!(
        outcome.stderr,
        "mooringctl: the label was not accepted\n  caused by: label must be 1-64 characters, without control characters or surrounding whitespace\n"
    );
    assert_eq!(state_bytes(&harness), before);
    assert!(harness.secrets.is_empty());
}

/// Every refusal exits 1, leaves `state.json` byte for byte as it was and
/// writes nothing to the keychain.
#[test]
fn add_refusals_change_nothing() {
    let full = fixture(|parts| parts.capacity.max_active_users = NonZeroU16::new(3));
    let cases: [(Deployment, Option<&str>, &[&str], &str); 5] = [
        (
            fixture(|_| {}),
            Some(LABEL),
            &["user", "add", "--client", "cfm04", "--mlkem"],
            "mooringctl: CFM 0.4 does not accept the ML-KEM opt-in; drop --mlkem or use --client cfm05\n",
        ),
        (
            fixture(|_| {}),
            None,
            &["user", "add"],
            "mooringctl: no terminal to ask for the label (it is never taken from an argument)\n",
        ),
        (
            fixture(|_| {}),
            Some(""),
            &["user", "add"],
            "mooringctl: the label was not accepted\n  caused by: label must be 1-64 characters, without control characters or surrounding whitespace\n",
        ),
        (
            fixture(|_| {}),
            Some(&"x".repeat(300)),
            &["user", "add"],
            "mooringctl: the label was not accepted\n  caused by: label must be 1-64 characters, without control characters or surrounding whitespace\n",
        ),
        (
            full,
            Some(LABEL),
            &["user", "add"],
            "mooringctl: the state was not changed\n  caused by: the new or changed deployment is invalid\n  caused by: 4 users are active, more than the cap of 3\n",
        ),
    ];
    for (deployment, label, args, stderr) in cases {
        let mut harness = adding(deployment, label);
        let before = state_bytes(&harness);
        let outcome = harness.run(args);
        assert_eq!(outcome.code, EXIT_LOCAL, "{args:?}");
        assert_eq!(outcome.stdout, "");
        assert_eq!(outcome.stderr, stderr, "{args:?}");
        assert_eq!(state_bytes(&harness), before);
        assert!(harness.secrets.is_empty(), "{args:?}");
    }
}

/// `user alias` gives a user without one a random alias; it is a
/// configuration change, so the generation is bumped.
#[test]
fn alias_gives_a_user_a_random_alias_once() {
    let before = fixture(|_| {});
    let user = before.users().keys().next().unwrap().clone();
    assert_eq!(before.users()[&user].alias, None);
    let mut harness = harness_with(before.clone());
    let outcome = harness.run(&["user", "alias", user.as_str()]);
    assert_eq!(outcome.code, 0, "{}", outcome.stderr);
    let after = store(&harness).load().unwrap().deployment;
    let alias = after.users()[&user].alias.clone().unwrap();
    assert_eq!(
        outcome.stdout,
        format!(
            "user {user} has the alias {alias}; every node it holds needs `node apply` before its next export\n"
        )
    );
    assert_eq!(
        after.config_generation(),
        before.config_generation().next().unwrap()
    );
    // Nothing else changed.
    let mut expected = before.into_parts();
    expected.users[0].alias = Some(alias.clone());
    expected.config_generation = after.config_generation();
    assert_eq!(after, Deployment::try_from(expected).unwrap());
    // An alias is never replaced, and an unknown user has none to get.
    let bytes = state_bytes(&harness);
    let again = harness.run(&["user", "alias", user.as_str()]);
    assert_eq!(again.code, EXIT_LOCAL);
    assert_eq!(
        again.stderr,
        format!("mooringctl: user {user} already has the alias {alias}\n")
    );
    let unknown = harness.run(&["user", "alias", "zzzzzzzzzz"]);
    assert_eq!(unknown.code, EXIT_LOCAL);
    assert_eq!(unknown.stderr, "mooringctl: unknown user zzzzzzzzzz\n");
    assert_eq!(state_bytes(&harness), bytes);
}

/// A harness holding the fixture with its three spare users, as `edit`
/// leaves it, each applied node having confirmed the bundle this build
/// renders for it with the stand-in engines the harness pins, and their
/// secrets in the keychain, with `LABEL` typed at the prompt.
fn adding_with_spares(edit: impl FnOnce(&mut DeploymentParts)) -> (Deployment, Harness) {
    let fixture = mooring_fixtures::two_nodes_three_users()
        .unwrap()
        .with_spares(3)
        .unwrap();
    let mut parts = fixture.deployment.into_parts();
    edit(&mut parts);
    let before = confirmed_as_rendered(Deployment::try_from(parts).unwrap(), &fixture.secrets);
    let mut harness = adding(before.clone(), Some(LABEL));
    harness.engine_pins = stand_in_pins();
    for secret_ref in before.required_secrets() {
        let material = fixture.secrets.material(&secret_ref).unwrap();
        harness
            .secrets
            .put(SecretEntry::new(secret_ref, material).unwrap())
            .unwrap();
    }
    (before, harness)
}

fn spare_ids(deployment: &Deployment) -> Vec<&str> {
    deployment.spares().keys().map(UserId::as_str).collect()
}

/// The user takes the spare with the lowest id, and with it the spare's
/// credentials, which the keychain holds already under that id: nothing is
/// minted, nothing deleted. Each node had confirmed the deployment's
/// generation, so each next apply adds the user to the running Xray.
#[test]
fn add_takes_the_spare_with_the_lowest_id_and_its_credentials() {
    let (before, mut harness) = adding_with_spares(|_| {});
    let keychain = harness.secrets.refs();
    let outcome = harness.run(&["user", "add"]);
    assert_eq!(outcome.code, 0, "{}", outcome.stderr);
    let after = store(&harness).load().unwrap().deployment;
    let user = added(&before, &after);
    assert_eq!(user.id.as_str(), "fxuseraaga");
    assert_eq!(user.per_node, before.spares()[&user.id].per_node);
    assert_eq!(user.status, UserStatus::Active);
    assert_eq!(spare_ids(&after), ["fxuseraagb", "fxuseraagc"]);
    assert_eq!(harness.secrets.refs(), keychain);
    assert_eq!(
        after.config_generation(),
        before.config_generation().next().unwrap()
    );
    assert_eq!(
        outcome.stdout,
        "added user fxuseraaga: CFM 0.5, credentials on ams1, lon1 (a spare user, 2 left)\n\
         ams1: its next apply adds the user to the running Xray, with no restart for this add; a later acceptance that changes guard routing needs its own apply\n\
         lon1: its next apply adds the user to the running Xray, with no restart for this add; a later acceptance that changes guard routing needs its own apply\n\
         next: `mooringctl user alias fxuseraaga`, then `user agree`, then `node apply` each of those nodes, then `user export`\n"
    );
}

/// A node the spare holds no credentials on (one planned since it was
/// drawn) gets fresh ones under the spare's id, and its next apply
/// needs a restart; a node behind the deployment carries other
/// changes; a node not yet applied gets no line.
#[test]
fn each_node_says_what_its_next_apply_does() {
    let (before, mut harness) = adding_with_spares(|parts| {
        parts.config_generation = parts.config_generation.next().unwrap();
        for spare in &mut parts.spares {
            spare.per_node.remove(&node("ams1"));
        }
    });
    let keychain = harness.secrets.refs();
    let outcome = harness.run(&["user", "add"]);
    assert_eq!(outcome.code, 0, "{}", outcome.stderr);
    let user = added(&before, &store(&harness).load().unwrap().deployment);
    assert_eq!(user.id.as_str(), "fxuseraaga");
    let minted: BTreeSet<SecretRef> = harness
        .secrets
        .refs()
        .difference(&keychain)
        .cloned()
        .collect();
    assert_eq!(minted, user_refs(&user.id, &["ams1"]));
    assert_eq!(
        outcome.stdout.lines().nth(1).unwrap(),
        "ams1: its next apply needs a restart, since the user's credentials there are new: `node apply` makes it only with `--restart`, the night's run in its window"
    );
    assert_eq!(
        outcome.stdout.lines().nth(2).unwrap(),
        "lon1: its next apply also carries changes it has not applied yet: if any needs a restart, `node apply` makes it only with `--restart`, the night's run in its window"
    );
    let (_, mut harness) = adding_with_spares(|parts| {
        for node in &mut parts.nodes {
            if let NodeLifecycle::Applied { site, .. } = &node.lifecycle
                && node.id == self::node("lon1")
            {
                node.lifecycle = NodeLifecycle::Adopted { site: site.clone() };
            }
        }
    });
    let outcome = harness.run(&["user", "add"]);
    assert_eq!(outcome.code, 0, "{}", outcome.stderr);
    let lines: Vec<&str> = outcome.stdout.lines().collect();
    assert_eq!(lines.len(), 3, "{}", outcome.stdout);
    assert_eq!(
        lines[1],
        "ams1: its next apply adds the user to the running Xray, with no restart for this add; a later acceptance that changes guard routing needs its own apply"
    );
}

/// A node whose last apply was of another build's bundle carries what
/// this build renders differently: its next apply may restart its
/// engines, whatever the user holds there.
#[test]
fn a_node_that_confirmed_another_build_s_bundle_carries_the_difference() {
    let (before, mut harness) = adding_with_spares(|_| {});
    store(&harness)
        .record(
            before.config_generation(),
            Bookkeeping::Applied {
                node: node("lon1"),
                applied: AppliedConfig {
                    config_generation: before.config_generation(),
                    digest: Sha256Digest::of(b"the bundle another build rendered"),
                },
            },
        )
        .unwrap();
    let outcome = harness.run(&["user", "add"]);
    assert_eq!(outcome.code, 0, "{}", outcome.stderr);
    let lines: Vec<&str> = outcome.stdout.lines().collect();
    assert_eq!(
        lines[1..3],
        [
            "ams1: its next apply adds the user to the running Xray, with no restart for this add; a later acceptance that changes guard routing needs its own apply",
            "lon1: its next apply also carries what this build renders differently from what it last applied: \
             if any of that needs a restart, `node apply` makes it only with `--restart`, the night's run in its window",
        ],
        "{}",
        outcome.stdout
    );
}

/// What each node's next apply does is decided before the add, from the
/// secrets and the engines this build pins: a keychain that refuses to be
/// read, a build pinning no engine, or a bundle that cannot be rendered
/// refuses the add with nothing written.
#[test]
fn a_node_that_cannot_be_rendered_refuses_the_add() {
    let (_, mut harness) = adding_with_spares(|_| {});
    let (state, keychain) = (state_bytes(&harness), harness.secrets.refs());
    *harness.keychain.lock().unwrap() = Refusals {
        get: Some(-25308),
        ..Refusals::default()
    };
    let outcome = harness.run(&["user", "add"]);
    assert_eq!(outcome.code, EXIT_LOCAL, "{}", outcome.stdout);
    assert_eq!(outcome.stdout, "");
    assert_eq!(
        outcome.stderr,
        "mooringctl: the user was not added: reading the deployment's secrets from the keychain, \
         to tell what each node's next apply does, failed\n  \
         caused by: keychain get failed with OSStatus -25308\n"
    );
    assert_eq!(state_bytes(&harness), state);
    assert_eq!(harness.secrets.refs(), keychain);

    let (_, mut harness) = adding_with_spares(|_| {});
    harness.engine_pins = Vec::new();
    let outcome = harness.run(&["user", "add"]);
    assert_eq!(outcome.code, EXIT_LOCAL, "{}", outcome.stdout);
    assert_eq!(
        outcome.stderr,
        format!(
            "mooringctl: the user was not added: ams1's bundle could not be rendered, \
             to tell what its next apply does\n  \
             caused by: no pinned engine file at {}\n",
            harness
                .support_dir()
                .join("engines/linux-amd64/xray")
                .display()
        )
    );
    assert_eq!(state_bytes(&harness), state);

    // Two users holding one credential on lon1, which rendering refuses.
    let (_, mut harness) = adding_with_spares(|_| {});
    let lon1 = node("lon1");
    let shared = harness
        .secrets
        .get(&SecretRef::UserVlessUuid(
            UserId::parse("fxuseraaab").unwrap(),
            lon1.clone(),
        ))
        .unwrap();
    harness
        .secrets
        .put(
            SecretEntry::new(
                SecretRef::UserVlessUuid(UserId::parse("fxuseraaac").unwrap(), lon1),
                shared,
            )
            .unwrap(),
        )
        .unwrap();
    let outcome = harness.run(&["user", "add"]);
    assert_eq!(outcome.code, EXIT_LOCAL, "{}", outcome.stdout);
    assert_eq!(outcome.stdout, "");
    assert_eq!(
        outcome.stderr,
        "mooringctl: the user was not added: lon1's bundle could not be rendered, \
         to tell what its next apply does\n  \
         caused by: a value from or for the node was not accepted\n  \
         caused by: user fxuseraaab and user fxuseraaac share a credential on node lon1 (VlessUuid)\n"
    );
    assert_eq!(state_bytes(&harness), state);
}

/// A spare's credentials on a node now retiring are no new user's: they
/// are left out, and the store deletes them from the keychain; the other
/// spares keep theirs.
#[test]
fn a_spare_s_credentials_on_a_retiring_node_are_deleted() {
    let (before, mut harness) = adding_with_spares(|parts| {
        let ams1 = parts
            .nodes
            .iter_mut()
            .find(|candidate| candidate.id == node("ams1"))
            .unwrap();
        let site = ams1.lifecycle.site().unwrap().clone();
        ams1.lifecycle = NodeLifecycle::Retiring { site };
    });
    let keychain = harness.secrets.refs();
    let outcome = harness.run(&["user", "add"]);
    assert_eq!(outcome.code, 0, "{}", outcome.stderr);
    let after = store(&harness).load().unwrap().deployment;
    let user = added(&before, &after);
    let held: Vec<&str> = user.per_node.keys().map(NodeId::as_str).collect();
    assert_eq!(held, ["lon1"]);
    let deleted: BTreeSet<SecretRef> = keychain
        .difference(&harness.secrets.refs())
        .cloned()
        .collect();
    assert_eq!(deleted, user_refs(&user.id, &["ams1"]));
    for spare in after.spares().values() {
        let held: Vec<&str> = spare.per_node.keys().map(NodeId::as_str).collect();
        assert_eq!(held, ["ams1", "lon1"]);
    }
}

/// Should the keychain refuse to delete a taken spare's credentials on a
/// retiring node, the user is added all the same: the report says so,
/// with the user's id, and the command fails for what was left behind.
#[test]
fn a_spare_s_credentials_left_behind_still_report_the_user() {
    let (before, mut harness) = adding_with_spares(|parts| {
        let ams1 = parts
            .nodes
            .iter_mut()
            .find(|candidate| candidate.id == node("ams1"))
            .unwrap();
        let site = ams1.lifecycle.site().unwrap().clone();
        ams1.lifecycle = NodeLifecycle::Retiring { site };
    });
    let keychain = harness.secrets.refs();
    *harness.keychain.lock().unwrap() = Refusals {
        delete: Some(-25308),
        ..Refusals::default()
    };
    let outcome = harness.run(&["user", "add"]);
    assert_eq!(outcome.code, EXIT_LOCAL, "{}", outcome.stdout);
    let user = added(&before, &store(&harness).load().unwrap().deployment);
    assert_eq!(
        outcome.stdout,
        format!(
            "added user {id}: CFM 0.5, credentials on lon1 (a spare user, 2 left)\n\
             lon1: its next apply adds the user to the running Xray, with no restart for this add; a later acceptance that changes guard routing needs its own apply\n\
             next: `mooringctl user alias {id}`, then `user agree`, then `node apply` each of those nodes, then `user export`\n",
            id = user.id
        )
    );
    assert_eq!(
        outcome.stderr,
        format!(
            "mooringctl: the change is committed, but deleting the keychain items it no longer references \
             failed for those named below; nothing uses them, and any that is still there can be deleted by hand\n  \
             caused by: state committed at config generation 2, but deleting secrets failed: \
             user/{id}/ams1/vless-uuid: keychain delete failed with OSStatus -25308; \
             user/{id}/ams1/hy2-password: keychain delete failed with OSStatus -25308; \
             user/{id}/ams1/loop-uuid: keychain delete failed with OSStatus -25308\n",
            id = user.id
        )
    );
    assert_eq!(harness.secrets.refs(), keychain);
}

#[test]
fn an_unpaid_user_taking_a_prepared_spare_is_not_advertised_as_open() {
    let (initial, mut harness) = adding_with_spares(|_| {});
    let result = harness.run(&["user", "add", "--unpaid"]);
    assert_eq!(result.code, 0, "{}", result.stderr);
    let after = store(&harness).load().unwrap().deployment;
    let user = added(&initial, &after);
    assert!(after.nodes().keys().all(|node| !user.is_served_on(node)));
    assert!(
        result
            .stdout
            .contains("lon1: its next apply keeps the unpaid user unserved, with no restart")
    );
    assert!(!result.stdout.contains("adds the user to the running Xray"));
}
