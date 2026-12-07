// SPDX-License-Identifier: GPL-3.0-or-later

//! What one run of the apply job did, three ways: the operator's report on
//! standard output, which names users by id; the log's lines, which count
//! users and name none (design §15.7: a log line can outlive the 13 months
//! the agreement keeps a user's records); and, with `--json`, one JSON line
//! (version 4): `{"version":4,"at":<secs>,"ran":false}` for a firing outside
//! the window that found nothing to resume, otherwise `ran: true` with
//! `form`, `policy`, `removals`, `nodes` and `revocations` (2026-11-12: what
//! the node applies settled and what still waits). The `form` is `full` for
//! the whole job, and `expiry_resumes` for an hourly firing outside the
//! window, whose `removals` is `null`, and whose `nodes` and `revocations`
//! are `null` when it resumed no one and so applied no node. Version 1 had
//! no `form`, and every run it reported was the whole job.
//! Version 3 adds the full run's spare-user step; an hourly resume reports it as null.
//! Version 4 adds render drift on full runs.

use std::io::Write;

use mooring_daemon_core::apply::{Kept, Lapse, Lapsed, Suspension, Unrenewed};
use mooring_model::user::SuspendReason;
use mooring_model::{ConfigGeneration, NodeId, UnixTime, UserId};
use serde::Serialize;

use crate::error::CommandError;
use crate::payments::notes::stamp;
use crate::revocation::{Commits, Pending};
use crate::state::output;

/// The version of the `--json` outcome.
pub(crate) const OUTCOME_VERSION: u32 = 4;

/// What refused the policy step, in words that name no user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RefusalKind {
    /// The payment ledger or the pull's settings cannot be read.
    PaymentFiles,
    /// The collected usage cannot be read or is inconsistent.
    Usage,
    /// An expiry or quota suspension is dated after the run's time.
    ClockSteppedBack,
    /// The policy could not be evaluated otherwise.
    Policy,
}

impl RefusalKind {
    const fn words(self) -> &'static str {
        match self {
            Self::PaymentFiles => {
                "the payment ledger or the pull's settings cannot be read, and a paid user would be read as unpaid"
            }
            Self::Usage => "the usage the daemon collected cannot be read or is inconsistent",
            Self::ClockSteppedBack => {
                "a suspension is dated after now: the clock stepped back, or a record is wrong"
            }
            Self::Policy => "the users' policy could not be evaluated",
        }
    }
}

/// Why the policy step was not carried out.
#[derive(Debug, Serialize)]
pub(crate) struct Refusal {
    /// What refused it.
    pub(crate) kind: RefusalKind,
    /// The error, which may name a user.
    pub(crate) error: String,
}

/// Which change failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Change {
    /// A suspension.
    Suspend,
    /// A resume.
    Resume,
    /// A revocation three months after expiry.
    Revoke,
}

/// A change of the policy step that failed.
#[derive(Debug, Serialize)]
pub(crate) struct FailedChange {
    /// The user.
    pub(crate) user: UserId,
    /// Which change.
    pub(crate) change: Change,
    /// Why.
    pub(crate) error: String,
}

/// What the policy step carried out and reported.
#[derive(Debug, Default, Serialize)]
pub(crate) struct PolicyDone {
    /// The suspensions made, each at the run's time.
    pub(crate) suspended: Vec<Suspension>,
    /// The lapsed suspensions resumed.
    pub(crate) resumed: Vec<Lapsed>,
    /// The users suspended at expiry and revoked, their service unrenewed
    /// three months after it expired (the agreement's clause 6 from
    /// revision 2).
    pub(crate) revoked: Vec<Unrenewed>,
    /// The lapsed suspensions the cap on active users holds back.
    pub(crate) held_back: Vec<Lapsed>,
    /// The lapsed suspensions kept, since the user would be suspended
    /// again at once.
    pub(crate) kept: Vec<Kept>,
    /// The users due for revocation at expiry whose revocation waits for
    /// a payment pull that succeeded since it fell due: left suspended, and
    /// revoked by a later run once one has.
    pub(crate) revocation_awaiting_pull: Vec<Unrenewed>,
    /// The users as long unrenewed whose accepted agreement does not
    /// provide for revoking them: left suspended, for the operator to
    /// decide.
    pub(crate) revocation_not_covered: Vec<Unrenewed>,
    /// The changes that failed.
    pub(crate) failed: Vec<FailedChange>,
    /// The users with a quota that was not checked, since their usage this
    /// cycle is unknown.
    pub(crate) quotas_unchecked: Vec<UserId>,
    /// Why no usage report could be made, if none could.
    pub(crate) usage_behind: Option<String>,
}

/// The policy step's outcome.
#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PolicyOutcome {
    /// Nothing of it was carried out.
    Refused(Refusal),
    /// It was carried out.
    CarriedOut(Box<PolicyDone>),
}

impl PolicyOutcome {
    /// Whether the run's clock stepped back, so that removals wait.
    pub(crate) const fn clock_stepped_back(&self) -> bool {
        matches!(
            self,
            Self::Refused(Refusal {
                kind: RefusalKind::ClockSteppedBack,
                ..
            })
        )
    }

    /// The report's lines.
    pub(crate) fn lines(&self) -> Vec<String> {
        let done = match self {
            Self::Refused(refusal) => {
                return vec![format!(
                    "policy step not carried out: {}: {}",
                    refusal.kind.words(),
                    refusal.error
                )];
            }
            Self::CarriedOut(done) => done,
        };
        let mut lines = Vec::new();
        for suspension in &done.suspended {
            lines.push(format!(
                "suspended {}: {}",
                suspension.user,
                reason(suspension.reason)
            ));
        }
        for lapsed in &done.resumed {
            lines.push(format!("resumed {}, {}", lapsed.user, suspended(lapsed)));
        }
        for due in &done.revoked {
            lines.push(format!(
                "revoked {}: suspended at expiry since {}, its service expired at {} and was not renewed in three months",
                due.user,
                stamp(due.since),
                stamp(due.expired_at)
            ));
        }
        for lapsed in &done.held_back {
            lines.push(format!(
                "held back by the cap on active users: {}, {}; still suspended",
                lapsed.user,
                suspended(lapsed)
            ));
        }
        for kept in &done.kept {
            lines.push(format!(
                "kept suspended: {}, {}, but it would be suspended again at once ({})",
                kept.lapsed.user,
                suspended(&kept.lapsed),
                reason(kept.again)
            ));
        }
        for due in &done.revocation_awaiting_pull {
            lines.push(format!(
                "not revoked yet: {}, suspended at expiry since {}, whose service expired at {} and was not renewed in three months; that fell due at {}, and the final live payment page has not been confirmed since then; a renewal may still be on a later page",
                due.user,
                stamp(due.since),
                stamp(due.expired_at),
                stamp(due.due)
            ));
        }
        for due in &done.revocation_not_covered {
            lines.push(format!(
                "not revoked: {}, suspended at expiry since {}, whose service expired at {} and was not renewed in three months; the agreement it accepted does not provide for revoking it, so that is yours to decide (`mooringctl user revoke {}`)",
                due.user,
                stamp(due.since),
                stamp(due.expired_at),
                due.user
            ));
        }
        for failed in &done.failed {
            let change = match failed.change {
                Change::Suspend => "suspending",
                Change::Resume => "resuming",
                Change::Revoke => "revoking",
            };
            lines.push(format!("{change} {} failed: {}", failed.user, failed.error));
        }
        if !done.quotas_unchecked.is_empty() {
            let users: Vec<String> = done
                .quotas_unchecked
                .iter()
                .map(ToString::to_string)
                .collect();
            lines.push(format!(
                "quotas not checked for {} user(s) ({}): {}",
                users.len(),
                users.join(", "),
                done.usage_behind
                    .as_deref()
                    .unwrap_or("their usage this cycle is unknown")
            ));
        }
        lines
    }

    /// The log's line, which names no user.
    pub(crate) fn log_line(&self) -> String {
        match self {
            Self::Refused(refusal) => {
                format!("policy step not carried out: {}", refusal.kind.words())
            }
            Self::CarriedOut(done) => {
                let mut line = format!(
                    "policy: {} suspended, {} resumed, {} held back by the cap, {} kept suspended, {} failed",
                    done.suspended.len(),
                    done.resumed.len(),
                    done.held_back.len(),
                    done.kept.len(),
                    done.failed.len()
                );
                if !done.quotas_unchecked.is_empty() {
                    line.push_str(&format!(
                        "; quotas not checked for {} user(s)",
                        done.quotas_unchecked.len()
                    ));
                }
                if !done.revoked.is_empty() {
                    line.push_str(&format!(
                        "; {} revoked three months after expiry",
                        done.revoked.len()
                    ));
                }
                if !done.revocation_awaiting_pull.is_empty() {
                    line.push_str(&format!(
                        "; {} due for revocation waiting for a payment pull",
                        done.revocation_awaiting_pull.len()
                    ));
                }
                if !done.revocation_not_covered.is_empty() {
                    line.push_str(&format!(
                        "; {} due for revocation that the agreement they accepted does not provide for",
                        done.revocation_not_covered.len()
                    ));
                }
                line
            }
        }
    }

    /// Whether a user was resumed, so that the nodes behind have someone
    /// new to serve.
    pub(crate) fn resumed_any(&self) -> bool {
        matches!(self, Self::CarriedOut(done) if !done.resumed.is_empty())
    }

    fn failures(&self) -> usize {
        match self {
            Self::Refused(_) => 1,
            Self::CarriedOut(done) => done.failed.len(),
        }
    }
}

/// A removal that failed.
#[derive(Debug, Serialize)]
pub(crate) struct FailedRemoval {
    /// The user, or none for the kept ids or for the step as a whole.
    pub(crate) user: Option<UserId>,
    /// Why.
    pub(crate) error: String,
}

/// What the removals did.
#[derive(Debug, Default, Serialize)]
pub(crate) struct RemovalsDone {
    /// The users removed, 13 months after their revocation.
    pub(crate) removed: Vec<UserId>,
    /// Whether kept ids whose records expired were dropped.
    pub(crate) kept_ids_dropped: bool,
    /// What failed.
    pub(crate) failed: Vec<FailedRemoval>,
}

/// The removals' outcome.
#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Removals {
    /// None was made: the clock stepped back.
    Skipped,
    /// They were made.
    Done(RemovalsDone),
}

impl Removals {
    /// The report's lines.
    pub(crate) fn lines(&self) -> Vec<String> {
        let done = match self {
            Self::Skipped => return vec![SKIPPED.to_owned()],
            Self::Done(done) => done,
        };
        let mut lines: Vec<String> = done
            .removed
            .iter()
            .map(|user| format!("removed {user}: revoked 13 months ago"))
            .collect();
        if done.kept_ids_dropped {
            lines.push("dropped the ids of removed users whose records have expired".to_owned());
        }
        for failed in &done.failed {
            lines.push(match &failed.user {
                Some(user) => format!("removing {user} failed: {}", failed.error),
                None => format!("removals failed: {}", failed.error),
            });
        }
        lines
    }

    /// The log's line, which names no user.
    pub(crate) fn log_line(&self) -> String {
        match self {
            Self::Skipped => SKIPPED.to_owned(),
            Self::Done(done) => format!(
                "removals: {} removed, {} failed{}",
                done.removed.len(),
                done.failed.len(),
                if done.kept_ids_dropped {
                    "; dropped the expired ids of removed users"
                } else {
                    ""
                }
            ),
        }
    }

    fn failures(&self) -> usize {
        match self {
            Self::Skipped => 0,
            Self::Done(done) => done.failed.len(),
        }
    }
}

const SKIPPED: &str = "removals skipped: the clock stepped back";

/// What the spare users' step changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub(crate) struct SparesDone {
    /// The spare users drawn.
    pub(crate) drawn: usize,
    /// The credentials given to spare users drawn earlier, one per spare
    /// and node.
    pub(crate) credentials: usize,
    /// The spare users ready once it ran.
    pub(crate) ready: usize,
}

/// Which part of the spare users' step failed. The log says this alone,
/// since the error may name a spare.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SparesFailure {
    /// The state cannot be read.
    State,
    /// Their ids or credentials could not be made.
    Credentials,
    /// Their credentials or the configuration change could not be written.
    Change,
}

impl SparesFailure {
    const fn words(self) -> &'static str {
        match self {
            Self::State => "the state cannot be read",
            Self::Credentials => "their ids or credentials could not be made",
            Self::Change => "their credentials or the configuration change could not be written",
        }
    }
}

/// The spare users' step's outcome. It counts spares and names none: each
/// id is a user's to come. Only a failure's error, in the report, may name
/// one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Spares {
    /// Not run: the run is outside the window (`apply --now`).
    OutsideWindow,
    /// It ran.
    Done(SparesDone),
    /// It failed, and changed nothing.
    Failed {
        /// Which part failed.
        kind: SparesFailure,
        /// Why, which may name a spare.
        error: String,
    },
}

impl Spares {
    /// Its line in the report: a failure with its error.
    pub(crate) fn line(&self) -> String {
        match self {
            Self::Failed { error, .. } => format!("spare users not topped up: {error}"),
            Self::OutsideWindow | Self::Done(_) => self.log_line(),
        }
    }

    /// Its line in the log, which names no spare: a failure by its kind.
    pub(crate) fn log_line(&self) -> String {
        match self {
            Self::OutsideWindow => {
                "spare users left as they are: outside the apply window, where the restart they need is expected"
                    .to_owned()
            }
            Self::Done(done) if done.drawn == 0 && done.credentials == 0 => {
                format!("spare users: {} ready", done.ready)
            }
            Self::Done(done) => format!(
                "spare users: {} drawn, {} credential set(s) given on nodes that lacked them; {} ready",
                done.drawn, done.credentials, done.ready
            ),
            Self::Failed { kind, .. } => format!("spare users not topped up: {}", kind.words()),
        }
    }

    const fn failures(&self) -> usize {
        match self {
            Self::Failed { .. } => 1,
            Self::OutsideWindow | Self::Done(_) => 0,
        }
    }

    const fn drawn(&self) -> usize {
        match self {
            Self::Done(done) => done.drawn,
            Self::OutsideWindow | Self::Failed { .. } => 0,
        }
    }
}

/// Which part of the render-drift step failed. The log says this alone,
/// since an error rendering a bundle may name a user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DriftFailure {
    /// The state cannot be read.
    State,
    /// The deployment's secrets cannot be read from the keychain.
    Secrets,
    /// The engines this build pins cannot be read.
    Engines,
    /// A node's bundle could not be rendered.
    Render,
    /// The configuration change could not be written.
    Change,
}

impl DriftFailure {
    const fn words(self) -> &'static str {
        match self {
            Self::State => "the state cannot be read",
            Self::Secrets => "the deployment's secrets cannot be read from the keychain",
            Self::Engines => "the engines this build pins cannot be read",
            Self::Render => "a node's bundle could not be rendered",
            Self::Change => "the configuration change could not be written",
        }
    }
}

/// The nodes on another build's bundle, and the generation made for them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Regenerated {
    /// The nodes, in id order.
    pub(crate) nodes: Vec<NodeId>,
    /// The deployment's new generation, which every applied node is behind.
    pub(crate) generation: ConfigGeneration,
}

/// The render-drift step's outcome. A node at the deployment's generation
/// is on another build's bundle when the bundle it confirmed is not the
/// one this build renders for it now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Drift {
    /// Not looked for: the run is outside the window (`apply --now`).
    OutsideWindow,
    /// No node at the deployment's generation is on another build's
    /// bundle, or none is at it.
    NoneFound,
    /// Some were, and the deployment was given a new generation for them.
    Regenerated(Regenerated),
    /// It failed, and changed nothing.
    Failed {
        /// Which part failed.
        kind: DriftFailure,
        /// Why, which may name a user.
        error: String,
    },
}

impl Drift {
    /// Its line in the report: a failure with its error.
    pub(crate) fn line(&self) -> String {
        match self {
            Self::Failed { error, .. } => format!("{NOT_HANDLED}: {error}"),
            Self::OutsideWindow | Self::NoneFound | Self::Regenerated(_) => self.log_line(),
        }
    }

    /// Its line in the log, which names no user: a failure by its kind.
    pub(crate) fn log_line(&self) -> String {
        match self {
            Self::OutsideWindow => {
                "nodes on another build's bundle left as they are: outside the apply window, where the restart they need is expected"
                    .to_owned()
            }
            Self::NoneFound => "no node that confirmed the configuration generation is on another build's bundle".to_owned(),
            Self::Regenerated(regenerated) => format!(
                "on another build's bundle: {}; generation {} made, so that the node applies below carry this build's",
                regenerated
                    .nodes
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", "),
                regenerated.generation
            ),
            Self::Failed { kind, .. } => format!("{NOT_HANDLED}: {}", kind.words()),
        }
    }

    const fn failures(&self) -> usize {
        match self {
            Self::Failed { .. } => 1,
            Self::OutsideWindow | Self::NoneFound | Self::Regenerated(_) => 0,
        }
    }
}

const NOT_HANDLED: &str = "nodes on another build's bundle not handled";

/// How one node's apply ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum NodeResult {
    /// The node confirmed the deployment's generation.
    Applied,
    /// It did not.
    Failed {
        /// Why.
        error: NodeFailure,
    },
}

/// What stands in a node's failure for a user its error names.
const A_USER: &str = "<user>";

/// Why a node's apply failed, naming no user: the error's text with each
/// of the deployment's user ids in it replaced by `<user>`. An error can
/// name a user (a user's secret, `user/<user>/lon1/vless-uuid`), and the
/// node's line goes to the log, which names none (§15.7). In the JSON
/// outcome it is that text alone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub(crate) struct NodeFailure(String);

impl NodeFailure {
    /// `error` with each of `users` replaced. A user id is ten random
    /// base32 characters, so no other text is taken for one.
    pub(crate) fn naming_no_user<'u>(
        error: &str,
        users: impl IntoIterator<Item = &'u UserId>,
    ) -> Self {
        Self(users.into_iter().fold(error.to_owned(), |text, user| {
            text.replace(user.as_str(), A_USER)
        }))
    }

    /// Its text.
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// One node's apply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct NodeOutcome {
    /// The node.
    pub(crate) node: NodeId,
    /// How it ended.
    pub(crate) result: NodeResult,
}

impl NodeOutcome {
    /// Its line, in the report and the log alike: it names a node only
    /// ([`NodeFailure`]), and an error's lines (ssh's own, say) are joined
    /// into one.
    pub(crate) fn log_line(&self) -> String {
        match &self.result {
            NodeResult::Applied => format!("{}: applied", self.node),
            NodeResult::Failed { error } => format!(
                "{}: apply failed: {}",
                self.node,
                error.as_str().split('\n').collect::<Vec<_>>().join(" / ")
            ),
        }
    }
}

/// The revocations the run's node applies settled (design §13.5), and the
/// users still being revoked after them.
#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Revocations {
    /// The state could not be read after the node applies, so none was
    /// recorded.
    Unread {
        /// Why.
        error: String,
    },
    /// None was recorded, as no removal is made, since the run takes its
    /// clock for one that stepped back: a record dates the revocation, and
    /// its removal 13 months later, by that clock.
    Skipped {
        /// The users being revoked, as the state was read, with what each
        /// waits on.
        pending: Vec<Pending>,
    },
    /// What was recorded and what still waits.
    Done(Commits),
}

impl Revocations {
    /// The report's lines: each revocation recorded and each failure, then
    /// each user still pending, with what it waits on.
    pub(crate) fn lines(&self) -> Vec<String> {
        let commits = match self {
            Self::Unread { error } => {
                return vec![format!(
                    "revocations not recorded: the state could not be read: {error}"
                )];
            }
            Self::Skipped { pending } => {
                let mut lines = vec![CLOCK_SKIPPED.to_owned()];
                lines.extend(pending_lines(pending));
                return lines;
            }
            Self::Done(commits) => commits,
        };
        let mut lines = commits.lines();
        lines.extend(pending_lines(&commits.pending));
        lines
    }

    /// The log's line, which names no user, when there is anything to say.
    pub(crate) fn log_line(&self) -> Option<String> {
        match self {
            Self::Unread { .. } => {
                Some("revocations not recorded: the state could not be read".to_owned())
            }
            Self::Skipped { pending } => Some(format!(
                "revocations not recorded: the clock stepped back; {} user(s) still pending",
                pending.len()
            )),
            Self::Done(commits) => {
                let quiet = commits.committed.is_empty()
                    && commits.failed.is_empty()
                    && commits.pending.is_empty();
                (!quiet).then(|| {
                    format!(
                        "revocations: {} committed, {} failed, {} user(s) still pending",
                        commits.committed.len(),
                        commits.failed.len(),
                        commits.pending.len()
                    )
                })
            }
        }
    }

    fn failures(&self) -> usize {
        match self {
            Self::Unread { .. } => 1,
            Self::Skipped { .. } => 0,
            Self::Done(commits) => commits.failed.len(),
        }
    }

    /// How many revocations were recorded, and how many users still wait.
    fn counts(&self) -> (usize, usize) {
        match self {
            Self::Unread { .. } => (0, 0),
            Self::Skipped { pending } => (0, pending.len()),
            Self::Done(commits) => (commits.committed.len(), commits.pending.len()),
        }
    }
}

const CLOCK_SKIPPED: &str =
    "revocations not recorded: the clock stepped back, and a record would date a revocation by it";

/// A line for each user still being revoked, with what it waits on.
fn pending_lines(pending: &[Pending]) -> impl Iterator<Item = String> + '_ {
    pending.iter().map(|pending| {
        format!(
            "revocation pending: {} waits on {}",
            pending.user,
            pending.nodes_text()
        )
    })
}

/// The node applies a run made, and the records of the revocations made
/// after them.
#[derive(Debug)]
pub(crate) struct Applies {
    /// The applies of the nodes behind.
    pub(crate) nodes: Vec<NodeOutcome>,
    /// The revocations those applies, or earlier ones, settled, and what
    /// still waits.
    pub(crate) revocations: Revocations,
}

/// Which form of the job ran, and what it did after the policy step.
#[derive(Debug)]
pub(crate) enum Form {
    /// The whole job, in the window or at the operator's `--now`.
    Full {
        /// The removals.
        removals: Removals,
        /// Top up spare users inside the nightly window.
        spares: Spares,
        /// Updated bundles detected in the nightly window.
        drift: Drift,
        /// The applies of the nodes behind, and the revocations recorded.
        applies: Applies,
    },
    /// An hourly firing outside the window, which only resumes the
    /// suspensions at expiry that a payment has lifted.
    ExpiryResumes {
        /// The applies of the nodes behind, and the revocations recorded
        /// after them, made only once a user was resumed: `None` when the
        /// firing resumed no one, so that a node left behind otherwise
        /// waits for the night's run, and so does a revocation's record.
        applies: Option<Applies>,
    },
}

/// A form's name in the `--json` outcome.
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum FormName {
    Full,
    ExpiryResumes,
}

/// What one run did.
#[derive(Debug)]
pub(crate) struct Outcome {
    /// The run's time.
    pub(crate) at: UnixTime,
    /// The policy step.
    pub(crate) policy: PolicyOutcome,
    /// Which form ran, and what it did after the policy step.
    pub(crate) form: Form,
}

#[derive(Serialize)]
struct Ran<'a> {
    version: u32,
    at: UnixTime,
    ran: bool,
    form: FormName,
    policy: &'a PolicyOutcome,
    removals: Option<&'a Removals>,
    spares: Option<&'a Spares>,
    drift: Option<&'a Drift>,
    nodes: Option<&'a [NodeOutcome]>,
    revocations: Option<&'a Revocations>,
}

#[derive(Serialize)]
struct NotRan {
    version: u32,
    at: UnixTime,
    ran: bool,
}

impl Outcome {
    /// How many parts of the run failed: the policy step as a whole when it
    /// was refused, each change, removal and node apply that failed, and
    /// each revocation not recorded or whose keychain items were left (or
    /// the revocations as a whole when the state could not be read). A user
    /// still pending is no failure: the node that holds it back is reported.
    /// Full runs also count spare-user and render-drift failures.
    pub(crate) fn failures(&self) -> usize {
        let removals = match &self.form {
            Form::Full {
                removals,
                spares,
                drift,
                ..
            } => removals.failures() + spares.failures() + drift.failures(),
            Form::ExpiryResumes { .. } => 0,
        };
        let applies = self.applies().map_or(0, |applies| {
            applies
                .nodes
                .iter()
                .filter(|node| matches!(node.result, NodeResult::Failed { .. }))
                .count()
                + applies.revocations.failures()
        });
        self.policy.failures() + removals + applies
    }

    /// The node applies made, and the revocations recorded after them, if
    /// any.
    fn applies(&self) -> Option<&Applies> {
        match &self.form {
            Form::Full { applies, .. } => Some(applies),
            Form::ExpiryResumes { applies } => applies.as_ref(),
        }
    }

    /// Writes the end of the report: each node's line, the revocations
    /// recorded and still waiting, and the summary, or the whole outcome as
    /// one JSON line.
    pub(crate) fn finish(&self, out: &mut dyn Write, json: bool) -> Result<(), CommandError> {
        let applies = self.applies();
        if json {
            let (form, removals, spares, drift) = match &self.form {
                Form::Full {
                    removals,
                    spares,
                    drift,
                    ..
                } => (FormName::Full, Some(removals), Some(spares), Some(drift)),
                Form::ExpiryResumes { .. } => (FormName::ExpiryResumes, None, None, None),
            };
            return json_line(
                out,
                &Ran {
                    version: OUTCOME_VERSION,
                    at: self.at,
                    ran: true,
                    form,
                    policy: &self.policy,
                    removals,
                    spares,
                    drift,
                    nodes: applies.map(|applies| applies.nodes.as_slice()),
                    revocations: applies.map(|applies| &applies.revocations),
                },
            );
        }
        let mut lines = Vec::new();
        if let Some(applies) = applies {
            lines.extend(applies.nodes.iter().map(NodeOutcome::log_line));
            lines.extend(applies.revocations.lines());
        }
        lines.push(self.summary());
        write_lines(out, &lines, &[])
    }

    fn summary(&self) -> String {
        let (suspended, resumed, held_back, kept, revoked) = match &self.policy {
            PolicyOutcome::Refused(_) => (0, 0, 0, 0, 0),
            PolicyOutcome::CarriedOut(done) => (
                done.suspended.len(),
                done.resumed.len(),
                done.held_back.len(),
                done.kept.len(),
                done.revoked.len(),
            ),
        };
        let failures = self.failures();
        let at = stamp(self.at);
        // The revocations are said only when the run had to do with one, so
        // that a run without one reads as it always did.
        match &self.form {
            Form::Full {
                removals,
                spares,
                applies,
                ..
            } => {
                let removed = match removals {
                    Removals::Skipped => 0,
                    Removals::Done(done) => done.removed.len(),
                };
                let (committed, pending) = applies.revocations.counts();
                let revocations = if revoked + committed + pending == 0 {
                    String::new()
                } else {
                    format!(
                        ", {revoked} revoked at expiry, {committed} revocation(s) committed, {pending} still pending"
                    )
                };
                format!(
                    "apply at {at}: {suspended} suspended, {resumed} resumed, {held_back} held back, {kept} kept suspended, {removed} removed, {} spare user(s) drawn, {}{revocations}; {failures} failure(s)",
                    spares.drawn(),
                    applied(&applies.nodes)
                )
            }
            Form::ExpiryResumes { applies } => {
                // An hourly firing revokes no one at expiry, so it says only
                // what its applies settled.
                let nodes = applies.as_ref().map_or_else(
                    || "no node applied, as no one was resumed".to_owned(),
                    |applies| {
                        let (committed, pending) = applies.revocations.counts();
                        let revocations = if committed + pending == 0 {
                            String::new()
                        } else {
                            format!(
                                ", {committed} revocation(s) committed, {pending} still pending"
                            )
                        };
                        format!("{}{revocations}", applied(&applies.nodes))
                    },
                );
                format!(
                    "apply at {at}, outside the window: {resumed} resumed at expiry, {held_back} held back, {kept} kept suspended, {nodes}; {failures} failure(s)"
                )
            }
        }
    }
}

/// How many of the node applies made went through, in the summary's words.
fn applied(nodes: &[NodeOutcome]) -> String {
    let applied = nodes
        .iter()
        .filter(|node| node.result == NodeResult::Applied)
        .count();
    format!("{applied} of {} node(s) behind applied", nodes.len())
}

/// Reports a firing outside the window that found no suspension at expiry
/// a payment has lifted, and did nothing.
pub(crate) fn outside_window(
    out: &mut dyn Write,
    at: UnixTime,
    json: bool,
) -> Result<(), CommandError> {
    if json {
        return json_line(
            out,
            &NotRan {
                version: OUTCOME_VERSION,
                at,
                ran: false,
            },
        );
    }
    write_lines(
        out,
        &[format!(
            "apply: {} is outside the apply window (19:15 to 19:45 UTC), and no payment has lifted a suspension at expiry; nothing done",
            stamp(at)
        )],
        &[],
    )
}

/// Writes `first`, then `then`, one line each.
pub(crate) fn write_lines(
    out: &mut dyn Write,
    first: &[String],
    then: &[String],
) -> Result<(), CommandError> {
    for line in first.iter().chain(then) {
        writeln!(out, "{line}").map_err(output)?;
    }
    Ok(())
}

fn json_line(out: &mut dyn Write, document: &impl Serialize) -> Result<(), CommandError> {
    let mut line = serde_json::to_vec(document)
        .map_err(|error| output(std::io::Error::other(error.to_string())))?;
    line.push(b'\n');
    out.write_all(&line).map_err(output)
}

/// A suspension's reason, in the report's words.
fn reason(reason: SuspendReason) -> String {
    match reason {
        SuspendReason::Expired => "expired".to_owned(),
        SuspendReason::QuotaExceeded { cycle_start } => {
            format!("over quota in the billing cycle from {cycle_start}")
        }
        SuspendReason::Operator => "by the operator".to_owned(),
        SuspendReason::AbuseReview => "for an abuse review".to_owned(),
    }
}

/// A suspension the step tried to lift, and why, in the report's words.
fn suspended(lapsed: &Lapsed) -> String {
    let what = match lapsed.reason {
        SuspendReason::Expired => "at expiry".to_owned(),
        SuspendReason::QuotaExceeded { cycle_start } => {
            format!("for quota in the billing cycle from {cycle_start}")
        }
        SuspendReason::Operator => "by the operator".to_owned(),
        SuspendReason::AbuseReview => "for an abuse review".to_owned(),
    };
    let why = match lapsed.why {
        Lapse::CycleEnded => "its billing cycle has ended",
        Lapse::NoLongerOverQuota => "it is no longer over its quota this cycle",
        Lapse::PaidSince => "a pack or a paid period was granted since",
        Lapse::NoLongerExpired => "its expiry is no longer past",
    };
    format!("suspended {what} since {}: {why}", stamp(lapsed.since))
}
