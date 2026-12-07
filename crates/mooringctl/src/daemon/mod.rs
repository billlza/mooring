// SPDX-License-Identifier: GPL-3.0-or-later

//! `mooringctl daemon` (design §5.1, §10.1, §15): the LaunchAgent that
//! runs the exit and the console's polling, and serves the console's
//! status over the control socket.
//!
//! Before a deployment exists it is the router console: it polls the M7
//! every [`POLL_INTERVAL`] on the interface the router pin records (the
//! same read as `router status`), keeps the latest [`ConsoleStatus`] in the
//! [`hub`],
//! writes it to `status.json`, and serves it on `run/control.sock`
//! ([`serve`]). Once `exit init` has created a deployment it runs the exit
//! ([`deployed`]), at once if the deployment is there when it starts, or
//! from its next poll when one appears.
//!
//! It runs under launchd, which starts it with no ad-hoc-signed ancestor,
//! so the kernel shows it the neighbour table the identity check reads
//! (design §15.6 rule 10). Only it and the CLI read secrets, and it reads
//! them so that a question macOS asks at the Mac's screen holds nothing
//! else up ([`secrets`]).

pub(crate) mod capacity;
pub(crate) mod deployed;
pub(crate) mod events;
pub(crate) mod hub;
pub(crate) mod log;
pub(crate) mod node_events;
pub(crate) mod noted;
pub(crate) mod peer;
pub(crate) mod pending;
pub(crate) mod radio;
pub(crate) mod secrets;
pub(crate) mod serve;
pub(crate) mod sim_network;
pub(crate) mod usage;

use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use mooring_daemon_core::RouterStatus;
use mooring_daemon_core::console::{ConsoleStatus, UndeployedStatus};
use mooring_daemon_core::control::{
    CONTROL_SOCKET_FILE, DaemonReply, MAX_REPLY_LINE_BYTES, RUN_DIRECTORY, Refusal, encode_line,
};
use mooring_daemon_core::payments::{MakeUpAsk, MakeUpReason, MakeUpRecord};
use mooring_daemon_core::router::{RouterReading, RouterUnavailableReason};
use mooring_daemon_core::sim_network::{NotAccepted, SimNetwork};
use mooring_model::UserId;
use mooring_model::iface::BsdName;
use mooring_model::time::UnixTime;
use mooring_model::user::SuspendReason;
use mooring_store::{STATE_FILE, write_status_snapshot};

use crate::app::Env;
use crate::error::{CommandError, LocalError};
use crate::paths::create_support_dir;
use crate::router;
use crate::runtime::meter::{METER_TICK, PERSIST_EVERY};

use self::hub::Hub;
use self::radio::RadioHistoryWriter;
use self::serve::{AcceptFailed, LIMITS, MAX_CLIENTS, accept};

/// How often the M7 is polled (design §15.6 rule 7: a 60 s poll must not
/// lock out the M7's admin session over 24 h, an M5 acceptance).
pub(crate) const POLL_INTERVAL: Duration = Duration::from_secs(60);

/// How often the daemon's loops do what they do on a timer (design §10.1):
/// the deployed loop's tick, the polls of the M7 and of the nodes, the
/// longest the console goes without a new status, the power helper's
/// restart, the SIM meter's readings and writes, the writes of the record
/// of direct-probe round trips, and the reads of the nodes' event
/// journals. The daemon runs on
/// [`Intervals::DAEMON`]; the tests shorten them instead of waiting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Intervals {
    /// The deployed loop's tick.
    pub(crate) tick: Duration,
    /// The M7's poll.
    pub(crate) router_poll: Duration,
    /// Each node's poll.
    pub(crate) node_poll: Duration,
    /// A node accounting collection cycle.
    pub(crate) usage_pull: Duration,
    /// The longest between two published statuses.
    pub(crate) publish: Duration,
    /// How long after the power helper ended it is started again.
    pub(crate) helper_restart: Duration,
    /// The SIM meter's readings.
    pub(crate) meter_tick: Duration,
    /// The SIM meter's writes.
    pub(crate) meter_persist: Duration,
    /// The longest a change to the record of direct-probe round trips
    /// waits to be written.
    pub(crate) round_trips_persist: Duration,
    /// Each node's event journal's read, and the wait before the first.
    pub(crate) node_events: Duration,
}

impl Intervals {
    /// The daemon's.
    pub(crate) const DAEMON: Self = Self {
        tick: deployed::TICK,
        router_poll: POLL_INTERVAL,
        node_poll: deployed::NODE_POLL_EVERY,
        usage_pull: Duration::from_secs(60),
        publish: deployed::PUBLISH_EVERY,
        helper_restart: deployed::HELPER_RESTART_EVERY,
        meter_tick: METER_TICK,
        meter_persist: PERSIST_EVERY,
        round_trips_persist: Duration::from_secs(600),
        node_events: Duration::from_secs(300),
    };
}

/// The daemon's instance lock, in the run directory.
pub(crate) const INSTANCE_LOCK_FILE: &str = "daemon.lock";

/// One poll of the M7: its status, or the failure, whose reason the panel
/// shows and whose error the log names.
pub(crate) type PollOutcome = Result<RouterStatus, CommandError>;

/// The reason the panel shows for a failed poll: the router failure's own,
/// or `LocalFailure` for a failure on the Mac.
pub(crate) fn unavailable_reason(error: &CommandError) -> RouterUnavailableReason {
    match error {
        CommandError::Router(router) => router.reason(),
        CommandError::Local(_) => RouterUnavailableReason::LocalFailure,
    }
}

/// The run directory and the paths in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RunPaths {
    /// `run/`, mode 0700.
    pub(crate) dir: PathBuf,
    /// `run/daemon.lock`.
    pub(crate) lock: PathBuf,
    /// `run/control.sock`.
    pub(crate) socket: PathBuf,
}

impl RunPaths {
    /// The run paths under the support directory.
    pub(crate) fn under(support_dir: &Path) -> Self {
        let dir = support_dir.join(RUN_DIRECTORY);
        Self {
            lock: dir.join(INSTANCE_LOCK_FILE),
            socket: dir.join(CONTROL_SOCKET_FILE),
            dir,
        }
    }
}

/// Makes the support and run directories (mode 0700; a run directory that
/// is there already must be a directory, not a link, and is set to 0700),
/// as the daemon and the apply job do before they take their locks.
pub(crate) fn prepare_run_dir(support_dir: &Path) -> Result<RunPaths, LocalError> {
    create_support_dir(support_dir)?;
    let paths = RunPaths::under(support_dir);
    let run_dir_error = |source| LocalError::RunDir {
        path: paths.dir.clone(),
        source,
    };
    match DirBuilder::new().mode(0o700).create(&paths.dir) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
            let metadata = fs::symlink_metadata(&paths.dir).map_err(run_dir_error)?;
            if !metadata.file_type().is_dir() {
                return Err(LocalError::RunDirNotDirectory { path: paths.dir });
            }
            fs::set_permissions(&paths.dir, fs::Permissions::from_mode(0o700))
                .map_err(run_dir_error)?;
        }
        Err(source) => return Err(run_dir_error(source)),
    }
    Ok(paths)
}

/// What a started daemon holds: its instance lock (released when the
/// process ends) and its listening socket.
#[derive(Debug)]
pub(crate) struct Started {
    _lock: File,
    /// The control socket.
    pub(crate) listener: UnixListener,
}

/// Prepares the daemon in `support_dir`, in this order, so that nothing is
/// touched unless this process is the one daemon:
/// 1. the support and run directories (mode 0700; a run directory that is
///    there already must be a directory, not a link, and is set to 0700);
/// 2. the instance lock (`DaemonAlreadyRunning` if another daemon holds it);
/// 3. a socket left by an earlier daemon is removed (only a socket: any
///    other file there is `SocketPathTaken` and left as it is), and the
///    control socket is bound, then given mode 0600.
pub(crate) fn start(support_dir: &Path) -> Result<Started, LocalError> {
    let paths = prepare_run_dir(support_dir)?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&paths.lock)
        .map_err(|source| LocalError::DaemonLock {
            path: paths.lock.clone(),
            source,
        })?;
    match lock.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => {
            return Err(LocalError::DaemonAlreadyRunning { path: paths.lock });
        }
        Err(TryLockError::Error(source)) => {
            return Err(LocalError::DaemonLock {
                path: paths.lock,
                source,
            });
        }
    }
    let socket_error = |source| LocalError::Socket {
        path: paths.socket.clone(),
        source,
    };
    match fs::symlink_metadata(&paths.socket) {
        Ok(metadata) if metadata.file_type().is_socket() => {
            fs::remove_file(&paths.socket).map_err(socket_error)?;
        }
        Ok(_) => return Err(LocalError::SocketPathTaken { path: paths.socket }),
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(source) => return Err(socket_error(source)),
    }
    let listener = UnixListener::bind(&paths.socket).map_err(socket_error)?;
    fs::set_permissions(&paths.socket, fs::Permissions::from_mode(0o600)).map_err(socket_error)?;
    Ok(Started {
        _lock: lock,
        listener,
    })
}

/// Whether `state.json` exists.
pub(crate) fn deployment_exists(support_dir: &Path) -> Result<bool, LocalError> {
    let state = support_dir.join(STATE_FILE);
    match fs::symlink_metadata(&state) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(source) => Err(LocalError::StateInspect {
            path: state,
            source,
        }),
    }
}

/// Where the daemon's loop hands a waiting connection its answer: a
/// channel that holds nothing. [`Handover::send`] returns `Ok` only once
/// the connection has taken the answer, and fails once the connection has
/// stopped waiting for it, so the loop acts on an answer only when it was
/// heard. A channel with room for the answer would take a send that lands
/// as the connection's wait runs out, and the loop would act on an answer
/// that the connection, which then says `LoopBusy`, never took.
#[derive(Debug)]
pub(crate) struct Handover<T>(mpsc::SyncSender<T>);

impl<T> Handover<T> {
    /// A handover, and the end the connection waits on.
    pub(crate) fn pair() -> (Self, mpsc::Receiver<T>) {
        let (sender, receiver) = mpsc::sync_channel(0);
        (Self(sender), receiver)
    }

    /// Hands `answer` to the connection, waiting until it takes it; the
    /// answer comes back when the connection no longer waits.
    pub(crate) fn send(&self, answer: T) -> Result<(), mpsc::SendError<T>> {
        self.0.send(answer)
    }
}

/// A request to take a network as the SIM's network on record (`sim
/// accept-network`, design §10.2), from a connection to the daemon's loop.
#[derive(Debug)]
pub(crate) struct AcceptRequest {
    /// The network the operator was shown and named.
    pub(crate) network: SimNetwork,
    /// Where the loop's answer goes, so that the loop knows whether it
    /// was heard.
    pub(crate) answer: Handover<Result<(), NotAccepted>>,
}

/// What came of a make-up the loop took: the make-up as the ledger
/// written records it, with why the user is suspended if they are, or that
/// the ledger could not be written (`LedgerNotWritten`).
pub(crate) type MakeUpOutcome = Result<(MakeUpRecord, Option<SuspendReason>), Refusal>;

/// A request to give a user a make-up (`user make-up`, design §9.6), from
/// a connection to the daemon's loop. The loop answers in two steps, so
/// that it writes the ledger only for a connection that is waiting, and
/// that connection hears what came of the write.
#[derive(Debug)]
pub(crate) struct MakeUpRequest {
    /// The user.
    pub(crate) user: UserId,
    /// What to give.
    pub(crate) ask: MakeUpAsk,
    /// Why.
    pub(crate) reason: MakeUpReason,
    /// Where the loop says what it decided: `Ok` before it writes the
    /// ledger with the make-up, or why it records nothing. The loop
    /// writes nothing for a connection that did not take its `Ok`.
    pub(crate) decided: Handover<Result<(), Refusal>>,
    /// Where the loop says what came of the write. It holds one outcome,
    /// so the loop never waits on it.
    pub(crate) recorded: mpsc::SyncSender<MakeUpOutcome>,
}

/// What the control socket's connections share with the daemon's loop:
/// the latest status, what they ask of the loop, and whether a deployment
/// is served (a request about one is refused without it).
#[derive(Debug)]
pub(crate) struct Control {
    /// The latest status.
    pub(crate) hub: Hub,
    /// `exit retry`s, for the loop's next tick.
    pub(crate) retry: mpsc::Sender<()>,
    /// `sim accept-network`s, which the loop answers after its next tick.
    /// It holds at most [`MAX_CLIENTS`] requests, as many as the
    /// connections that can wait at once. The loop takes every request
    /// each tick, so it fills only while the loop is held up and askers
    /// come and go; a request that finds it full is refused as `LoopBusy`.
    pub(crate) accept: mpsc::SyncSender<AcceptRequest>,
    /// `user make-up`s, which the loop answers after its next tick; held
    /// as the networks to take are.
    pub(crate) make_up: mpsc::SyncSender<MakeUpRequest>,
    /// Whether the loop serves a deployment.
    pub(crate) deployed: AtomicBool,
}

/// The loop's ends of what the connections ask of it.
#[derive(Debug)]
pub(crate) struct Asked {
    /// The retries asked for.
    pub(crate) retries: mpsc::Receiver<()>,
    /// The networks to take as the SIM's network on record.
    pub(crate) acceptances: mpsc::Receiver<AcceptRequest>,
    /// The make-ups to give.
    pub(crate) make_ups: mpsc::Receiver<MakeUpRequest>,
}

impl Control {
    /// What a daemon's connections and its loop share before a deployment
    /// is served, and the loop's ends of it.
    pub(crate) fn new() -> (Self, Asked) {
        let (retry, retries) = mpsc::channel();
        let (accept, acceptances) = mpsc::sync_channel(MAX_CLIENTS);
        let (make_up, make_ups) = mpsc::sync_channel(MAX_CLIENTS);
        (
            Self {
                hub: Hub::default(),
                retry,
                accept,
                make_up,
                deployed: AtomicBool::new(false),
            },
            Asked {
                retries,
                acceptances,
                make_ups,
            },
        )
    }
}

/// What the poll loop carries from one poll to the next.
#[derive(Debug, Default)]
pub(crate) struct LoopState {
    /// The panel after the previous poll.
    pub(crate) previous: Option<RouterReading>,
    /// The last failure logged, so a failure that repeats every poll is
    /// logged once, and again only when it changes or after a success.
    pub(crate) last_failure: Option<String>,
    /// Why `status.json` could not be written, while that lasts, logged
    /// the same way.
    pub(crate) snapshot_failure: Option<String>,
    /// The radio history's writer, which records every poll.
    pub(crate) history: RadioHistoryWriter,
}

/// Publishes `status` in the hub and writes it to `status.json`. A
/// snapshot that cannot be written is logged once while that lasts, and
/// its recovery is logged too; it is for diagnosis only, so not fatal.
pub(crate) fn publish(
    hub: &Hub,
    support_dir: &Path,
    log: &mut dyn Write,
    snapshot_failure: &mut Option<String>,
    status: &ConsoleStatus,
    now: UnixTime,
) -> Result<(), CommandError> {
    let line = encode_line(&DaemonReply::Status(status.clone()), MAX_REPLY_LINE_BYTES)
        .map_err(LocalError::StatusEncode)?;
    hub.publish(Arc::from(line))
        .map_err(|_| LocalError::StatusPoisoned)?;
    // The snapshot is the document itself, as `status --json` prints it.
    let document = encode_line(status, MAX_REPLY_LINE_BYTES).map_err(LocalError::StatusEncode)?;
    match write_status_snapshot(support_dir, &document) {
        Ok(()) => {
            if snapshot_failure.take().is_some() {
                say(log, now, "status.json written again")?;
            }
        }
        Err(error) => {
            let text = chain(&error);
            if snapshot_failure.as_deref() != Some(text.as_str()) {
                say(log, now, &format!("status.json not written: {text}"))?;
                *snapshot_failure = Some(text);
            }
        }
    }
    Ok(())
}

/// The panel after a poll at `polled_at` that ended in `outcome`, with the
/// log line a changed outcome gets (a new or different failure, or the
/// first success after none).
pub(crate) fn router_after_poll(
    log: &mut dyn Write,
    previous: Option<&RouterReading>,
    last_failure: &mut Option<String>,
    polled_at: UnixTime,
    outcome: &PollOutcome,
    now: UnixTime,
) -> Result<RouterReading, CommandError> {
    let result = match outcome {
        Ok(status) => Ok(status.clone()),
        Err(error) => Err(unavailable_reason(error)),
    };
    let reading = RouterReading::after_poll(previous, polled_at, result);
    match outcome {
        Err(error) => {
            let text = chain(error);
            if last_failure.as_deref() != Some(text.as_str()) {
                say(log, now, &format!("router poll failed: {text}"))?;
                *last_failure = Some(text);
            }
        }
        Ok(_) => {
            if !matches!(previous, Some(RouterReading::Available { .. })) {
                say(log, now, "router poll succeeded")?;
            }
            *last_failure = None;
        }
    }
    Ok(reading)
}

/// What follows a poll at `polled_at` that ended in `outcome`, at `now`,
/// before a deployment exists: the panel after it is published in a
/// status and written to `status.json`, the poll is recorded in the radio
/// history, and the log gets a line if the outcome changed.
pub(crate) fn after_poll(
    hub: &Hub,
    support_dir: &Path,
    log: &mut dyn Write,
    state: &mut LoopState,
    polled_at: UnixTime,
    outcome: &PollOutcome,
    now: UnixTime,
) -> Result<(), CommandError> {
    let reading = router_after_poll(
        log,
        state.previous.as_ref(),
        &mut state.last_failure,
        polled_at,
        outcome,
        now,
    )?;
    let status = ConsoleStatus::NoDeployment(UndeployedStatus::new(now, reading.clone()));
    publish(
        hub,
        support_dir,
        log,
        &mut state.snapshot_failure,
        &status,
        now,
    )?;
    state.history.record(
        log,
        support_dir,
        polled_at,
        outcome.as_ref().map_err(unavailable_reason),
        now,
    )?;
    state.previous = Some(reading);
    Ok(())
}

/// One poll of the M7 on `interface`: the deployment's egress once there
/// is one.
pub(crate) fn poll_router_on(
    env: &Env<'_>,
    support_dir: &Path,
    interface: &BsdName,
) -> PollOutcome {
    router::status(&env.router, support_dir, &*env.secrets, interface)
}

/// One poll of the M7 before a deployment exists, on the interface the
/// router pin records: `NotConfigured{Pin}` without a pin, and
/// `NotConfigured{Interface}` with a version-1 pin, which records none
/// (design §5.1). The pin is read at each poll, so a `router pin
/// --interface` takes effect at the next one.
pub(crate) fn poll_router(env: &Env<'_>, support_dir: &Path) -> PollOutcome {
    let interface = router::pinned_interface(support_dir)?;
    poll_router_on(env, support_dir, &interface)
}

/// How a turn of the router console's loop ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Polled {
    /// The M7 was polled and the status published.
    Published,
    /// A deployment has appeared: nothing was polled, and the daemon runs
    /// the exit from now on.
    DeploymentAppeared,
}

/// One turn of the router console: if a deployment has appeared since the
/// last, nothing else; otherwise a poll of the M7 and what follows it
/// ([`after_poll`]).
pub(crate) fn poll_once(
    env: &mut Env<'_>,
    support_dir: &Path,
    hub: &Hub,
    log: &mut dyn Write,
    state: &mut LoopState,
) -> Result<Polled, CommandError> {
    if deployment_exists(support_dir)? {
        return Ok(Polled::DeploymentAppeared);
    }
    let polled_at = (env.clock)()?;
    let outcome = poll_router(env, support_dir);
    let now = (env.clock)()?;
    after_poll(hub, support_dir, log, state, polled_at, &outcome, now)?;
    Ok(Polled::Published)
}

/// How the wait for the next poll ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Waited {
    /// It is time for the next poll.
    Elapsed,
    /// The acceptor ended, so the control socket accepts no one: the
    /// daemon stops at once rather than at its next poll.
    AcceptorEnded,
}

/// Waits until `until`, or until the acceptor ends: it says so on
/// `acceptor_ended`, or drops its sender when it panics.
pub(crate) fn wait_for_next_poll(until: Instant, acceptor_ended: &mpsc::Receiver<()>) -> Waited {
    match acceptor_ended.recv_timeout(until.saturating_duration_since(Instant::now())) {
        Err(mpsc::RecvTimeoutError::Timeout) => Waited::Elapsed,
        Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => Waited::AcceptorEnded,
    }
}

/// `mooringctl daemon`: starts, then serves until it fails
/// ([`serve_until_stopped`]). It never returns `Ok`.
pub(crate) fn run(env: &mut Env<'_>, log: &mut dyn Write) -> Result<(), CommandError> {
    let support_dir = crate::app::support_dir(env)?;
    let started = start(&support_dir)?;
    let (control, asked) = Control::new();
    let control = Arc::new(control);
    let (acceptor, acceptor_ended) = spawn_acceptor(started.listener, &control)?;
    let ended = serve_until_stopped(
        env,
        log,
        &support_dir,
        &control,
        &acceptor_ended,
        &asked,
        Intervals::DAEMON,
    )?;
    match ended {
        deployed::Stopped::AcceptorEnded => Err(CommandError::Local(acceptor_end(acceptor))),
    }
}

/// Serves until the acceptor ends (it says so on `acceptor_ended`) or the
/// daemon fails: as the router console, polling the M7 every
/// `intervals.router_poll`, until a deployment exists, then as the exit.
pub(crate) fn serve_until_stopped(
    env: &mut Env<'_>,
    log: &mut dyn Write,
    support_dir: &Path,
    control: &Control,
    acceptor_ended: &mpsc::Receiver<()>,
    asked: &Asked,
    intervals: Intervals,
) -> Result<deployed::Stopped, CommandError> {
    let begun = (env.clock)()?;
    let mut state = LoopState::default();
    if !deployment_exists(support_dir)? {
        say(
            log,
            begun,
            &format!(
                "daemon started: polling the M7 every {} s on the interface the router pin records",
                intervals.router_poll.as_secs()
            ),
        )?;
        loop {
            let next = Instant::now() + intervals.router_poll;
            if poll_once(env, support_dir, &control.hub, log, &mut state)?
                == Polled::DeploymentAppeared
            {
                say(log, (env.clock)()?, "a deployment exists: serving the exit")?;
                break;
            }
            if wait_for_next_poll(next, acceptor_ended) == Waited::AcceptorEnded {
                return Ok(deployed::Stopped::AcceptorEnded);
            }
        }
    }
    let env: &Env<'_> = env;
    let mut exit = deployed::Deployed::open(env, support_dir, log, state, intervals)?;
    deployed::serve(&mut exit, log, control, acceptor_ended, asked)
}

/// Starts the acceptor, which says on the returned channel when it ends.
pub(crate) fn spawn_acceptor(
    listener: UnixListener,
    control: &Arc<Control>,
) -> Result<(JoinHandle<AcceptFailed>, mpsc::Receiver<()>), LocalError> {
    let control = Arc::clone(control);
    let (ended, acceptor_ended) = mpsc::channel();
    let acceptor = thread::Builder::new()
        .name("mooring-accept".to_owned())
        .spawn(move || {
            let failed = accept(&listener, &control, LIMITS, MAX_CLIENTS);
            // The poll loop has stopped if no one receives this.
            let _ = ended.send(());
            failed
        })
        .map_err(LocalError::Acceptor)?;
    Ok((acceptor, acceptor_ended))
}

/// Why the acceptor ended: its error, or that it panicked.
pub(crate) fn acceptor_end(acceptor: JoinHandle<AcceptFailed>) -> LocalError {
    match acceptor.join() {
        Ok(AcceptFailed(error)) => LocalError::Acceptor(error),
        Err(_) => LocalError::Acceptor(std::io::Error::other("the acceptor thread panicked")),
    }
}

/// An error and its causes on one line.
pub(crate) fn chain(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

/// Writes one log line of the daemon's, stamped `at` in UTC.
pub(crate) fn say(log: &mut dyn Write, at: UnixTime, text: &str) -> Result<(), CommandError> {
    say_as(log, at, "daemon", text)
}

/// Writes one log line of `mooringctl <command>`, stamped `at` in UTC.
pub(crate) fn say_as(
    log: &mut dyn Write,
    at: UnixTime,
    command: &str,
    text: &str,
) -> Result<(), CommandError> {
    let stamp =
        router::output::utc_stamp(at).map_err(|_| CommandError::Local(LocalError::Clock))?;
    writeln!(log, "{stamp} mooringctl {command}: {text}")
        .and_then(|()| log.flush())
        .map_err(|error| CommandError::Local(LocalError::Output(error)))
}
