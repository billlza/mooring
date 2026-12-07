// SPDX-License-Identifier: GPL-3.0-or-later

//! Fakes and fixtures: a scripted link layer that routes to the loopback
//! stub through the real `lo0`, a scripted console, the router fixture,
//! the M7's answers as observed on 2026-10-14 (its session set-up, a
//! refused login and an accepted one), and a harness that runs the command
//! line against them.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::io::{self, Cursor, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::num::NonZeroU16;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use clap::Parser;
use mooring_agent_proto::{LineRequest, RequestKind, Response, Sha256Hex};
use mooring_daemon_core::exit::DirectProbe;
use mooring_daemon_core::meter::CounterReading;
use mooring_daemon_core::power::HelperEvent;
use mooring_daemon_core::status::PowerSource;
use mooring_macsys::{DefaultRoute, Interface, InterfaceAddrV4, Ipv4Service, MacsysError};
use mooring_model::iface::{BsdName, InterfaceIndex, MacAddr};
use mooring_model::secret::{RouterAdminPassword, SecretEntry, SecretMaterial, SecretRef};
use mooring_model::time::UnixTime;
use mooring_model::{AbuseGuardAgreement, ExpiryRevocation, PortalAgreement};
use mooring_store::{
    InMemorySecretStore, RouterPin, SecretOp, SecretStore, SecretStoreError, Store,
    write_router_pin,
};
use socket2::{Domain, Protocol, Socket, Type};
use tempfile::TempDir;
use zeroize::Zeroizing;

use super::stub::{Reply, response};
use crate::app::{Env, run};
use crate::backup::{BackupCheck, BackupCheckError};
use crate::cli::Cli;
use crate::error::LocalError;
use crate::node::ssh::{Remote, SshTarget};
use crate::node::{AgentLink, NodeError, NodeLinks, NodeSession};
use crate::payments::PortalLink;
use crate::payments::curl::{FetchFailure, PortalAnswer, PullRequest};
use crate::prompt::{Answer, Console, Line};
use crate::router::RouterEnv;
use crate::router::http::Timeouts;
use crate::router::link::LinkLayer;
use crate::runtime::power::{PowerLink, PowerMessage};
use crate::runtime::probe::ProbeFailure;

/// The router fixture: the M2a capture, re-redacted (an administrator's
/// session).
pub(crate) const FIXTURE: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../contract/router-fixtures/mr7450-ntgx75-10.04.43.01.json"
));

/// The login token every anonymous answer carries here.
pub(crate) const TOKEN: &str = "tok-CANARY-7f3a;9b&=+ x";

/// The admin password used by the tests: it needs percent-encoding.
pub(crate) const PASSWORD: &str = "p@ss w&rd=+%";

/// The pinned (and, by default, found) link-layer address: made up,
/// locally administered.
pub(crate) const PINNED: [u8; 6] = [0x02, 0x00, 0x5e, 0x10, 0x20, 0x30];

/// Another device's link-layer address.
pub(crate) const OTHER: [u8; 6] = [0x02, 0x00, 0x5e, 0x99, 0x99, 0x99];

/// The fixed clock: 2026-10-13 19:20:00 UTC.
pub(crate) const NOW: u64 = 1_791_919_200;

/// What a command prints when the kernel returned it an empty neighbour
/// table after the gateway was reached (design §15.6 rule 10).
pub(crate) const HIDDEN_TABLE: &str = "mooringctl: the kernel returned an empty neighbour table to this binary; on macOS 27.0.1 that was seen when a binary's signing identifier is not reverse-DNS or an ad-hoc-signed program such as cargo is among its ancestors: build it with `cargo xtask mooringctl` and run the binary it names from Terminal.app's own shell\n";

/// The address Apple's iOS reports in place of a real one: a valid
/// unicast address, which every network would match.
pub(crate) const PLACEHOLDER: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x00];

/// How an error names [`PLACEHOLDER`] as the gateway's address.
pub(crate) const PLACEHOLDER_FOUND: &str =
    "02:00:00:00:00:00, the placeholder Apple's iOS reports in place of a real address";

/// Short limits, so timeout tests are quick.
pub(crate) const TEST_TIMEOUTS: Timeouts = Timeouts {
    connect: Duration::from_secs(2),
    io: Duration::from_secs(2),
    total: Duration::from_secs(5),
};

/// An anonymous answer: the login fields only, as M2a saw (the role's
/// anonymous spelling is not captured; `Guest` stands in).
pub(crate) fn anonymous(role: &str, cooloff: u32, model: &str) -> Vec<u8> {
    format!(
        "{{\"session\":{{\"userRole\":\"{role}\",\"lang\":\"en\",\"passwordCooloff\":{cooloff},\
         \"secToken\":\"{TOKEN}\",\"supportedLangList\":[],\"end\":\"\"}},\
         \"general\":{{\"model\":\"{model}\",\"productSKU\":\"x\",\"InstallID\":\"x\",\"end\":\"\"}}}}"
    )
    .into_bytes()
}

/// The JSON endpoint's target, as the M7 names it in a `Location`.
pub(crate) const JSON_TARGET: &str = "/api/model.json?internalapi=1";

/// The session set-up's target, as the M7 named it on 2026-10-14.
pub(crate) const SET_UP_TARGET: &str = "/sess_cd_tmp?op=%2Fapi%2Fmodel%2Ejson&oq=internalapi%3D1";

/// The session cookie the M7's first redirect sets (made up; every test
/// cookie's value starts `COOKIE-`).
pub(crate) const SESSION_A: &str = "COOKIE-A-3f9d0c";

/// The session cookie the session set-up sets in its place (made up).
pub(crate) const SESSION_B: &str = "COOKIE-B-81ae47";

/// The session cookie the M7 sets when it accepts a login, in place of the
/// one before it (made up).
pub(crate) const SESSION_L: &str = "COOKIE-L-6d21c9";

/// What a redirect's body holds here; the client never reads it.
pub(crate) const REDIRECT_BODY_CANARY: &str = "REDIRECT-BODY-CANARY";

/// The M7's `Server` and `Date` headers on 2026-10-14.
const OBSERVED_HEADERS: [&str; 2] = [
    "Server: httpd/2.7 (Netgear; D86)",
    "Date: Wed, 14 Oct 2026 19:01:15 GMT",
];

/// One redirect of the M7's session set-up, as observed on 2026-10-14
/// (M2.md): `302 Found`, `sessionId` set to `cookie`, a `Location` of
/// `target` on the stub at `port` (the M7 names its own address), and a
/// `text/html` body of `length` bytes.
pub(crate) fn observed_redirect(port: u16, cookie: &str, target: &str, length: usize) -> Reply {
    let set_cookie = format!("Set-Cookie: sessionId={cookie}; path=/; HttpOnly");
    let location = format!("Location: http://127.0.0.1:{port}{target}");
    let [server, date] = OBSERVED_HEADERS;
    let mut body = format!("<html>{REDIRECT_BODY_CANARY}</html>").into_bytes();
    body.resize(length, b' ');
    Reply::Bytes(response(
        "302 Found",
        &[
            server,
            date,
            &set_cookie,
            &location,
            "Content-type: text/html",
        ],
        &body,
    ))
}

/// The M7's session set-up as observed on 2026-10-14, on the stub at
/// `port`: the first `GET` of the JSON endpoint is redirected to the
/// set-up, which sets `first` (254 bytes of body), and the set-up back to
/// the endpoint, which sets `second` in its place (605 bytes of body).
pub(crate) fn session_set_up(port: u16, first: &str, second: &str) -> [Reply; 2] {
    [
        observed_redirect(port, first, SET_UP_TARGET, 254),
        observed_redirect(port, second, JSON_TARGET, 605),
    ]
}

/// The login form's `ok_redirect`: the M7's start page.
pub(crate) const START_PAGE: &str = "/index.html";

/// The login form's `err_redirect`: the M7's login-failed page.
pub(crate) const LOGIN_FAILED_PAGE: &str = "/index.html?loginfailed";

/// The answer to a login the M7 accepts, as observed on 2026-10-14 (M2.md):
/// `302 Found`, a `Set-Cookie` with a new `sessionId` ([`SESSION_L`]) that
/// replaces the one before it, a `Location` of the start page on the stub
/// at `port` (the M7 named its own address), and `Content-type: text/html`.
/// The M7's `Server` and `Date`, as on its other answers *(the diagnostic
/// printed neither)*, and a body, which the client never reads.
pub(crate) fn observed_login_acceptance(port: u16) -> Reply {
    let set_cookie = format!("Set-Cookie: sessionId={SESSION_L}; path=/; HttpOnly");
    let location = format!("Location: http://127.0.0.1:{port}{START_PAGE}");
    let [server, date] = OBSERVED_HEADERS;
    let body = format!("<html>{REDIRECT_BODY_CANARY}</html>");
    Reply::Bytes(response(
        "302 Found",
        &[
            server,
            date,
            &set_cookie,
            &location,
            "Content-type: text/html",
        ],
        body.as_bytes(),
    ))
}

/// What the M7 appended to its login-failed page when it refused the
/// operator's login on 2026-10-14 (M2.md).
pub(crate) const OBSERVED_REFUSAL_QUERY: &str = "&errno=2&errdetail=session.password";

/// The login's refusal as observed on 2026-10-14 (M2.md): `302 Found`, a
/// `Location` of the login-failed page followed by `query` on the stub at
/// `port` (the M7 named its own address), `Content-type: text/html`, and no
/// `Set-Cookie`. The M7's `Server` and `Date`, as on its other answers *(the
/// diagnostic printed neither)*, and a body, which the client never reads.
pub(crate) fn observed_login_refusal(port: u16, query: &str) -> Reply {
    let location = format!("Location: http://127.0.0.1:{port}{LOGIN_FAILED_PAGE}{query}");
    let [server, date] = OBSERVED_HEADERS;
    let body = format!("<html>{REDIRECT_BODY_CANARY}</html>");
    Reply::Bytes(response(
        "302 Found",
        &[server, date, &location, "Content-type: text/html"],
        body.as_bytes(),
    ))
}

/// The JSON endpoint's `200` with `body`, its headers as observed on
/// 2026-10-14: the document is `text/plain`.
pub(crate) fn observed_document(body: &[u8]) -> Reply {
    let [server, date] = OBSERVED_HEADERS;
    Reply::Bytes(response(
        "200 OK",
        &[
            server,
            date,
            "Cache-Control: no-cache",
            "Content-type: text/plain",
            "Accept-Ranges: bytes",
        ],
        body,
    ))
}

/// The real `lo0` index: the client binds to it to reach the stub.
pub(crate) fn lo0() -> InterfaceIndex {
    InterfaceIndex::from(mooring_macsys::interface_index("lo0").unwrap())
}

pub(crate) fn lo0_name() -> BsdName {
    BsdName::parse("lo0").unwrap()
}

/// A loopback port that refuses every connection and that no other socket
/// is given while this lives, so no stub of a test running at the same
/// time listens on it.
///
/// Measured on macOS 27.0.1 (26A434) on 2026-10-14: a connection to a port
/// held by a socket that is only bound is dropped unanswered, so `connect`
/// times out instead of being refused, while a port held by a connected
/// socket is refused (the kernel answers with a reset); and a port held
/// either way was never given to a port-0 bind with `SO_REUSEADDR`, as
/// `TcpListener::bind` makes one (none of 150,000, while a free port came
/// up 9 times). So the socket here is bound and connected, to a throwaway
/// listener whose accepted end is kept, and it never listens. A client's
/// own port is picked the same way *(inference)*, so a client cannot be
/// connected to itself through this port either.
pub(crate) struct RefusingPort {
    held: Socket,
    _accepted: TcpStream,
}

impl RefusingPort {
    pub(crate) fn new() -> Self {
        let peer = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let held = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
        held.bind(&SocketAddr::from((Ipv4Addr::LOCALHOST, 0)).into())
            .unwrap();
        held.connect(&peer.local_addr().unwrap().into()).unwrap();
        let (accepted, _) = peer.accept().unwrap();
        Self {
            held,
            _accepted: accepted,
        }
    }

    pub(crate) fn port(&self) -> u16 {
        self.held.local_addr().unwrap().as_socket().unwrap().port()
    }
}

/// A link layer whose `lo0` has the default gateway 127.0.0.1 and whose
/// neighbour answers are scripted (the last one repeats), as are its IPv4
/// addresses.
pub(crate) struct FakeLink {
    /// The indexes the name `lo0` resolves to, one for each lookup and the
    /// last one for every lookup after it; with none, the loopback's own.
    /// An index other than the loopback's needs its entry in `routes`.
    pub(crate) indexes: RefCell<VecDeque<InterfaceIndex>>,
    pub(crate) gateway: Result<Ipv4Addr, MacsysError>,
    pub(crate) neighbours: RefCell<VecDeque<Result<[u8; 6], MacsysError>>>,
    pub(crate) neighbour_calls: Cell<usize>,
    pub(crate) addresses: Result<Vec<InterfaceAddrV4>, MacsysError>,
    /// The kernel's interface list, as `interfaces()` answers it.
    pub(crate) listed: Result<Vec<Interface>, MacsysError>,
    /// Interfaces other than `lo0`, by index: each one's default gateway
    /// and that gateway's neighbour entry.
    pub(crate) routes: std::collections::BTreeMap<u32, Route>,
    /// The kernel's default routes, as `default_routes()` answers them.
    pub(crate) default_routes: Result<Vec<DefaultRoute>, MacsysError>,
    /// configd's IPv4 services, as `ipv4_services()` answers them.
    pub(crate) services: Result<Vec<Ipv4Service>, MacsysError>,
}

/// An interface's default gateway and that gateway's neighbour entry, as
/// the kernel answers them.
pub(crate) type Route = (Result<Ipv4Addr, MacsysError>, Result<[u8; 6], MacsysError>);

impl FakeLink {
    pub(crate) fn answering(neighbours: &[Result<[u8; 6], MacsysError>]) -> Self {
        Self {
            indexes: RefCell::new(VecDeque::new()),
            gateway: Ok(Ipv4Addr::LOCALHOST),
            neighbours: RefCell::new(neighbours.iter().copied().collect()),
            neighbour_calls: Cell::new(0),
            addresses: Ok(vec![InterfaceAddrV4 {
                addr: Ipv4Addr::LOCALHOST,
                prefix_len: Some(8),
            }]),
            listed: Ok(Vec::new()),
            routes: std::collections::BTreeMap::new(),
            default_routes: Ok(Vec::new()),
            services: Ok(Vec::new()),
        }
    }

    pub(crate) fn pinned() -> Self {
        Self::answering(&[Ok(PINNED)])
    }
}

impl LinkLayer for FakeLink {
    fn interface_index(&self, name: &BsdName) -> Result<InterfaceIndex, MacsysError> {
        if name.as_str() != "lo0" {
            return Err(MacsysError::InterfaceAbsent);
        }
        let mut scripted = self.indexes.borrow_mut();
        Ok(match scripted.len() {
            0 => lo0(),
            1 => scripted[0],
            _ => scripted.pop_front().unwrap(),
        })
    }

    fn default_gateway(&self, index: InterfaceIndex) -> Result<Ipv4Addr, MacsysError> {
        match self.routes.get(&std::num::NonZeroU32::from(index).get()) {
            Some((gateway, _)) => *gateway,
            None => self.gateway,
        }
    }

    fn neighbour(&self, index: InterfaceIndex, addr: Ipv4Addr) -> Result<[u8; 6], MacsysError> {
        if let Some((gateway, neighbour)) =
            self.routes.get(&std::num::NonZeroU32::from(index).get())
        {
            assert_eq!(Ok(addr), *gateway);
            return *neighbour;
        }
        assert_eq!(index, lo0());
        assert_eq!(Ok(addr), self.gateway);
        self.neighbour_calls.set(self.neighbour_calls.get() + 1);
        let mut answers = self.neighbours.borrow_mut();
        if answers.len() > 1 {
            answers.pop_front().unwrap()
        } else {
            *answers.front().unwrap()
        }
    }

    fn ipv4_addresses(&self, index: InterfaceIndex) -> Result<Vec<InterfaceAddrV4>, MacsysError> {
        assert_eq!(index, lo0());
        self.addresses.clone()
    }

    fn interfaces(&self) -> Result<Vec<Interface>, MacsysError> {
        self.listed.clone()
    }

    fn default_routes(&self) -> Result<Vec<DefaultRoute>, MacsysError> {
        self.default_routes.clone()
    }

    fn ipv4_services(&self) -> Result<Vec<Ipv4Service>, MacsysError> {
        self.services.clone()
    }
}

/// Which sessions a scripted node step accepts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Expected {
    /// A remote command run with input, by the identity file named.
    Run {
        identity: &'static str,
        command_prefix: &'static str,
    },
    /// An agent request of this kind, by the identity file named and
    /// through this remote side.
    Request {
        identity: &'static str,
        remote: ExpectedRemote,
        kind: RequestKind,
    },
    /// A blob upload over the forced command.
    PutBlob { identity: &'static str },
    /// An empty request.
    Empty {
        identity: &'static str,
        command: &'static str,
    },
}

/// The remote side a scripted request expects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ExpectedRemote {
    /// The key's forced command.
    Forced,
    /// A command starting with this text.
    Command(&'static str),
}

/// What a scripted step answers.
pub(crate) enum Answered {
    /// A remote command's outcome.
    Ran(Result<(), NodeError>),
    /// An agent's reply.
    Replied(Result<Response, NodeError>),
}

/// What another command does while a scripted session runs
/// ([`FakeNodes::meanwhile`]), or a question or a line to type waits
/// ([`FakeConsole::meanwhile`]).
pub(crate) type Meanwhile = Box<dyn FnOnce() + Send>;

/// What a command reports when the state it read is no longer the state
/// once its question is answered (`LocalError::StateChangedSinceRead`).
pub(crate) const MOVED: &str = "mooringctl: the state changed since this command read it, so it stopped before acting: run the command again\n";

/// Has another command change the configuration while the next question
/// waits, or the next line is typed: it raises the cap on active users to
/// [`CAP_RAISED_MEANWHILE`], which bumps the generation and touches nothing
/// a test's own command shows or writes.
pub(crate) fn change_the_configuration_meanwhile(harness: &mut Harness) {
    let support = harness.support_dir();
    harness.console.meanwhile = Some(Box::new(move || {
        let store = Store::new(support);
        let generation = store.load().unwrap().deployment.config_generation();
        store
            .update_config(generation, |mut parts| {
                parts.capacity.max_active_users = NonZeroU16::new(CAP_RAISED_MEANWHILE);
                Ok::<_, std::convert::Infallible>(parts)
            })
            .unwrap();
    }));
}

/// The cap [`change_the_configuration_meanwhile`] leaves.
pub(crate) const CAP_RAISED_MEANWHILE: u16 = 40;

/// What a command reports when the configuration it read at generation
/// `read` has been changed once since, so that its own change is refused
/// (`StoreError::GenerationConflict`).
pub(crate) fn changed_since(read: u64) -> String {
    format!(
        "mooringctl: the state was not changed\n  caused by: config generation is {}, expected {read}; re-read the state and retry\n",
        read + 1
    )
}

/// What a command reports when its change is committed and keychain
/// deletions failed after it (`LocalError::StateCommitted`).
pub(crate) const COMMITTED: &str = "mooringctl: the change is committed, but deleting the keychain items it no longer references failed for those named below; nothing uses them, and any that is still there can be deleted by hand";

/// Nodes whose sessions follow a script, in order, recording each session's
/// target and what was sent.
#[derive(Default)]
pub(crate) struct FakeNodes {
    pub(crate) script: RefCell<VecDeque<(Expected, Answered)>>,
    pub(crate) seen: RefCell<Vec<(SshTarget, Sent)>>,
    /// Once this many more steps are answered, this runs once, before the
    /// next step is answered.
    pub(crate) meanwhile: RefCell<Option<(usize, Meanwhile)>>,
}

/// What a session sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Sent {
    Run(Vec<u8>),
    Request(LineRequest),
    PutBlob(Sha256Hex, usize),
    Empty,
}

impl FakeNodes {
    pub(crate) fn expect(&self, expected: Expected, answered: Answered) {
        self.script.borrow_mut().push_back((expected, answered));
    }

    fn next(&self, target: &SshTarget, sent: Sent) -> Answered {
        let due = {
            let mut meanwhile = self.meanwhile.borrow_mut();
            match meanwhile.as_mut() {
                Some((0, _)) => meanwhile.take(),
                Some((steps, _)) => {
                    *steps -= 1;
                    None
                }
                None => None,
            }
        };
        if let Some((_, run)) = due {
            run();
        }
        let (expected, answered) = self
            .script
            .borrow_mut()
            .pop_front()
            .unwrap_or_else(|| panic!("no step scripted for {sent:?}"));
        let identity = target.identity.file_name().unwrap().to_str().unwrap();
        let remote = match &target.remote {
            Remote::ForcedCommand => None,
            Remote::Command(command) => Some(command.as_str()),
        };
        match (&expected, &sent) {
            (
                Expected::Run {
                    identity: wanted,
                    command_prefix,
                },
                Sent::Run(_),
            ) => {
                assert_eq!(identity, *wanted);
                assert!(remote.unwrap().starts_with(command_prefix), "{remote:?}");
            }
            (
                Expected::Request {
                    identity: wanted,
                    remote: wanted_remote,
                    kind,
                },
                Sent::Request(request),
            ) => {
                assert_eq!(identity, *wanted);
                assert_eq!(request.kind(), *kind);
                match wanted_remote {
                    ExpectedRemote::Forced => assert_eq!(remote, None),
                    ExpectedRemote::Command(prefix) => {
                        assert!(remote.unwrap().starts_with(prefix), "{remote:?}");
                    }
                }
            }
            (Expected::PutBlob { identity: wanted }, Sent::PutBlob(..)) => {
                assert_eq!(identity, *wanted);
                assert_eq!(remote, None);
            }
            (
                Expected::Empty {
                    identity: wanted,
                    command,
                },
                Sent::Empty,
            ) => {
                assert_eq!(identity, *wanted);
                assert_eq!(remote, Some(*command));
            }
            (expected, sent) => panic!("expected {expected:?}, the command sent {sent:?}"),
        }
        self.seen.borrow_mut().push((target.clone(), sent));
        answered
    }
}

impl NodeLinks for FakeNodes {
    fn open(&self, target: SshTarget) -> Box<dyn NodeSession + '_> {
        Box::new(FakeSession {
            nodes: self,
            target,
        })
    }
}

struct FakeSession<'a> {
    nodes: &'a FakeNodes,
    target: SshTarget,
}

impl FakeSession<'_> {
    fn replied(&self, sent: Sent) -> Result<Response, NodeError> {
        match self.nodes.next(&self.target, sent) {
            Answered::Replied(reply) => reply,
            Answered::Ran(_) => panic!("a reply was scripted as a run"),
        }
    }
}

impl AgentLink for FakeSession<'_> {
    fn request(&mut self, request: &LineRequest) -> Result<Response, NodeError> {
        self.replied(Sent::Request(request.clone()))
    }

    fn put_blob(&mut self, sha256: Sha256Hex, payload: &[u8]) -> Result<Response, NodeError> {
        self.replied(Sent::PutBlob(sha256, payload.len()))
    }
}

impl NodeSession for FakeSession<'_> {
    fn run(&mut self, input: &[u8]) -> Result<(), NodeError> {
        match self.nodes.next(&self.target, Sent::Run(input.to_vec())) {
            Answered::Ran(outcome) => outcome,
            Answered::Replied(_) => panic!("a run was scripted as a reply"),
        }
    }

    fn empty_request(&mut self) -> Result<Response, NodeError> {
        self.replied(Sent::Empty)
    }
}

/// A console with scripted answers and passwords, recording what it was
/// asked.
#[derive(Default)]
pub(crate) struct FakeConsole {
    pub(crate) answers: VecDeque<Answer>,
    pub(crate) passwords: VecDeque<Vec<u8>>,
    /// Lines to type, each `None` for no terminal.
    pub(crate) lines: VecDeque<Option<Vec<u8>>>,
    pub(crate) asked: Vec<String>,
    /// What another command does while the next question waits for its
    /// answer, or the next line to be typed; it runs once.
    pub(crate) meanwhile: Option<Meanwhile>,
}

impl Console for FakeConsole {
    fn confirm(&mut self, question: &str) -> Result<Answer, LocalError> {
        self.asked.push(question.to_owned());
        if let Some(run) = self.meanwhile.take() {
            run();
        }
        Ok(self.answers.pop_front().unwrap())
    }

    fn password(&mut self, prompt: &str) -> Result<Zeroizing<Vec<u8>>, LocalError> {
        self.asked.push(prompt.to_owned());
        self.passwords
            .pop_front()
            .map(Zeroizing::new)
            .ok_or(LocalError::NoTerminal)
    }

    fn line(&mut self, prompt: &str, limit: usize) -> Result<Line, LocalError> {
        self.asked.push(prompt.to_owned());
        if let Some(run) = self.meanwhile.take() {
            run();
        }
        Ok(match self.lines.pop_front().unwrap() {
            None => Line::NoTerminal,
            Some(line) if line.len() > limit => Line::Overlong,
            Some(line) => Line::Text(Zeroizing::new(line)),
        })
    }
}

/// A writer that refuses every write, as a pipe whose reader has gone
/// does: a command's closed output, or a log the disk no longer takes.
#[derive(Debug, Default)]
pub(crate) struct Refusing;

impl Write for Refusing {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::Error::from(io::ErrorKind::BrokenPipe))
    }

    fn flush(&mut self) -> io::Result<()> {
        Err(io::Error::from(io::ErrorKind::BrokenPipe))
    }
}

/// A log that keeps every write until one holds `fails_at`, and refuses
/// that write and every one after it, as a disk that has filled up does;
/// or, made with [`FailingLog::only_at`], refuses that one write and takes
/// the rest, as an interrupted write does.
#[derive(Debug)]
pub(crate) struct FailingLog {
    fails_at: &'static str,
    failed: bool,
    /// Whether the writes after the refused one are refused too.
    stays_failed: bool,
    /// What was written before the failure.
    pub(crate) kept: Vec<u8>,
}

impl FailingLog {
    pub(crate) fn at(fails_at: &'static str) -> Self {
        Self {
            fails_at,
            failed: false,
            stays_failed: true,
            kept: Vec::new(),
        }
    }

    /// A log that refuses only the write that holds `fails_at`.
    pub(crate) fn only_at(fails_at: &'static str) -> Self {
        Self {
            stays_failed: false,
            ..Self::at(fails_at)
        }
    }

    /// Whether a write was refused.
    pub(crate) fn failed(&self) -> bool {
        self.failed
    }
}

impl Write for FailingLog {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let needle = self.fails_at.as_bytes();
        let holds = buf.windows(needle.len()).any(|window| window == needle);
        if holds || (self.failed && self.stays_failed) {
            self.failed = true;
            return Err(io::Error::other("no space left for the log"));
        }
        self.kept.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// What the fake keychain refuses, with the `OSStatus` the Security
/// framework gives: every read (`get`), every write (`put`) or every
/// deletion (`delete`).
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct Refusals {
    pub(crate) get: Option<i32>,
    pub(crate) put: Option<i32>,
    pub(crate) delete: Option<i32>,
}

/// The harness's secrets as a command sees them: its in-memory store, with
/// the refusals the test sets, which it may change while the command runs.
struct RefusingStore<'s> {
    store: &'s mut InMemorySecretStore,
    refusals: &'s Mutex<Refusals>,
}

impl RefusingStore<'_> {
    fn refusals(&self) -> Refusals {
        *self.refusals.lock().unwrap()
    }
}

impl SecretStore for RefusingStore<'_> {
    fn get(&self, secret_ref: &SecretRef) -> Result<SecretMaterial, SecretStoreError> {
        match self.refusals().get {
            Some(status) => Err(SecretStoreError::Keychain {
                op: SecretOp::Get,
                status,
            }),
            None => self.store.get(secret_ref),
        }
    }

    fn put(&mut self, entry: SecretEntry) -> Result<(), SecretStoreError> {
        match self.refusals().put {
            Some(status) => Err(SecretStoreError::Keychain {
                op: SecretOp::Put,
                status,
            }),
            None => self.store.put(entry),
        }
    }

    fn delete(&mut self, secret_ref: &SecretRef) -> Result<(), SecretStoreError> {
        match self.refusals().delete {
            Some(status) => Err(SecretStoreError::Keychain {
                op: SecretOp::Delete,
                status,
            }),
            None => self.store.delete(secret_ref),
        }
    }
}

/// A finished command: its exit code and what it wrote.
#[derive(Debug)]
pub(crate) struct Outcome {
    pub(crate) code: u8,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
}

/// What the fake Time Machine check answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BackupAnswer {
    /// The folder is excluded.
    Excluded,
    /// The folder is backed up.
    Included,
    /// `tmutil` gave no answer.
    Unanswered,
}

/// A Time Machine check that answers `answer` and records each folder it
/// was asked about.
#[derive(Debug)]
pub(crate) struct FakeBackups {
    pub(crate) answer: BackupAnswer,
    pub(crate) asked: RefCell<Vec<PathBuf>>,
}

impl BackupCheck for FakeBackups {
    fn is_excluded(&self, dir: &Path) -> Result<bool, BackupCheckError> {
        self.asked.borrow_mut().push(dir.to_path_buf());
        match self.answer {
            BackupAnswer::Excluded => Ok(true),
            BackupAnswer::Included => Ok(false),
            BackupAnswer::Unanswered => Err(BackupCheckError::Unanswered),
        }
    }
}

/// The CLI's parent: the ids it reports, one per question, the last one
/// for ever after.
#[derive(Debug)]
pub(crate) struct FakeParent {
    pub(crate) ids: RefCell<VecDeque<u32>>,
}

impl FakeParent {
    /// A parent that stays.
    pub(crate) fn staying() -> Self {
        Self {
            ids: RefCell::new(VecDeque::from([700])),
        }
    }

    /// A parent the command must never ask about: asking fails the test.
    pub(crate) fn never_asked() -> Self {
        Self {
            ids: RefCell::new(VecDeque::new()),
        }
    }

    fn id(&self) -> u32 {
        let mut ids = self.ids.borrow_mut();
        if ids.len() > 1 {
            ids.pop_front().unwrap()
        } else {
            *ids.front().expect("the command asked about its parent")
        }
    }
}

/// A stand-in for the power helper: each start opens a channel whose first
/// event is the power source (unless `silent`), keeps its sender for the
/// test, and collects the commands the daemon writes (unless `deaf`, when
/// every command fails to write, as to a helper whose input has closed);
/// the handle makes the next starts fail ([`HelperHandle::refuse`]).
#[derive(Debug, Default)]
pub(crate) struct FakeHelper {
    pub(crate) handle: HelperHandle,
    pub(crate) starts: Cell<u32>,
    pub(crate) silent: Cell<bool>,
    pub(crate) deaf: Cell<bool>,
}

/// What a test keeps of the fake helper while the daemon holds the
/// harness: the running helper's event channel, every command written, and
/// whether the next starts fail.
#[derive(Clone, Default)]
pub(crate) struct HelperHandle {
    events: Arc<Mutex<Option<mpsc::Sender<PowerMessage>>>>,
    commands: Arc<Mutex<Vec<u8>>>,
    refusing: Arc<AtomicBool>,
}

impl std::fmt::Debug for HelperHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HelperHandle").finish_non_exhaustive()
    }
}

impl HelperHandle {
    /// Sends `event` to the running helper's reader channel.
    pub(crate) fn send(&self, message: PowerMessage) {
        self.events
            .lock()
            .unwrap()
            .as_ref()
            .expect("a helper was started")
            .send(message)
            .unwrap();
    }

    /// Makes the next starts fail (`true`), or succeed again.
    pub(crate) fn refuse(&self, refuse: bool) {
        self.refusing.store(refuse, Ordering::SeqCst);
    }

    /// Drops the running helper's sender, as a reader thread that has
    /// stopped does: its channel is then disconnected.
    pub(crate) fn disconnect(&self) {
        drop(self.events.lock().unwrap().take());
    }

    /// The command lines the daemon wrote, in order.
    pub(crate) fn commands(&self) -> Vec<String> {
        String::from_utf8(self.commands.lock().unwrap().clone())
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    }
}

/// The commands' sink, shared with the test.
struct SharedSink(Arc<Mutex<Vec<u8>>>);

impl Write for SharedSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .map_err(|_| io::Error::other("poisoned"))?
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl FakeHelper {
    fn start(&self, source: PowerSource) -> PowerLink {
        self.starts.set(self.starts.get() + 1);
        let (sender, messages) = mpsc::channel();
        if !self.silent.get() {
            sender
                .send(PowerMessage::Event(HelperEvent::PowerSource(source)))
                .unwrap();
        }
        *self.handle.events.lock().unwrap() = Some(sender);
        let commands: Box<dyn Write + Send> = if self.deaf.get() {
            Box::new(Refusing)
        } else {
            Box::new(SharedSink(Arc::clone(&self.handle.commands)))
        };
        PowerLink::new(messages, commands, None)
    }
}

/// Everything a command runs against, owned by the test.
pub(crate) struct Harness {
    pub(crate) home: TempDir,
    pub(crate) secrets: InMemorySecretStore,
    /// What the keychain refuses while a command runs; nothing by default.
    pub(crate) keychain: Arc<Mutex<Refusals>>,
    pub(crate) link: FakeLink,
    pub(crate) console: FakeConsole,
    pub(crate) stdin: Cursor<Vec<u8>>,
    pub(crate) port: u16,
    pub(crate) timeouts: Timeouts,
    pub(crate) backups: FakeBackups,
    pub(crate) parent: FakeParent,
    pub(crate) nodes: FakeNodes,
    /// The engine pins the commands check files against.
    pub(crate) engine_pins: Vec<(&'static str, String)>,
    /// The Mac engine pins the daemon checks its engine against.
    pub(crate) mac_pins: Vec<(&'static str, String)>,
    /// The power source the fake power helper reports when it starts.
    pub(crate) power: PowerSource,
    /// The running fake helper's event channel, to send it more events,
    /// and every command the daemon wrote to any helper it started.
    pub(crate) helper: FakeHelper,
    /// The counter readings the SIM meter's thread is given, in order;
    /// once they are used up, the interface reads as absent.
    pub(crate) readings: Arc<Mutex<VecDeque<CounterReading>>>,
    /// The direct probes' answers, in order, and the reflectors asked.
    pub(crate) probes: RefCell<VecDeque<Result<Ipv4Addr, ProbeFailure>>>,
    pub(crate) probed: RefCell<Vec<(InterfaceIndex, SocketAddrV4)>>,
    /// The round trip of every direct probe answered: 40 ms unless a test
    /// changes it.
    pub(crate) probe_rtt: Cell<Duration>,
    /// How many times the daemon pointed standard error at its log; the
    /// test process's own stderr is never touched.
    pub(crate) redirected: Cell<u32>,
    /// The portal's gate on the agreement: the binary's, closed, unless a
    /// test opens it.
    pub(crate) portal_agreement: PortalAgreement,
    /// The abuse guard's gate on the agreement: the binary's, closed,
    /// unless a test opens it.
    pub(crate) abuse_guard: AbuseGuardAgreement,
    /// The portal the payment pull reaches: its answers in order, and the
    /// requests made.
    pub(crate) portal: FakePortal,
    /// The clock, in seconds since the epoch: [`NOW`] unless a test moves
    /// it.
    pub(crate) now: Cell<u64>,
    /// The seconds the clock advances at each reading: none unless a test
    /// sets them.
    pub(crate) clock_step: Cell<u64>,
    /// Which users the apply job may revoke at expiry: the binary's gate,
    /// open from revision 2, unless a test sets another.
    pub(crate) expiry_revocation: ExpiryRevocation,
}

/// One request the payment pull made, as the portal or Stripe saw it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PortalRequest {
    /// The address.
    pub(crate) url: String,
    /// The bearer token or key.
    pub(crate) token: String,
    /// Whom it asked (`Credential::peer`).
    pub(crate) peer: &'static str,
    /// The request's limit.
    pub(crate) within: Duration,
}

/// A scripted portal, which answers Stripe's requests too: each request
/// takes the next answer; with none left, the request fails as a refused
/// connection would.
#[derive(Debug, Default)]
pub(crate) struct FakePortal {
    pub(crate) answers: RefCell<VecDeque<Result<PortalAnswer, FetchFailure>>>,
    pub(crate) requests: RefCell<Vec<PortalRequest>>,
}

impl FakePortal {
    /// Queues `answer` for the next request.
    pub(crate) fn answer(&self, answer: Result<PortalAnswer, FetchFailure>) {
        self.answers.borrow_mut().push_back(answer);
    }

    /// Queues a 200 with `body`.
    pub(crate) fn ok(&self, body: &[u8]) {
        self.answer(Ok(PortalAnswer {
            status: 200,
            retry_after: None,
            body: body.to_vec(),
        }));
    }
}

impl PortalLink for FakePortal {
    fn fetch(&self, request: &PullRequest<'_>) -> Result<PortalAnswer, FetchFailure> {
        self.requests.borrow_mut().push(PortalRequest {
            url: request.url.clone(),
            token: request.credential.secret().to_owned(),
            peer: request.credential.peer(),
            within: request.within,
        });
        self.answers
            .borrow_mut()
            .pop_front()
            .unwrap_or(Err(FetchFailure::Curl {
                peer: request.credential.peer(),
                code: Some(7),
                message: "nothing scripted".to_owned(),
            }))
    }
}

impl Harness {
    /// A harness for the stub on `port`: nothing pinned, no password.
    pub(crate) fn new(port: u16) -> Self {
        Self {
            home: tempfile::tempdir().unwrap(),
            secrets: InMemorySecretStore::new(),
            keychain: Arc::default(),
            link: FakeLink::pinned(),
            console: FakeConsole::default(),
            stdin: Cursor::new(Vec::new()),
            port,
            timeouts: TEST_TIMEOUTS,
            backups: FakeBackups {
                answer: BackupAnswer::Excluded,
                asked: RefCell::new(Vec::new()),
            },
            parent: FakeParent::staying(),
            nodes: FakeNodes::default(),
            engine_pins: Vec::new(),
            mac_pins: Vec::new(),
            power: PowerSource::Ac,
            helper: FakeHelper::default(),
            readings: Arc::default(),
            probes: RefCell::new(VecDeque::new()),
            probed: RefCell::new(Vec::new()),
            probe_rtt: Cell::new(Duration::from_millis(40)),
            redirected: Cell::new(0),
            portal_agreement: PortalAgreement::SHIPPED,
            abuse_guard: AbuseGuardAgreement::SHIPPED,
            portal: FakePortal::default(),
            now: Cell::new(NOW),
            clock_step: Cell::new(0),
            expiry_revocation: ExpiryRevocation::SHIPPED,
        }
    }

    /// A harness with the identity pinned and the password stored.
    pub(crate) fn configured(port: u16) -> Self {
        let mut harness = Self::new(port);
        harness.pin(PINNED);
        harness
            .secrets
            .put(SecretEntry::RouterAdmin(
                RouterAdminPassword::parse(PASSWORD).unwrap(),
            ))
            .unwrap();
        harness
    }

    pub(crate) fn support_dir(&self) -> PathBuf {
        self.home
            .path()
            .join("Library")
            .join("Application Support")
            .join("Mooring")
    }

    pub(crate) fn pin(&mut self, lladdr: [u8; 6]) {
        let dir = self.support_dir();
        std::fs::create_dir_all(&dir).unwrap();
        write_router_pin(
            &dir,
            &RouterPin {
                gateway_lladdr: MacAddr::from_bytes(lladdr).unwrap(),
                interface: BsdName::parse("lo0").unwrap(),
                pinned_at: UnixTime::from_secs(NOW - 60),
            },
        )
        .unwrap();
    }

    /// Runs `mooringctl <args>`.
    pub(crate) fn run(&mut self, args: &[&str]) -> Outcome {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = self.run_to(args, &mut stdout, &mut stderr);
        Outcome {
            code,
            stdout: String::from_utf8(stdout).unwrap(),
            stderr: String::from_utf8(stderr).unwrap(),
        }
    }

    /// Runs `mooringctl <args>` with its output going to `out` and `err`;
    /// returns its exit code.
    pub(crate) fn run_to(&mut self, args: &[&str], out: &mut dyn Write, err: &mut dyn Write) -> u8 {
        let cli =
            Cli::try_parse_from(std::iter::once("mooringctl").chain(args.iter().copied())).unwrap();
        self.with_env(|env| run(cli.command, env, out, err))
    }

    /// Runs `work` against the environment a command gets.
    pub(crate) fn with_env<T>(&mut self, work: impl FnOnce(&mut Env<'_>) -> T) -> T {
        self.with_env_on(None, work)
    }

    /// [`Harness::with_env`], with `secrets` (when given) in place of the
    /// harness's own keychain.
    pub(crate) fn with_env_on<T>(
        &mut self,
        secrets: Option<&mut dyn SecretStore>,
        work: impl FnOnce(&mut Env<'_>) -> T,
    ) -> T {
        let now = &self.now;
        let step = &self.clock_step;
        let clock = move || {
            let read = now.get();
            now.set(read + step.get());
            Ok(UnixTime::from_secs(read))
        };
        let parent = || self.parent.id();
        let pins: Vec<(&str, &str)> = self
            .engine_pins
            .iter()
            .map(|(path, hex)| (*path, hex.as_str()))
            .collect();
        let mac_pins: Vec<(&str, &str)> = self
            .mac_pins
            .iter()
            .map(|(path, hex)| (*path, hex.as_str()))
            .collect();
        let source = self.power;
        let helper = &self.helper;
        let power_helper = move || {
            if helper.handle.refusing.load(Ordering::SeqCst) {
                return Err(LocalError::PowerHelperSpawn {
                    path: PathBuf::from("mooring-power"),
                    source: io::Error::other("refused by the test"),
                });
            }
            Ok(helper.start(source))
        };
        let readings = Arc::clone(&self.readings);
        let meter_reader = move || -> crate::runtime::meter::Reader {
            let readings = Arc::clone(&readings);
            Box::new(move |_| {
                Ok(readings
                    .lock()
                    .map_err(|_| LocalError::MeterThread)?
                    .pop_front())
            })
        };
        let probe = |index: InterfaceIndex, reflector: SocketAddrV4| {
            self.probed.borrow_mut().push((index, reflector));
            let rtt = self.probe_rtt.get();
            self.probes
                .borrow_mut()
                .pop_front()
                .unwrap_or(Err(ProbeFailure {
                    stage: mooring_daemon_core::status::ProbeStage::Connect,
                    kind: Some(io::ErrorKind::ConnectionRefused),
                }))
                .map(|ip| DirectProbe { ip, rtt })
        };
        let redirected = &self.redirected;
        let redirect = move |_: std::os::fd::BorrowedFd<'_>| {
            redirected.set(redirected.get() + 1);
            Ok(())
        };
        let mut refusing = RefusingStore {
            store: &mut self.secrets,
            refusals: &self.keychain,
        };
        let secrets: &mut dyn SecretStore = match secrets {
            Some(secrets) => secrets,
            None => &mut refusing,
        };
        let mut env = Env {
            router: RouterEnv {
                link: &self.link,
                port: self.port,
                timeouts: self.timeouts,
            },
            secrets,
            home: Some(self.home.path().as_os_str().to_owned()),
            clock: &clock,
            console: &mut self.console,
            stdin: &mut self.stdin,
            backups: &self.backups,
            parent: &parent,
            nodes: &self.nodes,
            engine_pins: &pins,
            mac_pins: &mac_pins,
            power_helper: &power_helper,
            meter_reader: &meter_reader,
            probe: &probe,
            redirect_stderr: &redirect,
            portal_agreement: self.portal_agreement,
            abuse_guard: self.abuse_guard,
            portal: &self.portal,
            expiry_revocation: self.expiry_revocation,
        };
        work(&mut env)
    }
}
