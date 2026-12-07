// SPDX-License-Identifier: GPL-3.0-or-later

//! `serve-ssh --role <role>`, the forced command (design §11.1): one request
//! on stdin, checked against the role before anything is done, one reply on
//! stdout. Every request kind has its handler: the dispatch names each.

use std::io::{BufRead, Write};

use mooring_agent_proto::{
    AgentError, LineRequest, Reply, Request, RequestKind, Response, Role, StoredMacReport,
    WriteError, expect_end_of_input, read_request, write_reply,
};

use crate::host::Node;
use crate::paths::Paths;
use crate::store::{read_json, write_json};
use crate::{accounting, blobs, bootstrap, gate, hello, journal, status, target, txn};

/// Who sent the request: the role its key's forced command names, and
/// `SSH_CONNECTION` as sshd set it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Session<'a> {
    /// The role.
    pub(crate) role: Role,
    /// `SSH_CONNECTION`, if set.
    pub(crate) ssh_connection: Option<&'a str>,
}

/// Reads one request from `input`, answers it on `output`.
pub(crate) fn serve(
    paths: &Paths,
    node: &dyn Node,
    session: Session<'_>,
    input: &mut impl BufRead,
    output: &mut impl Write,
) -> Result<(), WriteError> {
    let reply = answer(paths, node, session, input);
    write_reply(output, &reply)
}

/// The reply to the request on `input`.
pub(crate) fn answer(
    paths: &Paths,
    node: &dyn Node,
    session: Session<'_>,
    input: &mut impl BufRead,
) -> Reply {
    let request = read_request(input).map_err(|error| error.to_agent_error())?;
    request.authorize(session.role)?;
    match request {
        Request::PutBlob { sha256, len } => {
            blobs::put(paths, sha256, len, input)?;
            Ok(Response::BlobStored { sha256 })
        }
        Request::Line(line) => {
            expect_end_of_input(input).map_err(|error| error.to_agent_error())?;
            line_reply(paths, node, session, line)
        }
    }
}

/// The reply to a line request, which `answer` has authorised for the
/// session's role.
pub(crate) fn line_reply(
    paths: &Paths,
    node: &dyn Node,
    session: Session<'_>,
    line: LineRequest,
) -> Reply {
    match line {
        LineRequest::Hello => Ok(Response::Hello(Box::new(hello::hello(
            paths,
            node,
            session.ssh_connection,
        )?))),
        LineRequest::HaveBlobs { blobs } => Ok(Response::Blobs {
            present: blobs::present(paths, &blobs)?,
        }),
        LineRequest::GateSet { reason } => {
            let holds = match session.role {
                Role::Viewer => gate::set_by_viewer(paths, node)?,
                Role::Ops => gate::set_by_ops(paths, node, reason)?,
                // `authorize` has refused it already; kept explicit so the
                // bootstrap key can never reach a gate handler.
                Role::Bootstrap => {
                    return Err(AgentError::RoleNotPermitted {
                        role: Role::Bootstrap,
                        request: RequestKind::GateSet,
                    });
                }
            };
            Ok(Response::GateClosed { holds })
        }
        LineRequest::ClearHold { hold } => Ok(Response::HoldCleared {
            holds: gate::clear(paths, hold)?,
        }),
        LineRequest::Shutdown { reason } => {
            Ok(Response::Halted(gate::shutdown(paths, node, reason)?))
        }
        LineRequest::PutMacReport(report) => {
            let at = report.parts().at;
            let stored = StoredMacReport {
                received_at: node.now(),
                report: *report,
            };
            write_json(&paths.mac_report(), &stored, 0o640)?;
            Ok(Response::MacReportStored { at })
        }
        LineRequest::MacReport => read_json::<StoredMacReport>(&paths.mac_report())?
            .map(|stored| Response::MacReport(Box::new(stored)))
            .ok_or(AgentError::MacReportMissing),
        LineRequest::Apply { bundle, restarts } => {
            Ok(match txn::apply(paths, node, *bundle, restarts)? {
                txn::Launched::Launched(generation) => Response::TxnLaunched { generation },
                txn::Launched::Unchanged(generation) => Response::Unchanged { generation },
            })
        }
        LineRequest::TxnStatus { generation } => Ok(Response::TxnStatus {
            generation,
            state: txn::status(paths, generation)?,
        }),
        LineRequest::Confirm { generation } => Ok(Response::Confirmed {
            generation: txn::confirm(paths, node, generation)?,
        }),
        LineRequest::Rollback => Ok(Response::Reverted {
            generation: txn::revert_pending(paths, node, txn::Why::Requested)?,
        }),
        LineRequest::ActivateAgent { sha } => Ok(Response::AwaitingConfirm {
            generation: txn::activate::activate(paths, node, sha)?,
        }),
        LineRequest::Resume { config_generation } => Ok(Response::Resumed {
            generation: txn::resume::resume(paths, node, config_generation)?,
        }),
        LineRequest::Events { since } => {
            Ok(Response::Events(Box::new(journal::page(paths, since)?)))
        }
        LineRequest::AbuseRecords { since } => Ok(Response::AbuseRecords(Box::new(
            crate::abuse::state::AbuseState::read(paths)?.page(since)?,
        ))),
        LineRequest::AbuseCut { user } => {
            let (record, cuts) = crate::abuse::requests::cut(paths, node, &user)?;
            Ok(Response::AbuseCutDone { record, cuts })
        }
        LineRequest::AbuseClear { user } => {
            let (record, cuts) = crate::abuse::requests::clear(paths, node, &user)?;
            Ok(Response::AbuseCleared { record, cuts })
        }
        LineRequest::Status => Ok(Response::Status(Box::new(status::status(paths, node)?))),
        LineRequest::WatchRuntime => Ok(Response::WatchRuntime(crate::runtime::inspect(
            paths, node,
        )?)),
        LineRequest::RefreshWatch { expected_agent_sha } => Ok(Response::WatchRefreshed(
            crate::runtime::refresh(paths, node, expected_agent_sha)?,
        )),
        LineRequest::Usage { month } => Ok(Response::Usage(Box::new(accounting::usage(
            paths,
            node.now(),
            month,
        )?))),
        LineRequest::UsageSeries(range) => Ok(Response::UsageSeries(Box::new(
            accounting::usage_series(paths, node.now(), range)?,
        ))),
        LineRequest::Bootstrap {
            expected_agent_sha,
            bootstrap_pubkey,
            ops_pubkey,
        } => Ok(Response::BootstrapDone {
            host_pubkey: bootstrap::bootstrap(
                paths,
                node,
                expected_agent_sha,
                bootstrap::Keys {
                    bootstrap: &bootstrap_pubkey,
                    ops: &ops_pubkey,
                },
            )?,
        }),
        LineRequest::RevokeBootstrap => {
            bootstrap::revoke(paths)?;
            Ok(Response::BootstrapRevoked)
        }
        LineRequest::TargetCheck { host, xray } => Ok(Response::TargetFacts(Box::new(
            target::check(paths, node, host, xray)?,
        ))),
    }
}
