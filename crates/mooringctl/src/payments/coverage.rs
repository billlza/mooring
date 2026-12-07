// SPDX-License-Identifier: GPL-3.0-or-later

//! Evidence that the daemon reached the last page of the live payment feed.
//! An older binary can still read the ledger. Its page writes do not create
//! a receipt, and advancing its cursor invalidates any older one.

use super::PaymentFileError;
use mooring_daemon_core::payments::PaymentLedger;
use mooring_model::UnixTime;
use mooring_store::{StoreError, read_payment_coverage, write_payment_coverage};
use serde::{Deserialize, Serialize};
use std::path::Path;

const LIMIT: usize = 256;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    revision: u64,
    cursor: u64,
    at: UnixTime,
}

fn store_error(source: StoreError) -> PaymentFileError {
    PaymentFileError::Store {
        file: "payments/coverage.json",
        source: Box::new(source),
    }
}

pub(super) fn record(
    support: &Path,
    revision: u64,
    cursor: u64,
    at: UnixTime,
) -> Result<(), PaymentFileError> {
    let bytes = serde_json::to_vec(&Receipt {
        revision,
        cursor,
        at,
    })
    .map_err(PaymentFileError::Coverage)?;
    write_payment_coverage(support, &bytes).map_err(store_error)
}

pub(super) fn covered_at(
    support: &Path,
    revision: u64,
    ledger: &PaymentLedger,
) -> Result<Option<UnixTime>, PaymentFileError> {
    let Some(bytes) = read_payment_coverage(support, LIMIT + 1).map_err(store_error)? else {
        return Ok(None);
    };
    if bytes.len() > LIMIT {
        return Err(PaymentFileError::CoverageTooLarge);
    }
    let receipt: Receipt = serde_json::from_slice(&bytes).map_err(PaymentFileError::Coverage)?;
    let matches = receipt.revision == revision
        && receipt.cursor == ledger.cursor()
        && Some(receipt.at) == ledger.pulled_at()
        && ledger.stopped().is_none();
    Ok(matches.then_some(receipt.at))
}
