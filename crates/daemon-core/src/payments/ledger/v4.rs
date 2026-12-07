// SPDX-License-Identifier: GPL-3.0-or-later

//! Version 4 recorded make-ups, with the same order format as version 3.

use mooring_model::UnixTime;
use serde::Deserialize;

use super::{MakeUpRecord, Stop, v3};

pub(super) const VERSION: u32 = 4;

/// The released version-4 ledger, before live grants could be confirmed.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct LedgerFile {
    #[serde(rename = "version")]
    _version: u32,
    cursor: u64,
    #[serde(deserialize_with = "Option::deserialize")]
    pulled_at: Option<UnixTime>,
    #[serde(deserialize_with = "Option::deserialize")]
    stopped: Option<Stop>,
    orders: Vec<v3::OrderRecord>,
    make_ups: Vec<MakeUpRecord>,
    last_make_up: u64,
}

impl LedgerFile {
    pub(super) fn lift(self) -> super::LedgerFile {
        super::LedgerFile {
            _version: super::LEDGER_VERSION,
            cursor: self.cursor,
            pulled_at: self.pulled_at,
            stopped: self.stopped,
            orders: self.orders.into_iter().map(v3::OrderRecord::lift).collect(),
            make_ups: self.make_ups,
            last_make_up: self.last_make_up,
        }
    }
}
