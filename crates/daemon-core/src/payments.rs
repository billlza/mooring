// SPDX-License-Identifier: GPL-3.0-or-later

//! Payments (design §9.6): the entitlements the user portal lists for
//! Mooring, the ledger the daemon keeps of them, and what a user may use
//! because of them.
//!
//! - [`FeedPage`]: one page of the portal's journal
//!   (`docs/portal-contract.md` §5), decoded strictly and checked whole
//!   before anything of it is used.
//! - [`PaymentLedger`]: `payments/ledger.json`, the cursor and every order
//!   the portal named with what Mooring did about it; a page is applied to
//!   a copy ([`PaymentLedger::apply_planned`]), which the daemon writes before it
//!   keeps it, so the cursor and the grants are one write. It also holds
//!   the make-ups, the time or traffic the operator gives without a
//!   payment ([`PaymentLedger::make_up`]).
//! - [`Entitlements`]: the service periods and traffic packs of the orders
//!   that count and of the make-ups, which `policy::effective_policy`
//!   combines with each user's own record.
//! - [`PullSettings`]: `payment-pull.json`, where to pull from, whether
//!   the operator rehearses, whether the check against Stripe is on, and
//!   the plans the Mac knows.
//! - [`PlanBook`]: the plans on the Mac, which the operator stores from
//!   the portal's plan file ([`PlanFile`]): while it knows any, a live
//!   grant at terms none of them sells is held.
//! - [`Lookup`]: the check against Stripe (contract §5.5), while it is on:
//!   what to ask Stripe about a grant that [`PaymentLedger::apply_checked`]
//!   names, and what its answers come to, a [`Verdict`] that the grant is
//!   then applied by.
//!
//! Nothing here reads a clock or does I/O: the daemon passes `now`, the
//! deployment's users and the bytes it read, and writes what comes back.
//! A traffic pack counts in the billing cycle it is granted in only (the
//! operator's decision of 2026-11-12). Refunds and disputes are recorded.
//! A refund in full takes back what its order gave that the user had not
//! used yet ([`RefundEffect`], [`TakeBacks`]; the operator's decision of
//! 2026-11-12); a pack's waits until the usage tells what the user had
//! used of it ([`PaymentLedger::settle`]), and what they had used is never
//! taken back, a REALITY download that was open at the refund included
//! ([`PackUse::Served`]). A partial refund changes nothing. A dispute
//! changes nothing, and never suspends the user (the operator's decision
//! of 2026-11-11).

mod entitlement;
mod error;
mod feed;
mod ids;
mod ledger;
mod plans;
mod refund;
mod settings;
mod stripe;

pub use entitlement::{Entitlements, PackRefund, PaidPack, PaidPeriod, UserEntitlements};
pub use error::{
    ApplyRefusal, Contradiction, EntryFault, FeedError, LedgerError, MAX_DETAIL_CHARS, printable,
};
pub use feed::{
    EntryEvent, FEED_FORMAT, FEED_VERSION, FeedEntry, FeedPage, MAX_FEED_BYTES, MAX_FEED_ENTRIES,
    OrderTerms, PortalPlanKind,
};
pub use ids::{Currency, IdError, MAX_PLAN_ID_CHARS, ORDER_ID_CHARS, OrderId, PlanId};
pub use ledger::{
    Applied, Checked, Closed, DisputeRecord, GrantOutcome, GrantRecord, Granted, HeldReason,
    LEDGER_VERSION, LedgerEvent, MAKE_UP_AGREEMENT_SINCE, MAX_LEDGER_BYTES, MadeUp, MakeUpAsk,
    MakeUpGift, MakeUpNumber, MakeUpReason, MakeUpRecord, MakeUpRefusal, OrderRecord,
    PaymentLedger, Pruned, RefundRecord, Settlement, Stop, StopReason, Verdicts,
};
pub use plans::{
    CheckoutOffer, GB, LinkTaken, MAX_FILE_PLANS, MAX_PLAN_FILE_BYTES, MAX_STORED_PLANS, Offer,
    PLAN_FILE_FORMAT, PLAN_FILE_VERSION, PlanBook, PlanBookError, PlanFile, PlanFileError,
    PlanVerdict, Sale, Stored, StoredPlan,
};
pub use refund::{PackUse, RefundEffect, RefundUsage, RunBegan, TakeBacks, TimeTakenBack};
pub use settings::{
    ENTITLEMENTS_PATH, MAX_SETTINGS_BYTES, OriginError, PortalOrigin, PullSettings,
    SETTINGS_VERSION, SettingsError,
};
pub use stripe::{
    CHECKOUT_AFTER, CHECKOUT_BEFORE, Confirmable, Difference, Lookup, MAX_PAGES,
    MAX_STRIPE_ID_CHARS, Next, NotAStripeId, PAGE_LIMIT, Refusal, STRIPE_API, STRIPE_VERSION,
    StripeAnswerError, StripeId, Verdict,
};
