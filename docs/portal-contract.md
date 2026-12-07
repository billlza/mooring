<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# The user portal's two files, and the payments Mooring pulls

The user portal is a separate web application. It shows each user who has an account there the state of their service, and hands them their CFM file by download or by subscription link. It never reads Mooring's state, usage files or keychain. Mooring writes two files for it, and the operator imports them on the portal's host; and Mooring's daemon pulls from it what users paid for (§5):

| File | Command | Holds credentials | Portal import |
|---|---|---|---|
| Snapshot, `mooring-portal-snapshot` version 1 | `mooringctl portal export --user <id>... --out <path>` | no | `mooring-portal import` |
| Profile bundle, `mooring-portal-cfm-profiles` version 2 | `mooringctl user export-profiles --user <id>... --out <path>` | yes | `mooring-portal import-profiles` |

Both files hold only the users the operator names, those bound to an account at the portal. A user with no account there, delivered by file only, is never named, so nothing about them reaches the portal's host.

This page is Mooring's statement of both formats, complete without the portal's repository. The portal defines them, in its `docs/contract/portal-snapshot-v1.md` and `docs/contract/cfm-profiles-v2.md`. This page follows those documents at the portal's commit `120ca8a`. The snapshot's format and valid goldens there are the same as at `c070413`, where its copies below were taken. The bundle's format and valid goldens are those of `520c358`, where its copies were taken; `120ca8a` changed only what the import does to a withheld user's subscription link (§3.2). Changing a key, a value or a rule is a new version in the portal's contract, and then here.

Design §9.5 places the exporters in Mooring.

## 1. The agreement comes first

Revision 1 of the user agreement did not cover the portal:

- Its clause 4 listed every place a user's data is kept, and the portal's host on the internet was not among them.
- Its clause 2 told users never to paste a link.
- Its clause 5 said the service had no subscription link.

Revision 2 (2026-11-06, `docs/runbooks/user-agreement.md`) covers it. Clause 4 says what the portal's host keeps, where and for how long. Clauses 2 and 5 say how a subscription link is used and kept, and what to do when one leaks. Nothing about a user goes to the portal before the user has accepted it or a later revision. The gate is built into the exporters' types and checked on the built binary:

- `mooring_model::PORTAL_AGREEMENT_SINCE` names the first revision that covers the portal, revision 2. `PortalAgreement::SHIPPED`, which the binary passes to both exporters, is open because `AgreementVersion::CURRENT` is that revision or a later one.
- Both commands check the gate first, before they read the state. The pure exporters check it again (`mooring-daemon-core`'s `portal::snapshot` and `mooring-export`'s `profile_selection` and `export_profiles`).
- `PortalAgreement::since` builds a gate from an explicit revision, which tests use to close or open it. No product code calls it. `crates/mooringctl/tests/shipped/portal_gate.rs` runs the built binary and requires both commands to pass the gate it ships, so what `main` passes is checked, not only the types.
- A user's data and file go to the portal only once the user has accepted revision 2 or a later one (`PortalAgreement::required`, which is `PORTAL_AGREEMENT_SINCE`): the snapshot refuses a user named without that acceptance, and the bundle withholds them (§3.2). A later revision withholds no one who accepted revision 2, and a record is never lowered, so no new revision pauses a link. A user export requires an acceptance of any revision: a user who accepted only revision 1 keeps their service and their files, without the portal (decision F9, as the operator amended it on 2026-11-15: «老用户照旧服务»).
- With the gate closed, as before revision 2 and in the tests that close it, the bundle is refused whole. It is never written with every user withheld for want of an acceptance that cannot be had yet: such a bundle is valid, and its import would pause every bound user's subscription link.
- `crates/export/tests/export/agreement_text.rs` ties the gate to the text. The gate is open exactly when the user-visible text names the portal (门户). The text's SHA-256 is pinned in the same file, so a revised text needs a new revision.

Revision 2 set `PORTAL_AGREEMENT_SINCE`, raised `AgreementVersion::CURRENT` and recorded the text's digest, all in one commit. A user accepts it (`user agree`) before anything about them goes to the portal; no one is made to.

## 2. The snapshot

### 2.1 Document

One UTF-8 JSON object, at most 1 MiB. Every key is always present; a value that is unknown or absent is `null`, never 0. The portal refuses any other key.

| Key | Value | From |
|---|---|---|
| `format` | `"mooring-portal-snapshot"` | constant |
| `version` | `1` | constant |
| `generated_at` | Unix seconds | the export's time, the Mac's clock |
| `cycle` | `{"start": "YYYY-MM-DD", "next_start": "YYYY-MM-DD"}` | the SIM billing cycle on the UTC calendar (`BillingCycle`): the usage report's cycle, or without a report the cycle `generated_at` is in (`BillingCycle::of_instant`) |
| `counted_through` | Unix seconds or `null` | the usage report's `UsagePeriods::through`, the instant its figures are reported as of; `null` without a report |
| `users` | array, at least one | the users named, in id order |

Each user:

| Key | Value | From |
|---|---|---|
| `user` | the 10-character `UserId` | `User::id`; never the label or the public alias (clause 4 keeps those on the Mac) |
| `status` | `"active"`, `"revoked"` or `{"suspended": {"reason": …, "since": …}}` | `UserStatus`: `RevokePending` and `Revoked` are both `"revoked"`; reasons `operator`, `quota_exceeded` (without the cycle it names), `expired`, `abuse_review` |
| `cycle_served_bytes` | integer or `null` | `UserUsage::cycle_served_bytes` from the report; `null` without a report, or when the report cannot establish it |
| `reality_downlink_counted_at_close` | boolean | `UsageAccuracy::of`: true while the user is served, since REALITY's spliced downlink is counted only when a connection closes |
| `quota` | `{"cycle_served_bytes": >0, "warn_percent": 1–99, "action": "warn"\|"suspend"}` or `null` | `effective_quota` with the automatic quota of `generated_at`: the user's own quota, or the deployment's automatic one, or none |
| `expires_at` | Unix seconds or `null` | `UserPolicy::expires_at` |

The status line (`daemon-core`'s `snapshot::assemble`) uses the same functions, so the portal shows each user what the console shows the operator at the same instant.

### 2.2 Rules

Mooring refuses to write a snapshot that breaks one; the portal refuses it on import.

1. Only the users named, at least one, each known, each once (`mooring_model::named_users`, the rule both files follow), each with an acceptance of the required revision or a later one (§1). Not every user by default: the portal keeps records only for users bound to an account there, and the operator names those.
2. `cycle.start` is before `cycle.next_start`, and not after `generated_at`.
3. `counted_through`, when not `null`, lies within the cycle (both ends included) and not after `generated_at`.
4. Without a report every `cycle_served_bytes` is `null`.
5. No suspension is dated after `generated_at` (the Mac's clock wrote both; a later one means it stepped back).
6. Every instant and date lies between 1970-01-01 and 9999-12-31.

### 2.3 Usage

The command aggregates the usage the daemon collected (`usage/users.json`) at the export's time, exactly as the status line does (`CollectedUsage::aggregate`). The daemon pulls each node's usage about once a minute, and a report needs every serving node's latest sample to be at most three minutes old.

When the collection is behind, there is no report, and the snapshot is still written without usage figures. That is the case when the daemon has not collected a serving node's usage yet, or not within those three minutes (it is stopped, or a node is unreachable). Every figure and `counted_through` is then `null`, the portal shows each user's usage as unknown, and the command prints the reason as a warning.

A fault is different. The file cannot be read, does not decode, or its figures contradict each other or the deployment. Then nothing is written, because null figures at the portal would replace each user's last good figures and hide the fault.

### 2.4 Goldens

`contract/portal-fixtures/snapshot-v1/pilot.json` and `no-usage-report.json` are byte-for-byte copies of the portal's `contract/fixtures/v1/valid/` at its commit `c070413`, with synthetic data only. `crates/daemon-core/src/tests/portal/mod.rs` makes the same snapshots from a deployment of those seven users and compares the bytes.

## 3. The profile bundle

### 3.1 Document

One UTF-8 JSON object, at most 1 MiB, every key always present and no other:

| Key | Value |
|---|---|
| `format` | `"mooring-portal-cfm-profiles"` |
| `version` | `2` |
| `generated_at` | Unix seconds, the export's time |
| `profiles` | array, possibly empty: `{"user": <UserId>, "document": <object>}` per user delivered, in id order |
| `withheld` | array, possibly empty: `{"user": <UserId>, "reason": "suspended" \| "revoked" \| "agreement_not_accepted"}` per user withheld, in id order |

The two arrays name at least one user between them, and no user twice, in one array or across both. The portal does not depend on the entries' order.

Each `document` is the user's CFM file exactly as `user export` writes it in the default format (`ExportFormat::SingBoxJson`, design §9.1). It is a sing-box node list whose only key is `outbounds`, built by the same function from the same checked outbounds. The portal stores each document's text as it stands in the bundle and serves it unchanged, at most 64 KiB of it. A document holds at most 2 nodes × 3 outbounds (`MAX_ACTIVE_NODES`, `MAX_HY2_LISTENERS`), a few KiB, but the export still measures each one as the portal does and refuses one past the bound.

Version 1, which Mooring wrote from PR #24 (main `d478e91`) until version 2, held every user to be served and had no `withheld`. It was never imported anywhere, since the gate was closed, and the portal now refuses it as "version 1".

### 3.2 Who is in it

A bundle holds exactly the users the operator names, each once, and those are the users bound to an account at the portal. Mooring cannot tell who is bound, so the operator names them: `mooring-portal --db <file> bound-users` on the portal's host prints every bound account's user as `--user <id>` arguments, in id order, ready to follow the export command. The portal refuses, whole and changing nothing, a bundle that does not name every bound account's user, so a user left off the list costs a second export, never a link. The command refuses a list that names no one, an id no user has (most likely mistyped) or a user twice (`NamedUsersError`), and writes nothing.

Each user named is on exactly one side. An exhaustive match on `UserStatus`, with no wildcard, decides which: a status added later has to be placed, after the contract says where.

- **Delivered (`profiles`):** an `Active` user with an acceptance of the required revision or a later one (§1). Each passes every check of `user export` (design §9.2): its capabilities, its credentials, and each node's generation, certificate and address.
- **Withheld (`withheld`), and named in the output with the reason:** a suspended user, whatever the reason, as `suspended` (the snapshot carries the reason); a user being revoked or revoked as `revoked`, as in the snapshot; an active user without the acceptance as `agreement_not_accepted`.
- **Refused:** a bundle in which a user to be delivered cannot have a file (a node not applied at the current generation, a certificate no longer current, no credentials). None of the contract's reasons to withhold a user is theirs, and leaving them out would make the portal refuse the bundle, so nothing is written.

A bundle that withholds every user named is still written, with `profiles` empty: the portal stops serving them on import.

On import, a bound user who is withheld is no longer served a profile. What becomes of their subscription link depends on the reason (the operator's decision, 2026-11-06), and the command says it for each user withheld:

- `suspended`, whatever the suspension's reason (quota, expiry, review or the operator's), pauses the link. Once the user is resumed and a bundle delivers them again, the same link serves their document again, and the user chooses Update in CFM. A suspension for quota pauses until the next billing cycle, or until a pack, a paid month or a raised quota covers what the user used: Mooring's nightly apply job lifts it at its next run (design §13.6; built 2026-11-12, deployed 2026-11-13), and the link serves again once a bundle delivers the user, as above. A suspension at expiry that a payment lifts, a new user's before their first payment included (`user add --unpaid`, design §9.6), is lifted by the job's next hourly firing, within about an hour of the payment (the operator's decision of 2026-11-14); the formats of this contract do not change.
- `agreement_not_accepted` is a user who has not accepted revision 2 or a later one. Mooring has sent nothing about them (§1), so they have no link to pause: the portal offers them nothing until they accept and a bundle delivers them.
- `revoked` ends the link for good. A ban for illegal use is a revocation here and, at the portal, a separate step by the operator, which also bars the person from registering again. Mooring's revocation records no reason, and a user who leaves is revoked too, so the portal never takes a revocation for a ban.

A paused link answers 404, as an unknown one does, and while it is paused the user cannot generate a new link at the portal. The portal's contract and import work this way since its commit `120ca8a`; the bundle's format did not change.

A user named but bound to no account is not stored, and the portal reports them; if they were delivered, the file has carried their credentials to its host, and the import says to delete it at once.

As for `user export`, every check runs before the file is looked at, and the file is checked before the keychain is read. Then exactly the delivered users' secrets are read (`ProfileSelection::secret_refs`), and none of a withheld or unnamed user's.

The bundle is exported again whenever its set or a file in it changes: a user is bound or unbound at the portal, added (once every node is applied), suspended, resumed, revoked, or accepts revision 2 after revision 1, and after every change that changes a user's file (`delivery.md`, section 7). A new revision of the agreement changes no one's side: whoever accepted revision 2 stays delivered (§1). The snapshot does not withhold: it refuses a user named without an acceptance of revision 2 or a later one (§2.2), so until such a user accepts, the operator leaves them out of its list.

### 3.3 Goldens

`contract/portal-fixtures/cfm-profiles-v2/pilot.json` and `all-withheld.json` are byte-for-byte copies of the portal's `contract/fixtures/cfm-profiles-v2/valid/` at `520c358`. No export can produce their values: they use a documentation address and a pin of the wrong length. So `crates/export/tests/export/profiles.rs` compares bundles of the fixture deployment with them key by key and type by type, at every level and for both protocols, whatever the entries' order, and the format, the version and each withheld reason by value. Each document is compared with the user's own `user export`. The portal's `invalid/` fixtures for this contract are cases of its own parsing, `version-1.json` among them: none is a document Mooring writes.

## 4. The files

Both commands write as `user export` does (`crates/mooringctl/src/export_file.rs`):

- a new file with mode 0600, never one that exists, removed again if writing fails;
- a warning when its folder is in iCloud Drive, a cloud folder, the Desktop or Documents, or is backed up by Time Machine.

The bundle holds every delivered user's credentials. Carry it to the portal's host as an export file is carried (`delivery.md`, section 0), import it, and delete it on both machines. The snapshot holds no credentials, but it ties user ids to their status and usage, so it is handled the same way.

## 5. The entitlements Mooring pulls

Since 2026-11-11 the portal sells Mooring's service through Stripe (design §9.6). It never connects to Mooring: Mooring's daemon asks it, on a schedule, for the orders to grant. This section is Mooring's statement of that interface, `mooring-portal-entitlements` version 1, complete without the portal's repository. The portal defines it, in its `docs/contract/entitlements-v1.md`, which this section follows at the portal's commit `8b7c170` (branch `feature/payments`). Changing a key, a value or a rule is a new version there, and then here.

### 5.1 Request

```
GET <origin>/api/mooring/entitlements?after=<cursor>
Authorization: Bearer <token>
```

- `<origin>` is the portal's `https://` address (`mooringctl portal connect --origin`).
- `after` is the number of the last entry Mooring acted on, 0 at first.
- The token is the 64 lower-case hexadecimal characters `mooring-portal pull-token` prints once on the portal's host; the portal keeps only its digest. Mooring keeps it in the keychain (`portal/pull-token`) and sends it in the header only, never in the address.
- The portal limits each source to 600 requests an hour; Mooring asks every five minutes, at once while a page says `more`.

| Status | Meaning | What Mooring does |
|---|---|---|
| 200 | the document (§5.2) | applies it, keeps `next` |
| 400 | the request is malformed | stops until the pull's settings change |
| 401 | no token, a wrong one, or none set at the portal | stops until the pull's settings change |
| 404 | the portal sells nothing (no catalogue) | asks again later |
| 409 | the cursor is past the last entry the portal ever wrote: not the journal pulled before | stops until the pull's settings change; never lowers the cursor |
| 429 | too many requests; `Retry-After` in seconds | waits that long, at most a day |
| 5xx | the portal failed | asks again later, the cursor unchanged |

Failures carry a line or two of plain text. Every answer carries `Cache-Control: no-store`.

### 5.2 Document

One UTF-8 JSON object, at most 200 entries (about 100 KB; Mooring reads at most 1 MiB). Every key is always present, `null` where it does not apply; Mooring refuses a document with a key missing, added, repeated or of another type.

| Key | Value |
|---|---|
| `format` | `"mooring-portal-entitlements"` |
| `version` | `1` |
| `generated_at` | Unix seconds |
| `livemode` | `false` for Stripe's test mode, `true` for real payments: the mode of the portal's database, so one value for every entry |
| `after` | the cursor asked with |
| `entries` | the entries numbered above `after`, in order |
| `next` | the last entry's number, or `after` when there is none: the next cursor |
| `more` | whether the journal holds entries after `next` |

Each entry:

| Key | Value |
|---|---|
| `seq` | its number: only grows, never reused; numbers may be missing (an account deleted after Mooring had its entries) |
| `kind` | `"grant"`, `"refund"` or `"dispute"` |
| `order` | the order: 20 characters of Crockford's lower-case base 32; the `client_reference_id` of its Stripe checkout |
| `user` | the Mooring `UserId` the order's account was bound to when it was placed and when it was granted |
| `plan` | the catalogue's id: 1 to 32 of `a-z`, `0-9` and `-`, not at either end |
| `plan_kind` | `"month"`, `"month_auto"` or `"traffic"` |
| `days` | 1 or more: days of service, or the days a pack is meant to last, which Mooring records and does not apply: a pack counts in the billing cycle it is granted in (the operator's decision of 2026-11-12) |
| `traffic_bytes` | 1 or more decimal bytes: the quota of each billing cycle of the service, or the pack's traffic |
| `amount`, `currency` | the plan's price in the currency's hundredths, and three lower-case letters |
| `paid_at` | Unix seconds: when Stripe told of the payment |
| `renewal_of` | for a `month_auto` renewal, the order that began the subscription; otherwise `null` |
| `amount_refunded` | a refund's cumulative amount; otherwise `null` |
| `refunded_in_full` | a refund's flag, Stripe's word on whether that is all of the payment; otherwise `null` |
| `amount_disputed` | a dispute's amount; otherwise `null` |
| `recorded_at` | Unix seconds: when the portal wrote the entry |

Every instant lies between 1970-01-01 and 9999-12-31. Every entry carries its order whole and the portal never changes an order. There is one grant per order; a refund or dispute only follows its order's grant; a refund is added when the cumulative amount grows, or when Stripe first calls it full; a dispute is one per order.

Mooring checks besides: `after` is the cursor it asked with, every number is above `after` and the one before it, `next` is as above, `more` comes only with an entry, each kind has exactly its own amounts, `renewal_of` names another order and only on a `month_auto` plan. Any failure refuses the whole document and keeps the cursor.

### 5.3 What Mooring does with an entry

Design §9.6 has the rules; in short:

- **grant** of a `month` or `month_auto`: a service period from the later of now and the user's paid expiry, for `days` days; while it lasts, the user's quota per billing cycle is `traffic_bytes`. Of a `traffic` plan: `traffic_bytes` added to the user's quota of the billing cycle it is granted in, until that cycle ends; what is left is not carried into the next, and `days` is recorded and not applied (the operator's decision, 2026-11-12; design §9.6). A grant for a user id Mooring does not hold, or a user being revoked or revoked, is held and reported; while the check against Stripe is on (§5.5), so is a live grant Stripe does not confirm.
- **refund**: recorded and reported. The first refund in full of a granted order takes back, from its `recorded_at`, what the order gave that the user had not used yet (the operator's decision, 2026-11-12; design §9.6): a period counts no more from then (all of it when it had not begun), and the periods that followed it move as much earlier; a pack counts only what the user had used of it by then beyond the rest of their quota, once the usage Mooring collected reaches some minutes past that time (traffic it cannot place after the refund counts as used); until it does the pack counts in full, and if the pack's billing cycle ends first nothing of it is taken back. What the user used is not taken back. A REALITY download that was open at the refund is counted only when its connection closes, so what a node counts of the user's REALITY downloads after the refund counts as used at the refund too, until that node's Xray has started again or the billing cycle ends; a pack bought later is not charged for it (design §9.6). A partial refund changes nothing.
- **dispute**: recorded and reported; it changes nothing, and never suspends the user (the operator's decision, 2026-11-11).
- **Once per order**: a grant again is skipped, a refund again (same order, cumulative amount and flag) and a dispute again (same order and amount) too; an entry that contradicts a recorded order stops the pull.
- **Test mode**: a document with `livemode: false` grants nothing unless the operator rehearses (`mooringctl portal rehearsal on`); a rehearsal's grants count only while it lasts.
- The cursor and everything a page did are written in one durable write of `payments/ledger.json`.

### 5.4 Goldens

`contract/portal-fixtures/entitlements-v1/pilot.json` (six entries of the three kinds, in test mode, with more to come) and `empty.json` (the answer after entry 6 when nothing newer exists, in live mode) are byte-for-byte copies of the portal's `contract/fixtures/entitlements-v1/` at `8b7c170`, synthetic data only. The portal sends the same documents without their whitespace. `crates/daemon-core/src/tests/payments/feed.rs` decodes both, every field compared, and `ledger.rs` grants `pilot.json` in a rehearsal.

### 5.5 The check against Stripe

The portal's contract recommends this check (its section 5, rule 7): the list comes from the portal, so whoever broke into the portal could write grants of their own, and the check makes the portal a pointer to payments instead of their only proof. While the operator has it on (`mooringctl portal stripe-check on`; design §9.6), Mooring confirms each live grant that would give a period or a pack at Stripe before it applies it, with a restricted key of Stripe's live mode that may only read Checkout Sessions and Invoices, and holds a grant Stripe does not confirm (`stripe_no_payment`, `stripe_unpaid`, `stripe_differs`, and `stripe_no_first_order` for a renewal whose first order it does not hold). It relies on these rules of the portal's:

- **A first order** (`month`, `traffic`, or a `month_auto` order with `renewal_of` `null`) was paid in a checkout of a Payment Link whose `client_reference_id` is the order's id; `paid_at` is when Stripe told of that checkout's completion, after the checkout was created. Mooring looks among the completed checkouts created from 7 days before `paid_at` to 5 minutes after it.
- **A renewal's order id** is worked out from the id of the invoice that paid it: BLAKE2s-256 of the 31 bytes `mooring-portal renewal order v1`, a zero byte and the invoice's id in UTF-8; the digest's first 100 bits, five to a symbol, most significant first, as Crockford's lower-case base 32 (the portal's `OrderId::for_renewal`). `in_1SynthCycle` gives `sbc7dxq3cceajeb9ncge`, `in_1SynthCycld` gives `15k0jjqr0e1qsbc19nsv` and `in_1SynthFirst` gives `xs1pa60bdhq2325vgh67`. Mooring finds the subscriptions the first order's paid checkouts began (`renewal_of`; two when that order was paid twice) and the invoice among their paid ones; it needs the first order in its ledger or earlier in the page.
- **`amount` and `currency`** are the order's price, which its checkout charged (`amount_total`) or its invoice did (`amount_paid`, with `billing_reason` `subscription_cycle`). An order the operator let through at the portal although its checkout charged another amount or currency (`approve-order`) does not fit: with the check on it is held, and the operator refunds it instead.

The check proves a payment, not whom it was for or what it buys: Stripe knows neither Mooring's users nor the plans, so `user` stays the portal's word, and so do `days` and `traffic_bytes` unless the operator keeps the plans on the Mac (§5.6). Refunds, disputes and a rehearsal's test-mode grants are not checked. The first and the last rule are the portal's contract; the renewal's id is the portal's code, which its contract does not state, so a portal that worked it out otherwise would have every renewal held (`stripe_no_payment`), none granted.

### 5.6 The plans on the Mac

The check against Stripe proves a payment, not what it buys. While the operator keeps the plans on the Mac (`mooringctl portal plans set <file>`; design §9.6), Mooring grants a live payment that would give a period or a pack only at the terms of a plan kept, and holds any other (`plan_unknown`, `plan_differs`); with the check against Stripe on too, only with evidence for the matching sale. Static plans use their Payment Link. The per-order introductory offer uses the checks below. It relies on these rules of the portal's:

- **The plan file** is the portal's catalogue (its `docs/payments.md` §4: format `mooring-portal-payments`, version 1), read as its `crates/core/src/payment/catalogue.rs` reads it. Mooring keeps the operator's own copy of the live file, never one the portal sends, and refuses a file of Stripe's test mode.
- **An order's terms are its plan's**: the portal snapshots `plan`, `plan_kind`, `days`, `traffic_bytes` (the plan's `traffic_gb` in decimal bytes), `amount` and `currency` from its catalogue into each order, and lists them so.
- **Each ordinary plan has its own Payment Link**, whose id (`plink_…`) Stripe records on each checkout made on it (`payment_link`), and the portal grants a payment only when it was made on its order's plan's link.
- **A static-link renewal is at its first order's terms**: the portal enters each renewal with the terms of the order that began its subscription, its plan's included (its `crates/store/src/stripe_events.rs`, `renew`, at `8b7c170`), so the link its subscription was begun on is its own plan's.

- **Per-order introductory subscriptions.** For a root `introductory` offer, the Mac matches the first order against `first_amount` and renewals against `renewal_amount`. The live, completed and paid Checkout must name the order as its client reference and in `metadata.moorlight_order`, have a subscription, accept only cards, and contain one unit of the configured recurring Stripe Price and exactly the configured first-invoice coupon. The currency, interval in days, full price, discounted total and discount must agree. A missing or incomplete line-item list cannot confirm payment.
- **Recurring invoices.** The paid `subscription_cycle` invoice must derive the renewal order ID, name that initial order and subscription in its parent, and contain exactly one non-prorated line for the same subscription and Price. Its amount due, total and amount paid must equal the full catalogue price; a discount or payment marked as settled off Stripe cannot confirm a renewal. An earlier offer remains available for matching existing orders after the catalogue changes. The portal still binds the order to the Checkout it created and checks the card before it emits the grant.

`contract/portal-fixtures/payments/demo.json` is a byte-for-byte copy of the portal's `contract/fixtures/payments/demo.json` at `8b7c170`, synthetic data only, in test mode: `crates/daemon-core/src/tests/payments/plans.rs` refuses it as test mode, and reads it as a live file with its three plans. A plan the portal sells that the Mac does not keep has every grant of it held, never granted, so the operator keeps a new file on the Mac before the portal sells it. Mooring keeps each Payment Link for one plan, so a plan's terms change in the portal's file only with a new link: the Mac refuses a file that lists other terms on a kept plan's link.
