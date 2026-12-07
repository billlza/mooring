// SPDX-License-Identifier: GPL-3.0-or-later

//! The check against Stripe's lookups (design §9.6): the renewal order ids
//! the portal derives, what each lookup asks Stripe, and what Stripe's
//! answers come to. Every object here is synthetic.

use serde_json::{Value, json};

use super::plans::{book_of, listed};
use super::{DAY, NOW, Terms, live, pilot_users};
use crate::payments::{
    CHECKOUT_AFTER, CHECKOUT_BEFORE, Checked, Confirmable, Difference, HeldReason, Lookup,
    MAX_PAGES, MAX_STRIPE_ID_CHARS, Next, NotAStripeId, OrderId, OrderTerms, PAGE_LIMIT,
    PaymentLedger, PortalPlanKind, Refusal, STRIPE_API, STRIPE_VERSION, StripeAnswerError,
    StripeId, Verdict, Verdicts,
};

/// The first order, a month.
const FIRST: &str = "0123456789abcdefghjk";

/// The invoice that paid the renewal, and the renewal's order id, which
/// the portal derives from it (the ledger tests' renewal too).
const INVOICE: &str = "in_1SynthCycle";
const RENEWAL: &str = "sbc7dxq3cceajeb9ncge";

/// The subscription the first order's checkout began.
const SUBSCRIPTION: &str = "sub_1SynthMonthly";

/// The subscription a second checkout of the first order began.
const AGAIN: &str = "sub_1SynthTwice";

/// When the tests' orders were paid (`Terms`).
const PAID_AT: u64 = 1_796_990_000;

/// The portal derives a renewal's order id from the invoice that paid it:
/// the first 100 bits of BLAKE2s-256 of its domain and the invoice's id,
/// in Crockford's lower-case base 32. These are the portal's own vectors.
#[test]
fn a_renewal_s_order_id_is_the_portal_s() {
    for (invoice, id) in [
        (INVOICE, RENEWAL),
        ("in_1SynthCycld", "15k0jjqr0e1qsbc19nsv"),
        ("in_1SynthFirst", "xs1pa60bdhq2325vgh67"),
    ] {
        let derived = OrderId::for_renewal(invoice);
        assert_eq!(derived.as_str(), id, "{invoice}");
        assert_eq!(OrderId::parse(id).unwrap(), derived);
    }
}

/// A Stripe id is 1 to 255 letters, digits and underscores, so it is safe
/// in a query; anything else is refused without being echoed.
#[test]
fn a_stripe_id_is_letters_digits_and_underscores() {
    let longest = "a".repeat(MAX_STRIPE_ID_CHARS);
    for good in [
        "cs_live_a1B2",
        "in_1SynthCycle",
        "sub_1",
        "x",
        longest.as_str(),
    ] {
        assert_eq!(StripeId::parse(good).unwrap().as_str(), good);
        assert_eq!(
            serde_json::from_value::<StripeId>(json!(good)).unwrap(),
            StripeId::parse(good).unwrap()
        );
    }
    let too_long = "a".repeat(MAX_STRIPE_ID_CHARS + 1);
    for bad in [
        "",
        "cs-1",
        "cs 1",
        "cs_1&limit=1",
        "in_é",
        "cs/1",
        too_long.as_str(),
    ] {
        assert_eq!(StripeId::parse(bad), Err(NotAStripeId), "{bad:?}");
        assert!(serde_json::from_value::<StripeId>(json!(bad)).is_err());
    }
    assert!(!NotAStripeId.to_string().contains("limit"));
}

/// The terms of `entry`, a grant, as a live page holds them.
fn terms(entry: Value) -> OrderTerms {
    live(0, vec![entry]).entries()[0].terms.clone()
}

/// A renewing month: the first order when `renewal_of` is `None`.
const fn month_auto(order: &'static str, renewal_of: Option<&'static str>) -> Terms {
    Terms {
        kind: "month_auto",
        renewal_of,
        ..Terms::month(order, "pilotusera")
    }
}

/// The check of the first order `terms` (a month, a pack or a renewing
/// month's first).
fn first_order(order: &'static str, terms_of: &Terms) -> Confirmable {
    Confirmable {
        order: OrderId::parse(order).unwrap(),
        terms: terms(terms_of.grant(1)),
        first: None,
        offers: Vec::new(),
        payment_links: Vec::new(),
    }
}

/// The check of the renewal paid by [`INVOICE`] a month after its first
/// order, which the ledger holds.
fn renewal() -> Confirmable {
    let mut renewed = month_auto(RENEWAL, Some(FIRST)).grant(1);
    renewed["paid_at"] = json!(PAID_AT + 30 * DAY);
    renewed["recorded_at"] = json!(PAID_AT + 30 * DAY + 100);
    Confirmable {
        order: OrderId::parse(RENEWAL).unwrap(),
        terms: terms(renewed),
        first: Some(terms(month_auto(FIRST, None).grant(1))),
        offers: Vec::new(),
        payment_links: Vec::new(),
    }
}

/// A checkout as Stripe lists it: complete, paid, live, a payment of
/// £8.00 that names `reference`, with fields the check never reads, the
/// payer's among them.
fn checkout(id: &str, reference: Option<&str>) -> Value {
    json!({
        "id": id,
        "object": "checkout.session",
        "amount_subtotal": 800,
        "amount_total": 800,
        "client_reference_id": reference,
        "created": PAID_AT - 60,
        "currency": "gbp",
        "customer_details": {"email": "payer@example.org", "name": "A Payer", "address": null},
        "livemode": true,
        "mode": "payment",
        "payment_status": "paid",
        "status": "complete",
        "subscription": null,
        "payment_link": null,
    })
}

/// The first order's checkout, which began [`SUBSCRIPTION`].
fn subscription_checkout(id: &str) -> Value {
    let mut began = checkout(id, Some(FIRST));
    began["mode"] = json!("subscription");
    began["subscription"] = json!(SUBSCRIPTION);
    began
}

/// An invoice as Stripe lists it: a paid live renewal of £8.00.
fn invoice(id: &str) -> Value {
    json!({
        "id": id,
        "object": "invoice",
        "amount_due": 800,
        "amount_paid": 800,
        "billing_reason": "subscription_cycle",
        "currency": "gbp",
        "customer_email": "payer@example.org",
        "livemode": true,
        "status": "paid",
    })
}

/// A page of a list.
fn list(data: Vec<Value>, has_more: bool) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "object": "list",
        "url": "/v1/checkout/sessions",
        "has_more": has_more,
        "data": data,
    }))
    .unwrap()
}

/// The lookup `next` asks again with.
fn ask(next: Next) -> Lookup {
    match next {
        Next::Ask(lookup) => lookup,
        Next::Done(verdict) => panic!("done too early: {verdict:?}"),
    }
}

/// The verdict `next` is done with.
fn done(next: Next) -> Verdict {
    match next {
        Next::Done(verdict) => verdict,
        Next::Ask(lookup) => panic!("asks again: {}", lookup.url()),
    }
}

/// The checkouts' address, after `after`.
fn checkouts_url(paid_at: u64, after: Option<&str>) -> String {
    format!(
        "{STRIPE_API}/v1/checkout/sessions?status=complete&created%5Bgte%5D={}&created%5Blte%5D={}&limit={PAGE_LIMIT}{}",
        paid_at - CHECKOUT_BEFORE,
        paid_at + CHECKOUT_AFTER,
        after.map_or_else(String::new, |after| format!("&starting_after={after}"))
    )
}

/// The invoices' address for `subscription`, after `after`.
fn invoices_url(subscription: &str, after: Option<&str>) -> String {
    format!(
        "{STRIPE_API}/v1/invoices?subscription={subscription}&status=paid&limit={PAGE_LIMIT}{}",
        after.map_or_else(String::new, |after| format!("&starting_after={after}"))
    )
}

/// The API's address and release, and the window around a payment.
#[test]
fn the_lookups_ask_stripe_s_api_at_one_release() {
    assert_eq!(STRIPE_API, "https://api.stripe.com");
    assert_eq!(STRIPE_VERSION, "2026-10-28.endive");
    assert_eq!(PAGE_LIMIT, 20);
    assert_eq!(MAX_PAGES, 100);
    assert_eq!(CHECKOUT_BEFORE, 7 * DAY);
    assert_eq!(CHECKOUT_AFTER, 300);
}

/// A first order is looked for among the completed checkouts created from a
/// week before its payment to five minutes after, and is confirmed by a
/// paid live checkout that names it, of the plan's mode, currency and
/// amount, whatever else the page lists.
#[test]
fn a_first_order_is_confirmed_by_its_checkout() {
    for terms_of in [
        Terms::month(FIRST, "pilotusera"),
        Terms::pack(FIRST, "pilotusera"),
        month_auto(FIRST, None),
    ] {
        let lookup = ask(Lookup::start(first_order(FIRST, &terms_of)));
        assert_eq!(lookup.target().order.as_str(), FIRST);
        assert_eq!(lookup.url(), checkouts_url(PAID_AT, None));
        let mut paying = checkout("cs_live_2", Some(FIRST));
        if terms_of.kind == "month_auto" {
            paying["mode"] = json!("subscription");
            paying["subscription"] = json!(SUBSCRIPTION);
        }
        let page = list(
            vec![
                checkout("cs_live_1", None),
                checkout("cs_live_3", Some("zzzzzzzzzzzzzzzzzzzz")),
                paying,
            ],
            true,
        );
        assert_eq!(
            done(lookup.read(&page).unwrap()),
            Verdict::Confirmed,
            "{}",
            terms_of.kind
        );
    }
}

/// A checkout that names the order and does not pay it is refused for
/// how: not paid, of test mode, of another mode than the plan's, or in
/// another currency or amount. A value of Stripe's in a refusal is
/// escaped and cut to 40 characters.
#[test]
fn a_checkout_that_names_the_order_and_does_not_pay_it_is_refused_for_how() {
    let month = first_order(FIRST, &Terms::month(FIRST, "pilotusera"));
    let renewing = first_order(FIRST, &month_auto(FIRST, None));
    let cases: [(&Confirmable, &str, Value, Refusal); 9] = [
        (&month, "payment_status", json!("unpaid"), Refusal::Unpaid),
        (
            &month,
            "payment_status",
            json!("no_payment_required"),
            Refusal::Unpaid,
        ),
        (
            &month,
            "livemode",
            json!(false),
            Refusal::Differs(Difference::TestMode),
        ),
        (
            &month,
            "mode",
            json!("subscription"),
            Refusal::Differs(Difference::Mode {
                found: "subscription".to_owned(),
                wanted: "payment",
            }),
        ),
        (
            &renewing,
            "mode",
            json!("payment"),
            Refusal::Differs(Difference::Mode {
                found: "payment".to_owned(),
                wanted: "subscription",
            }),
        ),
        (
            &month,
            "currency",
            json!("eur"),
            Refusal::Differs(Difference::Currency {
                found: "eur".to_owned(),
            }),
        ),
        (
            &month,
            "currency",
            Value::Null,
            Refusal::Differs(Difference::Currency {
                found: "none".to_owned(),
            }),
        ),
        (
            &month,
            "amount_total",
            json!(700),
            Refusal::Differs(Difference::Amount { found: Some(700) }),
        ),
        (
            &month,
            "amount_total",
            Value::Null,
            Refusal::Differs(Difference::Amount { found: None }),
        ),
    ];
    for (target, key, value, refusal) in cases {
        let mut differing = checkout("cs_live_1", Some(FIRST));
        if target.terms.plan_kind == PortalPlanKind::MonthAuto {
            differing["mode"] = json!("subscription");
            differing["subscription"] = json!(SUBSCRIPTION);
        }
        differing[key] = value.clone();
        let lookup = ask(Lookup::start(target.clone()));
        assert_eq!(
            done(lookup.read(&list(vec![differing], false)).unwrap()),
            Verdict::Refused(refusal),
            "{key} {value}"
        );
    }
    let mut forged = checkout("cs_live_1", Some(FIRST));
    forged["mode"] = json!(format!("x\n{}", "y".repeat(100)));
    let Verdict::Refused(Refusal::Differs(Difference::Mode { found, .. })) = done(
        ask(Lookup::start(month))
            .read(&list(vec![forged], false))
            .unwrap(),
    ) else {
        panic!("not a mode that differs");
    };
    assert!(found.starts_with("x\\u{a}yyy"), "{found}");
    assert_eq!(found.chars().count(), 40);
}

/// The closest refusal over every checkout that names the order is kept,
/// page after page: one that differs over one not paid, over none; the
/// earlier on a tie. A paying checkout on a later page confirms.
#[test]
fn the_closest_refusal_is_kept_page_after_page() {
    let target = first_order(FIRST, &Terms::month(FIRST, "pilotusera"));
    let mut unpaid = checkout("cs_live_1", Some(FIRST));
    unpaid["payment_status"] = json!("unpaid");
    let mut cheaper = checkout("cs_live_3", Some(FIRST));
    cheaper["amount_total"] = json!(1);
    let mut dearer = checkout("cs_live_4", Some(FIRST));
    dearer["amount_total"] = json!(2);
    let first_page = list(vec![unpaid.clone(), checkout("cs_live_2", None)], true);
    let lookup = ask(Lookup::start(target.clone()));
    let second = ask(lookup.read(&first_page).unwrap());
    assert_eq!(second.url(), checkouts_url(PAID_AT, Some("cs_live_2")));
    // Unpaid, then two that differ: the first that differs.
    let third = ask(second.clone().read(&list(vec![cheaper], true)).unwrap());
    assert_eq!(third.url(), checkouts_url(PAID_AT, Some("cs_live_3")));
    assert_eq!(
        done(
            third
                .read(&list(vec![dearer, unpaid.clone()], false))
                .unwrap()
        ),
        Verdict::Refused(Refusal::Differs(Difference::Amount { found: Some(1) }))
    );
    // Unpaid on the first page, nothing on the last: unpaid.
    assert_eq!(
        done(second.clone().read(&list(Vec::new(), false)).unwrap()),
        Verdict::Refused(Refusal::Unpaid)
    );
    // Unpaid on the first page, paid on the second: confirmed.
    assert_eq!(
        done(
            second
                .read(&list(vec![checkout("cs_live_5", Some(FIRST))], false))
                .unwrap()
        ),
        Verdict::Confirmed
    );
}

/// No checkout that names the order: no payment, whose hold is
/// `stripe_no_payment`.
#[test]
fn no_checkout_that_names_the_order_is_no_payment() {
    let target = first_order(FIRST, &Terms::pack(FIRST, "pilotusera"));
    let page = list(
        vec![
            checkout("cs_live_1", None),
            checkout("cs_live_2", Some("zzzzzzzzzzzzzzzzzzzz")),
        ],
        false,
    );
    let verdict = done(ask(Lookup::start(target)).read(&page).unwrap());
    assert_eq!(verdict, Verdict::Refused(Refusal::NoCheckout));
}

/// A lookup reads at most 100 pages, and is then over with what it found.
#[test]
fn a_lookup_reads_at_most_its_pages() {
    let target = first_order(FIRST, &Terms::month(FIRST, "pilotusera"));
    let mut unpaid = checkout("cs_live_0", Some(FIRST));
    unpaid["payment_status"] = json!("unpaid");
    let mut next = Lookup::start(target);
    let mut asked = 0;
    while let Next::Ask(lookup) = next {
        asked += 1;
        assert!(asked <= MAX_PAGES, "asked for page {asked}");
        let data = if asked == 1 {
            vec![unpaid.clone()]
        } else {
            vec![checkout(&format!("cs_live_{asked}"), None)]
        };
        next = lookup.read(&list(data, true)).unwrap();
    }
    assert_eq!(asked, MAX_PAGES);
    assert_eq!(next, Next::Done(Verdict::Refused(Refusal::Unpaid)));
}

/// An answer that is not a list of what was asked is refused: not JSON, a
/// key read missing or of another type, an id that is not Stripe's, an
/// object of another kind, or more said to follow an empty page.
#[test]
fn an_answer_that_is_not_a_list_of_what_was_asked_is_refused() {
    let lookup = ask(Lookup::start(first_order(
        FIRST,
        &Terms::month(FIRST, "pilotusera"),
    )));
    let read = |body: &[u8]| lookup.clone().read(body);
    assert!(matches!(
        read(b"<html>"),
        Err(StripeAnswerError::Decode {
            what: "checkout.session",
            ..
        })
    ));
    for key in [
        "id",
        "object",
        "client_reference_id",
        "payment_status",
        "mode",
        "amount_total",
        "currency",
        "livemode",
        "subscription",
        "payment_link",
    ] {
        let mut missing = checkout("cs_live_1", Some(FIRST));
        missing.as_object_mut().unwrap().remove(key);
        assert!(
            matches!(
                read(&list(vec![missing], false)),
                Err(StripeAnswerError::Decode { .. })
            ),
            "{key}"
        );
    }
    let mut negative = checkout("cs_live_1", Some(FIRST));
    negative["amount_total"] = json!(-800);
    assert!(matches!(
        read(&list(vec![negative], false)),
        Err(StripeAnswerError::Decode { .. })
    ));
    let mut forged_id = checkout("cs_live_1", Some(FIRST));
    forged_id["id"] = json!("cs_1&created[gte]=0");
    assert!(matches!(
        read(&list(vec![forged_id], true)),
        Err(StripeAnswerError::Decode { .. })
    ));
    let mut other_kind = checkout("cs_live_1", Some(FIRST));
    other_kind["object"] = json!("invoice");
    assert!(matches!(
        read(&list(vec![other_kind], false)),
        Err(StripeAnswerError::Object {
            what: "checkout.session"
        })
    ));
    let mut not_a_list: Value = serde_json::from_slice(&list(Vec::new(), false)).unwrap();
    not_a_list["object"] = json!("search_result");
    assert!(matches!(
        read(&serde_json::to_vec(&not_a_list).unwrap()),
        Err(StripeAnswerError::Object { .. })
    ));
    assert!(matches!(
        read(&list(Vec::new(), true)),
        Err(StripeAnswerError::EmptyPage {
            what: "checkout.session"
        })
    ));
}

/// A renewal's answers are held to the same: its first order's checkouts,
/// and its subscription's invoices, every key read required though it may
/// be null.
#[test]
fn a_renewal_s_answers_that_are_not_lists_of_what_was_asked_are_refused() {
    let read = |lookup: &Lookup, body: &[u8]| lookup.clone().read(body);
    let subscriptions = ask(Lookup::start(renewal()));
    assert!(matches!(
        read(&subscriptions, b"<html>"),
        Err(StripeAnswerError::Decode {
            what: "checkout.session",
            ..
        })
    ));
    assert!(matches!(
        read(&subscriptions, &list(Vec::new(), true)),
        Err(StripeAnswerError::EmptyPage {
            what: "checkout.session"
        })
    ));
    let invoices = ask(read(
        &subscriptions,
        &list(vec![subscription_checkout("cs_live_1")], false),
    )
    .unwrap());
    assert_eq!(invoices.url(), invoices_url(SUBSCRIPTION, None));
    assert!(matches!(
        read(&invoices, b"<html>"),
        Err(StripeAnswerError::Decode {
            what: "invoice",
            ..
        })
    ));
    for key in [
        "id",
        "object",
        "status",
        "amount_paid",
        "currency",
        "billing_reason",
        "livemode",
    ] {
        let mut missing = invoice(INVOICE);
        missing.as_object_mut().unwrap().remove(key);
        assert!(
            matches!(
                read(&invoices, &list(vec![missing], false)),
                Err(StripeAnswerError::Decode {
                    what: "invoice",
                    ..
                })
            ),
            "{key}"
        );
    }
    let mut negative = invoice(INVOICE);
    negative["amount_paid"] = json!(-800);
    let mut forged_id = invoice(INVOICE);
    forged_id["id"] = json!("in_1&status=draft");
    for bad in [negative, forged_id] {
        assert!(matches!(
            read(&invoices, &list(vec![bad], true)),
            Err(StripeAnswerError::Decode {
                what: "invoice",
                ..
            })
        ));
    }
    let mut other_kind = invoice(INVOICE);
    other_kind["object"] = json!("checkout.session");
    assert!(matches!(
        read(&invoices, &list(vec![other_kind], false)),
        Err(StripeAnswerError::Object { what: "invoice" })
    ));
    assert!(matches!(
        read(&invoices, &list(Vec::new(), true)),
        Err(StripeAnswerError::EmptyPage { what: "invoice" })
    ));
}

/// A renewal is looked for through its first order: every paid checkout
/// of it that began a subscription, in the week before its payment, all
/// pages of them; then the subscription's paid invoices, page by page, for
/// the invoice whose derived id is the renewal's.
#[test]
fn a_renewal_is_confirmed_by_its_subscription_s_invoice() {
    let lookup = ask(Lookup::start(renewal()));
    assert_eq!(lookup.target().order.as_str(), RENEWAL);
    // The first order's window, a month before the renewal was paid.
    assert_eq!(lookup.url(), checkouts_url(PAID_AT, None));
    let more = ask(lookup
        .read(&list(
            vec![
                checkout("cs_live_1", None),
                subscription_checkout("cs_live_2"),
            ],
            true,
        ))
        .unwrap());
    assert_eq!(more.url(), checkouts_url(PAID_AT, Some("cs_live_2")));
    let invoices = ask(more
        .read(&list(vec![checkout("cs_live_3", None)], false))
        .unwrap());
    assert_eq!(invoices.url(), invoices_url(SUBSCRIPTION, None));
    let later = ask(invoices
        .read(&list(vec![invoice("in_1SynthCycld")], true))
        .unwrap());
    assert_eq!(
        later.url(),
        invoices_url(SUBSCRIPTION, Some("in_1SynthCycld"))
    );
    assert_eq!(
        done(
            later
                .read(&list(
                    vec![invoice("in_1SynthFirst"), invoice(INVOICE)],
                    true
                ))
                .unwrap()
        ),
        Verdict::Confirmed
    );
}

/// A first order paid twice began two subscriptions, and the portal kept
/// one of them: the renewal's invoice is looked for in each, in the order
/// their checkouts were listed, and is no payment only when neither holds
/// it.
#[test]
fn a_renewal_of_an_order_paid_twice_is_looked_for_in_both_subscriptions() {
    let mut twice = subscription_checkout("cs_live_2");
    twice["subscription"] = json!(AGAIN);
    let checkouts = list(vec![twice, subscription_checkout("cs_live_1")], false);
    let again = ask(ask(Lookup::start(renewal())).read(&checkouts).unwrap());
    assert_eq!(again.url(), invoices_url(AGAIN, None));
    let later = ask(again
        .read(&list(vec![invoice("in_1SynthFirst")], true))
        .unwrap());
    assert_eq!(later.url(), invoices_url(AGAIN, Some("in_1SynthFirst")));
    let kept = ask(later.read(&list(Vec::new(), false)).unwrap());
    assert_eq!(kept.url(), invoices_url(SUBSCRIPTION, None));
    assert_eq!(
        done(kept.read(&list(vec![invoice(INVOICE)], false)).unwrap()),
        Verdict::Confirmed
    );
    let again = ask(ask(Lookup::start(renewal())).read(&checkouts).unwrap());
    let kept = ask(again
        .read(&list(vec![invoice("in_1SynthFirst")], false))
        .unwrap());
    assert_eq!(
        done(kept.read(&list(Vec::new(), false)).unwrap()),
        Verdict::Refused(Refusal::NoInvoice)
    );
}

/// A renewal's lookup reads at most 100 pages in all, checkouts and
/// invoices together, and is then over with what it found: no
/// subscription, or no invoice in those it found.
#[test]
fn a_renewal_s_lookup_reads_at_most_its_pages_in_all() {
    for (first_page, refusal) in [
        (
            vec![checkout("cs_live_0", Some(FIRST))],
            Refusal::NoSubscription,
        ),
        (vec![subscription_checkout("cs_live_0")], Refusal::NoInvoice),
    ] {
        let mut next = Lookup::start(renewal());
        let mut asked = 0;
        while let Next::Ask(lookup) = next {
            asked += 1;
            assert!(asked <= MAX_PAGES, "asked for page {asked}");
            let data = if asked == 1 {
                first_page.clone()
            } else {
                vec![checkout(&format!("cs_live_{asked}"), None)]
            };
            next = lookup.read(&list(data, true)).unwrap();
        }
        assert_eq!(asked, MAX_PAGES);
        assert_eq!(next, Next::Done(Verdict::Refused(refusal)));
    }
    // Checkouts of one page, then invoices to the end.
    let mut next = ask(Lookup::start(renewal()))
        .read(&list(vec![subscription_checkout("cs_live_1")], false))
        .unwrap();
    let mut asked = 1;
    while let Next::Ask(lookup) = next {
        asked += 1;
        assert!(asked <= MAX_PAGES, "asked for page {asked}");
        assert!(lookup.url().starts_with(&invoices_url(SUBSCRIPTION, None)));
        next = lookup
            .read(&list(vec![invoice(&format!("in_1Synth{asked:04}"))], true))
            .unwrap();
    }
    assert_eq!(asked, MAX_PAGES);
    assert_eq!(next, Next::Done(Verdict::Refused(Refusal::NoInvoice)));
}

/// A renewal whose first order Mooring does not hold is refused without
/// asking Stripe.
#[test]
fn a_renewal_without_its_first_order_is_not_asked_about() {
    let unknown_first = Confirmable {
        first: None,
        ..renewal()
    };
    assert_eq!(
        Lookup::start(unknown_first),
        Next::Done(Verdict::Refused(Refusal::NoFirstOrder))
    );
}

/// The renewal's invoice that does not pay it is refused for how: not
/// paid, of test mode, not a renewal of the subscription, or in another
/// currency or amount.
#[test]
fn a_renewal_s_invoice_that_does_not_pay_it_is_refused_for_how() {
    let cases: [(&str, Value, Refusal); 6] = [
        ("status", json!("open"), Refusal::Unpaid),
        (
            "livemode",
            json!(false),
            Refusal::Differs(Difference::TestMode),
        ),
        (
            "billing_reason",
            json!("subscription_create"),
            Refusal::Differs(Difference::Reason {
                found: "subscription_create".to_owned(),
            }),
        ),
        (
            "billing_reason",
            Value::Null,
            Refusal::Differs(Difference::Reason {
                found: "none".to_owned(),
            }),
        ),
        (
            "currency",
            json!("usd"),
            Refusal::Differs(Difference::Currency {
                found: "usd".to_owned(),
            }),
        ),
        (
            "amount_paid",
            json!(799),
            Refusal::Differs(Difference::Amount { found: Some(799) }),
        ),
    ];
    for (key, value, refusal) in cases {
        let invoices = ask(ask(Lookup::start(renewal()))
            .read(&list(vec![subscription_checkout("cs_live_1")], false))
            .unwrap());
        let mut differing = invoice(INVOICE);
        differing[key] = value.clone();
        assert_eq!(
            done(invoices.read(&list(vec![differing], false)).unwrap()),
            Verdict::Refused(refusal),
            "{key} {value}"
        );
    }
}

/// No paid live checkout of the first order that began a subscription, or
/// no invoice of it that is the renewal's: no payment.
#[test]
fn a_renewal_without_its_subscription_or_invoice_is_no_payment() {
    let mut unpaid = subscription_checkout("cs_live_1");
    unpaid["payment_status"] = json!("unpaid");
    let mut test_mode = subscription_checkout("cs_live_2");
    test_mode["livemode"] = json!(false);
    let mut one_off = subscription_checkout("cs_live_3");
    one_off["mode"] = json!("payment");
    let mut no_subscription = subscription_checkout("cs_live_4");
    no_subscription["subscription"] = Value::Null;
    let other_order = {
        let mut other = subscription_checkout("cs_live_5");
        other["client_reference_id"] = json!("zzzzzzzzzzzzzzzzzzzz");
        other
    };
    let lookup = ask(Lookup::start(renewal()));
    let second = ask(lookup
        .read(&list(vec![unpaid, test_mode, one_off], true))
        .unwrap());
    assert_eq!(second.url(), checkouts_url(PAID_AT, Some("cs_live_3")));
    assert_eq!(
        done(
            second
                .read(&list(vec![no_subscription, other_order], false))
                .unwrap()
        ),
        Verdict::Refused(Refusal::NoSubscription)
    );
    let invoices = ask(ask(Lookup::start(renewal()))
        .read(&list(vec![subscription_checkout("cs_live_1")], false))
        .unwrap());
    assert_eq!(
        done(
            invoices
                .read(&list(vec![invoice("in_1SynthFirst")], false))
                .unwrap()
        ),
        Verdict::Refused(Refusal::NoInvoice)
    );
}

/// Each refusal holds its grant for one of three reasons, and says why
/// without a value of Stripe's beyond what it carries.
#[test]
fn each_refusal_holds_for_its_reason() {
    let differs = Refusal::Differs(Difference::Amount { found: Some(700) });
    for (refusal, reason, text) in [
        (
            Refusal::NoCheckout,
            HeldReason::StripeNoPayment,
            "no completed checkout at Stripe names the order",
        ),
        (
            Refusal::NoFirstOrder,
            HeldReason::StripeNoFirstOrder,
            "Mooring holds no record of the order whose subscription it renews",
        ),
        (
            Refusal::NoSubscription,
            HeldReason::StripeNoPayment,
            "no paid checkout of its first order began a subscription at Stripe",
        ),
        (
            Refusal::NoInvoice,
            HeldReason::StripeNoPayment,
            "no paid invoice of its subscription at Stripe is the renewal's",
        ),
        (
            Refusal::Unpaid,
            HeldReason::StripeUnpaid,
            "its payment at Stripe is not paid",
        ),
        (
            differs,
            HeldReason::StripeDiffers,
            "what Stripe says was paid differs from the order: 700 was paid",
        ),
    ] {
        assert_eq!(refusal.held_reason(), reason, "{refusal:?}");
        assert_eq!(refusal.to_string(), text);
    }
    for (difference, text) in [
        (Difference::TestMode, "it was paid in Stripe's test mode"),
        (
            Difference::Mode {
                found: "setup".to_owned(),
                wanted: "payment",
            },
            "its checkout is of mode setup, and the plan's is payment",
        ),
        (
            Difference::Currency {
                found: "none".to_owned(),
            },
            "it was paid in none",
        ),
        (Difference::Amount { found: None }, "no amount was paid"),
        (
            Difference::Reason {
                found: "manual".to_owned(),
            },
            "its invoice's billing reason is manual, not subscription_cycle",
        ),
    ] {
        assert_eq!(difference.to_string(), text);
    }
    assert_eq!(HeldReason::StripeNoPayment.as_str(), "stripe_no_payment");
    assert_eq!(
        HeldReason::StripeNoFirstOrder.as_str(),
        "stripe_no_first_order"
    );
    assert_eq!(HeldReason::StripeUnpaid.as_str(), "stripe_unpaid");
    assert_eq!(HeldReason::StripeDiffers.as_str(), "stripe_differs");
}

/// The Payment Link `plink_<text>`.
fn plink(text: &str) -> StripeId {
    StripeId::parse(&format!("plink_{text}")).unwrap()
}

/// `checkout` on the Payment Link `link`, or on none.
fn on_link(mut checkout: Value, link: Option<&str>) -> Value {
    checkout["payment_link"] = json!(link);
    checkout
}

/// While the Mac knows the order's plan, its checkout must have been on
/// one of the plan's Payment Links: on another or on none it is refused
/// for that, after every other difference, and a checkout on the plan's
/// later on the page still confirms it. With no plan known, any link or
/// none confirms it.
#[test]
fn a_checkout_on_none_of_its_plan_s_payment_links_is_refused() {
    let month = Confirmable {
        payment_links: vec![plink("1Month"), plink("2Month")],
        ..first_order(FIRST, &Terms::month(FIRST, "pilotusera"))
    };
    let differs = |found: &str| {
        Verdict::Refused(Refusal::Differs(Difference::PaymentLink {
            found: found.to_owned(),
        }))
    };
    let longest = format!("plink_{}", "a".repeat(249));
    for (link, verdict) in [
        (Some("plink_1Month"), Verdict::Confirmed),
        (Some("plink_2Month"), Verdict::Confirmed),
        (Some("plink_1Auto"), differs("plink_1Auto")),
        (None, differs("none")),
        (Some(longest.as_str()), differs(&longest[..40])),
    ] {
        let paying = on_link(checkout("cs_live_1", Some(FIRST)), link);
        let lookup = ask(Lookup::start(month.clone()));
        assert_eq!(
            done(lookup.read(&list(vec![paying], false)).unwrap()),
            verdict,
            "{link:?}"
        );
    }
    assert_eq!(
        Refusal::Differs(Difference::PaymentLink {
            found: "plink_1Auto".to_owned()
        })
        .to_string(),
        "what Stripe says was paid differs from the order: its checkout was on Payment Link plink_1Auto, not one of its plan's"
    );
    // Another amount is the refusal, before the link.
    let mut dearer = on_link(checkout("cs_live_1", Some(FIRST)), Some("plink_1Auto"));
    dearer["amount_total"] = json!(900);
    assert_eq!(
        done(
            ask(Lookup::start(month.clone()))
                .read(&list(vec![dearer], false))
                .unwrap()
        ),
        Verdict::Refused(Refusal::Differs(Difference::Amount { found: Some(900) }))
    );
    // A checkout on another link, then one on the plan's.
    let page = list(
        vec![
            on_link(checkout("cs_live_1", Some(FIRST)), Some("plink_1Auto")),
            on_link(checkout("cs_live_2", Some(FIRST)), Some("plink_2Month")),
        ],
        false,
    );
    assert_eq!(
        done(ask(Lookup::start(month.clone())).read(&page).unwrap()),
        Verdict::Confirmed
    );
    // A link that is not a Stripe id is an answer that is not read.
    let odd = on_link(checkout("cs_live_1", Some(FIRST)), Some("plink-1Month"));
    assert!(matches!(
        ask(Lookup::start(month)).read(&list(vec![odd], false)),
        Err(StripeAnswerError::Decode { .. })
    ));
    for link in [Some("plink_1Auto"), None] {
        let paying = on_link(checkout("cs_live_1", Some(FIRST)), link);
        let unplanned = first_order(FIRST, &Terms::month(FIRST, "pilotusera"));
        assert_eq!(
            done(
                ask(Lookup::start(unplanned))
                    .read(&list(vec![paying], false))
                    .unwrap()
            ),
            Verdict::Confirmed,
            "{link:?}"
        );
    }
}

/// While the Mac knows the renewal's plan, the renewal is looked for only
/// in the subscriptions its first order's paid checkouts began on the
/// plan's Payment Links. When none began one there and one began one elsewhere,
/// the renewal is refused for the first such link, whichever page listed
/// it; a checkout elsewhere that began none is no such link. With no plan
/// known, a subscription begun on any link is looked in.
#[test]
fn a_renewal_is_looked_for_in_subscriptions_begun_on_its_plan_s_links() {
    let planned = Confirmable {
        payment_links: vec![plink("1Auto")],
        ..renewal()
    };
    let begun = |id: &str, link: Option<&str>, subscription: &str| {
        let mut began = on_link(subscription_checkout(id), link);
        began["subscription"] = json!(subscription);
        began
    };
    let differs = |found: &str| {
        Verdict::Refused(Refusal::Differs(Difference::PaymentLink {
            found: found.to_owned(),
        }))
    };
    for (link, verdict) in [
        (Some("plink_1Month"), differs("plink_1Month")),
        (None, differs("none")),
    ] {
        let elsewhere = list(vec![begun("cs_live_1", link, SUBSCRIPTION)], false);
        assert_eq!(
            done(
                ask(Lookup::start(planned.clone()))
                    .read(&elsewhere)
                    .unwrap()
            ),
            verdict,
            "{link:?}"
        );
    }
    // The first link elsewhere is kept from page to page.
    let more = ask(ask(Lookup::start(planned.clone()))
        .read(&list(
            vec![begun("cs_live_1", Some("plink_1Month"), SUBSCRIPTION)],
            true,
        ))
        .unwrap());
    assert_eq!(
        done(
            more.read(&list(
                vec![begun("cs_live_0", Some("plink_2Month"), AGAIN)],
                false
            ))
            .unwrap()
        ),
        differs("plink_1Month")
    );
    // An unpaid checkout elsewhere began nothing.
    let mut unpaid = begun("cs_live_1", Some("plink_1Month"), SUBSCRIPTION);
    unpaid["payment_status"] = json!("unpaid");
    assert_eq!(
        done(
            ask(Lookup::start(planned.clone()))
                .read(&list(vec![unpaid], false))
                .unwrap()
        ),
        Verdict::Refused(Refusal::NoSubscription)
    );
    // Elsewhere, then on the plan's link: only the plan's subscription's
    // invoices are read.
    let both = list(
        vec![
            begun("cs_live_2", Some("plink_1Month"), AGAIN),
            begun("cs_live_1", Some("plink_1Auto"), SUBSCRIPTION),
        ],
        false,
    );
    let invoices = ask(ask(Lookup::start(planned.clone())).read(&both).unwrap());
    assert_eq!(invoices.url(), invoices_url(SUBSCRIPTION, None));
    assert_eq!(
        done(invoices.read(&list(Vec::new(), false)).unwrap()),
        Verdict::Refused(Refusal::NoInvoice)
    );
    let found = ask(ask(Lookup::start(planned)).read(&both).unwrap());
    assert_eq!(
        done(found.read(&list(vec![invoice(INVOICE)], false)).unwrap()),
        Verdict::Confirmed
    );
    let unplanned = ask(ask(Lookup::start(renewal()))
        .read(&list(
            vec![begun("cs_live_1", Some("plink_1Month"), SUBSCRIPTION)],
            false,
        ))
        .unwrap());
    assert_eq!(unplanned.url(), invoices_url(SUBSCRIPTION, None));
}

/// A renewal is asked about on the Payment Links of the plans at its own
/// terms. The portal lists a renewal at its first order's terms, so one
/// listed at the terms of another plan sold at the same price is refused
/// for the link its subscription was begun on: that link decides what a
/// renewal buys, as a checkout's link decides what a first order buys.
#[test]
fn a_renewal_listed_at_another_plan_s_terms_is_refused_for_its_link() {
    let book = book_of(vec![
        listed("plan-month-auto", "month_auto", 100, 800, "1Auto"),
        listed("plan-month-auto-big", "month_auto", 500, 800, "2Auto"),
    ]);
    let mut bigger = Terms {
        gigabytes: 500,
        ..month_auto(RENEWAL, Some(FIRST))
    }
    .grant(2);
    bigger["plan"] = json!("plan-month-auto-big");
    let page = live(0, vec![month_auto(FIRST, None).grant(1), bigger]);
    let checked = PaymentLedger::new()
        .apply_checked(&page, &pilot_users(), NOW, false, &book, &Verdicts::new())
        .unwrap();
    let Checked::Unconfirmed { next, rest } = checked else {
        panic!("applied without Stripe");
    };
    assert_eq!(next.payment_links, [plink("1Auto")]);
    let [renewed]: [Confirmable; 1] = rest.try_into().unwrap();
    assert_eq!(renewed.order, OrderId::parse(RENEWAL).unwrap());
    assert_eq!(renewed.payment_links, [plink("2Auto")]);
    let began = on_link(subscription_checkout("cs_live_1"), Some("plink_1Auto"));
    assert_eq!(
        done(
            ask(Lookup::start(renewed))
                .read(&list(vec![began], false))
                .unwrap()
        ),
        Verdict::Refused(Refusal::Differs(Difference::PaymentLink {
            found: "plink_1Auto".to_owned()
        }))
    );
}

/// Use the actual live catalogue shape and both entries of the portal feed.
/// The Stripe responses themselves remain synthetic.
fn introductory_orders() -> (crate::payments::PlanBook, crate::payments::FeedPage) {
    use super::plans::{offer_file, parse};
    let (book, _) = crate::payments::PlanBook::default()
        .stored(&parse(&offer_file()).unwrap())
        .unwrap();
    let mut first = month_auto(FIRST, None).grant(1);
    first["plan"] = json!("first-12");
    let mut renewal = month_auto(RENEWAL, Some(FIRST)).grant(2);
    renewal["plan"] = json!("first-12");
    renewal["amount"] = json!(1350);
    renewal["paid_at"] = json!(PAID_AT + 30 * DAY);
    renewal["recorded_at"] = json!(PAID_AT + 30 * DAY + 100);
    (book, live(0, vec![first, renewal]))
}

fn introductory_checkout() -> Value {
    let mut item = subscription_checkout("cs_live_intro");
    let fields = json!({
        "metadata":{"moorlight_order":FIRST}, "amount_subtotal":1350,
        "allowed_payment_method_types":["card"],
        "discounts":[{"coupon":"FIRST-8","promotion_code":null}],
        "total_details":{"amount_discount":550,"amount_shipping":null,"amount_tax":0},
        "line_items":{"object":"list","has_more":false,"data":[{
            "quantity":1,"price":{"id":"price_Monthly","currency":"gbp","unit_amount":1350,
            "recurring":{"interval":"day","interval_count":30}}
        }]}
    });
    item.as_object_mut()
        .unwrap()
        .extend(fields.as_object().unwrap().clone());
    item
}

fn introductory_invoice() -> Value {
    let mut item = invoice(INVOICE);
    let fields = json!({
        "amount_due":1350,"total":1350,"amount_paid":1350,"amount_paid_off_stripe":0,"discounts":[],
        "parent":{"type":"subscription_details","subscription_details":{
            "subscription":SUBSCRIPTION,"metadata":{"moorlight_order":FIRST}}},
        "lines":{"object":"list","has_more":false,"data":[{
            "quantity":1,"currency":"gbp","amount":1350,
            "pricing":{"type":"price_details","price_details":{"price":"price_Monthly"}},
            "parent":{"type":"subscription_item_details","subscription_item_details":{
                "subscription":SUBSCRIPTION,"proration":false}}
        }]}
    });
    item.as_object_mut()
        .unwrap()
        .extend(fields.as_object().unwrap().clone());
    item
}

fn offer_targets() -> (Confirmable, Confirmable) {
    let (book, page) = introductory_orders();
    let checked = PaymentLedger::new()
        .apply_checked(&page, &pilot_users(), NOW, false, &book, &Verdicts::new())
        .unwrap();
    let Checked::Unconfirmed { next, mut rest } = checked else {
        panic!("both payments need Stripe evidence");
    };
    assert_eq!(rest.len(), 1);
    (*next, rest.remove(0))
}

#[test]
fn discounted_checkout_and_full_renewal_are_confirmed_once_at_the_paid_terms() {
    let (book, page) = introductory_orders();
    let (first, renewal) = offer_targets();
    let start = ask(Lookup::start(first.clone()));
    assert!(start.url().contains("expand%5B%5D=data.line_items"));
    let checkout = list(vec![introductory_checkout()], false);
    let first_result = done(start.read(&checkout).unwrap());
    let invoices = ask(ask(Lookup::start(renewal.clone())).read(&checkout).unwrap());
    assert_eq!(invoices.url(), invoices_url(SUBSCRIPTION, None));
    let renewed = done(
        invoices
            .read(&list(vec![introductory_invoice()], false))
            .unwrap(),
    );
    assert_eq!(first_result, Verdict::Confirmed);
    assert_eq!(renewed, Verdict::Confirmed);
    let said = [(first.order, first_result), (renewal.order, renewed)]
        .into_iter()
        .collect();
    let result = PaymentLedger::new()
        .apply_checked(&page, &pilot_users(), NOW, false, &book, &said)
        .unwrap();
    let Checked::Applied(applied) = result else {
        panic!("complete evidence must settle the page");
    };
    assert_eq!(applied.events.len(), 2);
    assert!(applied.events.iter().all(|entry| matches!(
        entry,
        crate::payments::LedgerEvent::Granted {
            confirmed: true,
            ..
        }
    )));
}

#[test]
fn another_discount_price_order_or_method_cannot_start_or_renew_the_offer() {
    let (first, renewal) = offer_targets();
    for (field, bad) in [
        ("/client_reference_id", json!("other")),
        ("/metadata/moorlight_order", json!("other")),
        ("/metadata", Value::Null),
        ("/payment_link", json!("plink_NotThisOffer")),
        ("/subscription", Value::Null),
        ("/amount_total", json!(1350)),
        ("/amount_subtotal", json!(800)),
        ("/currency", json!("usd")),
        ("/allowed_payment_method_types", json!(["card", "link"])),
        ("/discounts/0/coupon", json!("OTHER")),
        ("/discounts/0/promotion_code", json!("promo_X")),
        ("/total_details/amount_discount", json!(549)),
        ("/total_details/amount_tax", json!(1)),
        ("/line_items/data/0/price/id", json!("price_Other")),
        ("/line_items/data/0/price/unit_amount", json!(800)),
        (
            "/line_items/data/0/price/recurring/interval_count",
            json!(31),
        ),
        ("/line_items/data/0/quantity", json!(2)),
        ("/line_items/has_more", json!(true)),
        ("/line_items", Value::Null),
    ] {
        let mut item = introductory_checkout();
        *item.pointer_mut(field).unwrap() = bad;
        let body = list(vec![item], false);
        for target in [&first, &renewal] {
            assert!(
                matches!(
                    ask(Lookup::start(target.clone())).read(&body).unwrap(),
                    Next::Done(Verdict::Refused(_))
                ),
                "{field}"
            );
        }
    }
}

#[test]
fn the_renewal_must_bill_the_original_subscription_for_one_full_price_period() {
    let (_, renewal) = offer_targets();
    let checkout = list(vec![introductory_checkout()], false);
    let step = ask(ask(Lookup::start(renewal.clone())).read(&checkout).unwrap());
    for (field, bad) in [
        ("/id", json!("in_other")),
        ("/amount_paid", json!(800)),
        ("/total", json!(800)),
        ("/amount_paid_off_stripe", json!(1350)),
        ("/discounts", json!(["di_unexpected"])),
        ("/billing_reason", json!("subscription_create")),
        ("/currency", json!("usd")),
        (
            "/parent/subscription_details/metadata/moorlight_order",
            json!("other"),
        ),
        (
            "/parent/subscription_details/subscription",
            json!("sub_other"),
        ),
        ("/lines", Value::Null),
        ("/lines/has_more", json!(true)),
        ("/lines/data/0/quantity", json!(2)),
        (
            "/lines/data/0/pricing/price_details/price",
            json!("price_Other"),
        ),
        (
            "/lines/data/0/parent/subscription_item_details/proration",
            json!(true),
        ),
        (
            "/lines/data/0/parent/subscription_item_details/subscription",
            json!("sub_wrong"),
        ),
    ] {
        let mut item = introductory_invoice();
        *item.pointer_mut(field).unwrap() = bad;
        assert!(
            matches!(
                done(step.clone().read(&list(vec![item], false)).unwrap()),
                Verdict::Refused(_)
            ),
            "{field}"
        );
    }
    let mut crossed = renewal;
    crossed.first.as_mut().unwrap().user = super::id("pilotuserb");
    assert!(matches!(
        done(ask(Lookup::start(crossed)).read(&checkout).unwrap()),
        Verdict::Refused(_)
    ));
}
