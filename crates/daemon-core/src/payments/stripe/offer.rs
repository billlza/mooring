// SPDX-License-Identifier: GPL-3.0-or-later

//! Per-order subscription sales. Read only the fields needed to bind the
//! Checkout and the paid invoice to the original order and local catalogue.

use super::{Checkout, CheckoutOffer, Invoice, List, OrderId, OrderTerms, StripeId};
use serde::Deserialize;

#[derive(Debug, Deserialize, Default)]
pub(super) struct CheckoutDetails {
    metadata: Option<Metadata>,
    amount_subtotal: Option<u64>,
    discounts: Option<Vec<Discount>>,
    total_details: Option<Totals>,
    line_items: Option<List<Item>>,
    allowed_payment_method_types: Option<Vec<String>>,
    payment_method_types: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
struct Metadata {
    moorlight_order: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Discount {
    coupon: Option<String>,
    promotion_code: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Totals {
    amount_discount: u64,
    amount_shipping: Option<u64>,
    amount_tax: u64,
}

#[derive(Debug, Deserialize)]
struct Item {
    quantity: Option<u64>,
    price: Option<Price>,
}

#[derive(Debug, Deserialize)]
struct Price {
    id: String,
    unit_amount: Option<u64>,
    currency: String,
    recurring: Option<Recurring>,
}

#[derive(Debug, Deserialize)]
struct Recurring {
    interval: String,
    interval_count: u32,
}

fn only<T>(list: Option<&List<T>>) -> Option<&T> {
    let list = list?;
    match list.data.as_slice() {
        [item] if list.object == "list" && !list.has_more => Some(item),
        _ => None,
    }
}

impl CheckoutDetails {
    pub(super) fn matches(
        &self,
        expected: &CheckoutOffer,
        name: &OrderId,
        terms: &OrderTerms,
        checkout: &Checkout,
    ) -> bool {
        let full = expected.offer.renewal_amount.get();
        let first = expected.first_amount.get();
        let methods = self
            .allowed_payment_method_types
            .as_ref()
            .or(self.payment_method_types.as_ref());
        let item = only(self.line_items.as_ref());
        let price = item
            .filter(|item| item.quantity == Some(1))
            .and_then(|item| item.price.as_ref());
        self.metadata
            .as_ref()
            .and_then(|m| m.moorlight_order.as_deref())
            == Some(name.as_str())
            && checkout.payment_link.is_none()
            && checkout.subscription.is_some()
            && checkout.currency.as_deref() == Some(terms.currency.as_str())
            && terms.amount == expected.first_amount
            && checkout.amount_total == Some(first)
            && self.amount_subtotal == Some(full)
            && matches!(methods.map(Vec::as_slice), Some([method]) if method == "card")
            && matches!(self.discounts.as_deref(), Some([d]) if d.coupon.as_ref() == Some(&expected.offer.coupon) && d.promotion_code.is_none())
            && self.total_details.as_ref().is_some_and(|t| {
                Some(t.amount_discount) == full.checked_sub(first)
                    && t.amount_tax == 0
                    && t.amount_shipping.unwrap_or(0) == 0
            })
            && price.is_some_and(|p| {
                p.id == expected.offer.price.as_str()
                    && p.unit_amount == Some(full)
                    && p.currency == terms.currency.as_str()
                    && p.recurring
                        .as_ref()
                        .is_some_and(|r| match r.interval.as_str() {
                            "day" => r.interval_count == expected.days.get(),
                            "week" => r.interval_count.checked_mul(7) == Some(expected.days.get()),
                            _ => false,
                        })
            })
    }
}

#[derive(Debug, Deserialize, Default)]
pub(super) struct InvoiceDetails {
    parent: Option<Parent>,
    lines: Option<List<Line>>,
    total: Option<i64>,
    amount_due: Option<i64>,
    amount_paid_off_stripe: Option<u64>,
    discounts: Option<Vec<serde::de::IgnoredAny>>,
}

#[derive(Debug, Deserialize)]
struct Parent {
    #[serde(rename = "type")]
    kind: String,
    subscription_details: Option<Subscription>,
}

#[derive(Debug, Deserialize)]
struct Subscription {
    subscription: String,
    metadata: Option<Metadata>,
}

#[derive(Debug, Deserialize)]
struct Line {
    quantity: Option<u64>,
    currency: String,
    amount: i64,
    pricing: Option<Pricing>,
    parent: Option<LineParent>,
}

#[derive(Debug, Deserialize)]
struct Pricing {
    #[serde(rename = "type")]
    kind: String,
    price_details: Option<PriceDetails>,
}

#[derive(Debug, Deserialize)]
struct PriceDetails {
    price: String,
}

#[derive(Debug, Deserialize)]
struct LineParent {
    #[serde(rename = "type")]
    kind: String,
    subscription_item_details: Option<SubscriptionItem>,
}

#[derive(Debug, Deserialize)]
struct SubscriptionItem {
    subscription: String,
    proration: bool,
}

impl InvoiceDetails {
    pub(super) fn matches(
        &self,
        expected: &CheckoutOffer,
        subscription: &StripeId,
        first: &OrderId,
        invoice: &Invoice,
    ) -> bool {
        let amount = expected.offer.renewal_amount.get();
        self.amount_due.and_then(|n| u64::try_from(n).ok()) == Some(amount)
            && self.total.and_then(|n| u64::try_from(n).ok()) == Some(amount)
            && self.amount_paid_off_stripe == Some(0)
            && self.discounts.as_deref().is_some_and(<[_]>::is_empty)
            && self
                .parent
                .as_ref()
                .filter(|p| p.kind == "subscription_details")
                .and_then(|p| p.subscription_details.as_ref())
                .is_some_and(|sub| {
                    sub.subscription == subscription.as_str()
                        && sub
                            .metadata
                            .as_ref()
                            .and_then(|m| m.moorlight_order.as_deref())
                            == Some(first.as_str())
                })
            && only(self.lines.as_ref()).is_some_and(|line| {
                line.quantity == Some(1)
                    && line.currency == invoice.currency
                    && u64::try_from(line.amount) == Ok(amount)
                    && line
                        .pricing
                        .as_ref()
                        .filter(|p| p.kind == "price_details")
                        .and_then(|p| p.price_details.as_ref())
                        .is_some_and(|p| p.price == expected.offer.price.as_str())
                    && line
                        .parent
                        .as_ref()
                        .filter(|p| p.kind == "subscription_item_details")
                        .and_then(|p| p.subscription_item_details.as_ref())
                        .is_some_and(|item| {
                            !item.proration && item.subscription == subscription.as_str()
                        })
            })
    }
}
