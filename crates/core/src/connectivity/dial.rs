// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Dialing every checked address of an upstream name: when one refuses the
//! connection, the next is dialed within the same connect budget, without
//! resolving the name again.

use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Most addresses one attempt dials before the retry policy decides.
pub const MAX_DIALS_PER_ATTEMPT: usize = 4; // addresses

/// Most attempts one request starts, whatever retries them: the first and
/// the [`MAX_EFFECTIVE_RETRIES`] retries the policy allows. Pingora's proxy
/// loop ran this many turns before address fallback, and replays on a stale
/// pooled connection, which skip the policy, still stop here.
///
/// [`MAX_EFFECTIVE_RETRIES`]: crate::config::MAX_EFFECTIVE_RETRIES
pub const MAX_ATTEMPTS_PER_REQUEST: u32 = 16; // 15 retries + 1

/// Most dials one request makes, the size of Pingora's proxy loop:
/// [`MAX_ATTEMPTS_PER_REQUEST`] attempts, each dialing up to
/// [`MAX_DIALS_PER_ATTEMPT`] addresses.
pub const MAX_UPSTREAM_ATTEMPTS: u32 = 64; // 16 attempts × 4 dials

// -----------------------------------------------------------------------------
// Ordering
// -----------------------------------------------------------------------------

/// Put resolved addresses in dial order, keeping the
/// [`MAX_DIALS_PER_ATTEMPT`] an attempt can dial.
///
/// The first IPv4 address leads, the one a single dial has always used, so
/// nothing changes while it answers; the caller checks it. Of the rest, those
/// `may_dial` admits follow in resolver order, alternating address families,
/// so a few dials reach both families. Duplicates are dropped.
#[must_use]
pub fn order_candidates<Filter: Fn(&SocketAddr) -> bool>(resolved: &[SocketAddr], may_dial: Filter) -> Vec<SocketAddr> {
    let first = resolved.first();
    let lead = resolved.iter().find(|address| address.is_ipv4()).or(first);
    let admit = |address: &SocketAddr| Some(address) == lead || may_dial(address);
    let (mut ipv4, mut ipv6) = (Vec::new(), Vec::new());
    for address in resolved {
        let family = if address.is_ipv4() { &mut ipv4 } else { &mut ipv6 };
        if family.len() < MAX_DIALS_PER_ATTEMPT && !family.contains(address) && admit(address) {
            family.push(*address);
        }
    }
    let (leading, other) = if ipv4.is_empty() { (ipv6, ipv4) } else { (ipv4, ipv6) };
    (0..MAX_DIALS_PER_ATTEMPT)
        .flat_map(|round| [leading.get(round), other.get(round)])
        .flatten()
        .copied()
        .take(MAX_DIALS_PER_ATTEMPT)
        .collect()
}

// -----------------------------------------------------------------------------
// Dial
// -----------------------------------------------------------------------------

/// One dial a [`DialPlan`] chose.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Dial {
    /// The address to connect to.
    pub address: SocketAddr,

    /// What is left of the attempt's connect budget, which caps the dial's
    /// connect timeouts: all of it for an attempt's first dial. Zero when a
    /// fallback starts after its time ran out; such a dial must not be made.
    pub remaining: Duration,
}

// -----------------------------------------------------------------------------
// DialPlan
// -----------------------------------------------------------------------------

/// The checked addresses one request may dial for its upstream, and where it
/// is in them.
///
/// Every attempt starts at the first address. Within an attempt,
/// [`DialPlan::fall_back`] moves to the next address after a failed TCP
/// connect, for at most [`MAX_DIALS_PER_ATTEMPT`] addresses and only while
/// the attempt's connect budget lasts.
#[derive(Clone, Debug)]
pub struct DialPlan {
    /// The upstream address the plan was built for: a configured endpoint's
    /// `host:port`, or the literal address a forward destination dials first.
    endpoint: Arc<str>,

    /// The first address in dial order.
    first: SocketAddr,

    /// The other addresses, in dial order.
    rest: Vec<SocketAddr>,

    /// Position of the address the current dial uses; 0 is `first`.
    cursor: usize,

    /// When the current attempt's connect budget runs out; `None` when it
    /// is too far away to represent.
    deadline: Option<Instant>,

    /// Where the plan is in its current attempt.
    progress: Progress,
}

/// Where a [`DialPlan`] is in its current attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Progress {
    /// No dial has started.
    Unstarted,

    /// The current dial belongs to a started attempt.
    Dialing,

    /// The current dial failed to connect; the next dial continues the
    /// attempt at the next address.
    FallingBack,
}

impl DialPlan {
    /// A plan for `endpoint` dialing `candidates` in the order given.
    /// `None` when there is no address.
    #[must_use]
    pub fn new(endpoint: Arc<str>, candidates: Vec<SocketAddr>) -> Option<Self> {
        let mut ordered = candidates.into_iter();
        let first = ordered.next()?;
        Some(Self {
            endpoint,
            first,
            rest: ordered.collect(),
            cursor: 0,
            deadline: None,
            progress: Progress::Unstarted,
        })
    }

    /// Whether the plan was built for the upstream address `endpoint`.
    #[must_use]
    pub fn belongs_to(&self, endpoint: &str) -> bool {
        *self.endpoint == *endpoint
    }

    /// The upstream address the plan was built for.
    #[must_use]
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// The address the current dial uses.
    #[must_use]
    pub fn current(&self) -> SocketAddr {
        self.cursor
            .checked_sub(1)
            .and_then(|index| self.rest.get(index))
            .copied()
            .unwrap_or(self.first)
    }

    /// Absolute end of the current fallback dial, after applying the
    /// request deadline. The first dial of a new attempt has no fallback.
    #[must_use]
    pub fn fallback_deadline(&self) -> Option<Instant> {
        self.deadline.filter(|_| self.cursor != 0)
    }

    /// Start the next dial at `now`, returning its address and what is left
    /// of the attempt's budget.
    ///
    /// After [`DialPlan::fall_back`] the dial continues the current attempt
    /// at the next address. Otherwise a new attempt starts at the first
    /// address with `budget`.
    pub fn next_dial(&mut self, now: Instant, budget: Duration) -> Dial {
        if self.progress == Progress::FallingBack {
            self.progress = Progress::Dialing;
            return Dial {
                address: self.current(),
                remaining: self
                    .deadline
                    .map_or(budget, |deadline| deadline.saturating_duration_since(now)),
            };
        }
        self.progress = Progress::Dialing;
        self.cursor = 0;
        self.deadline = now.checked_add(budget);
        Dial {
            address: self.first,
            remaining: budget,
        }
    }

    /// Move to the next address after the current dial failed to connect at
    /// `now`, for a request that must be done by `request_deadline`.
    ///
    /// The next dial ends by whichever comes first, the attempt's connect
    /// budget or `request_deadline`. `false`, leaving the plan as it is, when
    /// no dial is in progress, the attempt already dialed every address or
    /// [`MAX_DIALS_PER_ATTEMPT`] of them, or either deadline has passed.
    pub fn fall_back(&mut self, now: Instant, request_deadline: Option<Instant>) -> bool {
        let limit = self.rest.len().saturating_add(1).min(MAX_DIALS_PER_ATTEMPT);
        let next = self.cursor.saturating_add(1);
        let deadline = self.deadline.into_iter().chain(request_deadline).min();
        let spent = deadline.is_some_and(|deadline| now >= deadline);
        if self.progress != Progress::Dialing || next >= limit || spent {
            return false;
        }
        self.cursor = next;
        self.deadline = deadline;
        self.progress = Progress::FallingBack;
        true
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::unwrap_used, clippy::arithmetic_side_effects, reason = "tests")]
mod tests {
    use super::*;
    use crate::config::MAX_EFFECTIVE_RETRIES;

    #[test]
    fn the_proxy_loop_fits_every_dial_the_policy_allows() {
        let attempts = u64::from(MAX_ATTEMPTS_PER_REQUEST);
        assert_eq!(
            attempts,
            u64::from(MAX_EFFECTIVE_RETRIES) + 1,
            "the policy's retries fit"
        );
        let dials = u64::try_from(MAX_DIALS_PER_ATTEMPT).unwrap();
        assert_eq!(
            u64::from(MAX_UPSTREAM_ATTEMPTS),
            attempts * dials,
            "every allowed attempt may dial its full share of addresses"
        );
    }

    #[test]
    fn ipv4_leads_then_families_alternate() {
        let ordered = order_candidates(
            &addrs(&["[::1]:80", "10.0.0.1:80", "[::2]:80", "10.0.0.2:80", "10.0.0.3:80"]),
            any,
        );
        assert_eq!(
            names(&ordered),
            ["10.0.0.1:80", "[::1]:80", "10.0.0.2:80", "[::2]:80"],
            "an attempt never dials a fifth address, so none is kept"
        );
    }

    #[test]
    fn a_single_family_keeps_resolver_order() {
        assert_eq!(
            names(&order_candidates(&addrs(&["[::2]:80", "[::1]:80"]), any)),
            ["[::2]:80", "[::1]:80"]
        );
    }

    #[test]
    fn duplicate_answers_are_dialed_once() {
        assert_eq!(
            names(&order_candidates(
                &addrs(&["10.0.0.1:80", "10.0.0.1:80", "[::1]:80"]),
                any
            )),
            ["10.0.0.1:80", "[::1]:80"]
        );
    }

    #[test]
    fn a_long_answer_keeps_only_what_an_attempt_dials() {
        let resolved: Vec<SocketAddr> = (0..1_000_u16)
            .map(|index| SocketAddr::from(([10, 0, 0, 1], index)))
            .collect();
        let calls = std::cell::Cell::new(0_usize);

        let ordered = order_candidates(&resolved, |_| {
            calls.set(calls.get() + 1);
            true
        });
        assert_eq!(ordered.len(), MAX_DIALS_PER_ATTEMPT);
        assert_eq!(
            calls.get(),
            MAX_DIALS_PER_ATTEMPT - 1,
            "answers past the cap are not checked"
        );
    }

    #[test]
    fn refused_answers_do_not_take_a_place() {
        let refused = addrs(&["10.0.0.66:80", "10.0.0.67:80", "10.0.0.68:80", "10.0.0.69:80"]);
        let mut resolved = addrs(&["10.0.0.1:80"]);
        resolved.extend(&refused);
        resolved.extend(addrs(&["10.0.0.2:80", "10.0.0.3:80", "10.0.0.4:80"]));

        let ordered = order_candidates(&resolved, |address| !refused.contains(address));
        assert_eq!(
            names(&ordered),
            ["10.0.0.1:80", "10.0.0.2:80", "10.0.0.3:80", "10.0.0.4:80"],
            "refused answers are skipped before the cap is applied"
        );
    }

    #[test]
    fn the_lead_is_left_for_the_caller_to_check() {
        assert_eq!(
            names(&order_candidates(&addrs(&["[::1]:80", "10.0.0.1:80"]), |_| false)),
            ["10.0.0.1:80"],
            "the first IPv4 answer leads even when the filter refuses it"
        );
    }

    #[test]
    fn an_empty_answer_has_no_plan() {
        assert!(order_candidates(&[], any).is_empty());
        assert!(DialPlan::new(Arc::from("empty:80"), Vec::new()).is_none());
    }

    #[test]
    fn one_address_never_falls_back() {
        let mut plan = plan(&["10.0.0.1:80"]);
        let now = Instant::now();

        assert_eq!(
            plan.next_dial(now, Duration::from_secs(10)).address.to_string(),
            "10.0.0.1:80"
        );
        assert!(!plan.fall_back(now, None), "there is no other address");
    }

    #[test]
    fn an_attempt_dials_each_address_once() {
        let mut plan = plan(&["10.0.0.1:80", "10.0.0.2:80", "10.0.0.3:80"]);

        assert_eq!(
            dial_attempt(&mut plan, Instant::now()),
            ["10.0.0.1:80", "10.0.0.2:80", "10.0.0.3:80"]
        );
    }

    #[test]
    fn an_attempt_dials_at_most_the_cap() {
        let mut plan = plan(&[
            "10.0.0.1:80",
            "10.0.0.2:80",
            "10.0.0.3:80",
            "10.0.0.4:80",
            "10.0.0.5:80",
            "10.0.0.6:80",
        ]);

        assert_eq!(
            dial_attempt(&mut plan, Instant::now()).len(),
            MAX_DIALS_PER_ATTEMPT,
            "the retry policy decides after the cap"
        );
    }

    #[test]
    fn a_retry_starts_again_at_the_first_address() {
        let mut plan = plan(&["10.0.0.1:80", "10.0.0.2:80"]);
        let now = Instant::now();
        dial_attempt(&mut plan, now);

        assert_eq!(
            dial_attempt(&mut plan, now),
            ["10.0.0.1:80", "10.0.0.2:80"],
            "a retry the policy allows dials the same addresses in the same order"
        );
    }

    #[test]
    fn fallback_dials_share_the_attempts_budget() {
        let mut plan = plan(&["10.0.0.1:80", "10.0.0.2:80", "10.0.0.3:80"]);
        let start = Instant::now();
        let budget = Duration::from_secs(10);

        assert_eq!(
            plan.next_dial(start, budget).remaining,
            budget,
            "the first dial is bounded by the whole budget"
        );
        assert!(plan.fall_back(start + Duration::from_secs(3), None));
        assert_eq!(
            plan.next_dial(start + Duration::from_secs(3), budget).remaining,
            Duration::from_secs(7)
        );
        assert!(plan.fall_back(start + Duration::from_secs(8), None));
        assert_eq!(
            plan.next_dial(start + Duration::from_secs(8), budget).remaining,
            Duration::from_secs(2),
            "each fallback gets only what the earlier dials left"
        );
    }

    #[test]
    fn a_stalled_dial_that_spends_the_budget_ends_the_attempt() {
        let mut plan = plan(&["10.0.0.1:80", "10.0.0.2:80"]);
        let start = Instant::now();
        let budget = Duration::from_secs(10);
        plan.next_dial(start, budget);

        assert!(
            !plan.fall_back(start + budget, None),
            "a first address that stalled through the budget leaves nothing for the next"
        );
        assert_eq!(
            plan.next_dial(start + budget, budget),
            Dial {
                address: "10.0.0.1:80".parse().unwrap(),
                remaining: budget,
            },
            "the retry policy's next attempt starts over with a fresh budget"
        );
    }

    #[test]
    fn a_fallback_ends_by_the_request_deadline() {
        let mut plan = plan(&["10.0.0.1:80", "10.0.0.2:80", "10.0.0.3:80"]);
        let start = Instant::now();
        let budget = Duration::from_secs(10);
        plan.next_dial(start, budget);

        assert_eq!(plan.fallback_deadline(), None);
        let request_deadline = Some(start + Duration::from_secs(4));
        assert!(plan.fall_back(start + Duration::from_secs(1), request_deadline));
        assert_eq!(
            plan.next_dial(start + Duration::from_secs(1), budget).remaining,
            Duration::from_secs(3),
            "the request has less time left than the attempt's budget"
        );
        assert_eq!(plan.fallback_deadline(), request_deadline);
        assert!(
            !plan.fall_back(start + Duration::from_secs(4), request_deadline),
            "no address is dialed once the request's time is up, though the budget lasts"
        );
    }

    #[test]
    fn a_fallback_started_after_its_deadline_has_no_time_left() {
        let mut plan = plan(&["10.0.0.1:80", "10.0.0.2:80"]);
        let start = Instant::now();
        let budget = Duration::from_secs(10);
        plan.next_dial(start, budget);

        let request_deadline = Some(start + Duration::from_secs(2));
        assert!(plan.fall_back(start + Duration::from_secs(1), request_deadline));
        assert_eq!(
            plan.next_dial(start + Duration::from_secs(3), budget),
            Dial {
                address: "10.0.0.2:80".parse().unwrap(),
                remaining: Duration::ZERO,
            },
            "the deadline passed between approving the fallback and starting it"
        );
    }

    #[test]
    fn falling_back_before_any_dial_is_refused() {
        let mut plan = plan(&["10.0.0.1:80", "10.0.0.2:80"]);

        assert!(!plan.fall_back(Instant::now(), None), "nothing has been dialed");
        assert_eq!(plan.current().to_string(), "10.0.0.1:80");
    }

    #[test]
    fn a_plan_names_its_endpoint() {
        let plan = plan(&["10.0.0.1:80"]);

        assert!(plan.belongs_to("dial.test:80"));
        assert!(!plan.belongs_to("other.test:80"));
        assert_eq!(plan.endpoint(), "dial.test:80");
    }

    // -------------------------------------------------------------------------
    // Utilities
    // -------------------------------------------------------------------------

    /// Parse socket address literals.
    fn addrs(literals: &[&str]) -> Vec<SocketAddr> {
        literals.iter().map(|literal| literal.parse().unwrap()).collect()
    }

    /// A filter admitting every answer.
    fn any(_: &SocketAddr) -> bool {
        true
    }

    /// Render addresses for comparison.
    fn names(addresses: &[SocketAddr]) -> Vec<String> {
        addresses.iter().map(ToString::to_string).collect()
    }

    /// A plan for `dial.test:80` over `literals`, in the order given.
    fn plan(literals: &[&str]) -> DialPlan {
        DialPlan::new(Arc::from("dial.test:80"), addrs(literals)).unwrap()
    }

    /// Run one attempt in which every dial fails, returning the addresses it
    /// dialed.
    fn dial_attempt(plan: &mut DialPlan, now: Instant) -> Vec<String> {
        let budget = Duration::from_secs(10);
        let mut dialed = vec![plan.next_dial(now, budget).address.to_string()];
        while plan.fall_back(now, None) {
            dialed.push(plan.next_dial(now, budget).address.to_string());
        }
        dialed
    }
}
