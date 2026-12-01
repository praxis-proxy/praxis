// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Dialing every checked address of an upstream name.
//!
//! A name can resolve to several addresses. [`order_candidates`] puts them in
//! dial order, and a [`DialPlan`] walks that order for one request: when an
//! address refuses the connection, the next one is dialed within the same
//! connection budget, without resolving the name again.

use std::{
    net::SocketAddr,
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};

use dashmap::DashMap;

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Most addresses one attempt dials before the retry policy decides.
pub const MAX_DIALS_PER_ATTEMPT: usize = 4; // addresses

/// Most dials one request makes: every attempt the retry policy allows
/// ([`MAX_EFFECTIVE_RETRIES`] retries plus the first), each dialing up to
/// [`MAX_DIALS_PER_ATTEMPT`] addresses. The proxy loop runs at most this
/// many times; the retry policy and the dial plan stop well before.
///
/// [`MAX_EFFECTIVE_RETRIES`]: crate::config::MAX_EFFECTIVE_RETRIES
pub const MAX_UPSTREAM_ATTEMPTS: u32 = 64; // (15 retries + 1) × 4 dials

/// How long an address that answered stays first for its endpoint: one DNS
/// cache TTL, after which the resolver's order is tried again.
const PREFERENCE_TTL: Duration = Duration::from_secs(60); // 60 s

/// Most endpoints with a remembered address, the DNS cache's entry cap.
const MAX_PREFERENCES: usize = 1_024; // endpoints

// -----------------------------------------------------------------------------
// Ordering
// -----------------------------------------------------------------------------

/// Put resolved addresses in dial order.
///
/// The first IPv4 address leads, the one a single dial has always used, so
/// nothing changes while it answers. The rest follow in resolver order,
/// alternating address families, so a few dials reach both families.
/// Duplicates are dropped.
///
/// ```
/// use std::net::SocketAddr;
///
/// use praxis_core::connectivity::dial::order_candidates;
///
/// let resolved: Vec<SocketAddr> = ["[::1]:80", "[::2]:80", "10.0.0.1:80", "10.0.0.2:80"]
///     .iter()
///     .map(|addr| addr.parse().unwrap())
///     .collect();
/// let ordered: Vec<String> = order_candidates(&resolved)
///     .iter()
///     .map(ToString::to_string)
///     .collect();
/// assert_eq!(
///     ordered,
///     ["10.0.0.1:80", "[::1]:80", "10.0.0.2:80", "[::2]:80"]
/// );
/// ```
#[must_use]
pub fn order_candidates(resolved: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut ipv4 = Vec::new();
    let mut ipv6 = Vec::new();
    for address in resolved {
        let family = if address.is_ipv4() { &mut ipv4 } else { &mut ipv6 };
        if !family.contains(address) {
            family.push(*address);
        }
    }
    let (lead, other) = if ipv4.is_empty() { (ipv6, ipv4) } else { (ipv4, ipv6) };
    let rounds = lead.len().max(other.len());
    (0..rounds)
        .flat_map(|round| [lead.get(round), other.get(round)])
        .flatten()
        .copied()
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

    /// What is left of the attempt's connect budget when this dial continues
    /// an attempt, which its connect timeouts are capped at
    /// ([`ConnectionOptions::limit_connect_to`]). `None` for an attempt's
    /// first dial, which keeps the upstream's own timeouts.
    ///
    /// [`ConnectionOptions::limit_connect_to`]: super::ConnectionOptions::limit_connect_to
    pub remaining: Option<Duration>,
}

// -----------------------------------------------------------------------------
// DialPlan
// -----------------------------------------------------------------------------

/// The checked addresses one request may dial for its upstream, and where it
/// is in them.
///
/// An attempt starts at the address after the last one the request dialed
/// (the first address on the first attempt), so a retry the policy allows
/// moves on instead of dialing the same address again. Within an attempt,
/// [`DialPlan::fall_back`] moves to the next address after a failed TCP
/// connect, for at most [`MAX_DIALS_PER_ATTEMPT`] addresses and only while
/// the attempt's connect budget lasts.
///
/// ```
/// use std::{
///     sync::Arc,
///     time::{Duration, Instant},
/// };
///
/// use praxis_core::connectivity::dial::DialPlan;
///
/// let candidates = vec![
///     "10.0.0.1:80".parse().unwrap(),
///     "10.0.0.2:80".parse().unwrap(),
/// ];
/// let mut plan = DialPlan::for_destination(Arc::from("10.0.0.1:80"), candidates).unwrap();
///
/// let start = Instant::now();
/// let first = plan.next_dial(start, Duration::from_secs(10));
/// assert_eq!(first.address.to_string(), "10.0.0.1:80");
/// assert_eq!(
///     first.remaining, None,
///     "the first dial keeps the upstream's timeouts"
/// );
///
/// // The first address refused the connection a second later.
/// assert!(plan.fall_back(start + Duration::from_secs(1)));
/// let second = plan.next_dial(start + Duration::from_secs(1), Duration::from_secs(10));
/// assert_eq!(second.address.to_string(), "10.0.0.2:80");
/// assert_eq!(second.remaining, Some(Duration::from_secs(9)));
///
/// assert!(
///     !plan.fall_back(start + Duration::from_secs(2)),
///     "every address was dialed"
/// );
/// ```
#[derive(Clone, Debug)]
pub struct DialPlan {
    /// The upstream address the plan was built for: a configured endpoint's
    /// `host:port`, or the literal address a forward destination dials first.
    endpoint: Arc<str>,

    /// The first address in dial order.
    first: SocketAddr,

    /// The other addresses, in dial order.
    rest: Arc<[SocketAddr]>,

    /// Position of the address the current dial uses; 0 is `first`.
    cursor: usize,

    /// When the current attempt's connect budget runs out; `None` when it
    /// is too far away to represent.
    deadline: Option<Instant>,

    /// Addresses the current attempt dialed.
    dials: usize,

    /// Where the plan is in its current attempt.
    progress: Progress,

    /// Whether the address that connects is remembered for the endpoint.
    remember: bool,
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
    /// A plan for a configured endpoint: `candidates` in dial order, with the
    /// address that last connected for `endpoint` moved first while it is
    /// remembered. `None` when there is no address.
    #[must_use]
    pub fn for_endpoint(endpoint: Arc<str>, mut candidates: Vec<SocketAddr>) -> Option<Self> {
        prefer_remembered(&endpoint, &mut candidates);
        Self::build(endpoint, candidates, true)
    }

    /// A plan for a client-chosen forward destination, `candidates` in dial
    /// order. Nothing is remembered for it, so the names clients choose do
    /// not grow shared state. `None` when there is no address.
    #[must_use]
    pub fn for_destination(endpoint: Arc<str>, candidates: Vec<SocketAddr>) -> Option<Self> {
        Self::build(endpoint, candidates, false)
    }

    /// Split `candidates` into the first address and the rest.
    fn build(endpoint: Arc<str>, candidates: Vec<SocketAddr>, remember: bool) -> Option<Self> {
        let mut ordered = candidates.into_iter();
        let first = ordered.next()?;
        Some(Self {
            endpoint,
            first,
            rest: ordered.collect(),
            cursor: 0,
            deadline: None,
            dials: 0,
            progress: Progress::Unstarted,
            remember,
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

    /// How many addresses the plan holds.
    fn len(&self) -> usize {
        self.rest.len().saturating_add(1)
    }

    /// Start the next dial at `now`, returning its address and, when it
    /// continues an attempt, what is left of the attempt's budget.
    ///
    /// After [`DialPlan::fall_back`] the dial continues the current attempt
    /// at the next address. Otherwise a new attempt starts with `budget`, at
    /// the address after the last one dialed.
    pub fn next_dial(&mut self, now: Instant, budget: Duration) -> Dial {
        match self.progress {
            Progress::FallingBack => {
                self.progress = Progress::Dialing;
                return Dial {
                    address: self.current(),
                    remaining: Some(
                        self.deadline
                            .map_or(budget, |deadline| deadline.saturating_duration_since(now)),
                    ),
                };
            },
            Progress::Dialing => self.advance(),
            Progress::Unstarted => {},
        }
        self.progress = Progress::Dialing;
        self.dials = 1;
        self.deadline = now.checked_add(budget);
        Dial {
            address: self.current(),
            remaining: None,
        }
    }

    /// Move to the next address after the current dial failed to connect at
    /// `now`.
    ///
    /// `false`, leaving the plan as it is, when no attempt has started, the
    /// attempt already dialed every address or [`MAX_DIALS_PER_ATTEMPT`] of
    /// them, or its connect budget is spent.
    pub fn fall_back(&mut self, now: Instant) -> bool {
        let limit = self.len().min(MAX_DIALS_PER_ATTEMPT);
        let spent = self.deadline.is_some_and(|deadline| now >= deadline);
        if self.progress != Progress::Dialing || self.dials >= limit || spent {
            return false;
        }
        self.advance();
        self.dials = self.dials.saturating_add(1);
        self.progress = Progress::FallingBack;
        true
    }

    /// Note that the current address connected.
    ///
    /// For a configured endpoint whose current address is not already first,
    /// the address is remembered, so later requests dial it first for a DNS
    /// cache TTL while it stays in the answer set.
    pub fn record_connected(&self) {
        let address = self.current();
        if self.remember && address != self.first {
            remember(&self.endpoint, address);
        }
    }

    /// Step the cursor to the next address, wrapping after the last.
    fn advance(&mut self) {
        self.cursor = self.cursor.saturating_add(1).checked_rem(self.len()).unwrap_or(0);
    }
}

// -----------------------------------------------------------------------------
// Remembered Addresses
// -----------------------------------------------------------------------------

/// An address that connected for an endpoint, and until when it stays first.
#[derive(Clone, Copy, Debug)]
struct Preference {
    /// The address that connected.
    address: SocketAddr,

    /// When the address stops being dialed first.
    until: Instant,
}

/// The process-wide remembered addresses, keyed by endpoint `host:port`.
fn preferences() -> &'static DashMap<Arc<str>, Preference> {
    static PREFERENCES: OnceLock<DashMap<Arc<str>, Preference>> = OnceLock::new();
    PREFERENCES.get_or_init(DashMap::new)
}

/// Move the remembered address for `endpoint` to the front of `candidates`,
/// keeping the others in order, while it is remembered and still answered.
fn prefer_remembered(endpoint: &str, candidates: &mut [SocketAddr]) {
    if candidates.len() < 2 {
        return;
    }
    let now = Instant::now();
    let Some(address) = preferences()
        .get(endpoint)
        .map(|entry| *entry.value())
        .filter(|preference| now < preference.until)
        .map(|preference| preference.address)
    else {
        return;
    };
    if let Some(position) = candidates.iter().position(|candidate| *candidate == address)
        && let Some(prefix) = candidates.get_mut(..=position)
    {
        prefix.rotate_right(1);
    }
}

/// Remember that `address` connected for `endpoint`.
///
/// At capacity, expired entries are dropped first; when every entry is still
/// live, nothing is remembered and the endpoint keeps the resolver's order.
fn remember(endpoint: &Arc<str>, address: SocketAddr) {
    let map = preferences();
    let now = Instant::now();
    if map.len() >= MAX_PREFERENCES && !map.contains_key(&**endpoint) {
        map.retain(|_, preference| now < preference.until);
        if map.len() >= MAX_PREFERENCES {
            return;
        }
    }
    let until = now.checked_add(PREFERENCE_TTL).unwrap_or(now);
    map.insert(Arc::clone(endpoint), Preference { address, until });
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::arithmetic_side_effects,
    reason = "tests"
)]
mod tests {
    use super::*;

    /// Parse each address literal.
    fn addrs(literals: &[&str]) -> Vec<SocketAddr> {
        literals.iter().map(|literal| literal.parse().unwrap()).collect()
    }

    /// Render each address.
    fn names(addresses: &[SocketAddr]) -> Vec<String> {
        addresses.iter().map(ToString::to_string).collect()
    }

    /// Dial every address the plan gives one attempt, failing each.
    fn dial_attempt(plan: &mut DialPlan, now: Instant) -> Vec<String> {
        let mut dialed = vec![plan.next_dial(now, Duration::from_secs(10)).address.to_string()];
        while plan.fall_back(now) {
            dialed.push(plan.next_dial(now, Duration::from_secs(10)).address.to_string());
        }
        dialed
    }

    #[test]
    fn the_proxy_loop_fits_every_dial_the_policy_allows() {
        let dials = u32::try_from(MAX_DIALS_PER_ATTEMPT).unwrap();
        assert_eq!(
            MAX_UPSTREAM_ATTEMPTS,
            (crate::config::MAX_EFFECTIVE_RETRIES + 1) * dials,
            "every allowed attempt must be able to dial its full share of addresses"
        );
    }

    #[test]
    fn ipv4_leads_then_families_alternate() {
        let resolved = addrs(&["[::1]:80", "10.0.0.1:80", "[::2]:80", "[::3]:80", "10.0.0.2:80"]);

        assert_eq!(
            names(&order_candidates(&resolved)),
            ["10.0.0.1:80", "[::1]:80", "10.0.0.2:80", "[::2]:80", "[::3]:80"],
            "the first IPv4 address leads, then the families alternate in resolver order"
        );
    }

    #[test]
    fn a_single_family_keeps_resolver_order() {
        let ipv6 = addrs(&["[::2]:80", "[::1]:80"]);
        assert_eq!(names(&order_candidates(&ipv6)), ["[::2]:80", "[::1]:80"]);

        let ipv4 = addrs(&["10.0.0.2:80", "10.0.0.1:80"]);
        assert_eq!(names(&order_candidates(&ipv4)), ["10.0.0.2:80", "10.0.0.1:80"]);
    }

    #[test]
    fn duplicate_answers_are_dialed_once() {
        let resolved = addrs(&["10.0.0.1:80", "10.0.0.1:80", "[::1]:80", "[::1]:80"]);

        assert_eq!(names(&order_candidates(&resolved)), ["10.0.0.1:80", "[::1]:80"]);
    }

    #[test]
    fn an_empty_answer_has_no_plan() {
        assert!(DialPlan::for_destination(Arc::from("x:80"), Vec::new()).is_none());
        assert!(order_candidates(&[]).is_empty());
    }

    #[test]
    fn one_address_never_falls_back() {
        let mut plan = DialPlan::for_destination(Arc::from("10.0.0.1:80"), addrs(&["10.0.0.1:80"])).unwrap();
        let now = Instant::now();

        assert_eq!(dial_attempt(&mut plan, now), ["10.0.0.1:80"]);
        assert_eq!(
            dial_attempt(&mut plan, now),
            ["10.0.0.1:80"],
            "a retry dials the only address again"
        );
    }

    #[test]
    fn an_attempt_dials_each_address_once() {
        let mut plan = DialPlan::for_destination(Arc::from("a"), addrs(&["10.0.0.1:80", "10.0.0.2:80"])).unwrap();

        assert_eq!(
            dial_attempt(&mut plan, Instant::now()),
            ["10.0.0.1:80", "10.0.0.2:80"],
            "a refused address falls back to the next, and the attempt stops after the last"
        );
    }

    #[test]
    fn an_attempt_dials_at_most_the_cap() {
        let candidates = addrs(&[
            "10.0.0.1:80",
            "10.0.0.2:80",
            "10.0.0.3:80",
            "10.0.0.4:80",
            "10.0.0.5:80",
            "10.0.0.6:80",
        ]);
        let mut plan = DialPlan::for_destination(Arc::from("a"), candidates).unwrap();
        let now = Instant::now();

        assert_eq!(dial_attempt(&mut plan, now).len(), MAX_DIALS_PER_ATTEMPT);
        assert_eq!(
            dial_attempt(&mut plan, now),
            ["10.0.0.5:80", "10.0.0.6:80", "10.0.0.1:80", "10.0.0.2:80"],
            "a retry starts after the last address dialed and wraps"
        );
    }

    #[test]
    fn a_retry_moves_past_the_address_that_answered() {
        let mut plan =
            DialPlan::for_destination(Arc::from("a"), addrs(&["10.0.0.1:80", "10.0.0.2:80", "10.0.0.3:80"])).unwrap();
        let now = Instant::now();

        assert_eq!(
            plan.next_dial(now, Duration::from_secs(1)).address.to_string(),
            "10.0.0.1:80"
        );
        assert_eq!(
            plan.next_dial(now, Duration::from_secs(1)).address.to_string(),
            "10.0.0.2:80",
            "a retry after the upstream answered (a 503, say) dials the next address"
        );
    }

    #[test]
    fn fallback_dials_share_the_attempts_budget() {
        let mut plan =
            DialPlan::for_destination(Arc::from("a"), addrs(&["10.0.0.1:80", "10.0.0.2:80", "10.0.0.3:80"])).unwrap();
        let start = Instant::now();
        let budget = Duration::from_secs(10);

        assert_eq!(plan.next_dial(start, budget).remaining, None);
        assert!(plan.fall_back(start + Duration::from_secs(4)));
        assert_eq!(
            plan.next_dial(start + Duration::from_secs(4), budget).remaining,
            Some(Duration::from_secs(6)),
            "the second dial gets what the first left"
        );
        assert!(plan.fall_back(start + Duration::from_secs(7)));
        assert_eq!(
            plan.next_dial(start + Duration::from_secs(7), budget).remaining,
            Some(Duration::from_secs(3))
        );
    }

    #[test]
    fn a_stalled_dial_that_spends_the_budget_ends_the_attempt() {
        let mut plan = DialPlan::for_destination(Arc::from("a"), addrs(&["10.0.0.1:80", "10.0.0.2:80"])).unwrap();
        let start = Instant::now();
        plan.next_dial(start, Duration::from_secs(10));

        assert!(
            !plan.fall_back(start + Duration::from_secs(10)),
            "a first address that stalled for the whole budget leaves nothing for the next"
        );
        let retry = plan.next_dial(start + Duration::from_secs(10), Duration::from_secs(10));
        assert_eq!(
            retry,
            Dial {
                address: "10.0.0.2:80".parse().unwrap(),
                remaining: None,
            },
            "a policy retry is a new attempt with a fresh budget, at the next address"
        );
    }

    #[test]
    fn falling_back_before_any_dial_is_refused() {
        let mut plan = DialPlan::for_destination(Arc::from("a"), addrs(&["10.0.0.1:80", "10.0.0.2:80"])).unwrap();

        assert!(!plan.fall_back(Instant::now()));
        assert_eq!(plan.current().to_string(), "10.0.0.1:80");
    }

    #[test]
    fn a_plan_names_its_endpoint() {
        let plan = DialPlan::for_destination(Arc::from("api.test:80"), addrs(&["10.0.0.1:80"])).unwrap();

        assert!(plan.belongs_to("api.test:80"));
        assert!(!plan.belongs_to("other.test:80"));
        assert_eq!(plan.endpoint(), "api.test:80");
    }

    #[test]
    fn a_connected_fallback_address_is_dialed_first_next_time() {
        let endpoint: Arc<str> = Arc::from("remembered.dial.test:80");
        let candidates = addrs(&["10.0.0.1:80", "[::1]:80", "10.0.0.2:80"]);
        let mut plan = DialPlan::for_endpoint(Arc::clone(&endpoint), candidates.clone()).unwrap();
        let now = Instant::now();
        plan.next_dial(now, Duration::from_secs(10));
        assert!(plan.fall_back(now));
        plan.next_dial(now, Duration::from_secs(10));
        plan.record_connected();

        let next = DialPlan::for_endpoint(Arc::clone(&endpoint), candidates).unwrap();
        assert_eq!(
            next.current().to_string(),
            "[::1]:80",
            "the address that answered leads the next request's plan"
        );
        assert_eq!(
            names(&next.rest),
            ["10.0.0.1:80", "10.0.0.2:80"],
            "the others keep their order"
        );
    }

    #[test]
    fn a_remembered_address_missing_from_the_answer_is_ignored() {
        let endpoint: Arc<str> = Arc::from("gone.dial.test:80");
        remember(&endpoint, "10.9.9.9:80".parse().unwrap());

        let plan = DialPlan::for_endpoint(endpoint, addrs(&["10.0.0.1:80", "10.0.0.2:80"])).unwrap();
        assert_eq!(plan.current().to_string(), "10.0.0.1:80");
    }

    #[test]
    fn an_expired_preference_restores_resolver_order() {
        let endpoint: Arc<str> = Arc::from("expired.dial.test:80");
        preferences().insert(
            Arc::clone(&endpoint),
            Preference {
                address: "10.0.0.2:80".parse().unwrap(),
                until: Instant::now(),
            },
        );

        let plan = DialPlan::for_endpoint(endpoint, addrs(&["10.0.0.1:80", "10.0.0.2:80"])).unwrap();
        assert_eq!(plan.current().to_string(), "10.0.0.1:80");
    }

    #[test]
    fn forward_destinations_are_never_remembered() {
        let endpoint: Arc<str> = Arc::from("10.0.0.1:81");
        let mut plan =
            DialPlan::for_destination(Arc::clone(&endpoint), addrs(&["10.0.0.1:81", "10.0.0.2:81"])).unwrap();
        let now = Instant::now();
        plan.next_dial(now, Duration::from_secs(10));
        assert!(plan.fall_back(now));
        plan.next_dial(now, Duration::from_secs(10));
        plan.record_connected();

        assert!(preferences().get(&*endpoint).is_none());
    }

    #[test]
    fn the_first_address_connecting_is_not_written() {
        let endpoint: Arc<str> = Arc::from("first.dial.test:80");
        let mut plan = DialPlan::for_endpoint(Arc::clone(&endpoint), addrs(&["10.0.0.1:80", "10.0.0.2:80"])).unwrap();
        plan.next_dial(Instant::now(), Duration::from_secs(10));
        plan.record_connected();

        assert!(
            preferences().get(&*endpoint).is_none(),
            "the usual case writes nothing to shared state"
        );
    }
}
