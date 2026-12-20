// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Retry budget and active-request tracking to prevent cascading failures.
//!
//! When an upstream cluster starts failing, aggressive retries can amplify the
//! problem: doubling traffic against an already-overloaded backend turns a
//! partial outage into a total one. This module provides token-bucket retry
//! admission control that prevents retry storms.
//!
//! # How it works
//!
//! Each cluster gets a [`RetryBudget`](crate::retry::RetryBudget) that acts as a token-bucket rate limiter.
//! When a request needs to retry, it must acquire a token first; if the bucket
//! is empty, the retry is rejected and the error is returned to the client
//! immediately.
//!
//! Tokens refill at `min_retries_per_second`; `percent` of the cluster's
//! in-flight requests (floored at `min_retries_per_second`) caps how many
//! tokens can accumulate, i.e. the burst size. Under sustained failure the
//! steady retry rate is `min_retries_per_second`.
//!
//! # Why per-cluster
//!
//! Retry state is cluster-scoped, not global or per-listener. A failure in one
//! backend cluster should not exhaust retry budget for unrelated clusters. Each
//! cluster's [`ClusterRetryState`](crate::retry::ClusterRetryState) tracks its own active requests and budget.
//!
//! # Token refill and admission
//!
//! Tokens refill continuously based on monotonic time since the last refill,
//! using atomic compare-exchange loops to handle concurrent callers. The refill
//! rate is `min_retries_per_second` tokens per second, capped at
//! `max_tokens(active_requests)`. Acquiring a token is a single atomic decrement
//! that fails when the bucket is empty.
//!
//! When no budget is configured for a cluster, an unlimited budget is used that
//! always admits retries (the legacy behavior, retained for compatibility).

use std::{
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use rand::RngExt as _;
use tracing::debug;

use crate::config::{BackoffConfig, RetriableCondition, RetryBudgetConfig, RetryPolicy};

// -----------------------------------------------------------------------------
// RetryBudget
// -----------------------------------------------------------------------------

/// Token-bucket rate limiter for cluster-wide retry admission.
///
/// Tokens refill at `min_retries_per_second` per second and are capped
/// at a dynamically computed `max_tokens(active_requests)`.
pub struct RetryBudget {
    /// Current available retry tokens.
    tokens: AtomicU64,
    /// Percentage of active requests used to compute the dynamic cap.
    percent: f64,
    /// Floor rate for token refill and minimum cap.
    min_retries_per_second: u32,
    /// Monotonic milliseconds (see [`now_ms`]) of the last refill.
    last_refill_ms: AtomicU64,
}

impl RetryBudget {
    /// Create a budget from config, pre-filled to the minimum floor.
    #[must_use]
    pub fn new(config: &RetryBudgetConfig) -> Self {
        let floor = u64::from(config.min_retries_per_second);
        Self {
            tokens: AtomicU64::new(floor),
            percent: config.percent.get(),
            min_retries_per_second: config.min_retries_per_second,
            last_refill_ms: AtomicU64::new(now_ms()),
        }
    }

    /// Create an unconstrained budget that always admits retries.
    #[must_use]
    pub fn unlimited() -> Self {
        Self {
            tokens: AtomicU64::new(u64::MAX / 4),
            percent: 100.0,
            min_retries_per_second: u32::MAX,
            last_refill_ms: AtomicU64::new(now_ms()),
        }
    }

    /// Dynamically computed token cap from current traffic.
    #[must_use]
    pub fn max_tokens(&self, active_requests: u64) -> u64 {
        #[expect(
            clippy::as_conversions,
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            clippy::cast_precision_loss,
            reason = "u64<->f64 has no lossless From/TryFrom; bounded percent budget math"
        )]
        let computed = (active_requests as f64 * self.percent / 100.0) as u64;
        computed.max(u64::from(self.min_retries_per_second))
    }

    /// Refill tokens based on elapsed time since `last_refill`.
    ///
    /// Refill rate = `min_retries_per_second` tokens/second.
    /// `tokens_to_add = min_retries_per_second * elapsed_seconds`,
    /// capped at `max_tokens(active_requests)`. The cap is applied on every
    /// call, so a bucket filled under high load settles to the lower cap as
    /// soon as traffic falls, not only when the next token accrues. That
    /// recomputes the cap per call even when nothing accrued; it is one
    /// float multiply and a load, cheaper than admitting from stale tokens.
    pub fn refill(&self, active_requests: u64) {
        self.refill_at(now_ms(), active_requests);
    }

    /// [`Self::refill`] at an explicit monotonic time `now` in milliseconds.
    ///
    /// A successful accrual advances `last_refill_ms` only by the time the
    /// accrued tokens account for, so the fractional remainder carries over
    /// to the next call instead of being dropped.
    fn refill_at(&self, now: u64, active_requests: u64) {
        let last = self.last_refill_ms.load(Ordering::Relaxed);
        let elapsed_ms = now.saturating_sub(last);
        let accrued = u64::from(self.min_retries_per_second).saturating_mul(elapsed_ms) / 1000;
        // Round up so the carried remainder never exceeds the true
        // fraction; rounding down would over-accrue by up to 1 ms per call.
        let consumed_ms = std::num::NonZeroU64::new(u64::from(self.min_retries_per_second))
            .map_or(elapsed_ms, |rate| accrued.saturating_mul(1000).div_ceil(rate.get()))
            .min(elapsed_ms);

        // Only one refiller should advance last_refill; losers add nothing
        // but still clamp to the current cap.
        let tokens_to_add = if accrued > 0
            && self
                .last_refill_ms
                .compare_exchange(
                    last,
                    last.saturating_add(consumed_ms),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                )
                .is_ok()
        {
            accrued
        } else {
            0
        };

        self.add_tokens(tokens_to_add, active_requests);
    }

    /// CAS loop to add tokens, clamping the result to the dynamic cap.
    fn add_tokens(&self, tokens_to_add: u64, active_requests: u64) {
        let cap = self.max_tokens(active_requests);
        let mut current = self.tokens.load(Ordering::Relaxed);
        loop {
            let next = current.saturating_add(tokens_to_add).min(cap);
            if next == current {
                break;
            }
            match self
                .tokens
                .compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => break,
                Err(observed) => current = observed,
            }
        }
    }

    /// Try to consume one token. Returns `true` if admitted.
    ///
    /// Uses a compare-exchange loop that succeeds only when `tokens > 0`.
    pub fn try_acquire(&self) -> bool {
        let mut current = self.tokens.load(Ordering::Relaxed);
        loop {
            if current == 0 {
                return false;
            }
            match self.tokens.compare_exchange_weak(
                current,
                current.saturating_sub(1),
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(observed) => current = observed,
            }
        }
    }

    /// Current token count (for tests/metrics).
    #[must_use]
    pub fn available(&self) -> u64 {
        self.tokens.load(Ordering::Relaxed)
    }
}

/// Returns monotonic milliseconds since a process-local base.
///
/// Immune to wall-clock jumps; only ever stored and subtracted within
/// this module, never compared to epoch time.
fn now_ms() -> u64 {
    static BASE: OnceLock<Instant> = OnceLock::new();
    u64::try_from(BASE.get_or_init(Instant::now).elapsed().as_millis()).unwrap_or(u64::MAX)
}

// -----------------------------------------------------------------------------
// ClusterRetryState
// -----------------------------------------------------------------------------

/// Per-cluster shared state for retry budgeting and active request tracking.
pub struct ClusterRetryState {
    /// In-flight requests currently targeting this cluster.
    pub active_requests: AtomicU64,
    /// Token-bucket retry budget (unlimited when no budget config).
    pub budget: RetryBudget,
    /// Ceiling on [`active_requests`](Self::active_requests), or `None` when
    /// uncapped.
    pub max_concurrent: Option<u64>,
}

impl ClusterRetryState {
    /// Create state from an optional budget config, uncapped.
    #[must_use]
    pub fn new(budget_config: Option<&RetryBudgetConfig>) -> Self {
        let budget = budget_config.map_or_else(RetryBudget::unlimited, RetryBudget::new);
        Self {
            active_requests: AtomicU64::new(0),
            budget,
            max_concurrent: None,
        }
    }

    /// Cap concurrent requests at `max`, or leave uncapped for `None`.
    #[must_use]
    pub fn with_max_concurrent(mut self, max: Option<u32>) -> Self {
        self.max_concurrent = max.map(u64::from);
        self
    }

    /// Claim one in-flight slot, or report that the cluster is at its cap.
    /// An uncapped cluster always admits.
    pub fn try_enter(&self) -> bool {
        let Some(max) = self.max_concurrent else {
            self.enter();
            return true;
        };
        let mut current = self.active_requests.load(Ordering::Relaxed);

        loop {
            if current >= max {
                return false;
            }
            match self.active_requests.compare_exchange_weak(
                current,
                current.saturating_add(1),
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(observed) => current = observed,
            }
        }
    }

    /// Increment the active-request counter. Returns the new count.
    pub fn enter(&self) -> u64 {
        self.active_requests.fetch_add(1, Ordering::Relaxed).saturating_add(1)
    }

    /// Decrement the active-request counter (saturating at zero).
    pub fn leave(&self) {
        let mut current = self.active_requests.load(Ordering::Relaxed);
        loop {
            if current == 0 {
                return;
            }
            match self.active_requests.compare_exchange_weak(
                current,
                current.saturating_sub(1),
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return,
                Err(observed) => current = observed,
            }
        }
    }

    /// Refill the budget from the live active-request count, then try to
    /// acquire one token. Returns `true` when a retry is admitted.
    pub fn try_admit_retry(&self) -> bool {
        let active = self.active_requests.load(Ordering::Relaxed);
        self.budget.refill(active);
        self.budget.try_acquire()
    }

    /// Return a token reserved for a retry cancelled before its attempt started.
    pub fn refund_retry(&self) {
        self.budget.add_tokens(1, self.active_requests());
    }

    /// Requests currently counted as in flight against this cluster.
    #[must_use]
    pub fn active_requests(&self) -> u64 {
        self.active_requests.load(Ordering::Relaxed)
    }

    /// Access the underlying budget (tests/metrics).
    #[must_use]
    pub fn budget(&self) -> &RetryBudget {
        &self.budget
    }
}

// -----------------------------------------------------------------------------
// AdmissionLease
// -----------------------------------------------------------------------------

/// One request's claim on a cluster's in-flight count.
///
/// The claim is an object rather than a counter increment plus a "did I
/// already give it back" flag kept beside it, because the flag and the
/// counter can be copied between contexts and then fall out of step. A
/// request's phases run on temporary filter contexts whose state is copied
/// back only when the phase finishes; a cancelled phase (a client that
/// resets mid-filter) never reaches that copy. A lease survives that: every
/// holder shares one `Arc`, so the released flag cannot go stale, and the
/// last holder to go away returns the slot even if nobody asked it to.
///
/// Releasing twice is a no-op, so a release path that runs after a phase
/// already released cannot take a slot belonging to another request.
pub struct AdmissionLease {
    /// The cluster counter this lease is counted in.
    state: Arc<ClusterRetryState>,
    /// Whether the slot has gone back, so it goes back exactly once.
    released: AtomicBool,
}

impl AdmissionLease {
    /// Claim a slot on `state`, or `None` when the cluster is at its cap.
    #[must_use]
    pub fn claim(state: &Arc<ClusterRetryState>) -> Option<Arc<Self>> {
        state.try_enter().then(|| {
            Arc::new(Self {
                state: Arc::clone(state),
                released: AtomicBool::new(false),
            })
        })
    }

    /// The cluster state this lease counts against, for the retry budget.
    #[must_use]
    pub fn state(&self) -> &ClusterRetryState {
        &self.state
    }

    /// Hand the slot back, reporting whether this call is the one that did
    /// it. Safe to call any number of times, from any holder; only the first
    /// call reaches the counter.
    ///
    /// The returned flag is how a caller gates work that must happen once
    /// alongside the release, without the check-then-release race an
    /// [`is_released`](Self::is_released) test would leave open.
    pub fn release(&self) -> bool {
        let first = !self.released.swap(true, Ordering::AcqRel);
        if first {
            self.state.leave();
        }
        first
    }

    /// Whether the slot has already gone back.
    #[must_use]
    pub fn is_released(&self) -> bool {
        self.released.load(Ordering::Acquire)
    }
}

impl Drop for AdmissionLease {
    /// The safety net: a lease dropped without an explicit release — a
    /// cancelled request phase, say — still returns its slot.
    fn drop(&mut self) {
        let _returned = self.release();
    }
}

impl std::fmt::Debug for AdmissionLease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdmissionLease")
            .field("released", &self.is_released())
            .field("cluster_active", &self.state.active_requests.load(Ordering::Relaxed))
            .finish()
    }
}

// -----------------------------------------------------------------------------
// Replay Safety
// -----------------------------------------------------------------------------

/// Whether a stale (`ReusedOnly`) upstream failure is safe to replay.
///
/// Safe exactly when the failed connection was actually reused and the
/// downstream replay buffer still holds the whole body. Method idempotency
/// is deliberately not a factor: `ReusedOnly` means a pooled keepalive was
/// closed by the peer before the request could be processed, so replaying it
/// on a fresh connection duplicates no upstream side effect for any method.
/// A fresh-connection failure is excluded because its request may already
/// have been processed; a truncated buffer is excluded because a partial
/// body cannot be resent intact.
///
/// Callers must first have an explicit transport guarantee such as
/// `ReusedOnly` that the request was not processed. Connection reuse plus a
/// generic closed/reset error is insufficient; without that guarantee,
/// apply the configured retry policy.
///
/// ```
/// use praxis_core::retry::reused_only_replay_safe;
///
/// assert!(reused_only_replay_safe(true, false));
/// assert!(!reused_only_replay_safe(false, false));
/// assert!(!reused_only_replay_safe(true, true));
/// ```
#[must_use]
pub const fn reused_only_replay_safe(client_reused: bool, retry_buffer_truncated: bool) -> bool {
    client_reused && !retry_buffer_truncated
}

// -----------------------------------------------------------------------------
// Retry Decision
// -----------------------------------------------------------------------------

/// Classification of an upstream failure outcome.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RetryOutcome {
    /// TCP/TLS connect failure.
    ConnectFailure,
    /// Connection reset by peer.
    Reset,
    /// HTTP/2 refused stream.
    RefusedStream,
    /// Upstream returned an HTTP status code.
    StatusCode(u16),
    /// Any error not covered by an explicit classification.
    ///
    /// Never retriable: broadening unknown error types into a retriable
    /// class would silently retry internal errors, proxy bugs, and other
    /// conditions no policy opted into.
    Other,
}

/// Decision returned by [`should_retry`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RetryDecision {
    /// Retry is allowed; the caller applies `backoff`, then re-attempts.
    Retry {
        /// Delay before the next attempt.
        backoff: Duration,
    },
    /// Retry is not allowed.
    DoNotRetry,
}

/// The facts about a failed attempt that [`should_retry`] weighs.
#[derive(Clone, Copy, Debug)]
pub struct RetryAttempt {
    /// Retries already made for this request (0 after the first attempt).
    pub retries: u32,
    /// Whether the method may be replayed without the operator's opt-in
    /// (see [`replays_without_opt_in`]).
    pub idempotent: bool,
    /// Size of the body a retry would replay, in bytes.
    pub replay_body_bytes: u64,
    /// Whether an authoritative copy of the body exists to replay.
    pub replay_safe: bool,
    /// Time since the logical request started.
    pub elapsed: Duration,
}

/// Whether a request with `method` may be replayed automatically, without the
/// operator opting in through `allow_non_idempotent`.
///
/// `GET`, `HEAD`, `OPTIONS` and `QUERY` (safe and idempotent under RFC 10008)
/// qualify. `PUT`, `DELETE` and `TRACE` are idempotent by RFC 9110, but
/// replaying one after the backend acted can still repeat a side effect, so
/// they need the opt-in like any other method. Retries and hedged requests
/// share this rule.
///
/// ```
/// use praxis_core::retry::replays_without_opt_in;
///
/// assert!(replays_without_opt_in(&http::Method::GET));
/// assert!(!replays_without_opt_in(&http::Method::DELETE));
/// ```
#[must_use]
pub fn replays_without_opt_in(method: &http::Method) -> bool {
    matches!(
        *method,
        http::Method::GET | http::Method::HEAD | http::Method::OPTIONS | http::Method::QUERY
    )
}

/// Return whether `outcome` is retriable under `policy`.
///
/// `retriable_status_codes` and `Status5xx` are OR-combined: either match
/// independently triggers retriability.
#[must_use]
pub fn is_retriable(policy: &RetryPolicy, outcome: RetryOutcome) -> bool {
    match outcome {
        RetryOutcome::ConnectFailure => policy
            .retriable_conditions
            .contains(&RetriableCondition::ConnectFailure),
        RetryOutcome::Reset => policy.retriable_conditions.contains(&RetriableCondition::Reset),
        RetryOutcome::RefusedStream => policy.retriable_conditions.contains(&RetriableCondition::RefusedStream),
        RetryOutcome::StatusCode(code) => {
            let in_list = policy.retriable_status_codes.iter().any(|listed| listed.get() == code);
            let is_5xx =
                (500..600).contains(&code) && policy.retriable_conditions.contains(&RetriableCondition::Status5xx);
            in_list || is_5xx
        },
        RetryOutcome::Other => false,
    }
}

/// Decide whether a failed attempt is retried, and after what delay.
///
/// A passing budget check consumes one token from `budget`; callers must not
/// re-invoke this for the same failure.
///
/// Guards (all must pass):
/// - outcome is retriable under the policy
/// - `attempt.retries < policy.max_retries`
/// - an authoritative replay copy of the body exists
/// - body size ≤ `retry_body_limit_bytes`
/// - method is idempotent OR `allow_non_idempotent`
/// - `elapsed + backoff < request_timeout` (when configured)
/// - retry budget has remaining capacity (when `budget` is provided)
///
/// ```
/// use std::time::Duration;
///
/// use praxis_core::{
///     config::RetryPolicy,
///     retry::{RetryAttempt, RetryDecision, RetryOutcome, should_retry},
/// };
///
/// let attempt = RetryAttempt {
///     retries: 0,
///     idempotent: true,
///     replay_body_bytes: 0,
///     replay_safe: true,
///     elapsed: Duration::ZERO,
/// };
/// let decision = should_retry(
///     &attempt,
///     &RetryPolicy::legacy_default(),
///     RetryOutcome::ConnectFailure,
///     None,
/// );
/// assert!(matches!(decision, RetryDecision::Retry { .. }));
/// ```
#[must_use]
pub fn should_retry(
    attempt: &RetryAttempt,
    policy: &RetryPolicy,
    outcome: RetryOutcome,
    budget: Option<&ClusterRetryState>,
) -> RetryDecision {
    if !request_allows_retry(attempt, policy, outcome) {
        return RetryDecision::DoNotRetry;
    }
    let backoff = compute_backoff(attempt.retries.saturating_add(1), policy.backoff.as_ref());
    admit_retry(attempt.elapsed, backoff, policy, budget)
}

/// Keep the original outcome and retry token when the delay leaves no time to try again.
fn admit_retry(
    elapsed: Duration,
    backoff: Duration,
    policy: &RetryPolicy,
    budget: Option<&ClusterRetryState>,
) -> RetryDecision {
    if let Some(timeout_ms) = policy.request_timeout_ms
        && elapsed.saturating_add(backoff) >= Duration::from_millis(timeout_ms)
    {
        debug!(
            ?elapsed,
            ?backoff,
            timeout_ms,
            "skipping retry: no time left after backoff"
        );
        return RetryDecision::DoNotRetry;
    }
    if let Some(state) = budget
        && !state.try_admit_retry()
    {
        debug!("skipping retry: budget exhausted");
        return RetryDecision::DoNotRetry;
    }
    RetryDecision::Retry { backoff }
}

/// Check the request and outcome before sampling a retry delay.
fn request_allows_retry(attempt: &RetryAttempt, policy: &RetryPolicy, outcome: RetryOutcome) -> bool {
    if !is_retriable(policy, outcome) {
        debug!(?outcome, "outcome not retriable under policy");
        return false;
    }
    if attempt.retries >= policy.effective_max_retries() {
        debug!(
            retries = attempt.retries,
            max = policy.effective_max_retries(),
            "retry limit reached"
        );
        return false;
    }
    if !attempt.replay_safe {
        debug!("skipping retry: streamed writer output was not retained");
        return false;
    }
    body_and_method_allow_retry(attempt, policy)
}

/// The body-size and idempotency guards.
fn body_and_method_allow_retry(attempt: &RetryAttempt, policy: &RetryPolicy) -> bool {
    let body_limit = policy.body_limit_bytes();
    if attempt.replay_body_bytes > body_limit {
        debug!(
            body_bytes = attempt.replay_body_bytes,
            limit = body_limit,
            "skipping retry: body exceeds replay limit"
        );
        return false;
    }
    if !attempt.idempotent && !policy.allow_non_idempotent() {
        debug!("skipping retry: non-idempotent method without opt-in");
        return false;
    }
    true
}

/// Compute full-jitter exponential backoff for the given 1-based attempt.
///
/// ```text
/// delay = min(base * 2^(attempt-1), max)
/// jittered = random_uniform(0, delay)
/// ```
#[must_use]
pub fn compute_backoff(attempt: u32, config: Option<&BackoffConfig>) -> Duration {
    let cfg = config.cloned().unwrap_or_default();
    if attempt == 0 {
        return Duration::ZERO;
    }

    let exp = attempt.saturating_sub(1).min(63);
    let scaled = cfg.base_interval_ms.saturating_mul(1_u64 << exp);
    let capped = scaled.min(cfg.max_interval_ms);
    if capped == 0 {
        return Duration::ZERO;
    }

    let jittered = rand::rng().random_range(0..=capped);
    Duration::from_millis(jittered)
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::min_ident_chars, reason = "tests")]
mod tests {
    use super::*;
    use crate::config::{BudgetPercent, HttpStatusCode};

    // An idempotent first attempt with a small replayable body.
    fn attempt() -> RetryAttempt {
        RetryAttempt {
            retries: 0,
            idempotent: true,
            replay_body_bytes: 0,
            replay_safe: true,
            elapsed: Duration::ZERO,
        }
    }

    #[test]
    fn status5xx_and_explicit_codes_are_or_combined() {
        let policy = RetryPolicy {
            retriable_status_codes: vec![HttpStatusCode::try_from(429).unwrap()],
            retriable_conditions: vec![RetriableCondition::Status5xx],
            ..RetryPolicy::legacy_default()
        };
        assert!(is_retriable(&policy, RetryOutcome::StatusCode(503)), "5xx condition");
        assert!(is_retriable(&policy, RetryOutcome::StatusCode(429)), "explicit code");
        assert!(!is_retriable(&policy, RetryOutcome::StatusCode(404)), "neither");
        assert!(!is_retriable(&policy, RetryOutcome::Other), "other is never retriable");
    }

    #[test]
    fn legacy_policy_retries_an_idempotent_connect_failure() {
        let decision = should_retry(
            &attempt(),
            &RetryPolicy::legacy_default(),
            RetryOutcome::ConnectFailure,
            None,
        );
        assert!(
            matches!(decision, RetryDecision::Retry { .. }),
            "legacy retries connect failures"
        );
    }

    #[test]
    fn should_retry_respects_max_retries() {
        let at_limit = RetryAttempt {
            retries: 3,
            ..attempt()
        };
        let decision = should_retry(
            &at_limit,
            &RetryPolicy::legacy_default(),
            RetryOutcome::ConnectFailure,
            None,
        );
        assert_eq!(decision, RetryDecision::DoNotRetry, "retry limit reached");
    }

    #[test]
    fn should_retry_blocks_non_idempotent_without_opt_in() {
        let post = RetryAttempt {
            idempotent: false,
            ..attempt()
        };
        let without = should_retry(
            &post,
            &RetryPolicy::legacy_default(),
            RetryOutcome::ConnectFailure,
            None,
        );
        assert_eq!(without, RetryDecision::DoNotRetry, "non-idempotent needs opt-in");
        let opted_in = RetryPolicy {
            allow_non_idempotent: Some(true),
            ..RetryPolicy::legacy_default()
        };
        let with = should_retry(&post, &opted_in, RetryOutcome::ConnectFailure, None);
        assert!(matches!(with, RetryDecision::Retry { .. }), "opt-in allows it");
    }

    #[test]
    fn automatic_replay_includes_query_and_preserves_other_method_restrictions()
    -> Result<(), http::method::InvalidMethod> {
        use http::Method;

        for (method, eligible) in [
            (Method::GET, true),
            (Method::HEAD, true),
            (Method::OPTIONS, true),
            (Method::QUERY, true),
            (Method::POST, false),
            (Method::PUT, false),
            (Method::DELETE, false),
            (Method::PATCH, false),
            (Method::TRACE, false),
            (Method::CONNECT, false),
            (Method::from_bytes(b"CUSTOM")?, false),
            (Method::from_bytes(b"query")?, false),
        ] {
            assert_eq!(replays_without_opt_in(&method), eligible, "{method} replay eligibility");
        }
        Ok(())
    }

    #[test]
    fn should_retry_blocks_oversized_or_unreplayable_bodies() {
        let policy = RetryPolicy::legacy_default();
        let big = RetryAttempt {
            replay_body_bytes: 100_000,
            ..attempt()
        };
        assert_eq!(
            should_retry(&big, &policy, RetryOutcome::ConnectFailure, None),
            RetryDecision::DoNotRetry,
            "body over the replay limit"
        );
        let unsafe_replay = RetryAttempt {
            replay_safe: false,
            ..attempt()
        };
        assert_eq!(
            should_retry(&unsafe_replay, &policy, RetryOutcome::ConnectFailure, None),
            RetryDecision::DoNotRetry,
            "no authoritative replay copy"
        );
    }

    #[test]
    fn should_retry_blocks_after_request_timeout() {
        let policy = RetryPolicy {
            request_timeout_ms: Some(1_000),
            ..RetryPolicy::legacy_default()
        };
        let late = RetryAttempt {
            elapsed: Duration::from_secs(10),
            ..attempt()
        };
        assert_eq!(
            should_retry(&late, &policy, RetryOutcome::ConnectFailure, None),
            RetryDecision::DoNotRetry,
            "overall request timeout passed"
        );
    }

    #[test]
    fn backoff_must_leave_time_for_the_retry_before_spending_a_token() {
        let state = ClusterRetryState::new(Some(&RetryBudgetConfig {
            min_retries_per_second: 1,
            ..RetryBudgetConfig::default()
        }));
        let policy = RetryPolicy {
            request_timeout_ms: Some(100),
            ..RetryPolicy::legacy_default()
        };
        let elapsed = Duration::from_millis(90);
        for delay in [10, 11] {
            let decision = admit_retry(elapsed, Duration::from_millis(delay), &policy, Some(&state));
            assert_eq!(decision, RetryDecision::DoNotRetry);
            assert_eq!(state.budget().available(), 1, "a refused retry keeps its token");
        }

        let backoff = Duration::from_millis(9);
        assert_eq!(
            admit_retry(elapsed, backoff, &policy, Some(&state)),
            RetryDecision::Retry { backoff }
        );
        assert_eq!(state.budget().available(), 0);
    }

    #[test]
    fn should_retry_blocks_when_budget_exhausted() {
        let state = ClusterRetryState::new(Some(&RetryBudgetConfig {
            percent: BudgetPercent::try_from(20.0).unwrap(),
            min_retries_per_second: 0,
        }));
        assert_eq!(
            should_retry(
                &attempt(),
                &RetryPolicy::legacy_default(),
                RetryOutcome::ConnectFailure,
                Some(&state)
            ),
            RetryDecision::DoNotRetry,
            "budget exhausted"
        );
    }

    #[test]
    fn compute_backoff_respects_max() {
        let cfg = BackoffConfig {
            base_interval_ms: 25,
            max_interval_ms: 100,
        };
        assert_eq!(compute_backoff(0, Some(&cfg)), Duration::ZERO, "attempt 0 has no delay");
        for attempt in 1..=10 {
            assert!(
                compute_backoff(attempt, Some(&cfg)) <= Duration::from_millis(100),
                "attempt {attempt} capped at max"
            );
        }
    }

    fn budget(percent: f64, min_rps: u32) -> RetryBudget {
        RetryBudget::new(&RetryBudgetConfig {
            percent: BudgetPercent::try_from(percent).unwrap(),
            min_retries_per_second: min_rps,
        })
    }

    #[test]
    fn refill_carries_fractional_remainder() {
        let b = budget(20.0, 3);
        while b.try_acquire() {}
        b.last_refill_ms.store(0, Ordering::Relaxed);
        for now in [300, 600, 900, 1200] {
            b.refill_at(now, 0);
        }
        assert_eq!(b.available(), 3, "1.2 s at 3 tokens/s should accrue 3 tokens");
    }

    #[test]
    fn max_tokens_uses_percent_of_active() {
        let b = budget(20.0, 10);
        assert_eq!(b.max_tokens(100), 20, "100 active * 20% = 20, above the floor of 10");
    }

    #[test]
    fn max_tokens_respects_floor() {
        let b = budget(20.0, 10);
        assert_eq!(b.max_tokens(10), 10, "10 active * 20% = 2, floored up to 10");
    }

    #[test]
    fn try_acquire_decrements() {
        let b = budget(100.0, 5);
        assert_eq!(b.available(), 5, "starts pre-filled to min_retries_per_second tokens");
        assert!(b.try_acquire());
        assert_eq!(b.available(), 4);
    }

    #[test]
    fn try_acquire_rejects_at_zero() {
        let b = budget(100.0, 1);
        assert!(b.try_acquire());
        assert!(!b.try_acquire());
        assert_eq!(b.available(), 0);
    }

    #[test]
    fn refill_settles_tokens_to_the_lower_cap_when_traffic_falls() {
        let b = budget(100.0, 1);
        b.tokens.store(500, Ordering::Relaxed);
        b.refill(0);
        assert_eq!(
            b.available(),
            1,
            "tokens banked under high load must be clamped to the cap for the current load"
        );
    }

    #[test]
    fn refill_keeps_tokens_under_a_higher_cap() {
        let b = budget(100.0, 1);
        b.tokens.store(50, Ordering::Relaxed);
        b.refill(500);
        assert_eq!(b.available(), 50, "tokens below the cap must not be reduced");
    }

    #[test]
    fn unlimited_always_admits() {
        let state = ClusterRetryState::new(None);
        for _ in 0..100 {
            assert!(state.try_admit_retry());
        }
    }

    #[test]
    fn enter_leave_tracks_active() {
        let state = ClusterRetryState::new(None);
        assert_eq!(state.enter(), 1);
        assert_eq!(state.enter(), 2);
        state.leave();
        assert_eq!(state.active_requests.load(Ordering::Relaxed), 1);
        state.leave();
        assert_eq!(state.active_requests.load(Ordering::Relaxed), 0);
        state.leave();
        assert_eq!(
            state.active_requests.load(Ordering::Relaxed),
            0,
            "leave at zero is a no-op"
        );
    }

    #[test]
    fn try_enter_is_unbounded_without_a_cap() {
        let state = ClusterRetryState::new(None);
        for _ in 0..1_000 {
            assert!(state.try_enter(), "an uncapped cluster must admit every request");
        }
        assert_eq!(
            state.active_requests.load(Ordering::Relaxed),
            1_000,
            "every admitted request must be counted"
        );
    }

    #[test]
    fn try_enter_refuses_past_the_cap() {
        let state = ClusterRetryState::new(None).with_max_concurrent(Some(2));
        assert!(state.try_enter(), "first request fits");
        assert!(state.try_enter(), "second request fills the cap");
        assert!(!state.try_enter(), "third request must be refused");
        assert_eq!(
            state.active_requests.load(Ordering::Relaxed),
            2,
            "a refused request must not increment the counter"
        );
    }

    #[test]
    fn try_enter_reuses_a_released_slot() {
        let state = ClusterRetryState::new(None).with_max_concurrent(Some(1));
        assert!(state.try_enter(), "first request fits");
        assert!(!state.try_enter(), "cap is full");
        state.leave();
        assert!(state.try_enter(), "a released slot must be reusable");
    }

    #[test]
    fn with_max_concurrent_none_leaves_the_cluster_uncapped() {
        let state = ClusterRetryState::new(None).with_max_concurrent(None);
        assert_eq!(state.max_concurrent, None, "no cap should be recorded");
        for _ in 0..100 {
            assert!(state.try_enter(), "an explicitly uncapped cluster admits everything");
        }
    }

    #[test]
    fn capped_state_still_serves_the_retry_budget() {
        let cfg = RetryBudgetConfig {
            percent: BudgetPercent::try_from(20.0).unwrap(),
            min_retries_per_second: 3,
        };
        let state = ClusterRetryState::new(Some(&cfg)).with_max_concurrent(Some(10));
        assert!(state.try_enter(), "admission should succeed under the cap");
        assert!(
            state.try_admit_retry(),
            "a cap must not disturb the retry budget sharing the counter"
        );
    }

    #[test]
    fn concurrent_try_enter_never_exceeds_the_cap() {
        use std::{sync::Arc, thread};

        let state = Arc::new(ClusterRetryState::new(None).with_max_concurrent(Some(8)));
        let threads: Vec<_> = std::iter::repeat_with(|| {
            let state = Arc::clone(&state);
            thread::spawn(move || usize::from(state.try_enter()))
        })
        .take(16)
        .collect();
        let admitted: usize = threads.into_iter().map(|t| t.join().unwrap()).sum();
        assert_eq!(admitted, 8, "exactly the cap many racing requests may be admitted");
        assert_eq!(
            state.active_requests.load(Ordering::Relaxed),
            8,
            "the counter must agree with the number admitted"
        );
    }

    #[test]
    fn a_lease_takes_a_slot_and_gives_it_back_once() {
        let state = Arc::new(ClusterRetryState::new(None).with_max_concurrent(Some(1)));
        let lease = AdmissionLease::claim(&state).expect("the first claim fits");
        assert_eq!(state.active_requests.load(Ordering::Relaxed), 1, "the slot is taken");

        assert!(lease.release(), "the first release is the one that returns the slot");
        assert!(!lease.release(), "a later release reports that it did nothing");
        assert!(!lease.release(), "and so does the one after that");

        assert_eq!(
            state.active_requests.load(Ordering::Relaxed),
            0,
            "repeated releases must return one slot, not three"
        );
        assert!(lease.is_released(), "the lease knows it is spent");
    }

    #[test]
    fn a_lease_refused_at_the_cap_takes_nothing() {
        let state = Arc::new(ClusterRetryState::new(None).with_max_concurrent(Some(1)));
        let _held = AdmissionLease::claim(&state).expect("the first claim fits");

        assert!(
            AdmissionLease::claim(&state).is_none(),
            "a cluster at its cap must refuse the claim"
        );
        assert_eq!(
            state.active_requests.load(Ordering::Relaxed),
            1,
            "a refused claim must not count"
        );
    }

    #[test]
    fn a_dropped_lease_returns_its_slot() {
        let state = Arc::new(ClusterRetryState::new(None).with_max_concurrent(Some(1)));
        drop(AdmissionLease::claim(&state).expect("the claim fits"));

        assert_eq!(
            state.active_requests.load(Ordering::Relaxed),
            0,
            "a lease nobody released still gives its slot back when dropped"
        );
        assert!(
            AdmissionLease::claim(&state).is_some(),
            "and the cluster can admit again"
        );
    }

    #[test]
    fn a_shared_lease_releases_once_however_many_hold_it() {
        let state = Arc::new(ClusterRetryState::new(None).with_max_concurrent(Some(2)));
        let held = AdmissionLease::claim(&state).expect("the first claim fits");
        let other = AdmissionLease::claim(&state).expect("the second claim fits");
        let copy = Arc::clone(&held);

        // One holder releases and goes away; the other still holds the Arc.
        copy.release();
        drop(copy);
        drop(held);

        assert_eq!(
            state.active_requests.load(Ordering::Relaxed),
            1,
            "the other request's slot must survive both the release and the drop"
        );
        drop(other);
    }

    #[test]
    fn reused_only_replays_when_reused_and_buffer_intact() {
        assert!(
            reused_only_replay_safe(true, false),
            "a stale reused connection with an intact replay buffer must retry, regardless of method"
        );
    }

    #[test]
    fn reused_only_does_not_replay_on_fresh_connection() {
        assert!(
            !reused_only_replay_safe(false, false),
            "a fresh-connection failure may already have been processed and must not replay"
        );
        assert!(
            !reused_only_replay_safe(false, true),
            "a fresh connection with a truncated buffer must not replay"
        );
    }

    #[test]
    fn reused_only_does_not_replay_when_buffer_truncated() {
        assert!(
            !reused_only_replay_safe(true, true),
            "a truncated replay buffer cannot resend the full body, so no retry"
        );
    }
}
