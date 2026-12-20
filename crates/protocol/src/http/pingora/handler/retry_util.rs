// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Retry decision logic and state management.
//!
//! Extracted from `mod.rs` to keep the handler module focused on
//! lifecycle hooks. Implements policy-aware retry decisions for
//! connect failures and response statuses, including backoff,
//! endpoint reselection, and budget exhaustion tracking.

use std::{sync::Arc, time::Instant};

#[cfg(feature = "pingora")]
use praxis_core::connectivity::dial::MAX_ATTEMPTS_PER_REQUEST;
use praxis_core::{config::RetryPolicy, grpc::GrpcDeadline, retry::AdmissionLease};
use tracing::{debug, warn};

use super::{metrics, retry};
use crate::http::pingora::context::PingoraRequestCtx;

/// Shared legacy-default retry policy for requests that carry none.
pub(super) fn legacy_default_policy() -> Arc<RetryPolicy> {
    static LEGACY_DEFAULT: std::sync::LazyLock<Arc<RetryPolicy>> =
        std::sync::LazyLock::new(|| Arc::new(RetryPolicy::legacy_default()));
    Arc::clone(&LEGACY_DEFAULT)
}

/// Move a failed TCP connect on to the upstream's next checked address,
/// within the attempt's connect budget and the request's deadline.
///
/// Not a retry: no retry count, budget token, backoff, or reselection, and
/// allowed for any method, since nothing reached the upstream. `false` when
/// no address or time is left, or a streamed writer's output could not be
/// replayed. The caller checks that the body's replay copy is intact.
#[cfg(feature = "pingora")]
pub(super) fn fall_back_to_next_address(ctx: &mut PingoraRequestCtx) -> bool {
    if retry::streaming_writer_cannot_replay(ctx) {
        return false;
    }
    let request_deadline = request_deadline(ctx);
    let Some(plan) = ctx.dial_plan.as_mut() else {
        return false;
    };
    let failed = plan.current();
    if !plan.fall_back(Instant::now(), request_deadline) {
        return false;
    }
    debug!(
        upstream = %plan.endpoint(),
        failed = %failed,
        next = %plan.current(),
        "upstream address did not connect; dialing the next address"
    );
    let cluster = ctx.metrics_cluster_shared.clone().unwrap_or_else(metrics::cluster_none);
    if let Some(start) = ctx.upstream_connect_start.take() {
        metrics::record_upstream_connect_duration(cluster.clone(), start.elapsed().as_secs_f64());
    }
    metrics::record_upstream_connect_failure(cluster);
    true
}

/// Let `e`'s retry start another attempt only while the request has started
/// fewer than [`MAX_ATTEMPTS_PER_REQUEST`].
///
/// Every retry that starts a new attempt passes through here, whatever
/// decided it: the retry policy, a stale pooled connection, or Pingora.
/// Address fallbacks don't, so the proxy loop's turns for fallback dials
/// never replay a request on stale connections.
#[cfg(feature = "pingora")]
pub(super) fn limit_attempts(ctx: &mut PingoraRequestCtx, e: Box<pingora_core::Error>) -> Box<pingora_core::Error> {
    if !matches!(e.retry, pingora_core::RetryType::Decided(true)) {
        return e;
    }
    if started_last_attempt(ctx) {
        debug!(
            attempts = MAX_ATTEMPTS_PER_REQUEST,
            "not retrying: the request started its last attempt"
        );
        let mut e = e;
        e.set_retry(false);
        return e;
    }
    ctx.retried_attempts = ctx.retried_attempts.saturating_add(1);
    e
}

/// Whether the request has started its [`MAX_ATTEMPTS_PER_REQUEST`]th
/// attempt, so nothing may retry it. The retry policy asks before it takes
/// a budget token or holds back a response; [`limit_attempts`] asks for
/// retries that skip the policy.
#[cfg(feature = "pingora")]
pub(super) fn started_last_attempt(ctx: &PingoraRequestCtx) -> bool {
    ctx.retried_attempts.saturating_add(1) >= MAX_ATTEMPTS_PER_REQUEST
}

/// When the request must be done by: the earlier of the retry policy's
/// `request_timeout_ms`, counted from the request's start, and the gRPC
/// deadline. `None` when it has neither.
pub(in crate::http) fn request_deadline(ctx: &PingoraRequestCtx) -> Option<Instant> {
    let timeout = ctx
        .retry_policy
        .as_ref()
        .and_then(|policy| policy.request_timeout_ms)
        .and_then(|ms| ctx.request_start.checked_add(std::time::Duration::from_millis(ms)));
    let grpc = grpc_deadline(ctx);
    timeout.into_iter().chain(grpc).min()
}

/// Convert a local expiry to the adapter's native error.
type Expiry<E> = fn(&mut PingoraRequestCtx) -> E;

/// Commit a Pingora retry reservation only when dispatch can proceed.
#[cfg(any(feature = "pingora", test))]
pub(in crate::http) fn check_deadline<E>(ctx: &mut PingoraRequestCtx, expired: Expiry<E>) -> Result<(), E> {
    check_time_left(ctx, expired)?;
    ctx.spend_pending_retry();
    Ok(())
}

/// Recheck before a dial or send without spending the retry reservation.
pub(in crate::http) fn check_time_left<E>(ctx: &mut PingoraRequestCtx, expired: Expiry<E>) -> Result<(), E> {
    #[cfg(any(test, feature = "test-support"))]
    super::upstream_peer::wait_for_upstream_retry_gate(ctx.retries);
    #[cfg(test)]
    deadline_tests::expire_on_resolution(ctx);
    if request_deadline(ctx).is_some_and(|end| Instant::now() >= end) {
        return Err(expired(ctx));
    }
    Ok(())
}

/// Read the absolute RPC deadline once before borrowing the request for I/O.
pub(in crate::http) fn grpc_deadline(ctx: &PingoraRequestCtx) -> Option<Instant> {
    ctx.extensions.get::<GrpcDeadline>().map(|deadline| deadline.deadline())
}

/// Bound the entire operation even when individual frames keep arriving.
pub(in crate::http) async fn within_grpc_deadline<F: Future>(end: Option<Instant>, work: F) -> Option<F::Output> {
    let result = race_deadline(end, work).await;
    result.filter(|_| end.is_none_or(|at| Instant::now() < at))
}

/// Return the final poll's result for callers that distinguish an earlier timer from local expiry.
pub(in crate::http) async fn race_deadline<F: Future>(end: Option<Instant>, work: F) -> Option<F::Output> {
    match end {
        None => Some(work.await),
        Some(at) if Instant::now() >= at => None,
        Some(at) => tokio::time::timeout_at(at.into(), work).await.ok(),
    }
}

/// Retain the backoff until dispatch so local expiry can refund the admission.
pub(in crate::http) async fn wait_for_retry<E>(ctx: &mut PingoraRequestCtx, expired: Expiry<E>) -> Result<(), E> {
    let end = request_deadline(ctx);
    if let Some(delay) = ctx.pending_backoff.filter(|delay| !delay.is_zero()) {
        let _elapsed = race_deadline(end, tokio::time::sleep(delay)).await;
    }
    let late = end.filter(|at| Instant::now() >= *at);
    late.map_or(Ok(()), |_| Err(expired(ctx)))
}

/// Handle upstream connect failures with the policy-aware retry engine.
///
/// Retries are skipped when the effective forwarded body size exceeds
/// the configured replay limit, the method is non-idempotent without
/// opt-in, the budget is exhausted, the overall deadline has passed, or
/// the request started its last attempt ([`limit_attempts`]).
#[cfg(feature = "pingora")]
pub(super) fn handle_connect_failure(
    ctx: &mut PingoraRequestCtx,
    e: Box<pingora_core::Error>,
) -> Box<pingora_core::Error> {
    let outcome = retry::classify_error(&e);
    let retry = connect_failure_retry(ctx, outcome);
    let mut e = e;
    e.set_retry(retry);
    limit_attempts(ctx, e)
}

/// Record an upstream failure classified as `outcome` and decide, under the
/// request's retry policy, whether to retry it; the backend-neutral core of
/// `handle_connect_failure`.
///
/// A `true` result has already counted the retry, armed its backoff and,
/// under a configured policy, cleared the failed upstream for reselection.
#[expect(clippy::too_many_lines, reason = "sequential guard checks")]
pub(in crate::http) fn connect_failure_retry(ctx: &mut PingoraRequestCtx, outcome: retry::RetryOutcome) -> bool {
    let cluster = ctx.metrics_cluster_shared.clone().unwrap_or_else(metrics::cluster_none);
    if let Some(start) = ctx.upstream_connect_start.take() {
        metrics::record_upstream_connect_duration(cluster.clone(), start.elapsed().as_secs_f64());
    }
    metrics::record_upstream_connect_failure(cluster.clone());

    let policy = ctx.retry_policy.clone().unwrap_or_else(legacy_default_policy);
    let decision = retry::should_retry(ctx, &policy, outcome, budget_state(ctx));

    match decision {
        retry::RetryDecision::Retry { backoff } => {
            ctx.retries += 1;
            ctx.pending_backoff = Some(backoff);
            ctx.retry_failure_endpoint = ctx.selected_endpoint_index;
            // Legacy (unconfigured) policies keep the historical
            // retry-same-endpoint behavior; only operator-configured
            // policies opt into endpoint reselection.
            ctx.reselect_on_retry = policy.configured;
            if let Some(upstream) = ctx.upstream_for_retry.as_ref() {
                let addr = Arc::clone(&upstream.address);
                if !ctx.attempted_endpoints.iter().any(|e| e.as_ref() == addr.as_ref()) {
                    ctx.attempted_endpoints.push(addr);
                }
            }
            // Under reselection, release the failed endpoint's in-flight
            // counter and clear the saved upstream so upstream_peer picks an
            // alternate host. Legacy same-endpoint retries keep the saved
            // upstream (and its counter) for the next attempt.
            if policy.configured {
                clear_for_reselection(ctx);
            }
            let upstream_address = ctx
                .upstream_for_retry
                .as_ref()
                .map_or("unknown", |u| u.address.as_ref());
            debug!(
                retries = ctx.retries,
                max = policy.effective_max_retries(),
                ?backoff,
                upstream_address,
                "retrying after connect failure"
            );
            true
        },
        retry::RetryDecision::DoNotRetry => {
            if ctx.retries > 0 {
                warn!(
                    retries = ctx.retries,
                    max = policy.effective_max_retries(),
                    upstream_address = ctx
                        .upstream_for_retry
                        .as_ref()
                        .map_or("unknown", |u| u.address.as_ref()),
                    "retry limit exhausted"
                );
            }
            record_retry_exhausted_if_attempted(ctx, cluster);
            // Pingora may mark some errors retriable by default; the caller
            // clears the flag so the policy decision is authoritative.
            false
        },
    }
}

/// Decide whether an HTTP response status should trigger a retry.
///
/// Returns `Some(error)` marked retriable when the status is retriable
/// and all guards pass; `None` when the response should be forwarded.
#[cfg(feature = "pingora")]
pub(super) fn maybe_retry_response(ctx: &mut PingoraRequestCtx, status: u16) -> Option<Box<pingora_core::Error>> {
    if !response_status_retry(ctx, status) {
        return None;
    }
    let mut e = pingora_core::Error::explain(pingora_core::ErrorType::HTTPStatus(status), "retriable upstream status");
    e.set_retry(true);
    Some(e)
}

/// Decide whether an upstream response `status` should be retried instead
/// of forwarded; the backend-neutral core of `maybe_retry_response`.
///
/// A `true` result has already counted the retry, armed its backoff and,
/// under a configured policy, cleared the failed upstream for reselection.
pub(in crate::http) fn response_status_retry(ctx: &mut PingoraRequestCtx, status: u16) -> bool {
    let policy = ctx.retry_policy.clone().unwrap_or_else(legacy_default_policy);
    let outcome = retry::RetryOutcome::StatusCode(status);
    let decision = retry::should_retry(ctx, &policy, outcome, budget_state(ctx));
    match decision {
        retry::RetryDecision::Retry { backoff } => {
            ctx.retries += 1;
            ctx.pending_backoff = Some(backoff);
            // Legacy (unconfigured) policies keep the historical
            // retry-same-endpoint behavior; only operator-configured
            // policies opt into endpoint reselection.
            ctx.reselect_on_retry = policy.configured;
            if let Some(upstream) = ctx.upstream_for_retry.as_ref() {
                let addr = Arc::clone(&upstream.address);
                if !ctx.attempted_endpoints.iter().any(|e| e.as_ref() == addr.as_ref()) {
                    ctx.attempted_endpoints.push(addr);
                }
            }
            // Under reselection, release the failed endpoint's in-flight
            // counter and clear the saved upstream so upstream_peer picks an
            // alternate host. Legacy same-endpoint retries keep the saved
            // upstream (and its counter) for the next attempt.
            if policy.configured {
                clear_for_reselection(ctx);
            }
            debug!(
                status,
                retries = ctx.retries,
                max = policy.effective_max_retries(),
                ?backoff,
                "retrying after retriable response status"
            );
            true
        },
        retry::RetryDecision::DoNotRetry => false,
    }
}

/// The cluster counter the retry budget reads, when this request holds a
/// lease on one.
fn budget_state(ctx: &PingoraRequestCtx) -> Option<&praxis_core::retry::ClusterRetryState> {
    ctx.cluster_admission.as_deref().map(AdmissionLease::state)
}

/// Give the cluster admission slot and selected endpoint back, if still held.
///
/// Releasing a lease twice is a no-op, so this runs safely after a phase
/// that already released, and after one that was cancelled before it could.
pub(in crate::http) fn release_retry_state(ctx: &mut PingoraRequestCtx) {
    if let Some(lease) = ctx.cluster_admission.take()
        && lease.release()
        && ctx.filter_metadata.contains_key("lb.selected")
    {
        if let Some(endpoint_lease) = ctx.endpoint_lease.take() {
            endpoint_lease.release();
        } else if let (Some(reselector), Some(upstream)) = (
            ctx.endpoint_reselector.as_ref(),
            ctx.upstream_for_retry.as_ref().or(ctx.upstream.as_ref()),
        ) {
            reselector.release(&upstream.address);
        }
    }
}

/// Release the failed endpoint's in-flight counter and clear the saved
/// upstream so the next attempt reselects, keeping the SNI that attempt
/// presented for the reselected upstream to reuse.
fn clear_for_reselection(ctx: &mut PingoraRequestCtx) {
    let failed = ctx.upstream_for_retry.take();
    // Body hooks restore a copy here; it must not outlive the attempt's endpoint counter.
    ctx.upstream = None;
    if let Some(endpoint_lease) = ctx.endpoint_lease.take() {
        endpoint_lease.release();
    } else if let Some(upstream) = failed.as_ref()
        && let Some(reselector) = ctx.endpoint_reselector.as_ref()
    {
        reselector.release(&upstream.address);
    }
    ctx.prior_attempt_sni = failed
        .as_ref()
        .and_then(|upstream| upstream.tls.as_ref())
        .and_then(|tls| tls.sni())
        .map(Arc::from);
}

/// Record `result=exhausted` only when at least one retry was already attempted.
fn record_retry_exhausted_if_attempted(ctx: &PingoraRequestCtx, cluster: ::metrics::SharedString) {
    if ctx.retries > 0 {
        metrics::record_upstream_retry(cluster, metrics::RETRY_RESULT_EXHAUSTED);
    }
}

#[cfg(test)]
pub(in crate::http) mod deadline_tests {
    use std::time::Duration;

    use praxis_core::{config::RetryBudgetConfig, connectivity::Upstream, retry::ClusterRetryState};

    use super::*;

    /// A two-token budget with a single admitted request.
    pub(in crate::http) fn retry_context(delay: Duration) -> (Arc<ClusterRetryState>, Box<PingoraRequestCtx>) {
        let state = Arc::new(ClusterRetryState::new(Some(&RetryBudgetConfig {
            min_retries_per_second: 2,
            ..RetryBudgetConfig::default()
        })));
        let ctx = Box::new(PingoraRequestCtx {
            cluster_admission: AdmissionLease::claim(&state),
            pending_backoff: Some(delay),
            ..PingoraRequestCtx::default()
        });
        (state, ctx)
    }

    /// Occupy this runtime's sole blocking worker so an uncached lookup cannot finish.
    pub(in crate::http) fn pending_dns<F>(
        address: &'static str,
        resolve: impl FnOnce(Box<PingoraRequestCtx>) -> F,
    ) -> std::io::Result<()>
    where
        F: Future<Output = Box<PingoraRequestCtx>>,
    {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()?;
        let (release, wait) = tokio::sync::oneshot::channel::<()>();
        let _worker = runtime.spawn_blocking(move || wait.blocking_recv());
        let (state, mut ctx) = retry_context(Duration::ZERO);
        ctx.retries = 1;
        ctx.upstream = Some(Upstream {
            address: Arc::from(address),
            ..missing_port()
        });
        assert!(state.try_admit_retry());
        assert!(state.try_admit_retry());
        let ctx = runtime.block_on(async {
            let end = Instant::now() + Duration::from_millis(100);
            ctx.extensions.insert(GrpcDeadline::new(end, false, false));
            tokio::time::timeout(Duration::from_secs(2), resolve(ctx)).await
        })?;
        assert!(ctx.upstream_contacted && ctx.local_deadline_expired);
        assert_eq!(state.budget().available(), 1);
        drop(ctx);
        drop(release);
        Ok(())
    }

    /// Force synchronous resolution failure without a DNS dependency.
    fn missing_port() -> Upstream {
        Upstream {
            address: Arc::from("missing-port"),
            authority: None,
            base_path: None,
            connection: Arc::default(),
            tls: None,
        }
    }

    /// Advance just the marked request to its deadline after resolving a peer.
    struct ExpireOnResolution;

    /// Consume the marker at the dispatch check, never during the backoff.
    pub(super) fn expire_on_resolution(ctx: &mut PingoraRequestCtx) {
        if ctx.extensions.remove::<ExpireOnResolution>().is_some() {
            assert!(ctx.upstream_contacted, "resolution was attempted");
            ctx.extensions.insert(GrpcDeadline::new(Instant::now(), false, false));
        }
    }

    /// Exercise the resolution error with and without expiry at the dispatch check.
    pub(in crate::http) fn failed_resolution(run: impl Fn(bool, Box<PingoraRequestCtx>) -> Box<PingoraRequestCtx>) {
        for late in [false, true] {
            let (state, mut ctx) = retry_context(Duration::ZERO);
            ctx.retries = 1;
            ctx.upstream = Some(missing_port());
            assert!(state.try_admit_retry());
            assert!(state.try_admit_retry());
            if late {
                ctx.extensions.insert(ExpireOnResolution);
            }
            let ctx = run(late, ctx);
            assert!(ctx.extensions.get::<ExpireOnResolution>().is_none());
            assert!(ctx.upstream_contacted, "resolution was attempted");
            assert_eq!(ctx.local_deadline_expired, late);
            drop(ctx);
            assert_eq!(state.budget().available(), u64::from(late));
        }
    }

    #[test]
    fn expiry_refunds_a_retry_reservation_before_the_next_attempt() -> Result<(), String> {
        let (state, mut ctx) = retry_context(Duration::ZERO);
        ctx.pending_backoff = None;
        ctx.request_is_idempotent = true;
        ctx.retry_policy = Some(Arc::new(RetryPolicy {
            retriable_status_codes: vec![503.try_into()?],
            ..RetryPolicy::legacy_default()
        }));
        let end = Instant::now() + Duration::from_secs(60);
        ctx.extensions.insert(GrpcDeadline::new(end, false, false));
        assert!(state.try_admit_retry());
        assert!(response_status_retry(&mut ctx, 503));
        assert_eq!(state.budget().available(), 0);
        assert!(ctx.pending_backoff.is_some());
        ctx.extensions.insert(GrpcDeadline::new(Instant::now(), false, false));
        for _ in 0..2 {
            ctx.record_local_expiry();
            assert!(ctx.pending_backoff.is_none());
            assert_eq!(state.budget().available(), 1);
        }
        Ok(())
    }

    #[tokio::test]
    async fn expiry_refunds_an_admitted_retry_only_once() {
        let (state, mut ctx) = retry_context(Duration::ZERO);
        assert_eq!(state.active_requests(), 1);
        assert!(state.try_admit_retry());
        assert!(state.try_admit_retry());
        ctx.extensions.insert(GrpcDeadline::new(Instant::now(), false, false));
        for _ in 0..2 {
            assert!(
                wait_for_retry(&mut ctx, PingoraRequestCtx::record_local_expiry)
                    .await
                    .is_err()
            );
            assert_eq!(state.budget().available(), 1);
        }
        drop(ctx);
        assert_eq!(state.active_requests(), 0);
    }

    #[tokio::test]
    async fn expiry_refunds_a_retry_while_backoff_is_still_pending() {
        let (state, mut ctx) = retry_context(Duration::from_secs(60));
        assert!(state.try_admit_retry());
        assert!(state.try_admit_retry());
        {
            let mut wait = Box::pin(wait_for_retry(&mut ctx, PingoraRequestCtx::record_local_expiry));
            assert!(
                futures::poll!(&mut wait).is_pending(),
                "backoff must be pending before the deadline is armed"
            );
            assert_eq!(state.budget().available(), 0);
        }
        assert_eq!(ctx.pending_backoff, Some(Duration::from_secs(60)));
        let end = Instant::now() + Duration::from_millis(50);
        ctx.extensions.insert(GrpcDeadline::new(end, false, false));
        let wait = wait_for_retry(&mut ctx, PingoraRequestCtx::record_local_expiry);
        let result = tokio::time::timeout(Duration::from_secs(1), wait).await;
        assert!(matches!(result, Ok(Err(()))));
        assert!(ctx.local_deadline_expired);
        assert!(ctx.pending_backoff.is_none());
        drop(ctx);
        assert_eq!(state.budget().available(), 1);
    }

    #[tokio::test]
    async fn rpc_deadline_controls_the_entire_operation() {
        assert_eq!(within_grpc_deadline(None, std::future::ready(7)).await, Some(7));
        assert_eq!(
            within_grpc_deadline(Some(Instant::now()), std::future::ready(7)).await,
            None
        );
        let end = Instant::now().checked_add(Duration::from_millis(10));
        assert_eq!(within_grpc_deadline(end, std::future::pending::<u8>()).await, None);
    }
}
