// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Upstream peer selection: converts the filter pipeline's [`Upstream`] into a Pingora `HttpPeer`.
//!
//! [`Upstream`]: praxis_core::connectivity::Upstream

#[cfg(feature = "pingora")]
use std::net::SocketAddr;
#[cfg(any(test, feature = "test-support"))]
use std::sync::{
    Condvar, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::{sync::Arc, time::Instant};

#[cfg(feature = "pingora")]
use pingora_core::upstreams::peer::{HttpPeer, HttpUpstreamRequestPolicy};
use praxis_core::connectivity::Upstream;
#[cfg(feature = "pingora")]
use praxis_core::connectivity::{
    ConnectionOptions,
    dial::{Dial, DialPlan},
    peer::{self as peer_utils, AddressResolutionError},
};
use tracing::debug;

use super::super::context::PingoraRequestCtx;

// -----------------------------------------------------------------------------
// Test hooks
// -----------------------------------------------------------------------------

/// Test-only: when armed, upstream connect retries park until released.
#[cfg(any(test, feature = "test-support"))]
static UPSTREAM_RETRY_GATE_ARMED: AtomicBool = AtomicBool::new(false);
/// Park mutex for the test retry gate.
#[cfg(any(test, feature = "test-support"))]
static UPSTREAM_RETRY_GATE_PARK: Mutex<()> = Mutex::new(());
/// Condvar for the test retry gate.
#[cfg(any(test, feature = "test-support"))]
static UPSTREAM_RETRY_GATE_CV: Condvar = Condvar::new();
/// Serializes tests that arm the retry gate.
#[cfg(any(test, feature = "test-support"))]
static UPSTREAM_RETRY_GATE_TEST_LOCK: Mutex<()> = Mutex::new(());

/// Serializes integration tests that arm the upstream retry gate.
///
/// # Panics
///
/// Panics if the lock mutex is poisoned.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn lock_upstream_retry_gate_tests() -> std::sync::MutexGuard<'static, ()> {
    #[expect(clippy::expect_used, reason = "poisoned mutex is unrecoverable")]
    UPSTREAM_RETRY_GATE_TEST_LOCK
        .lock()
        .expect("upstream retry gate test lock")
}

/// Releases an armed upstream-retry wait (see [`arm_upstream_retry_gate`]).
///
/// The gate clears automatically on drop.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub struct UpstreamRetryGateRelease;

#[cfg(any(test, feature = "test-support"))]
impl Drop for UpstreamRetryGateRelease {
    fn drop(&mut self) {
        clear_upstream_retry_gate_wait();
    }
}

/// Clear the armed flag and wake parked retries.
#[cfg(any(test, feature = "test-support"))]
fn clear_upstream_retry_gate_wait() {
    UPSTREAM_RETRY_GATE_ARMED.store(false, Ordering::SeqCst);
    UPSTREAM_RETRY_GATE_CV.notify_all();
}

/// Arm the test gate that blocks upstream connect retries until released.
///
/// # Panics
///
/// Panics if the test-lock mutex is poisoned.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn arm_upstream_retry_gate() -> (std::sync::MutexGuard<'static, ()>, UpstreamRetryGateRelease) {
    let guard = lock_upstream_retry_gate_tests();
    UPSTREAM_RETRY_GATE_ARMED.store(true, Ordering::SeqCst);
    (guard, UpstreamRetryGateRelease)
}

/// Park a retry attempt while the test gate is armed.
#[cfg(any(test, feature = "test-support"))]
pub(super) fn wait_for_upstream_retry_gate(retries: u32) {
    if retries > 0 && UPSTREAM_RETRY_GATE_ARMED.load(Ordering::SeqCst) {
        #[expect(clippy::expect_used, reason = "poisoned mutex/condvar is unrecoverable")]
        {
            let mut park = UPSTREAM_RETRY_GATE_PARK.lock().expect("upstream retry gate park lock");
            while UPSTREAM_RETRY_GATE_ARMED.load(Ordering::SeqCst) {
                park = UPSTREAM_RETRY_GATE_CV.wait(park).expect("upstream retry gate wait");
            }
            drop(park);
        }
    }
}

// -----------------------------------------------------------------------------
// Execution/Conversion
// -----------------------------------------------------------------------------

/// Convert the pipeline's upstream selection into a Pingora `HttpPeer`.
///
/// On the first call, moves the upstream from `ctx.upstream` into
/// `ctx.upstream_for_retry` and borrows it. On retries with
/// `reselect_on_retry`, asks the `EndpointReselector` for an
/// alternate host (after applying any pending backoff).
#[cfg(feature = "pingora")]
pub(super) async fn execute(ctx: &mut PingoraRequestCtx) -> pingora_core::Result<Box<HttpPeer>> {
    let signal = ctx.overload.clone().filter(|signal| signal.is_enabled());
    super::retry_util::wait_for_retry(ctx, local_expiry).await?;
    let deadline = super::retry_util::request_deadline(ctx);
    let mut target = prepare_attempt(ctx)
        .map_err(|message| pingora_core::Error::explain(pingora_core::ErrorType::InternalError, message))?;
    let (mut connection, budget) = dial_options(target.upstream, signal.as_deref());
    let dial = match super::retry_util::race_deadline(deadline, resolve_upstream(&mut target, budget)).await {
        Some(Ok(dial)) => dial,
        Some(Err(error)) => return super::retry_util::check_deadline(ctx, local_expiry).and(Err(error)),
        None => return Err(local_expiry(ctx)),
    };
    if dial.remaining.is_zero() {
        super::retry_util::check_deadline(ctx, local_expiry)?;
        // A fallback approved just before its time ran out: a connect
        // started now would start after the deadline, so end the request.
        let message = "no connect time left to dial the next address";
        return Err(pingora_core::Error::explain(pingora_core::ErrorType::ConnectTimedout, message).into_up());
    }
    // The connect budget starts after DNS, but the request clock kept running.
    let remaining = deadline.map_or(dial.remaining, |end| end.saturating_duration_since(Instant::now()));
    Arc::make_mut(&mut connection).limit_connect_to(dial.remaining.min(remaining));
    let mut peer = peer_at(target.upstream, &connection, dial.address)?;
    observe_dial(ctx, remaining, &connection);
    // Checkout may reuse a connection without dispatching the retry.
    super::retry_util::check_time_left(ctx, local_expiry)?;
    // Mark when this dial's TCP connect completes, so a failure after it (in
    // the TLS handshake) is not taken for a dead address.
    let probe = ctx.tcp_connect_probe.insert(super::retry::TcpConnectProbe::default());
    peer.options.tracer = Some(probe.tracer());
    Ok(peer)
}

/// Scale the derived connect budget along with the explicit timeouts, so
/// the 10 s default also shrinks under pressure.
#[cfg(feature = "pingora")]
fn dial_options(
    upstream: &Upstream,
    signal: Option<&praxis_core::overload::Signal>,
) -> (Arc<ConnectionOptions>, std::time::Duration) {
    let mut connection = Arc::clone(&upstream.connection);
    let mut budget = connection.connect_budget();
    if let Some(signal) = signal {
        crate::overload::scale_connection(&mut connection, signal);
        budget = signal.scale_timeout(budget);
    }
    (connection, budget)
}

/// A fallback resamples the clock, so compare absolute deadlines before matching limits.
#[cfg(feature = "pingora")]
pub(super) fn observe_dial(ctx: &mut PingoraRequestCtx, remaining: std::time::Duration, opts: &ConnectionOptions) {
    let Some(end) = super::retry_util::request_deadline(ctx) else {
        return;
    };
    let fallback = ctx.dial_plan.as_ref().and_then(DialPlan::fallback_deadline);
    let capped = fallback.is_none_or(|at| at == end) && opts.total_connection_timeout == Some(remaining);
    ctx.extensions.insert(RequestDialBudget(
        capped.then_some(opts.connection_timeout == Some(remaining)),
    ));
}

/// Remember why the attempt stopped before handing the timeout to Pingora.
#[cfg(feature = "pingora")]
pub(super) fn local_expiry(ctx: &mut PingoraRequestCtx) -> Box<pingora_core::Error> {
    ctx.record_local_expiry();
    pingora_core::Error::explain(pingora_core::ErrorType::ConnectTimedout, "request deadline expired").into_up()
}

/// What one upstream attempt dials.
pub(in crate::http) struct AttemptTarget<'ctx> {
    /// Whether a hostname may resolve into a private or reserved range
    /// (`insecure_options.allow_private_upstreams` on the pinned pipeline).
    pub(in crate::http) allow_private: bool,

    /// The request's dial plan, built on the first dial of `upstream`.
    #[cfg(feature = "pingora")]
    plan: &'ctx mut Option<DialPlan>,

    /// The upstream this attempt connects to.
    pub(in crate::http) upstream: &'ctx Upstream,
}

#[cfg(feature = "pingora")]
impl AttemptTarget<'_> {
    /// The address this dial connects to, from the request's dial plan,
    /// which the first dial of an upstream builds from its checked addresses.
    ///
    /// A new attempt gets `budget`, counted from when its first dial starts,
    /// after any DNS resolution, as the dial's own connect timeouts are.
    ///
    /// # Errors
    ///
    /// Returns why the upstream has nothing to dial: its name did not
    /// resolve, or an answer was refused as private or reserved.
    pub(in crate::http) async fn dial(&mut self, budget: std::time::Duration) -> Result<Dial, AddressResolutionError> {
        if let Some(plan) = self
            .plan
            .as_mut()
            .filter(|plan| plan.belongs_to(&self.upstream.address))
        {
            return Ok(plan.next_dial(Instant::now(), budget));
        }
        let candidates = peer_utils::resolve_upstream_candidates(self.upstream, self.allow_private).await?;
        let plan = DialPlan::new(Arc::clone(&self.upstream.address), candidates)
            .ok_or_else(|| AddressResolutionError::Empty(self.upstream.address.to_string()))?;
        Ok(self.plan.insert(plan).next_dial(Instant::now(), budget))
    }
}

/// Choose and prepare the upstream for the next attempt: the backend-neutral
/// core of `execute`.
///
/// # Errors
///
/// Returns why there is nothing to dial: no upstream was selected.
#[expect(clippy::too_many_lines, reason = "retry orchestration reads clearer as one function")]
pub(in crate::http) fn prepare_attempt(ctx: &mut PingoraRequestCtx) -> Result<AttemptTarget<'_>, String> {
    if ctx.reselect_on_retry {
        ctx.reselect_on_retry = false;
        let prior_sni = ctx.prior_attempt_sni.take();
        if let Some(reselector) = ctx.endpoint_reselector.clone() {
            let health = ctx
                .pinned_pipeline
                .as_ref()
                .and_then(|p| p.health_registry())
                .and_then(|reg| ctx.cluster.as_deref().and_then(|c| reg.get(c)));
            if let Some(addr) = reselector.select_address(health, &ctx.attempted_endpoints) {
                debug!(upstream = %addr, "selected alternate host for retry");
                if !ctx.attempted_endpoints.iter().any(|e| e.as_ref() == addr.as_ref()) {
                    ctx.attempted_endpoints.push(Arc::clone(&addr));
                }
                ctx.selected_endpoint_index = Some(reselected_endpoint_index(health, &addr));
                ctx.endpoint_lease = Some(Arc::new(praxis_filter::EndpointLease::new(
                    Arc::clone(&reselector),
                    Arc::clone(&addr),
                )));
                let mut upstream = reselector.build_upstream(addr);
                carry_forward_sni(&mut upstream, prior_sni);
                apply_per_try_timeout(ctx, &mut upstream);
                ctx.upstream_for_retry = Some(upstream);
            } else {
                debug!("no alternate host available; reusing previous upstream if present");
            }
        }
    }

    ctx.upstream_connect_start = Some(Instant::now());

    if ctx.upstream_for_retry.is_none() {
        let mut upstream = ctx.upstream.take();
        if let Some(ref mut u) = upstream {
            apply_per_try_timeout(ctx, u);
        }
        ctx.upstream_for_retry = upstream;
    }

    if ctx.upstream_for_retry.is_some() {
        // Record that a peer was resolved for this attempt. Sticky for the
        // request: a later retry that clears upstream_for_retry to force
        // reselection must not erase the "upstream was contacted" signal that
        // response-phase health accounting relies on.
        ctx.upstream_contacted = true;
    }
    // Re-shrink the transport budget on every attempt: a retry reuses the
    // first attempt's upstream, whose timeouts were sized to the deadline as
    // it stood then, and would otherwise outlast it.
    if let Some(deadline) = ctx.extensions.get::<praxis_core::grpc::GrpcDeadline>().copied()
        && let Some(upstream) = ctx.upstream_for_retry.as_mut()
        && let Some(remaining) = deadline.remaining()
    {
        apply_grpc_deadline(remaining, upstream);
        #[cfg(feature = "pingora")]
        ctx.extensions.insert(GrpcDeadlineAttemptBudget(remaining));
    }

    let upstream = ctx.upstream_for_retry.as_ref().ok_or_else(|| {
        let cluster = &ctx.cluster;
        format!("no upstream selected (cluster: {cluster:?}); is a load_balancer configured?")
    })?;

    // `allow_private_upstreams` is carried on the pipeline pinned for this
    // request, so a hot reload that flips the flag applies with the swapped
    // pipeline and cannot change mid-request. An unpinned pipeline fails closed.
    let allow_private = ctx
        .pinned_pipeline
        .as_ref()
        .is_some_and(|pipeline| pipeline.allow_private_upstreams());

    Ok(AttemptTarget {
        allow_private,
        #[cfg(feature = "pingora")]
        plan: &mut ctx.dial_plan,
        upstream,
    })
}

/// Resolve the passive-health endpoint index for a reselected address.
///
/// Passive health records the final attempt's outcome against
/// `selected_endpoint_index`, so after reselection it must name the endpoint
/// that actually served the request, not the originally selected one.
/// Mirrors the `load_balancer`'s initial selection: `usize::MAX` (address not
/// in the registry) makes `record_passive_health` a no-op rather than
/// crediting or faulting the wrong index.
fn reselected_endpoint_index(health: Option<&praxis_core::health::ClusterHealthState>, addr: &str) -> usize {
    health.and_then(|h| h.endpoint_index(addr)).unwrap_or(usize::MAX)
}

/// Shrink this attempt's connection budget to what is left of the gRPC
/// deadline.
///
/// Runs after [`apply_per_try_timeout`] so a configured per-try timeout
/// can only tighten the deadline, never reach past it. Because
/// `upstream_peer` runs once per attempt against the same absolute
/// instant, each retry gets a smaller budget rather than restarting the
/// client's clock.
fn apply_grpc_deadline(remaining: std::time::Duration, upstream: &mut Upstream) {
    let opts = Arc::make_mut(&mut upstream.connection);
    opts.connection_timeout = Some(shorter(opts.connection_timeout, remaining));
    opts.total_connection_timeout = Some(shorter(opts.total_connection_timeout, remaining));
    opts.read_timeout = Some(shorter(opts.read_timeout, remaining));
    opts.write_timeout = Some(shorter(opts.write_timeout, remaining));
}

/// The absolute deadline's remaining budget when this attempt selected its
/// upstream. A phase timeout equal to this budget was capped by gRPC.
#[cfg(feature = "pingora")]
pub(super) struct GrpcDeadlineAttemptBudget(pub(super) std::time::Duration);

/// Present for a total timeout capped by the request deadline, true when TCP and TLS were capped too.
#[cfg(feature = "pingora")]
pub(super) struct RequestDialBudget(pub(super) Option<bool>);

/// The shorter of a configured timeout and the remaining deadline.
fn shorter(configured: Option<std::time::Duration>, remaining: std::time::Duration) -> std::time::Duration {
    configured.map_or(remaining, |configured| configured.min(remaining))
}

/// Keep the SNI the previous attempt presented when a reselected endpoint's
/// cluster TLS names none. The first selection fills a missing SNI from the
/// cluster authority or the request `Host`; without this the retry would
/// derive one from the new endpoint address and an SNI-routed upstream would
/// see a different name.
fn carry_forward_sni(upstream: &mut Upstream, prior_sni: Option<Arc<str>>) {
    if let Some(sni) = prior_sni
        && let Some(tls) = upstream.tls.as_mut()
        && tls.sni().is_none()
    {
        tls.set_sni(sni);
    }
}

/// Override connection/read timeouts with the policy's per-try timeout when set.
fn apply_per_try_timeout(ctx: &PingoraRequestCtx, upstream: &mut Upstream) {
    let Some(policy) = ctx.retry_policy.as_ref() else {
        return;
    };
    let Some(per_try_ms) = policy.per_try_timeout_ms else {
        return;
    };
    let opts = Arc::make_mut(&mut upstream.connection);
    let timeout = std::time::Duration::from_millis(per_try_ms);
    opts.connection_timeout = Some(timeout);
    opts.total_connection_timeout = Some(timeout);
    opts.read_timeout = Some(timeout);
    opts.write_timeout = Some(timeout);
}

/// Build an [`HttpPeer`] dialing `addr` with the upstream's TLS/SNI config
/// and the connection `options` of this dial.
///
/// TLS certificates are already pre-parsed in the [`CachedClusterTls`]
/// attached to the upstream, so this performs no filesystem I/O.
///
/// When `sni` is `None`, derives it from the upstream address: a hostname
/// endpoint is verified by name, an IP endpoint by its certificate's IP SAN.
/// A TLS upstream that ends up with no name at all is refused with a
/// connect error instead of being dialed.
///
/// [`HttpPeer`]: pingora_core::upstreams::peer::HttpPeer
/// [`CachedClusterTls`]: praxis_tls::CachedClusterTls
#[cfg(feature = "pingora")]
fn peer_at(upstream: &Upstream, options: &ConnectionOptions, addr: SocketAddr) -> pingora_core::Result<Box<HttpPeer>> {
    let tls_enabled = upstream.tls.is_some();
    let sni = upstream
        .tls
        .as_ref()
        .map(|tls| peer_utils::tls_server_name(tls, &upstream.address))
        .transpose()
        .map_err(|error| pingora_core::Error::explain(pingora_core::ErrorType::ConnectError, error.to_string()))?
        .unwrap_or_default();

    let mut peer = HttpPeer::new(addr, tls_enabled, sni);
    // Pingora 0.9.0 sanitizes the upstream request (removing headers a client
    // nominated in `Connection`) *before* our `upstream_request_filter` runs, and
    // its protected set omits RFC 7239 `Forwarded` — so a client sending
    // `Connection: forwarded` would strip the proxy-injected Forwarded header.
    // `preserve()` disables that pass, keeping Praxis's own hop-by-hop and
    // Connection-token stripping (which protects `forwarded`, `x-forwarded-*`,
    // `host`, ...) as the sole authority, as it was before the 0.9.0 bump.
    peer.options.http_upstream_request_policy = HttpUpstreamRequestPolicy::preserve();
    peer_utils::apply_connection_options(&mut peer, options);

    if let Some(tls) = &upstream.tls {
        peer_utils::apply_cached_tls(&mut peer, tls, &upstream.address)
            .map_err(|error| pingora_core::Error::explain(pingora_core::ErrorType::ConnectError, error))?;
    }

    Ok(Box::new(peer))
}

// -----------------------------------------------------------------------------
// Resolution
// -----------------------------------------------------------------------------

/// Resolve the attempt's next address to dial ([`AttemptTarget::dial`])
/// with caching and a private/reserved-range check.
///
/// Tries direct [`SocketAddr`] parsing first. For hostname addresses,
/// checks a process-wide cache (60 s TTL) before falling back to DNS
/// via [`spawn_blocking`].
///
/// When DNS returns multiple records, prefers IPv4 to avoid
/// connectivity issues in dual-stack environments.
///
/// A resolved (as opposed to literal) address in a private or reserved
/// range is rejected unless `allow_private` is set or the host is trusted, the
/// runtime half of the DNS-rebinding / SSRF control. The check runs per request,
/// so a cached answer is re-validated rather than trusted for its TTL.
///
/// [`SocketAddr`]: std::net::SocketAddr
/// [`spawn_blocking`]: tokio::task::spawn_blocking
#[cfg(feature = "pingora")]
async fn resolve_upstream(target: &mut AttemptTarget<'_>, budget: std::time::Duration) -> pingora_core::Result<Dial> {
    target.dial(budget).await.map_err(|error| resolution_error(&error))
}

/// The Pingora error for an upstream that has nothing to dial.
#[cfg(feature = "pingora")]
fn resolution_error(error: &AddressResolutionError) -> Box<pingora_core::Error> {
    // A refused private/reserved address is an upstream reachability
    // verdict, not a proxy fault, so it surfaces as 502 rather than the 500
    // every other resolution failure maps to.
    let etype = match error {
        AddressResolutionError::PrivateAddress { .. } | AddressResolutionError::UntrustedRange { .. } => {
            pingora_core::ErrorType::ConnectError
        },
        _ => pingora_core::ErrorType::InternalError,
    };
    pingora_core::Error::explain(etype, error.to_string())
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[cfg(feature = "pingora")]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::field_reassign_with_default,
    clippy::too_many_lines,
    clippy::significant_drop_tightening,
    clippy::print_stderr,
    reason = "tests"
)]
mod tests {
    use praxis_tls::{CachedClusterTls, ClusterTls};

    use super::*;

    #[test]
    fn pending_dns_expires_before_checkout() -> std::io::Result<()> {
        super::super::retry_util::deadline_tests::pending_dns("127.0.021:80", |mut ctx| async {
            let error = execute(&mut ctx).await.unwrap_err();
            assert_eq!(error.etype(), &pingora_core::ErrorType::ConnectTimedout);
            assert!(ctx.dial_plan.is_none());
            ctx
        })
    }

    #[test]
    fn late_resolution_error_refunds_the_retry() {
        use futures::FutureExt as _;

        crate::http::pingora::handler::retry_util::deadline_tests::failed_resolution(|late, ctx| {
            let mut ctx = ctx;
            let error = execute(&mut ctx).now_or_never().unwrap().unwrap_err();
            let expected = if late {
                pingora_core::ErrorType::ConnectTimedout
            } else {
                pingora_core::ErrorType::InternalError
            };
            assert_eq!(error.etype(), &expected);
            ctx
        });
    }

    #[test]
    fn grpc_deadline_caps_each_phase_and_preserves_shorter_limits() {
        let mut upstream = make_upstream("127.0.0.1:9090");
        let opts = Arc::make_mut(&mut upstream.connection);
        opts.connection_timeout = Some(std::time::Duration::from_millis(10));
        opts.total_connection_timeout = Some(std::time::Duration::from_secs(1));
        opts.read_timeout = Some(std::time::Duration::from_millis(10));
        let budget = std::time::Duration::from_millis(100);
        apply_grpc_deadline(budget, &mut upstream);
        let opts = &upstream.connection;

        assert_eq!(opts.connection_timeout, Some(std::time::Duration::from_millis(10)));
        assert_eq!(opts.total_connection_timeout, Some(budget));
        assert_eq!(opts.read_timeout, Some(std::time::Duration::from_millis(10)));
        assert_eq!(opts.write_timeout, Some(budget));
    }

    /// The downstream `Host` every load-balanced test request carries.
    const CLIENT_HOST: &str = "client.example.com";

    #[test]
    fn reselected_upstream_keeps_the_previous_attempts_sni() {
        let mut reselected = tls_upstream("10.0.0.2:443", None);

        carry_forward_sni(&mut reselected, Some(Arc::from("api.example.com")));

        assert_eq!(
            reselected.tls.as_ref().and_then(|t| t.sni()),
            Some("api.example.com"),
            "a retry must present the same SNI as the first attempt"
        );
    }

    #[test]
    fn reselected_upstream_keeps_an_explicit_cluster_sni() {
        let mut reselected = tls_upstream("10.0.0.2:443", Some("configured.example.com"));

        carry_forward_sni(&mut reselected, Some(Arc::from("from-host.example.com")));

        assert_eq!(
            reselected.tls.as_ref().and_then(|t| t.sni()),
            Some("configured.example.com"),
            "an SNI set in the cluster config must win over the carried one"
        );
    }

    #[tokio::test]
    async fn connect_failure_retry_keeps_the_host_derived_sni() {
        let [first, retry] = sni_across_reselection(&["tls: {}"], fail_connect).await;

        assert_eq!(first, CLIENT_HOST, "the first attempt should take its SNI from Host");
        assert_eq!(
            retry, CLIENT_HOST,
            "a retry to a reselected IP endpoint must keep the Host-derived SNI, not drop it"
        );
    }

    #[tokio::test]
    async fn status_retry_keeps_the_host_derived_sni() {
        let [first, retry] = sni_across_reselection(&["tls: {}"], fail_with_503).await;

        assert_eq!(first, CLIENT_HOST, "the first attempt should take its SNI from Host");
        assert_eq!(
            retry, CLIENT_HOST,
            "a 5xx retry to a reselected IP endpoint must keep the Host-derived SNI"
        );
    }

    #[tokio::test]
    async fn reselected_retry_keeps_the_fixed_authority_as_sni() {
        let settings = ["http: { authority: \"api.internal.example:8443\" }", "tls: {}"];
        let [first, retry] = sni_across_reselection(&settings, fail_connect).await;

        assert_eq!(
            first, "api.internal.example",
            "the fixed authority should win over Host for the first attempt's SNI"
        );
        assert_eq!(
            retry, "api.internal.example",
            "a retry must keep the fixed authority's name, not fall back to the endpoint address"
        );
    }

    #[tokio::test]
    async fn reselected_retry_keeps_an_explicit_cluster_sni() {
        let [first, retry] = sni_across_reselection(&["tls: { sni: configured.example.com }"], fail_connect).await;

        assert_eq!(
            first, "configured.example.com",
            "tls.sni should win on the first attempt"
        );
        assert_eq!(retry, "configured.example.com", "tls.sni should win on the retry too");
    }

    #[tokio::test]
    async fn reselected_peer_presents_its_own_sni_when_authority_follows_the_endpoint() {
        for host in ["alpha.reselect-sni.test", "beta.reselect-sni.test"] {
            peer_utils::seed_dns(host, &[std::net::IpAddr::from([127, 0, 0, 1])]);
        }
        let mut ctx = load_balanced_ctx(
            r#"["alpha.reselect-sni.test:443", "beta.reselect-sni.test:443"]"#,
            &["http: { authority: { from: endpoint } }", "tls: {}"],
        )
        .await;

        let first = execute(&mut ctx).await.expect("first attempt should build a peer");
        let first_address = Arc::clone(&ctx.upstream_for_retry.as_ref().unwrap().address);
        assert_eq!(
            first.sni,
            peer_utils::derive_sni(&first_address),
            "the first attempt should present its endpoint's name, not the downstream Host"
        );

        fail_connect(&mut ctx);
        assert!(
            ctx.prior_attempt_sni.is_none(),
            "an endpoint-derived SNI is not resolved up front, so there is nothing to carry"
        );
        let retry = execute(&mut ctx).await.expect("the retry should build a peer");
        let retry_address = Arc::clone(&ctx.upstream_for_retry.as_ref().unwrap().address);
        assert_ne!(
            retry_address, first_address,
            "the retry should reselect the other endpoint"
        );
        assert_eq!(
            retry.sni,
            peer_utils::derive_sni(&retry_address),
            "a reselected endpoint must present its own name, not carry the first attempt's SNI forward"
        );
    }

    #[tokio::test]
    async fn valid_address_builds_peer() {
        assert!(
            build_peer(&make_upstream("127.0.0.1:8080"), false).await.is_ok(),
            "valid address should build peer"
        );
    }

    #[tokio::test]
    async fn build_peer_with_tls_enabled() {
        let tls = ClusterTls {
            sni: Some("api.example.com".to_owned()),
            ..ClusterTls::default()
        };
        let upstream = Upstream {
            address: Arc::from("127.0.0.1:8443"),
            authority: None,
            base_path: None,
            connection: Arc::new(ConnectionOptions::default()),
            tls: Some(CachedClusterTls::try_from_config(&tls).unwrap()),
        };
        let peer = build_peer(&upstream, false).await.expect("should build TLS peer");
        assert!(!peer.sni.is_empty(), "TLS peer should have a non-empty SNI");
        assert_eq!(peer.sni, "api.example.com", "peer SNI should match configured value");
    }

    #[test]
    fn sni_not_set_with_hostname_address_derives_sni() {
        let sni = peer_utils::derive_sni("backend.example.com:8443");
        assert_eq!(
            sni, "backend.example.com",
            "SNI should be derived from hostname address"
        );
    }

    #[tokio::test]
    async fn build_peer_names_an_ip_endpoint_by_its_ip() {
        let upstream = tls_upstream("127.0.0.1:8443", None);
        let peer = build_peer(&upstream, false).await.expect("should build TLS peer");
        assert_eq!(
            peer.sni, "127.0.0.1",
            "an IP endpoint without tls.sni should be verified against its IP SAN"
        );
    }

    #[tokio::test]
    async fn build_peer_refuses_a_tls_peer_with_no_server_name() {
        let upstream = tls_upstream("127.0.0.1:8443", Some(""));
        let err = build_peer(&upstream, false)
            .await
            .expect_err("a TLS peer with an empty name must not be built");
        assert_eq!(
            err.etype(),
            &pingora_core::ErrorType::ConnectError,
            "the refusal should surface as a connect error (502)"
        );
        assert!(
            err.to_string().contains("no server name"),
            "the error should say why the peer was refused: {err}"
        );
    }

    #[tokio::test]
    async fn build_peer_without_tls() {
        let upstream = Upstream {
            address: Arc::from("127.0.0.1:8080"),
            authority: None,
            base_path: None,
            connection: Arc::new(ConnectionOptions::default()),
            tls: None,
        };
        let peer = build_peer(&upstream, false).await.expect("should build plain peer");
        assert_eq!(peer.sni, "", "plain peer should have empty SNI");
    }

    #[tokio::test]
    async fn build_peer_with_tls_verify_disabled() {
        let tls = ClusterTls {
            sni: Some("self-signed.local".to_owned()),
            verify: false,
            ..ClusterTls::default()
        };
        let upstream = Upstream {
            address: Arc::from("127.0.0.1:8443"),
            authority: None,
            base_path: None,
            connection: Arc::new(ConnectionOptions::default()),
            tls: Some(CachedClusterTls::try_from_config(&tls).unwrap()),
        };
        let peer = build_peer(&upstream, false)
            .await
            .expect("should build peer with verification disabled");
        assert!(
            !peer.options.verify_cert,
            "verify_cert should be false when verify is disabled"
        );
        assert!(
            !peer.options.verify_hostname,
            "verify_hostname should be false when verify is disabled"
        );
    }

    #[tokio::test]
    async fn build_peer_with_tls_verify_enabled() {
        let tls = ClusterTls {
            sni: Some("api.example.com".to_owned()),
            ..ClusterTls::default()
        };
        let upstream = Upstream {
            address: Arc::from("127.0.0.1:8443"),
            authority: None,
            base_path: None,
            connection: Arc::new(ConnectionOptions::default()),
            tls: Some(CachedClusterTls::try_from_config(&tls).unwrap()),
        };
        let peer = build_peer(&upstream, false)
            .await
            .expect("should build peer with verification enabled");
        assert!(
            peer.options.verify_cert,
            "verify_cert should be true (default) when verify is enabled"
        );
        assert!(
            peer.options.verify_hostname,
            "verify_hostname should be true (default) when verify is enabled"
        );
    }

    #[tokio::test]
    async fn resolve_address_parses_socket_addr() {
        let addr = resolve_first(&make_upstream("127.0.0.1:8080"), false)
            .await
            .expect("socket addr should parse");
        assert_eq!(addr.port(), 8080, "port should match");
    }

    #[tokio::test]
    async fn resolve_address_resolves_localhost() {
        if !localhost_resolution_available() {
            eprintln!("skipping: localhost did not resolve in this environment");
            return;
        }
        let addr = resolve_first(&make_upstream("localhost:8080"), true)
            .await
            .expect("localhost should resolve");
        assert_eq!(addr.port(), 8080, "port should match");
    }

    #[tokio::test]
    async fn resolve_address_fails_for_no_port() {
        assert!(
            resolve_first(&make_upstream("127.0.0.1"), false).await.is_err(),
            "address without port should return error"
        );
    }

    #[tokio::test]
    async fn hostname_address_builds_peer() {
        if !localhost_resolution_available() {
            eprintln!("skipping: localhost did not resolve in this environment");
            return;
        }
        assert!(
            build_peer(&make_upstream("localhost:8080"), true).await.is_ok(),
            "hostname address should build peer via DNS resolution"
        );
    }

    #[tokio::test]
    async fn build_peer_rejects_hostname_resolving_to_private_address() {
        if !localhost_resolution_available() {
            eprintln!("skipping: localhost did not resolve in this environment");
            return;
        }
        let err = build_peer(&make_upstream("localhost:8080"), false)
            .await
            .expect_err("a hostname resolving to loopback must be refused by default");
        let message = err.to_string();
        assert!(
            message.contains("private/reserved IP address"),
            "the error must explain the SSRF rejection: {message}"
        );
        assert!(
            message.contains("allow_private_upstreams"),
            "the error must name the override flag: {message}"
        );
    }

    #[tokio::test]
    async fn execute_rejects_private_upstream_without_pinned_override() {
        if !localhost_resolution_available() {
            eprintln!("skipping: localhost did not resolve in this environment");
            return;
        }
        let mut ctx = PingoraRequestCtx::default();
        ctx.upstream = Some(make_upstream("localhost:8080"));
        let err = execute(&mut ctx)
            .await
            .expect_err("an unconfigured pipeline must not permit private upstreams");
        assert!(
            err.to_string().contains("private/reserved IP address"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn execute_allows_private_upstream_when_pipeline_permits_it() {
        if !localhost_resolution_available() {
            eprintln!("skipping: localhost did not resolve in this environment");
            return;
        }
        let mut pipeline =
            praxis_filter::FilterPipeline::build(&mut [], &praxis_filter::FilterRegistry::with_builtins())
                .expect("an empty pipeline should build");
        pipeline.set_allow_private_upstreams(true);

        let mut ctx = PingoraRequestCtx::default();
        ctx.pinned_pipeline = Some(Arc::new(pipeline));
        ctx.upstream = Some(make_upstream("localhost:8080"));
        execute(&mut ctx)
            .await
            .expect("allow_private_upstreams must permit a loopback resolution");
    }

    #[tokio::test]
    async fn every_dial_tracks_its_own_tcp_connect() {
        let mut ctx = ctx_dialing(
            "probe.fallback.test:8080",
            &["10.0.0.1", "10.0.0.2"],
            ConnectionOptions::default(),
        );

        let first = execute(&mut ctx).await.unwrap();
        first
            .options
            .tracer
            .as_ref()
            .expect("the dial carries a probe")
            .0
            .on_connected();
        assert!(
            ctx.tcp_connect_probe
                .as_ref()
                .is_some_and(super::super::retry::TcpConnectProbe::connected),
            "the peer's tracer marks the request's probe"
        );

        assert!(super::super::retry_util::fall_back_to_next_address(&mut ctx));
        let second = execute(&mut ctx).await.unwrap();
        assert!(second.options.tracer.is_some());
        assert!(
            !ctx.tcp_connect_probe.as_ref().unwrap().connected(),
            "the next dial starts unconnected"
        );
    }

    #[tokio::test]
    async fn a_refused_address_falls_back_to_the_next_without_a_retry() {
        let connection = ConnectionOptions {
            connection_timeout: Some(std::time::Duration::from_secs(1)),
            total_connection_timeout: Some(std::time::Duration::from_secs(5)),
            ..ConnectionOptions::default()
        };
        let mut ctx = ctx_dialing("refused.fallback.test:8080", &["10.0.0.1", "10.0.0.2"], connection);

        let first = execute(&mut ctx).await.expect("the first address should build a peer");
        assert_eq!(first._address.to_string(), "10.0.0.1:8080");
        assert_eq!(
            first.options.total_connection_timeout,
            Some(std::time::Duration::from_secs(5)),
            "the first dial gets the whole budget, the configured total"
        );
        assert_eq!(
            first.options.connection_timeout,
            Some(std::time::Duration::from_secs(1))
        );

        assert!(
            super::super::retry_util::fall_back_to_next_address(&mut ctx),
            "a refused first address falls back to the second"
        );
        let second = execute(&mut ctx).await.expect("the second address should build a peer");
        assert_eq!(second._address.to_string(), "10.0.0.2:8080");
        assert!(
            second
                .options
                .total_connection_timeout
                .is_some_and(|total| total <= std::time::Duration::from_secs(5)),
            "the second dial gets what is left of the attempt's budget"
        );
        assert_eq!(
            second.options.connection_timeout,
            Some(std::time::Duration::from_secs(1)),
            "the shorter TCP connect timeout still applies"
        );
        assert_eq!(ctx.retries, 0, "a fallback is not a retry");
        assert!(ctx.pending_backoff.is_none(), "a fallback waits no backoff");

        assert!(
            !super::super::retry_util::fall_back_to_next_address(&mut ctx),
            "the attempt stops after the last address"
        );
    }

    #[tokio::test]
    async fn every_address_of_a_tls_name_presents_the_name() {
        let mut ctx = ctx_dialing(
            "tls.fallback.test:443",
            &["10.0.0.3", "10.0.0.4"],
            ConnectionOptions::default(),
        );
        ctx.upstream.as_mut().unwrap().tls = tls_upstream("tls.fallback.test:443", None).tls;

        let first = execute(&mut ctx).await.unwrap();
        assert!(super::super::retry_util::fall_back_to_next_address(&mut ctx));
        let second = execute(&mut ctx).await.unwrap();

        assert_eq!(second._address.to_string(), "10.0.0.4:443");
        assert_eq!(first.sni, "tls.fallback.test");
        assert_eq!(second.sni, "tls.fallback.test", "the fallback verifies the same name");
    }

    #[tokio::test]
    async fn an_unreplayable_streamed_body_does_not_fall_back() {
        let mut ctx = ctx_dialing(
            "stream.fallback.test:80",
            &["10.0.0.5", "10.0.0.6"],
            ConnectionOptions::default(),
        );
        execute(&mut ctx).await.unwrap();
        ctx.streaming_request_writer_ran = true;

        assert!(
            !super::super::retry_util::fall_back_to_next_address(&mut ctx),
            "a streamed writer's output that was not kept cannot be replayed to the next address"
        );
    }

    #[tokio::test]
    async fn fallback_dials_share_the_overload_scaled_budget() {
        let configured = std::time::Duration::from_secs(5);
        let connection = ConnectionOptions {
            connection_timeout: Some(configured),
            total_connection_timeout: Some(configured),
            ..ConnectionOptions::default()
        };
        let mut ctx = ctx_dialing("overload.fallback.test:80", &["10.0.0.12", "10.0.0.13"], connection);
        let signal = Arc::new(praxis_core::overload::Signal::default());
        signal.update(praxis_core::overload::EngagedActions::default(), 1.0);
        let scaled = signal.scale_timeout(configured);
        ctx.overload = Some(signal);

        let first = execute(&mut ctx).await.unwrap();
        assert_eq!(
            first.options.total_connection_timeout,
            Some(scaled),
            "pressure shortens the first dial"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        assert!(super::super::retry_util::fall_back_to_next_address(&mut ctx));
        let second = execute(&mut ctx).await.unwrap();

        assert!(
            second
                .options
                .total_connection_timeout
                .is_some_and(|total| total < scaled),
            "the fallback gets what is left of the scaled budget, not of the configured one: {:?}",
            second.options.total_connection_timeout
        );
    }

    #[tokio::test]
    async fn an_upstream_without_connect_timeouts_dials_within_the_default_budget() {
        let mut ctx = ctx_dialing(
            "default.fallback.test:80",
            &["10.0.0.14", "10.0.0.15"],
            ConnectionOptions::default(),
        );

        let first = execute(&mut ctx).await.unwrap();
        let budget = ConnectionOptions::default().connect_budget();
        assert_eq!(
            first.options.connection_timeout,
            Some(budget),
            "the first TCP connect no longer waits for the operating system"
        );
        assert_eq!(
            first.options.total_connection_timeout,
            Some(budget),
            "the TCP and TLS handshakes share the budget"
        );
    }

    #[tokio::test]
    async fn overload_scales_the_default_budget() {
        let mut ctx = ctx_dialing(
            "overload-default.fallback.test:80",
            &["10.0.0.16", "10.0.0.17"],
            ConnectionOptions {
                connection_timeout: Some(std::time::Duration::from_secs(3)),
                ..ConnectionOptions::default()
            },
        );
        let signal = Arc::new(praxis_core::overload::Signal::default());
        signal.update(praxis_core::overload::EngagedActions::default(), 1.0);
        let scaled = signal.scale_timeout(ConnectionOptions::default().connect_budget());
        ctx.overload = Some(signal);

        let first = execute(&mut ctx).await.unwrap();
        assert!(scaled < std::time::Duration::from_secs(10), "{scaled:?}");
        assert_eq!(
            first.options.total_connection_timeout,
            Some(scaled),
            "the 10 s default budget shrinks under pressure as the configured timeouts do"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        assert!(super::super::retry_util::fall_back_to_next_address(&mut ctx));
        let second = execute(&mut ctx).await.unwrap();
        assert!(
            second
                .options
                .total_connection_timeout
                .is_some_and(|total| total < scaled),
            "the fallback gets what is left of the scaled default: {:?}",
            second.options.total_connection_timeout
        );
    }

    #[tokio::test]
    async fn a_policy_retry_starts_again_at_the_first_address() {
        let mut ctx = ctx_dialing(
            "retry.fallback.test:80",
            &["10.0.0.10", "10.0.0.11"],
            ConnectionOptions::default(),
        );
        execute(&mut ctx).await.unwrap();
        assert!(super::super::retry_util::fall_back_to_next_address(&mut ctx));
        execute(&mut ctx).await.unwrap();
        assert!(
            !super::super::retry_util::fall_back_to_next_address(&mut ctx),
            "both addresses were dialed"
        );

        let retry = execute(&mut ctx).await.unwrap();
        assert_eq!(
            retry._address.to_string(),
            "10.0.0.10:80",
            "the retry policy's next attempt starts over"
        );
        assert_eq!(
            retry.options.total_connection_timeout,
            Some(ConnectionOptions::default().connect_budget()),
            "with a fresh budget"
        );
    }

    #[tokio::test]
    async fn expired_grpc_call_never_selects_a_peer() {
        for propagate in [false, true] {
            let mut ctx = PingoraRequestCtx::default();
            ctx.upstream_for_retry = Some(make_upstream("127.0.0.1:9090"));
            ctx.extensions
                .insert(praxis_core::grpc::GrpcDeadline::new(Instant::now(), false, propagate));
            let err = execute(&mut ctx).await.unwrap_err();
            assert_eq!(err.etype(), &pingora_core::ErrorType::ConnectTimedout);
            assert!(!ctx.upstream_contacted);
        }
    }

    #[tokio::test]
    async fn request_deadline_bounds_the_retry_sleep() {
        use std::time::Duration;
        let mut ctx = PingoraRequestCtx::default();
        ctx.retry_policy = Some(Arc::new(praxis_core::config::RetryPolicy {
            request_timeout_ms: Some(10),
            ..praxis_core::config::RetryPolicy::legacy_default()
        }));
        ctx.pending_backoff = Some(Duration::from_secs(60));
        let result = tokio::time::timeout(Duration::from_secs(2), execute(&mut ctx))
            .await
            .unwrap();
        assert_eq!(result.unwrap_err().etype(), &pingora_core::ErrorType::ConnectTimedout);
        assert!(!ctx.upstream_contacted);
        assert!(ctx.pending_backoff.is_none());
    }

    #[tokio::test]
    async fn no_fallback_after_the_request_timeout() {
        let mut ctx = ctx_dialing(
            "late.fallback.test:80",
            &["10.0.0.18", "10.0.0.19"],
            ConnectionOptions::default(),
        );
        ctx.retry_policy = Some(Arc::new(praxis_core::config::RetryPolicy {
            max_retries: Some(0),
            request_timeout_ms: Some(50),
            ..praxis_core::config::RetryPolicy::legacy_default()
        }));
        execute(&mut ctx).await.unwrap();
        ctx.request_start = Instant::now() - std::time::Duration::from_millis(100);

        assert!(
            !super::super::retry_util::fall_back_to_next_address(&mut ctx),
            "the connect budget lasts, but the request's time is up"
        );
    }

    #[tokio::test]
    async fn first_dial_uses_the_request_budget_left_after_resolution() {
        use std::time::Duration;

        let mut ctx = ctx_dialing("first.deadline.test:80", &["10.0.0.20"], ConnectionOptions::default());
        ctx.retry_policy = Some(Arc::new(praxis_core::config::RetryPolicy {
            request_timeout_ms: Some(5_000),
            ..praxis_core::config::RetryPolicy::legacy_default()
        }));
        ctx.request_start = Instant::now().checked_sub(Duration::from_secs(3)).unwrap();
        let end = Instant::now().checked_add(Duration::from_secs(10)).unwrap();
        ctx.extensions
            .insert(praxis_core::grpc::GrpcDeadline::new(end, false, false));

        let peer = execute(&mut ctx).await.unwrap();
        let total = peer.options.total_connection_timeout.unwrap();
        assert!(total <= Duration::from_secs(2), "only two seconds remain: {total:?}");
        assert_eq!(peer.options.connection_timeout, Some(total));
        assert_eq!(ctx.extensions.get::<RequestDialBudget>().unwrap().0, Some(true));
    }

    #[tokio::test]
    async fn fallback_dial_attributes_only_the_grpc_cap_to_local_expiry() {
        use std::time::Duration;

        for (connect, total, capped) in [(None, None, true), (Some(1), None, false), (None, Some(1), false)] {
            let options = ConnectionOptions {
                connection_timeout: connect.map(Duration::from_secs),
                total_connection_timeout: total.map(Duration::from_secs),
                ..ConnectionOptions::default()
            };
            let mut ctx = ctx_dialing("rpc.fallback.test:80", &["10.0.0.20", "10.0.0.21"], options);
            let end = Instant::now().checked_add(Duration::from_secs(10)).unwrap();
            ctx.extensions
                .insert(praxis_core::grpc::GrpcDeadline::new(end, false, false));
            execute(&mut ctx).await.unwrap();
            let first = ctx.extensions.get::<RequestDialBudget>().unwrap().0;
            assert_eq!(first, total.is_none().then_some(capped), "first dial");
            assert!(super::super::retry_util::fall_back_to_next_address(&mut ctx));
            execute(&mut ctx).await.unwrap();
            let cap = ctx.extensions.get::<RequestDialBudget>().unwrap().0;
            assert_eq!(
                cap,
                total.is_none().then_some(capped),
                "connect {connect:?}, total {total:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_fallback_dial_ends_by_the_request_timeout() {
        let mut ctx = ctx_dialing(
            "timed.fallback.test:80",
            &["10.0.0.20", "10.0.0.21"],
            ConnectionOptions::default(),
        );
        let timeout = std::time::Duration::from_millis(500);
        ctx.retry_policy = Some(Arc::new(praxis_core::config::RetryPolicy {
            request_timeout_ms: Some(500),
            ..praxis_core::config::RetryPolicy::legacy_default()
        }));
        execute(&mut ctx).await.unwrap();
        assert!(super::super::retry_util::fall_back_to_next_address(&mut ctx));
        let second = execute(&mut ctx).await.unwrap();

        for limit in [
            second.options.connection_timeout,
            second.options.total_connection_timeout,
        ] {
            assert!(
                limit.is_some_and(|limit| limit <= timeout),
                "the fallback gets what is left of the request, not the 10 s budget: {limit:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_fallback_whose_time_runs_out_before_it_dials_ends_the_request() {
        let mut ctx = ctx_dialing(
            "spent.fallback.test:80",
            &["10.0.0.24", "10.0.0.25"],
            ConnectionOptions::default(),
        );
        ctx.retry_policy = Some(Arc::new(praxis_core::config::RetryPolicy {
            request_timeout_ms: Some(50),
            ..praxis_core::config::RetryPolicy::legacy_default()
        }));
        execute(&mut ctx).await.unwrap();
        assert!(
            super::super::retry_util::fall_back_to_next_address(&mut ctx),
            "the request still has time when the fallback is approved"
        );
        tokio::time::sleep(std::time::Duration::from_millis(60)).await;

        let err = execute(&mut ctx)
            .await
            .expect_err("a dial with no time left must not start");
        assert_eq!(err.etype(), &pingora_core::ErrorType::ConnectTimedout, "{err}");
        assert!(!err.retry(), "the request ends: no other address, no other attempt");
    }

    #[tokio::test]
    async fn no_fallback_after_the_grpc_deadline() {
        let mut ctx = ctx_dialing(
            "grpc.fallback.test:80",
            &["10.0.0.22", "10.0.0.23"],
            ConnectionOptions::default(),
        );
        execute(&mut ctx).await.unwrap();
        let expired = Instant::now() - std::time::Duration::from_millis(1);
        ctx.extensions
            .insert(praxis_core::grpc::GrpcDeadline::new(expired, false, false));

        assert!(
            !super::super::retry_util::fall_back_to_next_address(&mut ctx),
            "the connect budget lasts, but the client's deadline has passed"
        );
    }

    #[test]
    fn no_dial_plan_means_no_fallback() {
        let mut ctx = PingoraRequestCtx::default();
        assert!(!super::super::retry_util::fall_back_to_next_address(&mut ctx));
    }

    #[tokio::test]
    async fn reselection_replaces_the_dial_plan() {
        let mut ctx = ctx_dialing(
            "first.fallback.test:80",
            &["10.0.0.7", "10.0.0.8"],
            ConnectionOptions::default(),
        );
        execute(&mut ctx).await.unwrap();
        peer_utils::seed_dns("second.fallback.test", &[std::net::IpAddr::from([10, 0, 0, 9])]);
        ctx.upstream_for_retry = Some(make_upstream("second.fallback.test:80"));

        let peer = execute(&mut ctx).await.unwrap();
        assert_eq!(
            peer._address.to_string(),
            "10.0.0.9:80",
            "a new endpoint resolves its own addresses"
        );
        assert!(ctx.dial_plan.as_ref().unwrap().belongs_to("second.fallback.test:80"));
    }

    #[tokio::test]
    async fn invalid_address_returns_error() {
        assert!(
            build_peer(&make_upstream("invalid host:8080"), false).await.is_err(),
            "syntactically invalid address should return error"
        );
    }

    #[tokio::test]
    async fn missing_port_returns_error() {
        assert!(
            build_peer(&make_upstream("127.0.0.1"), false).await.is_err(),
            "address without port should return error"
        );
    }

    #[test]
    fn reselected_endpoint_index_points_at_new_address() {
        use praxis_core::health::{ClusterHealthEntry, ClusterHealthState, EndpointHealth};

        let entry = ClusterHealthEntry::new(
            vec![EndpointHealth::default(), EndpointHealth::default()],
            vec![Arc::from("127.0.0.1:3001"), Arc::from("127.0.0.1:3002")],
            Some(3),
            Some(2),
        );
        let health: ClusterHealthState = Arc::new(entry);

        assert_eq!(
            reselected_endpoint_index(Some(&health), "127.0.0.1:3002"),
            1,
            "reselection must resolve the reselected address's index"
        );

        assert_eq!(
            reselected_endpoint_index(Some(&health), "10.0.0.9:9999"),
            usize::MAX,
            "unknown address is a no-op index"
        );

        assert_eq!(
            reselected_endpoint_index(None, "127.0.0.1:3001"),
            usize::MAX,
            "missing registry is a no-op index"
        );
    }

    #[tokio::test]
    async fn execute_first_call_moves_upstream_to_retry() {
        let mut ctx = PingoraRequestCtx::default();
        ctx.upstream = Some(make_upstream("127.0.0.1:8080"));
        let result = execute(&mut ctx).await;
        assert!(result.is_ok(), "first execute should succeed");
        assert!(ctx.upstream.is_none(), "upstream should be consumed");
        assert!(ctx.upstream_for_retry.is_some(), "should save for retry");
        assert_eq!(
            &*ctx.upstream_for_retry.as_ref().unwrap().address,
            "127.0.0.1:8080",
            "saved retry address should match original"
        );
    }

    #[tokio::test]
    async fn execute_retry_reuses_saved_upstream() {
        let mut ctx = PingoraRequestCtx::default();
        ctx.upstream = None;
        ctx.upstream_for_retry = Some(make_upstream("127.0.0.1:9090"));
        let result = execute(&mut ctx).await;
        assert!(result.is_ok(), "retry execute should succeed");
        assert!(
            ctx.upstream_for_retry.is_some(),
            "retry upstream should remain for further retries"
        );
    }

    #[tokio::test]
    async fn execute_reapplies_grpc_deadline_on_retry() {
        let mut ctx = PingoraRequestCtx::default();
        ctx.upstream_for_retry = Some(make_upstream("127.0.0.1:9090"));
        ctx.extensions.insert(praxis_core::grpc::GrpcDeadline::new(
            Instant::now() + std::time::Duration::from_millis(50),
            false,
            true,
        ));

        let _peer = execute(&mut ctx).await.expect("retry execute should succeed");

        let read = ctx
            .upstream_for_retry
            .as_ref()
            .unwrap()
            .connection
            .read_timeout
            .expect("a retry's read timeout must be bounded by the remaining deadline");
        assert!(
            read <= std::time::Duration::from_millis(50),
            "a retry must inherit the remaining deadline, not attempt one's budget: {read:?}"
        );
    }

    #[tokio::test]
    async fn execute_enforces_the_deadline_even_when_propagation_is_off() {
        let mut ctx = PingoraRequestCtx::default();
        ctx.upstream_for_retry = Some(make_upstream("127.0.0.1:9090"));
        ctx.extensions.insert(praxis_core::grpc::GrpcDeadline::new(
            Instant::now() + std::time::Duration::from_millis(50),
            false,
            false,
        ));

        let _peer = execute(&mut ctx).await.expect("execute should succeed");

        let read = ctx
            .upstream_for_retry
            .as_ref()
            .unwrap()
            .connection
            .read_timeout
            .expect("propagate: false suppresses only the header, not transport enforcement");
        assert!(
            read <= std::time::Duration::from_millis(50),
            "the transport budget must still shrink to the deadline: {read:?}"
        );
    }

    #[tokio::test]
    async fn execute_no_upstream_no_retry_returns_error() {
        let mut ctx = PingoraRequestCtx::default();
        ctx.upstream = None;
        ctx.upstream_for_retry = None;
        let result = execute(&mut ctx).await;
        assert!(result.is_err(), "execute with no upstream should return error");
        let err = result.unwrap_err().to_string();
        assert!(err.contains("no upstream selected"), "unexpected error message: {err}");
        assert!(
            err.contains("is a load_balancer configured?"),
            "error should mention load_balancer: {err}"
        );
    }

    #[tokio::test]
    async fn execute_no_upstream_error_includes_cluster_name() {
        let mut ctx = PingoraRequestCtx::default();
        ctx.cluster = Some(Arc::from("my-api"));
        ctx.upstream = None;
        ctx.upstream_for_retry = None;
        let result = execute(&mut ctx).await;
        assert!(result.is_err(), "execute with no upstream should return error");
        let err = result.unwrap_err().to_string();
        assert!(err.contains("my-api"), "error should include cluster name: {err}");
    }

    #[tokio::test]
    async fn build_peer_with_cached_ca() {
        let ca = gen_ca_file();
        let ca_path = ca.ca_path.to_str().expect("ca path should be valid UTF-8");

        let tls = ClusterTls {
            ca: Some(praxis_tls::CaConfig {
                ca_path: ca_path.to_owned(),
                crl_paths: Vec::new(),
            }),
            sni: Some("api.example.com".to_owned()),
            ..ClusterTls::default()
        };
        let upstream = Upstream {
            address: Arc::from("127.0.0.1:8443"),
            authority: None,
            base_path: None,
            connection: Arc::new(ConnectionOptions::default()),
            tls: Some(CachedClusterTls::try_from_config(&tls).unwrap()),
        };
        let peer = build_peer(&upstream, false)
            .await
            .expect("should build peer with cached CA");
        assert!(peer.options.ca.is_some(), "peer should have custom CA set from cache");
    }

    #[tokio::test]
    async fn build_peer_rejects_failed_client_identity_conversion() {
        praxis_tls::provider::install();
        let files = gen_cert_key_files();
        let tls = ClusterTls {
            client_cert: Some(praxis_tls::CertKeyPair {
                cert_path: files.cert_path.to_str().unwrap().to_owned(),
                default: false,
                key_path: files.key_path.to_str().unwrap().to_owned(),
                server_names: Vec::new(),
            }),
            sni: Some("api.example.com".to_owned()),
            ..ClusterTls::default()
        };
        let cached = CachedClusterTls::try_from_config(&tls).unwrap();
        assert_eq!(cached.client_cert().unwrap().converted_or_init(|| 1_u64), Some(&1_u64));
        let upstream = Upstream {
            address: Arc::from("127.0.0.1:8443"),
            authority: None,
            base_path: None,
            connection: Arc::new(ConnectionOptions::default()),
            tls: Some(cached),
        };
        assert!(
            build_peer(&upstream, false).await.is_err(),
            "peer construction must return an error when mTLS identity conversion fails"
        );
    }

    #[test]
    fn ca_from_cached_produces_wrapped_x509() {
        let ca = gen_ca_file();
        let ca_path = ca.ca_path.to_str().expect("ca path should be valid UTF-8");

        let cached = praxis_tls::CachedCaCerts::from_pem_file(ca_path).expect("valid CA should parse");
        let wrapped = peer_utils::ca_from_cached(&cached).expect("valid CA should convert");
        assert_eq!(wrapped.len(), 1, "should produce one WrappedX509");
    }

    #[test]
    fn client_cert_from_cached_produces_cert_key() {
        // Loading a certificate binds it to a key through the installed
        // provider, and nothing else in this test path installs one.
        praxis_tls::provider::install();
        let pair = gen_cert_key_files();
        let cert_path = pair.cert_path.to_str().expect("cert path should be valid UTF-8");
        let key_path = pair.key_path.to_str().expect("key path should be valid UTF-8");

        let cached =
            praxis_tls::CachedClientCert::from_pem_files(cert_path, key_path).expect("valid cert+key should parse");
        let _cert_key = peer_utils::client_cert_from_cached(&cached).expect("valid identity should convert");
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    /// Run a request through a TLS cluster on two IP endpoints, fail the
    /// first attempt with `fail`, and return the SNI the first attempt and
    /// the reselected retry presented.
    async fn sni_across_reselection(settings: &[&str], fail: fn(&mut PingoraRequestCtx)) -> [String; 2] {
        let mut ctx = load_balanced_ctx(r#"["10.0.0.1:443", "10.0.0.2:443"]"#, settings).await;

        let first_peer = execute(&mut ctx).await.expect("first attempt should build a peer");
        let first_address = Arc::clone(&ctx.upstream_for_retry.as_ref().unwrap().address);

        fail(&mut ctx);
        assert!(
            ctx.upstream_for_retry.is_none(),
            "a configured retry policy should clear the failed upstream to force reselection"
        );
        let retry_peer = execute(&mut ctx).await.expect("the retry should build a peer");
        let retry_address = Arc::clone(&ctx.upstream_for_retry.as_ref().unwrap().address);
        assert_ne!(
            retry_address, first_address,
            "the retry should reselect the other endpoint"
        );
        assert!(
            ctx.prior_attempt_sni.is_none(),
            "the carried SNI should be consumed by the retry it was kept for"
        );

        [first_peer.sni.clone(), retry_peer.sni.clone()]
    }

    /// Fail the current attempt with a connect error and check that the
    /// retry policy chose to retry.
    fn fail_connect(ctx: &mut PingoraRequestCtx) {
        let error = pingora_core::Error::explain(pingora_core::ErrorType::ConnectError, "test connect failure");
        let error = super::super::retry_util::handle_connect_failure(ctx, error);
        assert!(error.retry(), "a connect failure should be retried");
    }

    /// Fail the current attempt with a 503 response and check that the retry
    /// policy chose to retry.
    fn fail_with_503(ctx: &mut PingoraRequestCtx) {
        assert!(
            super::super::retry_util::maybe_retry_response(ctx, 503).is_some_and(|error| error.retry()),
            "a 503 should be retried"
        );
    }

    /// Run a `GET` with `Host: client.example.com` through a load balancer
    /// for one cluster on `endpoints`, with a configured connect-failure and
    /// 5xx retry policy plus the extra cluster `settings` lines, and return
    /// the request context ready for its first `execute`.
    async fn load_balanced_ctx(endpoints: &str, settings: &[&str]) -> Box<PingoraRequestCtx> {
        let settings: String = settings.iter().map(|line| format!("    {line}\n")).collect();
        let config: serde_yaml::Value = serde_yaml::from_str(&format!(
            "
clusters:
  - name: backend
    endpoints: {endpoints}
    retry_policy:
      max_retries: 2
      retriable_conditions: [connect_failure, status_5xx]
      backoff: {{ base_interval_ms: 1, max_interval_ms: 1 }}
{settings}"
        ))
        .unwrap();
        let lb = praxis_filter::LoadBalancerFilter::from_config(&config).unwrap();
        let mut pipeline =
            praxis_filter::FilterPipeline::build(&mut [], &praxis_filter::FilterRegistry::with_builtins()).unwrap();
        pipeline.set_allow_private_upstreams(true);
        let pipeline = Arc::new(pipeline);
        let mut headers = http::HeaderMap::new();
        headers.insert(http::header::HOST, http::HeaderValue::from_static(CLIENT_HOST));
        let request = praxis_filter::Request {
            method: http::Method::GET,
            uri: http::Uri::from_static("/"),
            headers,
        };

        let mut ctx = Box::new(PingoraRequestCtx::default());
        ctx.cluster = Some(Arc::from("backend"));
        ctx.request_is_idempotent = true;
        let mut filter_ctx = ctx.build_filter_context(&pipeline, &request, None);
        drop(lb.on_request(&mut filter_ctx).await.unwrap());
        ctx.cluster = filter_ctx.cluster.take();
        ctx.upstream = filter_ctx.upstream.take();
        ctx.endpoint_reselector = filter_ctx.endpoint_reselector.take();
        ctx.retry_policy = filter_ctx.retry_policy.take();
        ctx.attempted_endpoints = std::mem::take(&mut filter_ctx.attempted_endpoints);
        drop(filter_ctx);
        ctx.pinned_pipeline = Some(pipeline);
        ctx
    }

    /// Check whether `localhost` DNS resolution is available in this environment.
    fn localhost_resolution_available() -> bool {
        use std::net::ToSocketAddrs as _;
        "localhost:8080"
            .to_socket_addrs()
            .is_ok_and(|mut addrs| addrs.next().is_some())
    }

    /// A context about to dial `address` (`host:port`), whose host DNS
    /// answers with `ips`, under a pipeline that allows private upstreams.
    fn ctx_dialing(address: &str, ips: &[&str], connection: ConnectionOptions) -> PingoraRequestCtx {
        let (host, _port) = address.rsplit_once(':').unwrap();
        let ips: Vec<std::net::IpAddr> = ips.iter().map(|ip| ip.parse().unwrap()).collect();
        peer_utils::seed_dns(host, &ips);
        let mut pipeline =
            praxis_filter::FilterPipeline::build(&mut [], &praxis_filter::FilterRegistry::with_builtins()).unwrap();
        pipeline.set_allow_private_upstreams(true);
        let mut upstream = make_upstream(address);
        upstream.connection = Arc::new(connection);
        let mut ctx = PingoraRequestCtx::default();
        ctx.pinned_pipeline = Some(Arc::new(pipeline));
        ctx.upstream = Some(upstream);
        ctx
    }

    /// Resolve `upstream` to its first checked address, mapping a failure to
    /// the error `upstream_peer` returns.
    async fn resolve_first(upstream: &Upstream, allow_private: bool) -> pingora_core::Result<SocketAddr> {
        peer_utils::resolve_upstream_checked(upstream, allow_private)
            .await
            .map_err(|error| resolution_error(&error))
    }

    /// Resolve `upstream` to its first checked address and build its peer,
    /// as an attempt's first dial does.
    async fn build_peer(upstream: &Upstream, allow_private: bool) -> pingora_core::Result<Box<HttpPeer>> {
        peer_at(
            upstream,
            &upstream.connection,
            resolve_first(upstream, allow_private).await?,
        )
    }

    /// Create a test upstream with the given address (no TLS).
    fn make_upstream(address: &str) -> Upstream {
        Upstream {
            address: Arc::from(address),
            authority: None,
            base_path: None,
            connection: Arc::new(ConnectionOptions::default()),
            tls: None,
        }
    }

    /// Generated CA certificate file with temp dir lifetime.
    struct TestCa {
        /// Path to the CA certificate PEM file.
        ca_path: std::path::PathBuf,

        /// Temp directory holding the cert file.
        _temp_dir: tempfile::TempDir,
    }

    /// Generated cert + key files with temp dir lifetime.
    struct TestCertKey {
        /// Path to the certificate PEM file.
        cert_path: std::path::PathBuf,

        /// Path to the private key PEM file.
        key_path: std::path::PathBuf,

        /// Temp directory holding the files.
        _temp_dir: tempfile::TempDir,
    }

    /// Generate a self-signed CA certificate file for testing.
    fn gen_ca_file() -> TestCa {
        use rcgen::{CertificateParams, DnType, IsCa, KeyPair};

        let ca_key = KeyPair::generate().expect("CA key generation should succeed");
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("CA params should be valid");
        ca_params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.distinguished_name.push(DnType::CommonName, "Test CA");
        let ca_cert = ca_params.self_signed(&ca_key).expect("CA self-sign should succeed");

        let temp_dir = tempfile::TempDir::new().expect("tempdir creation should succeed");
        let ca_path = temp_dir.path().join("ca.pem");
        std::fs::write(&ca_path, ca_cert.pem()).expect("write CA PEM should succeed");

        TestCa {
            ca_path,
            _temp_dir: temp_dir,
        }
    }

    /// Generate a self-signed cert + key pair for testing.
    fn gen_cert_key_files() -> TestCertKey {
        use rcgen::{CertificateParams, DnType, KeyPair};

        let key = KeyPair::generate().expect("key generation should succeed");
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("params should be valid");
        params.distinguished_name.push(DnType::CommonName, "Test Cert");
        let cert = params.self_signed(&key).expect("self-sign should succeed");

        let temp_dir = tempfile::TempDir::new().expect("tempdir creation should succeed");
        let cert_path = temp_dir.path().join("cert.pem");
        let key_path = temp_dir.path().join("key.pem");
        std::fs::write(&cert_path, cert.pem()).expect("write cert PEM should succeed");
        std::fs::write(&key_path, key.serialize_pem()).expect("write key PEM should succeed");

        TestCertKey {
            cert_path,
            key_path,
            _temp_dir: temp_dir,
        }
    }

    fn tls_upstream(address: &str, sni: Option<&str>) -> Upstream {
        let tls = ClusterTls {
            sni: sni.map(str::to_owned),
            ..ClusterTls::default()
        };
        Upstream {
            address: Arc::from(address),
            authority: None,
            base_path: None,
            connection: Arc::new(ConnectionOptions::default()),
            tls: Some(CachedClusterTls::try_from_config(&tls).unwrap()),
        }
    }
}
