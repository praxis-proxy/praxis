// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Per-cluster circuit breaker filter.

mod config;

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::too_many_lines,
    reason = "tests"
)]
mod tests;

use std::{
    collections::HashMap,
    sync::{
        Arc, LazyLock, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
};

use async_trait::async_trait;
use metrics::SharedString;
use praxis_core::circuit::{
    CircuitBreaker, CircuitBreakerConfig as CoreCircuitBreakerConfig, CircuitCheck, CircuitState, CircuitToken,
};
use tracing::{debug, warn};

use self::config::CircuitBreakerConfig;
use crate::{
    ClusterNotContacted, FilterError,
    actions::{FilterAction, Rejection},
    filter::{HttpFilter, HttpFilterContext},
};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Source of unique [`InstrumentedCircuitBreaker`] gauge-owner ids.
static NEXT_GAUGE_OWNER: AtomicU64 = AtomicU64::new(1);

/// Current gauge owner id per cluster name.
static GAUGE_OWNERS: LazyLock<Mutex<HashMap<Arc<str>, u64>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

// -----------------------------------------------------------------------------
// ActiveCircuitToken
// -----------------------------------------------------------------------------

/// Token stored in filter state during the request–response lifecycle.
///
/// Binds the cluster name to its circuit breaker generation token
/// so that the response hook can record the correct outcome.
struct ActiveCircuitToken {
    /// Cluster whose breaker issued the token.
    cluster: Arc<str>,
    /// Generation-bearing token from [`CircuitBreaker::try_acquire`].
    token: Option<CircuitToken>,
    /// Breaker that issued the token, retained across pipeline cancellation.
    breaker: Arc<InstrumentedCircuitBreaker>,
    /// Nested transport outcome, when this filter runs in a sub-request.
    nested_outcome: Option<crate::filtered_subrequest::NestedTransportOutcome>,
}

impl Drop for ActiveCircuitToken {
    fn drop(&mut self) {
        let Some(token) = self.token.take() else {
            return;
        };
        match self.nested_outcome.as_ref() {
            Some(outcome) if outcome.failed() => self.breaker.record_failure(token),
            Some(outcome) if outcome.succeeded() => self.breaker.record_success(token),
            Some(_) | None => self.breaker.release(token),
        }
    }
}

// -----------------------------------------------------------------------------
// InstrumentedCircuitBreaker
// -----------------------------------------------------------------------------

/// Per-cluster breaker that publishes `praxis_circuit_breaker_open`.
///
/// Wraps [`CircuitBreaker`] from `praxis_core` so gauge updates stay in
/// the filter crate (where the Prometheus utilities live) without changing
/// the shared state machine.
struct InstrumentedCircuitBreaker {
    /// Cluster name as the [`GAUGE_OWNERS`] key.
    cluster_key: Arc<str>,
    /// Cluster name for the gauge label.
    cluster_name: SharedString,
    /// Core state machine.
    inner: CircuitBreaker,
    /// Unique id claiming gauge ownership in [`GAUGE_OWNERS`].
    owner_id: u64,
}

impl InstrumentedCircuitBreaker {
    /// Create a closed breaker and seed the open gauge at `0`.
    ///
    /// The new breaker becomes the gauge owner for its cluster, so a
    /// breaker from a previous config generation that is dropped later
    /// (when its last in-flight request finishes) cannot reset the gauge.
    fn new(cluster_name: &str, config: CoreCircuitBreakerConfig) -> Self {
        let owner_id = NEXT_GAUGE_OWNER.fetch_add(1, Ordering::Relaxed);
        let cluster_key: Arc<str> = Arc::from(cluster_name);
        lock_gauge_owners().insert(Arc::clone(&cluster_key), owner_id);
        let breaker = Self {
            cluster_key,
            cluster_name: SharedString::from(cluster_name.to_owned()),
            inner: CircuitBreaker::new(config),
            owner_id,
        };
        crate::metrics::set_circuit_breaker_state(breaker.cluster_name.clone(), false);
        breaker
    }

    /// Publish whether the breaker should report as open (includes half-open).
    fn publish_open_gauge(&self, state: CircuitState) {
        let open = !matches!(state, CircuitState::Closed);
        crate::metrics::set_circuit_breaker_state(self.cluster_name.clone(), open);
    }

    /// Acquire a request token and refresh the gauge on logical open/closed flips.
    fn try_acquire(&self) -> CircuitCheck {
        let before = self.inner.state();
        let check = self.inner.try_acquire();
        let after = self.inner.state();
        if logical_open(before) != logical_open(after) {
            self.publish_open_gauge(after);
        }
        check
    }

    /// Record a successful probe/exchange and refresh the gauge if state changed.
    fn record_success(&self, token: CircuitToken) {
        let before = self.inner.state();
        self.inner.record_success(token);
        let after = self.inner.state();
        if logical_open(before) != logical_open(after) {
            self.publish_open_gauge(after);
        }
    }

    /// Record a failed probe/exchange and refresh the gauge if state changed.
    fn record_failure(&self, token: CircuitToken) {
        let before = self.inner.state();
        self.inner.record_failure(token);
        let after = self.inner.state();
        if logical_open(before) != logical_open(after) {
            self.publish_open_gauge(after);
        }
    }

    /// Release a token without recording an outcome, for a request that
    /// never reached the upstream. Frees the in-flight slot without moving
    /// the breaker toward open or closed, so no gauge flip is possible.
    fn release(&self, token: CircuitToken) {
        self.inner.release(token);
    }
}

impl Drop for InstrumentedCircuitBreaker {
    fn drop(&mut self) {
        // Hot reload drops the old breaker map; clear the gauge so removed
        // clusters do not leave a stale open=1 series behind, but only if no
        // newer breaker for the same cluster has taken over the gauge.
        let released = {
            let mut owners = lock_gauge_owners();
            owners.get(&self.cluster_key) == Some(&self.owner_id) && owners.remove(&self.cluster_key).is_some()
        };
        if released {
            crate::metrics::set_circuit_breaker_state(self.cluster_name.clone(), false);
        }
    }
}

/// Lock [`GAUGE_OWNERS`], recovering the map if a holder panicked.
fn lock_gauge_owners() -> std::sync::MutexGuard<'static, HashMap<Arc<str>, u64>> {
    GAUGE_OWNERS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Whether the gauge should report the breaker as open (includes half-open).
fn logical_open(state: CircuitState) -> bool {
    !matches!(state, CircuitState::Closed)
}

/// Whether the request will reach the cluster a router selected for it.
///
/// A request marked [`ClusterNotContacted`] (a forward-proxy `CONNECT`) says
/// nothing about the cluster's health, and a token taken for it could be the
/// half-open probe.
fn reaches_cluster(ctx: &HttpFilterContext<'_>) -> bool {
    ctx.extensions.get::<ClusterNotContacted>().is_none()
}

// -----------------------------------------------------------------------------
// CircuitBreakerFilter
// -----------------------------------------------------------------------------

/// Rejects requests to clusters whose circuit is open.
///
/// Each configured cluster has an independent circuit
/// breaker state machine. Clusters not listed in the
/// config are unaffected (pass-through).
///
/// When consecutive upstream failures reach the threshold,
/// the circuit opens and subsequent requests receive 503
/// immediately. After the recovery window, a single probe
/// request is forwarded; if it succeeds the circuit closes.
///
/// A forward-proxy `CONNECT` passes uncounted: its tunnel
/// dials its own destination, never the cluster a route
/// selects for it, so it neither takes the half-open probe
/// nor records an outcome.
///
/// # YAML configuration
///
/// ```yaml
/// filter: circuit_breaker
/// clusters:
///   - name: backend
///     consecutive_failures: 5
///     recovery_window_secs: 30
/// ```
///
/// # Example
///
/// ```
/// use praxis_filter::CircuitBreakerFilter;
///
/// let yaml: serde_yaml::Value = serde_yaml::from_str(
///     r#"
/// clusters:
///   - name: backend
///     consecutive_failures: 5
///     recovery_window_secs: 30
/// "#,
/// )
/// .unwrap();
/// let filter = CircuitBreakerFilter::from_config(&yaml).unwrap();
/// assert_eq!(filter.name(), "circuit_breaker");
/// ```
pub struct CircuitBreakerFilter {
    /// Per-cluster circuit breaker state.
    breakers: HashMap<Arc<str>, Arc<InstrumentedCircuitBreaker>>,
}

impl CircuitBreakerFilter {
    /// Settle eligible server errors when a deadline interrupts the reverse response walk.
    pub fn settle_cancelled(pipeline: &crate::FilterPipeline, ctx: &mut HttpFilterContext<'_>, head: &crate::Response) {
        crate::pipeline::for_each_pipeline_filter(&pipeline.filters, &mut |entry| {
            if head.status.is_server_error()
                && let Some(state) = ctx.filter_state.get_mut(&entry.filter_id)
                && let Some(active) = state.downcast_mut::<ActiveCircuitToken>()
                && active.nested_outcome.is_none()
                && crate::condition::should_execute_response_ref(&entry.response_conditions, head.status, &head.headers)
                && let Some(token) = active.token.take()
            {
                active.breaker.record_failure(token);
            }
        });
    }

    /// Create a circuit breaker filter from parsed YAML config.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if any config field is
    /// invalid (zero threshold, zero recovery window, zero half-open timeout)
    /// or a cluster name appears more than once.
    ///
    /// [`FilterError`]: crate::FilterError
    pub fn from_config(config: &serde_yaml::Value) -> Result<Box<dyn HttpFilter>, FilterError> {
        let cfg: CircuitBreakerConfig = crate::parse_filter_config("circuit_breaker", config)?;

        let mut breakers = HashMap::new();
        for cluster in &cfg.clusters {
            // A zero half-open timeout makes every probe immediately stale, so
            // concurrent requests keep re-opening the circuit and invalidating
            // the probe before its result can close the breaker.
            for (field, value) in [
                ("consecutive_failures", u64::from(cluster.consecutive_failures)),
                ("recovery_window_secs", cluster.recovery_window_secs),
                ("half_open_timeout_secs", cluster.half_open_timeout_secs),
            ] {
                if value == 0 {
                    return Err(format!("circuit_breaker: cluster '{}': {field} must be > 0", cluster.name).into());
                }
            }
            if breakers.contains_key(cluster.name.as_ref()) {
                return Err(format!("circuit_breaker: duplicate cluster '{}'", cluster.name).into());
            }
            breakers.insert(
                Arc::clone(&cluster.name),
                Arc::new(InstrumentedCircuitBreaker::new(
                    &cluster.name,
                    CoreCircuitBreakerConfig {
                        threshold: cluster.consecutive_failures,
                        recovery_window: std::time::Duration::from_secs(cluster.recovery_window_secs),
                        half_open_timeout: std::time::Duration::from_secs(cluster.half_open_timeout_secs),
                    },
                )),
            );
        }

        Ok(Box::new(Self { breakers }))
    }
}

#[async_trait]
impl HttpFilter for CircuitBreakerFilter {
    fn name(&self) -> &'static str {
        "circuit_breaker"
    }

    async fn on_request(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        // Clone the Arc, not the string: the token retains the cluster
        // name, and a refcount bump keys the response-phase lookup
        // identically. A request that never reaches the cluster passes
        // without a token.
        let Some(cluster_name) = ctx.cluster.clone().filter(|_cluster| reaches_cluster(ctx)) else {
            return Ok(FilterAction::Continue);
        };

        let Some(breaker) = self.breakers.get(&*cluster_name) else {
            return Ok(FilterAction::Continue);
        };

        match breaker.try_acquire() {
            CircuitCheck::Allowed(token) => {
                debug!(cluster = %cluster_name, "circuit closed/half-open, allowing request");
                let nested_outcome = ctx
                    .extensions
                    .get::<crate::filtered_subrequest::NestedTransportOutcome>()
                    .cloned();
                ctx.insert_filter_state(ActiveCircuitToken {
                    cluster: cluster_name,
                    token: Some(token),
                    breaker: Arc::clone(breaker),
                    nested_outcome,
                });
                Ok(FilterAction::Continue)
            },
            CircuitCheck::Rejected => {
                warn!(cluster = %cluster_name, "circuit breaker tripped, rejecting request");
                Ok(FilterAction::Reject(
                    Rejection::status(503).with_header("X-Circuit-State", "open"),
                ))
            },
        }
    }

    async fn on_response(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        let Some(mut active) = ctx.remove_filter_state::<ActiveCircuitToken>() else {
            return Ok(FilterAction::Continue);
        };
        let Some(token) = active.token.take() else {
            return Ok(FilterAction::Continue);
        };
        let breaker = &active.breaker;

        let skipped = ctx.extensions.get::<crate::UnprocessedServerError>().is_some();
        match ctx.response_header.as_ref() {
            Some(resp) if resp.status.is_server_error() => {
                warn!(cluster = %active.cluster, "recording upstream failure");
                breaker.record_failure(token);
            },
            Some(_) => {
                debug!(cluster = %active.cluster, "recording upstream success");
                breaker.record_success(token);
            },
            None if ctx.upstream_reached || (skipped && active.nested_outcome.is_none()) => {
                // Reached the upstream but received no response header (a
                // connect or read failure): a genuine upstream failure.
                warn!(cluster = %active.cluster, "recording upstream failure (no response header)");
                breaker.record_failure(token);
            },
            None => {
                // Rejected or aborted before the upstream was contacted, so
                // this request carries no signal about the cluster: release
                // the token without recording success or failure.
                debug!(cluster = %active.cluster, "releasing circuit token: upstream not reached");
                breaker.release(token);
            },
        }

        Ok(FilterAction::Continue)
    }
}
