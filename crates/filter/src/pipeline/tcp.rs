// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! TCP pipeline execution: connect and disconnect filter phases.
//!
//! Runs [`TcpFilter`] hooks sequentially: `on_connect` in forward
//! order, `on_disconnect` in reverse. TCP pipelines do not support
//! conditions, branch chains, or body processing - those features
//! are HTTP-only. Failure mode handling follows the same pattern as
//! the HTTP path via [`check_failure_mode`].
//!
//! [`TcpFilter`]: crate::tcp_filter::TcpFilter
//! [`check_failure_mode`]: super::check_failure_mode

use praxis_core::config::FailureMode;
use tracing::trace;

use super::{FilterPipeline, check_failure_mode};
use crate::{FilterError, actions::FilterAction, any_filter::AnyFilter, tcp_filter::TcpFilterContext};

// -----------------------------------------------------------------------------
// FilterPipeline TCP
// -----------------------------------------------------------------------------

#[expect(
    clippy::multiple_inherent_impl,
    reason = "pipeline concerns are split across modules"
)]
impl FilterPipeline {
    /// Run all TCP connect filters in order.
    ///
    /// TCP pipelines execute sequentially, without conditional branching
    /// or rejoin logic.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if any filter rejects or fails.
    pub async fn execute_tcp_connect(&self, ctx: &mut TcpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        self.execute_tcp_connect_inner(
            ctx,
            #[cfg(feature = "bandwidth")]
            None,
        )
        .await
    }

    /// Run TCP connect filters with optional connection-owned pacing state.
    ///
    /// # Errors
    /// Returns a closed filter failure without changing existing context literals.
    #[cfg(feature = "bandwidth")]
    pub async fn execute_tcp_connect_with_state(
        &self,
        ctx: &mut TcpFilterContext<'_>,
        state: &mut crate::TcpConnectState,
    ) -> Result<FilterAction, FilterError> {
        self.execute_tcp_connect_inner(ctx, Some(state)).await
    }

    /// Dispatch the compatible hook or its opt-in stateful counterpart.
    async fn execute_tcp_connect_inner(
        &self,
        ctx: &mut TcpFilterContext<'_>,
        #[cfg(feature = "bandwidth")] mut state: Option<&mut crate::TcpConnectState>,
    ) -> Result<FilterAction, FilterError> {
        for pf in &self.filters {
            let AnyFilter::Tcp(tcp_filter) = &pf.filter else {
                continue;
            };
            let _activity = crate::metrics::FilterActivity::new(tcp_filter.name());
            trace!(filter = tcp_filter.name(), "on_connect");
            #[cfg(feature = "bandwidth")]
            let result = match state.as_deref_mut() {
                Some(state) => tcp_filter.on_connect_with_state(ctx, state).await,
                None => tcp_filter.on_connect(ctx).await,
            };
            #[cfg(not(feature = "bandwidth"))]
            let result = tcp_filter.on_connect(ctx).await;
            let refusal = connect_refusal(result, tcp_filter.name(), pf.failure_mode)?;
            if let Some(refusal) = refusal.or_else(|| refuse_moved_failover(ctx)) {
                return Ok(refusal);
            }
        }

        Ok(FilterAction::Continue)
    }

    /// Run all TCP disconnect filters in reverse order.
    ///
    /// Every filter's `on_disconnect` runs even after an earlier one fails,
    /// so per-connection cleanup is never skipped.
    ///
    /// # Errors
    ///
    /// Returns the first [`FilterError`] from a filter whose failure mode
    /// is closed, after all hooks have run.
    pub async fn execute_tcp_disconnect(&self, ctx: &mut TcpFilterContext<'_>) -> Result<(), FilterError> {
        let mut first_err: Option<FilterError> = None;
        for pf in self.filters.iter().rev() {
            let AnyFilter::Tcp(tcp_filter) = &pf.filter else {
                continue;
            };
            let _activity = crate::metrics::FilterActivity::new(tcp_filter.name());
            trace!(filter = tcp_filter.name(), "on_disconnect");
            if let Err(e) = tcp_filter.on_disconnect(ctx).await
                && let Err(closed) = check_failure_mode(tcp_filter.name(), e, "tcp disconnect", pf.failure_mode)
            {
                first_err.get_or_insert(closed);
            }
        }

        first_err.map_or(Ok(()), Err)
    }
}

// -----------------------------------------------------------------------------
// Connect Outcome
// -----------------------------------------------------------------------------

/// The rejection a connect filter answered with, if any. A failure counts as
/// none when `failure_mode` is open.
///
/// # Errors
///
/// Returns the filter's error when `failure_mode` is closed.
fn connect_refusal(
    result: Result<FilterAction, FilterError>,
    filter_name: &str,
    failure_mode: FailureMode,
) -> Result<Option<FilterAction>, FilterError> {
    match result {
        Ok(
            FilterAction::Continue
            | FilterAction::Release
            | FilterAction::BodyDone
            | FilterAction::TerminalResponse(_)
            | FilterAction::StreamingTerminalResponse(_),
        ) => Ok(None),
        Ok(FilterAction::Reject(rejection)) => Ok(Some(FilterAction::Reject(rejection))),
        Err(e) => check_failure_mode(filter_name, e, "tcp connect", failure_mode).map(|()| None),
    }
}

/// Refuse a failed-over connection the last filter moved off its backup; see
/// [`hold_failover`].
#[cfg(feature = "fallback-cluster")]
fn refuse_moved_failover(ctx: &mut TcpFilterContext<'_>) -> Option<FilterAction> {
    hold_failover(ctx).err().map(FilterAction::Reject)
}

/// Nothing to refuse: connections cannot fail over in this build.
#[cfg(not(feature = "fallback-cluster"))]
const fn refuse_moved_failover(_ctx: &TcpFilterContext<'_>) -> Option<FilterAction> {
    None
}


/// Keep a failed-over connection on the backup endpoint its balancer chose.
///
/// The pipeline runs this after every connect filter, as the HTTP pipeline
/// does for requests. A later `sni_router` or custom filter must not send the
/// connection to an address the backup's health checks never covered, and a
/// later `tcp_load_balancer` must not pick again from its own pool. A filter
/// that names the original cluster again gets the backup back.
///
/// # Errors
///
/// Returns a 503 rejection, which closes the connection, when it was moved to
/// another cluster or address.
#[cfg(feature = "fallback-cluster")]
fn hold_failover(ctx: &mut TcpFilterContext<'_>) -> Result<(), crate::Rejection> {
    let Some(routed) = &ctx.fallback_from else {
        return Ok(());
    };
    let backup = ctx
        .lb_selection
        .as_ref()
        .filter(|selection| selection.matches(selection.cluster(), ctx.upstream_addr.as_deref()))
        .map(|selection| std::sync::Arc::clone(selection.cluster()));
    let cluster = ctx.cluster.as_deref();
    match backup {
        Some(backup) if cluster == Some(&*backup) => Ok(()),
        Some(backup) if cluster == Some(&**routed) => {
            ctx.cluster = Some(backup);
            Ok(())
        },
        _ => {
            tracing::warn!(
                routed = %routed,
                attempted = cluster,
                upstream = ctx.upstream_addr.as_deref(),
                "connection failed over and was then moved to another cluster or address; refusing it"
            );
            Err(crate::Rejection::status(503))
        },
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "tests"
)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use async_trait::async_trait;

    use super::*;
    use crate::{FilterRegistry, Rejection, body::BodyCapabilities, tcp_filter::TcpFilter};
    #[tokio::test]
    async fn empty_pipeline_connect_continues() {
        let registry = FilterRegistry::with_builtins();
        let pipeline = FilterPipeline::build(&mut [], &registry).unwrap();
        let mut ctx = make_ctx();
        let action = pipeline.execute_tcp_connect(&mut ctx).await.unwrap();
        assert!(matches!(action, FilterAction::Continue));
    }

    #[tokio::test]
    async fn empty_pipeline_disconnect_succeeds() {
        let registry = FilterRegistry::with_builtins();
        let pipeline = FilterPipeline::build(&mut [], &registry).unwrap();
        let mut ctx = make_ctx();
        pipeline.execute_tcp_disconnect(&mut ctx).await.unwrap();
    }

    #[tokio::test]
    async fn connect_runs_all_filters() {
        let connects = Arc::new(AtomicUsize::new(0));
        let disconnects = Arc::new(AtomicUsize::new(0));
        let pipeline = make_tcp_pipeline(vec![
            Box::new(CountingTcpFilter {
                connects: Arc::clone(&connects),
                disconnects: Arc::clone(&disconnects),
            }),
            Box::new(CountingTcpFilter {
                connects: Arc::clone(&connects),
                disconnects: Arc::clone(&disconnects),
            }),
        ]);
        let mut ctx = make_ctx();
        drop(pipeline.execute_tcp_connect(&mut ctx).await.unwrap());
        assert_eq!(connects.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn connect_stops_on_reject() {
        let connects = Arc::new(AtomicUsize::new(0));
        let disconnects = Arc::new(AtomicUsize::new(0));
        let pipeline = make_tcp_pipeline(vec![
            Box::new(RejectTcpFilter { status: 403 }),
            Box::new(CountingTcpFilter {
                connects: Arc::clone(&connects),
                disconnects: Arc::clone(&disconnects),
            }),
        ]);
        let mut ctx = make_ctx();
        let action = pipeline.execute_tcp_connect(&mut ctx).await.unwrap();
        assert!(matches!(action, FilterAction::Reject(r) if r.status == 403));
        assert_eq!(connects.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn connect_propagates_error() {
        let pipeline = make_tcp_pipeline(vec![Box::new(ErrorTcpFilter)]);
        let mut ctx = make_ctx();
        let result = pipeline.execute_tcp_connect(&mut ctx).await;
        assert!(result.is_err(), "error filter should propagate error");
        assert!(
            result.unwrap_err().to_string().contains("tcp filter error"),
            "error message should contain filter error text"
        );
    }

    #[tokio::test]
    async fn connect_runs_in_forward_order() {
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let pipeline = make_tcp_pipeline(vec![
            Box::new(OrderTcpFilter {
                label: "first",
                log: Arc::clone(&log),
            }),
            Box::new(OrderTcpFilter {
                label: "second",
                log: Arc::clone(&log),
            }),
            Box::new(OrderTcpFilter {
                label: "third",
                log: Arc::clone(&log),
            }),
        ]);
        let mut ctx = make_ctx();
        drop(pipeline.execute_tcp_connect(&mut ctx).await.unwrap());
        let recorded = log.lock().unwrap().clone();
        assert_eq!(recorded, vec!["first", "second", "third"]);
    }

    #[tokio::test]
    async fn disconnect_runs_in_reverse_order() {
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let pipeline = make_tcp_pipeline(vec![
            Box::new(OrderTcpFilter {
                label: "first",
                log: Arc::clone(&log),
            }),
            Box::new(OrderTcpFilter {
                label: "second",
                log: Arc::clone(&log),
            }),
            Box::new(OrderTcpFilter {
                label: "third",
                log: Arc::clone(&log),
            }),
        ]);
        let mut ctx = make_ctx();
        pipeline.execute_tcp_disconnect(&mut ctx).await.unwrap();
        let recorded = log.lock().unwrap().clone();
        assert_eq!(recorded, vec!["third", "second", "first"]);
    }

    #[tokio::test]
    async fn disconnect_all_filters_called() {
        let connects = Arc::new(AtomicUsize::new(0));
        let disconnects = Arc::new(AtomicUsize::new(0));
        let pipeline = make_tcp_pipeline(vec![
            Box::new(CountingTcpFilter {
                connects: Arc::clone(&connects),
                disconnects: Arc::clone(&disconnects),
            }),
            Box::new(CountingTcpFilter {
                connects: Arc::clone(&connects),
                disconnects: Arc::clone(&disconnects),
            }),
        ]);
        let mut ctx = make_ctx();
        pipeline.execute_tcp_disconnect(&mut ctx).await.unwrap();
        assert_eq!(disconnects.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn connect_failure_mode_open_continues() {
        let connects = Arc::new(AtomicUsize::new(0));
        let disconnects = Arc::new(AtomicUsize::new(0));
        let mut pipeline = make_tcp_pipeline(vec![
            Box::new(ErrorTcpFilter),
            Box::new(CountingTcpFilter {
                connects: Arc::clone(&connects),
                disconnects: Arc::clone(&disconnects),
            }),
        ]);
        pipeline.filters[0].failure_mode = FailureMode::Open;
        let mut ctx = make_ctx();

        let action = pipeline.execute_tcp_connect(&mut ctx).await.unwrap();

        assert!(
            matches!(action, FilterAction::Continue),
            "open failure_mode should continue past error"
        );
        assert_eq!(
            connects.load(Ordering::SeqCst),
            1,
            "second filter should still run after open error"
        );
    }

    #[tokio::test]
    async fn connect_failure_mode_closed_propagates() {
        let pipeline = make_tcp_pipeline(vec![Box::new(ErrorTcpFilter)]);
        let mut ctx = make_ctx();

        let result = pipeline.execute_tcp_connect(&mut ctx).await;

        assert!(result.is_err(), "closed (default) failure_mode should propagate error");
    }

    #[tokio::test]
    async fn disconnect_failure_mode_open_continues() {
        let connects = Arc::new(AtomicUsize::new(0));
        let disconnects = Arc::new(AtomicUsize::new(0));
        let mut pipeline = make_tcp_pipeline(vec![
            Box::new(CountingTcpFilter {
                connects: Arc::clone(&connects),
                disconnects: Arc::clone(&disconnects),
            }),
            Box::new(ErrorDisconnectTcpFilter),
        ]);
        pipeline.filters[1].failure_mode = FailureMode::Open;
        let mut ctx = make_ctx();

        pipeline.execute_tcp_disconnect(&mut ctx).await.unwrap();

        assert_eq!(
            disconnects.load(Ordering::SeqCst),
            1,
            "first filter disconnect should still run"
        );
    }

    #[tokio::test]
    async fn disconnect_failure_mode_closed_propagates() {
        let pipeline = make_tcp_pipeline(vec![Box::new(ErrorDisconnectTcpFilter)]);
        let mut ctx = make_ctx();

        let result = pipeline.execute_tcp_disconnect(&mut ctx).await;

        assert!(
            result.is_err(),
            "closed (default) failure_mode should propagate disconnect error"
        );
    }

    #[tokio::test]
    async fn disconnect_closed_error_still_runs_remaining_hooks() {
        let connects = Arc::new(AtomicUsize::new(0));
        let disconnects = Arc::new(AtomicUsize::new(0));
        let pipeline = make_tcp_pipeline(vec![
            Box::new(CountingTcpFilter {
                connects: Arc::clone(&connects),
                disconnects: Arc::clone(&disconnects),
            }),
            Box::new(ErrorDisconnectTcpFilter),
        ]);
        let mut ctx = make_ctx();

        let result = pipeline.execute_tcp_disconnect(&mut ctx).await;

        assert!(result.is_err(), "closed disconnect error should still be returned");
        assert_eq!(
            disconnects.load(Ordering::SeqCst),
            1,
            "earlier filter's on_disconnect must run after a later filter fails closed"
        );
    }

    #[tokio::test]
    async fn connect_mixed_chain_open_skipped_closed_blocks() {
        let connects = Arc::new(AtomicUsize::new(0));
        let disconnects = Arc::new(AtomicUsize::new(0));
        let mut pipeline = make_tcp_pipeline(vec![
            Box::new(ErrorTcpFilter),
            Box::new(ErrorTcpFilter),
            Box::new(CountingTcpFilter {
                connects: Arc::clone(&connects),
                disconnects: Arc::clone(&disconnects),
            }),
        ]);
        pipeline.filters[0].failure_mode = FailureMode::Open;
        let mut ctx = make_ctx();

        let result = pipeline.execute_tcp_connect(&mut ctx).await;

        assert!(
            result.is_err(),
            "open filter should be skipped but closed filter should block"
        );
        assert_eq!(
            connects.load(Ordering::SeqCst),
            0,
            "third filter should not run after closed error"
        );
    }

    #[tokio::test]
    async fn http_filters_skipped_in_tcp_execution() {
        let registry = FilterRegistry::with_builtins();
        let mut entries = vec![crate::FilterEntry {
            branch_chains: None,
            filter_type: "router".into(),
            config: serde_yaml::from_str("routes:\n  - path_prefix: \"/\"\n    cluster: web").unwrap(),
            conditions: vec![],
            name: None,
            response_conditions: vec![],
            failure_mode: FailureMode::default(),
        }];
        let pipeline = FilterPipeline::build(&mut entries, &registry).unwrap();
        let mut ctx = make_ctx();

        let action = pipeline.execute_tcp_connect(&mut ctx).await.unwrap();
        assert!(
            matches!(action, FilterAction::Continue),
            "TCP connect should skip HTTP filters"
        );
        pipeline.execute_tcp_disconnect(&mut ctx).await.unwrap();
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    /// TCP filter that counts connect and disconnect calls.
    struct CountingTcpFilter {
        connects: Arc<AtomicUsize>,
        disconnects: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl TcpFilter for CountingTcpFilter {
        fn name(&self) -> &'static str {
            "counting_tcp"
        }

        async fn on_connect(&self, _ctx: &mut TcpFilterContext<'_>) -> Result<FilterAction, FilterError> {
            self.connects.fetch_add(1, Ordering::SeqCst);
            Ok(FilterAction::Continue)
        }

        async fn on_disconnect(&self, _ctx: &mut TcpFilterContext<'_>) -> Result<(), FilterError> {
            self.disconnects.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    /// TCP filter that rejects connections with a given status.
    struct RejectTcpFilter {
        status: u16,
    }

    #[async_trait]
    impl TcpFilter for RejectTcpFilter {
        fn name(&self) -> &'static str {
            "reject_tcp"
        }

        async fn on_connect(&self, _ctx: &mut TcpFilterContext<'_>) -> Result<FilterAction, FilterError> {
            Ok(FilterAction::Reject(Rejection::status(self.status)))
        }
    }

    /// TCP filter that always returns an error on connect.
    struct ErrorTcpFilter;

    #[async_trait]
    impl TcpFilter for ErrorTcpFilter {
        fn name(&self) -> &'static str {
            "error_tcp"
        }

        async fn on_connect(&self, _ctx: &mut TcpFilterContext<'_>) -> Result<FilterAction, FilterError> {
            Err("tcp filter error".into())
        }
    }

    /// TCP filter that always errors on disconnect.
    struct ErrorDisconnectTcpFilter;

    #[async_trait]
    impl TcpFilter for ErrorDisconnectTcpFilter {
        fn name(&self) -> &'static str {
            "error_disconnect_tcp"
        }

        async fn on_disconnect(&self, _ctx: &mut TcpFilterContext<'_>) -> Result<(), FilterError> {
            Err("tcp disconnect error".into())
        }
    }

    /// TCP filter that records its label to a shared log.
    struct OrderTcpFilter {
        label: &'static str,
        log: Arc<std::sync::Mutex<Vec<&'static str>>>,
    }

    #[async_trait]
    impl TcpFilter for OrderTcpFilter {
        fn name(&self) -> &'static str {
            self.label
        }

        async fn on_connect(&self, _ctx: &mut TcpFilterContext<'_>) -> Result<FilterAction, FilterError> {
            self.log.lock().unwrap().push(self.label);
            Ok(FilterAction::Continue)
        }

        async fn on_disconnect(&self, _ctx: &mut TcpFilterContext<'_>) -> Result<(), FilterError> {
            self.log.lock().unwrap().push(self.label);
            Ok(())
        }
    }

    /// Build a [`FilterPipeline`] wrapping the given TCP filters.
    #[expect(
        clippy::too_many_lines,
        reason = "explicit FilterPipeline struct literal with all fields"
    )]
    fn make_tcp_pipeline(filters: Vec<Box<dyn TcpFilter>>) -> FilterPipeline {
        let filters: Vec<_> = filters
            .into_iter()
            .enumerate()
            .map(|(i, f)| crate::pipeline::filter::PipelineFilter::new(i, AnyFilter::Tcp(f), vec![], vec![]))
            .collect();
        FilterPipeline {
            #[cfg(feature = "managed-websocket")]
            websocket_routes: crate::pipeline::websocket::Routes::default(),
            upgrade_policy: None,
            body_capabilities: BodyCapabilities::default(),
            has_request_completion_observer: false,
            compression: None,
            filters,
            record_filter_duration_metrics: false,
            route_templates: Arc::default(),
            health_registry: None,
            id_generator: Arc::new(praxis_core::id::IdGenerator::with_seed(0)),
            kv_stores: None,
            session_stores: None,
            slow_start_registry: None,
            #[cfg(all(feature = "chain-binding", feature = "slow-start"))]
            bound_clusters: Vec::new(),
            subrequest_client: None,
            job_handle: None,
            may_select_streaming_subrequest_response: false,
            trace_context_filter_indices: Vec::new(),
            pipeline_extensions: Vec::new(),
            time_source: Arc::new(praxis_core::time::SystemTimeSource),
            buffer_cap: praxis_core::config::DEFAULT_MAX_BUFFER_BYTES,
            request_body_ceiling: None,
            response_body_ceiling: None,
            request_head_filter_indices: Vec::new(),
            shielded_admitter_indices: Vec::new(),
            request_body_filter_indices: Vec::new(),
            conditional_request_body_indices: Vec::new(),
            response_body_filter_indices: Vec::new(),
            selected_upstream_request_body_filter_indices: Vec::new(),
            #[cfg(feature = "bound-upstream-request-body")]
            bound_upstream_request_body_filter_indices: Vec::new(),
            allow_private_upstreams: false,
            response_trailer_filter_indices: Vec::new(),
        }
    }

    /// Build a default [`TcpFilterContext`] for testing.
    fn make_ctx() -> TcpFilterContext<'static> {
        TcpFilterContext {
            remote_addr: "127.0.0.1:12345",
            local_addr: "0.0.0.0:8080",
            sni: None,
            upstream_addr: Some(std::borrow::Cow::Borrowed("10.0.0.1:80")),
            lb_selection: None,
            cluster: None,
            fallback_from: None,
            health_registry: None,
            kv_stores: None,
            connect_time: std::time::Instant::now(),
            bytes_in: 0,
            bytes_out: 0,
        }
    }
}
