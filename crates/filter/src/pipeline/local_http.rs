// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Linear local policy execution with normal ordering and request pairing.

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use praxis_core::{
    next_hop_headers::{StripHopByHopOptions, UpgradePreserve, strip_hop_by_hop},
    reserved_headers::RESPONSE_HOP_BY_HOP_HEADERS,
};

use super::{FilterPipeline, check_failure_mode, filter::PipelineFilter, http_utils::skip_by_response_conditions};
use crate::{
    AnyFilter, FilterAction, FilterError, HttpFilterContext, Request,
    condition::should_execute_from,
    context::EffectiveHeaders,
    local_http::{LocalClaim, LocalCompatibility, LocalHttpActive, LocalResponse, LocalRoute},
};

/// A local header phase; head hooks precede ordinary request hooks.
#[derive(Clone, Copy)]
enum Phase {
    /// All opted-in head hooks, before request hooks.
    Head,
    /// Normal request-header policies.
    Request,
    /// Paired response-header policies.
    Response,
}

#[expect(
    clippy::multiple_inherent_impl,
    reason = "pipeline concerns are split across modules"
)]
impl FilterPipeline {
    /// Keep matching and already-claimed requests within the local lifecycle.
    pub(super) fn requires_local_http(&self, ctx: &HttpFilterContext<'_>) -> bool {
        ctx.extensions.get::<LocalHttpActive>().is_some()
            || (!self.local_routes.is_empty() && self.matching_local_routes(ctx.request).next().is_some())
    }

    /// Match only path-bearing request targets against local route scopes.
    fn matching_local_routes<'route>(
        &'route self,
        request: &'route Request,
    ) -> impl Iterator<Item = &'route (usize, LocalRoute)> {
        let path = request.uri.path();
        let routes: &[_] = if path.starts_with('/') { &self.local_routes } else { &[] };
        routes
            .iter()
            .filter(move |(_, route)| route.methods.matches(&request.method) && route.path.matches(path))
    }

    /// Claim the admitted route once, before hooks, reads, or dispatch.
    pub fn claim_local_http(self: &Arc<Self>, ctx: &mut HttpFilterContext<'_>) -> Option<LocalClaim> {
        if let Some(active) = ctx.extensions.get::<LocalHttpActive>() {
            active.claim.conflict.store(true, Ordering::Release);
            return Some(active.claim.clone());
        }
        let mut matches = self.matching_local_routes(ctx.request);
        let (owner, route) = matches.next()?;
        let conflict = matches.next().is_some()
            || !self.local_http_valid
            || ctx.buffered_request_body.is_some()
            || ctx.request_body_bytes != 0
            || ctx.upstream_reached;
        let claim = LocalClaim {
            pipeline: Arc::clone(self),
            owner: *owner,
            route: route.clone(),
            conflict: Arc::new(AtomicBool::new(conflict)),
            exchange_started: Arc::new(AtomicBool::new(false)),
        };
        ctx.extensions.insert(LocalHttpActive { claim: claim.clone() });
        Some(claim)
    }

    /// Execute head policies, then request policies, stopping on first denial.
    pub(crate) async fn approve_local_http(&self, ctx: &mut HttpFilterContext<'_>) -> Option<LocalResponse> {
        ctx.executed_filter_indices = vec![false; self.filters.len()];
        ctx.body_done_indices = vec![false; self.filters.len()];
        // Routing-only filters are skipped locally. Only an earlier policy
        // that can answer the request takes precedence over head admission.
        let first_ender = self.filters.iter().position(|pf| {
            matches!(&pf.filter, AnyFilter::Http(http) if http.local_http_compatibility() == LocalCompatibility::Policy)
                && pf.can_end_request()
        });
        for phase in [Phase::Head, Phase::Request] {
            for (index, filter) in self.filters.iter().enumerate() {
                let deferred = first_ender.is_some_and(|earlier| earlier < index);
                match local_request_eligible(filter, ctx, phase, deferred) {
                    Ok(false) => continue,
                    Err(_) => return Some(LocalResponse::internal_error()),
                    Ok(true) => {},
                }
                if let Some(executed) = ctx.executed_filter_indices.get_mut(index) {
                    *executed = true;
                }
                let action = run_hook(filter, ctx, phase, self.records_filter_duration_metrics()).await;
                if let Some(response) = local_action(action).await {
                    return Some(response);
                }
            }
        }
        None
    }

    /// Unwind paired policies once. A replacement never restarts the phase.
    /// `ctx.response_header` must borrow the adapter-owned response slot.
    /// Returns whether any policy replaced the pending response.
    pub async fn filter_local_http_response(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        response: &mut LocalResponse,
    ) -> bool {
        let mut edits = crate::local_http::headers::HeaderEdits::default();
        let mut replaced = false;
        let Some(head) = ctx.response_header.as_deref_mut() else {
            response
                .replace_with_extensions(LocalResponse::internal_error(), &mut ctx.extensions)
                .await;
            return true;
        };
        *head = response.head();
        for (index, filter) in self.filters.iter().enumerate().rev() {
            if ctx.executed_filter_indices.get(index) != Some(&true) {
                continue;
            }
            let replacement = self.local_response_hook(filter, ctx, response, &mut edits).await;
            if let Some(replacement) = replacement {
                response.replace_with_extensions(replacement, &mut ctx.extensions).await;
                if let Some(head) = ctx.response_header.as_deref_mut() {
                    apply_replacement_head(head, response, &edits);
                }
                replaced = true;
            }
        }
        if let Some(head) = ctx.response_header.as_deref() {
            response.set_head(head);
        }
        ctx.extensions.insert(edits);
        replaced
    }

    /// Apply a paired response policy exactly once at its reverse position.
    async fn local_response_hook(
        &self,
        filter: &PipelineFilter,
        ctx: &mut HttpFilterContext<'_>,
        response: &mut LocalResponse,
        edits: &mut crate::local_http::headers::HeaderEdits,
    ) -> Option<LocalResponse> {
        let AnyFilter::Http(http) = &filter.filter else {
            return None;
        };
        let exchange = response.exchange(ctx);
        let ctx = &mut *exchange.ctx;
        if skip_by_response_conditions(http.as_ref(), &filter.response_conditions, ctx) {
            return None;
        }
        let before = ctx
            .response_header
            .as_deref()
            .map(|head| head.headers.clone())
            .unwrap_or_default();
        ctx.extensions
            .insert(crate::local_http::headers::PolicyHeaders::default());
        let replacement =
            local_action(run_hook(filter, ctx, Phase::Response, self.records_filter_duration_metrics()).await).await;
        let explicit = ctx
            .extensions
            .remove::<crate::local_http::headers::PolicyHeaders>()
            .unwrap_or_default();
        if let Some(head) = ctx.response_header.as_deref() {
            edits.record(&before, &head.headers, &explicit.touched);
        }
        edits.record_appends(explicit.appended);
        replacement
    }

    /// Finish configured access logging once, preserving request eligibility.
    pub fn complete_local_http(&self, ctx: &mut HttpFilterContext<'_>, status: u16) {
        if crate::access_record_already_emitted(ctx) {
            return;
        }
        let before_request_hooks = !ctx.executed_filter_indices.contains(&true);
        for (index, filter) in self.filters.iter().enumerate() {
            if let AnyFilter::Http(http) = &filter.filter
                && http.local_http_compatibility() == LocalCompatibility::Policy
                && (ctx.executed_filter_indices.get(index) == Some(&true)
                    || (before_request_hooks && local_conditions_match(filter, ctx).unwrap_or(false)))
                && !skip_by_response_conditions(http.as_ref(), &filter.response_conditions, ctx)
            {
                ctx.current_filter_id = Some(filter.filter_id);
                http.complete_local_http(ctx, status);
            }
        }
        ctx.current_filter_id = None;
        // Includes configured sampling/condition suppression: no fallback record.
        crate::mark_access_record_emitted(ctx);
    }
}

/// Install a replacement without letting its nominations erase prior policy edits.
fn apply_replacement_head(
    head: &mut crate::Response,
    response: &LocalResponse,
    edits: &crate::local_http::headers::HeaderEdits,
) {
    *head = response.head();
    strip_hop_by_hop(
        &mut head.headers,
        StripHopByHopOptions {
            static_headers: RESPONSE_HOP_BY_HOP_HEADERS,
            upgrade: UpgradePreserve::None,
            restore_chunked_framing: false,
            suppress_chunked_restore_on_websocket: false,
        },
    );
    edits.apply(&mut head.headers);
}

/// Local conditions are header-only; construction rejects upstream predicates.
fn local_conditions_match(filter: &PipelineFilter, ctx: &HttpFilterContext<'_>) -> Result<bool, FilterError> {
    should_execute_from(
        &filter.conditions,
        ctx.request,
        &EffectiveHeaders(ctx),
        ctx.bound_upstream_view(),
        super::http_utils::ctx_selected_upstream(ctx),
    )
    .map_err(|error| FilterError::from(error.to_string()))
}

/// Routing-only filters never evaluate policy conditions or execute hooks.
fn local_request_eligible(
    filter: &PipelineFilter,
    ctx: &HttpFilterContext<'_>,
    phase: Phase,
    deferred: bool,
) -> Result<bool, FilterError> {
    let AnyFilter::Http(http) = &filter.filter else {
        return Ok(false);
    };
    if http.local_http_compatibility() != LocalCompatibility::Policy
        || (matches!(phase, Phase::Head)
            && (!http.runs_request_head()
                || (http.admits_at_request_head() && (deferred || !filter.conditions.is_empty()))))
    {
        return Ok(false);
    }
    local_conditions_match(filter, ctx)
}

/// Invoke the real filter hooks with normal failure modes and duration metrics.
async fn run_hook(
    filter: &PipelineFilter,
    ctx: &mut HttpFilterContext<'_>,
    phase: Phase,
    metrics: bool,
) -> Result<FilterAction, FilterError> {
    let AnyFilter::Http(http) = &filter.filter else {
        return Err("incompatible local filter".into());
    };
    let mut invocation = filter.enter(ctx);
    let started = std::time::Instant::now();
    let (result, label) = match phase {
        Phase::Head => (http.on_request_head(&mut invocation).await, "request_head"),
        Phase::Request => (http.on_request(&mut invocation).await, "request"),
        Phase::Response => (http.on_response(&mut invocation).await, "response"),
    };
    drop(invocation);
    if metrics {
        crate::metrics::record_filter_duration(http.name(), label, "headers", started.elapsed().as_secs_f64());
    }
    if ctx
        .extensions
        .get::<LocalHttpActive>()
        .is_some_and(|active| active.claim.is_conflicted())
    {
        cancel_discarded_stream(result).await;
        return Err("conflicting local HTTP claim".into());
    }
    result.or_else(|error| {
        check_failure_mode(http.name(), error, label, filter.failure_mode)?;
        Ok(FilterAction::Continue)
    })
}

/// Apply the local source cleanup deadline to an action that cannot be delivered.
pub(super) async fn cancel_discarded_stream(action: Result<FilterAction, FilterError>) {
    if let Ok(FilterAction::StreamingTerminalResponse(response)) = action {
        LocalResponse::Streamed(*response).cancel().await;
    }
}

/// Unexpected terminal/body actions are local contract failures, never claims.
async fn local_action(action: Result<FilterAction, FilterError>) -> Option<LocalResponse> {
    match action {
        Ok(FilterAction::Continue) => None,
        Ok(FilterAction::Reject(rejection)) => {
            Some(LocalResponse::rejection(rejection).unwrap_or_else(|_| LocalResponse::internal_error()))
        },
        streaming @ Ok(FilterAction::StreamingTerminalResponse(_)) => {
            cancel_discarded_stream(streaming).await;
            Some(LocalResponse::internal_error())
        },
        Ok(FilterAction::TerminalResponse(_) | FilterAction::Release | FilterAction::BodyDone) | Err(_) => {
            Some(LocalResponse::internal_error())
        },
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use async_trait::async_trait;
    use praxis_core::config::FailureMode;
    use tracing::instrument::WithSubscriber as _;

    use super::{
        AnyFilter, FilterAction, FilterError, HttpFilterContext, LocalResponse, Phase, PipelineFilter, local_action,
        run_hook,
    };
    use crate::HttpFilter;

    #[tokio::test]
    async fn local_policy_errors_log_filter_cause_and_phase_for_both_failure_modes()
    -> Result<(), Box<dyn std::error::Error>> {
        for (phase, label) in [
            (Phase::Head, "request_head"),
            (Phase::Request, "request"),
            (Phase::Response, "response"),
        ] {
            for (mode, level) in [(FailureMode::Closed, "ERROR"), (FailureMode::Open, "WARN")] {
                let (response, output) = run_failing_policy(phase, mode).await?;
                match mode {
                    FailureMode::Closed => {
                        assert!(matches!(response, Some(LocalResponse::Buffered(response)) if response.status == 500));
                    },
                    FailureMode::Open => assert!(response.is_none()),
                }
                assert_eq!(output.lines().count(), 1, "each failure must be logged once: {output}");
                for expected in [level, "error_policy", "policy exploded", label] {
                    assert!(output.contains(expected), "missing {expected} in {output}");
                }
            }
        }
        Ok(())
    }

    /// Policy failure used to verify all local header phases.
    struct ErrorPolicy;

    #[async_trait]
    impl HttpFilter for ErrorPolicy {
        fn name(&self) -> &'static str {
            "error_policy"
        }

        async fn on_request_head(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
            self.on_request(ctx).await
        }

        async fn on_request(&self, _ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
            Err("policy exploded".into())
        }

        async fn on_response(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
            self.on_request(ctx).await
        }
    }

    /// Run a policy failure with a synchronous file-backed tracing subscriber.
    async fn run_failing_policy(
        phase: Phase,
        mode: FailureMode,
    ) -> Result<(Option<LocalResponse>, String), Box<dyn std::error::Error>> {
        let logs = tempfile::NamedTempFile::new()?;
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(Mutex::new(logs.reopen()?))
            .finish();
        let mut filter = PipelineFilter::new(0, AnyFilter::Http(Box::new(ErrorPolicy)), vec![], vec![]);
        filter.failure_mode = mode;
        let request = crate::test_utils::make_request(http::Method::POST, "/files");
        let mut ctx = crate::test_utils::make_filter_context(&request);
        let action = run_hook(&filter, &mut ctx, phase, false)
            .with_subscriber(subscriber)
            .await;
        Ok((local_action(action).await, std::fs::read_to_string(logs.path())?))
    }
}
