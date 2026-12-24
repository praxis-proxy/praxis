// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Best-effort listener records for interrupted responses.

use super::{FilterPipeline, branch, completion_response_matches, filter::PipelineFilter, for_each_pipeline_filter};
use crate::{HttpFilterContext, any_filter::AnyFilter};

#[expect(
    clippy::multiple_inherent_impl,
    reason = "pipeline concerns are split across modules"
)]
impl FilterPipeline {
    /// Let the first matching top-level access log claim the request's access record.
    pub fn emit_deferred_access_record(&self, ctx: &mut HttpFilterContext<'_>, status: u16) -> bool {
        self.deferred_access_log(ctx)
            .is_some_and(|entry| emit(entry, ctx, status))
    }

    /// Emit independent records and at most one access record after delivery was interrupted.
    ///
    /// Call after completion observers and pending bodyless records.
    /// A producer's result affects only its own record.
    pub fn emit_deferred_records(&self, ctx: &mut HttpFilterContext<'_>, status: u16) {
        if ctx.response_delivery_complete == Some(true) || ctx.extensions.get::<Dispatched>().is_some() {
            return;
        }
        ctx.extensions.insert(Dispatched);

        if !crate::access_record_already_emitted(ctx)
            && let Some(entry) = self.deferred_access_log(ctx)
            && !emit(entry, ctx, status)
        {
            crate::emit_access_record(ctx, status);
        }

        for entry in &self.filters {
            emit_independent(entry, ctx, status);
            if ctx.executed_branch_filters.is_empty() {
                continue;
            }
            for branch in &entry.branches {
                for_each_pipeline_filter(&branch.filters, &mut |child| {
                    if branch::branch_filter_executed(&ctx.executed_branch_filters, child.filter_id) {
                        emit_independent(child, ctx, status);
                    }
                });
            }
        }
    }

    /// Whether an interrupted listener request needs deferred dispatch.
    ///
    /// ```
    /// use std::sync::{Arc, mpsc};
    ///
    /// use async_trait::async_trait;
    /// use praxis_filter::{
    ///     FilterAction, FilterEntry, FilterError, FilterFactory, FilterPipeline, FilterRegistry,
    ///     HttpFilter, HttpFilterContext,
    /// };
    ///
    /// struct Interrupted(mpsc::SyncSender<u16>);
    ///
    /// #[async_trait]
    /// impl HttpFilter for Interrupted {
    ///     fn name(&self) -> &'static str {
    ///         "interrupted"
    ///     }
    ///
    ///     fn emit_deferred_record(&self, _: &HttpFilterContext<'_>, status: u16) -> bool {
    ///         self.0.try_send(status).is_ok()
    ///     }
    ///
    ///     async fn on_request(
    ///         &self,
    ///         _: &mut HttpFilterContext<'_>,
    ///     ) -> Result<FilterAction, FilterError> {
    ///         Ok(FilterAction::Continue)
    ///     }
    ///
    ///     fn produces_deferred_records(&self) -> bool {
    ///         true
    ///     }
    /// }
    ///
    /// let (sender, _records) = mpsc::sync_channel(32);
    /// let mut registry = FilterRegistry::with_builtins();
    /// let factory = FilterFactory::Http(Arc::new(move |_| Ok(Box::new(Interrupted(sender.clone())))));
    /// registry.register("interrupted", factory).unwrap();
    /// let mut entries: Vec<FilterEntry> = serde_yaml::from_str("- filter: interrupted").unwrap();
    /// let pipeline = FilterPipeline::build(&mut entries, &registry).unwrap();
    /// assert!(pipeline.has_deferred_record_producer());
    /// assert!(!pipeline.has_request_completion_observer());
    /// ```
    pub fn has_deferred_record_producer(&self) -> bool {
        /// Whether this invocation or one of its branch filters opts in.
        fn produces(entry: &PipelineFilter) -> bool {
            entry.filter.produces_deferred_records()
                || entry.branches.iter().flat_map(|branch| &branch.filters).any(produces)
        }
        self.filters.iter().any(|entry| is_access_log(entry) || produces(entry))
    }

    /// Access logs share a single fallback, even when the selected log samples the record out.
    fn deferred_access_log(&self, ctx: &HttpFilterContext<'_>) -> Option<&PipelineFilter> {
        self.filters
            .iter()
            .find(|entry| is_access_log(entry) && entry.request_matches(ctx))
    }
}

// -----------------------------------------------------------------------------
// Utilities
// -----------------------------------------------------------------------------

/// One deferred pass per request, including producers whose sink declined a record.
struct Dispatched;

/// Run a producer with its own per-request state and outbound binding.
fn emit(entry: &PipelineFilter, ctx: &mut HttpFilterContext<'_>, status: u16) -> bool {
    let invocation = entry.enter(ctx);
    let _activity = crate::metrics::FilterActivity::new(entry.filter.name());
    let claimed = entry.filter.emit_deferred_record(&invocation, status);
    drop(invocation);
    claimed
}

/// Other publishers neither consume nor depend on the access log's claim.
fn emit_independent(entry: &PipelineFilter, ctx: &mut HttpFilterContext<'_>, status: u16) {
    if entry.filter.produces_deferred_records()
        && !is_access_log(entry)
        && entry.request_matches(ctx)
        && completion_response_matches(entry, ctx, status)
    {
        let _claimed = emit(entry, ctx, status);
    }
}


/// Existing access-log implementations predate the opt-in hook.
fn is_access_log(entry: &PipelineFilter) -> bool {
    matches!(&entry.filter, AnyFilter::Http(filter) if filter.name() == "access_log")
}
