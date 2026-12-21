// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Nested filter-context construction for a filtered sub-request.

use std::{collections::HashMap, sync::Arc, time::Instant};

use crate::{FilterPipeline, HttpFilterContext, SubRequestResponseMode, pipeline::CompletionResponseHooks};

/// Runtime resources inherited from the pipeline that owns the executor.
///
/// These mirror the server-injected resources on the outer request so a
/// nested step pipeline observes the same identity, health, and timing
/// context as the request that spawned it.
#[derive(Clone, Copy)]
pub(super) struct SubrequestRuntimeResources<'a> {
    /// Original downstream client address.
    pub(super) client_addr: Option<std::net::IpAddr>,

    /// Original downstream client address and port.
    pub(super) client_socket_addr: Option<std::net::SocketAddr>,

    /// Local address and port the original downstream connection arrived on.
    pub(super) local_socket_addr: Option<std::net::SocketAddr>,

    /// Whether the original downstream connection uses TLS.
    pub(super) downstream_tls: bool,

    /// Shared endpoint-health state.
    pub(super) health_registry: Option<&'a praxis_core::health::HealthRegistry>,

    /// Shared request ID generator.
    pub(super) id_generator: &'a praxis_core::id::IdGenerator,

    /// Named runtime key-value stores.
    pub(super) kv_stores: Option<&'a praxis_core::kv::KvStoreRegistry>,

    /// Shared sticky-session store registry.
    pub(super) session_stores: Option<&'a Arc<crate::SessionStoreRegistry>>,

    /// Verified downstream mTLS identity.
    pub(super) peer_identity: Option<&'a Arc<praxis_tls::TlsPeerIdentity>>,

    /// Start time of the containing client request.
    pub(super) request_start: Instant,

    /// Shared client used for recursive subrequests.
    pub(super) subrequest_client: Option<&'a praxis_core::subrequest::SubRequestClient>,

    /// Background job submission handle.
    pub(super) job_handle: Option<&'a crate::jobs::JobHandle>,

    /// Server-provided wall-clock source.
    pub(super) time_source: &'a dyn praxis_core::time::TimeSource,
}

/// The live callout resources needed by a deferred completion hook.
pub(super) struct CompletionContext {
    /// The selected cluster, when the callout targeted one.
    pub(super) cluster: Option<Arc<str>>,
    /// The executor's client, which the child pipeline may not carry.
    pub(super) client: Option<praxis_core::subrequest::SubRequestClient>,
    /// The response mode selected for the callout.
    pub(super) response_mode: SubRequestResponseMode,
    /// Resolved upstream exposed by the request context.
    pub(super) upstream: Option<praxis_core::connectivity::Upstream>,
    /// Whether the callout reached the transport phase.
    pub(super) upstream_reached: bool,
    /// Index of the selected endpoint, when available.
    pub(super) selected_endpoint_index: Option<usize>,
    /// Request bytes accounted for during the callout.
    pub(super) request_body_bytes: u64,
}

/// Owns response-hook evidence for one outbound exchange.
pub(super) struct CalloutCompletion {
    /// Decisions belonging to the caller's pipeline, restored after dispatch.
    parent_hooks: Option<CompletionResponseHooks>,
    /// Final child decisions retained across streaming extension exchanges.
    child_hooks: Option<CompletionResponseHooks>,
    /// Resources from the live context, captured when a response is opened.
    pub(super) context: Option<CompletionContext>,
    /// Runtime available when the exchange started. The body can be dropped
    /// by a thread with no current Tokio runtime.
    runtime: Option<tokio::runtime::Handle>,
    /// Link completion to the request even if another thread drops the body.
    span: tracing::Span,
    /// Status returned to the caller, or zero before a response is handed over.
    pub(super) status: u16,
}

impl CalloutCompletion {
    /// Emit the child pipeline's completion and restore the caller's evidence.
    fn emit(self, pipeline: &FilterPipeline, ctx: &mut HttpFilterContext<'_>) {
        ctx.response_header = None;
        let _runtime = self.runtime.as_ref().map(tokio::runtime::Handle::enter);
        if !std::thread::panicking() {
            let _span = self.span.enter();
            pipeline.emit_request_completion(ctx, self.status);
        }
        ctx.extensions.remove::<CompletionResponseHooks>();
        if let Some(hooks) = self.parent_hooks {
            ctx.extensions.insert(hooks);
        }
    }

    /// Dispatch using the child response evidence, preserving any listener evidence.
    pub(super) fn emit_from_continuation(mut self, pipeline: &FilterPipeline, ctx: &mut HttpFilterContext<'_>) {
        let caller_hooks = ctx.extensions.remove::<CompletionResponseHooks>();
        if let Some(hooks) = self.child_hooks.take() {
            ctx.extensions.insert(hooks);
        }
        self.emit(pipeline, ctx);
        if let Some(hooks) = caller_hooks {
            ctx.extensions.insert(hooks);
        }
    }
}

/// A nested [`HttpFilterContext`] that settles completion and cluster admission on drop.
pub(super) struct ScopedSubrequestContext<'a> {
    /// The guarded context. Private, and never moved out of, so the [`Drop`]
    /// impl below stays legal; reached through [`Deref`](std::ops::Deref).
    ctx: HttpFilterContext<'a>,
    /// Caller invocation to restore when the projected extensions leave this context.
    #[cfg(feature = "chain-binding")]
    pub(super) parent_scope: crate::extensions::OutboundScope,
    /// Completion is armed only for callouts whose chains contain observers.
    completion: Option<(&'a FilterPipeline, CalloutCompletion)>,
}

impl<'a> std::ops::Deref for ScopedSubrequestContext<'a> {
    type Target = HttpFilterContext<'a>;

    fn deref(&self) -> &Self::Target {
        &self.ctx
    }
}

impl std::ops::DerefMut for ScopedSubrequestContext<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.ctx
    }
}

impl<'a> ScopedSubrequestContext<'a> {
    /// Wrap an already-built context so a test can exercise the release on
    /// drop without standing up a whole sub-request.
    #[cfg(test)]
    pub(super) fn for_test(ctx: HttpFilterContext<'a>) -> Self {
        Self {
            ctx,
            completion: None,
            #[cfg(feature = "chain-binding")]
            parent_scope: crate::extensions::OutboundScope::default(),
        }
    }

    /// Isolate completion response conditions from the caller's pipeline.
    pub(super) fn arm_completion(&mut self, pipeline: &'a FilterPipeline) {
        if pipeline.has_request_completion_observer() {
            let parent_hooks = self.ctx.extensions.remove::<CompletionResponseHooks>();
            self.ctx.extensions.insert(CompletionResponseHooks::callout());
            self.completion = Some((
                pipeline,
                CalloutCompletion {
                    parent_hooks,
                    child_hooks: None,
                    context: None,
                    runtime: tokio::runtime::Handle::try_current().ok(),
                    span: tracing::Span::current(),
                    status: 0,
                },
            ));
        }
    }

    /// Transfer completion ownership to the response continuation.
    pub(super) fn take_completion(&mut self) -> Option<CalloutCompletion> {
        self.completion.take().map(|(_, mut completion)| {
            completion.child_hooks = self.ctx.extensions.remove::<CompletionResponseHooks>();
            if let Some(hooks) = completion.parent_hooks.take() {
                self.ctx.extensions.insert(hooks);
            }
            completion.context = Some(CompletionContext {
                cluster: self.ctx.cluster.clone(),
                client: self.ctx.subrequest_client.cloned(),
                response_mode: self.ctx.subrequest_response_mode,
                upstream: self.ctx.upstream.clone(),
                upstream_reached: self.ctx.upstream_reached,
                selected_endpoint_index: self.ctx.selected_endpoint_index,
                request_body_bytes: self.ctx.request_body_bytes,
            });
            completion
        })
    }

    /// Settle an exchange that ended without a caller-visible response.
    pub(super) fn finish_without_response(&mut self) {
        if let Some((pipeline, completion)) = self.completion.take() {
            completion.emit(pipeline, &mut self.ctx);
        }
    }
}

impl Drop for ScopedSubrequestContext<'_> {
    fn drop(&mut self) {
        self.finish_without_response();
        let Some(lease) = self.ctx.cluster_admission.take() else {
            return;
        };
        if !lease.release() {
            return;
        }
        if let Some(endpoint_lease) = self.ctx.endpoint_lease.take() {
            endpoint_lease.release();
        } else if let (Some(reselector), Some(upstream)) = (&self.ctx.endpoint_reselector, &self.ctx.upstream) {
            reselector.release(&upstream.address);
        }
        tracing::debug!("returned a sub-request's cluster admission slot without a response phase");
    }
}

/// Build a [`ScopedSubrequestContext`] for running a sub-request's pipeline,
/// inheriting server-injected resources from the containing request.
#[expect(clippy::too_many_lines, reason = "all fields must be initialized")]
pub(super) fn build_sub_filter_context<'a>(
    pipeline: &'a FilterPipeline,
    request: &'a crate::Request,
    runtime: SubrequestRuntimeResources<'a>,
) -> ScopedSubrequestContext<'a> {
    let ctx = HttpFilterContext {
        grpc_completion: None,
        buffered_request_body: None,
        body_done_indices: Vec::new(),
        branch_iterations: HashMap::new(),
        client_addr: runtime.client_addr,
        client_socket_addr: runtime.client_socket_addr,
        local_socket_addr: runtime.local_socket_addr,
        cluster: None,
        current_filter_id: None,
        downstream_tls: runtime.downstream_tls,
        extensions: crate::RequestExtensions::default(),
        executed_branch_filters: Vec::new(),
        executed_filter_indices: Vec::new(),
        extra_request_headers: Vec::new(),
        filter_metadata: crate::FilterMetadata::default(),
        filter_results: HashMap::new(),
        filter_state: HashMap::new(),
        health_registry: runtime.health_registry,
        id_generator: runtime.id_generator,
        kv_stores: runtime.kv_stores,
        session_stores: runtime.session_stores,
        metrics_route: None,
        peer_identity: runtime.peer_identity.cloned(),
        prior_pre_read_mutations: Vec::new(),
        pre_read_mutations: Vec::new(),
        request,
        request_body_bytes: 0,
        request_body_mode: pipeline.request_body_mode_for(request),
        request_headers_to_remove: Vec::new(),
        request_headers_to_set: Vec::new(),
        request_header_mutations: Vec::new(),
        request_start: runtime.request_start,
        response_body_bytes: 0,
        response_delivery_complete: None,
        response_body_mode: pipeline.body_capabilities().response_body_mode,
        response_header: None,
        upstream_head_ended_stream: false,
        response_headers_modified: false,
        upstream_reached: false,
        rewritten_path: None,
        selected_endpoint_index: None,
        attempted_endpoints: Vec::new(),
        retry_policy: None,
        route_retry_policy: None,
        hedge_policy: None,
        cluster_admission: None,
        endpoint_lease: None,
        endpoint_reselector: None,
        pinned_endpoint_address: None,
        structured_metadata: HashMap::new(),
        subrequest_client: runtime.subrequest_client,
        job_handle: runtime.job_handle,
        subrequest_response_mode: SubRequestResponseMode::Buffered,
        time_source: runtime.time_source,
        upstream: None,
    };
    ScopedSubrequestContext {
        ctx,
        completion: None,
        #[cfg(feature = "chain-binding")]
        parent_scope: crate::extensions::OutboundScope::default(),
    }
}
