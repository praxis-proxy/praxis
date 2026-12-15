// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Fail-closed local execution, exercised with fake I/O before live serving.

mod delivery;
mod request;
#[cfg(test)]
mod tests;

use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use praxis_filter::{
    FilterError, FilterPipeline, HttpFilterContext, RequestExtensions, Response,
    local_http::{LocalCancellation, LocalClaim, LocalHttpHandler, LocalOutcome, LocalResponse},
};

/// Time to await local cleanup before continuing managed completion.
const LOCAL_CLEANUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);

/// Live adapters currently cannot install local-handler pipelines.
///
/// # Errors
/// Returns an error until the adapter implements all local transport duties.
pub fn require_supported_adapter(pipeline: &FilterPipeline) -> Result<(), FilterError> {
    if pipeline.has_local_http_routes() {
        return Err("local HTTP serving is unsupported by this adapter; see praxis-proxy/praxis#854".into());
    }
    Ok(())
}

/// Managed completion handed to the adapter once, including failed delivery.
#[derive(Clone, Copy, Debug)]
pub struct LocalCompletion {
    /// Final handler outcome.
    pub outcome: LocalOutcome,
    /// Last selected final response status.
    pub status: u16,
    /// Payload accepted from the request stream.
    pub request_bytes: u64,
    /// Filtered payload successfully written to the response stream.
    pub response_bytes: u64,
    /// Whether header commitment was attempted; errors cannot replace it.
    pub committed: bool,
    /// False requires HTTP/1 close or HTTP/2 stream termination, not connection closure.
    pub request_eof: bool,
}

impl LocalCompletion {
    /// Initial state before any request or response payload is touched.
    fn pending() -> Self {
        Self {
            outcome: LocalOutcome::Completed,
            status: 500,
            request_bytes: 0,
            response_bytes: 0,
            committed: false,
            request_eof: false,
        }
    }
}

/// Adapter obligations: bounded reads, awaited writes, no upstream capability.
#[async_trait]
pub trait LocalTransport: Send {
    /// Complete eligible 100-continue on the first approved body demand only.
    ///
    /// This operation is cancellation safe and idempotent. Keep acceptance
    /// progress in the transport, not in this call's future: if a handler drops
    /// a pending body pull, the next call resumes the same interim write rather
    /// than starting another one. Return success only after that write finishes;
    /// retain an error instead of retrying a write with uncertain progress.
    /// Requests without an eligible expectation complete without an interim write.
    async fn accept_body(&mut self) -> Result<(), FilterError>;
    /// Read one bounded payload chunk. Explicit EOF must be sticky.
    ///
    /// If a pending read is dropped, retain any bytes already consumed and
    /// partial read progress in the transport. The next call resumes the read
    /// so each payload byte is returned exactly once.
    async fn read_body(&mut self) -> Result<Option<Bytes>, FilterError>;
    /// Commit final headers. Any error may mean partial commitment.
    async fn write_head(&mut self, head: &Response) -> Result<(), FilterError>;
    /// Await downstream backpressure before another source pull.
    async fn write_body(&mut self, chunk: Bytes) -> Result<(), FilterError>;
    /// Complete delivery; an unread request requires HTTP/1 close or H2 stream termination.
    async fn finish(&mut self, request_eof: bool) -> Result<(), FilterError>;
    /// Abort delivery on the affected stream, preserving unrelated HTTP/2 streams.
    ///
    /// The coordinator may drop this future after one second. The transport
    /// remains responsible for terminating the affected stream.
    async fn abort(&mut self);
    /// Record request metrics and adapter completion once. No fallback logging.
    fn complete(&mut self, completion: LocalCompletion, ctx: &HttpFilterContext<'_>);
}

/// Single owner of claim, cancellation, finalization, logging, and completion.
/// The request's first `run` owns delivery and completion across repeated claims.
pub struct LocalExchange {
    /// Frozen ownership of the original admitted route.
    claim: LocalClaim,
    /// Synchronous cancellation remains effective if the future is dropped.
    cancellation: LocalCancellation,
    /// Constructed only after approval, finalized on managed exits.
    handler: Option<Box<dyn LocalHttpHandler>>,
}

impl LocalExchange {
    /// Match before any head processing, body selection, reads, or dispatch.
    /// `None` alone permits ordinary proxy processing.
    pub fn claim(pipeline: &Arc<FilterPipeline>, ctx: &mut HttpFilterContext<'_>) -> Option<Self> {
        pipeline.claim_local_http(ctx).map(|claim| Self {
            claim,
            cancellation: LocalCancellation::default(),
            handler: None,
        })
    }

    /// Cancellation can be signalled by disconnect/shutdown observers.
    pub fn cancellation(&self) -> LocalCancellation {
        self.cancellation.clone()
    }

    /// Frozen declaration, including the original route's limits.
    pub fn route(&self) -> &praxis_filter::local_http::LocalRoute {
        self.claim.route()
    }

    /// Complete all managed lifecycle work exactly once; never dispatch upstream.
    /// `ctx.response_header` must borrow a response slot for header policies.
    /// A repeated exchange returns an uncommitted failure without transport I/O.
    pub async fn run(mut self, ctx: &mut HttpFilterContext<'_>, transport: &mut dyn LocalTransport) -> LocalCompletion {
        let mut completion = LocalCompletion::pending();
        if !self.claim.try_start_exchange() {
            completion.outcome = LocalOutcome::Failed;
            return completion;
        }
        let mut response = self.prepare_response(ctx, transport, &mut completion).await;
        delivery::Delivery {
            claim: &self.claim,
            cancellation: &self.cancellation,
        }
        .deliver(ctx, transport, &mut response, &mut completion)
        .await;
        self.cancellation.cancel();
        response.recover_extensions(&mut ctx.extensions);
        self.finalize_handler(completion.outcome).await;
        self.claim.pipeline().complete_local_http(ctx, completion.status);
        transport.complete(completion, ctx);
        completion
    }

    /// Give the handler time to clean up before reporting completion.
    async fn finalize_handler(&mut self, outcome: LocalOutcome) {
        if let Some(handler) = &mut self.handler
            && tokio::time::timeout(LOCAL_CLEANUP_TIMEOUT, handler.finalize(outcome))
                .await
                .is_err()
        {
            tracing::warn!(route_id = %self.claim.route().id, ?outcome, "local HTTP handler finalization timed out");
        }
    }

    /// Prepare a valid pending response and apply paired policies once.
    async fn prepare_response(
        &mut self,
        ctx: &mut HttpFilterContext<'_>,
        transport: &mut dyn LocalTransport,
        completion: &mut LocalCompletion,
    ) -> LocalResponse {
        let mut response = {
            let loan = ResponseSlotLoan::new(ctx);
            self.prepare(loan.context, transport, completion).await
        };
        let invalid_status = response.has_invalid_status();
        if invalid_status {
            Self::discard_response(response, &self.cancellation, &mut ctx.extensions).await;
            response = LocalResponse::internal_error();
            completion.outcome = LocalOutcome::Failed;
        }
        delivery::strip_response_hop_by_hop(match &mut response {
            LocalResponse::Buffered(response) => &mut response.headers,
            LocalResponse::Streamed(response) => &mut response.headers,
        });
        let response_replaced = self.claim.filter_response(ctx, &mut response, &self.cancellation).await;
        if response_replaced && !invalid_status {
            completion.outcome = LocalOutcome::PolicyDenied;
        }
        response
    }

    /// Approve headers before constructing or invoking the service.
    async fn prepare(
        &mut self,
        ctx: &mut HttpFilterContext<'_>,
        transport: &mut dyn LocalTransport,
        completion: &mut LocalCompletion,
    ) -> LocalResponse {
        ctx.executed_filter_indices = vec![false; self.claim.pipeline().len()];
        let approval = tokio::select! {
            biased;
            () = self.cancellation.cancelled() => { completion.outcome = LocalOutcome::Cancelled; return LocalResponse::internal_error(); },
            approval = self.claim.approve(ctx) => approval,
        };
        if let Some(response) = approval {
            completion.outcome = LocalOutcome::PolicyDenied;
            return response;
        }
        if let Some((status, outcome)) = request::length_rejection(&ctx.request.headers, self.route().request_limit) {
            completion.outcome = outcome;
            return LocalResponse::Buffered(praxis_filter::TerminalResponse::new(status));
        }
        self.handler = match self.claim.create_handler() {
            Ok(handler) => Some(handler),
            Err(error) => {
                completion.outcome = LocalOutcome::Failed;
                tracing::error!(
                    route_id = %self.route().id,
                    outcome = ?completion.outcome,
                    %error,
                    "local HTTP handler factory failed"
                );
                return LocalResponse::internal_error();
            },
        };
        self.execute_handler(ctx, transport, completion).await
    }

    /// Latch stream faults even if a handler catches and ignores a read error.
    async fn execute_handler(
        &mut self,
        ctx: &mut HttpFilterContext<'_>,
        transport: &mut dyn LocalTransport,
        completion: &mut LocalCompletion,
    ) -> LocalResponse {
        let route = self.claim.route();
        let mut body = request::RequestStream::new(transport, route, &self.cancellation);
        let result = if let Some(handler) = &mut self.handler {
            tokio::select! {
                biased;
                () = self.cancellation.cancelled() => Err(FilterError::from("local request cancelled")),
                response = self.claim.execute_handler(handler.as_mut(), ctx, &mut body, &self.cancellation) => response,
            }
        } else {
            Err("missing local handler".into())
        };
        completion.request_bytes = body.counter.total();
        completion.request_eof = body.eof;
        ctx.request_body_bytes = completion.request_bytes;
        let fault = body
            .fault
            .or_else(|| self.claim.is_conflicted().then_some(LocalOutcome::Failed));
        Self::resolve_result(
            &route.id,
            &self.cancellation,
            result,
            fault,
            completion,
            &mut ctx.extensions,
        )
        .await
    }

    /// Preserve sticky read failures and terminate discarded response sources.
    #[expect(
        clippy::too_many_arguments,
        reason = "result resolution borrows cancellation, completion, and extensions independently"
    )]
    async fn resolve_result(
        route_id: &str,
        cancellation: &LocalCancellation,
        result: Result<LocalResponse, FilterError>,
        fault: Option<LocalOutcome>,
        completion: &mut LocalCompletion,
        extensions: &mut RequestExtensions,
    ) -> LocalResponse {
        if let Some(outcome) = fault {
            completion.outcome = outcome;
        } else if cancellation.is_cancelled() {
            completion.outcome = LocalOutcome::Cancelled;
        } else if result.is_err() {
            completion.outcome = LocalOutcome::Failed;
        }
        match result {
            Ok(response) if fault.is_some() || cancellation.is_cancelled() => {
                Self::discard_response(response, cancellation, extensions).await;
            },
            Ok(response) => return response,
            Err(error) => {
                tracing::warn!(%route_id, outcome = ?completion.outcome, %error, "local HTTP handler execution failed");
            },
        }
        let status = if fault == Some(LocalOutcome::LimitExceeded) {
            413
        } else {
            500
        };
        LocalResponse::Buffered(praxis_filter::TerminalResponse::new(status))
    }

    /// Recover source extensions after cleanup, even if cancellation or timeout interrupts it.
    async fn discard_response(
        mut response: LocalResponse,
        cancellation: &LocalCancellation,
        extensions: &mut RequestExtensions,
    ) {
        tokio::select! {
            biased;
            () = response.cancel() => {},
            () = cancellation.cancelled() => {},
        }
        response.recover_extensions(extensions);
    }
}

impl Drop for LocalExchange {
    fn drop(&mut self) {
        self.cancellation.cancel();
    }
}

/// Keep the adapter response slot hidden during request preparation.
struct ResponseSlotLoan<'scope, 'request> {
    /// Context available to the request policies and handler.
    context: &'scope mut HttpFilterContext<'request>,
    /// Adapter slot restored before response policies or on cancellation.
    slot: Option<&'request mut Response>,
}

impl<'scope, 'request> ResponseSlotLoan<'scope, 'request> {
    /// Take the adapter slot until this scope drops.
    fn new(context: &'scope mut HttpFilterContext<'request>) -> Self {
        let slot = context.response_header.take();
        Self { context, slot }
    }
}

impl Drop for ResponseSlotLoan<'_, '_> {
    fn drop(&mut self) {
        self.context.response_header = self.slot.take();
    }
}
