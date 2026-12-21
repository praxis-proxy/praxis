// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Instrumented bounded I/O, handlers, policies, and upstream dispatch spies.

use std::{
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use bytes::Bytes;
use praxis_filter::{
    BodyAccess, BodyMode, BodyRequirement, FilterAction, FilterEntry, FilterError, FilterFactory, FilterPipeline,
    FilterRegistry, HttpFilter, HttpFilterContext, Request, RequestExtensions, Response, StreamingResponseBody,
    StreamingTerminalResponse, local_http::*,
};

use super::super::{LocalCompletion, LocalExchange, LocalTransport};

#[derive(Clone, Default)]
pub(super) struct State {
    pub(super) inner: Arc<Mutex<Observations>>,
    pub(super) source_cancel_started: Arc<tokio::sync::Notify>,
}
#[derive(Clone, Copy, Default, Eq, PartialEq)]
pub(super) enum WriteMode {
    #[default]
    Ready,
    Disconnected,
    Blocked,
}

/// An operation that fails while the coordinator drives the fake transport.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum TransportFailure {
    /// Request-body acceptance fails before reading input.
    AcceptBody,
    /// Header output fails after starting commitment.
    WriteHead,
    /// Delivery fails while finishing the response.
    Finish,
}

#[derive(Default)]
pub(super) struct Observations {
    pub(super) events: Vec<String>,
    pub(super) pipeline: Option<std::sync::Weak<FilterPipeline>>,
    pub(super) upstream_connections: usize,
    pub(super) forwarded_bytes: u64,
    pub(super) completions: usize,
    /// Outcome from the most recent transport completion.
    pub(super) completion_outcome: Option<LocalOutcome>,
    pub(super) finalizations: Vec<LocalOutcome>,
    /// Delay injected into handler finalization.
    pub(super) finalizer_delay: Option<Duration>,
    /// Delay injected into transport abort.
    pub(super) abort_delay: Option<Duration>,
    pub(super) source_cancels: usize,
    pub(super) source_cancel_completions: usize,
    pub(super) block_source_cancel: bool,
    pub(super) suppressed: usize,
    pub(super) max_chunk: usize,
    pub(super) reusable: Option<bool>,
    pub(super) head: Option<(u16, http::HeaderMap)>,
    pub(super) write_mode: WriteMode,
    pub(super) fail_read: bool,
    /// Fault injected at the selected transport operation.
    pub(super) transport_failure: Option<TransportFailure>,
    /// Cancellation signalled after a header write starts.
    pub(super) cancel_on_head_write: Option<LocalCancellation>,
    pub(super) cancel_on_write: Option<LocalCancellation>,
    pub(super) completion_extensions: Vec<&'static str>,
}
impl State {
    pub(super) fn event(&self, event: impl Into<String>) {
        self.inner.lock().unwrap().events.push(event.into());
    }

    fn reclaim(&self, ctx: &mut HttpFilterContext<'_>) {
        if let Some(extensions) = ctx.extensions.get_mut::<ExtensionState>() {
            extensions.0.push("reclaim");
        }
        let pipeline = self.inner.lock().unwrap().pipeline.as_ref().unwrap().upgrade().unwrap();
        assert!(pipeline.claim_local_http(ctx).is_some());
    }

    pub(super) fn events(&self) -> Vec<String> {
        self.inner.lock().unwrap().events.clone()
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) enum Behavior {
    Pass,
    RejectHead,
    RejectRequest,
    ErrorRequest,
    TerminalRequest,
    RejectResponse,
    InvalidResponseStatus,
    RecordResponseHeaders,
    ExpandBody,
    DropBody,
    TerminalBody,
    StreamTerminalBody { reclaim: bool },
    PromoteHead,
    ReclaimRequest,
    ReclaimStreamRequest,
    ReclaimResponse,
    ReclaimBody,
    Extensions,
    WaitResponse,
    WaitResponseBody { end_of_stream: bool },
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum HandlerKind {
    Consume,
    ObserveRequestChunks,
    Buffered,
    Early,
    Error,
    FactoryError,
    /// Stream an empty payload chunk before the generated data.
    EmptyChunkFirst,
    SourceErrorBefore,
    SourceErrorAfter,
    SuppressWait,
    Wait,
    SwallowRead,
    DropPendingFirstPull,
    Reclaim,
}

#[derive(Clone)]
pub(super) struct Fixture {
    pub(super) name: &'static str,
    pub(super) routes: Vec<LocalRoute>,
    pub(super) state: State,
    pub(super) behavior: Behavior,
    pub(super) head_admission: Option<u16>,
    pub(super) handler: HandlerKind,
    pub(super) rejection_headers: http::HeaderMap,
    pub(super) response_bytes: u64,
    pub(super) response_status: u16,
    pub(super) response_headers: http::HeaderMap,
    pub(super) compatibility: LocalCompatibility,
    pub(super) request_access: BodyAccess,
    pub(super) selected_access: BodyAccess,
    /// Request body handling advertised by the fixture.
    pub(super) request_mode: BodyMode,
    pub(super) response_mode: BodyMode,
    pub(super) source_extensions: bool,
    pub(super) stateful: bool,
}
impl Fixture {
    pub(super) fn policy(name: &'static str, state: State) -> Self {
        Self {
            name,
            routes: vec![],
            state,
            behavior: Behavior::Pass,
            head_admission: None,
            handler: HandlerKind::Consume,
            rejection_headers: http::HeaderMap::new(),
            response_bytes: 4,
            response_status: 200,
            response_headers: http::HeaderMap::new(),
            compatibility: LocalCompatibility::Policy,
            request_access: BodyAccess::None,
            selected_access: BodyAccess::None,
            request_mode: BodyMode::Stream,
            response_mode: BodyMode::Stream,
            source_extensions: false,
            stateful: false,
        }
    }

    pub(super) fn owner(state: State) -> Self {
        let mut owner = Self::policy("owner", state);
        owner.routes.push(LocalRoute {
            id: "files".into(),
            methods: LocalMethods::All,
            path: LocalPath::SegmentPrefix("/files".into()),
            body: LocalBodyOwnership::Exclusive,
            request_limit: 536_870_912,
            response_limit: 536_870_912,
        });
        owner
    }

    pub(super) fn routing(state: State) -> Self {
        let mut routing = Self::policy("routing", state);
        routing.compatibility = LocalCompatibility::UpstreamRoutingOnly;
        routing
    }

    /// Supply a distinct stream for a policy action that will be discarded.
    fn streaming_terminal_action(&self) -> FilterAction {
        FilterAction::StreamingTerminalResponse(Box::new(StreamingTerminalResponse::new(
            200,
            Box::new(Source {
                state: self.state.clone(),
                kind: HandlerKind::Consume,
                remaining: 0,
                pulled: false,
                extensions: None,
            }),
        )))
    }
}
#[async_trait]
impl HttpFilter for Fixture {
    fn name(&self) -> &'static str {
        self.name
    }

    fn local_http_routes(&self) -> &[LocalRoute] {
        &self.routes
    }

    fn local_http_compatibility(&self) -> LocalCompatibility {
        self.compatibility
    }

    fn request_body_access(&self) -> BodyAccess {
        self.request_access
    }

    fn selected_upstream_request_body_access(&self) -> BodyAccess {
        self.selected_access
    }

    fn request_body_mode(&self) -> BodyMode {
        self.request_mode
    }

    fn response_body_access(&self) -> BodyAccess {
        BodyAccess::ReadWrite(BodyRequirement::Optional)
    }

    fn response_body_mode(&self) -> BodyMode {
        self.response_mode
    }

    fn runs_request_head(&self) -> bool {
        true
    }

    fn admits_at_request_head(&self) -> bool {
        self.head_admission.is_some()
    }

    fn create_local_http_handler(&self, _route: &str) -> Result<Box<dyn LocalHttpHandler>, FilterError> {
        self.state.event("factory");
        if self.handler == HandlerKind::FactoryError {
            return Err("factory failed".into());
        }
        Ok(Box::new(Handler {
            state: self.state.clone(),
            kind: self.handler,
            response_bytes: self.response_bytes,
            response_status: self.response_status,
            response_headers: self.response_headers.clone(),
            source_extensions: self.source_extensions,
            filter_state: self.stateful.then_some(self.name),
        }))
    }

    async fn on_request_head(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        self.state.event(format!("head:{}", self.name));
        if matches!(self.behavior, Behavior::PromoteHead) {
            ctx.request_headers_to_set.push((
                http::header::HeaderName::from_static("x-praxis-approved"),
                http::HeaderValue::from_static("yes"),
            ));
        }
        if let Some(status) = self.head_admission {
            return Ok(FilterAction::Reject(praxis_filter::Rejection::status(status)));
        }
        Ok(if matches!(self.behavior, Behavior::RejectHead) {
            FilterAction::Reject(praxis_filter::Rejection::status(403))
        } else {
            FilterAction::Continue
        })
    }

    async fn on_request(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        self.state.event(format!("request:{}", self.name));
        if self.stateful {
            ctx.insert_filter_state(self.name);
        }
        if self.compatibility == LocalCompatibility::UpstreamRoutingOnly {
            let mut inner = self.state.inner.lock().unwrap();
            inner.upstream_connections += 1;
            inner.forwarded_bytes += 4;
        }
        if let Some(status) = self.head_admission {
            return Ok(FilterAction::Reject(praxis_filter::Rejection::status(status)));
        }
        match self.behavior {
            Behavior::RejectRequest => Ok(FilterAction::Reject(praxis_filter::Rejection::status(403))),
            Behavior::ReclaimRequest => {
                self.state.reclaim(ctx);
                Ok(FilterAction::Continue)
            },
            Behavior::ReclaimStreamRequest => {
                self.state.reclaim(ctx);
                Ok(self.streaming_terminal_action())
            },
            Behavior::ErrorRequest => Err("policy failed".into()),
            Behavior::TerminalRequest => Ok(FilterAction::TerminalResponse(Box::new(
                praxis_filter::TerminalResponse::new(200),
            ))),
            Behavior::Pass
            | Behavior::RejectHead
            | Behavior::RejectResponse
            | Behavior::InvalidResponseStatus
            | Behavior::RecordResponseHeaders
            | Behavior::ExpandBody
            | Behavior::DropBody
            | Behavior::TerminalBody
            | Behavior::StreamTerminalBody { .. }
            | Behavior::ReclaimResponse
            | Behavior::ReclaimBody
            | Behavior::Extensions
            | Behavior::WaitResponse
            | Behavior::WaitResponseBody { .. }
            | Behavior::PromoteHead => Ok(FilterAction::Continue),
        }
    }

    async fn on_response(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        self.state.event(format!("response:{}", self.name));
        if matches!(
            self.behavior,
            Behavior::Extensions | Behavior::WaitResponse | Behavior::WaitResponseBody { .. }
        ) {
            assert!(ctx.extensions.get::<LocalHttpActive>().is_some());
            ctx.extensions.get_mut::<ExtensionState>().unwrap().0.push("head");
        }
        if matches!(self.behavior, Behavior::WaitResponse) {
            assert!(praxis_filter::access_record_already_emitted(ctx));
            std::future::pending::<()>().await;
        }
        if matches!(self.behavior, Behavior::ReclaimResponse) {
            self.state.reclaim(ctx);
        }
        if let Some(head) = ctx.response_header.as_deref_mut() {
            head.headers.insert(
                http::header::HeaderName::try_from(format!("x-{}", self.name)).unwrap(),
                http::HeaderValue::from_static("yes"),
            );
            if matches!(self.behavior, Behavior::InvalidResponseStatus) {
                head.status = http::StatusCode::from_u16(103).unwrap();
            }
            if matches!(self.behavior, Behavior::RecordResponseHeaders) {
                for name in self.response_headers.keys() {
                    head.headers.remove(name);
                    for value in self.response_headers.get_all(name) {
                        head.headers.append(name.clone(), value.clone());
                    }
                }
                head.headers.remove(http::header::SET_COOKIE);
                record_response_header_effects(
                    &mut ctx.extensions,
                    self.response_headers.keys().cloned().chain([http::header::SET_COOKIE]),
                );
            }
        }
        Ok(if matches!(self.behavior, Behavior::RejectResponse) {
            let mut rejection = praxis_filter::Rejection::status(451);
            rejection.header_map = Some(Box::new(self.rejection_headers.clone()));
            FilterAction::Reject(rejection)
        } else {
            FilterAction::Continue
        })
    }

    async fn on_response_body(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
    ) -> Result<FilterAction, FilterError> {
        self.state.event(format!("chunk:{}", self.name));
        if matches!(self.behavior, Behavior::Extensions | Behavior::WaitResponseBody { .. }) {
            assert!(ctx.extensions.get::<LocalHttpActive>().is_some());
            ctx.extensions
                .get_mut::<ExtensionState>()
                .unwrap()
                .0
                .push(if end_of_stream { "eof" } else { "chunk" });
        }
        if matches!(self.behavior, Behavior::WaitResponseBody { end_of_stream: at_eof } if at_eof == end_of_stream) {
            assert!(praxis_filter::access_record_already_emitted(ctx));
            self.state.event("body:waiting");
            std::future::pending::<()>().await;
        }
        if matches!(self.behavior, Behavior::ReclaimBody) {
            self.state.reclaim(ctx);
        }
        if let Behavior::StreamTerminalBody { reclaim } = self.behavior {
            if reclaim {
                self.state.reclaim(ctx);
            }
            return Ok(self.streaming_terminal_action());
        }
        if matches!(self.behavior, Behavior::TerminalBody) && ctx.response_body_bytes > 65_536 {
            return Ok(FilterAction::TerminalResponse(Box::new(
                praxis_filter::TerminalResponse::new(200),
            )));
        }
        if body.is_some() && matches!(self.behavior, Behavior::ExpandBody) {
            *body = Some(Bytes::from_static(b"expanded"));
        }
        if matches!(self.behavior, Behavior::DropBody) {
            *body = None;
        }
        Ok(FilterAction::Continue)
    }
}
struct Handler {
    state: State,
    kind: HandlerKind,
    response_bytes: u64,
    response_status: u16,
    response_headers: http::HeaderMap,
    source_extensions: bool,
    filter_state: Option<&'static str>,
}
#[async_trait]
impl LocalHttpHandler for Handler {
    async fn execute(
        &mut self,
        ctx: &mut HttpFilterContext<'_>,
        body: &mut dyn LocalRequestBody,
        _cancel: &LocalCancellation,
    ) -> Result<LocalResponse, FilterError> {
        self.state.event("handler");
        if let Some(expected) = self.filter_state {
            let actual = ctx
                .get_filter_state::<&'static str>()
                .copied()
                .ok_or("missing local owner state")?;
            if actual != expected {
                return Err("incorrect local owner state".into());
            }
            self.state.event(format!("state:{actual}"));
        }
        if self.kind == HandlerKind::Reclaim {
            self.state.reclaim(ctx);
        }
        if self.kind == HandlerKind::Wait {
            assert!(
                ctx.response_header.is_none(),
                "preparation must hide the adapter response slot"
            );
            std::future::pending::<()>().await;
        }
        if self.kind == HandlerKind::Error {
            return Err("handler failed".into());
        }
        if self.kind == HandlerKind::SwallowRead {
            let _ignored = body.next_chunk().await;
        } else if self.kind != HandlerKind::Early {
            if self.kind == HandlerKind::DropPendingFirstPull {
                let mut first_pull = Box::pin(body.next_chunk());
                assert!(matches!(futures::poll!(first_pull.as_mut()), std::task::Poll::Pending));
                drop(first_pull);
                self.state.event("dropped-body-pull");
            }
            while body.next_chunk().await?.is_some() {
                if self.kind == HandlerKind::ObserveRequestChunks {
                    self.state.event("request-chunk");
                }
            }
        }
        if self.kind == HandlerKind::Buffered {
            let mut response = praxis_filter::TerminalResponse::new(self.response_status);
            response.headers = self.response_headers.clone();
            response.body = Some(Bytes::from_static(b"body"));
            return Ok(LocalResponse::Buffered(response));
        }
        let extensions = self.source_extensions.then(|| {
            let mut extensions = RequestExtensions::new();
            extensions.insert(ExtensionState(vec!["source"]));
            ctx.extensions.insert(ExtensionState(vec!["stale"]));
            extensions
        });
        let mut response = StreamingTerminalResponse::new(
            200,
            Box::new(Source {
                state: self.state.clone(),
                kind: self.kind,
                remaining: self.response_bytes,
                pulled: false,
                extensions,
            }),
        );
        response.status = self.response_status;
        response.headers = self.response_headers.clone();
        Ok(LocalResponse::Streamed(response))
    }

    async fn finalize(&mut self, outcome: LocalOutcome) {
        self.state.event("finalize");
        let delay = {
            let mut inner = self.state.inner.lock().unwrap();
            inner.finalizations.push(outcome);
            inner.finalizer_delay
        };
        if let Some(delay) = delay {
            tokio::time::sleep(delay).await;
            self.state.event("finalize-finished");
        }
    }
}
struct Source {
    state: State,
    kind: HandlerKind,
    remaining: u64,
    pulled: bool,
    extensions: Option<RequestExtensions>,
}

pub(super) struct ExtensionState(pub(super) Vec<&'static str>);

impl Source {
    fn record_extension(&mut self, event: &'static str) {
        if let Some(extensions) = &mut self.extensions {
            extensions.get_mut::<ExtensionState>().unwrap().0.push(event);
        }
    }
}
#[async_trait]
impl StreamingResponseBody for Source {
    async fn next_chunk(&mut self) -> Result<Option<Bytes>, FilterError> {
        self.state.event("source");
        self.record_extension("pull");
        let already_pulled = std::mem::replace(&mut self.pulled, true);
        if self.kind == HandlerKind::SourceErrorBefore || (self.kind == HandlerKind::SourceErrorAfter && already_pulled)
        {
            return Err("source failed".into());
        }
        if self.kind == HandlerKind::EmptyChunkFirst && !already_pulled {
            return Ok(Some(Bytes::new()));
        }
        Ok(generated(&mut self.remaining))
    }

    async fn suppress(&mut self) -> Result<(), FilterError> {
        self.record_extension("suppress");
        self.state.inner.lock().unwrap().suppressed += 1;
        if self.kind == HandlerKind::SuppressWait {
            std::future::pending::<()>().await;
        }
        Ok(())
    }

    async fn cancel(&mut self) {
        self.record_extension("cancel");
        let blocked = {
            let mut inner = self.state.inner.lock().unwrap();
            inner.source_cancels += 1;
            inner.block_source_cancel
        };
        self.state.source_cancel_started.notify_one();
        if blocked {
            std::future::pending::<()>().await;
        }
        tokio::task::yield_now().await;
        self.state.inner.lock().unwrap().source_cancel_completions += 1;
    }

    fn swap_extensions(&mut self, extensions: &mut RequestExtensions) {
        if let Some(owned) = &mut self.extensions {
            std::mem::swap(owned, extensions);
        }
    }
}

pub(super) struct Input {
    remaining: u64,
    chunk_size: u64,
}
impl Input {
    pub(super) fn bytes(bytes: u64) -> Self {
        Self {
            remaining: bytes,
            chunk_size: bytes.max(1),
        }
    }

    pub(super) fn generated(bytes: u64) -> Self {
        Self {
            remaining: bytes,
            chunk_size: 65_536,
        }
    }
}
pub(super) struct Transport {
    pub(super) state: State,
    pub(super) input: Input,
}
#[async_trait]
impl LocalTransport for Transport {
    async fn accept_body(&mut self) -> Result<(), FilterError> {
        self.state.event("accept");
        if self.state.inner.lock().unwrap().transport_failure == Some(TransportFailure::AcceptBody) {
            return Err("request body acceptance failed".into());
        }
        Ok(())
    }

    async fn read_body(&mut self) -> Result<Option<Bytes>, FilterError> {
        self.state.event("read");
        if self.state.inner.lock().unwrap().fail_read {
            return Err("request read failed".into());
        }
        let bytes = self.input.remaining.min(self.input.chunk_size);
        let mut remaining = bytes;
        let chunk = generated(&mut remaining);
        self.input.remaining = self.input.remaining.saturating_sub(bytes.saturating_sub(remaining));
        Ok(chunk)
    }

    async fn write_head(&mut self, head: &Response) -> Result<(), FilterError> {
        self.state.event("headers");
        let cancel = {
            let mut inner = self.state.inner.lock().unwrap();
            inner.head = Some((head.status.as_u16(), head.headers.clone()));
            if inner.transport_failure == Some(TransportFailure::WriteHead) {
                return Err("response header write failed".into());
            }
            inner.cancel_on_head_write.take()
        };
        if let Some(cancellation) = cancel {
            cancellation.cancel();
            std::future::pending::<()>().await;
        }
        Ok(())
    }

    async fn write_body(&mut self, chunk: Bytes) -> Result<(), FilterError> {
        self.state.event("write");
        let block_write = {
            let mut inner = self.state.inner.lock().unwrap();
            inner.max_chunk = inner.max_chunk.max(chunk.len());
            if let Some(cancellation) = &inner.cancel_on_write {
                cancellation.cancel();
            }
            if inner.write_mode == WriteMode::Disconnected {
                return Err("disconnected".into());
            }
            inner.write_mode == WriteMode::Blocked
        };
        if block_write {
            std::future::pending::<()>().await;
        }
        Ok(())
    }

    async fn finish(&mut self, request_eof: bool) -> Result<(), FilterError> {
        self.state.event("finish");
        let mut inner = self.state.inner.lock().unwrap();
        if inner.transport_failure == Some(TransportFailure::Finish) {
            return Err("response finish failed".into());
        }
        inner.reusable = Some(request_eof);
        Ok(())
    }

    async fn abort(&mut self) {
        self.state.event("abort");
        let delay = self.state.inner.lock().unwrap().abort_delay;
        if let Some(delay) = delay {
            tokio::time::sleep(delay).await;
        }
    }

    fn complete(&mut self, completion: LocalCompletion, ctx: &HttpFilterContext<'_>) {
        self.state.event("complete");
        let mut inner = self.state.inner.lock().unwrap();
        inner.completions += 1;
        inner.completion_outcome = Some(completion.outcome);
        if let Some(extensions) = ctx.extensions.get::<ExtensionState>() {
            inner.completion_extensions = extensions.0.clone();
        }
    }
}

/// A fake HTTP/1 adapter that retains a partially sent interim response.
pub(super) struct ResumableAcceptanceTransport {
    pub(super) inner: Transport,
    pub(super) wire: Vec<u8>,
    pub(super) accept_calls: usize,
    bytes_sent_before_drop: usize,
    acceptance_started: bool,
}

impl ResumableAcceptanceTransport {
    pub(super) fn new(inner: Transport, bytes_sent_before_drop: usize) -> Self {
        Self {
            inner,
            wire: Vec::new(),
            accept_calls: 0,
            bytes_sent_before_drop,
            acceptance_started: false,
        }
    }
}

#[async_trait]
impl LocalTransport for ResumableAcceptanceTransport {
    async fn accept_body(&mut self) -> Result<(), FilterError> {
        const CONTINUE: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";
        self.accept_calls += 1;
        if !self.acceptance_started {
            self.acceptance_started = true;
            let first_write = CONTINUE
                .get(..self.bytes_sent_before_drop)
                .ok_or("invalid interim write length")?;
            self.wire.extend_from_slice(first_write);
            self.inner.state.event("accept-start");
            std::future::pending::<()>().await;
        }
        if self.wire.len() < CONTINUE.len() {
            self.inner.state.event("accept-resume");
            let remainder = CONTINUE
                .strip_prefix(self.wire.as_slice())
                .ok_or("invalid interim write progress")?;
            self.wire.extend_from_slice(remainder);
        }
        Ok(())
    }

    async fn read_body(&mut self) -> Result<Option<Bytes>, FilterError> {
        if self.wire != b"HTTP/1.1 100 Continue\r\n\r\n" {
            return Err("request body read before interim acceptance completed".into());
        }
        self.inner.read_body().await
    }

    async fn write_head(&mut self, head: &Response) -> Result<(), FilterError> {
        self.inner.write_head(head).await
    }

    async fn write_body(&mut self, chunk: Bytes) -> Result<(), FilterError> {
        self.inner.write_body(chunk).await
    }

    async fn finish(&mut self, request_eof: bool) -> Result<(), FilterError> {
        self.inner.finish(request_eof).await
    }

    async fn abort(&mut self) {
        self.inner.abort().await;
    }

    fn complete(&mut self, completion: LocalCompletion, ctx: &HttpFilterContext<'_>) {
        self.inner.complete(completion, ctx);
    }
}
fn generated(remaining: &mut u64) -> Option<Bytes> {
    static CHUNK: [u8; 65_536] = [0; 65_536];
    if *remaining == 0 {
        return None;
    }
    let bytes = (*remaining).min(65_536);
    *remaining = remaining.saturating_sub(bytes);
    Some(Bytes::from_static(&CHUNK).slice(..usize::try_from(bytes).unwrap()))
}
pub(super) fn registry(fixtures: Vec<Fixture>) -> FilterRegistry {
    let mut registry = FilterRegistry::with_builtins();
    for fixture in fixtures {
        registry
            .register(
                fixture.name,
                FilterFactory::Http(Arc::new(move |_| Ok(Box::new(fixture.clone())))),
            )
            .unwrap();
    }
    registry
}
pub(super) fn entries(names: &[&str]) -> Vec<FilterEntry> {
    names
        .iter()
        .map(|name| serde_yaml::from_str(&format!("filter: {name}")).unwrap())
        .collect()
}
pub(super) fn build(fixtures: Vec<Fixture>) -> FilterPipeline {
    let mut entries = entries(&fixtures.iter().map(|fixture| fixture.name).collect::<Vec<_>>());
    FilterPipeline::build(&mut entries, &registry(fixtures)).unwrap()
}
pub(super) fn pipeline(fixtures: Vec<Fixture>) -> Arc<FilterPipeline> {
    Arc::new(build(fixtures))
}
pub(super) async fn run(
    pipeline: &Arc<FilterPipeline>,
    state: &State,
    input: Input,
    path: &str,
    method: http::Method,
) -> LocalCompletion {
    let request = Request {
        method,
        uri: path.parse().unwrap(),
        headers: http::HeaderMap::new(),
    };
    let mut head = Response {
        status: http::StatusCode::OK,
        headers: http::HeaderMap::new(),
    };
    let mut ctx = super::context::context(&request, pipeline);
    ctx.response_header = Some(&mut head);
    let exchange = LocalExchange::claim(pipeline, &mut ctx).unwrap();
    assert!(state.events().is_empty(), "claim performs no body or service work");
    let result = exchange
        .run(
            &mut ctx,
            &mut Transport {
                state: state.clone(),
                input,
            },
        )
        .await;
    assert!(
        praxis_filter::access_record_already_emitted(&ctx),
        "coordinator owns fallback eligibility"
    );
    result
}
pub(super) fn assert_complete(state: &State, finalizations: usize) {
    let inner = state.inner.lock().unwrap();
    assert_eq!(inner.upstream_connections, 0, "claimed exits cannot connect upstream");
    assert_eq!(inner.forwarded_bytes, 0, "claimed exits cannot forward bytes");
    assert_eq!(inner.completions, 1, "request metrics and completion are emitted once");
    assert_eq!(
        inner.finalizations.len(),
        finalizations,
        "managed handlers finalize exactly once"
    );
}

/// Drain preceding sink records with a 201 response on the same file writer.
/// The caller retains the original pipeline to keep that writer alive.
pub(super) async fn access_log_records_after_marker(path: &Path) -> Vec<serde_json::Value> {
    let state = State::default();
    let mut owner = Fixture::owner(state.clone());
    owner.response_status = 201;
    let registry = registry(vec![owner]);
    let mut entries = serde_yaml::from_str::<Vec<FilterEntry>>(&format!(
        "- filter: access_log\n  fields: [status]\n  sink:\n    type: file\n    path: '{}'\n- filter: owner",
        path.display()
    ))
    .unwrap();
    let pipeline = Arc::new(FilterPipeline::build(&mut entries, &registry).unwrap());
    let result = run(&pipeline, &state, Input::bytes(1), "/files", http::Method::POST).await;
    assert_eq!(result.status, 201);
    assert_complete(&state, 1);
    wait_for_access_log_marker(path).await
}

/// Wait until the writer has flushed the marker and every preceding record.
pub(super) async fn wait_for_access_log_marker(path: &Path) -> Vec<serde_json::Value> {
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            let records: Vec<serde_json::Value> = std::fs::read_to_string(path)
                .unwrap_or_default()
                .split_inclusive('\n')
                .filter(|line| line.ends_with('\n'))
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            if records
                .iter()
                .any(|record| record.get("status").and_then(serde_json::Value::as_str) == Some("201"))
            {
                break records;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap()
}
