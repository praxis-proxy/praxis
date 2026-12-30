// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Request-head phase of filtered callouts.

use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use http::HeaderMap;

use super::{buffered_executor, spawn_capturing_backend, streaming_executor};
use crate::{
    BodyAccess, BodyMode, BodyRequirement, CalloutResponse, FilterAction, FilterError, FilterFactory, FilterPipeline,
    FilterRegistry, HttpFilter, HttpFilterContext, Rejection, RequestExtensions, SubRequest, TrustedHeaderMutation,
};

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[tokio::test]
async fn head_facts_reach_body_hooks_routing_and_upstream() {
    for buffered in [true, false] {
        let (status, calls, sent) = run_callout(buffered, &post("/", b"hi")).await;

        assert_eq!(
            status, 200,
            "the route matches the head's header (buffered = {buffered})"
        );
        assert_eq!(
            calls,
            ["head", "body lookup lookup"],
            "the body hook sees the head's header and metadata (buffered = {buffered})"
        );
        assert!(
            sent.contains("x-op: lookup"),
            "the head's header reaches the upstream (buffered = {buffered}): {sent:?}"
        );
        assert!(
            !sent.contains("x-praxis-op"),
            "reserved headers must not leave the proxy (buffered = {buffered}): {sent:?}"
        );
    }
}

#[tokio::test]
async fn grouped_head_add_preserves_existing_values_once() {
    for buffered in [true, false] {
        let mut request = post("/append", b"hi");
        request.headers.insert("x-op", http::HeaderValue::from_static("first"));

        let (status, _, sent) = run_callout(buffered, &request).await;

        assert_eq!(status, 200, "the grouped head changes reach routing");
        let values = sent
            .lines()
            .filter_map(|line| line.strip_prefix("x-op: "))
            .collect::<Vec<_>>();
        assert_eq!(values, ["first", "lookup"], "append once (buffered = {buffered})");
    }
}

#[tokio::test]
async fn head_facts_reach_a_streaming_callout() {
    let (addr, backend) =
        spawn_capturing_backend("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", Arc::default()).await;
    let log = Log::default();
    let pipeline = head_pipeline(addr, true, "closed", &log);
    let mut extensions = RequestExtensions::default();
    extensions.insert(crate::StagedResponseMode(crate::SubRequestResponseMode::Streaming));

    let result = Box::pin(streaming_executor(1024).run(
        &pipeline,
        &post("/", b"hi"),
        extensions,
        Instant::now() + Duration::from_secs(5),
    ))
    .await
    .unwrap();

    let CalloutResponse::Streaming { response, mut body } = result else {
        panic!("the staged mode must stream");
    };
    assert_eq!(response.status, 200, "the route matches the head's header");
    let mut received = Vec::new();
    while let Some(chunk) = body.next_chunk().await.unwrap() {
        received.extend_from_slice(&chunk);
    }
    backend.abort();
    assert_eq!(received, b"ok", "the streamed body is delivered whole");
    assert_eq!(
        *log.lock().unwrap(),
        ["head", "body lookup lookup"],
        "the head runs once, before the body"
    );
}

#[tokio::test]
async fn head_rejection_skips_body_hooks_and_dispatch() {
    for buffered in [true, false] {
        let (status, calls, sent) = run_callout(buffered, &post("/reject", b"hi")).await;

        assert_eq!(status, 403, "the head's status is the answer (buffered = {buffered})");
        assert_eq!(calls, ["head"], "no body hook may run (buffered = {buffered})");
        assert!(
            sent.is_empty(),
            "nothing may be dialed (buffered = {buffered}): {sent:?}"
        );
    }
}

#[tokio::test]
async fn head_rejection_precedes_the_body_limit() {
    for (path, expected) in [("/reject", 403), ("/", 413)] {
        let (status, calls, _) = run_callout(true, &post(path, b"more than sixteen bytes")).await;

        assert_eq!(status, expected, "{path}: the head is judged before the body size");
        assert_eq!(calls, ["head"], "{path}: no body hook may run");
    }
}

#[tokio::test]
async fn head_error_follows_the_failure_mode() {
    for (failure_mode, expected_calls) in [("closed", vec!["head"]), ("open", vec!["head", "body none none"])] {
        let captured = Arc::new(Mutex::new(Vec::new()));
        let (addr, backend) =
            spawn_capturing_backend("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", Arc::clone(&captured)).await;
        let log = Log::default();
        let pipeline = head_pipeline(addr, true, failure_mode, &log);

        let result = Box::pin(buffered_executor(1024).run(
            &pipeline,
            &post("/fail", b"hi"),
            RequestExtensions::default(),
            Instant::now() + Duration::from_secs(5),
        ))
        .await;
        backend.abort();

        match result {
            Err(error) => {
                assert_eq!(
                    failure_mode, "closed",
                    "an open filter's error must not end the callout"
                );
                assert!(
                    error.to_string().contains("head hook failed"),
                    "unexpected error: {error}"
                );
            },
            Ok(_) => assert_eq!(failure_mode, "open", "a closed filter's error must end the callout"),
        }
        assert_eq!(*log.lock().unwrap(), expected_calls, "failure_mode = {failure_mode}");
        assert!(
            captured.lock().unwrap().is_empty(),
            "no route matches without the head's header (failure_mode = {failure_mode})"
        );
    }
}

#[tokio::test]
async fn iterative_step_runs_no_head_phase() {
    let (addr, backend) =
        spawn_capturing_backend("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", Arc::default()).await;
    let log = Log::default();
    let pipeline = head_pipeline(addr, true, "closed", &log);
    let request = post("/reject", b"hi");
    let mut input = crate::filtered_subrequest::FilteredSubrequestInput::callout(
        &pipeline,
        &request,
        Instant::now() + Duration::from_secs(5),
        RequestExtensions::default(),
    );
    input.inherits_binding = true;

    drop(Box::pin(buffered_executor(1024).execute(input)).await);
    backend.abort();

    assert_eq!(
        *log.lock().unwrap(),
        ["body none none"],
        "a step goes straight to its body"
    );
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// Hook calls and the facts each one saw, in order.
type Log = Arc<Mutex<Vec<String>>>;

/// Publishes the operation from the request head, rejects `/reject`, or fails
/// on `/fail`.
struct HeadPublisher(Log);

#[async_trait::async_trait]
impl HttpFilter for HeadPublisher {
    fn name(&self) -> &'static str {
        "test_head_publisher"
    }

    fn may_end_request(&self) -> bool {
        false
    }

    fn runs_request_head(&self) -> bool {
        true
    }

    async fn on_request_head(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        self.0.lock().unwrap().push("head".to_owned());
        match ctx.request.uri.path() {
            "/reject" => return Ok(FilterAction::Reject(Rejection::status(403))),
            "/fail" => return Err("head hook failed".into()),
            _ => {},
        }
        let value = http::HeaderValue::from_static("lookup");
        if ctx.request.uri.path() == "/append" {
            ctx.request_headers_to_set
                .push((http::HeaderName::from_static("x-praxis-op"), value));
            ctx.extra_request_headers.push(("x-op".into(), "lookup".to_owned()));
            return Ok(FilterAction::Continue);
        }
        for name in ["x-praxis-op", "x-op"] {
            ctx.pre_read_mutations.push(TrustedHeaderMutation::Set(
                http::HeaderName::from_static(name),
                value.clone(),
            ));
        }
        ctx.filter_metadata
            .insert("test.op", "lookup")
            .unwrap_or_else(crate::FilterMetadata::log_loss);
        Ok(FilterAction::Continue)
    }

    async fn on_request(&self, _: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        Ok(FilterAction::Continue)
    }
}

/// Records the published operation from the body hook, buffered or not.
struct BodyRecorder {
    /// Whether the body is read before the request phase.
    buffered: bool,
    /// Shared call log.
    log: Log,
}

#[async_trait::async_trait]
impl HttpFilter for BodyRecorder {
    fn name(&self) -> &'static str {
        "test_body_recorder"
    }

    async fn on_request(&self, _: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        Ok(FilterAction::Continue)
    }

    fn request_body_access(&self) -> BodyAccess {
        BodyAccess::ReadOnly(BodyRequirement::Required)
    }

    fn request_body_mode(&self) -> BodyMode {
        if self.buffered {
            BodyMode::StreamBuffer { max_bytes: Some(16) }
        } else {
            BodyMode::Stream
        }
    }

    async fn on_request_body(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        _: &mut Option<bytes::Bytes>,
        _: bool,
    ) -> Result<FilterAction, FilterError> {
        let header = ctx
            .request
            .headers
            .get("x-praxis-op")
            .map_or("none", |value| value.to_str().unwrap());
        let metadata = ctx.filter_metadata.get("test.op").unwrap_or("none");
        self.log.lock().unwrap().push(format!("body {header} {metadata}"));
        Ok(FilterAction::Continue)
    }
}

/// A chain whose route needs the header the head hook publishes.
fn head_pipeline(addr: SocketAddr, buffered: bool, failure_mode: &str, log: &Log) -> Arc<FilterPipeline> {
    let mut registry = FilterRegistry::with_builtins();
    let head_log = Arc::clone(log);
    registry
        .register(
            "test_head_publisher",
            FilterFactory::Http(Arc::new(move |_| Ok(Box::new(HeadPublisher(Arc::clone(&head_log)))))),
        )
        .unwrap();
    let body_log = Arc::clone(log);
    registry
        .register(
            "test_body_recorder",
            FilterFactory::Http(Arc::new(move |_| {
                Ok(Box::new(BodyRecorder {
                    buffered,
                    log: Arc::clone(&body_log),
                }))
            })),
        )
        .unwrap();
    let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str(&format!(
        r#"
- filter: test_head_publisher
  failure_mode: {failure_mode}
- filter: test_body_recorder
- filter: router
  routes:
    - path_prefix: "/"
      headers:
        x-praxis-op: lookup
      cluster: backend
- filter: load_balancer
  clusters:
    - name: backend
      endpoints: ["{addr}"]
"#
    ))
    .unwrap();
    Arc::new(FilterPipeline::build(&mut entries, &registry).unwrap())
}

/// A POST to `path` carrying `body`.
fn post(path: &'static str, body: &'static [u8]) -> SubRequest {
    SubRequest {
        method: http::Method::POST,
        uri: http::Uri::from_static(path),
        headers: HeaderMap::new(),
        body: bytes::Bytes::from_static(body),
    }
}

/// Run one callout and return its status, the hook log and the bytes sent.
async fn run_callout(buffered: bool, request: &SubRequest) -> (u16, Vec<String>, String) {
    let captured = Arc::new(Mutex::new(Vec::new()));
    let (addr, backend) =
        spawn_capturing_backend("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", Arc::clone(&captured)).await;
    let log = Log::default();
    let pipeline = head_pipeline(addr, buffered, "closed", &log);
    let result = Box::pin(buffered_executor(1024).run(
        &pipeline,
        request,
        RequestExtensions::default(),
        Instant::now() + Duration::from_secs(5),
    ))
    .await
    .unwrap();
    backend.abort();
    let CalloutResponse::Buffered(response) = result else {
        panic!("the chain selects no streaming response");
    };
    let sent = String::from_utf8(captured.lock().unwrap().clone())
        .unwrap()
        .to_ascii_lowercase();
    let calls = log.lock().unwrap().clone();
    (response.status, calls, sent)
}
