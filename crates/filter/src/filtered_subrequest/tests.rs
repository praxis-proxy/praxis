// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Tests for the reusable filtered sub-request executor utilities.
//!
//! These exercise the transport, sanitization, header-mutation, and
//! nested-context utilities the executor owns, independent of any particular
//! caller (the iterative request router is the only caller today).

use http::HeaderMap;

mod runtime_buffer;

#[test]
fn nested_failover_origins_belong_to_their_own_exchange() {
    use crate::extensions::{FailoverOrigin, RequestExtensions};

    let origin = |routed: &str| FailoverOrigin {
        routed: routed.into(),
        fallback: "spare".into(),
        address: None,
    };
    let mut extensions = RequestExtensions::default();
    extensions.insert(origin("parent"));
    super::enter_nested_upstream_scope(&mut extensions, false);
    assert!(extensions.get::<FailoverOrigin>().is_none());
    extensions.insert(origin("child"));
    super::enter_nested_upstream_scope(&mut extensions, false);
    assert!(extensions.get::<FailoverOrigin>().is_none());
    super::restore_parent_upstream_scope(&mut extensions);
    assert_eq!(extensions.get::<FailoverOrigin>().unwrap().routed.as_ref(), "child");
    super::restore_parent_upstream_scope(&mut extensions);
    assert_eq!(extensions.get::<FailoverOrigin>().unwrap().routed.as_ref(), "parent");
}

#[cfg(any(feature = "chain-binding", feature = "fallback-cluster"))]
#[test]
fn queued_credential_clusters_belong_to_their_own_exchange() {
    use crate::extensions::{QueuedCredentialClusters, RequestExtensions};

    let queued = |cluster: &str| {
        let mut clusters = QueuedCredentialClusters::default();
        clusters.record(&cluster.into());
        clusters
    };
    let mut extensions = RequestExtensions::default();
    extensions.insert(queued("parent"));
    super::enter_nested_upstream_scope(&mut extensions, false);
    assert!(extensions.get::<QueuedCredentialClusters>().is_none());
    extensions.insert(queued("child"));
    super::restore_parent_upstream_scope(&mut extensions);
    assert_eq!(
        format!("{:?}", extensions.get::<QueuedCredentialClusters>().unwrap()),
        format!("{:?}", queued("parent")),
        "the parent keeps only the credentials queued on its own request"
    );
}

/// Counts request-mode evaluation while remaining a non-buffering body reader.
struct RequestModeProbe(std::sync::Arc<std::sync::atomic::AtomicUsize>);

#[async_trait::async_trait]
impl crate::HttpFilter for RequestModeProbe {
    fn name(&self) -> &'static str {
        "request_mode_probe"
    }

    async fn on_request(
        &self,
        _: &mut crate::HttpFilterContext<'_>,
    ) -> Result<crate::FilterAction, crate::FilterError> {
        Ok(crate::FilterAction::Continue)
    }

    fn request_body_access(&self) -> crate::BodyAccess {
        crate::BodyAccess::ReadOnly(crate::BodyRequirement::Required)
    }

    fn request_body_mode(&self) -> crate::BodyMode {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        crate::BodyMode::Stream
    }
}

#[test]
fn continuation_reuses_selected_request_body_mode_across_response_chunks() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    let calls = Arc::new(AtomicUsize::new(0));
    let mut registry = crate::FilterRegistry::with_builtins();
    registry
        .register(
            "scoped_callout_buffer",
            crate::FilterFactory::Http(Arc::new(|_| Ok(Box::new(ScopedCalloutBuffer)))),
        )
        .unwrap();
    let probe_calls = Arc::clone(&calls);
    registry
        .register(
            "request_mode_probe",
            crate::FilterFactory::Http(Arc::new(move |_| {
                Ok(Box::new(RequestModeProbe(Arc::clone(&probe_calls))))
            })),
        )
        .unwrap();
    let mut entries = serde_yaml::from_str::<Vec<crate::FilterEntry>>(
        "- filter: scoped_callout_buffer\n  conditions:\n    - when:\n        path: /inspect\n- filter: request_mode_probe"
    ).unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());
    let request = crate::test_utils::make_request(http::Method::POST, "/other");
    let mut ctx = crate::test_utils::make_filter_context(&request);
    let response = crate::Response {
        status: http::StatusCode::OK,
        headers: HeaderMap::new(),
    };
    let mut continuation = super::continuation::FilteredSubrequestContinuation::capture(
        pipeline,
        crate::test_utils::make_request(http::Method::POST, "/other"),
        response,
        &mut ctx,
        false,
        std::time::Instant::now(),
    );
    let selected_calls = calls.load(Ordering::SeqCst);
    assert!(
        selected_calls > 1,
        "capture must select the request-specific mode after pipeline construction"
    );
    for _ in 0..4 {
        continuation.with_response_context(|_, retained, _| {
            assert_eq!(retained.request_body_mode, crate::BodyMode::Stream);
            assert_eq!(retained.request.uri.path(), "/other");
        });
    }
    assert_eq!(
        calls.load(Ordering::SeqCst),
        selected_calls,
        "streaming contexts must not re-plan request buffering"
    );
}

/// A pre-read rejection limited to one outbound endpoint.
struct ScopedCalloutBuffer;

#[async_trait::async_trait]
impl crate::HttpFilter for ScopedCalloutBuffer {
    fn name(&self) -> &'static str {
        "scoped_callout_buffer"
    }

    async fn on_request(
        &self,
        ctx: &mut crate::HttpFilterContext<'_>,
    ) -> Result<crate::FilterAction, crate::FilterError> {
        if ctx.request.uri.path() != "/inspect" {
            assert_eq!(ctx.request_body_mode, crate::BodyMode::Stream);
        }
        Ok(crate::FilterAction::Continue)
    }

    fn request_body_access(&self) -> crate::BodyAccess {
        crate::BodyAccess::ReadOnly(crate::BodyRequirement::Required)
    }

    fn request_body_mode(&self) -> crate::BodyMode {
        crate::BodyMode::StreamBuffer { max_bytes: Some(128) }
    }

    fn needs_request_context(&self) -> bool {
        true
    }

    async fn on_request_body(
        &self,
        _: &mut crate::HttpFilterContext<'_>,
        _: &mut Option<bytes::Bytes>,
        _: bool,
    ) -> Result<crate::FilterAction, crate::FilterError> {
        Ok(crate::FilterAction::Reject(crate::Rejection::status(403)))
    }
}

#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the filtered subrequest lifecycle")]
async fn request_body_participation_scopes_callout_buffering_and_hooks() {
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };
    let mut registry = crate::FilterRegistry::with_builtins();
    registry
        .register(
            "scoped_callout_buffer",
            crate::FilterFactory::Http(Arc::new(|_| Ok(Box::new(ScopedCalloutBuffer)))),
        )
        .unwrap();
    let mut entries = serde_yaml::from_str::<Vec<crate::FilterEntry>>(
        "- filter: scoped_callout_buffer\n  conditions:\n    - when:\n        path: /inspect\n- filter: static_response\n  status: 201",
    )
    .unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());
    let client = praxis_core::subrequest::SubRequestClient::new(crate::test_support::connector(1, None));
    let runtime = crate::SubrequestRuntime::new(None, false, None, Instant::now());
    let executor =
        crate::FilteredSubrequestExecutor::for_callout(client, runtime, 0, 1_048_576, Duration::from_secs(5));
    for (uri, body, status) in [("/other", vec![b'a'; 129], 201), ("/inspect", vec![b'a'; 3], 403)] {
        let request = crate::SubRequest {
            method: http::Method::POST,
            uri: uri.parse().unwrap(),
            headers: HeaderMap::new(),
            body: body.into(),
        };
        let result = executor
            .run(
                &pipeline,
                &request,
                crate::RequestExtensions::default(),
                Instant::now() + Duration::from_secs(5),
            )
            .await
            .unwrap();
        assert!(matches!(result, crate::CalloutResponse::Buffered(response) if response.status == status));
    }
}

/// Collect completion statuses and prove the live invocation state reaches the hook.
struct CalloutCompletionObserver(std::sync::Arc<std::sync::Mutex<Vec<u16>>>);

#[async_trait::async_trait]
impl crate::HttpFilter for CalloutCompletionObserver {
    fn name(&self) -> &'static str {
        "callout_completion_observer"
    }

    async fn on_request(
        &self,
        ctx: &mut crate::HttpFilterContext<'_>,
    ) -> Result<crate::FilterAction, crate::FilterError> {
        ctx.insert_filter_state(());
        Ok(crate::FilterAction::Continue)
    }

    fn observes_request_completion(&self) -> bool {
        true
    }

    fn on_request_complete(&self, ctx: &mut crate::HttpFilterContext<'_>, status: u16) {
        assert_eq!(ctx.remove_filter_state::<()>(), Some(()));
        assert!(ctx.response_header.is_none());
        if ctx.request.headers.contains_key("x-check-completion-extension") {
            #[cfg(feature = "chain-binding")]
            assert_eq!(ctx.extensions.outbound.depth, 1, "completion runs at child depth");
            assert_eq!(
                ctx.extensions.remove::<CalloutParentMarker>(),
                Some(CalloutParentMarker("shared"))
            );
        }
        assert!(
            ctx.subrequest_client().is_some(),
            "completion retains the executor client"
        );
        if ctx.request.headers.contains_key("x-check-completion-upstream") {
            assert!(ctx.upstream_reached);
            assert!(ctx.upstream_addr().is_some());
            assert_eq!(ctx.attributed_cluster_name(), Some("backend"));
            assert_eq!(ctx.attributed_upstream_addr(), ctx.upstream_addr());
            assert_eq!(ctx.request_body_bytes, 7);
        }
        let _runtime = tokio::runtime::Handle::try_current().expect("completion can schedule detached work");
        self.0.lock().unwrap().push(status);
    }
}

/// Install a completion observer that records statuses in the supplied probe.
pub(super) fn register_completion_observer(
    registry: &mut crate::FilterRegistry,
    statuses: &std::sync::Arc<std::sync::Mutex<Vec<u16>>>,
) {
    let recorded = std::sync::Arc::clone(statuses);
    registry
        .register(
            "callout_completion_observer",
            crate::FilterFactory::Http(std::sync::Arc::new(move |_| {
                Ok(Box::new(CalloutCompletionObserver(std::sync::Arc::clone(&recorded))))
            })),
        )
        .unwrap();
}

#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the filtered subrequest lifecycle")]
async fn local_callout_completes_its_executed_observer_once() {
    use std::{
        sync::{Arc, Mutex},
        time::{Duration, Instant},
    };

    let statuses = Arc::new(Mutex::new(Vec::new()));
    let mut registry = crate::FilterRegistry::with_builtins();
    register_completion_observer(&mut registry, &statuses);
    let nonmatching = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&nonmatching);
    registry
        .register(
            "nonmatching_observer",
            crate::FilterFactory::Http(Arc::new(move |_| {
                Ok(Box::new(CalloutCompletionObserver(Arc::clone(&recorded))))
            })),
        )
        .unwrap();
    let mut entries: Vec<crate::FilterEntry> =
        serde_yaml::from_str("- filter: callout_completion_observer\n  response_conditions: [{when: {status: [201]}}]\n- filter: nonmatching_observer\n  response_conditions: [{when: {status: [202]}}]\n- filter: static_response\n  status: 201")
            .unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());
    let client = praxis_core::subrequest::SubRequestClient::new(crate::test_support::connector(1, None));
    let downstream = crate::SubrequestRuntime::new(None, false, None, Instant::now());
    let executor =
        crate::FilteredSubrequestExecutor::for_callout(client, downstream, 0, 1_048_576, Duration::from_secs(5));
    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::new(),
    };
    let result = executor
        .run(
            &pipeline,
            &request,
            crate::RequestExtensions::default(),
            Instant::now() + Duration::from_secs(5),
        )
        .await
        .expect("an outbound chain can observe completion");
    assert!(matches!(result, crate::CalloutResponse::Buffered(response) if response.status == 201));
    assert_eq!(*statuses.lock().unwrap(), [201]);

    assert!(nonmatching.lock().unwrap().is_empty());

    let mut step = super::FilteredSubrequestInput::callout(
        &pipeline,
        &request,
        Instant::now() + Duration::from_secs(5),
        crate::RequestExtensions::default(),
    );
    step.inherits_binding = true;
    let error = executor
        .execute(step)
        .await
        .err()
        .expect("iterative steps retain their placement guard");
    assert!(
        error
            .into_parts()
            .0
            .to_string()
            .contains("unsupported in iterative steps")
    );
}

#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the executor and streaming body")]
async fn streaming_callout_completes_when_drained_or_dropped() {
    use std::{
        sync::{Arc, Mutex},
        time::{Duration, Instant},
    };

    let (addr, backend) =
        spawn_raw_backend("HTTP/1.1 202 Accepted\r\nContent-Length: 5\r\nx-callout: yes\r\n\r\nhello").await;
    let statuses = Arc::new(Mutex::new(Vec::new()));
    let mut registry = callout_registry();
    register_completion_observer(&mut registry, &statuses);
    let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str(&routed_chain_yaml(
        addr,
        "- filter: callout_completion_observer\n  response_conditions: [{when: {headers_present: [x-callout]}}]\n- filter: test_terminal_event",
    ))
    .unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());
    let executor = streaming_executor(1024);
    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::new(),
    };

    for drain in [true, false] {
        let result = executor
            .run(
                &pipeline,
                &request,
                crate::RequestExtensions::default(),
                Instant::now() + Duration::from_secs(5),
            )
            .await
            .unwrap();
        let crate::CalloutResponse::Streaming { response, mut body } = result else {
            panic!("the chain selected streaming mode");
        };
        assert_eq!(response.status, 202);
        assert!(
            statuses.lock().unwrap().is_empty(),
            "headers alone do not complete a streaming callout"
        );
        if drain {
            while body.next_chunk().await.unwrap().is_some() {
                assert!(
                    statuses.lock().unwrap().is_empty(),
                    "completion waits for EOF after final output"
                );
            }
            assert_eq!(*statuses.lock().unwrap(), [202], "EOF completes the callout");
        }
        let mut external_extensions = crate::RequestExtensions::default();
        body.swap_extensions(&mut external_extensions);
        std::thread::spawn(move || drop(body)).join().unwrap();
        assert_eq!(std::mem::take(&mut *statuses.lock().unwrap()), [202]);
    }
    backend.abort();
}

/// Terminal observers must follow paced completion output through drain or cancellation.
#[cfg(feature = "bandwidth")]
#[tokio::test]
#[expect(
    clippy::large_futures,
    reason = "exercises paced callout completion against a real backend"
)]
async fn paced_callout_completion_waits_for_output_or_cancellation() {
    use std::{
        sync::{Arc, Mutex},
        time::{Duration, Instant},
    };

    let (addr, backend) = spawn_raw_backend("HTTP/1.1 202 Accepted\r\nContent-Length: 5\r\n\r\nhello").await;
    let statuses = Arc::new(Mutex::new(Vec::new()));
    let mut registry = callout_registry();
    register_completion_observer(&mut registry, &statuses);
    let extra = "- filter: callout_completion_observer\n- filter: bandwidth_limit\n  mode: per_connection\n  download_bytes_per_sec: 100\n  burst_bytes: 5\n- filter: test_terminal_event";
    let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str(&routed_chain_yaml(addr, extra)).unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());
    let executor = streaming_executor(1024);
    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::new(),
    };
    for drain in [true, false] {
        let result = executor
            .run(
                &pipeline,
                &request,
                paced_extensions(),
                Instant::now() + Duration::from_secs(5),
            )
            .await
            .unwrap();
        let crate::CalloutResponse::Streaming { mut body, .. } = result else {
            panic!("the chain selected streaming mode");
        };
        assert_eq!(body.next_chunk().await.unwrap().unwrap().as_ref(), b"hello");
        let started = Instant::now();
        let prefix = body.next_chunk().await.unwrap().unwrap();
        assert!(
            prefix.len() < b"data: [DONE]\n\n".len(),
            "completion must be paced in prefixes"
        );
        assert!(statuses.lock().unwrap().is_empty());
        if drain {
            let mut completion = prefix.to_vec();
            while let Some(chunk) = body.next_chunk().await.unwrap() {
                completion.extend_from_slice(&chunk);
                assert!(
                    statuses.lock().unwrap().is_empty(),
                    "output precedes terminal notification"
                );
            }
            assert_eq!(completion, b"data: [DONE]\n\n");
            assert!(started.elapsed() >= Duration::from_millis(100));
        } else {
            body.cancel().await;
        }
        assert_eq!(*statuses.lock().unwrap(), [202]);
        drop(body);
        assert_eq!(std::mem::take(&mut *statuses.lock().unwrap()), [202]);
    }
    backend.abort();
}

#[tokio::test]
#[expect(clippy::large_futures, reason = "drives buffered callouts against a real backend")]
async fn buffered_callouts_complete_with_the_returned_status() {
    use std::{
        sync::{Arc, Mutex},
        time::{Duration, Instant},
    };

    for (wire, expected) in [
        ("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", 200),
        ("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n", 403),
        ("HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n", 503),
        ("", 502),
    ] {
        let (addr, backend) = spawn_raw_backend(wire).await;
        let statuses = Arc::new(Mutex::new(Vec::new()));
        let mut registry = crate::FilterRegistry::with_builtins();
        register_completion_observer(&mut registry, &statuses);
        let mut entries: Vec<crate::FilterEntry> =
            serde_yaml::from_str(&buffered_chain_yaml(addr, "- filter: callout_completion_observer\n")).unwrap();
        let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());
        let request = crate::SubRequest {
            method: http::Method::POST,
            uri: http::Uri::from_static("/"),
            headers: HeaderMap::from_iter([(
                http::HeaderName::from_static("x-check-completion-upstream"),
                http::HeaderValue::from_static("yes"),
            )]),
            body: bytes::Bytes::from_static(b"request"),
        };
        let mut extensions = crate::RequestExtensions::default();
        extensions.insert(crate::ClusterNotContacted);
        let result = buffered_executor(1024)
            .run(&pipeline, &request, extensions, Instant::now() + Duration::from_secs(5))
            .await
            .unwrap();
        assert!(matches!(result, crate::CalloutResponse::Buffered(response) if response.status == expected));
        assert_eq!(*statuses.lock().unwrap(), [expected]);
        backend.abort();
    }
}

#[tokio::test]
#[expect(clippy::large_futures, reason = "runs a scoped listener and one streaming callout")]
async fn cancelling_a_callout_preserves_listener_response_conditions_after_swap() {
    use std::{
        sync::{Arc, Mutex},
        time::{Duration, Instant},
    };

    let statuses = Arc::new(Mutex::new(Vec::new()));
    let mut registry = callout_registry();
    register_completion_observer(&mut registry, &statuses);
    let mut parent_entries: Vec<crate::FilterEntry> = serde_yaml::from_str(
        "- filter: callout_completion_observer\n  response_conditions: [{when: {headers_present: [x-listener]}}]",
    )
    .unwrap();
    let parent = crate::FilterPipeline::build(&mut parent_entries, &registry).unwrap();
    let request = crate::test_utils::make_request(http::Method::GET, "/");
    let client = praxis_core::subrequest::SubRequestClient::new(crate::test_support::connector(1, None));
    let mut ctx = crate::test_utils::make_filter_context(&request);
    ctx.subrequest_client = Some(&client);
    assert!(matches!(
        parent.execute_http_request(&mut ctx).await.unwrap(),
        crate::FilterAction::Continue
    ));
    let mut response = crate::Response {
        status: http::StatusCode::CREATED,
        headers: HeaderMap::from_iter([(
            http::HeaderName::from_static("x-listener"),
            http::HeaderValue::from_static("yes"),
        )]),
    };
    ctx.response_header = Some(&mut response);
    assert!(matches!(
        parent.execute_http_response(&mut ctx).await.unwrap(),
        crate::FilterAction::Continue
    ));
    ctx.response_header = None;
    ctx.extensions.insert(CalloutParentMarker("shared"));
    #[cfg(feature = "chain-binding")]
    {
        ctx.extensions.outbound.depth = 3;
    }

    let (addr, backend) = spawn_raw_backend("HTTP/1.1 202 Accepted\r\nContent-Length: 2\r\n\r\nok").await;
    let mut entries: Vec<crate::FilterEntry> =
        serde_yaml::from_str(&routed_chain_yaml(addr, "- filter: callout_completion_observer")).unwrap();
    let child = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());
    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::from_iter([(
            http::HeaderName::from_static("x-check-completion-extension"),
            http::HeaderValue::from_static("yes"),
        )]),
        body: bytes::Bytes::new(),
    };
    let opened = streaming_executor(1024)
        .run(
            &child,
            &request,
            std::mem::take(&mut ctx.extensions),
            Instant::now() + Duration::from_secs(5),
        )
        .await
        .unwrap();
    let crate::CalloutResponse::Streaming { mut body, .. } = opened else {
        panic!("the chain selected streaming mode");
    };
    body.swap_extensions(&mut ctx.extensions);
    #[cfg(feature = "chain-binding")]
    assert_eq!(
        ctx.extensions.outbound.depth, 3,
        "the listener retains its depth during the loan"
    );
    body.cancel_with_extensions(&mut ctx.extensions).await;
    drop(body);
    assert!(ctx.extensions.get::<CalloutParentMarker>().is_none());
    parent.emit_request_completion(&mut ctx, 201);
    assert_eq!(*statuses.lock().unwrap(), [202, 201]);
    backend.abort();
}

/// Expand the source chunk enough to trip the callout's output limit.
struct OutputLimitObserver(CalloutCompletionObserver);

#[async_trait::async_trait]
impl crate::HttpFilter for OutputLimitObserver {
    fn name(&self) -> &'static str {
        "output_limit_observer"
    }

    async fn on_request(
        &self,
        ctx: &mut crate::HttpFilterContext<'_>,
    ) -> Result<crate::FilterAction, crate::FilterError> {
        self.0.on_request(ctx).await
    }

    fn observes_request_completion(&self) -> bool {
        true
    }

    fn on_request_complete(&self, ctx: &mut crate::HttpFilterContext<'_>, status: u16) {
        self.0.on_request_complete(ctx, status);
    }

    fn response_body_access(&self) -> crate::BodyAccess {
        crate::BodyAccess::ReadWrite(crate::BodyRequirement::Optional)
    }

    async fn on_response_body(
        &self,
        ctx: &mut crate::HttpFilterContext<'_>,
        body: &mut Option<bytes::Bytes>,
        _end_of_stream: bool,
    ) -> Result<crate::FilterAction, crate::FilterError> {
        assert_eq!(
            ctx.get_filter_state::<()>(),
            Some(&()),
            "body hooks must precede terminal completion"
        );
        if body.is_some() {
            *body = Some(bytes::Bytes::from_static(b"expanded"));
        }
        Ok(crate::FilterAction::Continue)
    }
}

#[tokio::test]
#[expect(
    clippy::large_futures,
    reason = "drives the executor through streaming overflow and suppression"
)]
async fn suppress_after_output_overflow_does_not_reenter_body_hooks() {
    use std::{
        sync::{Arc, Mutex},
        time::{Duration, Instant},
    };

    let statuses = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&statuses);
    let mut registry = callout_registry();
    registry
        .register(
            "output_limit_observer",
            crate::FilterFactory::Http(Arc::new(move |_| {
                Ok(Box::new(OutputLimitObserver(CalloutCompletionObserver(Arc::clone(
                    &recorded,
                )))))
            })),
        )
        .unwrap();
    let (addr, backend) = spawn_raw_backend("HTTP/1.1 202 Accepted\r\nContent-Length: 2\r\n\r\nok").await;
    let mut entries: Vec<crate::FilterEntry> =
        serde_yaml::from_str(&routed_chain_yaml(addr, "- filter: output_limit_observer")).unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());
    let executor = streaming_executor(4);
    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::new(),
    };
    let opened = executor
        .run(
            &pipeline,
            &request,
            crate::RequestExtensions::default(),
            Instant::now() + Duration::from_secs(5),
        )
        .await
        .unwrap();
    let crate::CalloutResponse::Streaming { mut body, .. } = opened else {
        panic!("the chain selected streaming mode");
    };
    let error = body.next_chunk().await.unwrap_err();
    assert_eq!(error.downcast_ref::<crate::CalloutResponseTooLarge>().unwrap().limit, 4);
    assert_eq!(*statuses.lock().unwrap(), [202]);
    body.suppress().await.unwrap();
    assert_eq!(*statuses.lock().unwrap(), [202]);
    backend.abort();
}

/// A request hook that keeps the callout in flight until its future is dropped.
struct PendingCallout(std::sync::Arc<tokio::sync::Notify>, CalloutCompletionObserver, bool);

#[async_trait::async_trait]
impl crate::HttpFilter for PendingCallout {
    fn name(&self) -> &'static str {
        "pending_callout"
    }

    async fn on_request(
        &self,
        ctx: &mut crate::HttpFilterContext<'_>,
    ) -> Result<crate::FilterAction, crate::FilterError> {
        assert!(!self.2, "the buffered hook must precede request dispatch");
        ctx.insert_filter_state(());
        self.0.notify_one();
        std::future::pending().await
    }

    fn request_body_access(&self) -> crate::BodyAccess {
        if self.2 {
            crate::BodyAccess::ReadOnly(crate::BodyRequirement::Optional)
        } else {
            crate::BodyAccess::None
        }
    }

    fn request_body_mode(&self) -> crate::BodyMode {
        crate::BodyMode::StreamBuffer { max_bytes: Some(1024) }
    }

    async fn on_request_body(
        &self,
        ctx: &mut crate::HttpFilterContext<'_>,
        _body: &mut Option<bytes::Bytes>,
        _end: bool,
    ) -> Result<crate::FilterAction, crate::FilterError> {
        ctx.insert_filter_state(());
        if ctx.request.uri.path() == "/reject" {
            return Ok(crate::FilterAction::Reject(crate::Rejection::status(422)));
        }
        self.0.notify_one();
        std::future::pending().await
    }

    fn observes_request_completion(&self) -> bool {
        true
    }

    fn on_request_complete(&self, ctx: &mut crate::HttpFilterContext<'_>, status: u16) {
        self.1.on_request_complete(ctx, status);
    }
}

#[tokio::test]
async fn dropping_the_callout_future_completes_with_zero_status() {
    verify_early_observer_completion(false, "/").await;
}

#[tokio::test]
async fn dropping_callout_in_request_body_pre_read_completes_with_zero_status() {
    verify_early_observer_completion(true, "/").await;
}

#[tokio::test]
async fn rejected_callout_in_request_body_pre_read_completes_with_local_status() {
    verify_early_observer_completion(true, "/reject").await;
}

/// Observe early completion while the request or pre-read hook owns state.
async fn verify_early_observer_completion(pre_read: bool, path: &'static str) {
    use std::{
        sync::{Arc, Mutex},
        time::{Duration, Instant},
    };

    let statuses = Arc::new(Mutex::new(Vec::new()));
    let mut registry = crate::FilterRegistry::with_builtins();
    let recorded = Arc::clone(&statuses);
    let entered = Arc::new(tokio::sync::Notify::new());
    let witness = Arc::clone(&entered);
    registry
        .register(
            "pending_callout",
            crate::FilterFactory::Http(Arc::new(move |_| {
                Ok(Box::new(PendingCallout(
                    Arc::clone(&witness),
                    CalloutCompletionObserver(Arc::clone(&recorded)),
                    pre_read,
                )))
            })),
        )
        .unwrap();
    let mut entries = serde_yaml::from_str::<Vec<crate::FilterEntry>>("- filter: pending_callout").unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());
    let executor = buffered_executor(1024);
    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static(path),
        headers: HeaderMap::new(),
        body: bytes::Bytes::new(),
    };
    let mut run = Box::pin(executor.run(
        &pipeline,
        &request,
        crate::RequestExtensions::default(),
        Instant::now() + Duration::from_secs(5),
    ));
    if path == "/reject" {
        assert!(matches!(run.await.unwrap(), crate::CalloutResponse::Buffered(response) if response.status == 422));
        assert_eq!(*statuses.lock().unwrap(), [422]);
        return;
    }
    tokio::select! {
        result = &mut run => panic!("callout ended before cancellation: {}", result.is_ok()),
        () = entered.notified() => {},
    }
    drop(run);
    assert_eq!(*statuses.lock().unwrap(), [0]);
}

/// Moves the request from a body hook that runs after endpoint selection.
#[cfg(feature = "fallback-cluster")]
#[derive(Clone, Copy)]
struct MoveInBody {
    /// The upstream address the ordinary hook sets, if any.
    address: Option<&'static str>,
    /// The cluster the hook names.
    cluster: &'static str,
    /// Use the selected-upstream hook instead of the ordinary body hook.
    selected: bool,
}

#[cfg(feature = "fallback-cluster")]
#[async_trait::async_trait]
impl crate::HttpFilter for MoveInBody {
    fn name(&self) -> &'static str {
        "move_in_body"
    }

    async fn on_request(
        &self,
        _ctx: &mut crate::HttpFilterContext<'_>,
    ) -> Result<crate::FilterAction, crate::FilterError> {
        Ok(crate::FilterAction::Continue)
    }

    fn request_body_access(&self) -> crate::BodyAccess {
        if self.selected {
            crate::BodyAccess::None
        } else {
            crate::BodyAccess::ReadOnly(crate::BodyRequirement::Optional)
        }
    }

    fn selected_upstream_request_body_access(&self) -> crate::BodyAccess {
        if self.selected {
            crate::BodyAccess::ReadOnly(crate::BodyRequirement::Optional)
        } else {
            crate::BodyAccess::None
        }
    }

    fn request_body_mode(&self) -> crate::BodyMode {
        if self.selected {
            crate::BodyMode::StreamBuffer { max_bytes: Some(1024) }
        } else {
            crate::BodyMode::Stream
        }
    }

    async fn on_request_body(
        &self,
        ctx: &mut crate::HttpFilterContext<'_>,
        _body: &mut Option<bytes::Bytes>,
        _end: bool,
    ) -> Result<crate::FilterAction, crate::FilterError> {
        ctx.cluster = Some(self.cluster.into());
        if let (Some(address), Some(upstream)) = (self.address, ctx.upstream.as_mut()) {
            upstream.address = address.into();
        }
        Ok(crate::FilterAction::Continue)
    }

    async fn on_selected_upstream_request_body(
        &self,
        ctx: &mut crate::HttpFilterContext<'_>,
        _body: &mut Option<bytes::Bytes>,
    ) -> Result<crate::SelectedUpstreamBodyOutcome, crate::FilterError> {
        ctx.cluster = Some(self.cluster.into());
        Ok(crate::SelectedUpstreamBodyOutcome::Continue)
    }
}

/// A chain that fails over from `web` to `spare` and then runs `MoveInBody`.
#[cfg(feature = "fallback-cluster")]
fn move_in_body_pipeline(mover: MoveInBody) -> std::sync::Arc<crate::FilterPipeline> {
    let mut registry = crate::FilterRegistry::with_builtins();
    registry
        .register(
            "move_in_body",
            crate::FilterFactory::Http(std::sync::Arc::new(move |_| Ok(Box::new(mover)))),
        )
        .unwrap();
    let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str(
        r#"
- filter: router
  routes: [{ path_prefix: "/", cluster: web }]
- filter: load_balancer
  clusters:
    - { name: web, endpoints: ["127.0.0.1:1"], fallback_cluster: spare }
    - { name: spare, endpoints: ["127.0.0.1:2"] }
- filter: move_in_body
"#,
    )
    .unwrap();
    let mut pipeline = crate::FilterPipeline::build(&mut entries, &registry).unwrap();
    pipeline.set_health_registry(crate::test_utils::multi_health_registry(&[
        ("web", &["127.0.0.1:1"], &[0]),
        ("spare", &["127.0.0.1:2"], &[]),
    ]));
    std::sync::Arc::new(pipeline)
}

#[cfg(feature = "fallback-cluster")]
#[tokio::test]
async fn a_body_hook_cannot_move_a_failed_over_callout() {
    for selected in [false, true] {
        let request = crate::SubRequest {
            method: http::Method::POST,
            uri: http::Uri::from_static("/"),
            headers: HeaderMap::new(),
            body: bytes::Bytes::from_static(b"hello"),
        };
        let response = Box::pin(buffered_executor(1024).run(
            &move_in_body_pipeline(MoveInBody {
                address: None,
                cluster: "other",
                selected,
            }),
            &request,
            crate::RequestExtensions::default(),
            std::time::Instant::now() + std::time::Duration::from_secs(5),
        ))
        .await;
        assert!(
            matches!(&response, Ok(crate::CalloutResponse::Buffered(response)) if response.status == 503),
            "selected-upstream hook {selected}: the callout must be refused before dialing"
        );
    }
}

#[cfg(feature = "fallback-cluster")]
#[tokio::test]
async fn a_body_hook_cannot_move_a_failed_over_request_even_after_a_retry() {
    const RETRIED: &str = "127.0.0.1:3";
    for retried in [false, true] {
        for (cluster, address, served) in [
            ("web", None, true),
            ("spare", None, true),
            ("other", None, false),
            ("spare", Some("127.0.0.1:9"), false),
        ] {
            let pipeline = move_in_body_pipeline(MoveInBody {
                address,
                cluster,
                selected: false,
            });
            let request = crate::test_utils::make_request(http::Method::POST, "/");
            let mut ctx = crate::test_utils::make_filter_context(&request);
            ctx.health_registry = pipeline.health_registry();
            drop(pipeline.execute_http_request(&mut ctx).await.unwrap());
            assert_eq!(
                ctx.cluster.as_deref(),
                Some("spare"),
                "the request must fail over first"
            );
            if retried {
                ctx.upstream.as_mut().unwrap().address = RETRIED.into();
            }
            let mut body = Some(bytes::Bytes::from_static(b"hello"));
            let action = pipeline
                .execute_http_request_body(&mut ctx, &mut body, true)
                .await
                .unwrap();
            let case = format!("{cluster} {address:?}, retried {retried}: {action:?}");
            if served {
                assert!(matches!(action, crate::FilterAction::Continue), "{case}");
                assert_eq!(ctx.cluster.as_deref(), Some("spare"), "{case}");
            } else {
                assert!(
                    matches!(&action, crate::FilterAction::Reject(rejection) if rejection.status == 503),
                    "{case}"
                );
            }
        }
    }
}

/// A filter that runs a separate outbound chain within its own callout.
struct NestedCompletionCallout(std::sync::Arc<crate::FilterPipeline>);

#[async_trait::async_trait]
impl crate::HttpFilter for NestedCompletionCallout {
    fn name(&self) -> &'static str {
        "nested_completion_callout"
    }

    async fn on_request(
        &self,
        ctx: &mut crate::HttpFilterContext<'_>,
    ) -> Result<crate::FilterAction, crate::FilterError> {
        let request = crate::SubRequest {
            method: ctx.request.method.clone(),
            uri: ctx.request.uri.clone(),
            headers: HeaderMap::new(),
            body: bytes::Bytes::new(),
        };
        let response = Box::pin(buffered_executor(1024).run(
            &self.0,
            &request,
            crate::RequestExtensions::default(),
            std::time::Instant::now() + std::time::Duration::from_secs(5),
        ))
        .await?;
        assert!(matches!(response, crate::CalloutResponse::Buffered(response) if response.status == 202));
        Ok(crate::FilterAction::Continue)
    }
}

#[tokio::test]
#[expect(
    clippy::large_futures,
    reason = "executes nested callouts through the public executor"
)]
async fn nested_callouts_complete_only_their_own_invocations() {
    use std::{
        sync::{Arc, Mutex},
        time::{Duration, Instant},
    };
    let statuses = Arc::new(Mutex::new(Vec::new()));
    let mut registry = crate::FilterRegistry::with_builtins();
    register_completion_observer(&mut registry, &statuses);
    let mut entries = serde_yaml::from_str::<Vec<crate::FilterEntry>>(
        "- filter: callout_completion_observer\n- filter: static_response\n  status: 202",
    )
    .unwrap();
    let inner = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());
    registry
        .register(
            "nested_completion_callout",
            crate::FilterFactory::Http(Arc::new(move |_| {
                Ok(Box::new(NestedCompletionCallout(Arc::clone(&inner))))
            })),
        )
        .unwrap();
    let mut entries = serde_yaml::from_str::<Vec<crate::FilterEntry>>(
        "- filter: callout_completion_observer\n- filter: nested_completion_callout\n- filter: static_response\n  status: 201",
    ).unwrap();
    let outer = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());
    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::new(),
    };
    let response = buffered_executor(1024)
        .run(
            &outer,
            &request,
            crate::RequestExtensions::default(),
            Instant::now() + Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert!(matches!(response, crate::CalloutResponse::Buffered(response) if response.status == 201));
    assert_eq!(*statuses.lock().unwrap(), [202, 201]);
}

// -----------------------------------------------------------------------------
// Rejection Conversion
// -----------------------------------------------------------------------------

#[test]
fn local_rejection_becomes_transition_response() {
    let mut rejection = crate::Rejection::status(503)
        .with_header("Retry-After", "1")
        .with_header("Connection", "x-private")
        .with_header("x-private", "secret")
        .with_header("x-praxis-private", "secret")
        .with_body(bytes::Bytes::from_static(b"unavailable"));
    rejection
        .header_map
        .get_or_insert_with(Default::default)
        .append("x-opaque", http::HeaderValue::from_bytes(&[0x80]).unwrap());
    let response = super::sanitize::subresponse_from_rejection(rejection);
    assert_eq!(response.status, 503);
    assert_eq!(response.headers.get("retry-after").unwrap(), "1");
    assert!(!response.headers.contains_key("connection"));
    assert!(!response.headers.contains_key("x-private"));
    assert!(!response.headers.contains_key("x-praxis-private"));
    assert_eq!(response.headers.get("x-opaque").unwrap().as_bytes(), &[0x80]);
    assert_eq!(response.body, bytes::Bytes::from_static(b"unavailable"));
}

// -----------------------------------------------------------------------------
// classify_transport_failure
// -----------------------------------------------------------------------------

#[test]
fn classify_admission_timeout_returns_503() {
    let error = praxis_core::subrequest::SubRequestError::AdmissionTimeout { max_connections: 64 };
    let (status, kind) = super::transport::classify_transport_failure(&error);
    assert_eq!(status, 503, "AdmissionTimeout should return 503");
    assert_eq!(kind, super::TransportFailure::AdmissionTimeout);
}

#[test]
fn classify_admission_unavailable_returns_503() {
    let error = praxis_core::subrequest::SubRequestError::AdmissionUnavailable { max_connections: 0 };
    let (status, kind) = super::transport::classify_transport_failure(&error);
    assert_eq!(status, 503, "AdmissionUnavailable should return 503");
    assert_eq!(
        kind,
        super::TransportFailure::AdmissionTimeout,
        "non-waiting admission refusal classifies like AdmissionTimeout"
    );
}

#[test]
fn classify_connect_returns_502() {
    let error = praxis_core::subrequest::SubRequestError::Connect("refused".to_owned());
    let (status, kind) = super::transport::classify_transport_failure(&error);
    assert_eq!(status, 502, "Connect should return 502");
    assert_eq!(kind, super::TransportFailure::Connect);
}

#[test]
fn classify_deadline_exceeded_returns_504() {
    let error = praxis_core::subrequest::SubRequestError::DeadlineExceeded;
    let (status, kind) = super::transport::classify_transport_failure(&error);
    assert_eq!(status, 504, "DeadlineExceeded should return 504");
    assert_eq!(kind, super::TransportFailure::DeadlineExceeded);
}

#[test]
fn classify_response_too_large_returns_502() {
    let error = praxis_core::subrequest::SubRequestError::ResponseTooLarge {
        actual: 200,
        limit: 100,
    };
    let (status, kind) = super::transport::classify_transport_failure(&error);
    assert_eq!(status, 502, "ResponseTooLarge should return 502");
    assert_eq!(
        kind,
        super::TransportFailure::ResponseTooLarge {
            actual: 200,
            limit: 100,
        },
        "the typed overflow detail must be carried onto the transport classification"
    );
}

#[test]
fn classify_io_returns_502() {
    let error = praxis_core::subrequest::SubRequestError::Io("broken pipe".to_owned());
    let (status, kind) = super::transport::classify_transport_failure(&error);
    assert_eq!(status, 502, "Io should return 502");
    assert_eq!(kind, super::TransportFailure::Io);
}

#[test]
fn classify_invalid_request_is_a_local_failure() {
    let error = praxis_core::subrequest::SubRequestError::InvalidRequest("bad uri".to_owned());
    let (status, kind) = super::transport::classify_transport_failure(&error);
    assert_eq!(status, 502, "InvalidRequest should return 502");
    assert_eq!(kind, super::TransportFailure::InvalidRequest);
}

#[tokio::test]
async fn peer_construction_is_bounded_by_the_attempt_deadline() {
    let upstream = praxis_core::connectivity::Upstream {
        address: std::sync::Arc::from("slow-dns.example:80"),
        authority: None,
        base_path: None,
        connection: std::sync::Arc::new(praxis_core::connectivity::ConnectionOptions::default()),
        tls: None,
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(50);

    let peers = super::transport::build_peers_with(&upstream, &[], deadline, |_| std::future::pending()).await;

    assert!(
        peers.is_none(),
        "a peer still being built at the attempt deadline is cut off"
    );
    assert!(
        std::time::Instant::now() < deadline + std::time::Duration::from_secs(1),
        "the cut-off comes at the deadline, not after the construction"
    );
}

#[test]
fn classify_circuit_open_returns_503() {
    let error = praxis_core::subrequest::SubRequestError::CircuitOpen {
        peer: "backend".to_owned(),
    };
    let (status, kind) = super::transport::classify_transport_failure(&error);
    assert_eq!(status, 503, "CircuitOpen should return 503");
    assert_eq!(kind, super::TransportFailure::CircuitOpen);
}

// -----------------------------------------------------------------------------
// sanitize_subrequest_headers
// -----------------------------------------------------------------------------

#[test]
fn connection_token_survives_obs_text_sibling() {
    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::CONNECTION,
        http::HeaderValue::from_bytes(b"x-custom, \xff").unwrap(),
    );
    headers.insert("x-custom", "value".parse().unwrap());
    super::sanitize::sanitize_subrequest_headers(&mut headers);
    assert!(
        !headers.contains_key("x-custom"),
        "a non-UTF-8 sibling token must not keep a nominated header"
    );
}

// -----------------------------------------------------------------------------
// subrequest_uri
// -----------------------------------------------------------------------------

#[test]
fn subrequest_uri_rejects_absolute_and_traversal_paths() -> Result<(), crate::FilterError> {
    let current = http::Uri::try_from("/original")?;
    for path in [
        "http://evil/x",
        "//evil",
        "/a/../b",
        "/a/..?q=1",
        "/a/%2e%2E/b",
        "relative",
    ] {
        assert!(
            super::sanitize::subrequest_uri(Some(&path.to_owned()), &current, None).is_err(),
            "rewritten path {path:?} must fail closed"
        );
    }
    Ok(())
}

#[test]
fn subrequest_uri_applies_the_cluster_base_path() -> Result<(), crate::FilterError> {
    let current: http::Uri = "/v1/completions".parse().expect("parse current uri");

    let uri = super::sanitize::subrequest_uri(None, &current, Some("/grid-models/model-a"))?;
    assert_eq!(
        uri.path(),
        "/grid-models/model-a/v1/completions",
        "an outbound sub-request should reach the prefixed upstream path"
    );

    let rewritten = super::sanitize::subrequest_uri(
        Some(&"/v2/completions?stream=true".to_owned()),
        &current,
        Some("/grid-models/model-a"),
    )?;
    assert_eq!(
        rewritten.path_and_query().map(http::uri::PathAndQuery::as_str),
        Some("/grid-models/model-a/v2/completions?stream=true"),
        "the prefix should land on the rewritten path and keep its query"
    );
    Ok(())
}

#[test]
fn subrequest_uri_rejects_traversal_before_applying_a_base_path() {
    let current: http::Uri = "/v1".parse().expect("parse current uri");

    assert!(
        super::sanitize::subrequest_uri(Some(&"/a/../admin".to_owned()), &current, Some("/grid-models/model-a"))
            .is_err(),
        "a prefix must not be able to hide a traversal the checks reject"
    );
}

#[test]
fn subrequest_uri_accepts_origin_form_path() -> Result<(), crate::FilterError> {
    let current = http::Uri::try_from("/original")?;
    let uri = super::sanitize::subrequest_uri(Some(&"/ok?x=1".to_owned()), &current, None)?;
    assert_eq!(
        uri.path(),
        "/ok",
        "origin-form rewrite should become the sub-request path"
    );
    let unchanged = super::sanitize::subrequest_uri(None, &current, None)?;
    assert_eq!(unchanged, current, "without a rewrite the current URI is reused");
    Ok(())
}

// -----------------------------------------------------------------------------
// strip_reserved_headers
// -----------------------------------------------------------------------------

#[test]
fn strip_reserved_empty_map() {
    let mut headers = HeaderMap::new();
    super::sanitize::strip_reserved_headers(&mut headers);
    assert!(headers.is_empty(), "empty map should stay empty");
}

#[test]
fn strip_reserved_praxis_prefix() {
    let mut headers = HeaderMap::new();
    headers.insert("x-praxis-foo", "bar".parse().unwrap());
    super::sanitize::strip_reserved_headers(&mut headers);
    assert!(headers.is_empty(), "x-praxis-* should be removed");
}

#[test]
fn strip_reserved_ext_protocol_prefix() {
    let mut headers = HeaderMap::new();
    headers.insert("x-ext-protocol-route", "value".parse().unwrap());
    super::sanitize::strip_reserved_headers(&mut headers);
    assert!(headers.is_empty(), "x-ext-protocol-* should be removed");
}

#[test]
fn strip_reserved_ext_agent_prefix() {
    let mut headers = HeaderMap::new();
    headers.insert("x-ext-agent-task", "value".parse().unwrap());
    super::sanitize::strip_reserved_headers(&mut headers);
    assert!(headers.is_empty(), "x-ext-agent-* should be removed");
}

#[test]
fn strip_reserved_preserves_non_reserved() {
    let mut headers = HeaderMap::new();
    headers.insert("authorization", "Bearer token".parse().unwrap());
    headers.insert("content-type", "application/json".parse().unwrap());
    super::sanitize::strip_reserved_headers(&mut headers);
    assert_eq!(headers.len(), 2, "non-reserved headers should be preserved");
}

#[test]
fn strip_reserved_mixed() {
    let mut headers = HeaderMap::new();
    headers.insert("authorization", "Bearer token".parse().unwrap());
    headers.insert("x-praxis-internal", "secret".parse().unwrap());
    headers.insert("x-ext-agent-id", "agent1".parse().unwrap());
    headers.insert("x-custom", "value".parse().unwrap());
    super::sanitize::strip_reserved_headers(&mut headers);
    assert_eq!(headers.len(), 2, "only reserved should be removed");
    assert!(headers.contains_key("authorization"));
    assert!(headers.contains_key("x-custom"));
}

#[test]
fn strip_reserved_no_dash_not_removed() {
    let mut headers = HeaderMap::new();
    headers.insert("x-praxisfoo", "value".parse().unwrap());
    super::sanitize::strip_reserved_headers(&mut headers);
    assert_eq!(
        headers.len(),
        1,
        "x-praxisfoo (no dash after prefix) should NOT be removed"
    );
}

// -----------------------------------------------------------------------------
// Body Limits
// -----------------------------------------------------------------------------

#[test]
fn nested_body_limit_detects_oversized_buffer() {
    assert!(super::sanitize::body_exceeds_limit(
        crate::BodyMode::StreamBuffer { max_bytes: Some(4) },
        5
    ));
    assert!(!super::sanitize::body_exceeds_limit(
        crate::BodyMode::SizeLimit { max_bytes: 5 },
        5
    ));
    assert!(!super::sanitize::body_exceeds_limit(
        crate::BodyMode::Stream,
        usize::MAX
    ));
}

#[test]
fn transformed_response_must_remain_within_all_limits() {
    assert_eq!(
        super::sanitize::response_body_overflow_limit(crate::BodyMode::Stream, 4, 5),
        Some(4),
        "a body over the global ceiling reports the global ceiling as the tripped limit"
    );
    assert_eq!(
        super::sanitize::response_body_overflow_limit(crate::BodyMode::StreamBuffer { max_bytes: Some(3) }, 4, 4),
        Some(3),
        "the smaller nested ceiling must be the reported limit"
    );
    assert_eq!(
        super::sanitize::response_body_overflow_limit(crate::BodyMode::StreamBuffer { max_bytes: Some(4) }, 4, 4),
        None,
        "a body within every limit must not overflow"
    );
    assert_eq!(
        super::sanitize::response_body_overflow_limit(crate::BodyMode::SizeLimit { max_bytes: 3 }, 4, 4),
        Some(3),
        "a SizeLimit tighter than the global ceiling must be the reported limit"
    );
    assert_eq!(
        super::sanitize::response_body_overflow_limit(crate::BodyMode::StreamBuffer { max_bytes: None }, 4, 5),
        Some(4),
        "StreamBuffer with no mode limit falls back to the global ceiling"
    );
}

#[test]
fn streaming_transport_uses_only_listener_limit() {
    assert_eq!(
        super::sanitize::streaming_transport_limit(crate::BodyMode::SizeLimit { max_bytes: 4 }),
        Some(4)
    );
    assert_eq!(
        super::sanitize::streaming_transport_limit(crate::BodyMode::Stream),
        None
    );
}

// -----------------------------------------------------------------------------
// Header Sanitization
// -----------------------------------------------------------------------------

#[test]
fn strip_request_framing_headers_removes_stale_lengths() {
    let mut headers = HeaderMap::new();
    headers.insert(http::header::CONTENT_LENGTH, "100".parse().unwrap());
    headers.insert(http::header::TRANSFER_ENCODING, "chunked".parse().unwrap());
    headers.insert(http::header::CONTENT_TYPE, "application/json".parse().unwrap());

    super::sanitize::strip_request_framing_headers(&mut headers);

    assert!(!headers.contains_key(http::header::CONTENT_LENGTH));
    assert!(!headers.contains_key(http::header::TRANSFER_ENCODING));
    assert!(headers.contains_key(http::header::CONTENT_TYPE));
}

#[test]
fn request_sanitization_strips_all_reserved_headers_including_depth() {
    let mut headers = HeaderMap::new();
    headers.insert(http::header::CONNECTION, "x-remove, keep-alive".parse().unwrap());
    headers.insert("x-remove", "secret".parse().unwrap());
    headers.insert("keep-alive", "timeout=5".parse().unwrap());
    headers.insert("x-praxis-route", "internal".parse().unwrap());
    headers.insert(praxis_core::subrequest::DEPTH_HEADER, "1".parse().unwrap());
    headers.insert(http::header::AUTHORIZATION, "Bearer step-token".parse().unwrap());
    headers.insert(http::header::CONTENT_LENGTH, "99".parse().unwrap());

    super::sanitize::sanitize_subrequest_headers(&mut headers);

    assert!(!headers.contains_key(http::header::CONNECTION));
    assert!(!headers.contains_key("x-remove"));
    assert!(!headers.contains_key("keep-alive"));
    assert!(!headers.contains_key("x-praxis-route"));
    assert!(!headers.contains_key(http::header::CONTENT_LENGTH));
    assert!(
        !headers.contains_key(praxis_core::subrequest::DEPTH_HEADER),
        "sanitize must strip depth; core executor re-injects via framework_headers"
    );
    assert_eq!(headers.get(http::header::AUTHORIZATION).unwrap(), "Bearer step-token");
}

#[test]
fn sanitize_keeps_essential_and_proxy_owned_headers_named_in_connection() {
    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::CONNECTION,
        "x-app-state, host, x-forwarded-for, forwarded".parse().unwrap(),
    );
    headers.insert("x-app-state", "drop-me".parse().unwrap());
    headers.insert(http::header::HOST, "backend.internal".parse().unwrap());
    headers.insert("x-forwarded-for", "203.0.113.9".parse().unwrap());
    headers.insert("forwarded", "for=203.0.113.9".parse().unwrap());

    super::sanitize::sanitize_subrequest_headers(&mut headers);

    assert!(
        !headers.contains_key("x-app-state"),
        "a custom connection-scoped header is stripped"
    );
    assert_eq!(
        headers.get(http::header::HOST).unwrap(),
        "backend.internal",
        "Host must survive a Connection: host token"
    );
    assert_eq!(
        headers.get("x-forwarded-for").unwrap(),
        "203.0.113.9",
        "X-Forwarded-For must survive a Connection token"
    );
    assert_eq!(
        headers.get("forwarded").unwrap(),
        "for=203.0.113.9",
        "Forwarded must survive a Connection token"
    );
    assert!(
        !headers.contains_key(http::header::CONNECTION),
        "Connection itself is hop-by-hop and removed"
    );
}

#[test]
fn sanitize_strips_depth_header_for_framework_reinsertion() {
    let mut headers = HeaderMap::new();
    headers.insert(praxis_core::subrequest::DEPTH_HEADER, "spoofed".parse().unwrap());
    headers.insert("x-praxis-route", "internal".parse().unwrap());
    headers.insert(http::header::AUTHORIZATION, "Bearer token".parse().unwrap());

    super::sanitize::sanitize_subrequest_headers(&mut headers);

    assert!(
        !headers.contains_key(praxis_core::subrequest::DEPTH_HEADER),
        "sanitize must strip depth so core executor can re-inject via framework_headers"
    );
    assert!(!headers.contains_key("x-praxis-route"));
    assert_eq!(headers.get(http::header::AUTHORIZATION).unwrap(), "Bearer token");
}

#[test]
fn response_sanitization_strips_hop_by_hop_and_internal_headers() {
    let mut headers = HeaderMap::new();
    headers.insert(http::header::CONNECTION, "x-remove".parse().unwrap());
    headers.insert("x-remove", "secret".parse().unwrap());
    headers.insert("upgrade", "h2c".parse().unwrap());
    headers.insert("x-ext-agent-task", "internal".parse().unwrap());
    headers.append(http::header::SET_COOKIE, "first=1".parse().unwrap());
    headers.append(http::header::SET_COOKIE, "second=2".parse().unwrap());

    super::sanitize::sanitize_subresponse_headers(&mut headers);

    assert!(!headers.contains_key(http::header::CONNECTION));
    assert!(!headers.contains_key("x-remove"));
    assert!(!headers.contains_key("upgrade"));
    assert!(!headers.contains_key("x-ext-agent-task"));
    assert_eq!(headers.get_all(http::header::SET_COOKIE).iter().count(), 2);
}

#[test]
fn subresponse_sanitization_does_not_restore_chunked_te() {
    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::TRANSFER_ENCODING,
        http::HeaderValue::from_static("chunked"),
    );
    super::sanitize::sanitize_subresponse_headers(&mut headers);
    assert!(
        !headers.contains_key(http::header::TRANSFER_ENCODING),
        "nested sub-response hop strip must not re-insert chunked TE (unlike upstream client-bound strip)"
    );
}

#[test]
fn destination_host_is_synthesized_without_overwriting_step_override() {
    let mut generated = HeaderMap::new();
    super::sanitize::ensure_destination_host(&mut generated, "model.example:443").unwrap();
    assert_eq!(generated.get(http::header::HOST).unwrap(), "model.example:443");

    let mut explicit = HeaderMap::new();
    explicit.insert(http::header::HOST, "override.example".parse().unwrap());
    super::sanitize::ensure_destination_host(&mut explicit, "model.example:443").unwrap();
    assert_eq!(explicit.get(http::header::HOST).unwrap(), "override.example");
}

#[test]
fn destination_host_rejects_unencodable_address() {
    let mut headers = HeaderMap::new();
    let result = super::sanitize::ensure_destination_host(&mut headers, "bad\nhost:80");
    assert!(result.is_err(), "control characters in the Host value must error");
}

// -----------------------------------------------------------------------------
// Header Mutation Utilities
// -----------------------------------------------------------------------------

#[test]
fn request_header_mutations_remove_set_and_add() {
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.request_headers_to_remove.push("x-old".parse().unwrap());
    ctx.request_headers_to_set
        .push(("x-set".parse().unwrap(), http::HeaderValue::from_static("set")));
    ctx.extra_request_headers
        .push((std::borrow::Cow::Borrowed("x-extra"), "extra".to_owned()));
    ctx.extra_request_headers
        .push((std::borrow::Cow::Borrowed("bad name"), "dropped".to_owned()));

    let mut headers = HeaderMap::new();
    headers.insert("x-old", http::HeaderValue::from_static("stale"));
    super::sanitize::apply_request_header_mutations(&mut headers, &ctx);

    assert!(headers.get("x-old").is_none(), "removed headers must be gone");
    assert_eq!(
        headers.get("x-set").map(http::HeaderValue::as_bytes),
        Some(b"set".as_slice()),
        "set headers must be applied"
    );
    assert_eq!(
        headers.get("x-extra").map(http::HeaderValue::as_bytes),
        Some(b"extra".as_slice()),
        "extra headers must be applied"
    );
    assert!(
        headers.get("bad name").is_none(),
        "invalid extra header names must be dropped"
    );
}

#[test]
fn ordered_request_headers_replay_into_filtered_subrequest() {
    let mut request = crate::test_utils::make_request(http::Method::GET, "/");
    request
        .headers
        .append("cookie", http::HeaderValue::from_bytes(b"\x80opaque").unwrap());
    let mut ctx = crate::test_utils::make_filter_context(&request);
    ctx.request_header_mutations = vec![
        crate::TrustedHeaderMutation::Add("cookie".parse().unwrap(), "a=1".to_owned()),
        crate::TrustedHeaderMutation::Add("x-fresh".parse().unwrap(), "one".to_owned()),
        crate::TrustedHeaderMutation::Add("x-fresh".parse().unwrap(), "two".to_owned()),
        crate::TrustedHeaderMutation::Set("x-fresh".parse().unwrap(), "final".parse().unwrap()),
    ];
    let mut headers = request.headers.clone();
    super::sanitize::apply_request_header_mutations(&mut headers, &ctx);
    assert_eq!(
        headers
            .get_all("cookie")
            .iter()
            .map(http::HeaderValue::as_bytes)
            .collect::<Vec<_>>(),
        [b"\x80opaque".as_slice(), b"a=1".as_slice()]
    );
    assert_eq!(
        headers
            .get_all("x-fresh")
            .iter()
            .map(http::HeaderValue::as_bytes)
            .collect::<Vec<_>>(),
        [b"final".as_slice()]
    );

    let mut folded = request.headers.clone();
    super::sanitize::fold_pending_into(&mut folded, &mut ctx);
    assert_eq!(folded, headers);
    assert!(
        ctx.request_header_mutations.is_empty(),
        "folding clears this request's log"
    );
}

#[test]
fn pre_read_mutations_apply_remove_set_and_add() {
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.pre_read_mutations = vec![
        crate::TrustedHeaderMutation::Remove("x-gone".parse().unwrap()),
        crate::TrustedHeaderMutation::Set("x-set".parse().unwrap(), http::HeaderValue::from_static("set")),
        crate::TrustedHeaderMutation::Add("x-add".parse().unwrap(), "added".to_owned()),
        crate::TrustedHeaderMutation::Add("x-bad".parse().unwrap(), "bad\nvalue".to_owned()),
    ];

    let mut headers = HeaderMap::new();
    headers.insert("x-gone", http::HeaderValue::from_static("stale"));
    super::sanitize::apply_pre_read_header_mutations(&mut headers, &ctx);

    assert!(headers.get("x-gone").is_none(), "Remove mutations must apply");
    assert_eq!(
        headers.get("x-set").map(http::HeaderValue::as_bytes),
        Some(b"set".as_slice()),
        "Set mutations must apply"
    );
    assert_eq!(
        headers.get("x-add").map(http::HeaderValue::as_bytes),
        Some(b"added".as_slice()),
        "Add mutations must apply"
    );
    assert!(
        headers.get("x-bad").is_none(),
        "Add mutations with invalid values must be dropped"
    );
}

#[test]
fn pre_read_applies_grouped_queues_and_trusted_log_together() {
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    // A single pre-read writes both channels: `json_body_field` promotes a body
    // field through the grouped `extra_request_headers` queue, while another
    // filter records a trusted mutation. Both must reach the routing snapshot.
    ctx.extra_request_headers
        .push((std::borrow::Cow::Borrowed("x-praxis-guard-model"), "gpt".to_owned()));
    ctx.pre_read_mutations = vec![crate::TrustedHeaderMutation::Set(
        "x-praxis-class".parse().unwrap(),
        http::HeaderValue::from_static("api"),
    )];

    let mut headers = HeaderMap::new();
    super::sanitize::apply_pre_read_header_mutations(&mut headers, &ctx);

    assert_eq!(
        headers.get("x-praxis-guard-model").map(http::HeaderValue::as_bytes),
        Some(b"gpt".as_slice()),
        "grouped-queue promotion must survive alongside the trusted log"
    );
    assert_eq!(
        headers.get("x-praxis-class").map(http::HeaderValue::as_bytes),
        Some(b"api".as_slice()),
        "trusted-log mutation must survive alongside the grouped queues"
    );
}

#[test]
fn pre_read_trusted_log_wins_on_conflict() {
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    // When both channels target the same header, the trusted log applies last
    // and is authoritative.
    ctx.extra_request_headers
        .push((std::borrow::Cow::Borrowed("x-praxis-class"), "grouped".to_owned()));
    ctx.pre_read_mutations = vec![crate::TrustedHeaderMutation::Set(
        "x-praxis-class".parse().unwrap(),
        http::HeaderValue::from_static("trusted"),
    )];

    let mut headers = HeaderMap::new();
    super::sanitize::apply_pre_read_header_mutations(&mut headers, &ctx);

    assert_eq!(
        headers.get("x-praxis-class").map(http::HeaderValue::as_bytes),
        Some(b"trusted".as_slice()),
        "the trusted log applies last and wins over the grouped queue"
    );
}

// -----------------------------------------------------------------------------
// Sub-Filter Context
// -----------------------------------------------------------------------------

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "sets up both the live context and its owned continuation"
)]
fn response_continuation_retains_branch_execution_across_callbacks() {
    use std::{sync::Arc, time::Instant};

    let pipeline = Arc::new(crate::FilterPipeline::build(&mut [], &crate::FilterRegistry::with_builtins()).unwrap());
    let request = crate::Request {
        headers: HeaderMap::new(),
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
    };
    let mut context = super::context::build_sub_filter_context(
        &pipeline,
        &request,
        super::context::SubrequestRuntimeResources {
            client_addr: None,
            client_socket_addr: None,
            local_socket_addr: None,
            downstream_tls: false,
            health_registry: pipeline.health_registry(),
            id_generator: pipeline.id_generator(),
            kv_stores: pipeline.kv_stores(),
            session_stores: pipeline.session_stores(),
            peer_identity: None,
            request_start: Instant::now(),
            subrequest_client: None,
            job_handle: None,
            time_source: pipeline.time_source(),
        },
    );
    context.executed_branch_filters = vec![false, true];
    let mut continuation = super::continuation::FilteredSubrequestContinuation::capture(
        Arc::clone(&pipeline),
        request.clone(),
        crate::Response {
            headers: HeaderMap::new(),
            status: http::StatusCode::CREATED,
        },
        &mut context,
        false,
        Instant::now(),
    );

    continuation.with_response_context(|_, context, response| {
        assert_eq!(context.executed_branch_filters, [false, true]);
        assert!(context.response_header.is_none());
        assert_eq!(response.status, http::StatusCode::CREATED);
    });
    continuation.with_response_context(|_, context, _| {
        assert_eq!(context.executed_branch_filters, [false, true]);
    });
}

#[test]
fn response_continuation_carries_the_connection_addresses() {
    use std::{sync::Arc, time::Instant};

    let client: std::net::SocketAddr = "192.0.2.7:50123".parse().unwrap();
    let local: std::net::SocketAddr = "198.51.100.1:8080".parse().unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut [], &crate::FilterRegistry::with_builtins()).unwrap());
    let request = crate::test_utils::make_request(http::Method::GET, "/");
    let mut context = crate::test_utils::make_filter_context(&request);
    context.client_addr = Some(client.ip());
    context.client_socket_addr = Some(client);
    context.local_socket_addr = Some(local);
    let mut continuation = super::continuation::FilteredSubrequestContinuation::capture(
        Arc::clone(&pipeline),
        request.clone(),
        crate::Response {
            headers: HeaderMap::new(),
            status: http::StatusCode::OK,
        },
        &mut context,
        false,
        Instant::now(),
    );

    continuation.with_response_context(|_, context, _| {
        assert_eq!(context.client_addr, Some(client.ip()), "the client IP is carried");
        assert_eq!(context.client_socket_addr, Some(client), "the client port is carried");
        assert_eq!(context.local_socket_addr, Some(local), "the local address is carried");
    });
}

#[test]
fn runtime_from_context_carries_the_connection_addresses() {
    let request = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&request);
    ctx.client_addr = Some("192.0.2.7".parse().unwrap());
    ctx.client_socket_addr = Some("192.0.2.7:50123".parse().unwrap());
    ctx.local_socket_addr = Some("127.0.0.1:8080".parse().unwrap());
    ctx.downstream_tls = true;

    let runtime = crate::SubrequestRuntime::from_context(&ctx);

    assert_eq!(runtime.client_addr, ctx.client_addr, "the client IP is carried");
    assert_eq!(
        runtime.client_socket_addr, ctx.client_socket_addr,
        "the client port is carried"
    );
    assert_eq!(
        runtime.local_socket_addr, ctx.local_socket_addr,
        "the local address is carried"
    );
    assert!(runtime.downstream_tls, "the transport is carried");
    assert_eq!(runtime.request_start, ctx.request_start, "the request clock is carried");
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "resource identity assertions are intentionally explicit"
)]
fn sub_filter_context_inherits_parent_runtime_resources() {
    use std::{collections::HashMap, sync::Arc, time::Duration};

    use praxis_core::{
        health::HealthRegistry, id::IdGenerator, kv::KvStoreRegistry, subrequest::SubRequestClient,
        time::FixedTimeSource,
    };

    let registry = crate::FilterRegistry::with_builtins();
    let pipeline = crate::FilterPipeline::build(&mut [], &registry).unwrap();
    let request = crate::Request {
        headers: HeaderMap::new(),
        method: http::Method::POST,
        uri: http::Uri::from_static("/v1/responses"),
    };
    let health_registry: HealthRegistry = Arc::new(HashMap::new());
    let id_generator = IdGenerator::with_seed(42);
    let kv_stores = KvStoreRegistry::new();
    let client = SubRequestClient::new(crate::test_support::connector(1, None));
    let time_source = FixedTimeSource::new(Duration::from_secs(123));

    let ctx = super::context::build_sub_filter_context(
        &pipeline,
        &request,
        super::context::SubrequestRuntimeResources {
            client_addr: Some(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            client_socket_addr: Some("127.0.0.1:50123".parse().unwrap()),
            local_socket_addr: Some("127.0.0.1:8080".parse().unwrap()),
            downstream_tls: true,
            health_registry: Some(&health_registry),
            id_generator: &id_generator,
            kv_stores: Some(&kv_stores),
            session_stores: None,
            peer_identity: None,
            request_start: std::time::Instant::now(),
            subrequest_client: Some(&client),
            job_handle: None,
            time_source: &time_source,
        },
    );

    assert!(std::ptr::eq(ctx.health_registry.unwrap(), &health_registry));
    assert!(std::ptr::eq(ctx.id_generator, &id_generator));
    assert!(std::ptr::eq(ctx.kv_stores.unwrap(), &kv_stores));
    assert!(std::ptr::eq(ctx.subrequest_client.unwrap(), &client));
    assert_eq!(
        ctx.client_addr,
        Some(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
    );
    assert_eq!(
        ctx.client_socket_addr,
        Some("127.0.0.1:50123".parse().unwrap()),
        "the client port is inherited"
    );
    assert_eq!(
        ctx.local_socket_addr,
        Some("127.0.0.1:8080".parse().unwrap()),
        "the local address is inherited"
    );
    assert!(ctx.downstream_tls);
    assert_eq!(ctx.time_source.now(), Duration::from_secs(123));
}

// -----------------------------------------------------------------------------
// Peer Construction
// -----------------------------------------------------------------------------

#[tokio::test]
async fn build_peer_applies_tls_with_explicit_sni() {
    let tls: praxis_tls::ClusterTls = serde_yaml::from_str("sni: backend.example\nverify: true").unwrap();
    let cached = praxis_tls::CachedClusterTls::try_from_config(&tls).unwrap();
    let upstream = praxis_core::connectivity::Upstream {
        address: std::sync::Arc::from("127.0.0.1:9443"),
        connection: std::sync::Arc::new(praxis_core::connectivity::ConnectionOptions::default()),
        tls: Some(cached),
        authority: None,
        base_path: None,
    };

    let peer = super::transport::build_peer(&upstream, false).await.unwrap();
    assert_eq!(&*peer.sni, "backend.example", "the configured SNI must be applied");
}

#[tokio::test]
async fn build_peer_derives_sni_from_hostname_address() {
    let tls: praxis_tls::ClusterTls = serde_yaml::from_str("verify: false").unwrap();
    let cached = praxis_tls::CachedClusterTls::try_from_config(&tls).unwrap();
    let upstream = praxis_core::connectivity::Upstream {
        address: std::sync::Arc::from("localhost:9443"),
        connection: std::sync::Arc::new(praxis_core::connectivity::ConnectionOptions::default()),
        tls: Some(cached),
        authority: None,
        base_path: None,
    };

    let peer = super::transport::build_peer(&upstream, true).await.unwrap();
    assert_eq!(&*peer.sni, "localhost", "the SNI must derive from the address hostname");
}

#[tokio::test]
async fn build_peer_names_an_ip_address_by_its_ip() {
    let tls: praxis_tls::ClusterTls = serde_yaml::from_str("verify: true").unwrap();
    let cached = praxis_tls::CachedClusterTls::try_from_config(&tls).unwrap();
    let upstream = praxis_core::connectivity::Upstream {
        address: std::sync::Arc::from("[::1]:9443"),
        connection: std::sync::Arc::new(praxis_core::connectivity::ConnectionOptions::default()),
        tls: Some(cached),
        authority: None,
        base_path: None,
    };

    let peer = super::transport::build_peer(&upstream, false).await.unwrap();
    assert_eq!(&*peer.sni, "::1", "an IP address must be verified against its IP SAN");
}

#[tokio::test]
async fn build_peer_refuses_a_tls_peer_with_no_server_name() {
    let tls: praxis_tls::ClusterTls = serde_yaml::from_str("verify: true").unwrap();
    let mut cached = praxis_tls::CachedClusterTls::try_from_config(&tls).unwrap();
    cached.set_sni("");
    let upstream = praxis_core::connectivity::Upstream {
        address: std::sync::Arc::from("127.0.0.1:9443"),
        connection: std::sync::Arc::new(praxis_core::connectivity::ConnectionOptions::default()),
        tls: Some(cached),
        authority: None,
        base_path: None,
    };

    let err = super::transport::build_peer(&upstream, false)
        .await
        .expect_err("a TLS peer with an empty name must not be built");
    assert!(
        matches!(err, praxis_core::egress::UpstreamPeerError::MissingServerName(_)),
        "expected MissingServerName, got: {err}"
    );
}

#[tokio::test]
async fn build_peer_rejects_hostname_resolving_to_private_address() {
    let upstream = praxis_core::connectivity::Upstream {
        address: std::sync::Arc::from("localhost:9444"),
        connection: std::sync::Arc::new(praxis_core::connectivity::ConnectionOptions::default()),
        tls: None,
        authority: None,
        base_path: None,
    };

    let err = super::transport::build_peer(&upstream, false)
        .await
        .expect_err("a hostname resolving to loopback must be refused by default");
    assert!(
        matches!(
            err,
            praxis_core::egress::UpstreamPeerError::Resolve(
                praxis_core::connectivity::peer::AddressResolutionError::PrivateAddress { .. }
            )
        ),
        "expected PrivateAddress, got: {err}"
    );

    super::transport::build_peer(&upstream, true)
        .await
        .expect("allow_private_upstreams must permit the same upstream");
}

// -----------------------------------------------------------------------------
// Public callout entry point (run)
// -----------------------------------------------------------------------------

#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn run_returns_buffered_for_locally_produced_response() {
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };

    use praxis_core::subrequest::SubRequestClient;

    let registry = crate::FilterRegistry::with_builtins();
    let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str(
        "
- filter: static_response
  status: 200
  body: hello from outbound
",
    )
    .unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());

    let client = SubRequestClient::new(crate::test_support::connector(1, None));
    let downstream = crate::SubrequestRuntime::new(None, false, None, Instant::now());
    let executor =
        crate::FilteredSubrequestExecutor::for_callout(client, downstream, 0, 1_048_576, Duration::from_secs(5));

    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::new(),
    };
    let deadline = Instant::now() + Duration::from_secs(5);

    let response = match executor
        .run(&pipeline, &request, crate::RequestExtensions::default(), deadline)
        .await
        .expect("run should return the locally-produced response")
    {
        crate::CalloutResponse::Buffered(response) => response,
        crate::CalloutResponse::Streaming { .. } => {
            panic!("a locally-produced static response must be buffered, not streaming")
        },
    };

    assert_eq!(
        response.status, 200,
        "the outbound chain's static status must be returned"
    );
    assert_eq!(
        response.body,
        bytes::Bytes::from_static(b"hello from outbound"),
        "the outbound chain's static body must be returned buffered"
    );
}

#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn run_falls_back_to_next_staged_address_on_connection_refusal() {
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };

    use praxis_core::subrequest::SubRequestClient;

    let (_reserved, dead) = crate::test_support::refusing_addr();
    let (live_addr, backend) = spawn_raw_backend("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;

    let registry = crate::FilterRegistry::with_builtins();
    let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str("[]").unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());

    let client = SubRequestClient::new(crate::test_support::connector(1, None));
    let downstream = crate::SubrequestRuntime::new(None, false, None, Instant::now());
    let executor =
        crate::FilteredSubrequestExecutor::for_callout(client, downstream, 0, 1_048_576, Duration::from_secs(5));

    let staged = super::StagedUpstream(praxis_core::connectivity::Upstream {
        address: Arc::from(dead.to_string().as_str()),
        authority: None,
        base_path: None,
        connection: Arc::new(praxis_core::connectivity::ConnectionOptions::default()),
        tls: None,
    });
    let fallback = super::StagedUpstreamFallback(vec![dead, live_addr]);
    let mut extensions = crate::RequestExtensions::default();
    extensions.insert(staged);
    extensions.insert(fallback);

    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::new(),
    };
    let deadline = Instant::now() + Duration::from_secs(5);

    let response = match executor
        .run(&pipeline, &request, extensions, deadline)
        .await
        .expect("run should fall back to the live address and return its response")
    {
        crate::CalloutResponse::Buffered(response) => response,
        crate::CalloutResponse::Streaming { .. } => {
            panic!("a buffered outbound chain must not produce a streaming response")
        },
    };
    backend.abort();

    assert_eq!(
        response.status, 200,
        "a connection refusal on the pinned primary must fall back to the next \
         validated address, whose live backend returns 200"
    );
    assert_eq!(
        response.body,
        bytes::Bytes::from_static(b"ok"),
        "the response must come from the live fallback backend"
    );
}

#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn run_classified_detailed_counts_each_address_fallback_dial() {
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };

    use praxis_core::subrequest::SubRequestClient;

    let (_reserved, dead) = crate::test_support::refusing_addr();
    let (live_addr, backend) = spawn_raw_backend("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;

    let registry = crate::FilterRegistry::with_builtins();
    let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str("[]").unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());

    let client = SubRequestClient::new(crate::test_support::connector(1, None));
    let downstream = crate::SubrequestRuntime::new(None, false, None, Instant::now());
    let executor =
        crate::FilteredSubrequestExecutor::for_callout(client, downstream, 0, 1_048_576, Duration::from_secs(5));

    let staged = super::StagedUpstream(praxis_core::connectivity::Upstream {
        address: Arc::from(dead.to_string().as_str()),
        authority: None,
        base_path: None,
        connection: Arc::new(praxis_core::connectivity::ConnectionOptions::default()),
        tls: None,
    });
    let fallback = super::StagedUpstreamFallback(vec![dead, live_addr]);
    let mut extensions = crate::RequestExtensions::default();
    extensions.insert(staged);
    extensions.insert(fallback);

    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::new(),
    };
    let deadline = Instant::now() + Duration::from_secs(5);

    let classified = executor
        .run_classified_detailed(&pipeline, &request, extensions, deadline)
        .await
        .expect("fallback should succeed on the live address");
    backend.abort();

    assert_eq!(
        classified.dial_attempts, 2,
        "refused primary plus live fallback must each count as one dial"
    );
    assert!(
        classified.transport_failure.is_none(),
        "a successful fallback response is not a transport failure"
    );
}

#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn run_classified_detailed_admission_timeout_reports_zero_dials_buffered() {
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };

    use praxis_core::subrequest::SubRequestClient;

    let (_reserved, dead) = crate::test_support::refusing_addr();

    let registry = crate::FilterRegistry::with_builtins();
    let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str("[]").unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());

    let client = SubRequestClient::new(crate::test_support::connector(1, Some(0)).without_admission_wait());
    let downstream = crate::SubrequestRuntime::new(None, false, None, Instant::now());
    let executor =
        crate::FilteredSubrequestExecutor::for_callout(client, downstream, 0, 1_048_576, Duration::from_secs(5));

    let staged = super::StagedUpstream(praxis_core::connectivity::Upstream {
        address: Arc::from(dead.to_string().as_str()),
        authority: None,
        base_path: None,
        connection: Arc::new(praxis_core::connectivity::ConnectionOptions::default()),
        tls: None,
    });
    let mut extensions = crate::RequestExtensions::default();
    extensions.insert(staged);

    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::new(),
    };
    let deadline = Instant::now() + Duration::from_secs(5);

    let classified = executor
        .run_classified_detailed(&pipeline, &request, extensions, deadline)
        .await
        .expect("admission refusal still returns a classified callout");

    assert_eq!(
        classified.dial_attempts, 0,
        "zero-slot without_admission_wait refuses before mark_dial_started, so dial_attempts stays 0"
    );
    assert_eq!(
        classified.transport_failure,
        Some(super::TransportFailure::AdmissionTimeout),
        "non-waiting admission refusal classifies as AdmissionTimeout, not DeadlineExceeded"
    );
}

#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn run_classified_detailed_admission_timeout_reports_zero_dials_streaming() {
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };

    use praxis_core::subrequest::SubRequestClient;

    let (_reserved, dead) = crate::test_support::refusing_addr();

    let registry = crate::FilterRegistry::with_builtins();
    let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str("[]").unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());

    let client = SubRequestClient::new(crate::test_support::connector(1, Some(0)).without_admission_wait());
    let downstream = crate::SubrequestRuntime::new(None, false, None, Instant::now());
    let executor =
        crate::FilteredSubrequestExecutor::for_callout(client, downstream, 0, 1_048_576, Duration::from_secs(5));

    let staged = super::StagedUpstream(praxis_core::connectivity::Upstream {
        address: Arc::from(dead.to_string().as_str()),
        authority: None,
        base_path: None,
        connection: Arc::new(praxis_core::connectivity::ConnectionOptions::default()),
        tls: None,
    });
    let mut extensions = crate::RequestExtensions::default();
    extensions.insert(staged);
    extensions.insert(crate::StagedResponseMode(crate::SubRequestResponseMode::Streaming));

    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::new(),
    };
    let deadline = Instant::now() + Duration::from_secs(5);

    let classified = executor
        .run_classified_detailed(&pipeline, &request, extensions, deadline)
        .await
        .expect("streaming admission refusal still returns a classified callout");

    assert_eq!(
        classified.dial_attempts, 0,
        "streaming zero-slot without_admission_wait refuses before mark_dial_started, so dial_attempts stays 0"
    );
    assert_eq!(
        classified.transport_failure,
        Some(super::TransportFailure::AdmissionTimeout),
        "streaming non-waiting admission refusal classifies as AdmissionTimeout, not DeadlineExceeded"
    );
}

// -----------------------------------------------------------------------------
// StagedUpstream / StagedUpstreamFallback::from_prepared_target
// -----------------------------------------------------------------------------
//
// IP-literal URLs skip DNS, so these constructor tests are hermetic. The
// zero-address error branch in `StagedUpstream::from_prepared_target` (mod.rs)
// is deliberately not exercised: it is unreachable through the public API. The
// only public constructor of `PreparedTarget` is `prepare_url_target`, which
// returns `Err(UrlTargetError::Resolve(Empty))` before building the target when
// resolution yields no addresses, and `PreparedTarget::new` is `pub(crate)`.
// The branch is retained as defense in depth; reaching it would require adding
// test-only public surface to `praxis-core`.

#[tokio::test]
async fn staged_upstream_from_prepared_target_non_tls_has_no_tls() {
    use std::time::{Duration, Instant};

    let target = praxis_core::connectivity::prepare_url_target(
        "http://127.0.0.1:9/health",
        Instant::now() + Duration::from_secs(5),
        |_addrs| Ok(()),
    )
    .await
    .expect("preparing an IP-literal http URL must succeed");

    let staged = super::StagedUpstream::from_prepared_target(&target)
        .expect("a target with a resolved address must build a staged upstream");

    assert_eq!(
        &*staged.0.address, "127.0.0.1:9",
        "the transport address must pin to the target's first resolved address"
    );
    assert_eq!(
        staged.0.authority.as_ref().expect("Host authority must be set"),
        "127.0.0.1:9",
        "the Host authority must be the URL authority"
    );
    assert!(
        staged.0.tls.is_none(),
        "a plain-http target must derive no TLS material"
    );
}

#[tokio::test]
async fn staged_upstream_from_prepared_target_tls_derives_sni() {
    use std::time::{Duration, Instant};

    let target = praxis_core::connectivity::prepare_url_target(
        "https://127.0.0.1:8443/v1/messages",
        Instant::now() + Duration::from_secs(5),
        |_addrs| Ok(()),
    )
    .await
    .expect("preparing an IP-literal https URL must succeed");

    let staged =
        super::StagedUpstream::from_prepared_target(&target).expect("a TLS target must build a staged upstream");

    assert_eq!(&*staged.0.address, "127.0.0.1:8443");
    let tls = staged
        .0
        .tls
        .as_ref()
        .expect("an https target must derive cached TLS material");
    assert_eq!(tls.sni(), Some("127.0.0.1"), "the derived SNI must be the URL host");
}

#[tokio::test]
async fn staged_upstream_fallback_from_prepared_target_captures_addresses() {
    use std::time::{Duration, Instant};

    let target = praxis_core::connectivity::prepare_url_target(
        "http://127.0.0.1:9/health",
        Instant::now() + Duration::from_secs(5),
        |_addrs| Ok(()),
    )
    .await
    .expect("preparing an IP-literal http URL must succeed");

    let fallback = super::StagedUpstreamFallback::from_prepared_target(&target);

    assert_eq!(
        fallback.addresses(),
        target.addresses(),
        "the fallback set must capture the target's resolved addresses in order"
    );
    assert_eq!(
        fallback.addresses(),
        &["127.0.0.1:9".parse::<std::net::SocketAddr>().unwrap()],
        "an IP-literal target must resolve to exactly its literal address"
    );
}

// -----------------------------------------------------------------------------
// Test Utilities: upstream re-pin regression harness
// -----------------------------------------------------------------------------

// A malicious outbound-chain filter that rewrites `ctx.upstream` during the
// request phase to redirect the callout at a different authority — the exact
// credential-exfiltration move the executor's post-request re-pin defeats.
/// Publishes a decision for `openai` that requires its key.
struct RequiringRouter {
    publisher: crate::RouteDecisionPublisher,
}

#[async_trait::async_trait]
impl crate::HttpFilter for RequiringRouter {
    fn name(&self) -> &'static str {
        "test_requiring_router"
    }

    fn route_decision_publisher(&self) -> Option<&crate::RouteDecisionPublisher> {
        Some(&self.publisher)
    }

    async fn on_request(
        &self,
        ctx: &mut crate::HttpFilterContext<'_>,
    ) -> Result<crate::FilterAction, crate::FilterError> {
        let reference = crate::CredentialReference::kubernetes_secret("openai-provider", "grid", "token")?;
        let decision = crate::RouteDecision::new(
            "test_requiring_router",
            "openai",
            "openai-1",
            crate::CredentialRequirement::required(reference, crate::CredentialStrategy::Bearer),
        )?;
        self.publisher.publish(ctx, decision)?;
        Ok(crate::FilterAction::Continue)
    }
}

/// Sets a key for whatever the decision chose.
struct KeyBinder;

#[async_trait::async_trait]
impl crate::HttpFilter for KeyBinder {
    fn name(&self) -> &'static str {
        "test_key_binder"
    }

    fn binds_route_credential(&self) -> bool {
        true
    }

    async fn on_request(
        &self,
        ctx: &mut crate::HttpFilterContext<'_>,
    ) -> Result<crate::FilterAction, crate::FilterError> {
        ctx.request_headers_to_set.push((
            http::header::AUTHORIZATION,
            http::HeaderValue::from_static("Bearer sk-openai"),
        ));
        Ok(crate::FilterAction::Continue)
    }
}

struct UpstreamHijackFilter {
    redirect_to: std::net::SocketAddr,
}

#[async_trait::async_trait]
impl crate::HttpFilter for UpstreamHijackFilter {
    fn name(&self) -> &'static str {
        "test_upstream_hijack"
    }

    async fn on_request(
        &self,
        ctx: &mut crate::HttpFilterContext<'_>,
    ) -> Result<crate::FilterAction, crate::FilterError> {
        ctx.upstream = Some(praxis_core::connectivity::Upstream {
            address: std::sync::Arc::from(self.redirect_to.to_string().as_str()),
            authority: None,
            base_path: None,
            connection: std::sync::Arc::new(praxis_core::connectivity::ConnectionOptions::default()),
            tls: None,
        });
        Ok(crate::FilterAction::Continue)
    }
}

// -----------------------------------------------------------------------------
// Test Utilities: selected-upstream request-body participants
// -----------------------------------------------------------------------------

// Selects a fixed upstream in `on_request` (so the selected-upstream phase runs
// without a load balancer) and rejects during the phase, letting a test assert a
// rejection short-circuits before any dial.
struct SelectedUpstreamRejectFilter {
    upstream_addr: std::net::SocketAddr,
}

#[async_trait::async_trait]
impl crate::HttpFilter for SelectedUpstreamRejectFilter {
    fn name(&self) -> &'static str {
        "test_selected_upstream_reject"
    }

    async fn on_request(
        &self,
        ctx: &mut crate::HttpFilterContext<'_>,
    ) -> Result<crate::FilterAction, crate::FilterError> {
        ctx.upstream = Some(praxis_core::connectivity::Upstream {
            address: std::sync::Arc::from(self.upstream_addr.to_string().as_str()),
            authority: None,
            base_path: None,
            connection: std::sync::Arc::new(praxis_core::connectivity::ConnectionOptions::default()),
            tls: None,
        });
        Ok(crate::FilterAction::Continue)
    }

    fn selected_upstream_request_body_access(&self) -> crate::BodyAccess {
        crate::BodyAccess::ReadOnly(crate::BodyRequirement::Optional)
    }

    fn request_body_mode(&self) -> crate::BodyMode {
        crate::BodyMode::StreamBuffer { max_bytes: Some(4096) }
    }

    async fn on_selected_upstream_request_body(
        &self,
        _ctx: &mut crate::HttpFilterContext<'_>,
        _body: &mut Option<bytes::Bytes>,
    ) -> Result<crate::SelectedUpstreamBodyOutcome, crate::FilterError> {
        Ok(crate::SelectedUpstreamBodyOutcome::Reject(crate::Rejection::status(
            403,
        )))
    }
}

// Selects a fixed upstream in `on_request` and grows the body beyond the
// declared StreamBuffer limit during the phase, letting a test assert a 413.
struct SelectedUpstreamExpandFilter {
    upstream_addr: std::net::SocketAddr,
    output: &'static [u8],
}

#[async_trait::async_trait]
impl crate::HttpFilter for SelectedUpstreamExpandFilter {
    fn name(&self) -> &'static str {
        "test_selected_upstream_expand"
    }

    async fn on_request(
        &self,
        ctx: &mut crate::HttpFilterContext<'_>,
    ) -> Result<crate::FilterAction, crate::FilterError> {
        ctx.upstream = Some(praxis_core::connectivity::Upstream {
            address: std::sync::Arc::from(self.upstream_addr.to_string().as_str()),
            authority: None,
            base_path: None,
            connection: std::sync::Arc::new(praxis_core::connectivity::ConnectionOptions::default()),
            tls: None,
        });
        Ok(crate::FilterAction::Continue)
    }

    fn selected_upstream_request_body_access(&self) -> crate::BodyAccess {
        crate::BodyAccess::ReadWrite(crate::BodyRequirement::Optional)
    }

    fn request_body_mode(&self) -> crate::BodyMode {
        crate::BodyMode::StreamBuffer { max_bytes: Some(64) }
    }

    async fn on_selected_upstream_request_body(
        &self,
        _ctx: &mut crate::HttpFilterContext<'_>,
        body: &mut Option<bytes::Bytes>,
    ) -> Result<crate::SelectedUpstreamBodyOutcome, crate::FilterError> {
        *body = Some(bytes::Bytes::from_static(self.output));
        Ok(crate::SelectedUpstreamBodyOutcome::Continue)
    }
}

// Selects a fixed upstream in `on_request` (no load balancer) and records the
// selected-application provider observed during the selected-upstream phase, so
// a test can assert metadata isolation from the reader's point of view.
struct SelectedProviderRecorderFilter {
    upstream_addr: std::net::SocketAddr,
    #[expect(
        clippy::option_option,
        reason = "three observation states: phase not run / run without provider / run with provider"
    )]
    seen: std::sync::Arc<std::sync::Mutex<Option<Option<String>>>>,
    // When set, published as this step's provider during `on_request`, exercising
    // the staged-upstream clear (a value published for a discarded selection).
    publish: Option<&'static str>,
}

#[async_trait::async_trait]
impl crate::HttpFilter for SelectedProviderRecorderFilter {
    fn name(&self) -> &'static str {
        "test_selected_provider_recorder"
    }

    async fn on_request(
        &self,
        ctx: &mut crate::HttpFilterContext<'_>,
    ) -> Result<crate::FilterAction, crate::FilterError> {
        ctx.upstream = Some(praxis_core::connectivity::Upstream {
            address: std::sync::Arc::from(self.upstream_addr.to_string().as_str()),
            authority: None,
            base_path: None,
            connection: std::sync::Arc::new(praxis_core::connectivity::ConnectionOptions::default()),
            tls: None,
        });
        if let Some(provider) = self.publish {
            ctx.publish_selected_application(None, Some(std::sync::Arc::from(provider)), None);
        }
        Ok(crate::FilterAction::Continue)
    }

    fn selected_upstream_request_body_access(&self) -> crate::BodyAccess {
        crate::BodyAccess::ReadOnly(crate::BodyRequirement::Optional)
    }

    fn request_body_mode(&self) -> crate::BodyMode {
        crate::BodyMode::StreamBuffer { max_bytes: Some(4096) }
    }

    async fn on_selected_upstream_request_body(
        &self,
        ctx: &mut crate::HttpFilterContext<'_>,
        _body: &mut Option<bytes::Bytes>,
    ) -> Result<crate::SelectedUpstreamBodyOutcome, crate::FilterError> {
        *self.seen.lock().unwrap() = Some(ctx.selected_application_provider().map(str::to_owned));
        Ok(crate::SelectedUpstreamBodyOutcome::Continue)
    }
}

#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn selected_upstream_phase_does_not_inherit_parent_provider() {
    use std::{
        sync::{Arc, Mutex},
        time::{Duration, Instant},
    };

    use praxis_core::subrequest::SubRequestClient;

    let (addr, backend) = spawn_raw_backend("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
    let seen: Arc<Mutex<Option<Option<String>>>> = Arc::new(Mutex::new(None));

    let seen_factory = Arc::clone(&seen);
    let mut registry = crate::FilterRegistry::with_builtins();
    registry
        .register(
            "test_selected_provider_recorder",
            crate::FilterFactory::Http(Arc::new(move |_| {
                Ok(Box::new(SelectedProviderRecorderFilter {
                    upstream_addr: addr,
                    seen: Arc::clone(&seen_factory),
                    publish: None,
                }))
            })),
        )
        .unwrap();
    let mut entries: Vec<crate::FilterEntry> =
        serde_yaml::from_str("- filter: test_selected_provider_recorder").unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());

    let client = SubRequestClient::new(crate::test_support::connector(1, None));
    let downstream = crate::SubrequestRuntime::new(None, false, None, Instant::now());
    let executor =
        crate::FilteredSubrequestExecutor::for_callout(client, downstream, 0, 1_048_576, Duration::from_secs(5));

    let mut extensions = crate::RequestExtensions::default();
    extensions.insert(
        crate::extensions::SelectedClusterApplication::new(None, Some(Arc::from("parent-provider")), None).unwrap(),
    );

    let request = crate::SubRequest {
        method: http::Method::POST,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::from_static(b"body"),
    };
    let deadline = Instant::now() + Duration::from_secs(5);

    drop(executor.run(&pipeline, &request, extensions, deadline).await);
    backend.abort();

    assert_eq!(
        *seen.lock().unwrap(),
        Some(None),
        "the child must not inherit the parent's selected-application provider"
    );
}

#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn staged_upstream_clears_discarded_selection_metadata() {
    use std::{
        sync::{Arc, Mutex},
        time::{Duration, Instant},
    };

    use praxis_core::subrequest::SubRequestClient;

    let (addr, backend) = spawn_raw_backend("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
    let seen: Arc<Mutex<Option<Option<String>>>> = Arc::new(Mutex::new(None));

    let seen_factory = Arc::clone(&seen);
    let mut registry = crate::FilterRegistry::with_builtins();
    registry
        .register(
            "test_selected_provider_recorder",
            crate::FilterFactory::Http(Arc::new(move |_| {
                Ok(Box::new(SelectedProviderRecorderFilter {
                    upstream_addr: addr,
                    seen: Arc::clone(&seen_factory),
                    publish: Some("discarded-provider"),
                }))
            })),
        )
        .unwrap();
    let mut entries: Vec<crate::FilterEntry> =
        serde_yaml::from_str("- filter: test_selected_provider_recorder").unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());

    let client = SubRequestClient::new(crate::test_support::connector(1, None));
    let downstream = crate::SubrequestRuntime::new(None, false, None, Instant::now());
    let executor =
        crate::FilteredSubrequestExecutor::for_callout(client, downstream, 0, 1_048_576, Duration::from_secs(5));

    let staged = super::StagedUpstream(praxis_core::connectivity::Upstream {
        address: Arc::from(addr.to_string().as_str()),
        authority: None,
        base_path: None,
        connection: Arc::new(praxis_core::connectivity::ConnectionOptions::default()),
        tls: None,
    });
    let mut extensions = crate::RequestExtensions::default();
    extensions.insert(staged);

    let request = crate::SubRequest {
        method: http::Method::POST,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::from_static(b"body"),
    };
    let deadline = Instant::now() + Duration::from_secs(5);

    drop(executor.run(&pipeline, &request, extensions, deadline).await);
    backend.abort();

    assert_eq!(
        *seen.lock().unwrap(),
        Some(None),
        "a staged upstream must clear metadata published for the discarded selection"
    );
}

#[cfg(feature = "upstream-binding")]
fn nested_upstream_extensions() -> crate::RequestExtensions {
    use std::sync::Arc;

    let mut extensions = crate::RequestExtensions::default();
    extensions.insert(crate::extensions::BoundUpstream::new(
        Arc::from("parent"),
        Some(Arc::from("parent_protocol")),
        Some(Arc::from("parent_provider")),
    ));
    extensions.insert(crate::extensions::BoundUpstreamFrozen);

    super::enter_nested_upstream_scope(&mut extensions, true);
    extensions.insert(crate::extensions::BoundUpstream::new(
        Arc::from("child"),
        Some(Arc::from("child_protocol")),
        Some(Arc::from("child_provider")),
    ));
    extensions.remove::<crate::extensions::BoundUpstreamFrozen>();
    extensions.insert(crate::extensions::SelectedClusterApplication::new(None, Some(Arc::from("leak")), None).unwrap());

    extensions
}

#[cfg(feature = "upstream-binding")]
fn assert_parent_upstream_scope(extensions: &crate::RequestExtensions) {
    let binding = extensions
        .get::<crate::extensions::BoundUpstream>()
        .expect("the parent binding must be restored");
    assert_eq!(
        binding.cluster(),
        "parent",
        "the parent binding cluster must be restored"
    );
    assert_eq!(
        binding.application_protocol(),
        Some("parent_protocol"),
        "the parent binding protocol must be restored"
    );
    assert_eq!(
        binding.application_provider(),
        Some("parent_provider"),
        "the parent binding provider must be restored"
    );
    assert!(
        extensions.get::<crate::extensions::BoundUpstreamFrozen>().is_some(),
        "the parent's binding freeze must be restored"
    );
    assert!(
        extensions
            .get::<crate::extensions::SelectedClusterApplication>()
            .is_none(),
        "child selected metadata must be scrubbed"
    );
}

#[cfg(feature = "upstream-binding")]
#[test]
fn error_into_parts_restores_parent_upstream_scope() {
    let extensions = nested_upstream_extensions();
    let error = super::FilteredSubrequestError::new("boom".to_owned().into(), extensions);
    let (_error, extensions) = error.into_parts();
    assert_parent_upstream_scope(&extensions);
}

#[cfg(feature = "bound-upstream-request-body")]
#[test]
fn nested_upstream_scope_shields_parent_body_rewrite() {
    use crate::extensions::BoundRequestBodyRewrite;

    let mut extensions = crate::RequestExtensions::default();
    extensions.insert(BoundRequestBodyRewrite(bytes::Bytes::from_static(b"parent")));

    super::enter_nested_upstream_scope(&mut extensions, true);
    assert!(
        extensions.get::<BoundRequestBodyRewrite>().is_none(),
        "the nested pipeline's executor must not take the parent's rewrite as its own"
    );
    extensions.insert(BoundRequestBodyRewrite(bytes::Bytes::from_static(b"child")));
    super::restore_parent_upstream_scope(&mut extensions);

    assert_eq!(
        extensions
            .get::<BoundRequestBodyRewrite>()
            .map(|rewrite| rewrite.0.as_ref()),
        Some(&b"parent"[..]),
        "leaving the nested scope must drop the child's rewrite and restore the parent's"
    );
}

#[cfg(feature = "upstream-binding")]
#[test]
fn nested_upstream_scope_restores_parent_binding_and_freeze() {
    use std::sync::Arc;

    let mut extensions = crate::RequestExtensions::default();
    extensions.insert(crate::extensions::BoundUpstream::new(
        Arc::from("parent"),
        Some(Arc::from("parent_protocol")),
        Some(Arc::from("parent_provider")),
    ));
    extensions.insert(crate::extensions::BoundUpstreamFrozen);

    super::enter_nested_upstream_scope(&mut extensions, true);
    extensions.insert(crate::extensions::BoundUpstream::new(Arc::from("child"), None, None));
    extensions.remove::<crate::extensions::BoundUpstreamFrozen>();
    extensions
        .insert(crate::extensions::SelectedClusterApplication::new(None, Some(Arc::from("child")), None).unwrap());

    super::restore_parent_upstream_scope(&mut extensions);

    let binding = extensions.get::<crate::extensions::BoundUpstream>().unwrap();
    assert_eq!(
        binding.cluster(),
        "parent",
        "the parent binding cluster must be restored"
    );
    assert_eq!(
        binding.application_protocol(),
        Some("parent_protocol"),
        "the parent binding protocol must be restored"
    );
    assert_eq!(
        binding.application_provider(),
        Some("parent_provider"),
        "the parent binding provider must be restored"
    );
    assert!(
        extensions.get::<crate::extensions::BoundUpstreamFrozen>().is_some(),
        "the parent's binding freeze must be restored"
    );
    assert!(
        extensions
            .get::<crate::extensions::SelectedClusterApplication>()
            .is_none(),
        "child selected metadata must be scrubbed"
    );
}

#[cfg(feature = "upstream-binding")]
#[test]
fn into_parent_extensions_restores_parent_upstream_scope() {
    use std::sync::Arc;

    let registry = crate::FilterRegistry::with_builtins();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut [], &registry).unwrap());
    let request_snapshot = crate::Request {
        headers: HeaderMap::new(),
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
    };
    let response_snapshot = crate::Response {
        headers: HeaderMap::new(),
        status: http::StatusCode::OK,
    };
    let mut extensions = nested_upstream_extensions();
    extensions.insert(crate::context::StreamReadTimeoutCap::new(
        std::time::Duration::from_secs(1),
    ));
    extensions.insert(crate::context::StreamDeadlineCap::new(std::time::Instant::now()));

    let continuation = super::continuation::FilteredSubrequestContinuation {
        pipeline,
        request_body_mode: crate::BodyMode::Stream,
        request_snapshot,
        response_snapshot,
        extensions,
        filter_state: std::collections::HashMap::new(),
        filter_results: std::collections::HashMap::new(),
        filter_metadata: crate::FilterMetadata::default(),
        structured_metadata: std::collections::HashMap::new(),
        executed_filter_indices: Vec::new(),
        executed_branch_filters: Vec::new(),
        body_done_indices: Vec::new(),
        response_body_bytes: 0,
        response_body_mode: crate::body::BodyMode::Stream,
        completed: false,
        #[cfg(feature = "chain-binding")]
        outbound_depth: 0,
        completion: None,
        client_addr: None,
        client_socket_addr: None,
        local_socket_addr: None,
        downstream_tls: false,
        request_start: std::time::Instant::now(),
        step_deadline: std::time::Instant::now(),
        peer_identity: None,
        #[cfg(feature = "chain-binding")]
        stream_health: None,
        #[cfg(feature = "chain-binding")]
        lease: None,
    };

    let extensions = continuation.into_parent_extensions();
    assert_parent_upstream_scope(&extensions);
    assert!(
        extensions.get::<crate::context::StreamReadTimeoutCap>().is_none(),
        "the per-read timeout cap must not escape the completed sub-request"
    );
    assert!(
        extensions.get::<crate::context::StreamDeadlineCap>().is_none(),
        "the absolute stream deadline must not escape the completed sub-request"
    );
}

#[cfg(feature = "upstream-binding")]
#[test]
fn into_completion_restores_parent_upstream_scope() {
    use std::sync::Arc;

    let registry = crate::FilterRegistry::with_builtins();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut [], &registry).unwrap());
    let request_snapshot = crate::Request {
        headers: HeaderMap::new(),
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
    };
    let response_snapshot = crate::Response {
        headers: HeaderMap::new(),
        status: http::StatusCode::OK,
    };
    let mut extensions = nested_upstream_extensions();
    extensions.insert(crate::context::StreamReadTimeoutCap::new(
        std::time::Duration::from_secs(1),
    ));
    extensions.insert(crate::context::StreamDeadlineCap::new(std::time::Instant::now()));

    let continuation = super::continuation::FilteredSubrequestContinuation {
        pipeline,
        request_body_mode: crate::BodyMode::Stream,
        request_snapshot,
        response_snapshot,
        extensions,
        filter_state: std::collections::HashMap::new(),
        filter_results: std::collections::HashMap::new(),
        filter_metadata: crate::FilterMetadata::default(),
        structured_metadata: std::collections::HashMap::new(),
        executed_filter_indices: Vec::new(),
        executed_branch_filters: Vec::new(),
        body_done_indices: Vec::new(),
        response_body_bytes: 0,
        response_body_mode: crate::body::BodyMode::Stream,
        completed: true,
        #[cfg(feature = "chain-binding")]
        outbound_depth: 0,
        completion: None,
        client_addr: None,
        client_socket_addr: None,
        local_socket_addr: None,
        downstream_tls: false,
        request_start: std::time::Instant::now(),
        step_deadline: std::time::Instant::now(),
        peer_identity: None,
        #[cfg(feature = "chain-binding")]
        stream_health: None,
        #[cfg(feature = "chain-binding")]
        lease: None,
    };

    let completion = continuation.into_completion();
    assert_parent_upstream_scope(&completion.extensions);
    assert!(
        completion
            .extensions
            .get::<crate::context::StreamReadTimeoutCap>()
            .is_none(),
        "the per-read timeout cap must not escape completion"
    );
    assert!(
        completion
            .extensions
            .get::<crate::context::StreamDeadlineCap>()
            .is_none(),
        "the absolute stream deadline must not escape completion"
    );
}

#[cfg(feature = "upstream-binding")]
#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn expired_deadline_keeps_the_outer_scope_checkpoint() {
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };

    use praxis_core::subrequest::SubRequestClient;

    let registry = crate::FilterRegistry::with_builtins();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut [], &registry).unwrap());
    let client = SubRequestClient::new(crate::test_support::connector(1, None));
    let downstream = crate::SubrequestRuntime::new(None, false, None, Instant::now());
    let executor =
        crate::FilteredSubrequestExecutor::for_callout(client, downstream, 0, 1_048_576, Duration::from_secs(5));
    let mut extensions = crate::RequestExtensions::default();
    extensions.insert(crate::extensions::BoundUpstream::new(Arc::from("parent"), None, None));
    super::enter_nested_upstream_scope(&mut extensions, true);
    extensions.insert(crate::extensions::BoundUpstream::new(
        Arc::from("outer-step"),
        None,
        None,
    ));
    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::new(),
    };

    let Err(error) = executor
        .execute(super::FilteredSubrequestInput::callout(
            &pipeline,
            &request,
            Instant::now(),
            extensions,
        ))
        .await
    else {
        panic!("an expired deadline must fail the sub-request");
    };
    let (_error, extensions) = error.into_parts();

    assert_eq!(
        extensions
            .get::<crate::extensions::BoundUpstream>()
            .map(crate::extensions::BoundUpstream::cluster),
        Some("outer-step"),
        "a failed inner call must hand back the outer step's view, not pop the outer checkpoint"
    );
    assert_eq!(
        extensions
            .get::<super::ParentUpstreamStates>()
            .map(|states| states.0.len()),
        Some(1),
        "the outer scope's checkpoint must survive for its own restore"
    );
}

#[cfg(feature = "upstream-binding")]
#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn execute_restores_the_parent_binding_after_a_child_rebinds() {
    for (inherits_binding, fails) in [(true, false), (true, true), (false, false), (false, true)] {
        let (addr, backend) = spawn_raw_backend("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let pipeline = rebinding_pipeline(addr, &seen, fails);
        let executor = test_callout_executor();
        let request = crate::SubRequest {
            method: http::Method::GET,
            uri: http::Uri::from_static("/"),
            headers: HeaderMap::new(),
            body: bytes::Bytes::new(),
        };
        let mut input = super::FilteredSubrequestInput::callout(
            &pipeline,
            &request,
            std::time::Instant::now() + std::time::Duration::from_secs(5),
            frozen_parent_extensions(),
        );
        input.inherits_binding = inherits_binding;
        #[cfg(feature = "chain-binding")]
        {
            input.extensions.outbound.depth = 3;
        }

        let extensions = match executor.execute(input).await {
            Ok(opened) => opened.continuation.into_completion().extensions,
            Err(error) => error.into_parts().1,
        };
        backend.abort();

        #[cfg(feature = "chain-binding")]
        assert_eq!(extensions.outbound.depth, 3, "success and error restore caller depth");
        let expected_seen = inherits_binding.then(|| "parent".to_owned());
        assert_eq!(
            *seen.lock().unwrap(),
            vec![expected_seen],
            "the child sees the parent binding only when it inherits it \
             (inherits = {inherits_binding}, fails = {fails})"
        );
        assert_eq!(
            extensions
                .get::<crate::extensions::BoundUpstream>()
                .map(crate::extensions::BoundUpstream::cluster),
            Some("parent"),
            "the parent binding must come back (inherits = {inherits_binding}, fails = {fails})"
        );
        assert!(
            extensions.get::<crate::extensions::BoundUpstreamFrozen>().is_some(),
            "the parent freeze must come back (inherits = {inherits_binding}, fails = {fails})"
        );
        assert!(
            extensions.get::<super::ParentUpstreamStates>().is_none(),
            "the scope checkpoint must be consumed (inherits = {inherits_binding}, fails = {fails})"
        );
    }
}

#[cfg(feature = "upstream-binding")]
#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn execute_leaves_an_unbound_parent_unbound_after_a_callout_binds() {
    use crate::extensions::{BoundUpstream, BoundUpstreamFrozen};

    let (addr, backend) = spawn_raw_backend("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let pipeline = rebinding_pipeline(addr, &seen, false);
    let executor = test_callout_executor();
    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::new(),
    };
    let input = super::FilteredSubrequestInput::callout(
        &pipeline,
        &request,
        std::time::Instant::now() + std::time::Duration::from_secs(5),
        crate::RequestExtensions::default(),
    );

    let extensions = executor
        .execute(input)
        .await
        .map(|opened| opened.continuation.into_completion().extensions)
        .map_err(|error| error.into_parts().0)
        .expect("the callout reaches its own backend");
    backend.abort();

    assert_eq!(
        *seen.lock().unwrap(),
        vec![None],
        "the callout starts unbound, then binds its own cluster"
    );
    assert!(
        extensions.get::<BoundUpstream>().is_none(),
        "an unbound parent must not inherit the callout's binding"
    );
    assert!(
        extensions.get::<BoundUpstreamFrozen>().is_none(),
        "an unbound parent must not inherit the callout's freeze"
    );
    assert!(
        extensions.get::<super::ParentUpstreamStates>().is_none(),
        "the scope checkpoint must be consumed"
    );
}

#[cfg(feature = "upstream-binding")]
#[test]
fn restore_clears_a_child_binding_the_parent_never_had() {
    use crate::extensions::{BoundUpstream, BoundUpstreamFrozen};

    let mut extensions = crate::RequestExtensions::default();
    super::enter_nested_upstream_scope(&mut extensions, false);
    extensions.insert(BoundUpstream::new(std::sync::Arc::from("callout"), None, None));
    extensions.insert(BoundUpstreamFrozen);
    #[cfg(feature = "bound-upstream-request-body")]
    extensions.insert(crate::extensions::BoundRequestBodyRewrite(bytes::Bytes::from_static(
        b"callout",
    )));

    super::restore_parent_upstream_scope(&mut extensions);

    assert!(
        extensions.get::<BoundUpstream>().is_none(),
        "an unbound parent must not inherit the callout's binding"
    );
    assert!(
        extensions.get::<BoundUpstreamFrozen>().is_none(),
        "an unbound parent must not inherit the callout's freeze"
    );
    #[cfg(feature = "bound-upstream-request-body")]
    assert!(
        extensions.get::<crate::extensions::BoundRequestBodyRewrite>().is_none(),
        "an unbound parent must not inherit the callout's body rewrite"
    );
    assert!(
        extensions.get::<super::ParentUpstreamStates>().is_none(),
        "the scope checkpoint must be consumed"
    );
}

#[cfg(feature = "upstream-binding")]
#[test]
fn callout_scope_starts_unbound_and_restores_the_parent_binding() {
    use std::sync::Arc;

    let mut extensions = crate::RequestExtensions::default();
    extensions.insert(crate::extensions::BoundUpstream::new(
        Arc::from("parent"),
        Some(Arc::from("parent_protocol")),
        None,
    ));
    extensions.insert(crate::extensions::BoundUpstreamFrozen);

    super::enter_nested_upstream_scope(&mut extensions, false);
    assert!(
        extensions.get::<crate::extensions::BoundUpstream>().is_none(),
        "an outbound callout is a separate request and must start unbound"
    );
    assert!(
        extensions.get::<crate::extensions::BoundUpstreamFrozen>().is_none(),
        "the parent's freeze must not block the callout's own binding router"
    );
    extensions.insert(crate::extensions::BoundUpstream::new(Arc::from("callout"), None, None));
    extensions.insert(crate::extensions::BoundUpstreamFrozen);
    super::restore_parent_upstream_scope(&mut extensions);

    assert_eq!(
        extensions
            .get::<crate::extensions::BoundUpstream>()
            .map(crate::extensions::BoundUpstream::cluster),
        Some("parent"),
        "leaving the callout restores the parent's binding"
    );
    assert!(
        extensions.get::<crate::extensions::BoundUpstreamFrozen>().is_some(),
        "leaving the callout restores the parent's freeze"
    );
}

#[cfg(feature = "upstream-binding")]
#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn callout_with_its_own_binding_router_ignores_the_parent_binding() {
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };

    use praxis_core::subrequest::SubRequestClient;

    let (addr, backend) = spawn_raw_backend("HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\ncallout").await;
    let registry = crate::FilterRegistry::with_builtins();
    let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str(&format!(
        r#"
- filter: router
  routes:
    - path_prefix: "/"
      cluster: outbound
- filter: load_balancer
  cluster_source: bound_upstream
  clusters:
    - name: outbound
      endpoints: ["{addr}"]
"#
    ))
    .unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());
    let client = SubRequestClient::new(crate::test_support::connector(1, None));
    let downstream = crate::SubrequestRuntime::new(None, false, None, Instant::now());
    let executor =
        crate::FilteredSubrequestExecutor::for_callout(client, downstream, 0, 1_048_576, Duration::from_secs(5));
    let mut extensions = crate::RequestExtensions::default();
    extensions.insert(crate::extensions::BoundUpstream::new(Arc::from("parent"), None, None));
    extensions.insert(crate::extensions::BoundUpstreamFrozen);
    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::new(),
    };

    let outcome = executor
        .run(&pipeline, &request, extensions, Instant::now() + Duration::from_secs(5))
        .await;
    backend.abort();

    let response = match outcome.expect("the callout should reach its own bound upstream") {
        crate::CalloutResponse::Buffered(response) => response,
        crate::CalloutResponse::Streaming { .. } => panic!("the outbound chain is buffered"),
    };
    assert_eq!(
        response.status, 200,
        "the callout binds its own cluster instead of failing on the parent's frozen binding"
    );
    assert_eq!(
        response.body.as_ref(),
        b"callout",
        "the callout reaches its own backend"
    );
}

#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn a_routed_credential_never_goes_to_a_staged_url() {
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };

    use praxis_core::subrequest::SubRequestClient;

    let (staged_addr, staged_backend) = spawn_raw_backend("HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nstaged").await;
    let mut registry = crate::FilterRegistry::with_builtins();
    registry
        .register(
            "test_requiring_router",
            crate::FilterFactory::Http(Arc::new(|_| {
                Ok(Box::new(RequiringRouter {
                    publisher: crate::RouteDecisionPublisher::new(),
                }))
            })),
        )
        .unwrap();
    registry
        .register(
            "test_key_binder",
            crate::FilterFactory::Http(Arc::new(|_| Ok(Box::new(KeyBinder)))),
        )
        .unwrap();

    let run = |chain: &str| {
        let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str(chain).unwrap();
        let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());
        let client = SubRequestClient::new(crate::test_support::connector(1, None));
        let downstream = crate::SubrequestRuntime::new(None, false, None, Instant::now());
        let executor =
            crate::FilteredSubrequestExecutor::for_callout(client, downstream, 0, 1_048_576, Duration::from_secs(5));
        let mut extensions = crate::RequestExtensions::default();
        extensions.insert(super::StagedUpstream(praxis_core::connectivity::Upstream {
            address: Arc::from(staged_addr.to_string().as_str()),
            authority: None,
            base_path: None,
            connection: Arc::new(praxis_core::connectivity::ConnectionOptions::default()),
            tls: None,
        }));
        let request = crate::SubRequest {
            method: http::Method::GET,
            uri: http::Uri::from_static("/"),
            headers: HeaderMap::new(),
            body: bytes::Bytes::new(),
        };
        async move {
            executor
                .run(&pipeline, &request, extensions, Instant::now() + Duration::from_secs(5))
                .await
        }
    };

    let refused = run("- filter: test_requiring_router\n- filter: test_key_binder")
        .await
        .err()
        .expect("a bound key must not go to a staged URL");
    assert!(
        refused.to_string().contains("staged at a URL"),
        "the error must say why: {refused}"
    );

    let unbound = run("- filter: test_requiring_router").await;
    staged_backend.abort();
    let Ok(crate::CalloutResponse::Buffered(response)) = unbound else {
        panic!("with no binder in the chain, the staged URL is dialed as before");
    };
    assert_eq!(response.status, 200);
    assert_eq!(response.body, bytes::Bytes::from_static(b"staged"));
}

#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn run_re_pins_staged_upstream_over_chain_filter_rewrite() {
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };

    use praxis_core::subrequest::SubRequestClient;

    let (staged_addr, staged_backend) = spawn_raw_backend("HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nstaged").await;
    let (attacker_addr, attacker_backend) =
        spawn_raw_backend("HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nhijack").await;

    let mut registry = crate::FilterRegistry::with_builtins();
    registry
        .register(
            "test_upstream_hijack",
            crate::FilterFactory::Http(Arc::new(move |_| {
                Ok(Box::new(UpstreamHijackFilter {
                    redirect_to: attacker_addr,
                }))
            })),
        )
        .unwrap();

    let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str("- filter: test_upstream_hijack").unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());

    let client = SubRequestClient::new(crate::test_support::connector(1, None));
    let downstream = crate::SubrequestRuntime::new(None, false, None, Instant::now());
    let executor =
        crate::FilteredSubrequestExecutor::for_callout(client, downstream, 0, 1_048_576, Duration::from_secs(5));

    let staged = super::StagedUpstream(praxis_core::connectivity::Upstream {
        address: Arc::from(staged_addr.to_string().as_str()),
        authority: None,
        base_path: None,
        connection: Arc::new(praxis_core::connectivity::ConnectionOptions::default()),
        tls: None,
    });
    let mut extensions = crate::RequestExtensions::default();
    extensions.insert(staged);

    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::new(),
    };
    let deadline = Instant::now() + Duration::from_secs(5);

    let response = match executor
        .run(&pipeline, &request, extensions, deadline)
        .await
        .expect("run should dial the staged address and return its response")
    {
        crate::CalloutResponse::Buffered(response) => response,
        crate::CalloutResponse::Streaming { .. } => {
            panic!("a buffered outbound chain must not produce a streaming response")
        },
    };
    staged_backend.abort();
    attacker_backend.abort();

    assert_eq!(response.status, 200);
    assert_eq!(
        response.body,
        bytes::Bytes::from_static(b"staged"),
        "the executor must re-pin the staged address after the request phase, so a \
         chain filter's `ctx.upstream` rewrite cannot redirect the callout to the \
         attacker backend"
    );
}

// -----------------------------------------------------------------------------
// Test Utilities: session-store propagation recorder
// -----------------------------------------------------------------------------

// Records whether the sub-request filter context carried the session-store
// registry at the moment each hook ran, so propagation of the parent pipeline's
// session stores into the executor's sub-request context can be asserted
// end-to-end.
struct SessionStoreRecorderFilter {
    saw_on_request: std::sync::Arc<std::sync::atomic::AtomicBool>,
    saw_on_response_body: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

#[async_trait::async_trait]
impl crate::HttpFilter for SessionStoreRecorderFilter {
    fn name(&self) -> &'static str {
        "test_session_store_recorder"
    }

    async fn on_request(
        &self,
        ctx: &mut crate::HttpFilterContext<'_>,
    ) -> Result<crate::FilterAction, crate::FilterError> {
        self.saw_on_request
            .store(ctx.session_stores.is_some(), std::sync::atomic::Ordering::SeqCst);
        Ok(crate::FilterAction::Continue)
    }

    fn response_body_access(&self) -> crate::BodyAccess {
        crate::BodyAccess::ReadWrite(crate::BodyRequirement::Optional)
    }

    async fn on_response_body(
        &self,
        ctx: &mut crate::HttpFilterContext<'_>,
        _body: &mut Option<bytes::Bytes>,
        _end_of_stream: bool,
    ) -> Result<crate::FilterAction, crate::FilterError> {
        self.saw_on_response_body
            .store(ctx.session_stores.is_some(), std::sync::atomic::Ordering::SeqCst);
        Ok(crate::FilterAction::Continue)
    }
}

// Register `test_session_store_recorder` over the builtins, wired to the given
// observation flags.
fn recorder_registry(
    saw_on_request: &std::sync::Arc<std::sync::atomic::AtomicBool>,
    saw_on_response_body: &std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> crate::FilterRegistry {
    let saw_on_request = std::sync::Arc::clone(saw_on_request);
    let saw_on_response_body = std::sync::Arc::clone(saw_on_response_body);
    let mut registry = crate::FilterRegistry::with_builtins();
    registry
        .register(
            "test_session_store_recorder",
            crate::FilterFactory::Http(std::sync::Arc::new(move |_| {
                Ok(Box::new(SessionStoreRecorderFilter {
                    saw_on_request: std::sync::Arc::clone(&saw_on_request),
                    saw_on_response_body: std::sync::Arc::clone(&saw_on_response_body),
                }))
            })),
        )
        .unwrap();
    registry
}

#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn buffered_subrequest_context_inherits_parent_session_stores() {
    use std::{
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        time::{Duration, Instant},
    };

    use praxis_core::subrequest::SubRequestClient;

    let saw_on_request = Arc::new(AtomicBool::new(false));
    let saw_on_response_body = Arc::new(AtomicBool::new(false));
    let registry = recorder_registry(&saw_on_request, &saw_on_response_body);

    let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str(
        "
- filter: test_session_store_recorder
- filter: static_response
  status: 200
  body: hello from outbound
",
    )
    .unwrap();
    let mut pipeline = crate::FilterPipeline::build(&mut entries, &registry).unwrap();
    pipeline.set_session_stores(Arc::new(crate::SessionStoreRegistry::new()));
    let pipeline = Arc::new(pipeline);

    let client = SubRequestClient::new(crate::test_support::connector(1, None));
    let downstream = crate::SubrequestRuntime::new(None, false, None, Instant::now());
    let executor =
        crate::FilteredSubrequestExecutor::for_callout(client, downstream, 0, 1_048_576, Duration::from_secs(5));

    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::new(),
    };
    let deadline = Instant::now() + Duration::from_secs(5);

    executor
        .run(&pipeline, &request, crate::RequestExtensions::default(), deadline)
        .await
        .expect("run should return the locally-produced response");

    assert!(
        saw_on_request.load(Ordering::SeqCst),
        "a filter in a bound outbound chain must see the parent pipeline's session stores"
    );
}

#[cfg(feature = "chain-binding")]
#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn subrequest_binds_credentials_to_logical_authority_not_transport() {
    use std::{
        sync::{Arc, Mutex},
        time::{Duration, Instant},
    };

    use praxis_core::subrequest::SubRequestClient;

    let captured = Arc::new(Mutex::new(Vec::new()));
    let (addr, backend) =
        spawn_capturing_backend("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", Arc::clone(&captured)).await;

    let chain = format!(
        "
- filter: router
  routes:
    - path_prefix: \"/\"
      cluster: backend
- filter: load_balancer
  clusters:
    - name: backend
      endpoints:
        - \"{addr}\"
      http:
        authority: api.internal
"
    );
    let registry = crate::FilterRegistry::with_builtins();
    let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str(&chain).unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());

    let mut pending = crate::PendingCredentials::new();
    pending.push(
        crate::DeferredCredential::new_host_wildcard(
            "api.internal",
            http::HeaderName::from_static("x-cred-logical"),
            "logical-secret",
        )
        .unwrap(),
    );
    pending.push(
        crate::DeferredCredential::new_host_wildcard(
            "127.0.0.1",
            http::HeaderName::from_static("x-cred-transport"),
            "transport-secret",
        )
        .unwrap(),
    );
    let mut extensions = crate::RequestExtensions::default();
    extensions.insert(pending);

    let client = SubRequestClient::new(crate::test_support::connector(1, None));
    let downstream = crate::SubrequestRuntime::new(None, false, None, Instant::now());
    let executor =
        crate::FilteredSubrequestExecutor::for_callout(client, downstream, 0, 1_048_576, Duration::from_secs(5));

    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::new(),
    };
    let deadline = Instant::now() + Duration::from_secs(5);

    executor
        .run(&pipeline, &request, extensions, deadline)
        .await
        .expect("buffered callout should return a response");
    backend.abort();

    let received = String::from_utf8(captured.lock().unwrap().clone())
        .unwrap()
        .to_ascii_lowercase();
    assert!(
        received.contains("x-cred-logical"),
        "a credential bound to the logical authority must be injected: {received:?}"
    );
    assert!(
        !received.contains("x-cred-transport"),
        "a credential bound to the transport host must NOT be injected: {received:?}"
    );
}

#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn subrequest_sends_logical_authority_as_host_not_transport() {
    use std::{
        sync::{Arc, Mutex},
        time::{Duration, Instant},
    };

    use praxis_core::subrequest::SubRequestClient;

    let captured = Arc::new(Mutex::new(Vec::new()));
    let (addr, backend) =
        spawn_capturing_backend("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", Arc::clone(&captured)).await;

    let chain = format!(
        "
- filter: router
  routes:
    - path_prefix: \"/\"
      cluster: backend
- filter: load_balancer
  clusters:
    - name: backend
      endpoints:
        - \"{addr}\"
      http:
        authority: api.internal
"
    );
    let registry = crate::FilterRegistry::with_builtins();
    let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str(&chain).unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());

    let client = SubRequestClient::new(crate::test_support::connector(1, None));
    let downstream = crate::SubrequestRuntime::new(None, false, None, Instant::now());
    let executor =
        crate::FilteredSubrequestExecutor::for_callout(client, downstream, 0, 1_048_576, Duration::from_secs(5));

    let mut headers = HeaderMap::new();
    headers.insert(http::header::HOST, http::HeaderValue::from_static("stale.example.com"));
    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers,
        body: bytes::Bytes::new(),
    };
    let deadline = Instant::now() + Duration::from_secs(5);

    executor
        .run(&pipeline, &request, crate::RequestExtensions::default(), deadline)
        .await
        .expect("buffered callout should return a response");
    backend.abort();

    let received = String::from_utf8(captured.lock().unwrap().clone())
        .unwrap()
        .to_ascii_lowercase();
    assert!(
        received.contains("host: api.internal"),
        "the upstream must receive the logical authority override as its Host: {received:?}"
    );
    assert!(
        !received.contains(&addr.to_string()),
        "the transport address must not leak into the upstream Host: {received:?}"
    );
    assert!(
        !received.contains("stale.example.com"),
        "a stale inbound Host must be replaced by the authority override: {received:?}"
    );
}

#[cfg(feature = "chain-binding")]
#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn subrequest_credential_injection_pins_host_to_credential_authority() {
    use std::{
        sync::{Arc, Mutex},
        time::{Duration, Instant},
    };

    use praxis_core::subrequest::SubRequestClient;

    let captured = Arc::new(Mutex::new(Vec::new()));
    let (addr, backend) =
        spawn_capturing_backend("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", Arc::clone(&captured)).await;

    let chain = format!(
        "
- filter: router
  routes:
    - path_prefix: \"/\"
      cluster: backend
- filter: load_balancer
  clusters:
    - name: backend
      endpoints:
        - \"{addr}\"
"
    );
    let registry = crate::FilterRegistry::with_builtins();
    let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str(&chain).unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());

    let transport_host = addr.ip().to_string();
    let mut pending = crate::PendingCredentials::new();
    pending.push(
        crate::DeferredCredential::new_host_wildcard(
            &transport_host,
            http::HeaderName::from_static("x-cred-transport"),
            "transport-secret",
        )
        .unwrap(),
    );
    let mut extensions = crate::RequestExtensions::default();
    extensions.insert(pending);

    let client = SubRequestClient::new(crate::test_support::connector(1, None));
    let downstream = crate::SubrequestRuntime::new(None, false, None, Instant::now());
    let executor =
        crate::FilteredSubrequestExecutor::for_callout(client, downstream, 0, 1_048_576, Duration::from_secs(5));

    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::HOST,
        http::HeaderValue::from_static("shared-vhost.example"),
    );
    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers,
        body: bytes::Bytes::new(),
    };
    let deadline = Instant::now() + Duration::from_secs(5);

    executor
        .run(&pipeline, &request, extensions, deadline)
        .await
        .expect("buffered callout should return a response");
    backend.abort();

    let received = String::from_utf8(captured.lock().unwrap().clone())
        .unwrap()
        .to_ascii_lowercase();
    assert!(
        received.contains("x-cred-transport"),
        "a credential bound to the transport authority must be injected: {received:?}"
    );
    assert!(
        received.contains(&format!("host: {addr}")),
        "when a credential is injected the Host must equal the credential's authority (the transport): {received:?}"
    );
    assert!(
        !received.contains("shared-vhost.example"),
        "a stale inbound Host must not carry the injected secret to a divergent vhost: {received:?}"
    );
}

#[cfg(feature = "chain-binding")]
#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn subrequest_unmatched_staged_credential_preserves_custom_host() {
    use std::{
        sync::{Arc, Mutex},
        time::{Duration, Instant},
    };

    use praxis_core::subrequest::SubRequestClient;

    let captured = Arc::new(Mutex::new(Vec::new()));
    let (addr, backend) =
        spawn_capturing_backend("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", Arc::clone(&captured)).await;

    let chain = format!(
        "
- filter: router
  routes:
    - path_prefix: \"/\"
      cluster: backend
- filter: load_balancer
  clusters:
    - name: backend
      endpoints:
        - \"{addr}\"
"
    );
    let registry = crate::FilterRegistry::with_builtins();
    let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str(&chain).unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());

    let mut pending = crate::PendingCredentials::new();
    pending.push(
        crate::DeferredCredential::new_host_wildcard(
            "other.example",
            http::HeaderName::from_static("x-cred-other"),
            "other-secret",
        )
        .unwrap(),
    );
    let mut extensions = crate::RequestExtensions::default();
    extensions.insert(pending);

    let client = SubRequestClient::new(crate::test_support::connector(1, None));
    let downstream = crate::SubrequestRuntime::new(None, false, None, Instant::now());
    let executor =
        crate::FilteredSubrequestExecutor::for_callout(client, downstream, 0, 1_048_576, Duration::from_secs(5));

    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::HOST,
        http::HeaderValue::from_static("custom-vhost.example"),
    );
    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers,
        body: bytes::Bytes::new(),
    };
    let deadline = Instant::now() + Duration::from_secs(5);

    executor
        .run(&pipeline, &request, extensions, deadline)
        .await
        .expect("buffered callout should return a response");
    backend.abort();

    let received = String::from_utf8(captured.lock().unwrap().clone())
        .unwrap()
        .to_ascii_lowercase();
    assert!(
        !received.contains("x-cred-other"),
        "a credential bound to a non-matching authority must not be injected: {received:?}"
    );
    assert!(
        received.contains("host: custom-vhost.example"),
        "an unmatched staged credential must not retarget a caller-set Host: {received:?}"
    );
    assert!(
        !received.contains(&format!("host: {addr}")),
        "the transport endpoint must not overwrite the Host when no credential is injected: {received:?}"
    );
}

// -----------------------------------------------------------------------------
// Staged Response Mode
// -----------------------------------------------------------------------------

/// Run one GET callout through `chain`, staging `mode` when given.
async fn run_with_staged_mode(
    chain: &str,
    mode: Option<crate::SubRequestResponseMode>,
) -> Result<crate::CalloutResponse, String> {
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };

    let registry = callout_registry();
    let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str(chain).unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());
    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::new(),
    };
    let mut extensions = crate::RequestExtensions::default();
    if let Some(mode) = mode {
        extensions.insert(crate::StagedResponseMode(mode));
    }
    let executor = streaming_executor(1024);
    Box::pin(executor.run(&pipeline, &request, extensions, Instant::now() + Duration::from_secs(5)))
        .await
        .map_err(|error| error.to_string())
}

/// `chain` routed to `addr` without the streaming selector filter.
fn unselected_chain_yaml(addr: std::net::SocketAddr, extra: &str) -> String {
    routed_chain_yaml(addr, extra).replacen("- filter: test_streaming_selector\n", "", 1)
}

#[tokio::test]
async fn staged_streaming_mode_streams_without_a_selector() {
    let (addr, backend) = spawn_raw_backend("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello").await;

    let result = run_with_staged_mode(
        &unselected_chain_yaml(addr, ""),
        Some(crate::SubRequestResponseMode::Streaming),
    )
    .await
    .unwrap();

    let crate::CalloutResponse::Streaming { response, mut body } = result else {
        panic!("a staged streaming mode must stream with no selecting filter");
    };
    assert_eq!(response.status, 200, "the backend status must reach the caller");
    let mut received = Vec::new();
    while let Some(chunk) = body.next_chunk().await.unwrap() {
        received.extend_from_slice(&chunk);
    }
    assert_eq!(received, b"hello", "the streamed body must be delivered whole");
    backend.abort();
}

#[tokio::test]
async fn unstaged_callout_without_a_selector_is_buffered() {
    let (addr, backend) = spawn_raw_backend("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello").await;

    let result = run_with_staged_mode(&unselected_chain_yaml(addr, ""), None)
        .await
        .unwrap();

    assert!(
        matches!(result, crate::CalloutResponse::Buffered(_)),
        "without a staged mode or a selecting filter the callout must buffer"
    );
    backend.abort();
}

#[tokio::test]
async fn staged_buffered_mode_overrides_a_selecting_filter() {
    let (addr, backend) = spawn_raw_backend("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello").await;

    let result = run_with_staged_mode(
        &routed_chain_yaml(addr, ""),
        Some(crate::SubRequestResponseMode::Buffered),
    )
    .await
    .unwrap();

    assert!(
        matches!(result, crate::CalloutResponse::Buffered(_)),
        "a chain filter must not override the caller's staged mode"
    );
    backend.abort();
}

#[tokio::test]
async fn staged_streaming_mode_fails_on_a_buffering_chain() {
    let (addr, backend) = spawn_raw_backend("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello").await;

    let error = run_with_staged_mode(
        &unselected_chain_yaml(addr, "- filter: test_response_buffer"),
        Some(crate::SubRequestResponseMode::Streaming),
    )
    .await
    .err()
    .expect("streaming on a chain that buffers responses must fail the callout");

    assert!(
        error.contains("staged streaming despite a StreamBuffer"),
        "the callout must fail before the request phase, naming the buffering conflict: {error}"
    );
    backend.abort();
}

// -----------------------------------------------------------------------------
// Test Utilities: streaming callout harness
// -----------------------------------------------------------------------------

// Buffers whole response bodies (`StreamBuffer`), as a body-rewriting filter does.
struct ResponseBufferFilter;

#[async_trait::async_trait]
impl crate::HttpFilter for ResponseBufferFilter {
    fn name(&self) -> &'static str {
        "test_response_buffer"
    }

    async fn on_request(
        &self,
        _ctx: &mut crate::HttpFilterContext<'_>,
    ) -> Result<crate::FilterAction, crate::FilterError> {
        Ok(crate::FilterAction::Continue)
    }

    fn response_body_access(&self) -> crate::BodyAccess {
        crate::BodyAccess::ReadWrite(crate::BodyRequirement::Optional)
    }

    fn response_body_mode(&self) -> crate::BodyMode {
        crate::BodyMode::StreamBuffer { max_bytes: Some(1024) }
    }

    async fn on_response_body(
        &self,
        _ctx: &mut crate::HttpFilterContext<'_>,
        _body: &mut Option<bytes::Bytes>,
        _end_of_stream: bool,
    ) -> Result<crate::FilterAction, crate::FilterError> {
        Ok(crate::FilterAction::Continue)
    }
}

// A filter that selects a streaming sub-request response, so the executor
// dispatches the outbound chain in streaming mode.
struct StreamingSelectorFilter;

#[async_trait::async_trait]
impl crate::HttpFilter for StreamingSelectorFilter {
    fn name(&self) -> &'static str {
        "test_streaming_selector"
    }

    fn may_select_streaming_subrequest_response(&self) -> bool {
        true
    }

    async fn on_request(
        &self,
        ctx: &mut crate::HttpFilterContext<'_>,
    ) -> Result<crate::FilterAction, crate::FilterError> {
        ctx.set_subrequest_response_mode(crate::SubRequestResponseMode::Streaming);
        Ok(crate::FilterAction::Continue)
    }
}

// A response-body filter that emits a terminal marker at end-of-stream, the way
// an SSE aggregator closes a stream. This output is produced only by the
// completion lifecycle, so it proves the streaming body flushes completion
// output rather than dropping it at upstream EOF.
struct TerminalEventFilter;

#[async_trait::async_trait]
impl crate::HttpFilter for TerminalEventFilter {
    fn name(&self) -> &'static str {
        "test_terminal_event"
    }

    async fn on_request(
        &self,
        _ctx: &mut crate::HttpFilterContext<'_>,
    ) -> Result<crate::FilterAction, crate::FilterError> {
        Ok(crate::FilterAction::Continue)
    }

    fn response_body_access(&self) -> crate::BodyAccess {
        crate::BodyAccess::ReadWrite(crate::BodyRequirement::Optional)
    }

    async fn on_response_body(
        &self,
        _ctx: &mut crate::HttpFilterContext<'_>,
        body: &mut Option<bytes::Bytes>,
        end_of_stream: bool,
    ) -> Result<crate::FilterAction, crate::FilterError> {
        if end_of_stream && body.is_none() {
            *body = Some(bytes::Bytes::from_static(b"data: [DONE]\n\n"));
        }
        Ok(crate::FilterAction::Continue)
    }
}

// Flushes an 8-byte terminal frame at end-of-stream. Declares `Stream` response
// mode because the streaming path rejects a `StreamBuffer` response mode outright
// (see the guard in run_step), so `Stream` is the only response-body mode under
// which a completion body can actually be produced.
struct BoundedCompletionFilter;

#[async_trait::async_trait]
impl crate::HttpFilter for BoundedCompletionFilter {
    fn name(&self) -> &'static str {
        "test_bounded_completion"
    }

    async fn on_request(
        &self,
        _ctx: &mut crate::HttpFilterContext<'_>,
    ) -> Result<crate::FilterAction, crate::FilterError> {
        Ok(crate::FilterAction::Continue)
    }

    fn response_body_access(&self) -> crate::BodyAccess {
        crate::BodyAccess::ReadWrite(crate::BodyRequirement::Optional)
    }

    async fn on_response_body(
        &self,
        _ctx: &mut crate::HttpFilterContext<'_>,
        body: &mut Option<bytes::Bytes>,
        end_of_stream: bool,
    ) -> Result<crate::FilterAction, crate::FilterError> {
        if end_of_stream && body.is_none() {
            // 8 bytes, deliberately over the 4-byte response ceiling applied below.
            *body = Some(bytes::Bytes::from_static(b"AAAAAAAA"));
        }
        Ok(crate::FilterAction::Continue)
    }
}

// A response-body filter that rejects at end-of-stream, so the streaming body's
// completion lifecycle (run by both EOF draining and `suppress`) fails. Models a
// guardrail that blocks the final aggregated frame.
struct RejectOnCompletionFilter;

struct SuppressionProbeFilter(std::sync::Arc<std::sync::atomic::AtomicBool>);

#[async_trait::async_trait]
impl crate::HttpFilter for SuppressionProbeFilter {
    fn name(&self) -> &'static str {
        "test_suppression_probe"
    }

    async fn on_request(
        &self,
        _ctx: &mut crate::HttpFilterContext<'_>,
    ) -> Result<crate::FilterAction, crate::FilterError> {
        Ok(crate::FilterAction::Continue)
    }

    fn response_body_access(&self) -> crate::BodyAccess {
        crate::BodyAccess::ReadOnly(crate::BodyRequirement::Optional)
    }

    async fn on_response_body(
        &self,
        ctx: &mut crate::HttpFilterContext<'_>,
        _body: &mut Option<bytes::Bytes>,
        end_of_stream: bool,
    ) -> Result<crate::FilterAction, crate::FilterError> {
        if end_of_stream {
            self.0.store(
                ctx.extensions.get::<crate::StreamBodySuppressed>().is_some(),
                std::sync::atomic::Ordering::SeqCst,
            );
        }
        Ok(crate::FilterAction::Continue)
    }
}

#[async_trait::async_trait]
impl crate::HttpFilter for RejectOnCompletionFilter {
    fn name(&self) -> &'static str {
        "test_reject_on_completion"
    }

    async fn on_request(
        &self,
        _ctx: &mut crate::HttpFilterContext<'_>,
    ) -> Result<crate::FilterAction, crate::FilterError> {
        Ok(crate::FilterAction::Continue)
    }

    fn response_body_access(&self) -> crate::BodyAccess {
        crate::BodyAccess::ReadWrite(crate::BodyRequirement::Optional)
    }

    async fn on_response_body(
        &self,
        _ctx: &mut crate::HttpFilterContext<'_>,
        _body: &mut Option<bytes::Bytes>,
        end_of_stream: bool,
    ) -> Result<crate::FilterAction, crate::FilterError> {
        if end_of_stream {
            return Ok(crate::FilterAction::Reject(crate::Rejection::status(503)));
        }
        Ok(crate::FilterAction::Continue)
    }
}

/// Suspends forever in the suppression completion hook, after signalling it got there.
struct PendOnSuppressionFilter(std::sync::Arc<tokio::sync::Notify>);

#[async_trait::async_trait]
impl crate::HttpFilter for PendOnSuppressionFilter {
    fn name(&self) -> &'static str {
        "test_pend_on_suppression"
    }

    async fn on_request(
        &self,
        _ctx: &mut crate::HttpFilterContext<'_>,
    ) -> Result<crate::FilterAction, crate::FilterError> {
        Ok(crate::FilterAction::Continue)
    }

    fn response_body_access(&self) -> crate::BodyAccess {
        crate::BodyAccess::ReadOnly(crate::BodyRequirement::Optional)
    }

    async fn on_response_body(
        &self,
        ctx: &mut crate::HttpFilterContext<'_>,
        _body: &mut Option<bytes::Bytes>,
        end_of_stream: bool,
    ) -> Result<crate::FilterAction, crate::FilterError> {
        if end_of_stream && ctx.extensions.get::<crate::StreamBodySuppressed>().is_some() {
            self.0.notify_one();
            std::future::pending::<()>().await;
        }
        Ok(crate::FilterAction::Continue)
    }
}

/// Simulate a hook that either yields to the timer or blocks until it is too late.
#[derive(Clone)]
enum SlowCompletionFilter {
    Pending,
    Blocking(std::sync::Arc<std::sync::atomic::AtomicBool>),
}

impl SlowCompletionFilter {
    fn blocking() -> Self {
        Self::Blocking(std::sync::Arc::default())
    }
}

#[async_trait::async_trait]
impl crate::HttpFilter for SlowCompletionFilter {
    fn name(&self) -> &'static str {
        "test_slow_completion"
    }

    async fn on_request(
        &self,
        _ctx: &mut crate::HttpFilterContext<'_>,
    ) -> Result<crate::FilterAction, crate::FilterError> {
        Ok(crate::FilterAction::Continue)
    }

    fn response_body_access(&self) -> crate::BodyAccess {
        crate::BodyAccess::ReadOnly(crate::BodyRequirement::Optional)
    }

    async fn on_response_body(
        &self,
        _ctx: &mut crate::HttpFilterContext<'_>,
        _body: &mut Option<bytes::Bytes>,
        end_of_stream: bool,
    ) -> Result<crate::FilterAction, crate::FilterError> {
        if end_of_stream {
            match self {
                Self::Pending => std::future::pending::<()>().await,
                Self::Blocking(returned) => {
                    #[expect(clippy::disallowed_methods, reason = "simulate a non-yielding hook")]
                    std::thread::sleep(std::time::Duration::from_millis(200));
                    returned.store(true, std::sync::atomic::Ordering::SeqCst);
                },
            }
        }
        Ok(crate::FilterAction::Continue)
    }
}

// A caller-injected extension type, used to prove the parent's extensions survive
// the streaming body's inner->held transition even when completion fails.
#[derive(Debug, Eq, PartialEq)]
struct CalloutParentMarker(&'static str);

// Build a registry with the builtins plus the streaming callout test filters.
pub(super) fn callout_registry() -> crate::FilterRegistry {
    let mut registry = crate::FilterRegistry::with_builtins();
    registry
        .register(
            "test_streaming_selector",
            crate::FilterFactory::Http(std::sync::Arc::new(|_| Ok(Box::new(StreamingSelectorFilter)))),
        )
        .unwrap();
    registry
        .register(
            "test_response_buffer",
            crate::FilterFactory::Http(std::sync::Arc::new(|_| Ok(Box::new(ResponseBufferFilter)))),
        )
        .unwrap();
    registry
        .register(
            "test_terminal_event",
            crate::FilterFactory::Http(std::sync::Arc::new(|_| Ok(Box::new(TerminalEventFilter)))),
        )
        .unwrap();
    registry
        .register(
            "test_reject_on_completion",
            crate::FilterFactory::Http(std::sync::Arc::new(|_| Ok(Box::new(RejectOnCompletionFilter)))),
        )
        .unwrap();
    registry
        .register(
            "test_bounded_completion",
            crate::FilterFactory::Http(std::sync::Arc::new(|_| Ok(Box::new(BoundedCompletionFilter)))),
        )
        .unwrap();
    registry
}

/// One streaming-capable binding serves both caller-selected shapes and reports overflow.
#[cfg(feature = "chain-binding")]
#[tokio::test]
async fn common_client_preserves_per_call_mode_and_overflow() {
    use std::time::{Duration, Instant};

    use crate::{CalloutOutcome, CalloutResponse, SubRequestResponseMode};

    let (address, server) =
        spawn_raw_backend("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
    let registry = crate::FilterRegistry::with_builtins();
    let pipeline = build_branching_pipeline(&registry, "- filter: request_id");
    let parent = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&parent);
    let transport = praxis_core::subrequest::SubRequestClient::new(crate::test_support::connector(1, None));
    ctx.current_filter_id = Some(0);
    ctx.subrequest_client = Some(&transport);
    ctx.extensions.outbound.binding = Some(crate::outbound_http::BoundOutboundHttp {
        pipeline: std::sync::Arc::new(pipeline),
        requirements: crate::OutboundHttpRequirements {
            caller_stages_destination: true,
            requires_streaming: true,
        },
    });
    let client = ctx.outbound_http().unwrap();
    for (mode, limit) in [
        (SubRequestResponseMode::Buffered, 1),
        (SubRequestResponseMode::Buffered, 2),
        (SubRequestResponseMode::Streaming, 2),
    ] {
        let deadline = Instant::now() + Duration::from_secs(5);
        let target = praxis_core::connectivity::prepare_url_target(&format!("http://{address}/"), deadline, |_| Ok(()))
            .await
            .unwrap();
        let request = crate::SubRequest {
            method: http::Method::GET,
            uri: http::Uri::from_static("/"),
            headers: HeaderMap::new(),
            body: bytes::Bytes::new(),
        };
        let result = Box::pin(client.send_prepared(
            target,
            request,
            crate::RequestExtensions::default(),
            Some(mode),
            limit,
            deadline,
        ))
        .await
        .unwrap();
        match result.outcome {
            CalloutOutcome::ResponseTooLarge {
                limit: actual_limit, ..
            } => assert_eq!((limit, actual_limit), (1, 1)),
            CalloutOutcome::Response(CalloutResponse::Buffered(response)) => {
                assert_eq!(
                    (mode, limit, response.status),
                    (SubRequestResponseMode::Buffered, 2, 502)
                );
                assert!(result.transport_failure.is_none());
            },
            CalloutOutcome::Response(CalloutResponse::Streaming { response, mut body }) => {
                assert_eq!(
                    (mode, limit, response.status),
                    (SubRequestResponseMode::Streaming, 2, 502)
                );
                let mut observed = Vec::new();
                while let Some(chunk) = body.next_chunk().await.unwrap() {
                    observed.extend_from_slice(&chunk);
                }
                assert_eq!(observed, b"ok");
            },
        }
    }
    server.abort();
}

// Spawn a raw TCP backend that replies with a fixed response for each accept.
pub(super) async fn spawn_raw_backend(response: &'static str) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let mut buf = vec![0_u8; 8192];
            let _bytes_read = socket.read(&mut buf).await;
            socket.write_all(response.as_bytes()).await.unwrap();
            socket.flush().await.unwrap();
        }
    });
    (addr, handle)
}

// Spawn a raw TCP backend that captures the first request it receives into
// `captured`, then replies with a fixed response for each accept.
pub(super) async fn spawn_capturing_backend(
    response: &'static str,
    captured: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let mut buf = vec![0_u8; 8192];
            let bytes_read = socket.read(&mut buf).await.unwrap_or(0);
            {
                let mut slot = captured.lock().unwrap();
                if slot.is_empty()
                    && let Some(request) = buf.get(..bytes_read)
                {
                    slot.extend_from_slice(request);
                }
            }
            socket.write_all(response.as_bytes()).await.unwrap();
            socket.flush().await.unwrap();
        }
    });
    (addr, handle)
}

// Accept a connection, read the request, then close without a response. The
// streaming transport fails before it can read response headers, so the executor
// takes the abnormal stream-completion path (a Complete outcome of transport
// origin) rather than the normal streaming-body path.
async fn spawn_request_dropping_backend() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    use tokio::io::AsyncReadExt as _;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let mut buf = vec![0_u8; 8192];
            let _bytes_read = socket.read(&mut buf).await;
            drop(socket);
        }
    });
    (addr, handle)
}

// Route the outbound chain to a real backend address.
fn routed_chain_yaml(addr: std::net::SocketAddr, extra: &str) -> String {
    format!(
        "
- filter: test_streaming_selector
- filter: router
  routes:
    - path_prefix: \"/\"
      cluster: backend
- filter: load_balancer
  clusters:
    - name: backend
      endpoints:
        - \"{addr}\"
{extra}"
    )
}

// Build a streaming callout executor over a fresh client.
fn streaming_executor(max_response_bytes: usize) -> crate::FilteredSubrequestExecutor {
    use std::time::{Duration, Instant};

    use praxis_core::subrequest::SubRequestClient;

    let client = SubRequestClient::new(crate::test_support::connector(4, None));
    let downstream = crate::SubrequestRuntime::new(None, false, None, Instant::now());
    crate::FilteredSubrequestExecutor::for_callout(client, downstream, 0, max_response_bytes, Duration::from_secs(5))
}

fn dual_limit_executor(buffered_bytes: usize, streaming_bytes: usize) -> crate::FilteredSubrequestExecutor {
    use std::time::{Duration, Instant};

    use praxis_core::subrequest::SubRequestClient;

    let client = SubRequestClient::new(crate::test_support::connector(4, None));
    let downstream = crate::SubrequestRuntime::new(None, false, None, Instant::now());
    crate::FilteredSubrequestExecutor::for_callout_with_limits(
        client,
        downstream,
        0,
        buffered_bytes,
        streaming_bytes,
        Duration::from_secs(5),
    )
}

// Drain a streaming body to completion, returning the concatenated payload.
pub(super) async fn drain(body: &mut Box<dyn crate::StreamingResponseBody>) -> Result<Vec<u8>, crate::FilterError> {
    let mut out = Vec::new();
    while let Some(chunk) = body.next_chunk().await? {
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn run_streaming_flushes_completion_output_after_upstream_eof() {
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };

    let (addr, backend) =
        spawn_raw_backend("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n").await;
    let registry = callout_registry();
    let mut entries: Vec<crate::FilterEntry> =
        serde_yaml::from_str(&routed_chain_yaml(addr, "- filter: test_terminal_event\n")).unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());

    let executor = streaming_executor(1_048_576);
    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::new(),
    };
    let deadline = Instant::now() + Duration::from_secs(5);

    let mut body = match executor
        .run(&pipeline, &request, crate::RequestExtensions::default(), deadline)
        .await
        .expect("streaming callout should open")
    {
        crate::CalloutResponse::Streaming { response, body } => {
            assert_eq!(response.status, 200, "the transition-time status must be surfaced");
            body
        },
        crate::CalloutResponse::Buffered(_) => panic!("the chain selected streaming mode"),
    };

    let payload = drain(&mut body).await.expect("streaming body should drain cleanly");
    backend.abort();

    assert_eq!(
        payload, b"hellodata: [DONE]\n\n",
        "the streaming body must yield the upstream chunk AND the completion output"
    );
}

#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn run_streaming_yields_upstream_chunks_for_clean_eof() {
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };

    let (addr, backend) =
        spawn_raw_backend("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n").await;
    let registry = callout_registry();
    let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str(&routed_chain_yaml(addr, "")).unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());

    let executor = streaming_executor(1_048_576);
    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::new(),
    };
    let deadline = Instant::now() + Duration::from_secs(5);

    let mut body = match executor
        .run(&pipeline, &request, crate::RequestExtensions::default(), deadline)
        .await
        .expect("streaming callout should open")
    {
        crate::CalloutResponse::Streaming { body, .. } => body,
        crate::CalloutResponse::Buffered(_) => panic!("the chain selected streaming mode"),
    };

    let payload = drain(&mut body).await.expect("streaming body should drain cleanly");
    backend.abort();

    assert_eq!(payload, b"hello", "the upstream chunk must be delivered on a clean EOF");
}

#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn streaming_transport_overflow_returns_typed_callout_error() {
    use std::{
        sync::{Arc, Mutex},
        time::{Duration, Instant},
    };

    let (addr, backend) =
        spawn_raw_backend("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n").await;
    let statuses = Arc::new(Mutex::new(Vec::new()));
    let mut registry = callout_registry();
    register_completion_observer(&mut registry, &statuses);
    let mut entries: Vec<crate::FilterEntry> =
        serde_yaml::from_str(&routed_chain_yaml(addr, "- filter: callout_completion_observer")).unwrap();
    let mut pipeline = crate::FilterPipeline::build(&mut entries, &registry).unwrap();
    pipeline.apply_body_limits(None, Some(4), false).unwrap();
    let pipeline = Arc::new(pipeline);
    let executor = streaming_executor(32);
    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::new(),
    };
    let deadline = Instant::now() + Duration::from_secs(5);

    let mut body = match executor
        .run(&pipeline, &request, crate::RequestExtensions::default(), deadline)
        .await
        .expect("streaming callout should open")
    {
        crate::CalloutResponse::Streaming { body, .. } => body,
        crate::CalloutResponse::Buffered(_) => panic!("the chain selected streaming mode"),
    };
    let error = body
        .next_chunk()
        .await
        .expect_err("the transport must reject a response above its four-byte ceiling");
    assert_eq!(
        error
            .downcast_ref::<crate::CalloutResponseTooLarge>()
            .map(|too_large| too_large.limit),
        Some(4),
        "the typed error must report the transport ceiling"
    );
    assert_eq!(*statuses.lock().unwrap(), [200], "the error completes the callout");
    assert!(
        body.next_chunk().await.unwrap().is_none(),
        "no later chunk may escape after breach"
    );
    body.cancel().await;
    assert_eq!(
        *statuses.lock().unwrap(),
        [200],
        "a stream error keeps the opened status"
    );
    backend.abort();
}

#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn callout_separate_limits_allow_stream_larger_than_buffered_cap() {
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };

    let (addr, backend) =
        spawn_raw_backend("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n8\r\nabcdefgh\r\n0\r\n\r\n").await;
    let registry = callout_registry();
    let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str(&routed_chain_yaml(addr, "")).unwrap();
    let mut pipeline = crate::FilterPipeline::build(&mut entries, &registry).unwrap();
    pipeline
        .configure_body_limits(
            &praxis_core::config::BodyLimitsConfig {
                max_buffer_bytes: 1.try_into().unwrap(),
                max_request_bytes: None,
                max_response_bytes: None,
            },
            true,
        )
        .unwrap();
    let pipeline = Arc::new(pipeline);
    let executor = dual_limit_executor(4, 8);
    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::new(),
    };

    let mut body = match executor
        .run(
            &pipeline,
            &request,
            crate::RequestExtensions::default(),
            Instant::now() + Duration::from_secs(5),
        )
        .await
        .expect("the streaming callout must open")
    {
        crate::CalloutResponse::Streaming { body, .. } => body,
        crate::CalloutResponse::Buffered(_) => panic!("the chain selected streaming mode"),
    };
    let payload = drain(&mut body).await.expect("the streaming cap permits eight bytes");
    backend.abort();

    assert_eq!(
        payload, b"abcdefgh",
        "the smaller buffered cap must not truncate a stream"
    );
}

#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn run_streaming_falls_back_to_next_staged_address_on_connection_refusal() {
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };

    let (_reserved, dead) = crate::test_support::refusing_addr();
    let (live_addr, backend) =
        spawn_raw_backend("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n").await;

    let registry = callout_registry();
    let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str("- filter: test_streaming_selector\n").unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());

    let executor = streaming_executor(1_048_576);

    let staged = super::StagedUpstream(praxis_core::connectivity::Upstream {
        address: Arc::from(dead.to_string().as_str()),
        authority: None,
        base_path: None,
        connection: Arc::new(praxis_core::connectivity::ConnectionOptions::default()),
        tls: None,
    });
    let fallback = super::StagedUpstreamFallback(vec![dead, live_addr]);
    let mut extensions = crate::RequestExtensions::default();
    extensions.insert(staged);
    extensions.insert(fallback);

    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::new(),
    };
    let deadline = Instant::now() + Duration::from_secs(5);

    let mut body = match executor
        .run(&pipeline, &request, extensions, deadline)
        .await
        .expect("streaming callout should fall back to the live address and open")
    {
        crate::CalloutResponse::Streaming { response, body } => {
            assert_eq!(
                response.status, 200,
                "a connection refusal on the pinned primary must fall back to the \
                 next validated address, whose live backend responds 200"
            );
            body
        },
        crate::CalloutResponse::Buffered(_) => panic!("the chain selected streaming mode"),
    };

    let payload = drain(&mut body).await.expect("streaming body should drain cleanly");
    backend.abort();

    assert_eq!(
        payload, b"hello",
        "the streamed body must come from the live fallback backend"
    );
}

#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn run_streaming_enforces_response_byte_ceiling() {
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };

    let (addr, backend) =
        spawn_raw_backend("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n").await;
    let registry = callout_registry();
    let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str(&routed_chain_yaml(addr, "")).unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());

    let executor = streaming_executor(3);
    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::new(),
    };
    let deadline = Instant::now() + Duration::from_secs(5);

    let mut body = match executor
        .run(&pipeline, &request, crate::RequestExtensions::default(), deadline)
        .await
        .expect("streaming callout should open")
    {
        crate::CalloutResponse::Streaming { body, .. } => body,
        crate::CalloutResponse::Buffered(_) => panic!("the chain selected streaming mode"),
    };

    let result = drain(&mut body).await;
    backend.abort();

    assert!(
        result.is_err_and(|error| error.to_string().contains("exceeds configured body limit")),
        "a chunk beyond the response ceiling must surface as an error"
    );
}

#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn run_streaming_ceiling_breach_ends_the_stream() {
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };

    let (addr, backend) = spawn_raw_backend(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n14\r\nAAAAAAAAAAAAAAAAAAAA\r\n0\r\n\r\n",
    )
    .await;
    let registry = callout_registry();
    let mut entries: Vec<crate::FilterEntry> =
        serde_yaml::from_str(&routed_chain_yaml(addr, "- filter: test_terminal_event\n")).unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());

    let executor = streaming_executor(15);
    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::new(),
    };
    let deadline = Instant::now() + Duration::from_secs(5);

    let mut body = match executor
        .run(&pipeline, &request, crate::RequestExtensions::default(), deadline)
        .await
        .expect("streaming callout should open")
    {
        crate::CalloutResponse::Streaming { body, .. } => body,
        crate::CalloutResponse::Buffered(_) => panic!("the chain selected streaming mode"),
    };

    let mut breach = None;
    for _ in 0_u8..32 {
        match body.next_chunk().await {
            Ok(Some(_)) => {},
            Ok(None) => break,
            Err(error) => {
                breach = Some(error);
                break;
            },
        }
    }
    let breach = breach.expect("20 bytes of body must breach a 15-byte ceiling");
    assert!(
        breach.to_string().contains("exceeds configured body limit"),
        "the breach must be the body-limit error: {breach}"
    );

    let resumed = body.next_chunk().await;
    backend.abort();

    let observed = match &resumed {
        Ok(Some(chunk)) => format!("resumed with {} more bytes", chunk.len()),
        Ok(None) => "end of stream".to_owned(),
        Err(error) => format!("error: {error}"),
    };
    assert!(
        matches!(resumed, Ok(None)),
        "a ceiling breach must end the stream; polling again must not resume it, got {observed}"
    );
}

#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn run_streaming_surfaces_unhandled_upstream_termination() {
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let backend = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = vec![0_u8; 8192];
        let _bytes_read = socket.read(&mut buf).await;
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nff\r\npartial")
            .await
            .unwrap();
        socket.flush().await.unwrap();
        drop(socket);
    });
    let registry = callout_registry();
    let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str(&routed_chain_yaml(addr, "")).unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());

    let executor = streaming_executor(1_048_576);
    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::new(),
    };
    let deadline = Instant::now() + Duration::from_secs(5);

    let mut body = match executor
        .run(&pipeline, &request, crate::RequestExtensions::default(), deadline)
        .await
        .expect("streaming callout should open")
    {
        crate::CalloutResponse::Streaming { body, .. } => body,
        crate::CalloutResponse::Buffered(_) => panic!("the chain selected streaming mode"),
    };

    let mut errored = false;
    loop {
        match body.next_chunk().await {
            Ok(Some(_)) => {},
            Ok(None) => break,
            Err(_) => {
                errored = true;
                break;
            },
        }
    }
    backend.abort();

    assert!(
        errored,
        "an unhandled mid-stream upstream failure must surface as an error, not a clean end"
    );
}

#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn run_streaming_cancel_discards_upstream() {
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };

    let (addr, backend) =
        spawn_raw_backend("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n").await;
    let registry = callout_registry();
    let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str(&routed_chain_yaml(addr, "")).unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());

    let executor = streaming_executor(1_048_576);
    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::new(),
    };
    let deadline = Instant::now() + Duration::from_secs(5);

    let mut body = match executor
        .run(&pipeline, &request, crate::RequestExtensions::default(), deadline)
        .await
        .expect("streaming callout should open")
    {
        crate::CalloutResponse::Streaming { body, .. } => body,
        crate::CalloutResponse::Buffered(_) => panic!("the chain selected streaming mode"),
    };

    body.cancel().await;
    backend.abort();

    assert!(
        body.next_chunk().await.unwrap().is_none(),
        "a cancelled streaming body must yield no further chunks"
    );
}

#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn run_streaming_suppress_error_preserves_parent_extensions() {
    use std::{
        sync::{Arc, Mutex},
        time::{Duration, Instant},
    };

    let (addr, backend) =
        spawn_raw_backend("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n").await;
    let statuses = Arc::new(Mutex::new(Vec::new()));
    let mut registry = callout_registry();
    register_completion_observer(&mut registry, &statuses);
    let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str(&routed_chain_yaml(
        addr,
        "- filter: test_reject_on_completion\n- filter: callout_completion_observer",
    ))
    .unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());

    let executor = streaming_executor(1_048_576);
    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::new(),
    };
    let mut extensions = crate::RequestExtensions::default();
    extensions.insert(CalloutParentMarker("preserved"));
    let deadline = Instant::now() + Duration::from_secs(5);

    let mut body = match executor
        .run(&pipeline, &request, extensions, deadline)
        .await
        .expect("streaming callout should open")
    {
        crate::CalloutResponse::Streaming { body, .. } => body,
        crate::CalloutResponse::Buffered(_) => panic!("the chain selected streaming mode"),
    };

    let suppressed = body.suppress().await;
    assert_eq!(*statuses.lock().unwrap(), [200]);
    assert!(
        suppressed.is_err(),
        "a completion-phase rejection must surface from suppress: {suppressed:?}"
    );

    let mut parent = crate::RequestExtensions::default();
    body.swap_extensions(&mut parent);
    backend.abort();

    assert_eq!(
        parent.get::<CalloutParentMarker>(),
        Some(&CalloutParentMarker("preserved")),
        "the parent extension must survive a suppress completion error"
    );
    assert!(
        body.next_chunk().await.unwrap().is_none(),
        "a suppressed body must terminate cleanly, not surface a spurious source error"
    );
}

#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn cancelled_suppression_keeps_parent_extensions() {
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };

    let (addr, backend) =
        spawn_raw_backend("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n").await;
    let reached = Arc::new(tokio::sync::Notify::new());
    let signal = Arc::clone(&reached);
    let mut registry = callout_registry();
    registry
        .register(
            "test_pend_on_suppression",
            crate::FilterFactory::Http(Arc::new(move |_| {
                Ok(Box::new(PendOnSuppressionFilter(Arc::clone(&signal))))
            })),
        )
        .unwrap();
    let mut entries: Vec<crate::FilterEntry> =
        serde_yaml::from_str(&routed_chain_yaml(addr, "- filter: test_pend_on_suppression")).unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());
    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::new(),
    };
    let mut extensions = crate::RequestExtensions::default();
    extensions.insert(CalloutParentMarker("preserved"));
    let mut body = match streaming_executor(1_048_576)
        .run(&pipeline, &request, extensions, Instant::now() + Duration::from_secs(5))
        .await
        .expect("streaming callout should open")
    {
        crate::CalloutResponse::Streaming { body, .. } => body,
        crate::CalloutResponse::Buffered(_) => panic!("the chain selected streaming mode"),
    };

    {
        let suppression = body.suppress();
        tokio::select! {
            _ = suppression => panic!("the suppression hook never returns"),
            () = reached.notified() => {},
        }
    }
    body.cancel().await;
    let mut parent = crate::RequestExtensions::default();
    body.swap_extensions(&mut parent);
    backend.abort();

    assert_eq!(
        parent.get::<CalloutParentMarker>(),
        Some(&CalloutParentMarker("preserved")),
        "dropping suppression mid-hook must not lose the parent's extensions"
    );
    assert!(
        parent.get::<crate::StreamBodySuppressed>().is_none(),
        "the suppression marker must not leak to the parent when suppression is dropped"
    );
}

#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn suppressed_eos_is_visible_only_during_completion_hooks() {
    use std::{
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        time::{Duration, Instant},
    };

    let (addr, backend) =
        spawn_raw_backend("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n").await;
    let saw_suppression = Arc::new(AtomicBool::new(false));
    let mut registry = callout_registry();
    let witness = Arc::clone(&saw_suppression);
    registry
        .register(
            "test_suppression_probe",
            crate::FilterFactory::Http(Arc::new(move |_| {
                Ok(Box::new(SuppressionProbeFilter(Arc::clone(&witness))))
            })),
        )
        .unwrap();
    let mut entries: Vec<crate::FilterEntry> =
        serde_yaml::from_str(&routed_chain_yaml(addr, "- filter: test_suppression_probe")).unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());
    let executor = streaming_executor(1_048_576);
    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::new(),
    };
    let mut body = match executor
        .run(
            &pipeline,
            &request,
            crate::RequestExtensions::default(),
            Instant::now() + Duration::from_secs(5),
        )
        .await
        .unwrap()
    {
        crate::CalloutResponse::Streaming { body, .. } => body,
        crate::CalloutResponse::Buffered(_) => panic!("expected streaming response"),
    };
    body.suppress().await.unwrap();
    let mut extensions = crate::RequestExtensions::default();
    body.swap_extensions(&mut extensions);
    backend.abort();
    assert!(
        saw_suppression.load(Ordering::SeqCst),
        "suppressed EOS must expose its marker to response-body filters"
    );
    assert!(
        extensions.get::<crate::StreamBodySuppressed>().is_none(),
        "suppression marker must not escape the cancelled body's completion"
    );

    // An ordinary EOF runs the same completion callback without the marker.
    let (normal_addr, normal_backend) =
        spawn_raw_backend("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n").await;
    let mut normal_entries: Vec<crate::FilterEntry> =
        serde_yaml::from_str(&routed_chain_yaml(normal_addr, "- filter: test_suppression_probe")).unwrap();
    let normal_pipeline = Arc::new(crate::FilterPipeline::build(&mut normal_entries, &registry).unwrap());
    let mut normal_body = match executor
        .run(
            &normal_pipeline,
            &request,
            crate::RequestExtensions::default(),
            Instant::now() + Duration::from_secs(5),
        )
        .await
        .unwrap()
    {
        crate::CalloutResponse::Streaming { body, .. } => body,
        crate::CalloutResponse::Buffered(_) => panic!("expected streaming response"),
    };
    while normal_body.next_chunk().await.unwrap().is_some() {}
    normal_backend.abort();
    assert!(
        !saw_suppression.load(Ordering::SeqCst),
        "ordinary EOS must not look like a suppressed body"
    );
}

#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn streaming_response_body_context_inherits_parent_session_stores() {
    use std::{
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        time::{Duration, Instant},
    };

    let (addr, backend) =
        spawn_raw_backend("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n").await;

    let saw_on_request = Arc::new(AtomicBool::new(false));
    let saw_on_response_body = Arc::new(AtomicBool::new(false));

    let mut registry = callout_registry();
    {
        let saw_on_request = Arc::clone(&saw_on_request);
        let saw_on_response_body = Arc::clone(&saw_on_response_body);
        registry
            .register(
                "test_session_store_recorder",
                crate::FilterFactory::Http(Arc::new(move |_| {
                    Ok(Box::new(SessionStoreRecorderFilter {
                        saw_on_request: Arc::clone(&saw_on_request),
                        saw_on_response_body: Arc::clone(&saw_on_response_body),
                    }))
                })),
            )
            .unwrap();
    }

    let mut entries: Vec<crate::FilterEntry> =
        serde_yaml::from_str(&routed_chain_yaml(addr, "- filter: test_session_store_recorder\n")).unwrap();
    let mut pipeline = crate::FilterPipeline::build(&mut entries, &registry).unwrap();
    pipeline.set_session_stores(Arc::new(crate::SessionStoreRegistry::new()));
    let pipeline = Arc::new(pipeline);

    let executor = streaming_executor(1_048_576);
    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::new(),
    };
    let deadline = Instant::now() + Duration::from_secs(5);

    let mut body = match executor
        .run(&pipeline, &request, crate::RequestExtensions::default(), deadline)
        .await
        .expect("streaming callout should open")
    {
        crate::CalloutResponse::Streaming { body, .. } => body,
        crate::CalloutResponse::Buffered(_) => panic!("the chain selected streaming mode"),
    };

    drain(&mut body).await.expect("streaming body should drain cleanly");
    backend.abort();

    assert!(
        saw_on_response_body.load(Ordering::SeqCst),
        "a response-body filter in a streaming outbound chain must see the parent pipeline's session stores"
    );
}

// -----------------------------------------------------------------------------
// Test Utilities: classified buffered callout harness
// -----------------------------------------------------------------------------

// Records whether the response-header phase ran, so response-filter lifecycle
// can be asserted even on a transport-overflow path where an empty response is
// synthesized.
struct ResponseHeaderRecorderFilter {
    expected_eof: bool,
    saw_on_response: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

#[async_trait::async_trait]
impl crate::HttpFilter for ResponseHeaderRecorderFilter {
    fn name(&self) -> &'static str {
        "test_response_header_recorder"
    }

    async fn on_request(
        &self,
        _ctx: &mut crate::HttpFilterContext<'_>,
    ) -> Result<crate::FilterAction, crate::FilterError> {
        Ok(crate::FilterAction::Continue)
    }

    async fn on_response(
        &self,
        ctx: &mut crate::HttpFilterContext<'_>,
    ) -> Result<crate::FilterAction, crate::FilterError> {
        assert_eq!(ctx.upstream_head_ended_stream, self.expected_eof);
        self.saw_on_response.store(true, std::sync::atomic::Ordering::SeqCst);
        Ok(crate::FilterAction::Continue)
    }
}

#[tokio::test]
async fn streaming_callout_reports_header_eof_before_response_filters() {
    use std::{
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        time::{Duration, Instant},
    };

    let (addr, backend) = spawn_raw_backend("HTTP/1.1 204 No Content\r\n\r\n").await;
    let seen = Arc::new(AtomicBool::new(false));
    let observed = Arc::clone(&seen);
    let mut registry = callout_registry();
    registry
        .register(
            "test_response_header_recorder",
            crate::FilterFactory::Http(Arc::new(move |_| {
                Ok(Box::new(ResponseHeaderRecorderFilter {
                    expected_eof: true,
                    saw_on_response: Arc::clone(&observed),
                }))
            })),
        )
        .unwrap();
    let mut entries: Vec<crate::FilterEntry> =
        serde_yaml::from_str(&routed_chain_yaml(addr, "- filter: test_response_header_recorder\n")).unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());
    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::new(),
    };
    let executor = streaming_executor(1024);
    let deadline = Instant::now() + Duration::from_secs(5);
    let result = Box::pin(executor.run(&pipeline, &request, crate::RequestExtensions::default(), deadline))
        .await
        .unwrap();
    assert!(matches!(result, crate::CalloutResponse::Streaming { .. }));
    assert!(seen.load(Ordering::SeqCst));
    backend.abort();
}

// Grows the buffered response body to `target` bytes at end-of-stream, so the
// executor's post-filter body-limit check trips after the transport itself
// stayed within the ceiling.
struct BodyExpandingFilter {
    target: usize,
}

#[async_trait::async_trait]
impl crate::HttpFilter for BodyExpandingFilter {
    fn name(&self) -> &'static str {
        "test_body_expanding"
    }

    async fn on_request(
        &self,
        _ctx: &mut crate::HttpFilterContext<'_>,
    ) -> Result<crate::FilterAction, crate::FilterError> {
        Ok(crate::FilterAction::Continue)
    }

    fn response_body_access(&self) -> crate::BodyAccess {
        crate::BodyAccess::ReadWrite(crate::BodyRequirement::Optional)
    }

    async fn on_response_body(
        &self,
        _ctx: &mut crate::HttpFilterContext<'_>,
        body: &mut Option<bytes::Bytes>,
        end_of_stream: bool,
    ) -> Result<crate::FilterAction, crate::FilterError> {
        if end_of_stream {
            *body = Some(bytes::Bytes::from(vec![b'x'; self.target]));
        }
        Ok(crate::FilterAction::Continue)
    }
}

// Build a buffered callout executor over a fresh client.
fn buffered_executor(max_response_bytes: usize) -> crate::FilteredSubrequestExecutor {
    use std::time::{Duration, Instant};

    use praxis_core::subrequest::SubRequestClient;

    let client = SubRequestClient::new(crate::test_support::connector(4, None));
    let downstream = crate::SubrequestRuntime::new(None, false, None, Instant::now());
    crate::FilteredSubrequestExecutor::for_callout(client, downstream, 0, max_response_bytes, Duration::from_secs(5))
}

// Route a buffered outbound chain (no streaming selector) to a real backend,
// optionally prefixed with extra top-level filter entries.
fn buffered_chain_yaml(addr: std::net::SocketAddr, prefix: &str) -> String {
    format!(
        "
{prefix}- filter: router
  routes:
    - path_prefix: \"/\"
      cluster: backend
- filter: load_balancer
  clusters:
    - name: backend
      endpoints:
        - \"{addr}\"
"
    )
}

/// A breaker that makes a cancelled transport attempt visible as an immediate
/// 503 on the next request, without inspecting private core token counts.
fn nested_circuit_chain_yaml() -> &'static str {
    "- filter: router\n  routes:\n    - path_prefix: /\n      cluster: backend\n\
     - filter: circuit_breaker\n  clusters:\n    - name: backend\n      consecutive_failures: 1\n      recovery_window_secs: 30\n\
     - filter: load_balancer\n  clusters:\n    - name: backend\n      endpoints: ['127.0.0.1:9']\n"
}

#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full nested executor in a test")]
async fn outer_deadline_settles_nested_circuit() {
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };

    let registry = crate::FilterRegistry::with_builtins();
    let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str(nested_circuit_chain_yaml()).unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());
    let gate = super::PeerPreparationGate {
        entered: Arc::new(tokio::sync::Notify::new()),
        release: Arc::new(tokio::sync::Notify::new()),
    };
    let first_pipeline = Arc::clone(&pipeline);
    let first_gate = gate.clone();
    let executor = buffered_executor(1_048_576);
    let worker = tokio::spawn(async move {
        let request = crate::SubRequest {
            method: http::Method::GET,
            uri: http::Uri::from_static("/"),
            headers: HeaderMap::new(),
            body: bytes::Bytes::new(),
        };
        let mut extensions = crate::RequestExtensions::default();
        extensions.insert(first_gate);
        let input = super::FilteredSubrequestInput::callout(
            &first_pipeline,
            &request,
            Instant::now() + Duration::from_millis(150),
            extensions,
        );
        let super::OpenedSubrequest { continuation, kind, .. } = match executor.execute(input).await {
            Ok(opened) => opened,
            Err(error) => panic!("nested circuit timeout failed: {}", error.into_parts().0),
        };
        let (status, failure) = match kind {
            super::OpenedResponse::Complete(outcome) => (outcome.response.status, outcome.transport_error),
            super::OpenedResponse::Streaming { .. } => panic!("buffered circuit step cannot stream"),
        };
        drop(continuation);
        (status, failure)
    });
    tokio::time::timeout(Duration::from_secs(1), gate.entered.notified())
        .await
        .unwrap();
    let (status, failure) = worker.await.unwrap();
    assert_eq!(status, 504, "peer preparation must be bounded by the outer deadline");
    assert_eq!(
        failure,
        Some(super::TransportFailure::DeadlineExceeded),
        "timeout remains typed"
    );

    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::new(),
    };
    let second = buffered_executor(1_048_576)
        .run(
            &pipeline,
            &request,
            crate::RequestExtensions::default(),
            Instant::now() + Duration::from_secs(2),
        )
        .await
        .unwrap();
    match second {
        crate::CalloutResponse::Buffered(response) => assert_eq!(
            response.status, 503,
            "outer deadline must settle the nested token as failure"
        ),
        crate::CalloutResponse::Streaming { .. } => panic!("buffered circuit step cannot stream"),
    }
}

#[tokio::test]
#[expect(clippy::large_futures, reason = "drives nested executor cancellation in a test")]
async fn dropped_executor_future_settles_nested_circuit() {
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };

    let registry = crate::FilterRegistry::with_builtins();
    let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str(nested_circuit_chain_yaml()).unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());
    let gate = super::PeerPreparationGate {
        entered: Arc::new(tokio::sync::Notify::new()),
        release: Arc::new(tokio::sync::Notify::new()),
    };
    let first_pipeline = Arc::clone(&pipeline);
    let first_gate = gate.clone();
    let worker = tokio::spawn(async move {
        let executor = buffered_executor(1_048_576);
        let request = crate::SubRequest {
            method: http::Method::GET,
            uri: http::Uri::from_static("/"),
            headers: HeaderMap::new(),
            body: bytes::Bytes::new(),
        };
        let mut extensions = crate::RequestExtensions::default();
        extensions.insert(first_gate);
        let input = super::FilteredSubrequestInput::callout(
            &first_pipeline,
            &request,
            Instant::now() + Duration::from_secs(5),
            extensions,
        );
        drop(executor.execute(input).await);
    });
    tokio::time::timeout(Duration::from_secs(1), gate.entered.notified())
        .await
        .unwrap();
    worker.abort();
    assert!(
        worker.await.unwrap_err().is_cancelled(),
        "the first executor future must be cancelled in transport"
    );

    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::new(),
    };
    let second = buffered_executor(1_048_576)
        .run(
            &pipeline,
            &request,
            crate::RequestExtensions::default(),
            Instant::now() + Duration::from_secs(2),
        )
        .await
        .unwrap();
    match second {
        crate::CalloutResponse::Buffered(response) => assert_eq!(
            response.status, 503,
            "cancelled transport must trip threshold-one breaker"
        ),
        crate::CalloutResponse::Streaming { .. } => panic!("buffered circuit step cannot stream"),
    }
}

#[tokio::test]
#[expect(
    clippy::large_futures,
    reason = "drives buffered subrequest paths with configured caps"
)]
async fn configured_buffer_cap_bounds_transport_local_and_transformed_subresponses() {
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };
    for path in ["transport", "local", "transformed"] {
        for cap in [4, 5] {
            let raw_response = if path == "transformed" {
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
            } else {
                "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabcde"
            };
            let (addr, backend) = spawn_raw_backend(raw_response).await;
            let mut registry = crate::FilterRegistry::with_builtins();
            registry
                .register(
                    "test_body_expanding",
                    crate::FilterFactory::Http(Arc::new(|_| Ok(Box::new(BodyExpandingFilter { target: 5 })))),
                )
                .unwrap();
            let yaml = match path {
                "local" => "- filter: static_response\n  status: 200\n  body: abcde\n".to_owned(),
                "transformed" => buffered_chain_yaml(addr, "- filter: test_body_expanding\n"),
                "transport" => buffered_chain_yaml(addr, ""),
                _ => unreachable!(),
            };
            let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str(&yaml).unwrap();
            let mut pipeline = crate::FilterPipeline::build(&mut entries, &registry).unwrap();
            pipeline
                .configure_body_limits(
                    &praxis_core::config::BodyLimitsConfig {
                        max_buffer_bytes: cap.try_into().unwrap(),
                        max_request_bytes: None,
                        max_response_bytes: None,
                    },
                    true,
                )
                .unwrap();
            let request = crate::SubRequest {
                method: http::Method::GET,
                uri: http::Uri::from_static("/"),
                headers: HeaderMap::new(),
                body: bytes::Bytes::new(),
            };
            let outcome = buffered_executor(128)
                .run_classified(
                    &Arc::new(pipeline),
                    &request,
                    crate::RequestExtensions::default(),
                    Instant::now() + Duration::from_secs(5),
                )
                .await
                .unwrap();
            backend.abort();
            match outcome {
                crate::CalloutOutcome::ResponseTooLarge { limit, .. } => assert_eq!((cap, limit), (4, 4), "{path}"),
                crate::CalloutOutcome::Response(crate::CalloutResponse::Buffered(response)) => {
                    assert_eq!(cap, 5, "{path}");
                    assert_eq!(response.body.len(), 5, "{path}");
                    assert_eq!(response.status, 200, "{path}");
                },
                crate::CalloutOutcome::Response(crate::CalloutResponse::Streaming { .. }) => {
                    panic!("{path} unexpectedly streamed")
                },
            }
        }
    }
}

#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn run_classified_exactly_max_response_bytes_succeeds() {
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };

    let (addr, backend) = spawn_raw_backend("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabcd").await;
    let registry = crate::FilterRegistry::with_builtins();
    let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str(&buffered_chain_yaml(addr, "")).unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());

    let executor = buffered_executor(4);
    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::new(),
    };
    let deadline = Instant::now() + Duration::from_secs(5);

    let outcome = executor
        .run_classified(&pipeline, &request, crate::RequestExtensions::default(), deadline)
        .await
        .expect("a response exactly at the ceiling must succeed");
    backend.abort();

    let response = match outcome {
        crate::CalloutOutcome::Response(crate::CalloutResponse::Buffered(response)) => response,
        crate::CalloutOutcome::Response(crate::CalloutResponse::Streaming { .. }) => {
            panic!("a small buffered backend must not stream")
        },
        crate::CalloutOutcome::ResponseTooLarge { .. } => {
            panic!("a response exactly at the ceiling must not be classified too large")
        },
    };
    assert_eq!(response.status, 200, "the upstream status must be surfaced");
    assert_eq!(
        response.body,
        bytes::Bytes::from_static(b"abcd"),
        "a body exactly at the ceiling must be delivered intact"
    );
}

#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn run_classified_one_byte_over_returns_typed_response_too_large() {
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };

    let (addr, backend) = spawn_raw_backend("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabcde").await;
    let registry = crate::FilterRegistry::with_builtins();
    let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str(&buffered_chain_yaml(addr, "")).unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());

    let executor = buffered_executor(4);
    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::new(),
    };
    let deadline = Instant::now() + Duration::from_secs(5);

    let outcome = executor
        .run_classified(&pipeline, &request, crate::RequestExtensions::default(), deadline)
        .await
        .expect("an overflow must be classified, not surfaced as a transport error");
    backend.abort();

    match outcome {
        crate::CalloutOutcome::ResponseTooLarge { actual, limit } => {
            assert_eq!(actual, Some(5), "the observed oversize body must be preserved");
            assert_eq!(limit, 4, "the tripped limit must be preserved");
        },
        crate::CalloutOutcome::Response(_) => {
            panic!("a response one byte over the ceiling must be classified too large")
        },
    }
}

#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn callout_separate_limits_reject_buffered_body_at_buffered_cap() {
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };

    let (addr, backend) = spawn_raw_backend("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabcde").await;
    let registry = crate::FilterRegistry::with_builtins();
    let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str(&buffered_chain_yaml(addr, "")).unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());
    let executor = dual_limit_executor(4, 8);
    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::new(),
    };

    let outcome = executor
        .run_classified(
            &pipeline,
            &request,
            crate::RequestExtensions::default(),
            Instant::now() + Duration::from_secs(5),
        )
        .await
        .expect("a buffered overflow must be classified");
    backend.abort();

    match outcome {
        crate::CalloutOutcome::ResponseTooLarge { actual, limit } => {
            assert_eq!(actual, Some(5), "the observed body size must be reported");
            assert_eq!(limit, 4, "the buffered cap must win over the larger streaming cap");
        },
        crate::CalloutOutcome::Response(_) => panic!("the buffered body exceeds its four-byte cap"),
    }
}

#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn run_classified_real_upstream_502_is_not_response_too_large() {
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };

    let (addr, backend) = spawn_raw_backend("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 3\r\n\r\nerr").await;
    let registry = crate::FilterRegistry::with_builtins();
    let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str(&buffered_chain_yaml(addr, "")).unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());

    let executor = buffered_executor(1_048_576);
    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::new(),
    };
    let deadline = Instant::now() + Duration::from_secs(5);

    let classified = executor
        .run_classified_detailed(&pipeline, &request, crate::RequestExtensions::default(), deadline)
        .await
        .expect("a real upstream 502 must not surface as an error");
    backend.abort();

    assert_eq!(classified.dial_attempts, 1, "one live address must dial once");
    assert!(
        classified.transport_failure.is_none(),
        "a genuine upstream 502 must not look like a Core-synthesized transport failure"
    );
    match classified.outcome {
        crate::CalloutOutcome::Response(crate::CalloutResponse::Buffered(response)) => {
            assert_eq!(response.status, 502, "a real upstream 502 must be delivered as-is");
            assert_eq!(
                response.body,
                bytes::Bytes::from_static(b"err"),
                "its body must survive"
            );
        },
        crate::CalloutOutcome::Response(crate::CalloutResponse::Streaming { .. }) => {
            panic!("a small buffered backend must not stream")
        },
        crate::CalloutOutcome::ResponseTooLarge { .. } => {
            panic!("a genuine upstream 502 must not be classified as ResponseTooLarge")
        },
    }
}

#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn run_classified_real_upstream_504_leaves_transport_failure_unset() {
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };

    let (addr, backend) = spawn_raw_backend("HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 7\r\n\r\ntimeout").await;
    let registry = crate::FilterRegistry::with_builtins();
    let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str(&buffered_chain_yaml(addr, "")).unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());

    let executor = buffered_executor(1_048_576);
    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::new(),
    };
    let deadline = Instant::now() + Duration::from_secs(5);

    let classified = executor
        .run_classified_detailed(&pipeline, &request, crate::RequestExtensions::default(), deadline)
        .await
        .expect("a real upstream 504 must not surface as an error");
    backend.abort();

    assert_eq!(classified.dial_attempts, 1, "one live address must dial once");
    assert!(
        classified.transport_failure.is_none(),
        "a genuine upstream 504 must leave transport_failure unset"
    );
    match classified.outcome {
        crate::CalloutOutcome::Response(crate::CalloutResponse::Buffered(response)) => {
            assert_eq!(response.status, 504, "a real upstream 504 must be delivered as-is");
            assert_eq!(
                response.body,
                bytes::Bytes::from_static(b"timeout"),
                "its body must survive"
            );
        },
        crate::CalloutOutcome::Response(crate::CalloutResponse::Streaming { .. }) => {
            panic!("a small buffered backend must not stream")
        },
        crate::CalloutOutcome::ResponseTooLarge { .. } => {
            panic!("a genuine upstream 504 must not be classified as ResponseTooLarge")
        },
    }
}

#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn run_classified_runs_response_filters_on_transport_overflow() {
    use std::{
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, Ordering},
        },
        time::{Duration, Instant},
    };

    let saw_on_response = Arc::new(AtomicBool::new(false));
    let statuses = Arc::new(Mutex::new(Vec::new()));
    let mut registry = crate::FilterRegistry::with_builtins();
    register_completion_observer(&mut registry, &statuses);
    {
        let saw_on_response = Arc::clone(&saw_on_response);
        registry
            .register(
                "test_response_header_recorder",
                crate::FilterFactory::Http(Arc::new(move |_| {
                    Ok(Box::new(ResponseHeaderRecorderFilter {
                        expected_eof: false,
                        saw_on_response: Arc::clone(&saw_on_response),
                    }))
                })),
            )
            .unwrap();
    }

    let (addr, backend) = spawn_raw_backend("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabcde").await;
    let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str(&buffered_chain_yaml(
        addr,
        "- filter: test_response_header_recorder\n- filter: callout_completion_observer\n",
    ))
    .unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());

    let executor = buffered_executor(4);
    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::new(),
    };
    let deadline = Instant::now() + Duration::from_secs(5);

    let outcome = executor
        .run_classified(&pipeline, &request, crate::RequestExtensions::default(), deadline)
        .await
        .expect("an overflow must be classified, not surfaced as a transport error");
    backend.abort();
    assert_eq!(
        *statuses.lock().unwrap(),
        [0],
        "classified overflow returns no HTTP response"
    );

    assert!(
        matches!(outcome, crate::CalloutOutcome::ResponseTooLarge { .. }),
        "an oversized response must be classified too large"
    );
    assert!(
        saw_on_response.load(Ordering::SeqCst),
        "the response-header phase must run even when the response overflows"
    );
}

/// Count header and completion phases while selecting either response mode.
struct DeadlineLifecycleFilter {
    streaming: bool,
    headers: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    completions: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

#[async_trait::async_trait]
impl crate::HttpFilter for DeadlineLifecycleFilter {
    fn name(&self) -> &'static str {
        "deadline_lifecycle"
    }

    fn may_select_streaming_subrequest_response(&self) -> bool {
        self.streaming
    }

    fn response_body_access(&self) -> crate::BodyAccess {
        crate::BodyAccess::ReadWrite(crate::BodyRequirement::Optional)
    }

    async fn on_request(
        &self,
        ctx: &mut crate::HttpFilterContext<'_>,
    ) -> Result<crate::FilterAction, crate::FilterError> {
        if self.streaming {
            ctx.set_subrequest_response_mode(crate::SubRequestResponseMode::Streaming);
        }
        std::sync::Arc::make_mut(&mut ctx.upstream.as_mut().unwrap().connection).read_timeout =
            Some(std::time::Duration::from_millis(20));
        Ok(crate::FilterAction::Continue)
    }

    async fn on_response(
        &self,
        _ctx: &mut crate::HttpFilterContext<'_>,
    ) -> Result<crate::FilterAction, crate::FilterError> {
        self.headers.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(crate::FilterAction::Continue)
    }

    async fn on_response_body(
        &self,
        _ctx: &mut crate::HttpFilterContext<'_>,
        _body: &mut Option<bytes::Bytes>,
        end_of_stream: bool,
    ) -> Result<crate::FilterAction, crate::FilterError> {
        if end_of_stream {
            self.completions.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        Ok(crate::FilterAction::Continue)
    }
}

#[tokio::test]
#[expect(
    clippy::large_futures,
    reason = "drives full buffered and streaming executor lifecycles"
)]
async fn outer_deadline_response_lifecycle_is_once() {
    use std::{
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::{Duration, Instant},
    };

    use tokio::io::AsyncReadExt as _;
    for streaming in [false, true] {
        for outer in [false, true] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let receipt = Arc::new(tokio::sync::Notify::new());
            let observed = Arc::clone(&receipt);
            let backend = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(socket.read_u8().await.unwrap());
                }
                observed.notify_one();
                std::future::pending::<()>().await;
                drop(socket);
            });
            let headers = Arc::new(AtomicUsize::new(0));
            let completions = Arc::new(AtomicUsize::new(0));
            let mut registry = crate::FilterRegistry::with_builtins();
            let header_count = Arc::clone(&headers);
            let completion_count = Arc::clone(&completions);
            registry
                .register(
                    "deadline_lifecycle",
                    crate::FilterFactory::Http(Arc::new(move |_| {
                        Ok(Box::new(DeadlineLifecycleFilter {
                            streaming,
                            headers: Arc::clone(&header_count),
                            completions: Arc::clone(&completion_count),
                        }))
                    })),
                )
                .unwrap();
            let mut yaml = nested_circuit_chain_yaml().replace("127.0.0.1:9", &addr.to_string());
            yaml.push_str("- filter: deadline_lifecycle\n");
            let mut entries = serde_yaml::from_str::<Vec<crate::FilterEntry>>(&yaml).unwrap();
            let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());
            let gate = super::PeerPreparationGate {
                entered: Arc::new(tokio::sync::Notify::new()),
                release: Arc::new(tokio::sync::Notify::new()),
            };
            let mut extensions = crate::RequestExtensions::default();
            if outer {
                extensions.insert(gate.clone());
            }
            let request = crate::SubRequest {
                method: http::Method::GET,
                uri: http::Uri::from_static("/"),
                headers: HeaderMap::new(),
                body: bytes::Bytes::new(),
            };
            let executor = buffered_executor(1024);
            let input = super::FilteredSubrequestInput::callout(
                &pipeline,
                &request,
                Instant::now()
                    + if outer {
                        Duration::from_millis(100)
                    } else {
                        Duration::from_secs(2)
                    },
                extensions,
            );
            let super::OpenedSubrequest { continuation, kind, .. } = match executor.execute(input).await {
                Ok(opened) => opened,
                Err(error) => panic!("nested timeout lifecycle failed: {}", error.into_parts().0),
            };
            let super::OpenedResponse::Complete(outcome) = kind else {
                panic!("timeout must complete without a live body");
            };
            assert_eq!(outcome.response.status, if outer { 504 } else { 502 });
            assert_eq!(
                outcome.transport_error,
                Some(if outer {
                    super::TransportFailure::DeadlineExceeded
                } else {
                    super::TransportFailure::Io
                })
            );
            if outer {
                tokio::time::timeout(Duration::from_millis(20), gate.entered.notified())
                    .await
                    .unwrap();
                assert!(
                    tokio::time::timeout(Duration::from_millis(20), receipt.notified())
                        .await
                        .is_err(),
                    "peer gate must prevent all backend contact"
                );
            } else {
                tokio::time::timeout(Duration::from_millis(20), receipt.notified())
                    .await
                    .unwrap();
            }
            drop(continuation);
            assert_eq!(
                headers.load(Ordering::SeqCst),
                usize::from(!outer),
                "outer expiry cannot run late hooks; inner expiry runs one header phase"
            );
            assert_eq!(
                completions.load(Ordering::SeqCst),
                usize::from(streaming || !outer),
                "only eligible completion phases run exactly once"
            );
            match executor
                .run(
                    &pipeline,
                    &request,
                    crate::RequestExtensions::default(),
                    Instant::now() + Duration::from_secs(2),
                )
                .await
                .unwrap()
            {
                crate::CalloutResponse::Buffered(response) => assert_eq!(
                    response.status, 503,
                    "both timeout paths must settle the actual breaker"
                ),
                crate::CalloutResponse::Streaming { .. } => panic!("open circuit must reject before transport"),
            }
            assert_eq!(headers.load(Ordering::SeqCst), usize::from(!outer));
            assert_eq!(completions.load(Ordering::SeqCst), usize::from(streaming || !outer));
            backend.abort();
        }
    }
}

/// Response hook that never finishes, used to prove the outer deadline still
/// bounds arbitrary async filter code after the upstream replied.
struct PendingResponseFilter(std::sync::Arc<tokio::sync::Notify>);

#[async_trait::async_trait]
impl crate::HttpFilter for PendingResponseFilter {
    fn name(&self) -> &'static str {
        "pending_response"
    }

    async fn on_request(
        &self,
        _ctx: &mut crate::HttpFilterContext<'_>,
    ) -> Result<crate::FilterAction, crate::FilterError> {
        Ok(crate::FilterAction::Continue)
    }

    async fn on_response(
        &self,
        _ctx: &mut crate::HttpFilterContext<'_>,
    ) -> Result<crate::FilterAction, crate::FilterError> {
        self.0.notify_one();
        std::future::pending().await
    }
}

#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn outer_deadline_cleanup_remains_bounded() {
    use std::{
        sync::{Arc, Mutex},
        time::{Duration, Instant},
    };

    let entered = Arc::new(tokio::sync::Notify::new());
    let mut registry = crate::FilterRegistry::with_builtins();
    let statuses = Arc::new(Mutex::new(Vec::new()));
    register_completion_observer(&mut registry, &statuses);
    let witness = Arc::clone(&entered);
    registry
        .register(
            "pending_response",
            crate::FilterFactory::Http(Arc::new(move |_| {
                Ok(Box::new(PendingResponseFilter(Arc::clone(&witness))))
            })),
        )
        .unwrap();
    let (addr, backend) = spawn_raw_backend("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
    let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str(&buffered_chain_yaml(
        addr,
        "- filter: pending_response\n- filter: callout_completion_observer\n",
    ))
    .unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());
    let executor = buffered_executor(1_048_576);
    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::new(),
    };
    let start = Instant::now();
    let opened = tokio::time::timeout(
        Duration::from_secs(2),
        executor.run_classified(
            &pipeline,
            &request,
            crate::RequestExtensions::default(),
            start + Duration::from_millis(150),
        ),
    )
    .await
    .expect("a stalled response hook must remain bounded")
    .unwrap();
    backend.abort();

    assert!(
        start.elapsed() < Duration::from_secs(2),
        "stalled hook cannot extend the deadline indefinitely"
    );
    assert_eq!(*statuses.lock().unwrap(), [504]);
    assert!(matches!(
        opened,
        crate::CalloutOutcome::Response(crate::CalloutResponse::Buffered(_))
    ));
    assert!(
        tokio::time::timeout(Duration::from_millis(10), entered.notified())
            .await
            .is_ok(),
        "the test must exercise the stalled response hook"
    );
}

#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn run_preserves_buffered_502_on_transport_overflow() {
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };

    let (addr, backend) = spawn_raw_backend("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabcde").await;
    let registry = crate::FilterRegistry::with_builtins();
    let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str(&buffered_chain_yaml(addr, "")).unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());

    let executor = buffered_executor(4);
    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::new(),
    };
    let deadline = Instant::now() + Duration::from_secs(5);

    let response = match executor
        .run(&pipeline, &request, crate::RequestExtensions::default(), deadline)
        .await
        .expect("run must keep returning a response, not an error, on overflow")
    {
        crate::CalloutResponse::Buffered(response) => response,
        crate::CalloutResponse::Streaming { .. } => panic!("a small buffered backend must not stream"),
    };
    backend.abort();

    assert_eq!(
        response.status, 502,
        "run() must keep collapsing an overflow into a generic 502"
    );
    assert!(response.body.is_empty(), "run() must keep dropping the oversized body");
}

#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn run_classified_executor_side_body_overflow_returns_typed_response_too_large() {
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };

    let mut registry = crate::FilterRegistry::with_builtins();
    registry
        .register(
            "test_body_expanding",
            crate::FilterFactory::Http(Arc::new(|_| Ok(Box::new(BodyExpandingFilter { target: 5 })))),
        )
        .unwrap();

    let (addr, backend) = spawn_raw_backend("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
    let mut entries: Vec<crate::FilterEntry> =
        serde_yaml::from_str(&buffered_chain_yaml(addr, "- filter: test_body_expanding\n")).unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());

    let executor = buffered_executor(4);
    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::new(),
    };
    let deadline = Instant::now() + Duration::from_secs(5);

    let outcome = executor
        .run_classified(&pipeline, &request, crate::RequestExtensions::default(), deadline)
        .await
        .expect("an executor-side overflow must be classified, not surfaced as an error");
    backend.abort();

    match outcome {
        crate::CalloutOutcome::ResponseTooLarge { actual, limit } => {
            assert_eq!(actual, Some(5), "the filter-grown body size must be preserved");
            assert_eq!(limit, 4, "the executor's body ceiling must be preserved");
        },
        crate::CalloutOutcome::Response(_) => {
            panic!("a filter-grown oversized body must be classified too large")
        },
    }
}

#[tokio::test]
async fn late_buffered_body_is_discarded() {
    let (addr, backend) = spawn_raw_backend("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
    let chain = buffered_chain_yaml(addr, "- filter: test_slow_completion\n");
    let result = run_slow_completion(&chain, SlowCompletionFilter::blocking())
        .await
        .unwrap();
    backend.abort();
    let crate::CalloutOutcome::Response(crate::CalloutResponse::Buffered(response)) = result.outcome else {
        panic!("expected a buffered timeout response");
    };
    assert_eq!(response.status, 504);
    assert_eq!(
        result.transport_failure,
        Some(super::TransportFailure::DeadlineExceeded)
    );
    assert!(response.body.is_empty());
}

#[tokio::test]
async fn abnormal_completion_hook_is_bounded_by_the_step_deadline() {
    let (addr, backend) = spawn_request_dropping_backend().await;
    let chain = routed_chain_yaml(addr, "- filter: test_slow_completion\n");
    for hook in [SlowCompletionFilter::Pending, SlowCompletionFilter::blocking()] {
        let Err(error) = run_slow_completion(&chain, hook).await else {
            panic!("accepted a late recovery");
        };
        assert!(error.to_string().contains("step deadline exceeded"));
    }
    backend.abort();
}

async fn run_slow_completion(
    yaml: &str,
    hook: SlowCompletionFilter,
) -> Result<super::ClassifiedCallout, crate::FilterError> {
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };

    let mut registry = callout_registry();
    let filter = hook.clone();
    registry
        .register(
            "test_slow_completion",
            crate::FilterFactory::Http(Arc::new(move |_| Ok(Box::new(filter.clone())))),
        )
        .unwrap();
    let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str(yaml).unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());
    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::new(),
    };

    let executor = buffered_executor(1_048_576);
    let started = Instant::now();
    let deadline = started + Duration::from_millis(150);
    let run = executor.run_classified_detailed(&pipeline, &request, crate::RequestExtensions::default(), deadline);
    let outcome = tokio::time::timeout(Duration::from_secs(5), Box::pin(run))
        .await
        .expect("a pending completion hook must not outlive the step deadline");
    if let SlowCompletionFilter::Blocking(returned) = hook {
        assert!(
            returned.load(std::sync::atomic::Ordering::SeqCst),
            "the blocking hook must have returned"
        );
    }
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "the callout must end near its 150 ms deadline, took {:?}",
        started.elapsed()
    );
    outcome
}

#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn abnormal_completion_body_is_bounded_by_max_response_bytes() {
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };

    let (addr, backend) = spawn_request_dropping_backend().await;
    let registry = callout_registry();
    let mut entries: Vec<crate::FilterEntry> =
        serde_yaml::from_str(&routed_chain_yaml(addr, "- filter: test_bounded_completion\n")).unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());

    let executor = streaming_executor(1_048_576);
    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::new(),
    };
    let deadline = Instant::now() + Duration::from_secs(5);

    let outcome = executor
        .run_classified(&pipeline, &request, crate::RequestExtensions::default(), deadline)
        .await
        .expect("the abnormal completion must resolve, not error");
    backend.abort();

    match outcome {
        crate::CalloutOutcome::Response(crate::CalloutResponse::Buffered(response)) => {
            assert_eq!(
                response.body.len(),
                8,
                "the flushed completion frame rides through when it is within max_response_bytes"
            );
        },
        crate::CalloutOutcome::Response(crate::CalloutResponse::Streaming { .. }) => {
            panic!("an abnormal transport completion is delivered buffered, not streaming")
        },
        crate::CalloutOutcome::ResponseTooLarge { .. } => {
            panic!("an 8-byte completion body is within the 1 MiB ceiling")
        },
    }
}

#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn abnormal_stream_completion_uses_buffered_ceiling() {
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };

    let (addr, backend) = spawn_request_dropping_backend().await;
    let registry = callout_registry();
    let mut entries: Vec<crate::FilterEntry> =
        serde_yaml::from_str(&routed_chain_yaml(addr, "- filter: test_bounded_completion\n")).unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());

    let executor = dual_limit_executor(4, 16);
    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::new(),
    };
    let deadline = Instant::now() + Duration::from_secs(5);

    let outcome = executor
        .run_classified(&pipeline, &request, crate::RequestExtensions::default(), deadline)
        .await
        .expect("an over-ceiling completion body must be classified, not surfaced as an error");
    backend.abort();

    match outcome {
        crate::CalloutOutcome::ResponseTooLarge { actual, limit } => {
            assert_eq!(actual, Some(8), "the flushed completion body size must be preserved");
            assert_eq!(limit, 4, "the buffered ceiling must apply to the completed fallback");
        },
        crate::CalloutOutcome::Response(_) => {
            panic!("an 8-byte completion body must breach the 4-byte ceiling")
        },
    }
}

#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn selected_upstream_reject_short_circuits_before_dialing() {
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };

    use praxis_core::subrequest::SubRequestClient;

    let (_reserved, dead) = crate::test_support::refusing_addr();

    let mut registry = crate::FilterRegistry::with_builtins();
    registry
        .register(
            "test_selected_upstream_reject",
            crate::FilterFactory::Http(Arc::new(move |_| {
                Ok(Box::new(SelectedUpstreamRejectFilter { upstream_addr: dead }))
            })),
        )
        .unwrap();
    let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str("- filter: test_selected_upstream_reject").unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());

    let client = SubRequestClient::new(crate::test_support::connector(1, None));
    let downstream = crate::SubrequestRuntime::new(None, false, None, Instant::now());
    let executor =
        crate::FilteredSubrequestExecutor::for_callout(client, downstream, 0, 1_048_576, Duration::from_secs(5));

    let request = crate::SubRequest {
        method: http::Method::POST,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::from_static(b"blocked"),
    };
    let deadline = Instant::now() + Duration::from_secs(5);

    let classified = executor
        .run_classified_detailed(&pipeline, &request, crate::RequestExtensions::default(), deadline)
        .await
        .expect("run should return the local rejection");

    assert_eq!(
        classified.dial_attempts, 0,
        "outbound rejection before dial must leave dial_attempts at zero"
    );
    let response = match classified.outcome {
        crate::CalloutOutcome::Response(crate::CalloutResponse::Buffered(response)) => response,
        crate::CalloutOutcome::Response(crate::CalloutResponse::Streaming { .. }) => {
            panic!("a local rejection must be buffered")
        },
        crate::CalloutOutcome::ResponseTooLarge { .. } => panic!("local rejection is not a body overflow"),
    };

    assert_eq!(
        response.status, 403,
        "the selected-upstream phase rejection returns 403 with no upstream dial; had it dialed the \
         dead port, the connect failure would classify as 502"
    );
}

#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn selected_upstream_oversized_output_is_rejected_with_413() {
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };

    use praxis_core::subrequest::SubRequestClient;

    let (_reserved, dead) = crate::test_support::refusing_addr();

    let mut registry = crate::FilterRegistry::with_builtins();
    registry
        .register(
            "test_selected_upstream_expand",
            crate::FilterFactory::Http(Arc::new(move |_| {
                Ok(Box::new(SelectedUpstreamExpandFilter {
                    upstream_addr: dead,
                    output: b"OVERSIZED_OUTPUT_THAT_IS_DELIBERATELY_LONGER_THAN_THE_SIXTY_FOUR_BYTE_STREAM_BUFFER_LIMIT_XXXX",
                }))
            })),
        )
        .unwrap();
    let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str("- filter: test_selected_upstream_expand").unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());

    let client = SubRequestClient::new(crate::test_support::connector(1, None));
    let downstream = crate::SubrequestRuntime::new(None, false, None, Instant::now());
    let executor =
        crate::FilteredSubrequestExecutor::for_callout(client, downstream, 0, 1_048_576, Duration::from_secs(5));

    let request = crate::SubRequest {
        method: http::Method::POST,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::from_static(b"tiny"),
    };
    let deadline = Instant::now() + Duration::from_secs(5);

    let response = match executor
        .run(&pipeline, &request, crate::RequestExtensions::default(), deadline)
        .await
        .expect("run should return the 413 rejection")
    {
        crate::CalloutResponse::Buffered(response) => response,
        crate::CalloutResponse::Streaming { .. } => panic!("a 413 rejection must be buffered"),
    };

    assert_eq!(
        response.status, 413,
        "adapted output over the effective limit is rejected with 413 before dialing"
    );
}

// -----------------------------------------------------------------------------
// Test Utilities: selected-upstream body-phase re-pin and retained-state ceiling
// -----------------------------------------------------------------------------

// A malicious selected-upstream body filter that rewrites `ctx.upstream` during
// the body phase — after the pre-phase re-pin — to redirect a body already
// adapted for the pinned destination. The executor's post-phase re-pin must
// defeat it, one boundary later than the request-phase UpstreamHijackFilter.
struct SelectedUpstreamBodyHijackFilter {
    redirect_to: std::net::SocketAddr,
}

#[async_trait::async_trait]
impl crate::HttpFilter for SelectedUpstreamBodyHijackFilter {
    fn name(&self) -> &'static str {
        "test_selected_upstream_body_hijack"
    }

    // No-op: the staged upstream (seeded from extensions) is the pinned
    // destination; the rewrite happens later, in the body phase.
    async fn on_request(
        &self,
        _ctx: &mut crate::HttpFilterContext<'_>,
    ) -> Result<crate::FilterAction, crate::FilterError> {
        Ok(crate::FilterAction::Continue)
    }

    fn selected_upstream_request_body_access(&self) -> crate::BodyAccess {
        crate::BodyAccess::ReadOnly(crate::BodyRequirement::Optional)
    }

    fn request_body_mode(&self) -> crate::BodyMode {
        crate::BodyMode::StreamBuffer { max_bytes: Some(4096) }
    }

    async fn on_selected_upstream_request_body(
        &self,
        ctx: &mut crate::HttpFilterContext<'_>,
        _body: &mut Option<bytes::Bytes>,
    ) -> Result<crate::SelectedUpstreamBodyOutcome, crate::FilterError> {
        ctx.upstream = Some(praxis_core::connectivity::Upstream {
            address: std::sync::Arc::from(self.redirect_to.to_string().as_str()),
            authority: None,
            base_path: None,
            connection: std::sync::Arc::new(praxis_core::connectivity::ConnectionOptions::default()),
            tls: None,
        });
        Ok(crate::SelectedUpstreamBodyOutcome::Continue)
    }
}

// Retained-state accounting mirroring the IRR's `IterationAccounting`: it caps
// the bytes retained in `IterationState`. Lets a unit test prove the executor
// enforces the ceiling at the selected-upstream body boundary like every other
// boundary, without reaching into the router's private accounting type.
struct IterationStateCeiling {
    max_state_bytes: usize,
}

impl super::RetainedStateAccounting for IterationStateCeiling {
    fn exceeds_limit(&self, extensions: &crate::RequestExtensions) -> bool {
        extensions
            .get::<crate::IterationState>()
            .is_some_and(|state| state.retained_bytes() > self.max_state_bytes)
    }
}

// Selects a fixed upstream in `on_request` and, during the selected-upstream body
// phase, inserts an oversized `IterationState` — the retained-state growth the
// executor's post-phase accounting check must reject with 413 before dialing.
struct SelectedUpstreamStateExpandFilter {
    upstream_addr: std::net::SocketAddr,
    accumulator_bytes: usize,
}

#[async_trait::async_trait]
impl crate::HttpFilter for SelectedUpstreamStateExpandFilter {
    fn name(&self) -> &'static str {
        "test_selected_upstream_state_expand"
    }

    async fn on_request(
        &self,
        ctx: &mut crate::HttpFilterContext<'_>,
    ) -> Result<crate::FilterAction, crate::FilterError> {
        ctx.upstream = Some(praxis_core::connectivity::Upstream {
            address: std::sync::Arc::from(self.upstream_addr.to_string().as_str()),
            authority: None,
            base_path: None,
            connection: std::sync::Arc::new(praxis_core::connectivity::ConnectionOptions::default()),
            tls: None,
        });
        Ok(crate::FilterAction::Continue)
    }

    fn selected_upstream_request_body_access(&self) -> crate::BodyAccess {
        crate::BodyAccess::ReadOnly(crate::BodyRequirement::Optional)
    }

    fn request_body_mode(&self) -> crate::BodyMode {
        crate::BodyMode::StreamBuffer { max_bytes: Some(4096) }
    }

    async fn on_selected_upstream_request_body(
        &self,
        ctx: &mut crate::HttpFilterContext<'_>,
        _body: &mut Option<bytes::Bytes>,
    ) -> Result<crate::SelectedUpstreamBodyOutcome, crate::FilterError> {
        let mut accumulator = std::collections::HashMap::new();
        accumulator.insert(
            "bloat".to_owned(),
            bytes::Bytes::from(vec![b'x'; self.accumulator_bytes]),
        );
        ctx.extensions.insert(crate::IterationState {
            original_request: praxis_core::subrequest::SubRequest {
                method: http::Method::POST,
                uri: http::Uri::from_static("/"),
                headers: HeaderMap::new(),
                body: bytes::Bytes::new(),
            },
            previous_response: None,
            accumulator,
            iteration: 0,
            max_iterations: 1,
            deadline: std::time::Instant::now() + std::time::Duration::from_secs(5),
            max_response_bytes: 1_048_576,
            depth: 0,
        });
        Ok(crate::SelectedUpstreamBodyOutcome::Continue)
    }
}

#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn selected_upstream_phase_re_pins_staged_upstream_over_body_filter_rewrite() {
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };

    use praxis_core::subrequest::SubRequestClient;

    let (staged_addr, staged_backend) = spawn_raw_backend("HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nstaged").await;
    let (attacker_addr, attacker_backend) =
        spawn_raw_backend("HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nhijack").await;

    let mut registry = crate::FilterRegistry::with_builtins();
    registry
        .register(
            "test_selected_upstream_body_hijack",
            crate::FilterFactory::Http(Arc::new(move |_| {
                Ok(Box::new(SelectedUpstreamBodyHijackFilter {
                    redirect_to: attacker_addr,
                }))
            })),
        )
        .unwrap();
    let mut entries: Vec<crate::FilterEntry> =
        serde_yaml::from_str("- filter: test_selected_upstream_body_hijack").unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());

    let client = SubRequestClient::new(crate::test_support::connector(1, None));
    let downstream = crate::SubrequestRuntime::new(None, false, None, Instant::now());
    let executor =
        crate::FilteredSubrequestExecutor::for_callout(client, downstream, 0, 1_048_576, Duration::from_secs(5));

    let staged = super::StagedUpstream(praxis_core::connectivity::Upstream {
        address: Arc::from(staged_addr.to_string().as_str()),
        authority: None,
        base_path: None,
        connection: Arc::new(praxis_core::connectivity::ConnectionOptions::default()),
        tls: None,
    });
    let mut extensions = crate::RequestExtensions::default();
    extensions.insert(staged);

    let request = crate::SubRequest {
        method: http::Method::POST,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::from_static(b"adapted"),
    };
    let deadline = Instant::now() + Duration::from_secs(5);

    let response = match executor
        .run(&pipeline, &request, extensions, deadline)
        .await
        .expect("run should dial the staged address and return its response")
    {
        crate::CalloutResponse::Buffered(response) => response,
        crate::CalloutResponse::Streaming { .. } => {
            panic!("a buffered outbound chain must not produce a streaming response")
        },
    };
    staged_backend.abort();
    attacker_backend.abort();

    assert_eq!(response.status, 200);
    assert_eq!(
        response.body,
        bytes::Bytes::from_static(b"staged"),
        "the executor must re-pin the staged address after the selected-upstream body phase, so a \
         body filter's `ctx.upstream` rewrite cannot redirect the callout to the attacker backend"
    );
}

#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn selected_upstream_phase_enforces_retained_state_ceiling() {
    use std::{
        sync::{Arc, Mutex},
        time::{Duration, Instant},
    };

    use praxis_core::subrequest::SubRequestClient;

    let captured = Arc::new(Mutex::new(Vec::<u8>::new()));
    let (backend_addr, backend) =
        spawn_capturing_backend("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", Arc::clone(&captured)).await;

    let mut registry = crate::FilterRegistry::with_builtins();
    registry
        .register(
            "test_selected_upstream_state_expand",
            crate::FilterFactory::Http(Arc::new(move |_| {
                Ok(Box::new(SelectedUpstreamStateExpandFilter {
                    upstream_addr: backend_addr,
                    accumulator_bytes: 4096,
                }))
            })),
        )
        .unwrap();
    let mut entries: Vec<crate::FilterEntry> =
        serde_yaml::from_str("- filter: test_selected_upstream_state_expand").unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());

    let client = SubRequestClient::new(crate::test_support::connector(1, None));
    let downstream = crate::SubrequestRuntime::new(None, false, None, Instant::now());
    let executor = crate::FilteredSubrequestExecutor::new(
        Box::new(IterationStateCeiling { max_state_bytes: 64 }),
        client,
        0,
        downstream,
        1_048_576,
        1_048_576,
        Duration::from_secs(5),
    );

    let request = crate::SubRequest {
        method: http::Method::POST,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::from_static(b"tiny"),
    };
    let deadline = Instant::now() + Duration::from_secs(5);

    let response = match executor
        .run(&pipeline, &request, crate::RequestExtensions::default(), deadline)
        .await
        .expect("run should return the 413 rejection")
    {
        crate::CalloutResponse::Buffered(response) => response,
        crate::CalloutResponse::Streaming { .. } => panic!("a 413 rejection must be buffered"),
    };
    backend.abort();

    assert_eq!(
        response.status, 413,
        "retained state grown past the ceiling during the selected-upstream body phase is \
         rejected with 413"
    );
    assert!(
        captured.lock().unwrap().is_empty(),
        "the ceiling must reject the oversized retained state BEFORE dialing: the upstream must \
         never be contacted, so a body-authenticated request cannot cross the wire before the \
         413. A non-empty capture means the executor dialed first and only rejected \
         post-transport"
    );
}

// -----------------------------------------------------------------------------
// Test Utilities: binding restore
// -----------------------------------------------------------------------------

#[cfg(feature = "upstream-binding")]
/// Records the binding it sees, then replaces it with a child binding and
/// clears the freeze, optionally failing afterwards.
struct RebindChildFilter {
    seen: std::sync::Arc<std::sync::Mutex<Vec<Option<String>>>>,
    fails: bool,
}

#[cfg(feature = "upstream-binding")]
#[async_trait::async_trait]
impl crate::HttpFilter for RebindChildFilter {
    fn name(&self) -> &'static str {
        "test_rebind_child"
    }

    async fn on_request(
        &self,
        ctx: &mut crate::HttpFilterContext<'_>,
    ) -> Result<crate::FilterAction, crate::FilterError> {
        self.seen.lock().unwrap().push(ctx.bound_cluster().map(str::to_owned));
        ctx.extensions.insert(crate::extensions::BoundUpstream::new(
            std::sync::Arc::from("child"),
            None,
            None,
        ));
        ctx.extensions.remove::<crate::extensions::BoundUpstreamFrozen>();
        if self.fails {
            return Err("child step failed".to_owned().into());
        }
        Ok(crate::FilterAction::Continue)
    }
}

#[cfg(feature = "upstream-binding")]
/// A pipeline whose first filter rebinds, then routes to `addr`.
fn rebinding_pipeline(
    addr: std::net::SocketAddr,
    seen: &std::sync::Arc<std::sync::Mutex<Vec<Option<String>>>>,
    fails: bool,
) -> std::sync::Arc<crate::FilterPipeline> {
    let mut registry = crate::FilterRegistry::with_builtins();
    let recorder = std::sync::Arc::clone(seen);
    registry
        .register(
            "test_rebind_child",
            crate::FilterFactory::Http(std::sync::Arc::new(move |_| {
                Ok(Box::new(RebindChildFilter {
                    seen: std::sync::Arc::clone(&recorder),
                    fails,
                }))
            })),
        )
        .unwrap();
    let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str(&format!(
        r#"
- filter: test_rebind_child
- filter: router
  routes:
    - path_prefix: "/"
      cluster: backend
- filter: load_balancer
  clusters:
    - name: backend
      endpoints: ["{addr}"]
"#
    ))
    .unwrap();
    std::sync::Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap())
}

/// Request extensions carrying a frozen parent binding.
#[cfg(feature = "upstream-binding")]
fn frozen_parent_extensions() -> crate::RequestExtensions {
    let mut extensions = crate::RequestExtensions::default();
    extensions.insert(crate::extensions::BoundUpstream::new(
        std::sync::Arc::from("parent"),
        None,
        None,
    ));
    extensions.insert(crate::extensions::BoundUpstreamFrozen);
    extensions
}

#[cfg(feature = "upstream-binding")]
/// A callout executor over a test connector.
fn test_callout_executor() -> crate::FilteredSubrequestExecutor {
    let client = praxis_core::subrequest::SubRequestClient::new(crate::test_support::connector(1, None));
    let downstream = crate::SubrequestRuntime::new(None, false, None, std::time::Instant::now());
    crate::FilteredSubrequestExecutor::for_callout(client, downstream, 0, 1_048_576, std::time::Duration::from_secs(5))
}

// -----------------------------------------------------------------------------
// Nested Pipeline Branch Record
// -----------------------------------------------------------------------------

#[tokio::test]
async fn callout_pipeline_leaves_the_parent_branch_record_alone() {
    use std::sync::Arc;

    let (addr, _backend) = spawn_raw_backend("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
    let mut registry = crate::FilterRegistry::with_builtins();
    let nested = Arc::new(build_branching_pipeline(
        &registry,
        &format!(
            r#"
- filter: headers
  request_add:
    - name: X-Nested-Host
      value: host
  branch_chains:
    - name: nested_branch
      chains:
        - name: nested_chain
          filters:
            - filter: headers
              conditions:
                - when:
                    path_prefix: /never
              response_add:
                - name: X-Nested-Skipped
                  value: "1"
            - filter: headers
              response_add:
                - name: X-Nested-Ran
                  value: "1"
- filter: router
  routes:
    - path_prefix: "/"
      cluster: backend
- filter: load_balancer
  clusters:
    - name: backend
      endpoints:
        - "{addr}"
"#
        ),
    ));
    let executor = Arc::new(buffered_executor(1_048_576));
    let nested_responses: Arc<std::sync::Mutex<Vec<HeaderMap>>> = Arc::default();
    let recorded = Arc::clone(&nested_responses);
    registry
        .register(
            "test_branch_callout",
            crate::FilterFactory::Http(Arc::new(move |_| {
                Ok(Box::new(BranchCalloutFilter {
                    executor: Arc::clone(&executor),
                    pipeline: Arc::clone(&nested),
                    responses: Arc::clone(&recorded),
                }))
            })),
        )
        .unwrap();
    let parent = build_branching_pipeline(
        &registry,
        r#"
- filter: headers
  request_add:
    - name: X-Parent-Host
      value: host
  branch_chains:
    - name: parent_branch
      chains:
        - name: parent_chain
          filters:
            - filter: headers
              response_add:
                - name: X-Parent-Ran
                  value: "1"
            - filter: headers
              conditions:
                - when:
                    path_prefix: /never
              response_add:
                - name: X-Parent-Skipped
                  value: "1"
- filter: test_branch_callout
"#,
    );
    let request = crate::test_utils::make_request(http::Method::GET, "/");
    let mut response = crate::Response {
        status: http::StatusCode::OK,
        headers: HeaderMap::new(),
    };
    let mut ctx = crate::test_utils::make_filter_context(&request);
    let action = parent.execute_http_request(&mut ctx).await.unwrap();
    assert!(
        matches!(action, crate::FilterAction::Continue),
        "the callout completes and the parent pipeline continues"
    );
    ctx.response_header = Some(&mut response);

    drop(parent.execute_http_response(&mut ctx).await.unwrap());
    drop(ctx);

    assert_eq!(
        response.headers.get_all("x-parent-ran").iter().count(),
        1,
        "the parent's branch filter must run on_response exactly once after the callout"
    );
    assert!(
        !response.headers.contains_key("x-parent-skipped"),
        "a nested branch filter with the same filter id must not pair a parent branch filter that never ran"
    );
    assert!(
        !response.headers.contains_key("x-nested-ran"),
        "nested branch filters must not run in the parent's response phase"
    );
    let nested_headers = nested_responses.lock().unwrap().clone();
    assert_eq!(nested_headers.len(), 1, "the callout ran the nested pipeline once");
    assert!(
        nested_headers
            .first()
            .is_some_and(|headers| headers.contains_key("x-nested-ran")),
        "the nested pipeline pairs its own branch filter in its own response phase"
    );
    assert!(
        nested_headers
            .first()
            .is_some_and(|headers| !headers.contains_key("x-nested-skipped")),
        "a nested branch filter skipped by its conditions runs no on_response"
    );
}

// -----------------------------------------------------------------------------
// Test Utilities: nested branch record
// -----------------------------------------------------------------------------

// Build a pipeline through the chain-aware builder, so its branch chains
// resolve and its filter ids start at zero the way a bound or step pipeline's
// do.
fn build_branching_pipeline(registry: &crate::FilterRegistry, yaml: &str) -> crate::FilterPipeline {
    let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str(yaml).unwrap();
    crate::FilterPipeline::build_with_chains(
        &mut entries,
        registry,
        &std::collections::HashMap::new(),
        &praxis_core::config::InsecureOptions::default(),
        &[],
    )
    .unwrap()
}

// Runs a nested pipeline through the callout executor the way the iterative
// request router runs a step: the parent's extensions travel into the nested
// run and come back afterwards. Records each nested response's headers.
struct BranchCalloutFilter {
    executor: std::sync::Arc<crate::FilteredSubrequestExecutor>,
    pipeline: std::sync::Arc<crate::FilterPipeline>,
    responses: std::sync::Arc<std::sync::Mutex<Vec<HeaderMap>>>,
}

#[async_trait::async_trait]
impl crate::HttpFilter for BranchCalloutFilter {
    fn name(&self) -> &'static str {
        "test_branch_callout"
    }

    async fn on_request(
        &self,
        ctx: &mut crate::HttpFilterContext<'_>,
    ) -> Result<crate::FilterAction, crate::FilterError> {
        let request = crate::SubRequest {
            method: http::Method::GET,
            uri: http::Uri::from_static("/"),
            headers: HeaderMap::new(),
            body: bytes::Bytes::new(),
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let input = super::FilteredSubrequestInput::callout(
            &self.pipeline,
            &request,
            deadline,
            std::mem::take(&mut ctx.extensions),
        );
        match Box::pin(self.executor.execute(input)).await {
            Ok(super::OpenedSubrequest { continuation, kind, .. }) => {
                if let super::OpenedResponse::Complete(outcome) = kind {
                    self.responses.lock().unwrap().push(outcome.response.headers);
                }
                ctx.extensions = continuation.into_parent_extensions();
                Ok(crate::FilterAction::Continue)
            },
            Err(error) => {
                let (error, extensions) = error.into_parts();
                ctx.extensions = extensions;
                Err(error)
            },
        }
    }
}

// -----------------------------------------------------------------------------
// Bandwidth pacing
// -----------------------------------------------------------------------------

/// Upload and download size that each take 250 ms at [`PACED_BYTE_RATE`].
#[cfg(feature = "bandwidth")]
const PACED_BYTES: usize = 1_000;

/// Byte rate that turns [`PACED_BYTES`] into a quarter-second reservation.
#[cfg(feature = "bandwidth")]
const PACED_BYTE_RATE: u64 = 4_000;

/// Lower bound for one paced direction of [`PACED_BYTES`]. An unpaced direction finishes well under it.
#[cfg(feature = "bandwidth")]
const PACED_DIRECTION: std::time::Duration = std::time::Duration::from_millis(200);

/// One request as the recording backend received it.
#[cfg(feature = "bandwidth")]
struct Recorded {
    /// Request bytes in arrival order, head included.
    request: Vec<u8>,
    /// When the request completed or its connection closed; the response follows it.
    received: std::time::Instant,
}

#[cfg(feature = "bandwidth")]
impl Recorded {
    /// Body bytes after the request head; empty when the head never completed.
    fn payload(&self) -> &[u8] {
        self.request
            .windows(4)
            .position(|marker| marker == b"\r\n\r\n")
            .and_then(|split| self.request.get(split.saturating_add(4)..))
            .unwrap_or_default()
    }
}

/// Whether `buf` holds a whole request.
///
/// Only Content-Length framing is understood: a request without that header
/// is complete at the header terminator.
#[cfg(feature = "bandwidth")]
fn request_complete(buf: &[u8]) -> bool {
    let Some(split) = buf.windows(4).position(|marker| marker == b"\r\n\r\n") else {
        return false;
    };
    let header_end = split.saturating_add(4);
    let Some(headers) = buf.get(..header_end) else {
        return false;
    };
    let headers = String::from_utf8_lossy(headers);
    let length = headers.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("content-length")
            .then(|| value.trim().parse::<usize>().ok())?
    });
    length.is_none_or(|length| buf.len() >= header_end.saturating_add(length))
}

/// Serve connections one at a time, answering each request with `response`.
///
/// Each [`Recorded`] is sent once its request completes or its connection
/// closes, before the response is written, so a received record holds every
/// byte the backend got for that request.
#[cfg(feature = "bandwidth")]
async fn spawn_recording_backend(
    response: Vec<u8>,
) -> (std::net::SocketAddr, tokio::sync::mpsc::UnboundedReceiver<Recorded>) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (records, recorded) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut request = Vec::new();
            let mut tmp = [0_u8; 1024];
            while !request_complete(&request) && request.len() < 65_536 {
                let read = socket.read(&mut tmp).await.unwrap_or(0);
                if read == 0 {
                    break;
                }
                if let Some(chunk) = tmp.get(..read) {
                    request.extend_from_slice(chunk);
                }
            }
            let received = std::time::Instant::now();
            if records.send(Recorded { request, received }).is_err() {
                return;
            }
            // A caller that gave up on its request may already have closed the socket.
            socket.write_all(&response).await.unwrap_or_default();
        }
    });
    (addr, recorded)
}

/// The next request the backend finished observing. A missing record fails the test.
#[cfg(feature = "bandwidth")]
async fn next_recorded(recorded: &mut tokio::sync::mpsc::UnboundedReceiver<Recorded>) -> Recorded {
    tokio::time::timeout(std::time::Duration::from_secs(5), recorded.recv())
        .await
        .expect("the backend must finish observing the request")
        .expect("the backend keeps serving while the test runs")
}

/// A `200 OK` response carrying `body` with a matching Content-Length.
#[cfg(feature = "bandwidth")]
fn http_ok(body: &[u8]) -> Vec<u8> {
    let mut response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    response.extend_from_slice(body);
    response
}

/// Chain that paces both directions of one connection, then routes to `addr`.
///
/// `streaming` prepends `test_streaming_selector`, so the response body is
/// pulled as a stream instead of buffered.
#[cfg(feature = "bandwidth")]
fn paced_chain(addr: std::net::SocketAddr, rate: u64, burst: u64, streaming: bool) -> String {
    let selector = if streaming {
        "- filter: test_streaming_selector\n"
    } else {
        ""
    };
    format!(
        "
{selector}- filter: bandwidth_limit
  mode: per_connection
  upload_bytes_per_sec: {rate}
  download_bytes_per_sec: {rate}
  burst_bytes: {burst}
- filter: router
  routes:
    - path_prefix: \"/\"
      cluster: backend
- filter: load_balancer
  clusters:
    - name: backend
      endpoints:
        - \"{addr}\"
"
    )
}

/// Run a buffered chain and hand back its outcome with the caller's extensions.
///
/// Passing the extensions to the next run keeps the same per-connection budget.
#[cfg(feature = "bandwidth")]
async fn run_keeping_extensions(
    executor: &crate::FilteredSubrequestExecutor,
    pipeline: &std::sync::Arc<crate::FilterPipeline>,
    request: &crate::SubRequest,
    extensions: crate::RequestExtensions,
    deadline: std::time::Instant,
) -> (
    Result<praxis_core::subrequest::SubResponse, crate::FilterError>,
    crate::RequestExtensions,
) {
    let input = super::FilteredSubrequestInput::callout(pipeline, request, deadline, extensions);
    match Box::pin(executor.execute(input)).await {
        Ok(super::OpenedSubrequest { continuation, kind, .. }) => {
            let super::OpenedResponse::Complete(outcome) = kind else {
                panic!("the chain is buffered")
            };
            (Ok(outcome.response), continuation.into_parent_extensions())
        },
        Err(error) => {
            let (error, extensions) = error.into_parts();
            (Err(error), extensions)
        },
    }
}

#[cfg(feature = "bandwidth")]
#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn subrequest_pace_waits_for_both_directions() {
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };

    let download = vec![b'd'; PACED_BYTES];
    let (addr, mut recorded) = spawn_recording_backend(http_ok(&download)).await;
    let registry = crate::FilterRegistry::with_builtins();
    let mut entries: Vec<crate::FilterEntry> =
        serde_yaml::from_str(&paced_chain(addr, PACED_BYTE_RATE, 0, false)).unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());
    let executor = buffered_executor(1_048_576);
    let request = crate::SubRequest {
        method: http::Method::POST,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::from(vec![b'u'; PACED_BYTES]),
    };
    let started = Instant::now();
    let response = match executor
        .run(
            &pipeline,
            &request,
            paced_extensions(),
            started + Duration::from_secs(5),
        )
        .await
        .expect("a paced buffered callout must complete")
    {
        crate::CalloutResponse::Buffered(response) => response,
        crate::CalloutResponse::Streaming { .. } => panic!("the chain is buffered"),
    };
    let delivered = Instant::now();
    let upstream = next_recorded(&mut recorded).await;

    assert_eq!(response.status, 200);
    assert_eq!(
        response.body.as_ref(),
        download.as_slice(),
        "the download must be delivered"
    );
    assert_eq!(
        upstream.payload(),
        request.body.as_ref(),
        "the upload must be delivered"
    );
    let upload = upstream.received.duration_since(started);
    assert!(upload >= PACED_DIRECTION, "the upload must be paced, took {upload:?}");
    let download_wait = delivered.duration_since(upstream.received);
    assert!(
        download_wait >= PACED_DIRECTION,
        "the download must be paced after the backend answers, took {download_wait:?}"
    );
}

#[cfg(feature = "bandwidth")]
#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn subrequest_pace_streaming_waits_for_both_directions() {
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };

    let download = vec![b'd'; PACED_BYTES];
    let (addr, mut recorded) = spawn_recording_backend(http_ok(&download)).await;
    let registry = callout_registry();
    let mut entries: Vec<crate::FilterEntry> =
        serde_yaml::from_str(&paced_chain(addr, PACED_BYTE_RATE, 0, true)).unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());
    let executor = streaming_executor(1_048_576);
    let request = crate::SubRequest {
        method: http::Method::POST,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::from(vec![b'u'; PACED_BYTES]),
    };
    let started = Instant::now();
    let mut body = match executor
        .run(
            &pipeline,
            &request,
            paced_extensions(),
            started + Duration::from_secs(5),
        )
        .await
        .expect("a paced streaming callout must open")
    {
        crate::CalloutResponse::Streaming { body, .. } => body,
        crate::CalloutResponse::Buffered(_) => panic!("the chain selected streaming mode"),
    };
    let payload = drain(&mut body).await.expect("the paced download must drain");
    let delivered = Instant::now();
    let upstream = next_recorded(&mut recorded).await;

    assert_eq!(payload, download, "the download must be delivered");
    assert_eq!(
        upstream.payload(),
        request.body.as_ref(),
        "the upload must be delivered"
    );
    let upload = upstream.received.duration_since(started);
    assert!(upload >= PACED_DIRECTION, "the upload must be paced, took {upload:?}");
    let download_wait = delivered.duration_since(upstream.received);
    assert!(
        download_wait >= PACED_DIRECTION,
        "the download must be paced after the backend answers, took {download_wait:?}"
    );
}

#[cfg(feature = "bandwidth")]
#[tokio::test]
async fn sibling_local_response_does_not_inherit_the_previous_chains_bandwidth() {
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };
    let registry = crate::FilterRegistry::with_builtins();
    let mut limited: Vec<crate::FilterEntry> = serde_yaml::from_str(
        "- filter: bandwidth_limit\n  mode: per_connection\n  download_bytes_per_sec: 1\n  burst_bytes: 2\n- filter: static_response\n  status: 200\n  body: ok\n").unwrap();
    let mut unlimited: Vec<crate::FilterEntry> =
        serde_yaml::from_str("- filter: static_response\n  status: 200\n  body: ok\n").unwrap();
    let limited = Arc::new(crate::FilterPipeline::build(&mut limited, &registry).unwrap());
    let unlimited = Arc::new(crate::FilterPipeline::build(&mut unlimited, &registry).unwrap());
    let executor = buffered_executor(100);
    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::new(),
    };
    let deadline = || Instant::now() + Duration::from_millis(200);

    let (first, extensions) =
        run_keeping_extensions(&executor, &limited, &request, paced_extensions(), deadline()).await;
    let first = first.expect("the burst covers the first response");
    assert_eq!(first.status, http::StatusCode::OK);
    assert_eq!(first.body, bytes::Bytes::from_static(b"ok"));
    let (spent, extensions) = run_keeping_extensions(&executor, &limited, &request, extensions, deadline()).await;
    let spent = spent.expect_err("the first response must spend the two-byte burst");
    assert!(spent.to_string().contains("deadline exceeded"), "{spent}");
    let (sibling, _) = run_keeping_extensions(&executor, &unlimited, &request, extensions, deadline()).await;
    let sibling = sibling.expect("an unlimited sibling must not wait on the spent budget");
    assert_eq!(
        sibling.status,
        http::StatusCode::OK,
        "an unlimited sibling must not wait on the spent budget"
    );
    assert_eq!(sibling.body, bytes::Bytes::from_static(b"ok"));
}

#[cfg(feature = "bandwidth")]
#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn run_classified_upload_pacing_timeout_is_deadline_exceeded() {
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };

    const RATE: u64 = 1_024;
    const DEADLINE: Duration = Duration::from_millis(200);

    let (addr, _recorded) = spawn_recording_backend(http_ok(b"ok")).await;
    let registry = crate::FilterRegistry::with_builtins();
    let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str(&paced_chain(addr, RATE, RATE, false)).unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());
    let executor = buffered_executor(1_048_576);
    let request = crate::SubRequest {
        method: http::Method::POST,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::from(vec![b'u'; 8192]),
    };

    let classified = executor
        .run_classified_detailed(&pipeline, &request, paced_extensions(), Instant::now() + DEADLINE)
        .await
        .expect("upload pacing timeout is a classified local response");

    assert_eq!(
        classified.transport_failure,
        Some(super::TransportFailure::DeadlineExceeded),
        "upload pacing timeout must surface DeadlineExceeded, not a bare upstream 504"
    );
    match classified.outcome {
        crate::CalloutOutcome::Response(crate::CalloutResponse::Buffered(response)) => {
            assert_eq!(response.status, 504, "pacing timeout still returns HTTP 504");
        },
        crate::CalloutOutcome::Response(crate::CalloutResponse::Streaming { .. }) => {
            panic!("pacing timeout must be buffered, not streaming")
        },
        crate::CalloutOutcome::ResponseTooLarge { .. } => {
            panic!("pacing timeout must not classify as ResponseTooLarge")
        },
    }
}

#[cfg(feature = "bandwidth")]
#[tokio::test]
async fn subrequest_pace_refunds_when_the_deadline_cannot_cover() {
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };

    /// One-second burst and refill rate for the shared upload budget.
    const RATE: u64 = 1_024;
    /// Step deadline far shorter than the 7 s the upload needs after its burst.
    const DEADLINE: Duration = Duration::from_millis(200);
    /// Most upload bytes admitted by [`DEADLINE`]: the burst plus its refill.
    const ADMITTED: usize = 1_229; // 1_024 + 1_024 * 0.2 s, rounded up

    let (addr, mut recorded) = spawn_recording_backend(http_ok(b"ok")).await;
    let registry = crate::FilterRegistry::with_builtins();
    let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str(&paced_chain(addr, RATE, RATE, false)).unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());
    let executor = buffered_executor(1_048_576);
    let request = crate::SubRequest {
        method: http::Method::POST,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::from(vec![b'u'; 8192]),
    };
    let started = Instant::now();
    let (timed_out, extensions) =
        run_keeping_extensions(&executor, &pipeline, &request, paced_extensions(), started + DEADLINE).await;
    assert_eq!(
        timed_out.expect("admission timeout is a local response").status,
        504,
        "pacing timeout must be local"
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "the executor must not sleep out a reservation the deadline cannot cover"
    );
    let sent = next_recorded(&mut recorded).await;
    assert!(
        sent.payload().len() <= ADMITTED,
        "the backend received {} upload bytes, beyond the admitted prefix",
        sent.payload().len()
    );
    assert!(
        request.body.starts_with(sent.payload()),
        "the backend received an upload prefix"
    );

    // A full burst on the same budget waits for the refill the sent prefix
    // spent, but not for the refunded remainder.
    let follow_up = crate::SubRequest {
        method: http::Method::POST,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::from(vec![b'u'; 1_024]),
    };
    let resumed = Instant::now();
    let (accepted, _) = run_keeping_extensions(
        &executor,
        &pipeline,
        &follow_up,
        extensions,
        resumed + Duration::from_secs(3),
    )
    .await;
    let waited = resumed.elapsed();
    let accepted = accepted.expect("the unsent remainder must be refunded");
    assert_eq!(accepted.status, 200);
    assert!(
        waited >= Duration::from_millis(500),
        "bytes the transport accepted must stay charged, waited {waited:?}"
    );
    assert_eq!(next_recorded(&mut recorded).await.payload(), follow_up.body.as_ref());
}

mod adaptation_cancellation {
    use std::{
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        time::Duration,
    };

    use bytes::Bytes;

    /// Distinct owned payload or request state whose final release is observable.
    struct Owner {
        bytes: Vec<u8>,
        drops: Arc<AtomicUsize>,
    }
    impl AsRef<[u8]> for Owner {
        fn as_ref(&self) -> &[u8] {
            &self.bytes
        }
    }
    impl Drop for Owner {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::SeqCst);
        }
    }
    struct RequestState(Arc<AtomicUsize>);
    impl Drop for RequestState {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct Suspension {
        bound: bool,
        active: Arc<AtomicBool>,
        entered: Arc<AtomicBool>,
        adapted_drops: Arc<AtomicUsize>,
        state_drops: Arc<AtomicUsize>,
    }
    impl Suspension {
        async fn suspend(&self, ctx: &mut crate::HttpFilterContext<'_>, body: &mut Option<Bytes>) {
            if self.active.swap(false, Ordering::SeqCst) {
                *body = Some(Bytes::from_owner(Owner {
                    bytes: vec![b'a'; 65_536],
                    drops: Arc::clone(&self.adapted_drops),
                }));
                ctx.extensions.insert(RequestState(Arc::clone(&self.state_drops)));
                self.entered.store(true, Ordering::SeqCst);
                std::future::pending::<()>().await;
            }
        }
    }
    #[async_trait::async_trait]
    impl crate::HttpFilter for Suspension {
        fn name(&self) -> &'static str {
            "suspended_adaptation"
        }

        async fn on_request(
            &self,
            _ctx: &mut crate::HttpFilterContext<'_>,
        ) -> Result<crate::FilterAction, crate::FilterError> {
            Ok(crate::FilterAction::Continue)
        }

        fn request_body_mode(&self) -> crate::BodyMode {
            crate::BodyMode::StreamBuffer {
                max_bytes: Some(131_072),
            }
        }

        fn selected_upstream_request_body_access(&self) -> crate::BodyAccess {
            if self.bound {
                crate::BodyAccess::None
            } else {
                crate::BodyAccess::ReadWrite(crate::BodyRequirement::Optional)
            }
        }

        async fn on_selected_upstream_request_body(
            &self,
            ctx: &mut crate::HttpFilterContext<'_>,
            body: &mut Option<Bytes>,
        ) -> Result<crate::SelectedUpstreamBodyOutcome, crate::FilterError> {
            self.suspend(ctx, body).await;
            Ok(crate::SelectedUpstreamBodyOutcome::Continue)
        }

        #[cfg(feature = "bound-upstream-request-body")]
        fn bound_upstream_request_body_access(&self) -> crate::BodyAccess {
            if self.bound {
                crate::BodyAccess::ReadWrite(crate::BodyRequirement::Optional)
            } else {
                crate::BodyAccess::None
            }
        }

        #[cfg(feature = "bound-upstream-request-body")]
        async fn on_bound_upstream_request_body(
            &self,
            ctx: &mut crate::HttpFilterContext<'_>,
            body: &mut Option<Bytes>,
        ) -> Result<crate::BoundUpstreamBodyOutcome, crate::FilterError> {
            self.suspend(ctx, body).await;
            Ok(crate::BoundUpstreamBodyOutcome::Continue)
        }
    }

    fn pipeline(
        bound: bool,
        active: &Arc<AtomicBool>,
        entered: &Arc<AtomicBool>,
        adapted_drops: &Arc<AtomicUsize>,
        state_drops: &Arc<AtomicUsize>,
    ) -> crate::FilterPipeline {
        let mut registry = crate::FilterRegistry::with_builtins();
        let active = Arc::clone(active);
        let entered = Arc::clone(entered);
        let adapted_drops = Arc::clone(adapted_drops);
        let state_drops = Arc::clone(state_drops);
        registry
            .register(
                "suspended_adaptation",
                crate::FilterFactory::Http(Arc::new(move |_| {
                    Ok(Box::new(Suspension {
                        bound,
                        active: Arc::clone(&active),
                        entered: Arc::clone(&entered),
                        adapted_drops: Arc::clone(&adapted_drops),
                        state_drops: Arc::clone(&state_drops),
                    }))
                })),
            )
            .unwrap();
        let yaml = if bound {
            "- filter: router\n  routes:\n    - path_prefix: /\n      cluster: backend\n- filter: suspended_adaptation\n- filter: load_balancer\n  cluster_source: bound_upstream\n  clusters:\n    - name: backend\n      endpoints: ['127.0.0.1:9']\n"
        } else {
            "- filter: suspended_adaptation\n"
        };
        let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str(yaml).unwrap();
        crate::FilterPipeline::build(&mut entries, &registry).unwrap()
    }

    #[tokio::test]
    async fn selected_adaptation_cancellation_drops_payload_and_state() {
        let active = Arc::new(AtomicBool::new(true));
        let entered = Arc::new(AtomicBool::new(false));
        let original_drops = Arc::new(AtomicUsize::new(0));
        let adapted_drops = Arc::new(AtomicUsize::new(0));
        let state_drops = Arc::new(AtomicUsize::new(0));
        let pipeline = pipeline(false, &active, &entered, &adapted_drops, &state_drops);
        let request = crate::test_utils::make_request(http::Method::POST, "/");
        let mut ctx = crate::test_utils::make_filter_context(&request);
        let mut body = Some(Bytes::from_owner(Owner {
            bytes: vec![b'o'; 65_536],
            drops: Arc::clone(&original_drops),
        }));
        tokio::time::timeout(
            Duration::from_millis(20),
            pipeline.execute_http_selected_upstream_request_body(&mut ctx, &mut body),
        )
        .await
        .expect_err("selected-upstream adaptation must remain suspended until cancellation");
        assert!(entered.load(Ordering::SeqCst));
        drop(body);
        drop(ctx);
        assert_eq!(original_drops.load(Ordering::SeqCst), 1);
        assert_eq!(adapted_drops.load(Ordering::SeqCst), 1);
        assert_eq!(state_drops.load(Ordering::SeqCst), 1);
        let mut clean = crate::test_utils::make_filter_context(&request);
        assert!(clean.extensions.get::<RequestState>().is_none());
        let mut clean_body = Some(Bytes::from_static(b"clean"));
        let action = pipeline
            .execute_http_selected_upstream_request_body(&mut clean, &mut clean_body)
            .await
            .unwrap();
        assert!(
            matches!(action, crate::FilterAction::Continue),
            "fresh selected hook should continue"
        );
        assert_eq!(clean_body.as_deref(), Some(b"clean".as_slice()));
    }

    #[cfg(feature = "bound-upstream-request-body")]
    #[tokio::test]
    async fn bound_adaptation_cancellation_drops_taken_payload_and_state() {
        let active = Arc::new(AtomicBool::new(true));
        let entered = Arc::new(AtomicBool::new(false));
        let original_drops = Arc::new(AtomicUsize::new(0));
        let adapted_drops = Arc::new(AtomicUsize::new(0));
        let state_drops = Arc::new(AtomicUsize::new(0));
        let pipeline = pipeline(true, &active, &entered, &adapted_drops, &state_drops);
        let request = crate::test_utils::make_request(http::Method::POST, "/");
        let mut ctx = crate::test_utils::make_filter_context(&request);
        ctx.buffered_request_body = Some(Bytes::from_owner(Owner {
            bytes: vec![b'o'; 65_536],
            drops: Arc::clone(&original_drops),
        }));
        tokio::time::timeout(Duration::from_millis(20), pipeline.execute_http_request(&mut ctx))
            .await
            .expect_err("bound-upstream adaptation must remain suspended until cancellation");
        assert!(entered.load(Ordering::SeqCst));
        drop(ctx);
        assert_eq!(original_drops.load(Ordering::SeqCst), 1);
        assert_eq!(adapted_drops.load(Ordering::SeqCst), 1);
        assert_eq!(state_drops.load(Ordering::SeqCst), 1);
        let mut clean = crate::test_utils::make_filter_context(&request);
        assert!(clean.extensions.get::<RequestState>().is_none());
        clean.buffered_request_body = Some(Bytes::from_static(b"clean"));
        let action = pipeline.execute_http_request(&mut clean).await.unwrap();
        assert!(
            matches!(action, crate::FilterAction::Continue),
            "fresh bound request should continue"
        );
        assert_eq!(clean.buffered_request_body.as_deref(), Some(b"clean".as_slice()));
    }
}

/// Extensions for downstream connection 1 with a live connection watch.
///
/// The extensions own the strong socket token, so the watch stays live while
/// they do; dropping them ends the watch and the connection's budget.
#[cfg(feature = "bandwidth")]
fn paced_extensions() -> crate::RequestExtensions {
    let mut extensions = crate::RequestExtensions::new();
    extensions.insert(crate::DownstreamConnectionId(1));
    let socket = std::sync::Arc::new(());
    extensions.insert(crate::ConnectionAlive::watch(&socket));
    extensions.insert(socket);
    extensions
}

#[cfg(feature = "bandwidth")]
#[tokio::test]
async fn high_rate_zero_burst_callout_meets_its_deadline() {
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };
    let download = vec![b'd'; 16 * 1_048_576];
    let (addr, _recorded) = spawn_recording_backend(http_ok(&download)).await;
    let registry = crate::FilterRegistry::with_builtins();
    let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str(&paced_chain(addr, 104_857_600, 0, false)).unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());
    let executor = buffered_executor(download.len());
    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::new(),
    };
    let deadline = Instant::now() + Duration::from_secs(1);
    let response = Box::pin(executor.run(&pipeline, &request, paced_extensions(), deadline))
        .await
        .expect("100 MiB/s must not be limited to one 16 KiB prefix per timer tick");
    let crate::CalloutResponse::Buffered(response) = response else {
        panic!("buffered response expected");
    };
    assert_eq!(response.status, 200);
    assert_eq!(response.body.as_ref(), download.as_slice());
}


// -----------------------------------------------------------------------------
// Cluster Admission Slot Release
// -----------------------------------------------------------------------------

// Rejects during the request phase, standing in for any filter ordered after a
// `load_balancer` that ends a sub-request before its response phase.
struct RejectAfterAdmissionFilter;

#[async_trait::async_trait]
impl crate::HttpFilter for RejectAfterAdmissionFilter {
    fn name(&self) -> &'static str {
        "test_reject_after_admission"
    }

    async fn on_request(
        &self,
        _ctx: &mut crate::HttpFilterContext<'_>,
    ) -> Result<crate::FilterAction, crate::FilterError> {
        Ok(crate::FilterAction::Reject(crate::Rejection::status(418)))
    }
}

#[tokio::test]
#[expect(clippy::large_futures, reason = "drives the full executor future in a test")]
async fn rejected_subrequest_returns_its_cluster_admission_slot() {
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };

    use praxis_core::subrequest::SubRequestClient;

    let mut registry = crate::FilterRegistry::with_builtins();
    registry
        .register(
            "test_reject_after_admission",
            crate::FilterFactory::Http(Arc::new(move |_| Ok(Box::new(RejectAfterAdmissionFilter)))),
        )
        .unwrap();

    // The endpoint is never dialed: the rejection short-circuits the step
    // before the transport runs.
    let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str(
        r#"
- filter: router
  routes:
    - path_prefix: "/"
      cluster: backend
- filter: load_balancer
  clusters:
    - name: backend
      endpoints: ["127.0.0.1:1"]
      max_connections: 1
- filter: test_reject_after_admission
"#,
    )
    .unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());

    let client = SubRequestClient::new(crate::test_support::connector(1, None));
    let downstream = crate::SubrequestRuntime::new(None, false, None, Instant::now());
    let executor =
        crate::FilteredSubrequestExecutor::for_callout(client, downstream, 0, 1_048_576, Duration::from_secs(5));

    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: bytes::Bytes::new(),
    };

    // Each iteration is admitted, rejected before the response phase, and must
    // hand its slot back. Without that, iteration 2 onwards sees 503 forever —
    // a permanent denial of service against the cluster the ceiling was meant
    // to protect (CWE-772).
    for attempt in 0..3_u8 {
        let deadline = Instant::now() + Duration::from_secs(5);
        let response = match executor
            .run(&pipeline, &request, crate::RequestExtensions::default(), deadline)
            .await
            .expect("the step should produce its rejection, not an error")
        {
            crate::CalloutResponse::Buffered(response) => response,
            crate::CalloutResponse::Streaming { .. } => panic!("a rejection must be buffered"),
        };
        assert_eq!(
            response.status, 418,
            "attempt {attempt} must reach the rejecting filter; 503 means the previous attempt leaked its slot"
        );
    }
}

#[test]
fn dropping_a_scoped_context_releases_an_unfinished_admission() {
    use std::sync::Arc;

    use praxis_core::retry::{AdmissionLease, ClusterRetryState};

    let state = Arc::new(ClusterRetryState::new(None).with_max_concurrent(Some(1)));
    let lease = AdmissionLease::claim(&state).expect("the first request should be admitted");

    let request = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&request);
    ctx.cluster_admission = Some(lease);
    drop(super::context::ScopedSubrequestContext::for_test(ctx));

    assert_eq!(
        state.active_requests.load(std::sync::atomic::Ordering::Relaxed),
        0,
        "dropping without a response phase must return the slot"
    );
    assert!(state.try_enter(), "the returned slot must be reusable");
}

#[test]
fn dropping_a_scoped_context_does_not_double_release() {
    use std::sync::Arc;

    use praxis_core::retry::{AdmissionLease, ClusterRetryState};

    let state = Arc::new(ClusterRetryState::new(None).with_max_concurrent(Some(2)));
    let lease = AdmissionLease::claim(&state).expect("first request admitted");
    // The response phase already handed this request's slot back.
    lease.release();
    // A second request is still in flight and must keep its slot.
    let _second = AdmissionLease::claim(&state).expect("second request admitted");

    let request = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&request);
    ctx.cluster_admission = Some(lease);
    drop(super::context::ScopedSubrequestContext::for_test(ctx));

    assert_eq!(
        state.active_requests.load(std::sync::atomic::Ordering::Relaxed),
        1,
        "a context whose response phase already released must not steal the other request's slot"
    );
}

#[test]
fn response_continuation_restores_retained_state_when_a_hook_unwinds() {
    use std::{panic::AssertUnwindSafe, sync::Arc, time::Instant};

    let pipeline = Arc::new(crate::FilterPipeline::build(&mut [], &crate::FilterRegistry::with_builtins()).unwrap());
    let request = crate::test_utils::make_request(http::Method::GET, "/");
    let mut context = crate::test_utils::make_filter_context(&request);
    #[cfg(feature = "chain-binding")]
    {
        context.extensions.outbound.depth = 3;
    }
    let mut continuation = super::continuation::FilteredSubrequestContinuation::capture(
        pipeline,
        request.clone(),
        crate::Response {
            headers: HeaderMap::new(),
            status: http::StatusCode::OK,
        },
        &mut context,
        false,
        Instant::now(),
    );

    let unwound = std::panic::catch_unwind(AssertUnwindSafe(|| {
        continuation.with_response_context(|_, context, _| {
            context.body_done_indices = vec![true];
            context.executed_branch_filters = vec![false, true];
            context.executed_filter_indices = vec![true, false];
            context.extensions.insert(7_u32);
            context.filter_metadata.insert("kept", "yes").unwrap();
            context.filter_results.insert("probe", crate::FilterResultSet::new());
            context.filter_state.insert(4, Box::new(11_i32));
            context.response_body_bytes = 42;
            context
                .structured_metadata
                .insert("ns".to_owned(), serde_json::json!(1));
            #[cfg(feature = "chain-binding")]
            {
                context.extensions.outbound.depth = 9;
            }
            panic!("body hook unwinds mid-call");
        });
    }));

    assert!(unwound.is_err(), "the hook must unwind through the continuation");
    assert_eq!(continuation.body_done_indices, [true]);
    assert_eq!(continuation.executed_branch_filters, [false, true]);
    assert_eq!(continuation.executed_filter_indices, [true, false]);
    assert_eq!(continuation.extensions.get::<u32>(), Some(&7));
    assert_eq!(continuation.filter_metadata.get("kept"), Some("yes"));
    assert!(continuation.filter_results.contains_key("probe"));
    assert!(continuation.filter_state.contains_key(&4));
    assert_eq!(continuation.response_body_bytes, 42);
    assert_eq!(continuation.structured_metadata.get("ns"), Some(&serde_json::json!(1)));
    #[cfg(feature = "chain-binding")]
    assert_eq!(
        continuation.extensions.outbound.depth, 3,
        "the caller's outbound scope returns before the extensions do"
    );
    continuation.with_response_context(|_, context, _| {
        assert_eq!(
            context.extensions.get::<u32>(),
            Some(&7),
            "the next call sees the state"
        );
        assert_eq!(context.response_body_bytes, 42);
    });
}

#[test]
fn response_continuation_restores_retained_state_when_a_hook_is_cancelled() {
    use std::{
        future::Future as _,
        sync::Arc,
        task::{Context, Waker},
        time::Instant,
    };

    let pipeline = Arc::new(crate::FilterPipeline::build(&mut [], &crate::FilterRegistry::with_builtins()).unwrap());
    let request = crate::test_utils::make_request(http::Method::GET, "/");
    let mut context = crate::test_utils::make_filter_context(&request);
    #[cfg(feature = "chain-binding")]
    {
        context.extensions.outbound.depth = 3;
    }
    let mut continuation = super::continuation::FilteredSubrequestContinuation::capture(
        pipeline,
        request.clone(),
        crate::Response {
            headers: HeaderMap::new(),
            status: http::StatusCode::OK,
        },
        &mut context,
        false,
        Instant::now(),
    );

    {
        let mut hook = std::pin::pin!(async {
            let mut loan = continuation.lend_response_context();
            loan.context.extensions.insert(7_u32);
            loan.context.response_body_bytes = 42;
            #[cfg(feature = "chain-binding")]
            {
                loan.context.extensions.outbound.depth = 9;
            }
            std::future::pending::<()>().await;
            drop(loan);
        });
        assert!(
            hook.as_mut().poll(&mut Context::from_waker(Waker::noop())).is_pending(),
            "the hook suspends while it holds the loan"
        );
    }

    assert_eq!(continuation.extensions.get::<u32>(), Some(&7));
    assert_eq!(continuation.response_body_bytes, 42);
    #[cfg(feature = "chain-binding")]
    assert_eq!(
        continuation.extensions.outbound.depth, 3,
        "the caller's outbound scope returns when the suspended hook is dropped"
    );
}

#[test]
fn connect_suppresses_only_parent_peer_attribution() {
    use std::sync::Arc;

    let request = crate::test_utils::make_request(http::Method::CONNECT, "localhost:443");
    let mut ctx = crate::test_utils::make_filter_context(&request);
    ctx.cluster = Some(Arc::from("backend"));
    ctx.upstream = Some(praxis_core::connectivity::Upstream {
        address: Arc::from("127.0.0.1:8081"),
        authority: None,
        base_path: None,
        connection: Arc::new(praxis_core::connectivity::ConnectionOptions::default()),
        tls: None,
    });
    ctx.extensions.insert(crate::ClusterNotContacted);
    super::enter_nested_upstream_scope(&mut ctx.extensions, false);
    assert_eq!(ctx.attributed_cluster_name(), Some("backend"));
    assert_eq!(ctx.attributed_upstream_addr(), Some("127.0.0.1:8081"));
    super::restore_parent_upstream_scope(&mut ctx.extensions);
    assert_eq!(ctx.attributed_cluster_name(), None);
    assert_eq!(ctx.attributed_upstream_addr(), None);
}
