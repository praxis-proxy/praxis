// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Subrequest failures before and after streaming headers reach the caller.

use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use bytes::Bytes;
use tokio::sync::Notify;

use super::{callout_registry, routed_chain_yaml, spawn_raw_backend, streaming_executor, unselected_chain_yaml};
use crate::{
    BodyAccess, BodyRequirement, CalloutResponse, FilterAction, FilterError, HttpFilter, HttpFilterContext,
    StreamTerminationCause, StreamingResponseBody,
};

/// A response transform with distinct failure and completion behaviors.
#[derive(Clone)]
enum Fault {
    RejectHeaders,
    Recover,
    NestedTimeout,
    FailedRecovery,
    Suspend(Arc<Notify>),
}

#[async_trait::async_trait]
impl HttpFilter for Fault {
    fn name(&self) -> &'static str {
        "test_response_fault"
    }

    async fn on_request(&self, _: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        Ok(FilterAction::Continue)
    }

    async fn on_response(&self, _: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        if matches!(self, Self::RejectHeaders) {
            return Ok(FilterAction::Reject(crate::Rejection::status(409)));
        }
        Ok(FilterAction::Continue)
    }

    fn response_body_access(&self) -> BodyAccess {
        BodyAccess::ReadWrite(BodyRequirement::Optional)
    }

    async fn on_response_body(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
    ) -> Result<FilterAction, FilterError> {
        if !end_of_stream {
            ctx.emit_stream_chunk(Bytes::from_static(b"incomplete"))?;
            match self {
                Self::NestedTimeout => return Err(praxis_core::subrequest::SubRequestError::DeadlineExceeded.into()),
                Self::Suspend(entered) => {
                    entered.notify_one();
                    return std::future::pending().await;
                },
                Self::Recover | Self::FailedRecovery => return Err("malformed frame".into()),
                Self::RejectHeaders => panic!("rejected headers must stop body processing"),
            }
        }

        assert!(body.is_none(), "failed input must be discarded before recovery");
        assert_eq!(
            ctx.stream_termination().unwrap().cause(),
            StreamTerminationCause::Filter
        );
        if matches!(self, Self::FailedRecovery) {
            return Err("terminal encoding failed".into());
        }
        *body = Some(Bytes::from_static(b"terminated"));
        if matches!(self, Self::Recover) {
            assert!(ctx.mark_stream_termination_handled());
            ctx.emit_stream_chunk(Bytes::from_static(b"error: "))?;
        }
        Ok(FilterAction::Continue)
    }
}

/// Run a real outbound chain with the fault installed after upstream selection.
async fn run(addr: SocketAddr, fault: Fault, streaming: bool) -> CalloutResponse {
    let mut registry = callout_registry();
    registry
        .register(
            "test_response_fault",
            crate::FilterFactory::Http(Arc::new(move |_| Ok(Box::new(fault.clone())))),
        )
        .unwrap();
    let extra = "- filter: test_response_fault";
    let yaml = if streaming {
        routed_chain_yaml(addr, extra)
    } else {
        unselected_chain_yaml(addr, extra)
    };
    let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str(&yaml).unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());
    let request = get();
    Box::pin(streaming_executor(1024).run(
        &pipeline,
        &request,
        crate::RequestExtensions::default(),
        Instant::now() + Duration::from_secs(5),
    ))
    .await
    .unwrap()
}

/// Return a committed stream with a single frame pending.
async fn open(fault: Fault) -> Box<dyn StreamingResponseBody> {
    let (addr, backend) = spawn_raw_backend("HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx").await;
    let opened = run(addr, fault, true).await;
    backend.abort();
    let CalloutResponse::Streaming { response, body } = opened else {
        panic!("the response headers should open a stream");
    };
    assert_eq!(response.status, 200);
    body
}

#[tokio::test]
async fn header_rejection_replaces_buffered_streaming_and_gateway_responses() {
    for wire in ["HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx", ""] {
        let (addr, backend) = spawn_raw_backend(wire).await;
        for streaming in [false, true] {
            let CalloutResponse::Buffered(response) = run(addr, Fault::RejectHeaders, streaming).await else {
                panic!("header rejection must prevent streaming");
            };
            assert_eq!(response.status, 409);
            assert!(response.body.is_empty());
        }
        backend.abort();
    }
}

#[tokio::test]
async fn recovered_stream_only_yields_the_terminal_frame() {
    let mut body = open(Fault::Recover).await;
    assert_eq!(body.next_chunk().await.unwrap().as_deref(), Some(b"error: ".as_slice()));
    assert_eq!(
        body.next_chunk().await.unwrap().as_deref(),
        Some(b"terminated".as_slice())
    );
    assert!(body.next_chunk().await.unwrap().is_none());
}

#[tokio::test]
async fn nested_timeout_without_explicit_recovery_is_a_terminal_filter_error() {
    let mut body = open(Fault::NestedTimeout).await;
    let error = body.next_chunk().await.unwrap_err();
    assert_eq!(
        error.downcast_ref::<StreamTerminationCause>(),
        Some(&StreamTerminationCause::Filter)
    );
    assert!(body.next_chunk().await.unwrap().is_none());
}

#[tokio::test]
async fn failed_recovery_preserves_both_errors_and_ends_the_stream() {
    let mut body = open(Fault::FailedRecovery).await;
    let error = body.next_chunk().await.unwrap_err().to_string();
    assert!(error.contains("malformed frame"), "{error}");
    assert!(error.contains("terminal encoding failed"), "{error}");
    assert!(body.next_chunk().await.unwrap().is_none());
}

#[tokio::test]
async fn cancelling_a_pull_inside_the_transform_drops_its_unfinished_frame() {
    let entered = Arc::new(Notify::new());
    let mut body = open(Fault::Suspend(Arc::clone(&entered))).await;
    tokio::select! {
        () = entered.notified() => {},
        result = body.next_chunk() => panic!("transform ended before cancellation: {result:?}"),
    }
    let error = body.next_chunk().await.unwrap_err();
    assert!(error.to_string().contains("cancelled"), "{error}");
    assert!(body.next_chunk().await.unwrap().is_none());
}

#[tokio::test]
async fn buffered_rejection_and_rejected_stream_recovery_have_distinct_outcomes() {
    let reject = "- filter: test_reject_on_completion";
    let (addr, backend) = spawn_raw_backend("HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx").await;
    let response = super::run_with_staged_mode(&unselected_chain_yaml(addr, reject), None)
        .await
        .unwrap();
    backend.abort();
    assert!(matches!(response, CalloutResponse::Buffered(response) if response.status == 503));

    let (addr, backend) = super::spawn_request_dropping_backend().await;
    let error = super::run_with_staged_mode(&routed_chain_yaml(addr, reject), None)
        .await
        .err()
        .expect("a rejected recovery must fail the callout");
    backend.abort();
    assert!(error.contains("completion filter rejected"), "{error}");
}

/// An empty chain can still run a caller-staged destination.
fn empty_pipeline() -> Arc<crate::FilterPipeline> {
    Arc::new(crate::FilterPipeline::build(&mut [], &callout_registry()).unwrap())
}

/// A GET without any request-specific overrides.
fn get() -> crate::SubRequest {
    crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: http::HeaderMap::new(),
        body: Bytes::new(),
    }
}

#[tokio::test]
async fn peer_preparation_failure_reports_a_gateway_response_and_zero_dials() {
    let tls: praxis_tls::ClusterTls = serde_yaml::from_str("verify: true").unwrap();
    let mut cached = praxis_tls::CachedClusterTls::try_from_config(&tls).unwrap();
    cached.set_sni("");
    let pipeline = empty_pipeline();
    let executor = streaming_executor(1024);
    for mode in [
        crate::SubRequestResponseMode::Buffered,
        crate::SubRequestResponseMode::Streaming,
    ] {
        let mut extensions = crate::RequestExtensions::default();
        extensions.insert(crate::StagedResponseMode(mode));
        extensions.insert(crate::StagedUpstream(praxis_core::connectivity::Upstream {
            address: Arc::from("127.0.0.1:9443"),
            authority: None,
            base_path: None,
            connection: Arc::default(),
            tls: Some(cached.clone()),
        }));
        let result = Box::pin(executor.run_classified_detailed(
            &pipeline,
            &get(),
            extensions,
            Instant::now() + Duration::from_secs(5),
        ))
        .await
        .unwrap();
        assert_eq!(result.dial_attempts, 0);
        assert_eq!(result.transport_failure, Some(super::super::TransportFailure::Connect));
        let crate::CalloutOutcome::Response(CalloutResponse::Buffered(response)) = result.outcome else {
            panic!("a peer that could not be built must not open a stream");
        };
        assert_eq!(response.status, 502);
        assert!(response.body.is_empty());
    }
}

#[tokio::test]
async fn an_expired_callout_deadline_precedes_destination_selection() {
    let pipeline = empty_pipeline();
    let executor = streaming_executor(1024);
    for (deadline, expected) in [
        (Instant::now(), "overall deadline exceeded"),
        (Instant::now() + Duration::from_secs(5), "did not resolve an upstream"),
    ] {
        let error = Box::pin(executor.run(&pipeline, &get(), crate::RequestExtensions::default(), deadline))
            .await
            .err()
            .expect("the callout has no upstream");
        assert!(error.to_string().contains(expected), "{error}");
    }
}

#[tokio::test]
async fn nested_json_body_limit_rejects_before_filtering_in_either_direction() {
    let (addr, backend) = spawn_raw_backend("HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\n{\"x\":1}").await;
    let yaml = unselected_chain_yaml(
        addr,
        "- filter: json_body
  max_body_bytes: 6
  request_remove: [/x]
  response_remove: [/x]",
    );
    let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str(&yaml).unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &callout_registry()).unwrap());
    let executor = streaming_executor(1024);
    let request = crate::SubRequest {
        method: http::Method::POST,
        body: Bytes::from_static(br#"{"x":1}"#),
        ..get()
    };
    let rejected = Box::pin(executor.run_classified_detailed(
        &pipeline,
        &request,
        crate::RequestExtensions::default(),
        Instant::now() + Duration::from_secs(5),
    ))
    .await
    .unwrap();
    assert_eq!(rejected.dial_attempts, 0);
    assert_eq!(rejected.transport_failure, None);
    assert!(
        matches!(rejected.outcome, crate::CalloutOutcome::Response(CalloutResponse::Buffered(response)) if response.status == 413)
    );

    let overflow = Box::pin(executor.run_classified_detailed(
        &pipeline,
        &get(),
        crate::RequestExtensions::default(),
        Instant::now() + Duration::from_secs(5),
    ))
    .await
    .unwrap();
    backend.abort();
    assert_eq!(overflow.dial_attempts, 1);
    assert_eq!(overflow.transport_failure, None);
    assert!(matches!(
        overflow.outcome,
        crate::CalloutOutcome::ResponseTooLarge {
            actual: Some(7),
            limit: 6
        }
    ));
}

#[tokio::test]
async fn a_stream_selected_at_runtime_still_requires_a_streamable_chain() {
    let chain = "- filter: test_streaming_selector\n- filter: test_response_buffer";
    let error = super::run_with_staged_mode(chain, None)
        .await
        .err()
        .expect("a streaming selector cannot bypass whole-response buffering");
    assert!(
        error.contains("selected streaming") && error.contains("StreamBuffer"),
        "{error}"
    );
}
