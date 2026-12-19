// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Buffered execution must validate clean completion before success or reuse.

use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use http::{HeaderMap, Version};

use super::{StreamLimits, SubRequest, SubRequestClient, SubRequestConnector, SubRequestError};
use crate::{
    connectivity::{UrlResolutionPolicy, prepare_url_target_with_policy},
    egress::{Completion, Connector, EgressError, PeerSpec, RequestHead, ResponseHead, Session},
};

/// Exchange budget shared by the timeout fixture and public API calls.
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(5);

/// Last transport phase reached before a simulated delay.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum UploadPhase {
    /// Connection setup boundary.
    Connected,
    /// Request-head write boundary.
    Head,
    /// Request-body write boundary.
    Body,
    /// Request-finalization boundary.
    Finish,
    /// Response-head read boundary.
    ResponseHead,
    /// Response-body read boundary.
    ResponseBody,
}

/// Completion outcome independently reported by the fake transport.
#[derive(Clone, Copy, Debug)]
enum EndState {
    /// Cleanly finished response.
    Finished,
    /// Premature response termination.
    Incomplete,
    /// Transport error discovered at completion.
    Error,
}

/// Upload phase whose failure precedes response recovery.
#[derive(Clone, Copy, Debug)]
enum WriteFailure {
    /// A prefix was only partially accepted.
    Body,
    /// The body was accepted but ending the request failed.
    Finish,
    /// Return successfully after consuming the overall exchange budget.
    ExhaustDeadline(UploadPhase),
    /// Leave this phase pending until its timer expires.
    Stall(UploadPhase),
}

/// Observable connection lifecycle counters.
#[derive(Debug, Default)]
struct Lifecycle {
    /// Simulated wait to release the transport.
    release_delay: Duration,
    /// Number of response body reads.
    reads: AtomicUsize,
    /// Number of normal response-head reads.
    head_reads: AtomicUsize,
    /// Number of request-finalization attempts.
    finishes: AtomicUsize,
    /// Number of nonblocking final-response probes.
    probes: AtomicUsize,
    /// Accepted bytes settled by the upload controller.
    settled: Mutex<Vec<usize>>,
    /// Number of transport shutdowns.
    shutdowns: AtomicUsize,
    /// Number of reusable releases.
    reused: AtomicUsize,
    /// Number of non-reusable releases.
    discarded: AtomicUsize,
    /// Request targets handed to the transport.
    sent_targets: Mutex<Vec<String>>,
    /// Request headers handed to the transport.
    sent_headers: Mutex<Vec<HeaderMap>>,
}

/// Backend reporting completion separately from EOF or header-time termination.
#[derive(Clone, Debug)]
struct FakeConnector {
    /// Whether collection should skip body reads.
    header_done: bool,
    /// Final completion outcome.
    end_state: EndState,
    /// Optional failure during upload or finalization.
    write_failure: Option<WriteFailure>,
    /// Final status available to the recovery probe, if any.
    final_status: Option<u16>,
    /// Shared lifecycle observations.
    lifecycle: Arc<Lifecycle>,
}

/// Session emitting one partial chunk before EOF unless headers finish it.
struct FakeSession {
    /// Scenario and shared observations.
    connector: FakeConnector,
    /// Borrowable response headers.
    headers: HeaderMap,
    /// Request-body progress accepted by this session.
    sent: u64,
}

impl FakeConnector {
    /// Simulate time spent at a transport boundary without wall-clock sleeps.
    async fn complete_phase(&self, phase: UploadPhase) {
        if matches!(self.write_failure, Some(WriteFailure::ExhaustDeadline(selected)) if selected == phase) {
            tokio::time::advance(EXCHANGE_TIMEOUT).await;
        }
        if matches!(self.write_failure, Some(WriteFailure::Stall(selected)) if selected == phase) {
            std::future::pending::<()>().await;
        }
    }
}

impl Connector for FakeConnector {
    type Session = FakeSession;

    fn new(_keepalive_pool_size: usize) -> Self {
        Self {
            header_done: false,
            end_state: EndState::Finished,
            write_failure: None,
            final_status: None,
            lifecycle: Arc::default(),
        }
    }

    async fn connect(&self, _peer: &PeerSpec, _timeout: Duration) -> Result<FakeSession, EgressError> {
        self.complete_phase(UploadPhase::Connected).await;
        let mut headers = HeaderMap::new();
        if self.final_status.is_some() {
            headers.insert("x-final-response", http::HeaderValue::from_static("preserved"));
        }
        Ok(FakeSession {
            connector: self.clone(),
            headers,
            sent: 0,
        })
    }

    async fn release(&self, _session: FakeSession, keepalive: bool) {
        let counter = if keepalive {
            &self.lifecycle.reused
        } else {
            &self.lifecycle.discarded
        };
        counter.fetch_add(1, Ordering::SeqCst);
    }
}

impl Session for FakeSession {
    fn reused(&self) -> bool {
        false
    }

    async fn send_request_head(&mut self, head: RequestHead) -> Result<(), EgressError> {
        self.connector
            .lifecycle
            .sent_headers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(head.headers);
        self.connector
            .lifecycle
            .sent_targets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(head.target);
        self.connector.complete_phase(UploadPhase::Head).await;
        Ok(())
    }

    async fn send_request_body(&mut self, chunk: Bytes, _end_of_stream: bool) -> Result<(), EgressError> {
        let failed = matches!(self.connector.write_failure, Some(WriteFailure::Body));
        let accepted = if failed { chunk.len().min(3) } else { chunk.len() };
        self.sent = self.sent.saturating_add(u64::try_from(accepted).unwrap_or(u64::MAX));
        if failed {
            return Err(EgressError::Io("body reset".to_owned()));
        }
        self.connector.complete_phase(UploadPhase::Body).await;
        Ok(())
    }

    fn request_body_bytes_sent(&self) -> Option<u64> {
        Some(self.sent)
    }

    async fn finish_request(&mut self) -> Result<(), EgressError> {
        self.connector.lifecycle.finishes.fetch_add(1, Ordering::SeqCst);
        if matches!(self.connector.write_failure, Some(WriteFailure::Finish)) {
            return Err(EgressError::Io("finish reset".to_owned()));
        }
        self.connector.complete_phase(UploadPhase::Finish).await;
        Ok(())
    }

    async fn read_response_head(&mut self) -> Result<(), EgressError> {
        self.connector.lifecycle.head_reads.fetch_add(1, Ordering::SeqCst);
        self.connector.complete_phase(UploadPhase::ResponseHead).await;
        Ok(())
    }

    async fn try_read_final_response_head(&mut self) -> bool {
        self.connector.lifecycle.probes.fetch_add(1, Ordering::SeqCst);
        self.connector.final_status.is_some()
    }

    fn response_head(&self) -> Result<ResponseHead<'_>, EgressError> {
        Ok(ResponseHead {
            headers: &self.headers,
            status: self.connector.final_status.unwrap_or(200),
            version: Version::HTTP_11,
        })
    }

    fn response_done(&mut self) -> bool {
        self.connector.header_done
    }

    async fn read_response_body(&mut self) -> Result<Option<Bytes>, EgressError> {
        let previous = self.connector.lifecycle.reads.fetch_add(1, Ordering::SeqCst);
        self.connector.complete_phase(UploadPhase::ResponseBody).await;
        Ok((previous == 0).then(|| Bytes::from_static(b"partial")))
    }

    async fn read_response_trailers(&mut self) -> Result<Option<HeaderMap>, EgressError> {
        Ok(None)
    }

    fn completion(&mut self) -> Result<Completion, EgressError> {
        match self.connector.end_state {
            EndState::Finished => Ok(Completion::Finished),
            EndState::Incomplete => Ok(Completion::Incomplete),
            EndState::Error => Err(EgressError::Io("completion reset".to_owned())),
        }
    }

    fn clear_read_timeout(&mut self) {}

    async fn shutdown(&mut self) {
        self.connector.lifecycle.shutdowns.fetch_add(1, Ordering::SeqCst);
    }
}

/// Cancelling a speculative exchange releases admission. Its own deadline still trips the breaker.
#[tokio::test(start_paused = true)]
async fn abandoned_exchange_is_neutral_but_deadline_counts_against_the_peer() {
    let backend = FakeConnector {
        write_failure: Some(WriteFailure::Stall(UploadPhase::ResponseHead)),
        ..FakeConnector::new(1)
    };
    let lifecycle = Arc::clone(&backend.lifecycle);
    let breaker = crate::circuit::CircuitBreakerConfig {
        threshold: 1,
        recovery_window: EXCHANGE_TIMEOUT,
        half_open_timeout: EXCHANGE_TIMEOUT,
    };
    let connector = SubRequestConnector::with_connector(backend, Some(1), Some(breaker)).without_admission_wait();
    let client = SubRequestClient::new(connector);
    let peer = PeerSpec::plain(([127, 0, 0, 1], 8080).into());
    let request = SubRequest {
        method: http::Method::GET,
        uri: http::Uri::default(),
        headers: HeaderMap::new(),
        body: Bytes::new(),
    };
    let attempt = || Box::pin(client.execute_abandon_neutral(&peer, &request, 64, EXCHANGE_TIMEOUT, None));
    let mut cancelled = attempt();
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(cancelled.as_mut().poll(&mut context).is_pending());
    assert_eq!(lifecycle.head_reads.load(Ordering::SeqCst), 1);
    drop(cancelled);
    assert!(matches!(attempt().await, Err(SubRequestError::DeadlineExceeded)));
    assert!(matches!(attempt().await, Err(SubRequestError::CircuitOpen { .. })));
    assert_eq!(lifecycle.head_reads.load(Ordering::SeqCst), 2);
}

/// Capture fields from tracing events emitted during an exchange.
#[derive(Clone, Default)]
struct EventCapture(Arc<Mutex<Vec<(String, String)>>>);

impl<S> tracing_subscriber::Layer<S> for EventCapture
where
    S: tracing::Subscriber + for<'lookup> tracing_subscriber::registry::LookupSpan<'lookup>,
{
    fn on_event(&self, event: &tracing::Event<'_>, _ctx: tracing_subscriber::layer::Context<'_, S>) {
        struct Visitor<'fields>(&'fields mut Vec<(String, String)>);

        impl tracing::field::Visit for Visitor<'_> {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                self.0.push((field.name().to_owned(), format!("{value:?}")));
            }
        }

        let mut captured = self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        event.record(&mut Visitor(&mut captured));
    }
}

/// URL execution must keep its wire target while suppressing it from logs.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "wire-target and tracing assertions share one exchange"
)]
#[expect(clippy::expect_used, reason = "fixed fake transport must complete successfully")]
async fn url_execution_redacts_path_from_connection_event() {
    use tracing_subscriber::layer::SubscriberExt as _;

    const SECRET_PATH: &str = "PATH_BEARER_SECRET";
    let lifecycle = Arc::new(Lifecycle::default());
    let connector = FakeConnector {
        header_done: true,
        end_state: EndState::Finished,
        write_failure: None,
        final_status: None,
        lifecycle: Arc::clone(&lifecycle),
    };
    let client = SubRequestClient::new(SubRequestConnector::with_connector(connector, None, None));
    let request = SubRequest {
        method: http::Method::GET,
        uri: http::Uri::default(),
        headers: HeaderMap::new(),
        body: Bytes::new(),
    };
    // Keep a second dispatcher alive: tracing-core's single-dispatch callsite
    // registration fast path consults the registering thread's default, which
    // can be NoSubscriber in a concurrent transport test.
    let _callsite_registry = tracing::Dispatch::new(tracing_subscriber::registry());
    let capture = EventCapture::default();
    let subscriber = tracing_subscriber::registry().with(capture.clone());
    let _guard = tracing::subscriber::set_default(subscriber);
    let url = format!("http://127.0.0.1:8080/{SECRET_PATH}/file?signature=QUERY_SECRET");

    let response = client
        .execute_url(
            &url,
            request,
            |_| Ok(()),
            UrlResolutionPolicy::ClientPerCall,
            Duration::from_secs(5),
            1024,
            None,
        )
        .await
        .expect("fake URL exchange should succeed");

    assert_eq!(response.status, 200);
    drop(response);
    assert_eq!(
        lifecycle
            .sent_targets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_slice(),
        [format!("/{SECRET_PATH}/file?signature=QUERY_SECRET")],
        "redaction must not alter the outbound request target"
    );
    assert!(
        lifecycle
            .sent_headers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .all(|headers| !headers.contains_key("x-praxis-url-target")),
        "the internal URL marker must not cross the transport boundary"
    );
    let events = capture.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    assert!(
        events
            .iter()
            .any(|(name, value)| name == "path" && value.contains("<redacted>")),
        "connection event should contain a fixed redacted path: {events:?}"
    );
    assert!(
        events.iter().all(|(_, value)| !value.contains(SECRET_PATH)),
        "connection event must not contain the path credential: {events:?}"
    );
    drop(events);
}

/// Streaming a prepared URL must retain its wire target without logging it.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "wire-target and tracing assertions share one exchange"
)]
#[expect(
    clippy::expect_used,
    reason = "fixed URL preparation and fake transport must succeed"
)]
async fn prepared_streaming_url_redacts_path_from_connection_event() {
    use tracing_subscriber::layer::SubscriberExt as _;

    const SECRET_PATH: &str = "STREAM_PATH_BEARER_SECRET";
    let lifecycle = Arc::new(Lifecycle::default());
    let connector = FakeConnector {
        header_done: true,
        end_state: EndState::Finished,
        write_failure: None,
        final_status: None,
        lifecycle: Arc::clone(&lifecycle),
    };
    let client = SubRequestClient::new(SubRequestConnector::with_connector(connector, None, None));
    let request = SubRequest {
        method: http::Method::GET,
        uri: http::Uri::default(),
        headers: HeaderMap::new(),
        body: Bytes::new(),
    };
    // Keep a second dispatcher alive: tracing-core's single-dispatch callsite
    // registration fast path consults the registering thread's default, which
    // can be NoSubscriber in a concurrent transport test.
    let _callsite_registry = tracing::Dispatch::new(tracing_subscriber::registry());
    let capture = EventCapture::default();
    let subscriber = tracing_subscriber::registry().with(capture.clone());
    let _guard = tracing::subscriber::set_default(subscriber);
    let url = format!("http://127.0.0.1:8080/{SECRET_PATH}/file?signature=STREAM_QUERY_SECRET");
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let target = prepare_url_target_with_policy(&url, deadline, |_| Ok(()), UrlResolutionPolicy::ClientPerCall)
        .await
        .expect("fixed URL target should prepare");
    let prepared = target.bind(request);
    let peer = prepared.peer_at(0).expect("literal IP target should have one peer");
    let limits = StreamLimits {
        idle_timeout: Duration::from_secs(5),
        max_stream_duration: None,
        max_total_bytes: Some(1024),
    };

    let response = client
        .send_streaming(&peer, prepared.request(), Duration::from_secs(5), limits, None)
        .await
        .expect("fake streaming URL exchange should succeed");

    assert_eq!(response.status, 200);
    drop(response);
    assert_eq!(
        lifecycle
            .sent_targets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_slice(),
        [format!("/{SECRET_PATH}/file?signature=STREAM_QUERY_SECRET")],
        "redaction must not alter the streaming outbound target"
    );
    let events = capture.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    assert!(
        events
            .iter()
            .any(|(name, value)| name == "path" && value.contains("<redacted>")),
        "streaming connection event should contain a fixed redacted path: {events:?}"
    );
    assert!(
        events.iter().all(|(_, value)| !value.contains(SECRET_PATH)),
        "streaming connection event must not contain the path credential: {events:?}"
    );
    drop(events);
}

/// Exercise both collection exits against all completion outcomes.
#[tokio::test]
async fn buffered_completion_controls_success_and_reuse() {
    for header_done in [false, true] {
        for end_state in [EndState::Finished, EndState::Incomplete, EndState::Error] {
            check_completion(header_done, end_state).await;
        }
    }
}

/// Verify response, connection lifecycle, and admission release for one scenario.
#[expect(clippy::unwrap_used, reason = "fixed test setup and success-path assertions")]
#[expect(
    clippy::too_many_lines,
    reason = "one completion scenario and its lifecycle assertions"
)]
async fn check_completion(header_done: bool, end_state: EndState) {
    let lifecycle = Arc::new(Lifecycle::default());
    let backend = FakeConnector {
        header_done,
        end_state,
        write_failure: None,
        final_status: None,
        lifecycle: Arc::clone(&lifecycle),
    };
    let connector = SubRequestConnector::with_connector(backend, Some(1), None);
    let admission = Arc::clone(connector.admission.as_ref().unwrap());
    let client = SubRequestClient::new(connector);
    let peer = PeerSpec::plain("127.0.0.1:8080".parse().unwrap());
    let request = SubRequest {
        method: http::Method::GET,
        uri: "/".parse().unwrap(),
        headers: HeaderMap::new(),
        body: Bytes::new(),
    };
    let result = Box::pin(client.execute(&peer, &request, 1024, Duration::from_secs(5), None)).await;
    let (expected_shutdowns, expected_reuse) = match end_state {
        EndState::Finished => {
            let response = result.unwrap();
            let expected_body: &[u8] = if header_done { b"" } else { b"partial" };
            assert_eq!(response.body.as_ref(), expected_body, "finished response body");
            (0, 1)
        },
        EndState::Incomplete => {
            assert!(
                matches!(result, Err(SubRequestError::Io(message)) if message == "upstream closed without clean EOF"),
                "incomplete response must fail"
            );
            (1, 0)
        },
        EndState::Error => {
            assert!(
                matches!(result, Err(SubRequestError::Io(message)) if message == "completion reset"),
                "completion error must propagate"
            );
            (1, 0)
        },
    };
    assert_eq!(
        lifecycle.reads.load(Ordering::SeqCst),
        if header_done { 0 } else { 2 },
        "body reads"
    );
    assert_eq!(
        lifecycle.shutdowns.load(Ordering::SeqCst),
        expected_shutdowns,
        "shutdown count"
    );
    assert_eq!(
        lifecycle.reused.load(Ordering::SeqCst),
        expected_reuse,
        "reusable releases"
    );
    assert_eq!(lifecycle.discarded.load(Ordering::SeqCst), 0, "no second teardown");
    assert_eq!(admission.available_permits(), 1, "admission permit returned");
}

/// A deterministic response whose transport metadata and delivered chunks can
/// disagree, as they can with a multiplexed upstream or a faulty connector.
#[derive(Clone, Debug)]
struct ChunkConnector {
    chunks: Vec<Bytes>,
    advertised: Option<usize>,
    lifecycle: Arc<Lifecycle>,
}

/// A response with an independently observed read position.
struct ChunkSession {
    connector: ChunkConnector,
    headers: HeaderMap,
    position: usize,
}

impl Connector for ChunkConnector {
    type Session = ChunkSession;

    fn new(_keepalive_pool_size: usize) -> Self {
        Self {
            chunks: Vec::new(),
            advertised: None,
            lifecycle: Arc::default(),
        }
    }

    async fn connect(&self, _peer: &PeerSpec, _timeout: Duration) -> Result<ChunkSession, EgressError> {
        let mut headers = HeaderMap::new();
        if let Some(length) = self.advertised {
            headers.insert(http::header::CONTENT_LENGTH, length.into());
        }
        Ok(ChunkSession {
            connector: self.clone(),
            headers,
            position: 0,
        })
    }

    async fn release(&self, _session: ChunkSession, keepalive: bool) {
        if !self.lifecycle.release_delay.is_zero() {
            tokio::time::sleep(self.lifecycle.release_delay).await;
        }
        let counter = if keepalive {
            &self.lifecycle.reused
        } else {
            &self.lifecycle.discarded
        };
        counter.fetch_add(1, Ordering::SeqCst);
    }
}

impl Session for ChunkSession {
    fn reused(&self) -> bool {
        false
    }

    async fn send_request_head(&mut self, _head: RequestHead) -> Result<(), EgressError> {
        Ok(())
    }

    async fn send_request_body(&mut self, _chunk: Bytes, _end_of_stream: bool) -> Result<(), EgressError> {
        Ok(())
    }

    async fn finish_request(&mut self) -> Result<(), EgressError> {
        Ok(())
    }

    async fn read_response_head(&mut self) -> Result<(), EgressError> {
        Ok(())
    }

    fn response_head(&self) -> Result<ResponseHead<'_>, EgressError> {
        Ok(ResponseHead {
            headers: &self.headers,
            status: 200,
            version: Version::HTTP_11,
        })
    }

    fn response_done(&mut self) -> bool {
        false
    }

    async fn read_response_body(&mut self) -> Result<Option<Bytes>, EgressError> {
        self.connector.lifecycle.reads.fetch_add(1, Ordering::SeqCst);
        let chunk = self.connector.chunks.get(self.position).cloned();
        self.position = self.position.saturating_add(1);
        Ok(chunk)
    }

    async fn read_response_trailers(&mut self) -> Result<Option<HeaderMap>, EgressError> {
        Ok(None)
    }

    fn completion(&mut self) -> Result<Completion, EgressError> {
        Ok(if self.position >= self.connector.chunks.len() {
            Completion::Finished
        } else {
            Completion::Incomplete
        })
    }

    fn clear_read_timeout(&mut self) {}

    async fn shutdown(&mut self) {
        self.connector.lifecycle.shutdowns.fetch_add(1, Ordering::SeqCst);
    }
}

/// Both empty EOF and the final data chunk may wait for connection readiness.
#[tokio::test(start_paused = true)]
#[expect(clippy::unwrap_used, reason = "fixed test setup")]
async fn stream_deadline_bounds_clean_session_release() {
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let _local_recorder = metrics::set_default_local_recorder(&recorder);
    for chunks in [Vec::new(), vec![Bytes::from_static(b"last")]] {
        let budget = Duration::from_millis(25);
        let expected = chunks.first().cloned();
        let (mut body, admission, lifecycle) = delayed_release_body(chunks, budget).await;
        let start = tokio::time::Instant::now();
        assert_eq!(body.next_chunk().await.unwrap(), expected);
        assert_eq!(start.elapsed(), budget);
        assert!(body.is_done());
        assert_eq!(body.next_chunk().await.unwrap(), None);
        assert_eq!(admission.available_permits(), 1);
        assert_eq!(lifecycle.reused.load(Ordering::SeqCst), 0);
    }
    let metrics = recorder.handle().render();
    assert!(
        metrics.contains(r#"praxis_subrequest_streams_total{termination="eof"} 2"#),
        "{metrics}"
    );
    assert!(
        metrics.contains("praxis_subrequest_pool_release_timeouts_total 2"),
        "{metrics}"
    );
    assert!(!metrics.contains(r#"termination="deadline_exceeded""#), "{metrics}");
}

/// Dropping an unread body retains admission only until its deadline.
#[tokio::test(start_paused = true)]
async fn dropped_stream_cleanup_obeys_deadline() {
    let budget = Duration::from_millis(25);
    let (body, admission, lifecycle) = delayed_release_body(vec![Bytes::from_static(b"unread")], budget).await;
    let start = tokio::time::Instant::now();
    drop(body);
    let permit = tokio::time::timeout(Duration::from_millis(50), admission.acquire()).await;
    assert!(matches!(&permit, Ok(Ok(_))));
    drop(permit);
    assert_eq!(start.elapsed(), budget);
    assert_eq!(lifecycle.discarded.load(Ordering::SeqCst), 0);
}

/// Dropping an in-flight read records cancellation and returns its permit.
#[tokio::test(start_paused = true)]
async fn cancelled_pool_release_records_cancel_and_returns_admission() {
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let _local_recorder = metrics::set_default_local_recorder(&recorder);
    let (mut body, admission, lifecycle) =
        delayed_release_body(vec![Bytes::from_static(b"last")], Duration::from_millis(25)).await;
    let mut read = Box::pin(body.next_chunk());
    assert!(
        read.as_mut()
            .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
            .is_pending()
    );
    assert_eq!(admission.available_permits(), 0);
    drop(read);
    assert!(body.is_done());
    assert_eq!(admission.available_permits(), 1);
    assert_eq!(lifecycle.reused.load(Ordering::SeqCst), 0);
    drop(body);
    let metrics = recorder.handle().render();
    assert!(
        metrics.contains(r#"praxis_subrequest_streams_total{termination="cancel"} 1"#),
        "{metrics}"
    );
    assert!(!metrics.contains(r#"termination="eof""#), "{metrics}");
}

#[tokio::test(start_paused = true)]
async fn expired_stream_records_deadline_and_returns_admission() {
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let _local_recorder = metrics::set_default_local_recorder(&recorder);
    let (body, admission, lifecycle) =
        delayed_release_body(vec![Bytes::from_static(b"last")], Duration::from_millis(25)).await;
    assert_eq!(admission.available_permits(), 0);
    body.expire().await;
    assert_eq!(admission.available_permits(), 1);
    assert_eq!(lifecycle.reused.load(Ordering::SeqCst), 0);
    let metrics = recorder.handle().render();
    assert!(
        metrics.contains(r#"praxis_subrequest_streams_total{termination="deadline_exceeded"} 1"#),
        "{metrics}"
    );
    assert!(!metrics.contains(r#"termination="cancel""#), "{metrics}");
}

/// The cleanup deadline preserves an error already observed before release.
#[tokio::test(start_paused = true)]
async fn stream_deadline_preserves_the_failure_that_started_cleanup() {
    let budget = Duration::from_millis(25);
    let (mut body, admission, _lifecycle) = delayed_release_body(vec![Bytes::from_static(b"large")], budget).await;
    body.max_total_bytes = Some(1);
    let start = tokio::time::Instant::now();
    assert!(matches!(
        body.next_chunk().await,
        Err(SubRequestError::ResponseTooLarge { limit: 1, actual: 5 })
    ));
    assert_eq!(start.elapsed(), budget);
    assert_eq!(admission.available_permits(), 1);
}

/// Open a body whose connector waits 500 ms for keepalive readiness.
#[expect(clippy::unwrap_used, reason = "fixed test setup")]
async fn delayed_release_body(
    chunks: Vec<Bytes>,
    budget: Duration,
) -> (
    super::SubResponseBody<ChunkConnector>,
    Arc<tokio::sync::Semaphore>,
    Arc<Lifecycle>,
) {
    let lifecycle = Arc::new(Lifecycle {
        release_delay: Duration::from_millis(500),
        ..Default::default()
    });
    let backend = ChunkConnector {
        chunks,
        advertised: None,
        lifecycle: Arc::clone(&lifecycle),
    };
    let connector = SubRequestConnector::with_connector(backend, Some(1), None);
    let admission = Arc::clone(connector.admission.as_ref().unwrap());
    let client = SubRequestClient::new(connector);
    let peer = PeerSpec::plain("127.0.0.1:8080".parse().unwrap());
    let request = SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: Bytes::new(),
    };
    let limits = StreamLimits {
        idle_timeout: Duration::from_secs(1),
        max_stream_duration: Some(budget),
        max_total_bytes: None,
    };
    let response = Box::pin(client.send_streaming(&peer, &request, Duration::from_secs(1), limits, None))
        .await
        .unwrap();
    (response.body, admission, lifecycle)
}

/// Execute one synthetic response with independently chosen length metadata.
#[expect(clippy::unwrap_used, reason = "fixed test setup")]
async fn collect_chunks(
    advertised: Option<usize>,
    chunks: &[&'static [u8]],
    limit: usize,
) -> (Result<super::SubResponse, SubRequestError>, Arc<Lifecycle>, usize) {
    let lifecycle = Arc::new(Lifecycle::default());
    let backend = ChunkConnector {
        chunks: chunks.iter().copied().map(Bytes::from_static).collect(),
        advertised,
        lifecycle: Arc::clone(&lifecycle),
    };
    let connector = SubRequestConnector::with_connector(backend, Some(1), None);
    let admission = Arc::clone(connector.admission.as_ref().unwrap());
    let client = SubRequestClient::with_max_response_bytes(connector, limit);
    let peer = PeerSpec::plain("127.0.0.1:8080".parse().unwrap());
    let request = SubRequest {
        method: http::Method::GET,
        uri: "/".parse().unwrap(),
        headers: HeaderMap::new(),
        body: Bytes::new(),
    };
    let result =
        Box::pin(client.execute(&peer, &request, limit.saturating_add(100), Duration::from_secs(1), None)).await;
    (result, lifecycle, admission.available_permits())
}

#[tokio::test]
#[expect(clippy::unwrap_used, reason = "successful fixed-size cases")]
async fn buffered_response_limits_count_chunks_not_advertised_length() {
    for advertised in [None, Some(1), Some(10_000)] {
        let (exact, exact_lifecycle, exact_permits) = collect_chunks(advertised, &[b"abcd", b"efgh"], 8).await;
        assert_eq!(exact.unwrap().body.as_ref(), b"abcdefgh", "exact body must be complete");
        assert_eq!(exact_lifecycle.reused.load(Ordering::SeqCst), 1);
        assert_eq!(exact_lifecycle.shutdowns.load(Ordering::SeqCst), 0);
        assert_eq!(exact_permits, 1);

        let (overflow, overflow_lifecycle, overflow_permits) =
            collect_chunks(advertised, &[b"abcd", b"efgh", b"i", b"unread"], 8).await;
        assert!(
            matches!(overflow, Err(SubRequestError::ResponseTooLarge { actual: 9, limit: 8 })),
            "overflow must never return a truncated success: {overflow:?}"
        );
        assert_eq!(
            overflow_lifecycle.reads.load(Ordering::SeqCst),
            3,
            "the collector stops at the crossing chunk"
        );
        assert_eq!(overflow_lifecycle.shutdowns.load(Ordering::SeqCst), 1);
        assert_eq!(overflow_lifecycle.reused.load(Ordering::SeqCst), 0);
        assert_eq!(overflow_permits, 1);
    }
}

#[tokio::test]
#[expect(clippy::unwrap_used, reason = "fixed streaming setup")]
async fn streaming_overflow_discards_crossing_chunk_and_releases_admission() {
    let (lifecycle, admission, client) = chunk_stream_fixture().unwrap();
    let peer = PeerSpec::plain("127.0.0.1:8080".parse().unwrap());
    let request = SubRequest {
        method: http::Method::GET,
        uri: "/".parse().unwrap(),
        headers: HeaderMap::new(),
        body: Bytes::new(),
    };
    let limits = StreamLimits {
        idle_timeout: Duration::from_secs(1),
        max_stream_duration: None,
        max_total_bytes: Some(8),
    };
    let mut response = Box::pin(client.send_streaming(&peer, &request, Duration::from_secs(1), limits, None))
        .await
        .unwrap();
    assert_eq!(response.body.next_chunk().await.unwrap().unwrap().as_ref(), b"abcd");
    assert_eq!(response.body.next_chunk().await.unwrap().unwrap().as_ref(), b"efgh");
    assert!(matches!(
        response.body.next_chunk().await,
        Err(SubRequestError::ResponseTooLarge { actual: 9, limit: 8 })
    ));
    assert!(response.body.is_done());
    assert!(response.body.next_chunk().await.unwrap().is_none());
    assert_eq!(lifecycle.discarded.load(Ordering::SeqCst), 1);
    assert_eq!(lifecycle.reused.load(Ordering::SeqCst), 0);
    assert_eq!(admission.available_permits(), 1);
}

/// Live transport, admission slot and client retained by streaming-limit tests.
type ChunkStreamFixture = (
    Arc<Lifecycle>,
    Arc<tokio::sync::Semaphore>,
    SubRequestClient<ChunkConnector>,
);

/// Prepare a three-chunk transport and retain its single admission slot.
fn chunk_stream_fixture() -> Result<ChunkStreamFixture, SubRequestError> {
    let lifecycle = Arc::new(Lifecycle::default());
    let backend = ChunkConnector {
        chunks: vec![
            Bytes::from_static(b"abcd"),
            Bytes::from_static(b"efgh"),
            Bytes::from_static(b"i"),
        ],
        advertised: Some(1),
        lifecycle: Arc::clone(&lifecycle),
    };
    let connector = SubRequestConnector::with_connector(backend, Some(1), None);
    let admission_ref = connector
        .admission
        .as_ref()
        .ok_or_else(|| SubRequestError::InvalidRequest("test admission slot missing".to_owned()))?;
    let admission = Arc::clone(admission_ref);
    let client = SubRequestClient::new(connector);
    Ok((lifecycle, admission, client))
}

/// Admit one body prefix and observe its accepted-byte settlement.
impl super::UploadControl for Lifecycle {
    fn prepare(&self, available: usize) -> std::pin::Pin<Box<dyn Future<Output = Result<usize, String>> + Send + '_>> {
        Box::pin(async move { Ok(available) })
    }

    fn sent(&self, bytes: usize) {
        self.settled
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(bytes);
    }
}

/// Build a controlled upload with independently selected write and response outcomes.
#[expect(clippy::unwrap_used, reason = "fixed test connector has one admission permit")]
fn recovery_client(
    write_failure: Option<WriteFailure>,
    final_status: Option<u16>,
    controlled: bool,
) -> (
    SubRequestClient<FakeConnector>,
    Arc<Lifecycle>,
    Arc<tokio::sync::Semaphore>,
) {
    let lifecycle = Arc::new(Lifecycle::default());
    let backend = FakeConnector {
        header_done: false,
        end_state: EndState::Finished,
        write_failure,
        final_status,
        lifecycle: Arc::clone(&lifecycle),
    };
    let connector = SubRequestConnector::with_connector(backend, Some(1), None);
    let admission = Arc::clone(connector.admission.as_ref().unwrap());
    let control: Arc<dyn super::UploadControl> = Arc::<Lifecycle>::clone(&lifecycle);
    let client = SubRequestClient::new(connector);
    let client = if controlled {
        client.with_upload_control(control)
    } else {
        client
    };
    (client, lifecycle, admission)
}

/// Compare the public buffered and streaming APIs using the same upload fixture.
async fn upload_result(
    client: &SubRequestClient<FakeConnector>,
    streaming: bool,
) -> Result<(u16, HeaderMap, Bytes), SubRequestError> {
    upload_result_with_write_timeout(client, streaming, None).await
}

/// Exercise transport timers separately from the overall exchange deadline.
#[expect(clippy::unwrap_used, reason = "fixed peer and request URI")]
async fn upload_result_with_write_timeout(
    client: &SubRequestClient<FakeConnector>,
    streaming: bool,
    write_timeout: Option<Duration>,
) -> Result<(u16, HeaderMap, Bytes), SubRequestError> {
    let mut peer = PeerSpec::plain("127.0.0.1:8080".parse().unwrap());
    Arc::make_mut(&mut peer.connection).write_timeout = write_timeout;
    let request = SubRequest {
        method: http::Method::POST,
        uri: "/".parse().unwrap(),
        headers: HeaderMap::new(),
        body: Bytes::from_static(b"abcdefghij"),
    };
    if !streaming {
        let response = Box::pin(client.execute(&peer, &request, 64, EXCHANGE_TIMEOUT, None)).await?;
        return Ok((response.status, response.headers, response.body));
    }
    let limits = StreamLimits {
        idle_timeout: EXCHANGE_TIMEOUT,
        max_stream_duration: None,
        max_total_bytes: Some(64),
    };
    let mut response = Box::pin(client.send_streaming(&peer, &request, EXCHANGE_TIMEOUT, limits, None)).await?;
    let mut body = Vec::new();
    while let Some(chunk) = response.body.next_chunk().await? {
        body.extend_from_slice(&chunk);
    }
    Ok((response.status, response.headers, Bytes::from(body)))
}

/// Recovery must not duplicate finalization or consume the final head twice.
fn assert_upload_lifecycle(lifecycle: &Lifecycle, failure: Option<WriteFailure>, admission: &tokio::sync::Semaphore) {
    let failed_body = matches!(failure, Some(WriteFailure::Body));
    assert_eq!(lifecycle.finishes.load(Ordering::SeqCst), usize::from(!failed_body));
    assert_eq!(lifecycle.probes.load(Ordering::SeqCst), usize::from(failure.is_some()));
    assert_eq!(
        lifecycle.head_reads.load(Ordering::SeqCst),
        usize::from(failure.is_none())
    );
    assert_eq!(
        *lifecycle
            .settled
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
        vec![if failed_body { 3 } else { 10 }],
        "only bytes accepted by the transport consume the reserved allowance"
    );
    assert_eq!(
        admission.available_permits(),
        1,
        "the exchange returns its admission permit"
    );
}

/// A final rejection wins over a failed body write or failed request finalization.
#[tokio::test]
#[expect(clippy::unwrap_used, reason = "fixture exposes a complete final response")]
async fn upload_recovery_preserves_final_response_and_partial_settlement() {
    for failure in [WriteFailure::Body, WriteFailure::Finish] {
        for streaming in [false, true] {
            let (client, lifecycle, admission) = recovery_client(Some(failure), Some(413), true);
            let (status, headers, body) = upload_result(&client, streaming).await.unwrap();
            assert_eq!(status, 413);
            assert_eq!(headers.get("x-final-response").unwrap(), "preserved");
            assert_eq!(body.as_ref(), b"partial");
            assert_upload_lifecycle(&lifecycle, Some(failure), &admission);
        }
    }
}

/// Without a ready final response the original write failure must survive.
#[tokio::test]
#[expect(clippy::unwrap_used, reason = "fixture fails the selected upload phase")]
async fn upload_recovery_keeps_write_errors_when_no_final_response_is_ready() {
    for failure in [WriteFailure::Body, WriteFailure::Finish] {
        for streaming in [false, true] {
            let (client, lifecycle, admission) = recovery_client(Some(failure), None, true);
            let error = upload_result(&client, streaming).await.unwrap_err();
            let expected = if matches!(failure, WriteFailure::Body) {
                "body reset"
            } else {
                "finish reset"
            };
            assert!(matches!(error, SubRequestError::Io(message) if message.contains(expected)));
            assert_upload_lifecycle(&lifecycle, Some(failure), &admission);
        }
    }
}

/// Healthy uploads use the normal response reader without probing for recovery.
#[tokio::test]
#[expect(clippy::unwrap_used, reason = "fixture completes a healthy upload")]
async fn upload_recovery_does_not_probe_successful_writes() {
    for streaming in [false, true] {
        let (client, lifecycle, admission) = recovery_client(None, Some(200), true);
        let (status, _, body) = upload_result(&client, streaming).await.unwrap();
        assert_eq!(status, 200);
        assert_eq!(body.as_ref(), b"partial");
        assert_upload_lifecycle(&lifecycle, None, &admission);
    }
}

/// An already available head must still pass normal final-status validation.
#[tokio::test]
#[expect(clippy::unwrap_used, reason = "fixture supplies an unsupported final status")]
async fn upload_recovery_rejects_invalid_final_status() {
    for streaming in [false, true] {
        let (client, lifecycle, admission) = recovery_client(Some(WriteFailure::Body), Some(600), true);
        let error = upload_result(&client, streaming).await.unwrap_err();
        assert!(matches!(error, SubRequestError::Io(message) if message.contains("unsupported HTTP status 600")));
        assert_eq!(lifecycle.shutdowns.load(Ordering::SeqCst), 1);
        assert_upload_lifecycle(&lifecycle, Some(WriteFailure::Body), &admission);
    }
}

/// Header-only streams must reject incomplete/error completion before reuse.
#[tokio::test]
#[expect(clippy::unwrap_used, reason = "fixed request and admission fixture")]
async fn streaming_header_failures_release_admission_without_reuse() {
    for (end_state, expected) in [
        (
            EndState::Incomplete,
            "upstream indicated response done but stream is not cleanly terminated",
        ),
        (EndState::Error, "completion reset"),
    ] {
        let lifecycle = Arc::new(Lifecycle::default());
        let backend = FakeConnector {
            header_done: true,
            end_state,
            write_failure: None,
            final_status: None,
            lifecycle: Arc::clone(&lifecycle),
        };
        let connector = SubRequestConnector::with_connector(backend, Some(1), None);
        let admission = Arc::clone(connector.admission.as_ref().unwrap());
        let client = SubRequestClient::new(connector);
        let error = upload_result(&client, true).await.unwrap_err();
        assert!(matches!(error, SubRequestError::Io(message) if message == expected));
        assert_eq!(lifecycle.reads.load(Ordering::SeqCst), 0);
        assert_eq!(lifecycle.reused.load(Ordering::SeqCst), 0);
        assert_eq!(lifecycle.discarded.load(Ordering::SeqCst), 1);
        assert_eq!(admission.available_permits(), 1);
    }
}

/// Every upload phase must preserve timeout classification and release admission.
#[tokio::test(start_paused = true)]
#[expect(clippy::unwrap_used, reason = "each fixture deliberately times out")]
#[expect(
    clippy::too_many_lines,
    reason = "compare phase, API and upload-control timeout contracts"
)]
async fn upload_phase_timeouts_release_admission_and_settle_accepted_bytes() {
    for phase in [
        UploadPhase::Connected,
        UploadPhase::Head,
        UploadPhase::Body,
        UploadPhase::Finish,
    ] {
        for failure in [WriteFailure::ExhaustDeadline(phase), WriteFailure::Stall(phase)] {
            for controlled in [false, true] {
                for streaming in [false, true] {
                    let (client, lifecycle, admission) = recovery_client(Some(failure), None, controlled);
                    let write_timeout = matches!(failure, WriteFailure::Stall(_)).then_some(Duration::from_millis(1));
                    let error = upload_result_with_write_timeout(&client, streaming, write_timeout)
                        .await
                        .unwrap_err();
                    if write_timeout.is_some() && phase != UploadPhase::Connected {
                        assert!(matches!(error, SubRequestError::Io(message) if message == "upstream write timeout"));
                    } else {
                        assert!(matches!(error, SubRequestError::DeadlineExceeded));
                    }
                    assert_eq!(admission.available_permits(), 1, "timeouts must not leak admission");
                    assert_eq!(lifecycle.head_reads.load(Ordering::SeqCst), 0);
                    assert_eq!(lifecycle.reads.load(Ordering::SeqCst), 0);
                    assert_eq!(lifecycle.reused.load(Ordering::SeqCst), 0);
                    assert_eq!(
                        lifecycle.finishes.load(Ordering::SeqCst),
                        usize::from(phase == UploadPhase::Finish),
                        "a timed-out phase must not start request finalization"
                    );
                    let accepted = lifecycle.settled.lock().unwrap();
                    let expected = if controlled && matches!(phase, UploadPhase::Body | UploadPhase::Finish) {
                        10
                    } else {
                        0
                    };
                    assert_eq!(accepted.iter().sum::<usize>(), expected);
                    assert!(accepted.len() <= 1, "each prepared prefix settles at most once");
                    drop(accepted);
                }
            }
        }
    }
}

/// Buffered collection shares the exchange deadline after upload completion.
#[tokio::test(start_paused = true)]
#[expect(
    clippy::unwrap_used,
    reason = "each fixture deliberately exhausts the exchange budget"
)]
async fn buffered_response_deadlines_release_admission_without_reuse() {
    for phase in [UploadPhase::ResponseHead, UploadPhase::ResponseBody] {
        for failure in [WriteFailure::ExhaustDeadline(phase), WriteFailure::Stall(phase)] {
            for controlled in [false, true] {
                let (client, lifecycle, admission) = recovery_client(Some(failure), None, controlled);
                let error = upload_result(&client, false).await.unwrap_err();
                assert!(matches!(error, SubRequestError::DeadlineExceeded));
                assert_eq!(
                    admission.available_permits(),
                    1,
                    "the expired exchange releases its slot"
                );
                assert_eq!(lifecycle.reused.load(Ordering::SeqCst), 0);
                assert_eq!(lifecycle.head_reads.load(Ordering::SeqCst), 1);
                assert_eq!(lifecycle.finishes.load(Ordering::SeqCst), 1);
                let accepted: usize = lifecycle.settled.lock().unwrap().iter().sum();
                assert_eq!(accepted, if controlled { 10 } else { 0 });
            }
        }
    }
}
