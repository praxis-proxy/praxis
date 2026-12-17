// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! HTTP/2 (h2c) gRPC backend for integration testing.
//!
//! gRPC lives on HTTP/2: the status of a call arrives in response
//! trailers, which no HTTP/1.1 leg can carry. This backend speaks h2c
//! with prior knowledge and answers every request with a length-prefixed
//! gRPC message followed by `grpc-status` trailers, so the proxy's
//! HTTP/2 upstream path can be exercised end to end.

use std::{
    net::TcpListener as StdTcpListener,
    sync::{Arc, Mutex},
    time::Duration,
};

use bytes::Bytes;
use tokio::net::TcpListener;
use tracing::debug;

use crate::net::port::bind_unique_port;

// ---------------------------------------------------------------------------
// GrpcBackend
// ---------------------------------------------------------------------------

/// A canned gRPC response served over h2c.
#[derive(Clone, Debug)]
pub struct GrpcBackend {
    /// Extra frames and their interval for streaming calls.
    repeat: Option<(u32, Duration)>,

    /// Response body sent in each DATA frame.
    ///
    /// Defaults to one empty length-prefixed gRPC message.
    body: Bytes,

    /// `content-type` sent on the response.
    content_type: String,

    /// How long to stall before answering, for deadline tests.
    delay: Option<Duration>,

    /// `grpc-message` trailer, omitted when `None`.
    grpc_message: Option<String>,

    /// `grpc-status` trailer value.
    grpc_status: u32,

    /// HTTP status on the response HEADERS frame.
    http_status: u16,

    /// `grpc-status-details-bin` trailer, omitted when `None`.
    status_details_bin: Option<String>,

    /// Answer `grpc.health.v1.Health/Check` with this serving status.
    ///
    /// `None` leaves health calls answered like any other method, which
    /// is what a server without the health service registered does.
    serving_status: Option<u8>,

    /// Send a Trailers-Only response: one HEADERS frame carrying the
    /// gRPC status, with `END_STREAM` set and no body.
    trailers_only: bool,
}

impl Default for GrpcBackend {
    fn default() -> Self {
        Self {
            repeat: None,
            body: Bytes::from_static(&[0, 0, 0, 0, 0]),
            content_type: "application/grpc".to_owned(),
            delay: None,
            grpc_message: None,
            grpc_status: 0,
            http_status: 200,
            serving_status: None,
            status_details_bin: None,
            trailers_only: false,
        }
    }
}

impl GrpcBackend {
    /// A backend answering `OK` with an empty gRPC message.
    #[must_use]
    pub fn ok() -> Self {
        Self::default()
    }

    /// A backend answering with the given gRPC status code.
    #[must_use]
    pub fn status(code: u32) -> Self {
        Self {
            grpc_status: code,
            ..Self::default()
        }
    }

    /// Set the response body sent before the trailers.
    #[must_use]
    pub fn body<B: Into<Bytes>>(mut self, body: B) -> Self {
        self.body = body.into();
        self
    }

    /// Send additional copies of the response message at regular intervals on RPCs.
    #[must_use]
    pub fn repeat(mut self, frames: u32, interval: Duration) -> Self {
        self.repeat = Some((frames, interval));
        self
    }

    /// Stall for `delay` before answering.
    ///
    /// Lets a test drive a deadline past its expiry without racing it.
    #[must_use]
    pub fn delay(mut self, delay: Duration) -> Self {
        self.delay = Some(delay);
        self
    }

    /// Set the response `content-type`.
    #[must_use]
    pub fn content_type(mut self, value: &str) -> Self {
        value.clone_into(&mut self.content_type);
        self
    }

    /// Set the `grpc-message` trailer.
    #[must_use]
    pub fn message(mut self, message: &str) -> Self {
        self.grpc_message = Some(message.to_owned());
        self
    }

    /// Set the `grpc-status-details-bin` trailer.
    #[must_use]
    pub fn status_details(mut self, value: &str) -> Self {
        self.status_details_bin = Some(value.to_owned());
        self
    }

    /// Serve `grpc.health.v1.Health/Check`, reporting `SERVING`.
    #[must_use]
    pub fn serving(mut self) -> Self {
        self.serving_status = Some(1);
        self
    }

    /// Serve `grpc.health.v1.Health/Check`, reporting `NOT_SERVING`.
    #[must_use]
    pub fn not_serving(mut self) -> Self {
        self.serving_status = Some(2);
        self
    }

    /// Answer with a Trailers-Only response instead of headers + body + trailers.
    #[must_use]
    pub fn trailers_only(mut self) -> Self {
        self.trailers_only = true;
        self
    }

    /// Set the HTTP status on the response HEADERS frame.
    #[must_use]
    pub fn http_status(mut self, status: u16) -> Self {
        self.http_status = status;
        self
    }
}

// ---------------------------------------------------------------------------
// Guard
// ---------------------------------------------------------------------------

/// RAII guard for a running gRPC backend.
///
/// The server shuts down when the guard is dropped.
pub struct GrpcBackendGuard {
    /// The port the backend is listening on.
    port: u16,

    /// `grpc-timeout` values seen on incoming requests, in arrival order.
    seen_timeouts: Arc<Mutex<Vec<String>>>,

    /// `:path` pseudo-header values seen on incoming requests, in arrival order.
    seen_paths: Arc<Mutex<Vec<String>>>,

    /// Shutdown signal sender.
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
}

impl GrpcBackendGuard {
    /// The allocated port number.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The `grpc-timeout` values the backend has received so far.
    ///
    /// A request without the header records the empty string, so a test
    /// can tell "not propagated" from "never arrived".
    ///
    /// # Panics
    ///
    /// Panics if a serving task panicked while holding the lock.
    #[must_use]
    pub fn seen_timeouts(&self) -> Vec<String> {
        self.seen_timeouts.lock().expect("grpc backend lock").clone()
    }

    /// Take the recorded `grpc-timeout` values, leaving the log empty.
    ///
    /// Useful for discarding whatever a proxy's readiness probe sent
    /// before the request under test.
    ///
    /// # Panics
    ///
    /// Panics if a serving task panicked while holding the lock.
    pub fn drain_seen_timeouts(&self) -> Vec<String> {
        std::mem::take(&mut *self.seen_timeouts.lock().expect("grpc backend lock"))
    }

    /// The `:path` each request arrived with, in order.
    ///
    /// The upstream leg is HTTP/2, so this is the pseudo-header the proxy
    /// actually sent, not a reconstruction of it.
    ///
    /// # Panics
    ///
    /// Panics if a serving task panicked while holding the lock.
    #[must_use]
    pub fn seen_paths(&self) -> Vec<String> {
        self.seen_paths.lock().expect("grpc backend lock").clone()
    }
}

impl Drop for GrpcBackendGuard {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _sent = tx.send(());
        }
    }
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

/// Start an h2c gRPC backend serving `backend` on a free port.
///
/// The server runs on its own thread with its own current-thread
/// runtime, so it can be started from a synchronous `#[test]`.
///
/// # Panics
///
/// Panics if the listener cannot bind.
#[must_use]
pub fn start_grpc_backend(backend: GrpcBackend) -> GrpcBackendGuard {
    let (listener, port) = bind_unique_port();
    listener.set_nonblocking(true).expect("nonblocking grpc listener");
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<()>();
    let backend = Arc::new(backend);
    let seen_timeouts = Arc::new(Mutex::new(Vec::new()));
    let server_timeouts = Arc::clone(&seen_timeouts);
    let seen_paths = Arc::new(Mutex::new(Vec::new()));
    let server_paths = Arc::clone(&seen_paths);

    spawn_server(ServerTask {
        listener,
        port,
        backend,
        seen_timeouts: server_timeouts,
        seen_paths: server_paths,
        ready: ready_tx,
        shutdown: shutdown_rx,
    });

    // Block until the listener is registered with Tokio so a test cannot race the backend.
    ready_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("grpc backend failed to start");

    GrpcBackendGuard {
        port,
        seen_timeouts,
        seen_paths,
        shutdown: Some(shutdown_tx),
    }
}

/// Everything one backend thread needs to serve.
struct ServerTask {
    /// Listener reserved for the lifetime of the backend.
    listener: StdTcpListener,
    /// Bound port for startup and shutdown logs.
    port: u16,
    /// Canned responses.
    backend: Arc<GrpcBackend>,
    /// Where arrival-order `grpc-timeout` values are recorded.
    seen_timeouts: Arc<Mutex<Vec<String>>>,
    /// Where arrival-order `:path` values are recorded.
    seen_paths: Arc<Mutex<Vec<String>>>,
    /// Signalled once the listener is registered with Tokio.
    ready: std::sync::mpsc::Sender<()>,
    /// Resolves when the guard drops.
    shutdown: tokio::sync::oneshot::Receiver<()>,
}

/// Run one backend on its own thread and runtime.
fn spawn_server(task: ServerTask) {
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime for grpc backend");
        runtime.block_on(async move {
            let listener = TcpListener::from_std(task.listener).expect("register grpc listener");
            debug!(port = task.port, "grpc backend listening");
            let _ready = task.ready.send(());
            tokio::select! {
                () = accept_loop(&listener, &task.backend, &task.seen_timeouts, &task.seen_paths) => {},
                _ = task.shutdown => debug!(port = task.port, "grpc backend shutting down"),
            }
        });
    });
}

/// Accept h2c connections until the task is cancelled.
#[expect(clippy::infinite_loop, reason = "server accept loop runs until task cancellation")]
async fn accept_loop(
    listener: &TcpListener,
    backend: &Arc<GrpcBackend>,
    seen: &Arc<Mutex<Vec<String>>>,
    paths: &Arc<Mutex<Vec<String>>>,
) {
    loop {
        let Ok((stream, peer)) = listener.accept().await else {
            continue;
        };
        debug!(%peer, "grpc backend accepted connection");
        let backend = Arc::clone(backend);
        let seen = Arc::clone(seen);
        let paths = Arc::clone(paths);
        tokio::spawn(async move {
            serve_connection(stream, &backend, &seen, &paths).await;
        });
    }
}

/// Serve every stream on one h2c connection.
async fn serve_connection(
    stream: tokio::net::TcpStream,
    backend: &GrpcBackend,
    seen: &Arc<Mutex<Vec<String>>>,
    paths: &Arc<Mutex<Vec<String>>>,
) {
    let Ok(mut connection) = h2::server::handshake(stream).await else {
        debug!("grpc backend h2 handshake failed");
        return;
    };
    while let Some(Ok((request, respond))) = connection.accept().await {
        let timeout = request
            .headers()
            .get("grpc-timeout")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        seen.lock().expect("grpc backend lock").push(timeout);
        paths
            .lock()
            .expect("grpc backend lock")
            .push(request.uri().path().to_owned());
        let backend = backend.clone();
        tokio::spawn(async move {
            serve_stream(request, respond, &backend).await;
        });
    }
}

/// Answer one gRPC call.
async fn serve_stream(
    request: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    backend: &GrpcBackend,
) {
    let is_probe = request.uri().path() == "/";
    let is_health_check = request.uri().path() == "/grpc.health.v1.Health/Check";
    // Drain the request body so flow control does not stall the client.
    let mut body = request.into_body();
    while let Some(Ok(chunk)) = body.data().await {
        let _release = body.flow_control().release_capacity(chunk.len());
    }

    if let Some(delay) = backend.delay {
        tokio::time::sleep(delay).await;
    }

    if is_health_check && let Some(status) = backend.serving_status {
        answer_health_check(&mut respond, status);
        return;
    }

    let Some(response) = build_response(backend) else {
        return;
    };

    let Ok(send) = respond.send_response(response, backend.trailers_only) else {
        return;
    };
    if !backend.trailers_only {
        send_messages(send, backend, is_probe).await;
    }
}

/// Deliver the first message immediately. Probes skip delayed repeats.
async fn send_messages(mut send: h2::SendStream<Bytes>, backend: &GrpcBackend, is_probe: bool) {
    if send.send_data(backend.body.clone(), false).is_err() {
        return;
    }
    if !is_probe && let Some((frames, interval)) = backend.repeat {
        for _ in 0..frames {
            tokio::time::sleep(interval).await;
            if send.send_data(backend.body.clone(), false).is_err() {
                return;
            }
        }
    }
    let _sent = send.send_trailers(build_trailers(backend));
}

/// Answer a `Health/Check` call with a framed `HealthCheckResponse`.
fn answer_health_check(respond: &mut h2::server::SendResponse<Bytes>, status: u8) {
    let Ok(response) = http::Response::builder()
        .status(200)
        .header("content-type", "application/grpc")
        .body(())
    else {
        return;
    };
    let Ok(mut send) = respond.send_response(response, false) else {
        return;
    };
    // Length-prefixed protobuf: identity flag, 2-byte body, field 1 = status.
    let body = Bytes::from_static(&[0, 0, 0, 0, 2, 0x08, 0]);
    let mut framed = body.to_vec();
    // Overwrite the status byte, which `from_static` cannot vary.
    if let Some(last) = framed.last_mut() {
        *last = status;
    }
    if send.send_data(Bytes::from(framed), false).is_err() {
        return;
    }
    let mut trailers = http::HeaderMap::new();
    let _prev = trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
    let _sent = send.send_trailers(trailers);
}

/// Build the response header block.
///
/// A Trailers-Only answer carries the gRPC status here, since it sends
/// no trailer frame at all.
fn build_response(backend: &GrpcBackend) -> Option<http::Response<()>> {
    let mut builder = http::Response::builder()
        .status(backend.http_status)
        .header("content-type", backend.content_type.as_str());
    if backend.trailers_only {
        builder = builder.header("grpc-status", backend.grpc_status.to_string());
        if let Some(message) = &backend.grpc_message {
            builder = builder.header("grpc-message", message.as_str());
        }
    }
    builder.body(()).ok()
}

/// Build the response trailers for a non-Trailers-Only answer.
fn build_trailers(backend: &GrpcBackend) -> http::HeaderMap {
    let mut trailers = http::HeaderMap::new();
    if let Ok(value) = http::HeaderValue::from_str(&backend.grpc_status.to_string()) {
        let _prev = trailers.insert("grpc-status", value);
    }
    if let Some(message) = &backend.grpc_message
        && let Ok(value) = http::HeaderValue::from_str(message)
    {
        let _prev = trailers.insert("grpc-message", value);
    }
    if let Some(details) = &backend.status_details_bin
        && let Ok(value) = http::HeaderValue::from_str(details)
    {
        let _prev = trailers.insert("grpc-status-details-bin", value);
    }
    trailers
}
