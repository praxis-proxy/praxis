// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Integration tests for per-listener downstream read timeout.

use std::{
    io::{BufRead as _, BufReader, Read as _, Write as _},
    net::{TcpListener, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver},
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

use praxis_core::config::Config;
use praxis_test_utils::{free_port, http_get, parse_body, parse_status, start_backend_with_shutdown, start_proxy};

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn downstream_read_timeout_normal_request_succeeds() {
    let backend_port_guard = start_backend_with_shutdown("timeout-ok");
    let backend_port = backend_port_guard.port();
    let proxy_port = free_port();
    let yaml = format!(
        r#"
listeners:
  - name: default
    address: "127.0.0.1:{proxy_port}"
    downstream_read_timeout_ms: 2000
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: router
        routes:
          - path_prefix: "/"
            cluster: backend
      - filter: load_balancer
        clusters:
          - name: backend
            endpoints:
              - "127.0.0.1:{backend_port}"
insecure_options:
  allow_private_endpoints: true
"#
    );
    let config = Config::from_yaml(&yaml).unwrap();
    let proxy = start_proxy(&config);
    let (status, body) = http_get(proxy.addr(), "/", None);
    assert_eq!(
        status, 200,
        "normal request should succeed with read timeout configured"
    );
    assert_eq!(body, "timeout-ok", "response body should pass through");
}

#[test]
fn downstream_read_timeout_stalled_body_closes_connection() {
    let stalled_backend = UploadBackend::start();
    let stalled_proxy = start_proxy(&Config::from_yaml(&upload_yaml(free_port(), stalled_backend.port)).unwrap());

    let mut stream = TcpStream::connect(stalled_proxy.addr()).expect("TCP connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("client read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(2)))
        .expect("client write timeout");
    stream
        .write_all(
            b"POST /stalled HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10000\r\nConnection: close\r\n\r\npartial",
        )
        .expect("write incomplete upload");
    let stalled_response = read_stalled_outcome(&mut stream);
    if !stalled_response.is_empty() {
        let raw = std::str::from_utf8(&stalled_response).expect("HTTP timeout response must be UTF-8");
        assert_eq!(parse_status(raw), 400, "streamed upload timeout response: {raw}");
        let error: serde_json::Value = serde_json::from_str(&parse_body(raw)).expect("structured timeout error");
        assert_eq!(
            error["status"], 400,
            "timeout envelope must describe the downstream error"
        );
        assert_eq!(error["detail"], "Request error", "timeout must be a downstream failure");
    }
    drop(stalled_proxy);
    assert!(
        !stalled_backend.finish().into_iter().any(|completed| completed),
        "backend must never consume the incomplete upload"
    );

    let complete_backend = UploadBackend::start();
    let complete_proxy = start_proxy(&Config::from_yaml(&upload_yaml(free_port(), complete_backend.port)).unwrap());
    let mut stream = TcpStream::connect(complete_proxy.addr()).expect("TCP connect for complete upload");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("client read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(2)))
        .expect("client write timeout");
    stream
        .write_all(b"POST /complete HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10000\r\nConnection: close\r\n\r\n")
        .expect("write complete upload headers");
    stream
        .write_all(&vec![b'x'; 10_000])
        .expect("write complete upload body");
    let mut complete_response = Vec::new();
    stream
        .read_to_end(&mut complete_response)
        .expect("read complete upload response");
    assert!(
        complete_response.starts_with(b"HTTP/1.1 200"),
        "fully consumed upload must receive 200: {}",
        String::from_utf8_lossy(&complete_response)
    );
    drop(complete_proxy);
    assert_eq!(
        complete_backend.finish(),
        vec![true],
        "backend must consume the entire control upload"
    );
}

fn read_stalled_outcome(stream: &mut TcpStream) -> Vec<u8> {
    let mut response = Vec::new();
    let mut chunk = [0_u8; 4096];
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(
            !remaining.is_zero(),
            "proxy did not finish stalled upload before the client deadline"
        );
        stream.set_read_timeout(Some(remaining)).expect("client read deadline");
        match stream.read(&mut chunk) {
            Ok(0) => return response,
            Ok(size) => response.extend_from_slice(&chunk[..size]),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                ) =>
            {
                return response;
            },
            Err(error) => panic!("proxy did not finish stalled upload before client socket timeout: {error}"),
        }
    }
}

fn upload_yaml(proxy_port: u16, backend_port: u16) -> String {
    format!(
        r#"
listeners:
  - name: default
    address: "127.0.0.1:{proxy_port}"
    downstream_read_timeout_ms: 500
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: router
        routes:
          - path_prefix: "/"
            cluster: backend
      - filter: load_balancer
        clusters:
          - name: backend
            endpoints:
              - "127.0.0.1:{backend_port}"
insecure_options:
  allow_private_endpoints: true
"#
    )
}

struct UploadBackend {
    port: u16,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
    outcomes: Receiver<bool>,
}

impl UploadBackend {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind upload backend");
        let port = listener.local_addr().expect("upload backend address").port();
        listener.set_nonblocking(true).expect("nonblocking upload listener");
        let (sender, outcomes) = mpsc::channel();
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let worker = std::thread::spawn(move || {
            let mut handlers = Vec::new();
            while !worker_stop.load(Ordering::Relaxed) {
                match praxis_test_utils::accept_blocking(&listener) {
                    Ok((stream, _)) => {
                        let sender = sender.clone();
                        handlers.push(std::thread::spawn(move || handle_upload(stream, &sender)));
                    },
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    },
                    Err(error) => panic!("upload backend accept: {error}"),
                }
            }
            for handler in handlers {
                handler.join().expect("upload backend handler");
            }
        });
        Self {
            port,
            stop,
            worker: Some(worker),
            outcomes,
        }
    }

    fn finish(mut self) -> Vec<bool> {
        self.stop();
        self.outcomes.try_iter().collect()
    }

    fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(worker) = self.worker.take() {
            let result = worker.join();
            if !std::thread::panicking() {
                result.expect("upload backend worker");
            }
        }
    }
}

impl Drop for UploadBackend {
    fn drop(&mut self) {
        self.stop();
    }
}

fn handle_upload(stream: TcpStream, outcomes: &mpsc::Sender<bool>) {
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("backend read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(3)))
        .expect("backend write timeout");
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).is_err() {
        return;
    }
    let mut content_length = None;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).is_err() || line.is_empty() {
            return;
        }
        if line == "\r\n" {
            break;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("content-length")
        {
            content_length = value.trim().parse::<usize>().ok();
        }
    }
    if request_line.starts_with("POST ") {
        assert_eq!(content_length, Some(10_000), "fixed-length upload expected");
        let mut body = vec![0_u8; 10_000];
        let completed = reader.read_exact(&mut body).is_ok();
        outcomes.send(completed).expect("record upload completion");
        if !completed {
            return;
        }
    }
    reader
        .get_mut()
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
        .expect("upload backend response");
}

/// Exercises the HTTP/2 `StreamBuffer` body read deadline against the Pingora backend.
#[cfg(feature = "pingora")]
mod h2 {
    use std::{sync::Arc, time::Duration};

    use bytes::Bytes;
    use h2::client::{ResponseFuture, SendRequest};
    use praxis_core::config::Config;
    use praxis_filter::{
        BodyAccess, BodyMode, BodyRequirement, FilterAction, FilterError, FilterFactory, FilterRegistry, HttpFilter,
        HttpFilterContext,
    };
    use praxis_test_utils::{ProxyGuard, free_port, read_h2_response, start_echo_backend, start_proxy_with_registry};
    use tokio::{
        sync::Notify,
        time::{sleep, timeout},
    };

    /// Configured idle budget for one downstream read.
    const IDLE: Duration = Duration::from_millis(1_500);

    /// Upper bound for each test exchange, including cleanup probes.
    const DEADLINE: Duration = Duration::from_secs(8);

    #[tokio::test]
    async fn h2_pre_read_times_out_before_the_first_data_frame() {
        let backend = start_echo_backend();
        let (proxy, _started) = start_upload_proxy(backend.port(), Some(IDLE), 1);

        timeout(DEADLINE, async {
            let mut client = connect(proxy.addr()).await;
            let (response, upload) = open_upload(&mut client);
            timeout(IDLE * 2, assert_response(response, 408, b""))
                .await
                .expect("the first body read must have an idle deadline");
            drop(upload);
        })
        .await
        .expect("the upload must time out even without DATA");
    }

    #[tokio::test]
    async fn h2_pre_read_times_out_without_interrupting_a_sibling() {
        let backend = start_echo_backend();
        let (proxy, started) = start_upload_proxy(backend.port(), Some(IDLE), 2);

        timeout(DEADLINE, async {
            let mut client = connect(proxy.addr()).await;
            let (mut stalled, upload) = partial_upload(&mut client, &started).await;
            tokio::select! {
                biased;
                response = &mut stalled => panic!("stalled upload completed before its sibling: {response:?}"),
                status = probe(&mut client) => assert_eq!(status, 200, "a healthy sibling completes during pre-read"),
            }
            timeout(IDLE * 2, assert_response(stalled, 408, b""))
                .await
                .expect("the response should arrive within two configured idle periods");
            drop(upload);
            assert_eq!(probe(&mut client).await, 200, "the H2 connection remains usable");
        })
        .await
        .expect("timeout and healthy requests must complete");
    }

    #[tokio::test]
    async fn h2_pre_read_timeout_releases_listener_capacity() {
        let backend = start_echo_backend();
        let (proxy, started) = start_upload_proxy(backend.port(), Some(IDLE), 1);

        timeout(DEADLINE, async {
            let mut client = connect(proxy.addr()).await;
            let (response, upload) = partial_upload(&mut client, &started).await;
            assert_eq!(probe(&mut client).await, 503, "the upload holds the listener permit");
            timeout(IDLE * 2, assert_response(response, 408, b""))
                .await
                .expect("the response should arrive within two configured idle periods");
            wait_for_capacity(&mut client).await;
            drop(upload);
        })
        .await
        .expect("timing out a pre-read must return its admission permit");
    }

    #[tokio::test]
    async fn h2_pre_read_makes_progress_past_one_idle_budget() {
        let backend = start_echo_backend();
        let (proxy, started) = start_upload_proxy(backend.port(), Some(IDLE), 1);

        timeout(DEADLINE, async {
            let mut client = connect(proxy.addr()).await;
            let (response, mut upload) = partial_upload(&mut client, &started).await;
            for chunk in [b"l".as_slice(), b"o", b"\"}"] {
                sleep(IDLE / 2).await;
                upload
                    .send_data(Bytes::from_static(chunk), chunk.ends_with(b"}"))
                    .expect("write paced upload");
            }
            assert_response(response, 200, br#"{"model":"hello"}"#).await;
        })
        .await
        .expect("progress before each deadline must refresh the read budget");
    }

    #[tokio::test]
    async fn h2_pre_read_deadline_excludes_the_end_of_stream_hook() {
        let backend = start_echo_backend();
        let release = Arc::new(Notify::new());
        let (proxy, entered) = upload_proxy(backend.port(), Some(IDLE), 1, Some(Arc::clone(&release)));

        timeout(DEADLINE, async {
            let mut client = connect(proxy.addr()).await;
            let (mut response, mut upload) = open_upload(&mut client);
            let payload = br#"{"model":"hello"}"#;
            upload
                .send_data(Bytes::from_static(payload), true)
                .expect("complete upload");
            tokio::select! {
                result = &mut response => panic!("upload ended before the final hook: {result:?}"),
                () = entered.notified() => {},
            }
            let early = timeout(IDLE + Duration::from_millis(200), &mut response).await;
            release.notify_one();
            let _elapsed = early.expect_err("the read budget must not interrupt a filter hook");
            assert_response(response, 200, payload).await;
        })
        .await
        .expect("releasing the hook must deliver the uploaded body");
    }

    #[tokio::test]
    async fn h2_pre_read_without_timeout_waits_and_releases_capacity_on_reset() {
        let backend = start_echo_backend();
        let (proxy, started) = start_upload_proxy(backend.port(), None, 1);

        timeout(DEADLINE, async {
            let mut client = connect(proxy.addr()).await;
            let (mut response, mut upload) = partial_upload(&mut client, &started).await;
            assert_eq!(probe(&mut client).await, 503, "the upload holds the listener permit");
            let _elapsed = timeout(IDLE + Duration::from_millis(200), &mut response)
                .await
                .expect_err("an unset timeout must leave the pre-read pending");
            upload.send_reset(h2::Reason::CANCEL);
            wait_for_capacity(&mut client).await;
        })
        .await
        .expect("resetting a pre-read must return its admission permit");
    }

    /// Signals when the request holds its permit and has reached the body hook.
    struct UploadStarted {
        /// Acknowledgment for the client fixture.
        started: Arc<Notify>,
        /// When present, signal and hold the final body hook instead of signaling the first chunk.
        release: Option<Arc<Notify>>,
    }

    #[async_trait::async_trait]
    impl HttpFilter for UploadStarted {
        fn name(&self) -> &'static str {
            "upload_started"
        }

        fn request_body_access(&self) -> BodyAccess {
            BodyAccess::ReadOnly(BodyRequirement::Required)
        }

        fn request_body_mode(&self) -> BodyMode {
            BodyMode::StreamBuffer { max_bytes: Some(128) }
        }

        async fn on_request(&self, _context: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
            Ok(FilterAction::Continue)
        }

        async fn on_request_body(
            &self,
            context: &mut HttpFilterContext<'_>,
            body: &mut Option<Bytes>,
            end_of_stream: bool,
        ) -> Result<FilterAction, FilterError> {
            // The readiness probe also gets a final body callback.
            if context.request.uri.path() != "/upload" {
                return Ok(FilterAction::Continue);
            }
            if let Some(release) = &self.release {
                if end_of_stream {
                    self.started.notify_one();
                    timeout(DEADLINE, release.notified()).await?;
                }
            } else if !end_of_stream && body.as_ref().is_some_and(|body| !body.is_empty()) {
                self.started.notify_one();
            }
            Ok(FilterAction::Continue)
        }
    }

    /// Start the filter fixture with an acknowledgment for its first body read.
    fn start_upload_proxy(
        backend_port: u16,
        idle: Option<Duration>,
        max_connections: u16,
    ) -> (ProxyGuard, Arc<Notify>) {
        upload_proxy(backend_port, idle, max_connections, None)
    }

    /// Choose which body hook the fixture signals to the test.
    fn upload_proxy(
        backend_port: u16,
        idle: Option<Duration>,
        max_connections: u16,
        release: Option<Arc<Notify>>,
    ) -> (ProxyGuard, Arc<Notify>) {
        let started = Arc::new(Notify::new());
        let signal = Arc::clone(&started);
        let mut registry = FilterRegistry::with_builtins();
        registry
            .register(
                "upload_started",
                FilterFactory::Http(Arc::new(move |_| {
                    Ok(Box::new(UploadStarted {
                        started: Arc::clone(&signal),
                        release: release.clone(),
                    }))
                })),
            )
            .expect("register the test body filter");
        let proxy = start_proxy_with_registry(&config(backend_port, idle, max_connections), &registry);
        (proxy, started)
    }

    /// Configure the body inspector and echo backend on an H2-capable listener.
    fn config(backend_port: u16, idle: Option<Duration>, max_connections: u16) -> Config {
        let port = free_port();
        let read_timeout = idle.map_or_else(String::new, |idle| {
            format!("    downstream_read_timeout_ms: {}\n", idle.as_millis())
        });
        Config::from_yaml(&format!(
            r#"
listeners:
  - name: default
    address: "127.0.0.1:{port}"
    max_connections: {max_connections}
{read_timeout}    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: upload_started
      - filter: router
        routes:
          - path_prefix: "/"
            cluster: backend
      - filter: load_balancer
        clusters:
          - name: backend
            endpoints:
              - "127.0.0.1:{backend_port}"
insecure_options:
  allow_private_endpoints: true
"#
        ))
        .expect("valid pre-read test config")
    }

    /// Open and drive one loopback HTTP/2 connection for the life of the test runtime.
    async fn connect(address: &str) -> SendRequest<Bytes> {
        let tcp = tokio::net::TcpStream::connect(address).await.expect("connect to proxy");
        let (client, connection) = h2::client::handshake(tcp).await.expect("H2 client handshake");
        drop(tokio::spawn(connection));
        client.ready().await.expect("H2 client ready")
    }

    /// Send a positive Content-Length without ending the request stream.
    fn open_upload(client: &mut SendRequest<Bytes>) -> (ResponseFuture, h2::SendStream<Bytes>) {
        let payload = br#"{"model":"hello"}"#;
        let request = http::Request::post("http://localhost/upload")
            .header("content-type", "application/json")
            .header("content-length", payload.len())
            .body(())
            .expect("valid upload request");
        client.send_request(request, false).expect("start H2 upload")
    }

    /// Start a small JSON upload and wait for the proxy to consume the first chunk.
    async fn partial_upload(
        client: &mut SendRequest<Bytes>,
        started: &Notify,
    ) -> (ResponseFuture, h2::SendStream<Bytes>) {
        let (mut response, mut upload) = open_upload(client);
        upload
            .send_data(Bytes::from_static(br#"{"model":"hel"#), false)
            .expect("send first upload chunk");
        tokio::select! {
            result = &mut response => panic!("upload ended before the proxy consumed the first chunk: {result:?}"),
            () = started.notified() => {},
        }
        (response, upload)
    }

    /// Consume a response and check its status, body and end-of-stream.
    async fn assert_response(response: ResponseFuture, status: u16, expected_body: &[u8]) {
        let mut body = Vec::new();
        let observed = read_h2_response(response.await, 256, |part| {
            body.extend_from_slice(part);
            Ok(())
        })
        .await;
        assert_eq!(observed.status, Some(status), "{observed:?}");
        assert!(observed.end_stream, "{observed:?}");
        assert_eq!(
            body, expected_body,
            "the response body must match the completed exchange"
        );
    }

    /// Send a small request on a sibling stream and return its status.
    async fn probe(client: &mut SendRequest<Bytes>) -> u16 {
        std::future::poll_fn(|context| client.poll_ready(context))
            .await
            .expect("H2 client ready for sibling");
        let request = http::Request::get("http://localhost/probe")
            .body(())
            .expect("valid probe request");
        let (response, _) = client.send_request(request, true).expect("send sibling request");
        response.await.expect("sibling response").status().as_u16()
    }

    /// Wait for the permit transition without assuming when another stream runs.
    async fn wait_for_capacity(client: &mut SendRequest<Bytes>) {
        loop {
            let status = probe(client).await;
            if status == 200 {
                return;
            }
            assert_eq!(status, 503, "unexpected status while waiting for capacity");
            sleep(Duration::from_millis(10)).await;
        }
    }
}
