// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Simple fixed-response and routed backends.

use std::{
    io::{Read as _, Write as _},
    net::{IpAddr, TcpStream},
    time::Duration,
};

use praxis_core::config::{
    AdminConfig, BodyLimitsConfig, Cluster, Config, Endpoint, FailureMode, FilterChainConfig, FilterEntry,
    InsecureOptions, Listener, MetricsConfig, ProtocolKind, RuntimeConfig, TelemetryConfig,
};

use super::specialized::{
    BackendGuard, read_until_headers_complete, spawn_tcp_server, spawn_tcp_server_on_with_shutdown,
    spawn_tcp_server_with_shutdown,
};

// -----------------------------------------------------------------------------
// Backend
// -----------------------------------------------------------------------------

/// A HTTP backend for testing.
pub struct Backend {
    /// HTTP status code to return.
    status: u16,

    /// Response body content.
    body: String,

    /// Extra response headers as `(name, value)` pairs.
    headers: Vec<(String, String)>,
}

impl Backend {
    /// Create a backend returning a fixed 200 response.
    pub fn fixed(body: &str) -> Self {
        Self {
            status: 200,
            body: body.to_owned(),
            headers: Vec::new(),
        }
    }

    /// Create a backend returning a custom status and body.
    pub fn status(code: u16, body: &str) -> Self {
        Self {
            status: code,
            body: body.to_owned(),
            headers: Vec::new(),
        }
    }

    /// Create a backend returning a chunked transfer-encoded response
    /// where each entry becomes a separate chunk.
    pub fn chunked(chunks: Vec<String>) -> ChunkedBackend {
        ChunkedBackend {
            chunks,
            headers: Vec::new(),
            chunk_delay: None,
        }
    }

    /// Add a response header.
    #[must_use]
    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }

    /// Start the backend and return the port.
    ///
    /// # Panics
    ///
    /// Panics if the server fails to bind or accept connections.
    pub fn start(self) -> u16 {
        let status = self.status;
        let reason = reason_phrase(status);
        let body = self.body;
        let headers = self.headers;

        spawn_tcp_server(move |mut stream| {
            stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let _headers = read_until_headers_complete(&mut stream);

            let mut resp = format!(
                "HTTP/1.1 {status} {reason}\r\n\
                 Content-Length: {}\r\n\
                 Connection: close\r\n\
                 Server: praxis-test-backend\r\n",
                body.len()
            );
            for (name, value) in &headers {
                use std::fmt::Write as _;
                let _written = write!(resp, "{name}: {value}\r\n");
            }
            resp.push_str("\r\n");
            resp.push_str(&body);
            let _sent = stream.write_all(resp.as_bytes());
        })
    }

    /// Start the backend and return a [`BackendGuard`] that
    /// shuts down the listener thread when dropped.
    ///
    /// # Panics
    ///
    /// Panics if the server fails to bind.
    pub fn start_with_shutdown(self) -> BackendGuard {
        spawn_tcp_server_with_shutdown(self.into_handler())
    }

    /// Like [`Backend::start_with_shutdown`], listening on `ip`.
    ///
    /// # Panics
    ///
    /// Panics if the server fails to bind.
    pub fn start_on_with_shutdown(self, ip: IpAddr) -> BackendGuard {
        spawn_tcp_server_on_with_shutdown(ip, self.into_handler())
    }

    /// The connection handler serving this backend's response.
    fn into_handler(self) -> impl Fn(TcpStream) + Send + Clone + 'static {
        let status = self.status;
        let reason = reason_phrase(status);
        let body = self.body;
        let headers = self.headers;

        move |mut stream: TcpStream| {
            stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let _headers = read_until_headers_complete(&mut stream);

            let mut resp = format!(
                "HTTP/1.1 {status} {reason}\r\n\
                 Content-Length: {}\r\n\
                 Connection: close\r\n\
                 Server: praxis-test-backend\r\n",
                body.len()
            );
            for (name, value) in &headers {
                use std::fmt::Write as _;
                let _written = write!(resp, "{name}: {value}\r\n");
            }
            resp.push_str("\r\n");
            resp.push_str(&body);
            let _sent = stream.write_all(resp.as_bytes());
        }
    }
}

// -----------------------------------------------------------------------------
// ChunkedBackend
// -----------------------------------------------------------------------------

/// A backend that sends a chunked transfer-encoded response.
pub struct ChunkedBackend {
    /// Response body chunks.
    chunks: Vec<String>,

    /// Extra response headers as `(name, value)` pairs.
    headers: Vec<(String, String)>,

    /// Optional delay written before each chunk, simulating a slow-drip
    /// streaming upstream.
    chunk_delay: Option<Duration>,
}

impl ChunkedBackend {
    /// Add a response header.
    #[must_use]
    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }

    /// Sleep `delay` before writing each chunk, simulating a slow-drip
    /// streaming upstream that never idles out.
    #[must_use]
    pub fn chunk_delay(mut self, delay: Duration) -> Self {
        self.chunk_delay = Some(delay);
        self
    }

    /// Start the backend and return a [`BackendGuard`].
    ///
    /// # Panics
    ///
    /// Panics if the server fails to bind.
    pub fn start_with_shutdown(self) -> BackendGuard {
        let chunks = self.chunks;
        let headers = self.headers;
        let chunk_delay = self.chunk_delay;

        spawn_tcp_server_with_shutdown(move |mut stream| {
            stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let _headers = read_until_headers_complete(&mut stream);

            let _sent = stream.write_all(build_chunked_response_header(&headers).as_bytes());
            let _flushed = stream.flush();

            for chunk in &chunks {
                if let Some(delay) = chunk_delay {
                    std::thread::sleep(delay);
                }
                let hex_len = format!("{:x}\r\n", chunk.len());
                let _sent = stream.write_all(hex_len.as_bytes());
                let _sent = stream.write_all(chunk.as_bytes());
                let _sent = stream.write_all(b"\r\n");
                if stream.flush().is_err() {
                    // Client (proxy) closed the stream — e.g. it hit the
                    // stream-duration cap. Stop dripping.
                    return;
                }
            }

            let _sent = stream.write_all(b"0\r\n\r\n");
            let _flushed = stream.flush();
        })
    }
}

/// Build the chunked-response header block (status line, framing headers, and
/// any extra `headers`) terminated by the blank line.
fn build_chunked_response_header(headers: &[(String, String)]) -> String {
    let mut resp =
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\nServer: praxis-test-backend\r\n"
            .to_owned();
    for (name, value) in headers {
        use std::fmt::Write as _;
        let _written = write!(resp, "{name}: {value}\r\n");
    }
    resp.push_str("\r\n");
    resp
}

// -----------------------------------------------------------------------------
// RoutedBackend
// -----------------------------------------------------------------------------

/// Builder for a route-based mock backend.
#[derive(Default)]
pub struct RoutedBackend {
    /// Route entries in match order.
    routes: Vec<RoutedEntry>,
}

/// A single route entry for a [`RoutedBackend`], mapping a
/// path prefix to a fixed response.
///
/// [`RoutedBackend`]: crate::net::backend::RoutedBackend
struct RoutedEntry {
    /// URL path prefix to match (e.g. `"/api"`).
    path_prefix: String,

    /// HTTP status code to return.
    status: u16,

    /// Response body content.
    body: String,

    /// Extra response headers as `(name, value)` pairs.
    headers: Vec<(String, String)>,
}

impl RoutedBackend {
    /// Create a new routed backend builder.
    pub fn new() -> Self {
        Self { routes: vec![] }
    }

    /// Add a route returning a fixed response.
    #[must_use]
    pub fn route(mut self, path_prefix: &str, status: u16, body: &str) -> Self {
        self.routes.push(RoutedEntry {
            path_prefix: path_prefix.to_owned(),
            status,
            body: body.to_owned(),
            headers: Vec::new(),
        });
        self
    }

    /// Add a route with custom response headers.
    #[must_use]
    pub fn route_with_headers(
        mut self,
        path_prefix: &str,
        status: u16,
        body: &str,
        headers: Vec<(&str, &str)>,
    ) -> Self {
        self.routes.push(RoutedEntry {
            path_prefix: path_prefix.to_owned(),
            status,
            body: body.to_owned(),
            headers: headers.into_iter().map(|(k, v)| (k.to_owned(), v.to_owned())).collect(),
        });
        self
    }

    /// Start the backend and return the port.
    pub fn start(self) -> u16 {
        let config = build_routed_config("127.0.0.1:0", &self.routes);
        start_server(config)
    }
}

// -----------------------------------------------------------------------------
// IPv6 Backend
// -----------------------------------------------------------------------------

/// Spawn a raw TCP backend on `[::1]` that returns a fixed
/// HTTP response body. Returns the port.
///
/// # Panics
///
/// Panics if binding to `[::1]:0` fails.
pub fn start_backend_v6(body: &str) -> u16 {
    let (listener, port) = crate::net::port::bind_unique_port_on(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST));
    let body = body.to_owned();

    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let body = body.clone();
            std::thread::spawn(move || {
                handle_v6_connection(stream, &body);
            });
        }
    });

    port
}

/// Handle a single IPv6 TCP connection: read request headers,
/// write a minimal HTTP 200 response.
fn handle_v6_connection(mut stream: TcpStream, body: &str) {
    drop(stream.set_read_timeout(Some(Duration::from_secs(5))));
    let mut buf = [0_u8; 4096];
    let _bytes = stream.read(&mut buf);
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _sent = stream.write_all(response.as_bytes());
}

/// Start a mock HTTP backend returning a fixed body.
pub fn start_backend(body: &str) -> u16 {
    Backend::fixed(body).start()
}

/// Start a mock HTTP backend returning a fixed body,
/// with a [`BackendGuard`] that shuts down the listener
/// thread when dropped.
pub fn start_backend_with_shutdown(body: &str) -> BackendGuard {
    Backend::fixed(body).start_with_shutdown()
}

// -----------------------------------------------------------------------------
// Config Builders
// -----------------------------------------------------------------------------

/// Map an HTTP status code to its reason phrase.
pub(super) fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        413 => "Content Too Large",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        508 => "Loop Detected",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Unknown",
    }
}

/// Build a [`Config`] with conditional `static_response`
/// filters for each route, plus dummy clusters.
///
/// [`Config`]: praxis_core::config::Config
fn build_routed_config(address: &str, routes: &[RoutedEntry]) -> Config {
    let mut cluster_configs = Vec::new();
    let mut chain_filters = Vec::new();

    for (i, entry) in routes.iter().enumerate() {
        let cluster_name = format!("route-{i}");
        let (cluster, filter) = build_route_entry(entry, &cluster_name);
        cluster_configs.push(cluster);
        chain_filters.push(filter);
    }

    build_config(address, cluster_configs, chain_filters)
}

/// Build a cluster/filter pair from a [`RoutedEntry`].
fn build_route_entry(entry: &RoutedEntry, cluster_name: &str) -> (Cluster, FilterEntry) {
    let cluster = build_dummy_cluster(cluster_name);
    let filter = build_static_response_filter(entry);
    (cluster, filter)
}

/// Build a dummy cluster pointing at a placeholder address.
fn build_dummy_cluster(cluster_name: &str) -> Cluster {
    Cluster::with_defaults(cluster_name, vec![Endpoint::Simple("127.0.0.1:1".to_owned())])
}

/// Build a `static_response` filter entry from a [`RoutedEntry`].
fn build_static_response_filter(entry: &RoutedEntry) -> FilterEntry {
    let mut headers = vec![header_value("Server", "praxis-test-backend")];
    for (k, v) in &entry.headers {
        headers.push(header_value(k, v));
    }

    let conditions = if entry.path_prefix == "/" {
        vec![]
    } else {
        let mut cond = serde_yaml::Mapping::new();
        let mut when = serde_yaml::Mapping::new();
        when.insert("path_prefix".into(), entry.path_prefix.clone().into());
        cond.insert("when".into(), serde_yaml::Value::Mapping(when));
        vec![serde_yaml::from_value(serde_yaml::Value::Mapping(cond)).expect("valid condition")]
    };

    let mut filter_config = serde_yaml::Mapping::new();
    filter_config.insert("filter".into(), "static_response".into());
    filter_config.insert("status".into(), entry.status.into());
    filter_config.insert("headers".into(), serde_yaml::Value::Sequence(headers));
    filter_config.insert("body".into(), entry.body.clone().into());

    FilterEntry {
        branch_chains: None,
        filter_type: "static_response".to_owned(),
        conditions,
        config: serde_yaml::Value::Mapping(filter_config),
        failure_mode: FailureMode::default(),
        name: None,
        response_conditions: vec![],
    }
}

/// Assemble a [`Config`] from parts.
fn build_config(address: &str, clusters: Vec<Cluster>, filters: Vec<FilterEntry>) -> Config {
    Config {
        admin: AdminConfig::default(),
        body_limits: BodyLimitsConfig::default(),
        clusters,
        filter_chains: vec![FilterChainConfig {
            name: "backend".to_owned(),
            conditions: Vec::new(),
            filters,
        }],
        insecure_options: InsecureOptions::default(),
        jobs: None,
        listeners: vec![backend_listener(address)],
        metrics: MetricsConfig::default(),
        runtime: RuntimeConfig::default(),
        shutdown_drain_delay_secs: 0,
        shutdown_timeout_secs: 5,
        telemetry: TelemetryConfig::default(),
    }
}

/// Build the HTTP listener for the test backend chain.
fn backend_listener(address: &str) -> Listener {
    Listener {
        upgrade_policy: None,
        path_normalization: None,
        escaped_slashes: None,
        address: address.to_owned(),
        cluster: None,
        http1_only: false,
        downstream_keepalive_timeout_ms: None,
        downstream_read_timeout_ms: None,
        filter_chains: vec!["backend".to_owned()],
        forward_proxy: None,
        job_queue: None,
        max_connections: None,
        name: "backend".to_owned(),
        protocol: ProtocolKind::default(),
        tcp_session_timeout_ms: None,
        tcp_max_duration_secs: None,
        tls: None,
        upstream: None,
    }
}

/// Build a YAML header mapping with `name` and `value` keys.
fn header_value(name: &str, value: &str) -> serde_yaml::Value {
    let mut m = serde_yaml::Mapping::new();
    m.insert("name".into(), name.into());
    m.insert("value".into(), value.into());
    serde_yaml::Value::Mapping(m)
}

/// Start a Praxis server in a background thread and return the port it bound to.
fn start_server(mut config: Config) -> u16 {
    let port = crate::net::port::free_port();
    let addr = format!("127.0.0.1:{port}");

    for l in &mut config.listeners {
        if l.address == "127.0.0.1:0" {
            l.address.clone_from(&addr);
        }
    }

    crate::proxy::spawn_process_lifetime_server(config, None, None, &addr);
    port
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::*;

    #[test]
    #[expect(clippy::too_many_lines, reason = "child process and routed startup-error assertions")]
    fn routed_backend_startup_failure_does_not_exit_parent() {
        const CHILD: &str = "PRAXIS_ROUTED_STARTUP_FAILURE_CHILD";
        if let Some(sentinel) = std::env::var_os(CHILD) {
            let backend = RoutedBackend::new().route("/", 200, "ok");
            let mut config = build_routed_config("127.0.0.1:0", &backend.routes);
            config.insecure_options.allow_root = true;
            config.listeners[0].tls = Some(
                serde_yaml::from_str(
                    "certificates:\n  - cert_path: /nonexistent/praxis-test-cert.pem\n    key_path: /nonexistent/praxis-test-key.pem",
                )
                .expect("parse valid TLS config"),
            );
            let Err(failure) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| start_server(config))) else {
                panic!("startup must fail");
            };
            let message = failure
                .downcast_ref::<String>()
                .map(String::as_str)
                .or_else(|| failure.downcast_ref::<&str>().copied())
                .expect("panic text");
            assert!(
                message.contains("server failed before readiness"),
                "the routed fixture must return its startup error: {message}"
            );
            std::fs::write(sentinel, b"returned").expect("completion sentinel");
            return;
        }

        let directory = tempfile::tempdir().expect("sentinel directory");
        let sentinel = directory.path().join("completed");
        let output = Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--exact",
                "net::backend::simple::tests::routed_backend_startup_failure_does_not_exit_parent",
            ])
            .env(CHILD, &sentinel)
            .output()
            .expect("run child test executable");
        assert!(
            output.status.success(),
            "child failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(std::fs::read(sentinel).expect("child completion sentinel"), b"returned");
    }
}
