// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! The downstream connection addresses HTTP filters read.
//!
//! A filter sees the connection's client and local socket addresses, so the
//! client port tells apart connections that share an IP, as every client of
//! a loopback listener does. The probe filter reports both addresses in
//! response headers, which the tests compare with the client socket's own
//! view of the connection.

use std::{
    net::{SocketAddr, TcpStream},
    time::Duration,
};

use praxis_core::config::Config;
use praxis_filter::{FilterAction, FilterError, HttpFilter, HttpFilterContext};
use praxis_test_utils::{
    custom_filter_yaml, free_port, http_send_on_connection, parse_header, parse_status, registry_with,
    start_echo_backend, start_proxy_with_registry,
};

/// Name the probe filter is registered under.
const PROBE: &str = "test_downstream_addrs";

/// Response header carrying the client socket address the filter saw.
const CLIENT_HEADER: &str = "x-test-client-socket";

/// Response header carrying the local socket address the filter saw.
const LOCAL_HEADER: &str = "x-test-local-socket";

/// A keep-alive request the echo backend answers.
const REQUEST: &str = "GET /echo HTTP/1.1\r\nHost: localhost\r\n\r\n";

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn a_filter_sees_the_connections_client_and_local_addresses() {
    let backend = start_echo_backend();
    let config = Config::from_yaml(&custom_filter_yaml(free_port(), backend.port(), PROBE)).unwrap();
    let proxy = start_proxy_with_registry(&config, &registry_with(PROBE, || Box::new(AddrProbe)));

    let mut client = connect(proxy.addr());
    let raw = http_send_on_connection(&mut client, REQUEST);

    assert_eq!(parse_status(&raw), 200, "the probed request is proxied");
    assert_eq!(
        reported(&raw, CLIENT_HEADER),
        client.local_addr().unwrap(),
        "the filter sees the client's address and ephemeral port"
    );
    assert_eq!(
        reported(&raw, LOCAL_HEADER),
        client.peer_addr().unwrap(),
        "the filter sees the address and port the client dialed"
    );
}

#[test]
fn the_client_port_tells_apart_connections_from_one_ip() {
    let backend = start_echo_backend();
    let config = Config::from_yaml(&custom_filter_yaml(free_port(), backend.port(), PROBE)).unwrap();
    let proxy = start_proxy_with_registry(&config, &registry_with(PROBE, || Box::new(AddrProbe)));

    let mut first = connect(proxy.addr());
    let mut second = connect(proxy.addr());
    let one = reported(&http_send_on_connection(&mut first, REQUEST), CLIENT_HEADER);
    let again = reported(&http_send_on_connection(&mut first, REQUEST), CLIENT_HEADER);
    let other = reported(&http_send_on_connection(&mut second, REQUEST), CLIENT_HEADER);

    assert_eq!(one, again, "requests on one connection report its port");
    assert_eq!(one.ip(), other.ip(), "both connections come from loopback");
    assert_ne!(one.port(), other.port(), "each connection reports its own port");
}

/// The tunnel path records the addresses too. Only Pingora serves CONNECT.
#[cfg(all(feature = "pingora", feature = "forward-proxy"))]
#[test]
fn a_filter_on_a_connect_sees_the_client_port() {
    use std::io::{Read as _, Write as _};

    let destination_port = free_port();
    let yaml = format!(
        r#"
listeners:
  - name: egress
    address: "127.0.0.1:{proxy_port}"
    filter_chains: [egress]
    forward_proxy:
      enabled: true
      allow_destinations:
        - host: localhost
          port: {destination_port}
filter_chains:
  - name: egress
    filters:
      - filter: {PROBE}
insecure_options:
  allow_private_upstreams: true
"#,
        proxy_port = free_port(),
    );
    let config = Config::from_yaml(&yaml).unwrap();
    let proxy =
        praxis_test_utils::start_full_proxy_with_registry(&config, &registry_with(PROBE, || Box::new(AddrProbe)));
    praxis_test_utils::wait_for_tcp(proxy.addr());

    let mut client = connect(proxy.addr());
    let target = format!("localhost:{destination_port}");
    write!(client, "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").unwrap();
    let mut raw = String::new();
    let _read = client.read_to_string(&mut raw);

    assert_eq!(parse_status(&raw), 403, "the probe answers the CONNECT itself");
    assert_eq!(
        reported(&raw, CLIENT_HEADER),
        client.local_addr().unwrap(),
        "a CONNECT's filters see the client's port"
    );
    assert_eq!(
        reported(&raw, LOCAL_HEADER),
        client.peer_addr().unwrap(),
        "and the address the client dialed"
    );
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// Reports the connection addresses it sees: on the response of a proxied
/// request, or on the refusal it answers a CONNECT with.
struct AddrProbe;

#[async_trait::async_trait]
impl HttpFilter for AddrProbe {
    fn name(&self) -> &'static str {
        PROBE
    }

    async fn on_request(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        if ctx.request.method != http::Method::CONNECT {
            return Ok(FilterAction::Continue);
        }
        Ok(FilterAction::Reject(
            praxis_filter::Rejection::status(403)
                .with_header(CLIENT_HEADER, display(ctx.client_socket_addr))
                .with_header(LOCAL_HEADER, display(ctx.local_socket_addr)),
        ))
    }

    async fn on_response(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        let client = display(ctx.client_socket_addr);
        let local = display(ctx.local_socket_addr);
        if let Some(response) = ctx.response_header.as_mut() {
            response.headers.insert(CLIENT_HEADER, client.parse().unwrap());
            response.headers.insert(LOCAL_HEADER, local.parse().unwrap());
            ctx.response_headers_modified = true;
        }
        Ok(FilterAction::Continue)
    }
}

/// `addr` as a header value, `none` when the context has none.
fn display(addr: Option<SocketAddr>) -> String {
    addr.map_or_else(|| "none".to_owned(), |addr| addr.to_string())
}

/// Open a client connection to `proxy`.
fn connect(proxy: &str) -> TcpStream {
    let stream = TcpStream::connect(proxy).expect("connect to proxy");
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    stream
}

/// The socket address a probe header reports.
fn reported(raw: &str, header: &str) -> SocketAddr {
    let value = parse_header(raw, header).unwrap_or_else(|| panic!("{header} missing from {raw:?}"));
    value
        .parse()
        .unwrap_or_else(|_| panic!("{header} is not a socket address: {value}"))
}
