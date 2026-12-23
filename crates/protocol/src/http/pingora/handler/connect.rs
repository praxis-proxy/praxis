// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! HTTP CONNECT handling for forward-proxy listeners.
//!
//! A listener with `forward_proxy.enabled: true` routes `CONNECT
//! host:port` requests here instead of the reverse-proxy request path.
//! The filter pipeline runs first (so `ip_acl`, `policy`, and conditions
//! apply to the tunnel request), its body filters getting the end of the
//! CONNECT's empty body as on any bodyless request; then the destination
//! rules and the private-IP guard decide the dial, and the tunnel relays raw
//! bytes, which no body filter sees, with idle and duration limits.
//!
//! Non-CONNECT requests keep using the reverse-proxy pipeline, with one
//! forward-proxy addition: an HTTP/1 absolute-form request
//! (`GET http://host/path`, what `HTTP_PROXY` clients send for `http://`
//! URLs) is gated by the same destination rules and then forwarded to
//! its origin. Origin-form requests are reverse-proxied as before.

mod tunnel;

use std::{
    collections::BTreeSet,
    sync::Arc,
    time::{Duration, Instant},
};

use pingora_proxy::Session;
use praxis_core::{
    ProxyError,
    config::ForwardProxyConfig,
    connectivity::{
        ConnectionOptions, Upstream,
        dial::{DialPlan, order_candidates},
        is_private_upstream_ip,
        peer::resolve_client_host,
    },
};
use praxis_filter::{FilterAction, FilterMetadata, FilterPipeline, Rejection, Request};
use praxis_tls::{CachedClusterTls, ClusterTls, SniMatcher};
use tracing::{Instrument as _, debug, info, warn};
use tunnel::{TunnelCloseReason, TunnelStats, pump};

use super::{
    HttpHandlerOptions,
    inbound_admission::admit_inbound_session,
    request_body_filter::run_request_body,
    request_filter::{
        header_mutations::apply_pre_read_mutations_to_request,
        pipeline::{PipelineResult, run_pipeline},
        request_head,
        request_utils::{create_request_span, record_session_addrs, snapshot_for_early_exit},
        stream_buffer::{PreReadPass, PreReadStop},
        terminal_responses::{run_streaming_terminal_response, run_terminal_response},
    },
    response_filter::run_response_filters,
};
use crate::{
    http::pingora::{
        context::PingoraRequestCtx,
        convert::send_rejection_for,
        metrics::{
            ERROR_TYPE_DOWNSTREAM, ERROR_TYPE_FILTER_REJECT, ERROR_TYPE_INTERNAL, ERROR_TYPE_UPSTREAM_PROTOCOL,
            ERROR_TYPE_UPSTREAM_UNAVAILABLE,
        },
    },
    tcp::proxy::{UPSTREAM_CONNECT_TIMEOUT, connect_resolved, find_private_addr},
};

/// Status for a filter's 2xx answer to a CONNECT.
///
/// A 2xx to CONNECT tells the client its tunnel is open, but a filter's
/// answer opens no tunnel; the client would treat the response body as
/// destination bytes. A filter that approves the CONNECT continues instead.
const CONNECT_SUCCESS_REFUSED: u16 = 502;

/// Default port for `http` absolute-form destinations.
const HTTP_PORT: u16 = 80;

/// Default port for `https` absolute-form destinations.
const HTTPS_PORT: u16 = 443;

// -----------------------------------------------------------------------------
// ForwardProxyRuntime
// -----------------------------------------------------------------------------

/// Per-listener forward-proxy runtime state.
///
/// Built once from the validated [`ForwardProxyConfig`] when the handler
/// loads; holds the pre-built destination matcher so each CONNECT pays
/// only a lookup.
pub(super) struct ForwardProxyRuntime {
    /// Whether the destination rules are empty: every destination is
    /// allowed and egress control rests on the listener's filters.
    allow_all: bool,

    /// Host-to-ports destination matcher.
    matcher: SniMatcher<Vec<u16>>,

    /// IP-literal destinations the rules list, each with its port.
    addresses: BTreeSet<std::net::SocketAddr>,

    /// How long the tunnel may stay idle before closing, and the read and
    /// write timeout toward the destination an absolute-form request is
    /// forwarded to when no pipeline-selected upstream takes it.
    idle_timeout: Duration,

    /// Hard cap on total tunnel duration.
    max_duration: Option<Duration>,

    /// Whether private/reserved IPs may be dialed
    /// (`insecure_options.allow_private_upstreams`).
    allow_private_upstreams: bool,
}

impl ForwardProxyRuntime {
    /// Build the runtime from validated configuration.
    ///
    /// The block is validated again here, listed addresses included: a
    /// config built in code skips the checks deserialization and
    /// [`Config::validate`] run, and a listed address skips the
    /// private-address guard, so a listed loopback or metadata address needs
    /// [`HttpHandlerOptions::allow_private_endpoints`] here too.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError`] when the block fails
    /// [`ForwardProxyConfig::validate`] or
    /// [`ForwardProxyConfig::validate_listed_addresses`]. A failed check
    /// fails the listener rather than silently allowing or dropping
    /// destinations.
    ///
    /// [`Config::validate`]: praxis_core::config::Config::validate
    pub(super) fn try_from_config(
        config: &ForwardProxyConfig,
        options: &HttpHandlerOptions,
    ) -> Result<Self, ProxyError> {
        config.validate()?;
        config.validate_listed_addresses(options.allow_private_endpoints)?;
        Ok(Self {
            allow_all: config.allow_destinations.is_empty(),
            matcher: config.destination_matcher()?,
            addresses: config.destination_addresses(),
            idle_timeout: Duration::from_millis(config.idle_timeout_ms),
            max_duration: config.max_duration_secs.map(Duration::from_secs),
            allow_private_upstreams: options.allow_private_upstreams,
        })
    }

    /// Whether `host`:`port` passes the destination rules.
    fn destination_allowed(&self, host: &str, port: u16) -> bool {
        self.allow_all
            || self.listed_address(host, port)
            || self
                .matcher
                .lookup(host)
                .is_some_and(|ports| ports.is_empty() || ports.contains(&port))
    }

    /// Whether `host`:`port` is an IP-literal destination the rules list.
    ///
    /// `host` is in canonical form (see [`destination`]), as the listed
    /// addresses are, so the comparison is exact.
    fn listed_address(&self, host: &str, port: u16) -> bool {
        host.parse::<std::net::IpAddr>()
            .is_ok_and(|ip| self.addresses.contains(&std::net::SocketAddr::new(ip, port)))
    }

    /// Whether `host`:`port` may be dialed at a private or reserved
    /// address.
    ///
    /// `insecure_options.allow_private_upstreams` allows every destination.
    /// Otherwise only an address the rules list does: the operator chose
    /// it, as with a cluster endpoint, and loading gated it with
    /// `insecure_options.allow_private_endpoints`. Every destination a
    /// client chooses, names included, still meets the guard.
    fn private_allowed(&self, host: &str, port: u16) -> bool {
        self.allow_private_upstreams || self.listed_address(host, port)
    }

    /// Whether `host` is an IP literal in a private or reserved range that
    /// the private-address guard refuses on `port`.
    ///
    /// The HTTP upstream resolver checks only names it resolves and trusts
    /// literals, which in reverse-proxy mode come from validated config.
    /// Forward-proxy destinations come from the client, so a literal is
    /// checked here, with the same ranges (IPv4-mapped and NAT64 forms
    /// included) the CONNECT dialer applies, and the same exemptions (see
    /// [`private_allowed`](Self::private_allowed)).
    fn private_literal_refused(&self, host: &str, port: u16) -> bool {
        !self.private_allowed(host, port)
            && host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| is_private_upstream_ip(&ip))
    }
}

// -----------------------------------------------------------------------------
// CONNECT Destination
// -----------------------------------------------------------------------------

/// A parsed authority-form CONNECT destination.
#[derive(Debug)]
struct ConnectDestination {
    /// Destination host in canonical form: a lowercase DNS name without a
    /// trailing dot, or a bracket-free IP literal.
    host: String,

    /// Destination port.
    port: u16,
}

/// Longest DNS label (RFC 1035 Section 2.3.4).
const MAX_DNS_LABEL_BYTES: usize = 63;

/// Longest DNS name, without the root dot (RFC 1035 Section 2.3.4).
const MAX_DNS_NAME_BYTES: usize = 253;

/// Parse an authority-form CONNECT target into host and port.
///
/// Authority-form requires a port (RFC 9112 Section 3.2.3), so a target
/// without one is malformed. IPv6 literals must be bracketed. Returns
/// `None` for a missing or malformed port, port 0, or a host that is
/// neither an IP literal nor a DNS name (see [`destination`]).
fn parse_destination(target: &str) -> Option<ConnectDestination> {
    let (host, port) = match target.strip_prefix('[') {
        Some(bracketed) => {
            let (host, tail) = bracketed.split_once(']')?;
            // Brackets hold only an IPv6 literal; `[blocked.example]` is no
            // name a filter and the gate would read alike.
            host.parse::<std::net::Ipv6Addr>().ok()?;
            (host, tail.strip_prefix(':')?)
        },
        None => target.split_once(':')?,
    };
    destination(host, port.parse::<u16>().ok()?)
}

/// Validate a parsed destination and put its host in canonical form.
///
/// The host must be an IP literal or a DNS name. Filters, the destination
/// rules, and the dialer all read one canonical form, so no spelling of a
/// host can satisfy one and evade another:
///
/// - a name is lowercased and loses one trailing root dot (`EXAMPLE.com`, `example.com.`);
/// - an IP literal is rewritten in its standard text form (RFC 5952 for IPv6: `2001:DB8:0:0:0:0:0:1` becomes
///   `2001:db8::1`), and an IPv4-mapped IPv6 address becomes plain IPv4 (`::ffff:93.184.216.34` becomes
///   `93.184.216.34`), since the dialer reaches the same host either way. NAT64 and IPv4-compatible addresses stay
///   IPv6: they are distinct destinations, routed as IPv6.
///
/// Returns `None` for port 0 or any other host.
fn destination(host: &str, port: u16) -> Option<ConnectDestination> {
    if port == 0 {
        return None;
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Some(ConnectDestination {
            host: praxis_core::connectivity::normalize_mapped_ipv4(ip).to_string(),
            port,
        });
    }
    let name = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    is_dns_name(&name).then_some(ConnectDestination { host: name, port })
}

/// Whether `name` is a DNS host name: dot-separated letter-digit-hyphen
/// labels (RFC 1123 Section 2.1), none empty or over 63 bytes.
///
/// A name whose last label starts with a digit is refused: the resolver
/// reads `10.1` or `0x7f.1` as an IPv4 address (`inet_aton`), so a filter
/// would see one spelling of an address while another is dialed. Every IP
/// destination must arrive as a canonical literal. Destination rules are
/// held to the same rule at config load.
fn is_dns_name(name: &str) -> bool {
    let valid_label = |label: &str| {
        (1..=MAX_DNS_LABEL_BYTES).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    };
    name.len() <= MAX_DNS_NAME_BYTES
        && name.split('.').all(valid_label)
        && !name
            .rsplit('.')
            .next()
            .is_some_and(|last| last.starts_with(|first: char| first.is_ascii_digit()))
}

/// Format the dial address, bracketing IPv6 literals.
fn dial_address(destination: &ConnectDestination) -> String {
    let ConnectDestination { host, port } = destination;
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// A destination host name made absolute, for the resolver.
///
/// The system resolver appends its search domains to a relative name, so
/// `api.internal` could reach `api.internal.corp.example`, a host the
/// destination rules never approved. A trailing dot stops that; the
/// canonical host never carries one.
fn absolute_name(host: &str) -> String {
    format!("{host}.")
}

/// Build the filter request and destination for a CONNECT target.
///
/// The URI is authority-form (`host:port`), not the `/` the session's
/// parsed URI reports for CONNECT, so filters see the real destination.
/// Both the URI and `Host` are rewritten to the canonical destination
/// rather than left as the client spelled them, so `policy` and conditions
/// (a `headers: {host: ...}` match included) judge exactly the host the
/// destination rules check and the proxy dials. The fork has already held
/// a present `Host` equal to the target, so this changes only its spelling;
/// an HTTP/1.0 CONNECT that omits `Host` gets one, so a `Host` condition
/// still meets it (admission has refused an HTTP/1.1 one without `Host`).
/// `Host` is rewritten on the session too, for the request span and logs.
/// Returns `None` for a non-UTF-8 or unparseable target.
fn connect_request(session: &mut Session) -> Option<(Request, ConnectDestination)> {
    let target = std::str::from_utf8(session.req_header().raw_path()).ok()?;
    let parsed = parse_destination(target)?;
    let authority = dial_address(&parsed);
    let header = session.req_header_mut();
    header.insert_header(http::header::HOST, authority.as_str()).ok()?;
    let uri = http::Uri::builder().authority(authority).build().ok()?;
    Some((
        Request {
            method: http::Method::CONNECT,
            uri,
            headers: header.headers.clone(),
        },
        parsed,
    ))
}

// -----------------------------------------------------------------------------
// CONNECT Handling
// -----------------------------------------------------------------------------

/// Handle one CONNECT request on a forward-proxy listener.
///
/// Returns `Ok(true)` when the request is fully served (rejection,
/// terminal response, or a completed tunnel), matching `request_filter`
/// semantics.
#[expect(
    clippy::large_stack_frames,
    reason = "session and pipeline state dominate the CONNECT lifecycle"
)]
pub(super) async fn handle(
    forward_proxy: &ForwardProxyRuntime,
    pipeline: &FilterPipeline,
    session: &mut Session,
    ctx: &mut PingoraRequestCtx,
) -> pingora_core::Result<bool> {
    if session.as_downstream().is_http2() {
        // HTTP/2 CONNECT (RFC 8441 extended CONNECT included) is out of
        // scope for the forward proxy.
        snapshot_for_early_exit(session, ctx);
        session
            .respond_error(http::StatusCode::NOT_IMPLEMENTED.as_u16())
            .await?;
        return Ok(true);
    }
    // The same admission as every other request: reserved headers and
    // ambiguous framing are refused before any filter can trust them.
    if let Some(rejection) = admit_inbound_session(session) {
        snapshot_for_early_exit(session, ctx);
        send_rejection_for(session, rejection, ctx).await;
        return Ok(true);
    }
    let Some((request, parsed)) = connect_request(session) else {
        snapshot_for_early_exit(session, ctx);
        session.respond_error(http::StatusCode::BAD_REQUEST.as_u16()).await?;
        return Ok(true);
    };
    prepare_context(pipeline, session, ctx);
    ctx.request_body_mode = pipeline.request_body_mode_for(&request);
    let span = ctx.request_span.clone();
    serve_connect(forward_proxy, pipeline, session, ctx, request, parsed)
        .instrument(span)
        .await
}

/// Record the request facts the filters and later phases (logging, metrics)
/// need.
fn prepare_context(pipeline: &FilterPipeline, session: &Session, ctx: &mut PingoraRequestCtx) {
    // The tunnel dials its own destination, never the cluster a route
    // selects for the CONNECT; a catch-all route matches it too.
    ctx.extensions.insert(praxis_filter::ClusterNotContacted);
    ctx.client_http_version = Some(session.req_header().version);
    record_session_addrs(session, ctx);
    let ssl_digest = session.digest().and_then(|digest| digest.ssl_digest.as_ref());
    ctx.downstream_tls = ssl_digest.is_some();
    ctx.peer_identity = ssl_digest
        .and_then(|digest| {
            (!digest.cert_digest.is_empty()).then(|| praxis_tls::TlsPeerIdentity {
                cert_digest: digest.cert_digest.clone(),
                organization: digest.organization.clone(),
                serial_number: digest.serial_number.clone(),
            })
        })
        .map(Arc::new);
    let caps = pipeline.body_capabilities();
    ctx.request_body_mode = caps.request_body_mode;
    ctx.response_body_mode = caps.response_body_mode;
    ctx.request_span = create_request_span(session, ctx);
}

/// Run the request pipeline, then establish the tunnel when it approves.
#[expect(
    clippy::large_stack_frames,
    reason = "request and session state across the pipeline await"
)]
#[expect(
    clippy::too_many_arguments,
    reason = "request lifecycle state threaded through the CONNECT path"
)]
async fn serve_connect(
    forward_proxy: &ForwardProxyRuntime,
    pipeline: &FilterPipeline,
    session: &mut Session,
    ctx: &mut PingoraRequestCtx,
    mut request: Request,
    parsed: ConnectDestination,
) -> pingora_core::Result<bool> {
    // The head phase runs first, as on every other request: a head hook may
    // refuse the CONNECT, and what it publishes (head_classifier's class,
    // trusted header sets) must reach the request pipeline.
    if prepare_request(pipeline, session, &mut request, ctx).await {
        return Ok(true);
    }
    let outcome = Box::pin(run_request_filters(pipeline, request, ctx)).await;
    if let Some(status) = outcome.as_ref().ok().and_then(|result| success_answer(&result.action)) {
        refuse_filter_success(session, ctx, status).await;
        return Ok(true);
    }
    match outcome {
        Err(error) => {
            tracing::error!(error = %error, "CONNECT filter pipeline error");
            ctx.stamp_error_type(ERROR_TYPE_INTERNAL);
            send_rejection_for(session, Rejection::status(500), ctx).await;
        },
        Ok(result) => match result.action {
            FilterAction::Reject(rejection) => refuse_connect(session, ctx, rejection).await,
            FilterAction::TerminalResponse(terminal) => {
                run_terminal_response(pipeline, session, ctx, *terminal).await;
            },
            FilterAction::StreamingTerminalResponse(terminal) => {
                run_streaming_terminal_response(pipeline, session, ctx, *terminal).await;
            },
            FilterAction::Continue | FilterAction::Release | FilterAction::BodyDone => {
                return open_tunnel(forward_proxy, pipeline, session, ctx, &parsed).await;
            },
        },
    }
    Ok(true)
}

/// Run the phases that precede the request filters, as on any request: the
/// request-head phase, then the pre-read of the CONNECT's empty body when
/// the pipeline buffers request bodies (see [`pre_read_empty_body`]).
///
/// Returns `true` when the CONNECT has been answered.
async fn prepare_request(
    pipeline: &FilterPipeline,
    session: &mut Session,
    request: &mut Request,
    ctx: &mut PingoraRequestCtx,
) -> bool {
    if request_head::prepare(pipeline, session, request, ctx).await {
        return true;
    }
    let Err(rejection) = Box::pin(pre_read_empty_body(pipeline, request, ctx)).await else {
        return false;
    };
    ctx.request_snapshot = Some(request.clone());
    send_rejection_for(session, rejection, ctx).await;
    true
}

/// Pre-read the CONNECT's empty request body when the pipeline buffers
/// request bodies.
///
/// The reverse path pre-reads a `StreamBuffer` body before the request
/// filters, so they run with the body filters' verdict and promotions. A
/// CONNECT has no body (RFC 9110 Section 9.3.6), so the pass ends at once;
/// nothing is read from the session, where the bytes after the CONNECT head
/// belong to the tunnel. Header mutations the body filters emit reach the
/// request the filters see.
async fn pre_read_empty_body(
    pipeline: &FilterPipeline,
    request: &mut Request,
    ctx: &mut PingoraRequestCtx,
) -> Result<(), Rejection> {
    let Some(mut pass) = PreReadPass::new(pipeline, pipeline.request_body_mode_for(request)) else {
        return Ok(());
    };
    match Box::pin(pass.feed(pipeline, ctx, request, None)).await {
        Ok(_ended) => {},
        Err(PreReadStop::Rejected(rejection)) => {
            ctx.stamp_error_type(ERROR_TYPE_FILTER_REJECT);
            return Err(rejection);
        },
        Err(PreReadStop::Filter(error)) => {
            tracing::error!(error = %error, "CONNECT body filter error during pre-read");
            ctx.stamp_error_type(ERROR_TYPE_INTERNAL);
            return Err(Rejection::status(500));
        },
    }
    let pre_read = pass.finish(pipeline, ctx);
    apply_pre_read_mutations_to_request(request, &pre_read.mutations);
    ctx.pre_read_mutations = pre_read.mutations;
    Ok(())
}

/// Run the request filters, then, when they approve, give the body filters
/// the end of the CONNECT's empty body before anything is dialed.
///
/// On the reverse path a bodyless request's body filters run once, at end
/// of stream, after the request filters, and a filter may decide there: an
/// entity-aware `policy` authorizes at that call. A CONNECT gets the same
/// call, which drains the pre-read instead when one ran. Tunnel bytes are
/// not the request body and never reach the body filters. A refusal from
/// the body filters becomes the outcome, answered like the request filters'.
async fn run_request_filters(
    pipeline: &FilterPipeline,
    request: Request,
    ctx: &mut PingoraRequestCtx,
) -> Result<PipelineResult, praxis_filter::FilterError> {
    let mut outcome = run_pipeline(pipeline, request, ctx).await;
    if let Ok(result) = &mut outcome
        && matches!(
            result.action,
            FilterAction::Continue | FilterAction::Release | FilterAction::BodyDone
        )
        && let Err(halt) = Box::pin(run_request_body(pipeline, &mut None, true, ctx)).await
    {
        tracing::debug!(reason = %halt.reason, "CONNECT request body filters refused the tunnel");
        result.action = FilterAction::Reject(halt.rejection.unwrap_or_else(|| Rejection::status(500)));
    }
    outcome
}

/// The status of a filter's 2xx answer to the CONNECT, if it gave one.
///
/// Every answering action counts: `static_response`, for one, answers
/// through [`FilterAction::Reject`].
fn success_answer(action: &FilterAction) -> Option<u16> {
    let status = match action {
        FilterAction::Reject(rejection) => rejection.status,
        FilterAction::TerminalResponse(terminal) => terminal.status,
        FilterAction::StreamingTerminalResponse(terminal) => terminal.status,
        FilterAction::Continue | FilterAction::Release | FilterAction::BodyDone => return None,
    };
    is_success(status).then_some(status)
}

/// Whether `status` is a 2xx, which to CONNECT means "tunnel established".
fn is_success(status: u16) -> bool {
    (200..300).contains(&status)
}

/// Answer a filter's 2xx response to a CONNECT with an error instead.
///
/// The filter's response would tell the client a tunnel is open when none
/// is (see [`CONNECT_SUCCESS_REFUSED`]), so its body is dropped.
async fn refuse_filter_success(session: &mut Session, ctx: &mut PingoraRequestCtx, status: u16) {
    warn!(
        status,
        "filter answered CONNECT with a 2xx, which would claim an unopened tunnel"
    );
    ctx.stamp_error_type(ERROR_TYPE_INTERNAL);
    send_rejection_for(session, Rejection::status(CONNECT_SUCCESS_REFUSED), ctx).await;
}

/// Refuse a terminal answer to a CONNECT that the response filters made a 2xx.
///
/// The request-phase check ([`success_answer`]) cannot see a response filter
/// rewrite a 4xx answer to a 2xx, or reject with one. Either would claim a
/// tunnel no one opened (see [`CONNECT_SUCCESS_REFUSED`]), so the outcome is
/// replaced by a rejection. Anything else, and any other method, passes
/// through.
pub(in crate::http) fn refuse_unopened_tunnel(
    ctx: &mut PingoraRequestCtx,
    outcome: Result<praxis_filter::Response, Rejection>,
) -> Result<praxis_filter::Response, Rejection> {
    let is_connect = ctx
        .request_snapshot
        .as_ref()
        .is_some_and(|request| request.method == http::Method::CONNECT);
    let status = match &outcome {
        Ok(response) => response.status.as_u16(),
        Err(rejection) => rejection.status,
    };
    if !is_connect || !is_success(status) {
        return outcome;
    }
    warn!(
        status,
        "response filter made a CONNECT terminal answer a 2xx, which would claim an unopened tunnel"
    );
    ctx.stamp_error_type(ERROR_TYPE_INTERNAL);
    Err(Rejection::status(CONNECT_SUCCESS_REFUSED))
}

/// The refusal a CONNECT is sent in place of `rejection`.
///
/// Every local refusal of a CONNECT passes through here as it is sent, in
/// plain HTTP (`send_rejection_for` calls it), whichever phase refused: the
/// head and body phases included, which no earlier check sees. A 2xx would
/// claim the tunnel being refused (see [`CONNECT_SUCCESS_REFUSED`]), so it
/// is replaced, without its body; any other status passes through.
pub(in crate::http) fn connect_refusal(ctx: &mut PingoraRequestCtx, rejection: Rejection) -> Rejection {
    if !is_success(rejection.status) {
        return rejection;
    }
    warn!(
        status = rejection.status,
        "CONNECT refused with a 2xx, which would claim an unopened tunnel"
    );
    ctx.stamp_error_type(ERROR_TYPE_INTERNAL);
    Rejection::status(CONNECT_SUCCESS_REFUSED)
}

/// Answer the CONNECT with a filter's rejection.
async fn refuse_connect(session: &mut Session, ctx: &mut PingoraRequestCtx, rejection: Rejection) {
    ctx.stamp_error_type(ERROR_TYPE_FILTER_REJECT);
    send_rejection_for(session, rejection, ctx).await;
}

/// Check the destination, dial it, and run the tunnel to completion.
async fn open_tunnel(
    forward_proxy: &ForwardProxyRuntime,
    pipeline: &FilterPipeline,
    session: &mut Session,
    ctx: &mut PingoraRequestCtx,
    parsed: &ConnectDestination,
) -> pingora_core::Result<bool> {
    let address = dial_address(parsed);
    let Some(mut upstream) = dial_destination(forward_proxy, session, ctx, &address, &parsed.host, parsed.port).await?
    else {
        return Ok(true);
    };
    // The response filters decide before anything is written: once a 2xx
    // is on the wire the client is in tunnel mode, and no refusal can
    // follow. Dropping `upstream` on refusal closes the destination dial.
    let established = match Box::pin(run_established_response_filters(pipeline, ctx)).await {
        Ok(established) => established,
        Err(rejection) => return Box::pin(refuse_tunnel(session, ctx, rejection)).await,
    };
    Box::pin(write_established(session, established)).await?;
    info!(destination = %address, client = ?ctx.client_addr, "tunnel_established");
    let started = Instant::now();
    let stats = Box::pin(pump(
        session,
        &mut upstream,
        forward_proxy.idle_timeout,
        forward_proxy.max_duration,
    ))
    .await;
    record_tunnel_close(ctx, &stats, started);
    // A tunnel a peer broke off is a response cut off midway, as on any
    // request: its body filters see no end of stream, and the logging hook
    // writes its access record unsampled.
    if !record_tunnel_failure(ctx, stats.reason) {
        Box::pin(finish_tunnel_response(pipeline, ctx)).await;
    }
    Ok(true)
}

/// Answer the CONNECT with the response filters' refusal of its tunnel.
async fn refuse_tunnel(
    session: &mut Session,
    ctx: &mut PingoraRequestCtx,
    rejection: Rejection,
) -> pingora_core::Result<bool> {
    send_rejection_for(session, rejection, ctx).await;
    Ok(true)
}

/// Write the tunnel's 2xx and hand the session to the tunnel's timeouts.
///
/// A 2xx to CONNECT converts the session to tunnel mode in the fork's
/// HTTP/1 server, which strips any framing headers; tunnel bytes then
/// bypass every downstream module and filter hook. Writing at the session
/// level (not the proxy level) keeps compression and module filters out of
/// the path.
async fn write_established(
    session: &mut Session,
    established: pingora_http::ResponseHeader,
) -> pingora_core::Result<()> {
    session
        .as_downstream_mut()
        .write_response_header(Box::new(established))
        .await?;
    if !session.as_downstream().was_upgraded() {
        // The pump's raw writes are accepted only in tunnel mode.
        return Err(pingora_core::Error::explain(
            pingora_core::ErrorType::InternalError,
            "CONNECT 2xx did not put the session in tunnel mode",
        ));
    }
    // The listener's downstream read timeout would kill idle-but-healthy
    // tunnels; the tunnel's own idle timeout governs instead.
    session.as_downstream_mut().set_read_timeout(None);
    Ok(())
}

/// Run the response filters on the tunnel's 200, as for any response, and
/// return the head to write when they let the tunnel open.
///
/// The response phase is then done either way, so the logging hook does
/// not run the filters again. A refusal (see [`tunnel_decision`]) is
/// returned as the rejection that answers the CONNECT in place of the 200,
/// with its status recorded for logging and metrics.
async fn run_established_response_filters(
    pipeline: &FilterPipeline,
    ctx: &mut PingoraRequestCtx,
) -> Result<pingora_http::ResponseHeader, Rejection> {
    let mut response = praxis_filter::Response {
        status: http::StatusCode::OK,
        headers: http::HeaderMap::new(),
    };
    ctx.response_phase_done = true;
    ctx.upstream_response_status = Some(response.status.as_u16());
    let outcome = run_response_filters(pipeline, ctx, &mut response).await;
    match tunnel_decision(outcome, &response) {
        Ok(head) => {
            ctx.response_header_snapshot = Some(response);
            Ok(head)
        },
        Err((error_type, rejection)) => {
            warn!(status = rejection.status, "response filters refused the CONNECT tunnel");
            // A 2xx refusal would claim the tunnel it refuses.
            let rejection = if is_success(rejection.status) {
                Rejection::status(CONNECT_SUCCESS_REFUSED)
            } else {
                rejection
            };
            ctx.stamp_error_type(error_type);
            ctx.upstream_response_status = Some(rejection.status);
            Err(rejection)
        },
    }
}

/// Decide the tunnel from the response filters' outcome.
///
/// A rejection, a closed-failure error, a missing request snapshot, or a
/// status rewritten to a non-2xx refuses the tunnel, with the error type to
/// stamp; otherwise the filtered response becomes the tunnel's head.
fn tunnel_decision(
    outcome: Option<(Result<FilterAction, praxis_filter::FilterError>, bool)>,
    response: &praxis_filter::Response,
) -> Result<pingora_http::ResponseHeader, (&'static str, Rejection)> {
    match outcome {
        Some((Ok(FilterAction::Reject(rejection)), _modified)) => Err((ERROR_TYPE_FILTER_REJECT, rejection)),
        Some((Ok(_proceed), _modified)) if !response.status.is_success() => {
            // `Rejection::status` takes 100..=599; `StatusCode` reaches 999.
            let status = Some(response.status.as_u16())
                .filter(|code| *code <= 599)
                .unwrap_or(500);
            Err((ERROR_TYPE_FILTER_REJECT, Rejection::status(status)))
        },
        Some((Ok(_proceed), _modified)) => established_head(response),
        Some((Err(error), _modified)) => {
            tracing::error!(error = %error, "CONNECT response filter error");
            Err((ERROR_TYPE_INTERNAL, Rejection::status(500)))
        },
        None => {
            warn!("request snapshot not set for the tunnel response; refusing the tunnel");
            Err((ERROR_TYPE_INTERNAL, Rejection::status(500)))
        },
    }
}

/// Build the tunnel's 2xx head with the response filters' header edits.
///
/// Reserved and hop-by-hop headers are dropped, as on any response to the
/// client; framing headers are among them, and the fork strips those from a
/// 2xx to CONNECT regardless.
fn established_head(
    response: &praxis_filter::Response,
) -> Result<pingora_http::ResponseHeader, (&'static str, Rejection)> {
    let failed = |_error| (ERROR_TYPE_INTERNAL, Rejection::status(500));
    let mut head =
        pingora_http::ResponseHeader::build(response.status, Some(response.headers.len())).map_err(failed)?;
    for (name, value) in &response.headers {
        if !praxis_core::next_hop_headers::is_forbidden_client_response_header(name.as_str()) {
            head.append_header(name.clone(), value.clone()).map_err(failed)?;
        }
    }
    Ok(head)
}

/// End the response of a tunnel that closed normally, once its bytes are
/// counted.
///
/// Tunneled bytes are opaque, so the response-body filters see only the
/// end of the stream, with no body; filters that act at the end of the
/// response (`access_log` among them) then do so with the final tunnel
/// byte counts. The response is then delivered, so no fallback record
/// follows. A tunnel a peer broke off gets no end of stream, as a response
/// cut off midway gets none (see [`record_tunnel_failure`]).
async fn finish_tunnel_response(pipeline: &FilterPipeline, ctx: &mut PingoraRequestCtx) {
    let result = {
        let Some(mut loan) = ctx.lend_response_body_context(pipeline) else {
            return;
        };
        let response_header = loan.response_header;
        pipeline
            .execute_http_response_body_with_response_header(&mut loan.context, &mut None, true, response_header)
            .await
    };
    if let Err(error) = result {
        warn!(error = %error, "response body filter error at tunnel close");
    }
    ctx.response_delivery_complete = true;
}

/// Dial the CONNECT destination, answering the client when it is denied
/// or unreachable.
///
/// `Ok(None)` means the client already has its answer.
#[expect(
    clippy::too_many_arguments,
    reason = "destination identity alongside the rejection context"
)]
async fn dial_destination(
    forward_proxy: &ForwardProxyRuntime,
    session: &mut Session,
    ctx: &mut PingoraRequestCtx,
    address: &str,
    host: &str,
    port: u16,
) -> pingora_core::Result<Option<tokio::net::TcpStream>> {
    if !forward_proxy.destination_allowed(host, port) {
        warn!(destination = %address, "CONNECT destination denied by allow_destinations");
        ctx.stamp_error_type(ERROR_TYPE_FILTER_REJECT);
        send_rejection_for(session, Rejection::status(403), ctx).await;
        return Ok(None);
    }
    // The private/reserved-IP guard, so a CONNECT cannot reach loopback or
    // RFC 1918 space without `insecure_options.allow_private_upstreams` or a
    // rule listing the address. It runs here first for its log, which names
    // the narrow fix; `connect_resolved` applies the TCP proxy's guard again.
    let upstream = match resolve_destination(address, host, port).await {
        Some(addrs) if !private_answer_refused(forward_proxy, address, host, port, &addrs) => {
            connect_resolved(address, &addrs, forward_proxy.private_allowed(host, port)).await
        },
        Some(_) | None => None,
    };
    let Some(upstream) = upstream else {
        ctx.stamp_error_type(ERROR_TYPE_UPSTREAM_UNAVAILABLE);
        send_rejection_for(session, Rejection::status(502), ctx).await;
        return Ok(None);
    };
    if let Some(admission) = ctx.fd_admission.as_mut() {
        admission.connected(true);
    }
    Ok(Some(upstream))
}

/// Resolve the destination's addresses: an IP literal as given, a name
/// through the bounded per-call resolver.
///
/// The name is client-chosen, so its lookup is fresh (no shared cache for
/// the private-address check to trust) and bounded: slow or stalled DNS
/// fails this CONNECT instead of holding a blocking thread past it. The
/// name is made absolute so the resolver looks up exactly the host the
/// rules approved, never one with a search domain appended. `None`, after
/// logging why, when resolution fails.
async fn resolve_destination(address: &str, host: &str, port: u16) -> Option<Vec<std::net::SocketAddr>> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Some(vec![std::net::SocketAddr::new(ip, port)]);
    }
    resolve_client_host(&absolute_name(host), port)
        .await
        .inspect_err(|error| warn!(destination = %address, error = %error, "CONNECT destination did not resolve"))
        .ok()
}

/// What a refused private or reserved IP-literal destination's log says
/// would allow it, narrowest first.
const PRIVATE_LITERAL_HINT: &str = "to allow it, list the address and its port in \
    forward_proxy.allow_destinations (a loopback, link-local, or cloud-metadata address also needs \
    insecure_options.allow_private_endpoints), or set insecure_options.allow_private_upstreams to \
    allow every private destination";

/// What a refused name's log says would allow its private or reserved
/// answer: names keep the guard, so the narrow fix is an IP rule.
const PRIVATE_ANSWER_HINT: &str = "a name keeps the private-address guard; to allow one address, \
    list it and its port in forward_proxy.allow_destinations and send requests to the address (a \
    loopback, link-local, or cloud-metadata address also needs \
    insecure_options.allow_private_endpoints), or set insecure_options.allow_private_upstreams to \
    allow every private destination";

/// Whether the private-address guard refuses the destination's resolved
/// `addrs`, after logging why and what would allow it.
///
/// A private or reserved answer is refused unless
/// [`private_allowed`](ForwardProxyRuntime::private_allowed). The CONNECT
/// dialer's own guard would refuse the same answers, but its log names only
/// the global `insecure_options.allow_private_upstreams`.
fn private_answer_refused(
    forward_proxy: &ForwardProxyRuntime,
    address: &str,
    host: &str,
    port: u16,
    addrs: &[std::net::SocketAddr],
) -> bool {
    let Some(private) = find_private_addr(addrs).filter(|_| !forward_proxy.private_allowed(host, port)) else {
        return false;
    };
    if host.parse::<std::net::IpAddr>().is_ok() {
        warn!(
            destination = %address,
            "forward-proxy destination is a private/reserved IP address; {PRIVATE_LITERAL_HINT}"
        );
    } else {
        warn!(
            destination = %address,
            ip = %private,
            "forward-proxy destination resolves to a private/reserved IP address; {PRIVATE_ANSWER_HINT}"
        );
    }
    true
}

/// Filter metadata key holding how a tunnel closed
/// ([`TunnelCloseReason::as_str`]), which an access record or `CloudEvent`
/// reads as `metadata.tunnel.close_reason`.
const TUNNEL_CLOSE_REASON: &str = "tunnel.close_reason";

/// Fold tunnel totals into the request counters, emit the close event, and
/// publish the close reason as [`TUNNEL_CLOSE_REASON`].
fn record_tunnel_close(ctx: &mut PingoraRequestCtx, stats: &TunnelStats, started: Instant) {
    ctx.request_body_bytes = ctx.request_body_bytes.saturating_add(stats.bytes_in);
    ctx.response_body_bytes = ctx.response_body_bytes.saturating_add(stats.bytes_out);
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let reason = stats.reason.as_str();
    info!(
        bytes_in = stats.bytes_in,
        bytes_out = stats.bytes_out,
        duration_ms,
        reason,
        "tunnel_close"
    );
    ctx.filter_metadata
        .insert(TUNNEL_CLOSE_REASON, reason)
        .unwrap_or_else(FilterMetadata::log_loss);
}

/// Record a tunnel a peer broke off as a failed request, returning whether
/// it was one.
///
/// The client already has the tunnel's 200, so the failure goes where a
/// response cut off midway records one: a failed read or write at the
/// destination is an upstream failure, one at the client a downstream one.
/// A tunnel has no upstream exchange span to carry an upstream failure, so
/// the request span does. Closing at the idle timeout or the maximum
/// duration is the tunnel's configured end, not a failure.
fn record_tunnel_failure(ctx: &mut PingoraRequestCtx, reason: TunnelCloseReason) -> bool {
    match reason {
        TunnelCloseReason::DestinationError => {
            ctx.stamp_error_type(ERROR_TYPE_UPSTREAM_PROTOCOL);
            ctx.request_span.record("otel.status_code", "ERROR");
            ctx.request_span.record("error.type", reason.as_str());
            true
        },
        TunnelCloseReason::ClientError => {
            ctx.stamp_error_type(ERROR_TYPE_DOWNSTREAM);
            true
        },
        TunnelCloseReason::Completed | TunnelCloseReason::IdleTimeout | TunnelCloseReason::MaxDuration => false,
    }
}

// -----------------------------------------------------------------------------
// Absolute-Form Forwarding
// -----------------------------------------------------------------------------

/// A parsed absolute-form request destination.
struct ForwardDestination {
    /// Host and port to dial and match against the destination rules.
    destination: ConnectDestination,

    /// Whether the scheme was `https` (TLS origination with SNI).
    tls: bool,

    /// The destination's canonical `Host` ([`canonical_host`]): what the
    /// filters see and the upstream leg sends.
    host_header: http::HeaderValue,
}

/// Parse an absolute-form request target into a forward destination.
///
/// The target is read verbatim from the wire (`raw_path()`): the fork's
/// HTTP/1 reader keeps scheme and authority off the `Uri`, exposing only
/// the path there. `None` when the target is not absolute-form or its
/// scheme is neither `http` nor `https`. The port defaults to the
/// scheme's (80/443).
fn forward_destination(target: &str) -> Option<ForwardDestination> {
    let uri = http::Uri::try_from(target).ok()?;
    let authority = uri.authority()?;
    let tls = match uri.scheme_str()? {
        "http" => false,
        "https" => true,
        _ => return None,
    };
    let default_port = if tls { HTTPS_PORT } else { HTTP_PORT };
    // `Authority::host` keeps an IPv6 literal's brackets; store it bare, as
    // CONNECT does, so it parses as an IP and `dial_address` brackets it once.
    // Brackets hold only an IPv6 literal.
    let wire_host = authority.host();
    let host = match wire_host.strip_prefix('[') {
        Some(bracketed) => {
            let literal = bracketed.strip_suffix(']')?;
            literal.parse::<std::net::Ipv6Addr>().ok()?;
            literal
        },
        None => wire_host,
    };
    let destination = destination(host, authority_port(authority, default_port)?)?;
    // Only a host already in the canonical form the destination rules check
    // is accepted (`EXAMPLE.com` and `example.com.` are refused), so the
    // target names its destination in the one spelling the filters, the
    // rules, and the dialer read. The port is canonicalized instead: filters
    // see it in `canonical_host`'s form, which `set_forward_host` writes to
    // `Host` before they run.
    if destination.host != host {
        return None;
    }
    let host_header = http::HeaderValue::try_from(canonical_host(&destination, default_port)).ok()?;
    Some(ForwardDestination {
        destination,
        tls,
        host_header,
    })
}

/// The canonical `Host` for a forward destination: its canonical host,
/// bracketed when IPv6, with the port only when it is not the scheme's
/// default.
///
/// RFC 3986 Section 6.2.3: an empty port and the scheme's default name the
/// same destination as no port, and a port is a number, so
/// `example.com:`, `example.com:80`, and `example.com:080` all become
/// `example.com`, and `example.com:08080` becomes `example.com:8080`. A
/// filter matching `Host` sees one spelling per destination.
fn canonical_host(destination: &ConnectDestination, default_port: u16) -> String {
    match (destination.port == default_port, destination.host.contains(':')) {
        (true, true) => format!("[{}]", destination.host),
        (true, false) => destination.host.clone(),
        (false, _) => dial_address(destination),
    }
}

/// The port an absolute-form authority names, or `default_port` when it
/// names none.
///
/// An empty port (`host:`) means the scheme's default, as RFC 3986 Section
/// 3.2.3 allows. `None` for a port that is present but not a number from 0
/// to 65535: `Authority` accepts any digits there, and reading such a port
/// as absent would check and dial the default port instead of refusing the
/// target.
fn authority_port(authority: &http::uri::Authority, default_port: u16) -> Option<u16> {
    let host_port = authority
        .as_str()
        .rsplit_once('@')
        .map_or(authority.as_str(), |(_userinfo, host_port)| host_port);
    match host_port.strip_prefix(authority.host())? {
        "" | ":" => Some(default_port),
        rest => rest.strip_prefix(':')?.parse().ok(),
    }
}

/// Resolve a forward destination to the addresses to dial, in dial order,
/// under the bounds and checks the CONNECT dialer applies.
///
/// The name is client-chosen, so it resolves through the bounded per-call
/// resolver (see [`resolve_destination`]), not the shared cached one that
/// configured endpoints use: slow DNS fails the request instead of pinning a
/// blocking thread per name, and client names never fill the shared cache.
/// A name with any private or reserved answer is refused unless
/// `insecure_options.allow_private_upstreams` is set, as the CONNECT dialer
/// refuses it; an IP literal the rules list on this port passes, with the
/// same exemption the CONNECT dialer gives it
/// ([`private_allowed`](ForwardProxyRuntime::private_allowed)). The order is
/// the one configured endpoints dial in ([`order_candidates`]): the first
/// IPv4 address, then the families alternating. `None`, after logging why,
/// when there is nothing to dial.
async fn checked_dial_addresses(
    forward_proxy: &ForwardProxyRuntime,
    destination: &ConnectDestination,
) -> Option<Vec<std::net::SocketAddr>> {
    let address = dial_address(destination);
    let addrs = resolve_destination(&address, &destination.host, destination.port).await?;
    if private_answer_refused(forward_proxy, &address, &destination.host, destination.port, &addrs) {
        return None;
    }
    // `private_answer_refused` already refused the destination if any answer
    // is private and not allowed, so ordering admits every answer. Narrowing
    // that check would let a private answer through here.
    Some(order_candidates(&addrs, |_| true)).filter(|ordered| !ordered.is_empty())
}

/// Connection limits for a client-chosen destination.
///
/// No configuration names these upstreams, so nothing else would bound
/// them: the connect, including the TLS handshake, gets the CONNECT dialer's
/// limit, and each read and write gets the listener's forward-proxy idle
/// timeout, so a destination that stops answering cannot hold the request
/// and its connection indefinitely.
fn forward_connection_options(idle_timeout: Duration) -> ConnectionOptions {
    ConnectionOptions {
        connection_timeout: Some(UPSTREAM_CONNECT_TIMEOUT),
        total_connection_timeout: Some(UPSTREAM_CONNECT_TIMEOUT),
        read_timeout: Some(idle_timeout),
        write_timeout: Some(idle_timeout),
        ..ConnectionOptions::default()
    }
}

/// Build the upstream for a forward destination that dials `dial`.
///
/// `dial` is the first checked address from [`checked_dial_addresses`]; the
/// upstream connects to it directly, and the request's dial plan holds the
/// rest, so nothing resolves the client's name again. The name stays in the
/// `Host` header and, for HTTPS, in the SNI that the certificate is
/// verified against. HTTPS destinations originate
/// TLS with verification against the system roots: no custom CA, no client
/// certificate.
///
/// # Errors
///
/// Returns the TLS material error when the HTTPS TLS settings cannot be
/// built.
fn build_destination_upstream(
    parsed: &ForwardDestination,
    dial: std::net::SocketAddr,
    idle_timeout: Duration,
) -> Result<Upstream, praxis_tls::TlsError> {
    let tls = parsed
        .tls
        .then(|| {
            CachedClusterTls::try_from_config(&ClusterTls {
                sni: Some(parsed.destination.host.clone()),
                ..ClusterTls::default()
            })
        })
        .transpose()?;
    Ok(Upstream {
        address: Arc::from(dial.to_string()),
        authority: Some(parsed.host_header.clone()),
        base_path: None,
        connection: Arc::new(forward_connection_options(idle_timeout)),
        tls,
    })
}

/// Give an absolute-form request the canonical `Host` of the destination its
/// target names, before any filter reads it.
///
/// RFC 9112 Section 3.2.2: a proxy that receives an absolute-form target
/// ignores the `Host` it received and replaces it with the target's
/// authority. Filters (`policy`, a `headers: {host: ...}` condition) judge
/// the request by `Host`, since the fork keeps the target's authority off
/// the `Uri`. Without this, an HTTP/1.0 request that omits `Host` would
/// reach them naming no destination, and one that pads its port (`:08080`)
/// would reach them spelled apart from the destination the rules check and
/// the proxy dials. The value written is the one sent upstream.
///
/// An HTTP/1.1 request without `Host` is left without one, for admission
/// to refuse with 400 (RFC 9112 Section 3.2). A target that names no
/// destination is left alone: [`forward_egress`] refuses it after the
/// pipeline, so a filter's own refusal still answers first.
///
/// # Errors
///
/// Returns the header error if `Host` cannot be replaced, so the request
/// fails rather than reaching the filters with the client's spelling.
pub(super) fn set_forward_host(session: &mut Session) -> pingora_core::Result<()> {
    let ForwardTarget::Destination(parsed) = forward_target(session) else {
        return Ok(());
    };
    let header = session.req_header_mut();
    if header.version == http::Version::HTTP_11 && !header.headers.contains_key(http::header::HOST) {
        return Ok(());
    }
    header.insert_header(http::header::HOST, parsed.host_header)
}

/// Whether the request target is HTTP/1 absolute-form, which the forward
/// proxy egresses with its path and query as received.
#[cfg(feature = "path-normalization")]
pub(super) fn is_absolute_form(session: &Session) -> bool {
    !session.as_downstream().is_http2() && absolute_target(session.req_header().raw_path())
}

/// The HTTP/1 forward proxy leaves origin-form and asterisk-form alone.
/// CONNECT has already taken its own path before this check.
fn absolute_target(target: &[u8]) -> bool {
    !target.starts_with(b"/") && target != b"*"
}

/// Gate and forward an absolute-form request (`GET http://host/path`) on a
/// forward-proxy listener.
///
/// Runs after the reverse-proxy request pipeline approved the request, so
/// filters (`ip_acl`, `policy`, conditions) saw it first, with the `Host`
/// [`set_forward_host`] wrote. The destination rules then decide the
/// egress: a host or port that is not allowlisted is answered with 403. A
/// pipeline-selected upstream (`router`, `load_balancer`) keeps control;
/// otherwise the URI's destination becomes the upstream and the request is
/// rewritten to origin-form for the upstream leg. An absolute-form target that names no destination the
/// proxy can forward to (a port of 0, a scheme other than `http`/`https`, a
/// host in a non-canonical spelling) is answered with 400, whatever the
/// pipeline selected, so it never takes a reverse-proxy route instead.
/// Requests that are not HTTP/1 absolute-form, including everything on
/// HTTP/2 listeners, keep reverse-proxy behavior when the pipeline selected
/// an upstream, and are answered with 400 when it did not: such a request
/// names no destination for the forward proxy and has no reverse-proxy
/// route either.
///
/// Returns `Ok(true)` when the request was answered with a rejection.
pub(super) async fn forward_egress(
    forward_proxy: &ForwardProxyRuntime,
    session: &mut Session,
    ctx: &mut PingoraRequestCtx,
) -> pingora_core::Result<bool> {
    let parsed = match forward_target(session) {
        ForwardTarget::NotAbsolute => return reject_unrouted(session, ctx).await,
        ForwardTarget::Invalid => return reject_invalid_target(session, ctx).await,
        ForwardTarget::Destination(parsed) => parsed,
    };
    if let Some(answered) = gate_and_select(forward_proxy, &parsed, session, ctx).await? {
        return Ok(answered);
    }
    rewrite_origin_form(session);
    Ok(false)
}

/// What a request's target asks of the forward proxy.
enum ForwardTarget {
    /// Origin-form or asterisk-form, or any HTTP/2 request: no destination
    /// for the forward proxy.
    NotAbsolute,

    /// Absolute-form, but not a destination the proxy can forward to.
    Invalid,

    /// Absolute-form, naming a destination to gate and forward to.
    Destination(ForwardDestination),
}

/// Classify the request's target for the forward proxy.
///
/// HTTP/2 requests always carry scheme and authority as pseudo-headers, so
/// only an HTTP/1 request target can be absolute-form.
fn forward_target(session: &Session) -> ForwardTarget {
    if session.as_downstream().is_http2() {
        return ForwardTarget::NotAbsolute;
    }
    classify_target(session.req_header().raw_path())
}

/// Classify an HTTP/1 request target read verbatim from the wire.
///
/// Origin-form starts with `/` and asterisk-form is `*` (RFC 9112 Section
/// 3.2); authority-form is CONNECT's and never reaches here. Any other
/// target is absolute-form, and is [`ForwardTarget::Invalid`] when
/// [`forward_destination`] cannot read a destination from it.
fn classify_target(target: &[u8]) -> ForwardTarget {
    if !absolute_target(target) {
        return ForwardTarget::NotAbsolute;
    }
    std::str::from_utf8(target)
        .ok()
        .and_then(forward_destination)
        .map_or(ForwardTarget::Invalid, ForwardTarget::Destination)
}

/// Answer an absolute-form request whose target names no destination the
/// proxy can forward to with 400.
///
/// Returns `Ok(true)`: the request was answered.
async fn reject_invalid_target(session: &mut Session, ctx: &mut PingoraRequestCtx) -> pingora_core::Result<bool> {
    debug!("absolute-form request names no destination the forward proxy can forward to");
    ctx.stamp_error_type(ERROR_TYPE_FILTER_REJECT);
    send_rejection_for(session, Rejection::status(400), ctx).await;
    Ok(true)
}

/// Whether a canonical listener refuses this absolute-form request now that
/// the pipeline routed it to one of its own upstreams. The filters matched
/// the path as received, so only an already canonical path may go on.
#[cfg(feature = "path-normalization")]
fn routed_path_is_refused(session: &Session, ctx: &PingoraRequestCtx) -> bool {
    let Some(paths) = ctx
        .pinned_pipeline
        .as_ref()
        .and_then(|pipeline| pipeline.canonical_paths())
    else {
        return false;
    };
    let header = session.req_header();
    !header.raw_path_is_utf8() || !paths.is_canonical(header.uri.path())
}

/// Answer a routed absolute-form request whose path is not canonical with
/// 400, as origin-form admission answers one.
///
/// Returns `Ok(true)`: the request was answered.
#[cfg(feature = "path-normalization")]
async fn reject_noncanonical_route(session: &mut Session, ctx: &mut PingoraRequestCtx) -> pingora_core::Result<bool> {
    debug!("rejecting routed absolute-form request whose path is not canonical");
    ctx.stamp_error_type(ERROR_TYPE_FILTER_REJECT);
    send_rejection_for(session, Rejection::status(400), ctx).await;
    Ok(true)
}

/// Answer a request that is not a forward request with 400 when the
/// pipeline selected no upstream for it.
///
/// A `router`/`load_balancer` on the listener keeps serving origin-form
/// requests, so one port can reverse-proxy and forward-proxy at once. Without
/// one, the request would otherwise fail later with a 500 for want of an
/// upstream, which reads as a proxy fault rather than a client error.
///
/// Returns `Ok(true)` when the request was answered.
async fn reject_unrouted(session: &mut Session, ctx: &mut PingoraRequestCtx) -> pingora_core::Result<bool> {
    if ctx.upstream.is_some() {
        return Ok(false);
    }
    debug!("request on a forward-proxy listener is not absolute-form and selected no upstream");
    ctx.stamp_error_type(ERROR_TYPE_FILTER_REJECT);
    send_rejection_for(session, Rejection::status(400), ctx).await;
    Ok(true)
}

/// Why a forward destination is refused, if it is: the response status and
/// the error type to stamp, after logging the reason.
///
/// A destination outside `allow_destinations` is 403. A private or reserved
/// IP literal is 502, the same answer the CONNECT dialer and the resolver
/// give for a private address.
fn refuse_destination(
    forward_proxy: &ForwardProxyRuntime,
    destination: &ConnectDestination,
) -> Option<(u16, &'static str)> {
    let address = dial_address(destination);
    if !forward_proxy.destination_allowed(&destination.host, destination.port) {
        warn!(destination = %address, "forward request destination denied by allow_destinations");
        return Some((403, ERROR_TYPE_FILTER_REJECT));
    }
    if forward_proxy.private_literal_refused(&destination.host, destination.port) {
        warn!(
            destination = %address,
            "forward request destination is a private/reserved IP address; {PRIVATE_LITERAL_HINT}"
        );
        return Some((502, ERROR_TYPE_UPSTREAM_UNAVAILABLE));
    }
    None
}

/// Gate the destination rules and pre-select the destination upstream.
///
/// `Ok(Some(true))` when the request was answered with a rejection and
/// the caller should stop; `Ok(None)` to forward.
async fn gate_and_select(
    forward_proxy: &ForwardProxyRuntime,
    parsed: &ForwardDestination,
    session: &mut Session,
    ctx: &mut PingoraRequestCtx,
) -> pingora_core::Result<Option<bool>> {
    if let Some((status, error_type)) = refuse_destination(forward_proxy, &parsed.destination) {
        ctx.stamp_error_type(error_type);
        send_rejection_for(session, Rejection::status(status), ctx).await;
        return Ok(Some(true));
    }
    // A pipeline-selected upstream keeps control, and the destination is
    // then neither resolved nor dialed.
    if ctx.upstream.is_some() {
        #[cfg(feature = "path-normalization")]
        if routed_path_is_refused(session, ctx) {
            return Box::pin(reject_noncanonical_route(session, ctx)).await.map(Some);
        }
        return Ok(None);
    }
    match select_destination_upstream(forward_proxy, parsed).await {
        Ok((upstream, plan)) => {
            ctx.upstream = Some(upstream);
            ctx.dial_plan = Some(plan);
            ctx.upstream_is_forward_destination = true;
            Ok(None)
        },
        Err((status, error_type)) => {
            ctx.stamp_error_type(error_type);
            send_rejection_for(session, Rejection::status(status), ctx).await;
            Ok(Some(true))
        },
    }
}

/// Resolve the destination and build its upstream and dial plan, or the
/// status and error type that answer the request instead: 502 when there is
/// nothing safe to dial, 500 when the HTTPS TLS settings cannot be built.
///
/// The upstream dials the first checked address; the plan holds every
/// checked address, so a refused one falls back to the next.
async fn select_destination_upstream(
    forward_proxy: &ForwardProxyRuntime,
    parsed: &ForwardDestination,
) -> Result<(Upstream, DialPlan), (u16, &'static str)> {
    let unavailable = (502, ERROR_TYPE_UPSTREAM_UNAVAILABLE);
    let candidates = checked_dial_addresses(forward_proxy, &parsed.destination)
        .await
        .ok_or(unavailable)?;
    let first = *candidates.first().ok_or(unavailable)?;
    let upstream = build_destination_upstream(parsed, first, forward_proxy.idle_timeout).map_err(|error| {
        warn!(
            destination = %dial_address(&parsed.destination),
            error = %error,
            "forward destination TLS setup failed"
        );
        (500, ERROR_TYPE_INTERNAL)
    })?;
    let plan = DialPlan::new(Arc::clone(&upstream.address), candidates).ok_or(unavailable)?;
    Ok((upstream, plan))
}

/// Rewrite an absolute-form request to origin-form for the upstream leg.
///
/// Origin servers must accept absolute-form request targets, but every
/// reverse-proxied request already arrives in origin-form; forwarding the
/// same shape keeps the upstream leg conventional. An `OPTIONS` request for
/// the server as a whole (`OPTIONS http://host`, with an empty path and no
/// query) is forwarded with the `*` target, as RFC 9112 Section 3.2.4
/// requires of the last proxy; any other empty path becomes `/`. A target
/// that cannot be rebuilt is forwarded as received.
fn rewrite_origin_form(session: &mut Session) {
    let whole_server =
        session.req_header().method == http::Method::OPTIONS && names_whole_server(session.req_header().raw_path());
    let header = session.req_header_mut();
    let mut parts = http::uri::Parts::default();
    parts.path_and_query = Some(if whole_server {
        http::uri::PathAndQuery::from_static("*")
    } else {
        header
            .uri
            .path_and_query()
            .cloned()
            .unwrap_or_else(|| http::uri::PathAndQuery::from_static("/"))
    });
    if let Ok(origin) = http::Uri::from_parts(parts) {
        debug!(target = %origin, "rewriting absolute-form target to origin-form");
        header.set_uri(origin);
    }
}

/// Whether an absolute-form target has an empty path and no query
/// (`http://host`, `http://host:8080`).
///
/// Read from the wire target: `Uri::path` reports `/` for an empty path once
/// a scheme is present. An authority holds neither `/` nor `?`, so a target
/// with neither after its `://` names the authority alone.
fn names_whole_server(target: &[u8]) -> bool {
    std::str::from_utf8(target)
        .ok()
        .and_then(|target| target.split_once("://"))
        .is_some_and(|(_scheme, rest)| !rest.contains(['/', '?']))
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::needless_raw_strings,
    clippy::needless_raw_string_hashes,
    reason = "tests"
)]
mod tests {
    use super::*;

    /// Parse a target, unwrapping the result for assertions.
    fn parsed(target: &str) -> ConnectDestination {
        parse_destination(target).unwrap()
    }

    #[test]
    fn parse_host_and_port() {
        let destination = parsed("api.example.com:8443");
        assert_eq!(destination.host, "api.example.com");
        assert_eq!(destination.port, 8443);
    }

    #[test]
    fn parse_rejects_portless_target() {
        // Authority-form requires a port; CONNECT has no default one.
        assert!(parse_destination("api.example.com").is_none());
    }

    #[test]
    fn parse_bracketed_ipv6_with_port() {
        let destination = parsed("[2001:db8::1]:8080");
        assert_eq!(destination.host, "2001:db8::1");
        assert_eq!(destination.port, 8080);
    }

    #[test]
    fn parse_rejects_portless_bracketed_ipv6() {
        assert!(parse_destination("[::1]").is_none(), "no port suffix");
        assert!(parse_destination("[::1]:").is_none(), "empty port suffix");
        assert!(parse_destination("[::1]8080").is_none(), "port without its colon");
    }

    #[test]
    fn parse_rejects_bare_ipv6() {
        // A bracketless IPv6 literal is not a valid authority-form target.
        assert!(parse_destination("2001:db8::1").is_none());
    }

    #[test]
    fn parse_rejects_empty_and_zero_forms() {
        assert!(parse_destination("").is_none(), "empty target");
        assert!(parse_destination(":443").is_none(), "empty host");
        assert!(parse_destination("host:").is_none(), "empty port");
        assert!(parse_destination("host:0").is_none(), "port 0");
        assert!(parse_destination("host:notaport").is_none(), "non-numeric port");
    }

    #[test]
    fn parse_rejects_brackets_around_anything_but_ipv6() {
        // `[blocked.example]` reached filters as that host while the gate
        // and dialer used `blocked.example`.
        for target in [
            "[blocked.example]:443",
            "[1.2.3.4]:443",
            "[v1.x]:443",
            "[fe80::1%25eth0]:443",
            "[]:443",
        ] {
            assert!(parse_destination(target).is_none(), "{target} must be refused");
        }
        assert_eq!(
            parsed("[::ffff:10.0.0.1]:443").host,
            "10.0.0.1",
            "mapped IPv4 unwrapped"
        );
    }

    #[test]
    fn parse_rejects_hosts_that_are_not_dns_names() {
        for target in [
            "user@blocked.example:443",
            "blocked..example:443",
            ".blocked.example:443",
            "blocked.example..:443",
            "-blocked.example:443",
            "blocked-.example:443",
            "block_ed.example:443",
            "blocked.example%2e:443",
            "10.1:443",
            "0x7f.1:443",
            "127.1:443",
            "1.2.3.4.5:443",
        ] {
            assert!(parse_destination(target).is_none(), "{target} must be refused");
        }
        let long_label = format!("{}.example:443", "a".repeat(64));
        assert!(parse_destination(&long_label).is_none(), "label over 63 bytes");
    }

    #[test]
    fn parse_canonicalizes_case_and_the_root_dot() {
        // Filters, the destination rules, and the dialer read one spelling.
        for target in ["blocked.example.:443", "BLOCKED.Example:443", "Blocked.Example.:443"] {
            let destination = parsed(target);
            assert_eq!(destination.host, "blocked.example", "{target}");
            assert_eq!(destination.port, 443);
        }
        assert_eq!(parsed("x1.example-2.test:8443").host, "x1.example-2.test");
        assert_eq!(parsed("localhost:80").host, "localhost", "single label");
        assert_eq!(parsed("10.0.0.1:443").host, "10.0.0.1", "IPv4 literal");
    }

    #[test]
    fn parse_canonicalizes_ip_literals() {
        // One address has many IPv6 spellings; a rule written for one must
        // not miss the others while the dialer reaches the same host.
        for target in ["[2001:db8::1]:443", "[2001:DB8::1]:443", "[2001:db8:0:0:0:0:0:1]:443"] {
            assert_eq!(parsed(target).host, "2001:db8::1", "{target}");
        }
        for target in [
            "93.184.216.34:443",
            "[::ffff:93.184.216.34]:443",
            "[::ffff:5db8:d822]:443",
            "[0:0:0:0:0:FFFF:5DB8:D822]:443",
        ] {
            assert_eq!(parsed(target).host, "93.184.216.34", "{target}: mapped IPv4 is IPv4");
        }
        // A NAT64 or IPv4-compatible address is a distinct IPv6 destination,
        // routed as IPv6; it is canonicalized, not rewritten to IPv4.
        assert_eq!(parsed("[64:FF9B::5DB8:D822]:443").host, "64:ff9b::5db8:d822");
        assert_eq!(parsed("[::93.184.216.34]:443").host, "::5db8:d822");
    }

    #[test]
    fn dial_address_brackets_ipv6() {
        let v4 = ConnectDestination {
            host: "api.example.com".to_owned(),
            port: 443,
        };
        assert_eq!(dial_address(&v4), "api.example.com:443");
        let v6 = ConnectDestination {
            host: "::1".to_owned(),
            port: 8080,
        };
        assert_eq!(dial_address(&v6), "[::1]:8080");
    }

    #[test]
    fn absolute_name_fully_qualifies_host_names() {
        // A relative name would let the system resolver append its search
        // domains (api.internal -> api.internal.corp.example), dialing a host
        // the allowlist never approved. A trailing dot makes it absolute.
        assert_eq!(absolute_name("api.example.com"), "api.example.com.");
        assert_eq!(absolute_name("internal"), "internal.", "single label too");
    }

    /// Build a runtime from YAML configuration text with the default options.
    fn runtime(config: &str) -> ForwardProxyRuntime {
        runtime_with(config, &HttpHandlerOptions::default()).unwrap()
    }

    /// Build a runtime from YAML configuration text with `options`.
    fn runtime_with(config: &str, options: &HttpHandlerOptions) -> Result<ForwardProxyRuntime, ProxyError> {
        let config: ForwardProxyConfig = serde_yaml::from_str(config).unwrap();
        ForwardProxyRuntime::try_from_config(&config, options)
    }

    /// Handler options with `insecure_options.allow_private_upstreams` set.
    fn allowing_private_upstreams() -> HttpHandlerOptions {
        HttpHandlerOptions::default().with_allow_private_upstreams(true)
    }

    #[test]
    fn runtime_enforces_destination_rules() {
        let forward_proxy = runtime(
            r#"
enabled: true
allow_destinations:
  - host: api.example.com
    port: 443
"#,
        );
        assert!(forward_proxy.destination_allowed("api.example.com", 443));
        assert!(
            !forward_proxy.destination_allowed("api.example.com", 8443),
            "port denied"
        );
        assert!(
            !forward_proxy.destination_allowed("other.example.com", 443),
            "host denied"
        );
        assert!(!forward_proxy.destination_allowed("10.0.0.1", 443), "IP literal denied");
    }

    #[test]
    fn runtime_without_rules_allows_all_destinations() {
        let forward_proxy = runtime("enabled: true\n");
        assert!(forward_proxy.destination_allowed("anything.example.com", 8080));
    }

    #[test]
    fn private_literal_destinations_are_refused_by_default() {
        let forward_proxy = runtime("enabled: true\n");
        for host in [
            "127.0.0.1",
            "10.0.0.1",
            "169.254.169.254",
            "192.168.1.1",
            "::1",
            "::ffff:10.0.0.1",
            "64:ff9b::a00:1",
        ] {
            assert!(
                forward_proxy.private_literal_refused(host, 80),
                "{host} is private or reserved and must be refused"
            );
        }
        assert!(
            !forward_proxy.private_literal_refused("93.184.215.14", 80),
            "a public literal is not refused"
        );
        assert!(
            !forward_proxy.private_literal_refused("localhost", 80),
            "names are checked when they resolve, not here"
        );
    }

    #[test]
    fn private_literal_destinations_pass_with_allow_private_upstreams() {
        let config: ForwardProxyConfig = serde_yaml::from_str("enabled: true\n").unwrap();
        let forward_proxy = ForwardProxyRuntime::try_from_config(&config, &allowing_private_upstreams()).unwrap();
        assert!(!forward_proxy.private_literal_refused("127.0.0.1", 80));
        assert!(forward_proxy.private_allowed("localhost", 80), "names too");
    }

    /// Destination rules listing loopback `127.0.0.1:11434` and `[::1]:11434`
    /// beside a host pattern.
    const LISTED_LOOPBACK: &str = r#"
enabled: true
allow_destinations:
  - host: api.example.com
    port: 443
  - host: 127.0.0.1
    port: 11434
  - host: "::1"
    port: 11434
"#;

    /// A runtime for [`LISTED_LOOPBACK`], with `allow_private_endpoints` and
    /// without `allow_private_upstreams`.
    fn runtime_with_listed_loopback() -> ForwardProxyRuntime {
        runtime_with(
            LISTED_LOOPBACK,
            &HttpHandlerOptions::default().with_allow_private_endpoints(true),
        )
        .unwrap()
    }

    #[test]
    fn runtime_refuses_a_sensitive_listed_address_by_default() {
        // A listener built in code never meets Config::validate, so the
        // runtime gates the address that skips the private-address guard.
        for rules in [
            LISTED_LOOPBACK,
            "enabled: true\nallow_destinations:\n  - host: 169.254.169.254\n    port: 80\n",
        ] {
            for options in [HttpHandlerOptions::default(), allowing_private_upstreams()] {
                let err = runtime_with(rules, &options)
                    .err()
                    .expect("a sensitive listed address fails the listener");
                assert!(err.to_string().contains("allow_private_endpoints"), "{err}");
            }
        }
    }

    #[test]
    fn private_network_listed_address_loads_with_the_default_options() {
        let forward_proxy = runtime("enabled: true\nallow_destinations:\n  - host: 10.0.0.5\n    port: 8080\n");
        assert!(!forward_proxy.private_literal_refused("10.0.0.5", 8080));
    }

    #[test]
    fn runtime_refuses_rules_that_skipped_validation() {
        // Rules built in code never meet the check deserialization runs.
        for (rule, error) in [
            (
                praxis_core::config::DestinationRule {
                    host: "10.0.0.5".to_owned(),
                    port: None,
                },
                "needs a port",
            ),
            (
                praxis_core::config::DestinationRule {
                    host: "64:ff9b::a9fe:a9fe".to_owned(),
                    port: Some(80),
                },
                "NAT64",
            ),
        ] {
            let mut config: ForwardProxyConfig = serde_yaml::from_str("enabled: true\n").unwrap();
            let host = rule.host.clone();
            config.allow_destinations.push(rule);
            let err = ForwardProxyRuntime::try_from_config(&config, &HttpHandlerOptions::default())
                .err()
                .expect("an invalid rule fails the listener");
            assert!(err.to_string().contains(error), "{host}: {err}");
        }
    }

    #[test]
    fn runtime_allows_listed_addresses_on_their_port_only() {
        let forward_proxy = runtime_with_listed_loopback();
        assert!(forward_proxy.destination_allowed("127.0.0.1", 11434));
        assert!(forward_proxy.destination_allowed("::1", 11434));
        assert!(forward_proxy.destination_allowed("api.example.com", 443));
        assert!(
            !forward_proxy.destination_allowed("127.0.0.1", 8080),
            "another port of a listed address is denied"
        );
        assert!(
            !forward_proxy.destination_allowed("10.0.0.1", 11434),
            "an unlisted address is denied"
        );
        assert!(
            !forward_proxy.destination_allowed("localhost", 11434),
            "a name for a listed address is not the address"
        );
    }

    #[test]
    fn listed_private_address_passes_the_private_guard() {
        let forward_proxy = runtime_with_listed_loopback();
        assert!(
            !forward_proxy.private_literal_refused("127.0.0.1", 11434),
            "the operator listed this address"
        );
        assert!(!forward_proxy.private_literal_refused("::1", 11434));
        assert!(
            forward_proxy.private_allowed("127.0.0.1", 11434),
            "the CONNECT dial too"
        );
        assert!(
            forward_proxy.private_literal_refused("127.0.0.1", 8080),
            "other ports of the address keep the guard"
        );
        assert!(
            forward_proxy.private_literal_refused("169.254.169.254", 80),
            "unlisted private addresses keep the guard"
        );
        assert!(
            !forward_proxy.private_allowed("localhost", 11434),
            "a name keeps the guard: its answers are not what the operator listed"
        );
    }

    #[test]
    fn listed_address_matches_every_connect_spelling() {
        // CONNECT targets are canonicalized before the rules see them;
        // absolute-form targets in another spelling are refused at parse.
        let forward_proxy = runtime_with_listed_loopback();
        for target in ["[0:0:0:0:0:0:0:1]:11434", "[::ffff:127.0.0.1]:11434"] {
            let parsed = parse_destination(target).unwrap();
            assert!(
                forward_proxy.destination_allowed(&parsed.host, parsed.port),
                "{target} names a listed address"
            );
        }
    }

    #[test]
    fn private_answer_refused_spares_only_a_listed_address_on_its_port() {
        let forward_proxy = runtime_with_listed_loopback();
        let loopback = ["127.0.0.1:11434".parse().unwrap()];
        for (host, port, addrs, refused) in [
            ("127.0.0.1", 11434, &loopback[..], false),
            ("127.0.0.1", 8080, &["127.0.0.1:8080".parse().unwrap()][..], true),
            ("localhost", 11434, &loopback[..], true),
            (
                "api.example.com",
                443,
                &["93.184.215.14:443".parse().unwrap()][..],
                false,
            ),
        ] {
            assert_eq!(
                private_answer_refused(&forward_proxy, &format!("{host}:{port}"), host, port, addrs),
                refused,
                "{host}:{port}"
            );
        }
    }

    #[tokio::test]
    async fn absolute_form_dial_passes_the_guard_for_a_listed_address_only() {
        // The forwarded request's own check on the resolved answers gives a
        // listed address the exemption the CONNECT dialer gives it, and no
        // more: another port, or a name answering with the address, keeps
        // the guard.
        let forward_proxy = runtime_with_listed_loopback();
        for (target, dialed) in [
            ("http://127.0.0.1:11434/", Some("127.0.0.1:11434")),
            ("http://[::1]:11434/", Some("[::1]:11434")),
            ("http://127.0.0.1:8080/", None),
            ("http://localhost:11434/", None),
        ] {
            let addrs = checked_dial_addresses(&forward_proxy, &forwarded(target).destination).await;
            let dialed: Option<Vec<String>> = dialed.map(|addr| vec![addr.to_owned()]);
            assert_eq!(
                addrs.map(|addrs| addrs.iter().map(ToString::to_string).collect::<Vec<_>>()),
                dialed,
                "{target}"
            );
        }
    }

    #[test]
    fn runtime_carries_timeout_configuration() {
        let forward_proxy = runtime("enabled: true\nidle_timeout_ms: 60000\nmax_duration_secs: 3600\n");
        assert_eq!(forward_proxy.idle_timeout, Duration::from_secs(60));
        assert_eq!(forward_proxy.max_duration, Some(Duration::from_secs(3600)));
    }

    // -------------------------------------------------------------------------
    // CONNECT Handling
    // -------------------------------------------------------------------------

    #[tokio::test]
    async fn reserved_client_header_is_refused_before_the_pipeline() {
        // A client must not hand trusted context to policy filters.
        let response = Box::pin(handle_raw(
            &pipeline(""),
            "CONNECT allowed.invalid:443 HTTP/1.1\r\nHost: allowed.invalid:443\r\nx-praxis-route: forged\r\n\r\n",
        ))
        .await;
        assert_eq!(status_of(&response), 400, "{response}");
    }

    #[tokio::test]
    async fn connect_without_host_header_is_refused() {
        let response = Box::pin(handle_raw(
            &pipeline(""),
            "CONNECT allowed.invalid:443 HTTP/1.1\r\n\r\n",
        ))
        .await;
        assert_eq!(status_of(&response), 400, "{response}");
    }

    #[tokio::test]
    async fn portless_target_is_refused() {
        let response = Box::pin(handle_raw(
            &pipeline(""),
            "CONNECT allowed.invalid HTTP/1.1\r\nHost: allowed.invalid\r\n\r\n",
        ))
        .await;
        assert_eq!(status_of(&response), 400, "{response}");
    }

    #[tokio::test]
    async fn filter_success_answer_is_refused_without_its_body() {
        // A filter's 200 would tell the client a tunnel is open.
        let response = Box::pin(handle_raw(
            &pipeline("- filter: static_response\n  status: 200\n  body: from-filter\n"),
            "CONNECT allowed.invalid:443 HTTP/1.1\r\nHost: allowed.invalid:443\r\n\r\n",
        ))
        .await;
        assert_eq!(status_of(&response), CONNECT_SUCCESS_REFUSED, "{response}");
        assert!(
            !response.contains("from-filter"),
            "the filter's body must not reach the client: {response}"
        );
    }

    #[tokio::test]
    async fn filter_error_answer_is_sent_as_is() {
        let response = Box::pin(handle_raw(
            &pipeline("- filter: static_response\n  status: 407\n"),
            "CONNECT allowed.invalid:443 HTTP/1.1\r\nHost: allowed.invalid:443\r\n\r\n",
        ))
        .await;
        assert_eq!(status_of(&response), 407, "{response}");
    }

    #[tokio::test]
    async fn denied_destination_is_refused_after_admission() {
        // Admission passes a well-formed CONNECT on to the destination rules.
        let response = Box::pin(handle_raw(
            &pipeline(""),
            "CONNECT other.invalid:443 HTTP/1.1\r\nHost: other.invalid:443\r\n\r\n",
        ))
        .await;
        assert_eq!(status_of(&response), 403, "{response}");
    }

    #[tokio::test]
    async fn refusals_are_never_sent_in_grpc_shape() {
        // gRPC's error shape is an HTTP 200, which to CONNECT says the tunnel
        // is open; and a CONNECT is never a gRPC call.
        let always = "- filter: grpc_status\n  detect: always\n";
        let grpc_typed = "CONNECT other.invalid:443 HTTP/1.1\r\nHost: other.invalid:443\r\ncontent-type: \
                          application/grpc\r\n\r\n";
        for (filters, raw, status) in [
            // The destination gate's refusal.
            (always.to_owned(), DENIED_CONNECT, 403),
            // A request filter's refusal.
            (
                format!("{always}- filter: static_response\n  status: 407\n"),
                DENIED_CONNECT,
                407,
            ),
            // The refusal standing in for a filter's 2xx.
            (
                format!("{always}- filter: static_response\n  status: 200\n"),
                DENIED_CONNECT,
                CONNECT_SUCCESS_REFUSED,
            ),
            // The default detection, armed by the client's own content-type.
            ("- filter: grpc_status\n".to_owned(), grpc_typed, 403),
        ] {
            let response = Box::pin(handle_raw(&pipeline(&filters), raw)).await;
            assert_eq!(status_of(&response), status, "{filters}: {response}");
            assert!(
                !response.to_ascii_lowercase().contains("grpc-status"),
                "{filters}: the refusal must be plain HTTP: {response}"
            );
        }
    }

    #[tokio::test]
    async fn tunnel_response_runs_the_response_filters_before_pumping() {
        // The logging hook must not run them again after the tunnel.
        let pipeline = pipeline("- filter: access_log\n");
        let mut ctx = established_tunnel(&pipeline).await;
        assert!(ctx.response_phase_done, "response filters ran on the tunnel's 200");
        assert_eq!(ctx.upstream_response_status, Some(200));
        assert!(
            ctx.response_header_snapshot
                .as_ref()
                .is_some_and(|response| response.status == http::StatusCode::OK),
            "the body pass reads the tunnel's 200"
        );
        assert!(
            !access_record_emitted(&mut ctx, &pipeline),
            "no record before the tunnel ends"
        );
        drop(ctx);
    }

    #[tokio::test]
    async fn tunnel_close_returns_lent_state_when_a_hook_unwinds() {
        use futures::FutureExt as _;

        use super::super::loan_tests::{assert_restored, lent_ctx, unwinding_pipeline};

        let pipeline = unwinding_pipeline();
        let mut ctx = Box::pin(lent_ctx(&pipeline)).await;
        let unwound = std::panic::AssertUnwindSafe(finish_tunnel_response(&pipeline, &mut ctx))
            .catch_unwind()
            .await;
        assert!(unwound.is_err(), "the end-of-stream hook unwinds");
        assert_restored(&ctx, 0);
        drop(ctx);
    }

    #[tokio::test]
    async fn tunnel_close_emits_the_access_record_with_tunnel_bytes() {
        use tracing::instrument::WithSubscriber as _;

        // The record must come from access_log, not the logging fallback.
        let pipeline = pipeline("- filter: access_log\n");
        let mut ctx = established_tunnel(&pipeline).await;
        ctx.request_body_bytes = 594;
        ctx.response_body_bytes = 4242;
        // access_log skips its record when INFO is off, as it is with no
        // subscriber; enable INFO for the emitting call only.
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .with_writer(std::io::sink)
            .finish();
        let close = finish_tunnel_response(&pipeline, &mut ctx).with_subscriber(subscriber);
        tracing::callsite::rebuild_interest_cache();
        close.await;
        assert!(ctx.response_delivery_complete, "the fallback record must not follow");
        assert!(
            access_record_emitted(&mut ctx, &pipeline),
            "access_log emitted at tunnel close"
        );
        assert_eq!(
            (ctx.request_body_bytes, ctx.response_body_bytes),
            (594, 4242),
            "the bodyless end-of-stream pass keeps the tunnel byte counts"
        );
        drop(ctx);
    }

    #[tokio::test]
    async fn filters_see_the_host_the_gate_checks() {
        // A policy-only listener rests egress on what the filter sees; it
        // must be the host the destination rules check and the proxy dials.
        // `HostGate` refuses `allowed.invalid`, `2001:db8::1`, and `93.184.216.34`
        // the way a policy rule would. The allowlist admits only
        // allowed.invalid:443, so a filter that passed an IP target would show
        // as the gate's 403.
        for target in [
            "ALLOWED.invalid:443",
            "allowed.invalid.:443",
            "Allowed.Invalid.:443",
            "[2001:db8::1]:443",
            "[2001:DB8::1]:443",
            "[2001:db8:0:0:0:0:0:1]:443",
            "93.184.216.34:443",
            "[::ffff:93.184.216.34]:443",
            "[::ffff:5db8:d822]:443",
        ] {
            let raw = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
            let response = Box::pin(handle_raw(&test_pipeline(|| Box::new(HostGate)), &raw)).await;
            assert_eq!(
                status_of(&response),
                451,
                "{target}: the filter must see the canonical host: {response}"
            );
        }
    }

    #[tokio::test]
    async fn a_host_header_naming_another_host_is_refused_by_the_session() {
        // Filters read the CONNECT target, never `Host`; the fork also
        // refuses the two disagreeing before the handler runs.
        use tokio::io::AsyncWriteExt as _;

        let raw = "CONNECT allowed.invalid:443 HTTP/1.1\r\nHost: other.invalid:443\r\n\r\n";
        let (mut client, server) = tokio::io::duplex(65_536);
        client.write_all(raw.as_bytes()).await.unwrap();
        let mut session = Session::new_h1(Box::new(server));
        assert!(
            session.read_request().await.is_err(),
            "Host must name the CONNECT target"
        );
    }

    #[tokio::test]
    async fn host_conditions_see_the_canonical_destination() {
        // A condition on `Host` must match every spelling of the host the
        // gate checks; the fork holds `Host` equal to the target, so it
        // arrives spelled as the client spelled the target.
        let pipeline = pipeline(
            "- filter: static_response\n  status: 451\n  conditions:\n    - when:\n        headers:\n          \
             host: \"allowed.invalid:443\"\n",
        );
        for target in [
            "allowed.invalid:443",
            "ALLOWED.invalid:443",
            "allowed.invalid.:443",
            "Allowed.Invalid.:443",
        ] {
            let raw = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
            let response = Box::pin(handle_raw(&pipeline, &raw)).await;
            assert_eq!(
                status_of(&response),
                451,
                "{target}: the condition must match: {response}"
            );
        }
        // HTTP/1.0 lets the client omit `Host`; the condition still meets
        // the destination the target names.
        let response = Box::pin(handle_raw(&pipeline, "CONNECT ALLOWED.invalid:443 HTTP/1.0\r\n\r\n")).await;
        assert_eq!(
            status_of(&response),
            451,
            "an HTTP/1.0 CONNECT without Host must meet the condition: {response}"
        );
    }

    #[tokio::test]
    async fn bracketed_names_are_refused_before_any_filter() {
        // `[allowed.invalid]` reached filters as `[allowed.invalid]` and passed a
        // rule on `allowed.invalid`, while the proxy dialed allowed.invalid.
        let raw = "CONNECT [allowed.invalid]:443 HTTP/1.1\r\nHost: [allowed.invalid]:443\r\n\r\n";
        let response = Box::pin(handle_raw(&test_pipeline(|| Box::new(HostGate)), raw)).await;
        assert_eq!(status_of(&response), 400, "{response}");
    }

    /// A test filter that refuses `CONNECT` requests to `allowed.invalid`, `2001:db8::1`,
    /// and `93.184.216.34`, matching the host filters see the way a
    /// `policy` rule does.
    struct HostGate;

    #[async_trait::async_trait]
    impl praxis_filter::HttpFilter for HostGate {
        fn name(&self) -> &'static str {
            "test_hook"
        }

        async fn on_request(
            &self,
            ctx: &mut praxis_filter::HttpFilterContext<'_>,
        ) -> Result<FilterAction, praxis_filter::FilterError> {
            let refused = ["allowed.invalid", "[2001:db8::1]", "93.184.216.34"];
            Ok(if ctx.request.uri.host().is_some_and(|host| refused.contains(&host)) {
                FilterAction::Reject(Rejection::status(451))
            } else {
                FilterAction::Continue
            })
        }
    }

    /// A CONNECT the destination rules deny: a head phase that does not run
    /// shows as the destination gate's 403, and nothing is dialed.
    const DENIED_CONNECT: &str = "CONNECT other.invalid:443 HTTP/1.1\r\nHost: other.invalid:443\r\n\r\n";

    #[tokio::test]
    async fn head_rejection_refuses_the_connect() {
        let response = Box::pin(handle_raw(
            &test_pipeline(|| Box::new(HeadHook::Reject(418))),
            DENIED_CONNECT,
        ))
        .await;
        assert_eq!(status_of(&response), 418, "the head hook's answer: {response}");
    }

    #[tokio::test]
    async fn head_error_answers_500() {
        let response = Box::pin(handle_raw(&test_pipeline(|| Box::new(HeadHook::Fail)), DENIED_CONNECT)).await;
        assert_eq!(status_of(&response), 500, "{response}");
    }

    #[tokio::test]
    async fn head_success_rejection_is_answered_with_502() {
        // The head phase sends its own refusals; a 2xx from it would claim a
        // tunnel no one opened all the same.
        let response = Box::pin(handle_raw(
            &test_pipeline(|| Box::new(HeadHook::Reject(204))),
            DENIED_CONNECT,
        ))
        .await;
        assert_eq!(status_of(&response), CONNECT_SUCCESS_REFUSED, "{response}");
    }

    #[tokio::test]
    async fn head_classifier_class_reaches_the_request_pipeline() {
        // The class is published only in the head phase; a request filter
        // gated on it must see it on a CONNECT.
        let response = Box::pin(handle_raw(
            &pipeline(
                "- filter: head_classifier\n  rules: []\n  default_class: tunnel\n\
                 - filter: static_response\n  status: 407\n  conditions:\n    - when:\n        headers:\n          \
                 x-praxis-head-class: tunnel\n",
            ),
            DENIED_CONNECT,
        ))
        .await;
        assert_eq!(status_of(&response), 407, "the class-gated filter ran: {response}");
    }

    #[tokio::test]
    async fn response_rejection_refuses_the_tunnel() {
        let (response, ctx) = Box::pin(connect_to_loopback(&test_pipeline(|| {
            Box::new(ResponseHook::Reject(418))
        })))
        .await;
        assert_eq!(status_of(&response), 418, "the response hook's answer: {response}");
        assert_eq!(
            ctx.upstream_response_status,
            Some(418),
            "the recorded status is the refusal"
        );
        assert_eq!(ctx.error_type, Some(ERROR_TYPE_FILTER_REJECT));
    }

    #[tokio::test]
    async fn response_error_refuses_the_tunnel_with_500() {
        let (response, ctx) = Box::pin(connect_to_loopback(&test_pipeline(|| Box::new(ResponseHook::Fail)))).await;
        assert_eq!(status_of(&response), 500, "{response}");
        assert_eq!(ctx.upstream_response_status, Some(500));
        assert_eq!(ctx.error_type, Some(ERROR_TYPE_INTERNAL));
    }

    #[tokio::test]
    async fn response_status_rewrite_refuses_the_tunnel() {
        let (response, ctx) = Box::pin(connect_to_loopback(&test_pipeline(|| {
            Box::new(ResponseHook::Rewrite(http::StatusCode::FORBIDDEN))
        })))
        .await;
        assert_eq!(
            status_of(&response),
            403,
            "a non-2xx rewrite answers in place of the 200"
        );
        assert_eq!(ctx.upstream_response_status, Some(403));
    }

    #[tokio::test]
    async fn response_status_outside_the_final_range_answers_500() {
        let (response, ctx) = Box::pin(connect_to_loopback(&test_pipeline(|| {
            Box::new(ResponseHook::Rewrite(http::StatusCode::from_u16(799).unwrap()))
        })))
        .await;
        assert_eq!(status_of(&response), 500, "{response}");
        assert_eq!(ctx.upstream_response_status, Some(500));
    }

    #[tokio::test]
    async fn terminal_answer_rewritten_to_a_success_by_a_response_filter_is_refused() {
        let response = Box::pin(handle_raw(
            &test_pipeline(|| Box::new(ResponseHook::AnswerThenRewrite(http::StatusCode::OK))),
            "CONNECT allowed.invalid:443 HTTP/1.1\r\nHost: allowed.invalid:443\r\n\r\n",
        ))
        .await;
        assert_eq!(
            status_of(&response),
            CONNECT_SUCCESS_REFUSED,
            "a 2xx here would claim a tunnel no one opened: {response}"
        );
    }

    #[tokio::test]
    async fn terminal_answer_rejected_with_a_success_by_a_response_filter_is_refused() {
        let response = Box::pin(handle_raw(
            &test_pipeline(|| Box::new(ResponseHook::AnswerThenReject(200))),
            "CONNECT allowed.invalid:443 HTTP/1.1\r\nHost: allowed.invalid:443\r\n\r\n",
        ))
        .await;
        assert_eq!(
            status_of(&response),
            CONNECT_SUCCESS_REFUSED,
            "a 2xx rejection here would claim a tunnel no one opened: {response}"
        );
    }

    #[tokio::test]
    async fn terminal_answer_rejected_with_a_success_by_a_body_filter_is_refused() {
        // The response body phase runs after the header phase's check.
        let response = Box::pin(handle_raw(
            &test_pipeline(|| Box::new(ResponseHook::AnswerThenRejectBody(200))),
            "CONNECT allowed.invalid:443 HTTP/1.1\r\nHost: allowed.invalid:443\r\n\r\n",
        ))
        .await;
        assert_eq!(
            status_of(&response),
            CONNECT_SUCCESS_REFUSED,
            "a 2xx rejection here would claim a tunnel no one opened: {response}"
        );
    }

    #[tokio::test]
    async fn terminal_answer_left_alone_by_the_response_filters_is_sent_as_is() {
        let response = Box::pin(handle_raw(
            &test_pipeline(|| Box::new(ResponseHook::AnswerThenRewrite(http::StatusCode::NOT_FOUND))),
            "CONNECT allowed.invalid:443 HTTP/1.1\r\nHost: allowed.invalid:443\r\n\r\n",
        ))
        .await;
        assert_eq!(
            status_of(&response),
            404,
            "a non-2xx rewrite of a terminal answer is not touched: {response}"
        );
    }

    #[tokio::test]
    async fn response_success_rejection_is_answered_with_502() {
        // A 2xx rejection would claim the tunnel it refuses.
        let (response, ctx) = Box::pin(connect_to_loopback(&test_pipeline(|| {
            Box::new(ResponseHook::Reject(200))
        })))
        .await;
        assert_eq!(status_of(&response), CONNECT_SUCCESS_REFUSED, "{response}");
        assert_eq!(ctx.upstream_response_status, Some(CONNECT_SUCCESS_REFUSED));
    }

    #[tokio::test]
    async fn response_header_edits_reach_the_tunnel_200() {
        let (response, ctx) = Box::pin(connect_to_loopback(&pipeline(
            "- filter: headers\n  response_set:\n    - name: x-egress\n      value: gateway\n    - name: \
             x-praxis-internal\n      value: leak\n    - name: content-length\n      value: \"5\"\n",
        )))
        .await;
        assert_eq!(status_of(&response), 200, "{response}");
        let head = response.split("\r\n\r\n").next().unwrap().to_ascii_lowercase();
        assert!(
            head.contains("x-egress: gateway"),
            "the filter's header is on the 200: {head}"
        );
        assert!(
            !head.contains("x-praxis-internal"),
            "reserved headers never reach the client: {head}"
        );
        assert!(
            !head.contains("content-length"),
            "a 2xx to CONNECT carries no framing: {head}"
        );
        assert_eq!(ctx.upstream_response_status, Some(200));
    }

    // -------------------------------------------------------------------------
    // Request Body Phase
    // -------------------------------------------------------------------------

    #[tokio::test]
    async fn body_filter_refusal_answers_before_the_destination_gate() {
        // The destination rules would answer this CONNECT with 403.
        for buffered in [false, true] {
            let pipeline = body_hook_pipeline(buffered, BodyAnswer::Refuse(418));
            let response = Box::pin(handle_raw(&pipeline, DENIED_CONNECT)).await;
            assert_eq!(status_of(&response), 418, "buffered {buffered}: {response}");
        }
    }

    #[tokio::test]
    async fn body_filter_error_answers_500() {
        for buffered in [false, true] {
            let pipeline = body_hook_pipeline(buffered, BodyAnswer::Fail);
            let response = Box::pin(handle_raw(&pipeline, DENIED_CONNECT)).await;
            assert_eq!(status_of(&response), 500, "buffered {buffered}: {response}");
        }
    }

    #[tokio::test]
    async fn body_filter_success_answer_is_refused() {
        // A 2xx would claim a tunnel no one opened.
        for buffered in [false, true] {
            let pipeline = body_hook_pipeline(buffered, BodyAnswer::Refuse(200));
            let response = Box::pin(handle_raw(&pipeline, DENIED_CONNECT)).await;
            assert_eq!(
                status_of(&response),
                CONNECT_SUCCESS_REFUSED,
                "buffered {buffered}: {response}"
            );
        }
    }

    #[tokio::test]
    async fn body_filters_see_the_end_of_the_empty_body_once_before_the_tunnel_opens() {
        // As for a bodyless request on the reverse path: a buffering pipeline
        // pre-reads the body before the request filters run, a streaming one
        // ends it after them.
        for (buffered, first_hook) in [(false, "request"), (true, "body")] {
            let pipeline = body_hook_pipeline(buffered, BodyAnswer::Admit);
            let (response, ctx) = Box::pin(connect_to_loopback(&pipeline)).await;
            assert_eq!(status_of(&response), 200, "buffered {buffered}: {response}");
            assert_eq!(
                ctx.filter_metadata.get(BODY_ENDS),
                Some("1"),
                "buffered {buffered}: one end-of-stream call"
            );
            assert_eq!(
                ctx.filter_metadata.get(FIRST_HOOK),
                Some(first_hook),
                "buffered {buffered}: hook order"
            );
        }
    }

    /// A one-filter pipeline whose [`BodyHook`] answers `answer`.
    fn body_hook_pipeline(buffered: bool, answer: BodyAnswer) -> FilterPipeline {
        test_pipeline(move || Box::new(BodyHook { buffered, answer }))
    }

    /// Metadata key counting a [`BodyHook`]'s end-of-stream calls.
    const BODY_ENDS: &str = "test.body_ends";

    /// Metadata key naming the [`BodyHook`] hook that ran first.
    const FIRST_HOOK: &str = "test.first_hook";

    /// A test filter that decides at the end of the request body.
    struct BodyHook {
        /// Whether the filter buffers the body (`StreamBuffer`) rather than
        /// streaming it.
        buffered: bool,

        /// The filter's answer at the end of the body.
        answer: BodyAnswer,
    }

    /// A [`BodyHook`]'s answer at the end of the request body.
    #[derive(Clone, Copy)]
    enum BodyAnswer {
        /// Let the request continue.
        Admit,

        /// Refuse the request with this status.
        Refuse(u16),

        /// Fail with the default (closed) failure mode.
        Fail,
    }

    #[async_trait::async_trait]
    impl praxis_filter::HttpFilter for BodyHook {
        fn name(&self) -> &'static str {
            "test_hook"
        }

        fn request_body_access(&self) -> praxis_filter::BodyAccess {
            praxis_filter::BodyAccess::ReadOnly(praxis_filter::BodyRequirement::Required)
        }

        fn request_body_mode(&self) -> praxis_filter::BodyMode {
            if self.buffered {
                praxis_filter::BodyMode::StreamBuffer { max_bytes: None }
            } else {
                praxis_filter::BodyMode::Stream
            }
        }

        async fn on_request(
            &self,
            ctx: &mut praxis_filter::HttpFilterContext<'_>,
        ) -> Result<FilterAction, praxis_filter::FilterError> {
            if ctx.filter_metadata.get(FIRST_HOOK).is_none() {
                ctx.filter_metadata.insert(FIRST_HOOK, "request").unwrap();
            }
            Ok(FilterAction::Continue)
        }

        async fn on_request_body(
            &self,
            ctx: &mut praxis_filter::HttpFilterContext<'_>,
            body: &mut Option<bytes::Bytes>,
            end_of_stream: bool,
        ) -> Result<FilterAction, praxis_filter::FilterError> {
            assert!(end_of_stream, "a CONNECT's body filters see only the end of its body");
            assert!(
                body.as_ref().is_none_or(bytes::Bytes::is_empty),
                "a CONNECT has no body"
            );
            if ctx.filter_metadata.get(FIRST_HOOK).is_none() {
                ctx.filter_metadata.insert(FIRST_HOOK, "body").unwrap();
            }
            let ends: u32 = ctx
                .filter_metadata
                .get(BODY_ENDS)
                .map_or(0, |ends| ends.parse().unwrap());
            ctx.filter_metadata
                .insert(BODY_ENDS, ends.saturating_add(1).to_string())
                .unwrap();
            match self.answer {
                BodyAnswer::Admit => Ok(FilterAction::Continue),
                BodyAnswer::Refuse(status) => Ok(FilterAction::Reject(Rejection::status(status))),
                BodyAnswer::Fail => Err("body hook failed".into()),
            }
        }
    }

    /// A request context whose CONNECT tunnel has just been established.
    async fn established_tunnel(pipeline: &FilterPipeline) -> PingoraRequestCtx {
        let mut ctx = PingoraRequestCtx {
            request_snapshot: Some(Request {
                method: http::Method::CONNECT,
                uri: http::Uri::builder().authority("allowed.invalid:443").build().unwrap(),
                headers: http::HeaderMap::new(),
            }),
            ..PingoraRequestCtx::default()
        };
        Box::pin(run_established_response_filters(pipeline, &mut ctx))
            .await
            .expect("an empty response phase opens the tunnel");
        ctx
    }

    /// A test filter acting in the request-head phase.
    enum HeadHook {
        /// Reject the request with this status.
        Reject(u16),

        /// Fail with the default (closed) failure mode.
        Fail,
    }

    #[async_trait::async_trait]
    impl praxis_filter::HttpFilter for HeadHook {
        fn name(&self) -> &'static str {
            "test_hook"
        }

        fn runs_request_head(&self) -> bool {
            true
        }

        async fn on_request(
            &self,
            _ctx: &mut praxis_filter::HttpFilterContext<'_>,
        ) -> Result<FilterAction, praxis_filter::FilterError> {
            Ok(FilterAction::Continue)
        }

        async fn on_request_head(
            &self,
            _ctx: &mut praxis_filter::HttpFilterContext<'_>,
        ) -> Result<FilterAction, praxis_filter::FilterError> {
            match self {
                Self::Reject(status) => Ok(FilterAction::Reject(Rejection::status(*status))),
                Self::Fail => Err("head hook failed".into()),
            }
        }
    }

    /// A test filter acting on the tunnel's response.
    enum ResponseHook {
        /// Reject the response with this status.
        Reject(u16),

        /// Fail with the default (closed) failure mode.
        Fail,

        /// Rewrite the response status.
        Rewrite(http::StatusCode),

        /// Answer the CONNECT with a 403 terminal response, then rewrite
        /// its status in the response phase.
        AnswerThenRewrite(http::StatusCode),

        /// Answer the CONNECT with a 403 terminal response, then reject it
        /// with this status in the response phase.
        AnswerThenReject(u16),

        /// Answer the CONNECT with a 403 terminal response, then reject it
        /// with this status in the response body phase.
        AnswerThenRejectBody(u16),
    }

    #[async_trait::async_trait]
    impl praxis_filter::HttpFilter for ResponseHook {
        fn name(&self) -> &'static str {
            "test_hook"
        }

        fn response_body_access(&self) -> praxis_filter::BodyAccess {
            if matches!(self, Self::AnswerThenRejectBody(_)) {
                praxis_filter::BodyAccess::ReadOnly(praxis_filter::BodyRequirement::Required)
            } else {
                praxis_filter::BodyAccess::None
            }
        }

        async fn on_request(
            &self,
            _ctx: &mut praxis_filter::HttpFilterContext<'_>,
        ) -> Result<FilterAction, praxis_filter::FilterError> {
            match self {
                Self::AnswerThenRewrite(_) | Self::AnswerThenReject(_) | Self::AnswerThenRejectBody(_) => Ok(
                    FilterAction::TerminalResponse(Box::new(praxis_filter::TerminalResponse::new(403))),
                ),
                Self::Reject(_) | Self::Fail | Self::Rewrite(_) => Ok(FilterAction::Continue),
            }
        }

        async fn on_response_body(
            &self,
            _ctx: &mut praxis_filter::HttpFilterContext<'_>,
            _body: &mut Option<bytes::Bytes>,
            _end_of_stream: bool,
        ) -> Result<FilterAction, praxis_filter::FilterError> {
            Ok(if let Self::AnswerThenRejectBody(status) = self {
                FilterAction::Reject(Rejection::status(*status))
            } else {
                FilterAction::Continue
            })
        }

        async fn on_response(
            &self,
            ctx: &mut praxis_filter::HttpFilterContext<'_>,
        ) -> Result<FilterAction, praxis_filter::FilterError> {
            match self {
                Self::Reject(status) | Self::AnswerThenReject(status) => {
                    Ok(FilterAction::Reject(Rejection::status(*status)))
                },
                Self::Fail => Err("response hook failed".into()),
                Self::Rewrite(status) | Self::AnswerThenRewrite(status) => {
                    if let Some(response) = ctx.response_header.as_mut() {
                        response.status = *status;
                    }
                    Ok(FilterAction::Continue)
                },
                Self::AnswerThenRejectBody(_) => Ok(FilterAction::Continue),
            }
        }
    }

    /// A one-filter pipeline running the test filter `make` builds.
    fn test_pipeline(make: impl Fn() -> Box<dyn praxis_filter::HttpFilter> + Send + Sync + 'static) -> FilterPipeline {
        let mut registry = praxis_filter::FilterRegistry::with_builtins();
        registry
            .register(
                "test_hook",
                praxis_filter::FilterFactory::Http(Arc::new(move |_config| Ok(make()))),
            )
            .unwrap();
        let mut entries: Vec<praxis_filter::FilterEntry> = serde_yaml::from_str("- filter: test_hook\n").unwrap();
        FilterPipeline::build(&mut entries, &registry).unwrap()
    }

    /// How the loopback destination of [`connect_to_loopback_ending`] ends
    /// an opened tunnel.
    #[derive(Clone, Copy)]
    enum DestinationEnd {
        /// Close its side cleanly.
        Close,

        /// Reset the connection, as a destination that fails does.
        Reset,
    }

    /// Run `handle` on a CONNECT to a loopback listener and return the
    /// response head, read until the blank line, and the request context.
    ///
    /// The listener accepts and holds the dial, so an opened tunnel stays
    /// open until the head has arrived and the destination then closes.
    async fn connect_to_loopback(pipeline: &FilterPipeline) -> (String, PingoraRequestCtx) {
        Box::pin(connect_to_loopback_ending(pipeline, DestinationEnd::Close)).await
    }

    /// [`connect_to_loopback`], with the destination ending the tunnel as
    /// `end` says.
    async fn connect_to_loopback_ending(pipeline: &FilterPipeline, end: DestinationEnd) -> (String, PingoraRequestCtx) {
        use tokio::io::AsyncWriteExt as _;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let destination = tokio::spawn(async move { listener.accept().await.map(|(stream, _peer)| stream) });
        let config = serde_yaml::from_str("enabled: true\n").unwrap();
        let forward_proxy = ForwardProxyRuntime::try_from_config(&config, &allowing_private_upstreams()).unwrap();
        let (mut client, server) = tokio::io::duplex(65_536);
        let raw = format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        client.write_all(raw.as_bytes()).await.unwrap();
        let mut session = Session::new_h1(Box::new(server));
        assert!(session.read_request().await.unwrap(), "the request head must parse");
        let mut ctx = PingoraRequestCtx::default();
        let reader = tokio::spawn(read_response_head(client));
        let handled = handle(&forward_proxy, pipeline, &mut session, &mut ctx);
        let (served, head) = tokio::join!(handled, async {
            let head = reader.await.unwrap();
            // Ending the destination ends an opened tunnel.
            let destination = destination.await.unwrap();
            if let (Ok(stream), DestinationEnd::Reset) = (&destination, end) {
                stream.set_zero_linger().unwrap();
            }
            drop(destination);
            head
        });
        assert!(served.unwrap(), "every CONNECT outcome is answered by the handler");
        (head, ctx)
    }

    /// Read a response head up to and including its blank line, one byte
    /// at a time so no tunnel bytes are consumed.
    async fn read_response_head(mut client: tokio::io::DuplexStream) -> String {
        use tokio::io::AsyncReadExt as _;

        let mut head = Vec::new();
        let mut byte = [0_u8; 1];
        while !head.ends_with(b"\r\n\r\n") && client.read(&mut byte).await.unwrap_or(0) == 1 {
            head.push(byte[0]);
        }
        String::from_utf8(head).unwrap()
    }

    /// Whether `access_log` has emitted its record for this request.
    fn access_record_emitted(ctx: &mut PingoraRequestCtx, pipeline: &FilterPipeline) -> bool {
        ctx.filter_context_for(pipeline, None)
            .is_some_and(|fctx| praxis_filter::access_record_already_emitted(&fctx))
    }

    // -------------------------------------------------------------------------
    // Tunnel Close
    // -------------------------------------------------------------------------

    #[test]
    fn a_tunnel_a_peer_breaks_off_is_recorded_as_that_peer_s_failure() {
        for (reason, error_type, failed) in [
            (TunnelCloseReason::Completed, None, false),
            (TunnelCloseReason::IdleTimeout, None, false),
            (TunnelCloseReason::MaxDuration, None, false),
            (TunnelCloseReason::ClientError, Some(ERROR_TYPE_DOWNSTREAM), true),
            (
                TunnelCloseReason::DestinationError,
                Some(ERROR_TYPE_UPSTREAM_PROTOCOL),
                true,
            ),
        ] {
            let mut ctx = PingoraRequestCtx::default();
            let stats = TunnelStats {
                bytes_in: 7,
                bytes_out: 9,
                reason,
            };
            record_tunnel_close(&mut ctx, &stats, Instant::now());
            assert_eq!(record_tunnel_failure(&mut ctx, reason), failed, "{reason:?}");
            assert_eq!(ctx.error_type, error_type, "{reason:?}");
            assert_eq!(
                ctx.filter_metadata.get(TUNNEL_CLOSE_REASON),
                Some(reason.as_str()),
                "{reason:?}: the close reason is published"
            );
            assert_eq!((ctx.request_body_bytes, ctx.response_body_bytes), (7, 9), "{reason:?}");
            drop(ctx);
        }
    }

    #[tokio::test]
    async fn a_tunnel_the_destination_resets_is_an_incomplete_failed_response() {
        // The client has the 200; the logging hook then records the tunnel
        // as a response cut off midway, unsampled, with the error.
        let (response, ctx) = Box::pin(connect_to_loopback_ending(&pipeline(""), DestinationEnd::Reset)).await;
        assert_eq!(status_of(&response), 200, "the tunnel opened: {response}");
        assert_eq!(ctx.filter_metadata.get(TUNNEL_CLOSE_REASON), Some("destination_error"));
        assert_eq!(ctx.error_type, Some(ERROR_TYPE_UPSTREAM_PROTOCOL));
        assert!(
            !ctx.response_delivery_complete,
            "a broken-off tunnel is not a delivered response"
        );
    }

    #[tokio::test]
    async fn a_tunnel_both_peers_close_is_a_delivered_response() {
        let (response, ctx) = Box::pin(connect_to_loopback(&pipeline(""))).await;
        assert_eq!(status_of(&response), 200, "the tunnel opened: {response}");
        assert_eq!(ctx.filter_metadata.get(TUNNEL_CLOSE_REASON), Some("completed"));
        assert_eq!(ctx.error_type, None, "a clean close is no error");
        assert!(ctx.response_delivery_complete, "the end-of-stream pass ran");
    }

    #[test]
    fn only_2xx_counts_as_success() {
        assert!(is_success(200));
        assert!(is_success(299));
        assert!(!is_success(199), "1xx is informational");
        assert!(!is_success(300), "redirects are not success");
        assert!(!is_success(407));
    }

    #[cfg(feature = "path-normalization")]
    #[tokio::test]
    async fn a_routed_absolute_form_path_goes_on_only_when_canonical_and_utf8() {
        use tokio::io::AsyncWriteExt as _;

        let (mut client, server) = tokio::io::duplex(65_536);
        client
            .write_all(b"GET http://a.example/a/b HTTP/1.1\r\nHost: a.example\r\n\r\n")
            .await
            .unwrap();
        let mut session = Session::new_h1(Box::new(server));
        assert!(session.read_request().await.unwrap(), "the request head must parse");
        let canonical = routed_ctx(Some(praxis_core::path::CanonicalPaths::default()));
        let none = routed_ctx(None);

        assert!(
            !routed_path_is_refused(&session, &canonical),
            "a canonical path goes on"
        );
        for target in [b"http://a.example/a//b".as_slice(), b"http://a.example/a/b?q=caf\xE9"] {
            session.req_header_mut().set_raw_path(target).unwrap();
            assert!(
                routed_path_is_refused(&session, &canonical),
                "{target:?} is refused on a canonical listener"
            );
            assert!(
                !routed_path_is_refused(&session, &none),
                "{target:?} goes on from a listener that keeps paths as received"
            );
        }
    }

    /// A request context pinned to a pipeline whose path handling is `paths`.
    #[cfg(feature = "path-normalization")]
    fn routed_ctx(paths: Option<praxis_core::path::CanonicalPaths>) -> PingoraRequestCtx {
        let mut pipeline = pipeline("");
        pipeline.set_canonical_paths(paths);
        PingoraRequestCtx {
            pinned_pipeline: Some(Arc::new(pipeline)),
            ..PingoraRequestCtx::default()
        }
    }

    /// Build a filter pipeline from YAML filter entries (empty for none).
    fn pipeline(entries: &str) -> FilterPipeline {
        let mut entries: Vec<praxis_filter::FilterEntry> = if entries.is_empty() {
            Vec::new()
        } else {
            serde_yaml::from_str(entries).unwrap()
        };
        FilterPipeline::build(&mut entries, &praxis_filter::FilterRegistry::with_builtins()).unwrap()
    }

    /// Run `handle` on a raw HTTP/1 request and return the response text.
    ///
    /// The destination rules allow only `allowed.invalid:443`. The name can
    /// never resolve (RFC 6761 Section 6.4), so a request that reaches the
    /// dial phase fails it at once with 502 and nothing leaves the test
    /// process.
    async fn handle_raw(pipeline: &FilterPipeline, raw: &str) -> String {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let forward_proxy = runtime("enabled: true\nallow_destinations:\n  - host: allowed.invalid\n    port: 443\n");
        let (mut client, server) = tokio::io::duplex(65_536);
        client.write_all(raw.as_bytes()).await.unwrap();
        let mut session = Session::new_h1(Box::new(server));
        assert!(session.read_request().await.unwrap(), "the request head must parse");
        let served = handle(
            &forward_proxy,
            pipeline,
            &mut session,
            &mut PingoraRequestCtx::default(),
        )
        .await
        .unwrap();
        assert!(served, "every CONNECT outcome is answered by the handler");
        drop(session);
        let mut response = String::new();
        client.read_to_string(&mut response).await.unwrap();
        response
    }

    /// The status code of a raw HTTP/1 response.
    fn status_of(response: &str) -> u16 {
        response
            .split(' ')
            .nth(1)
            .and_then(|code| code.parse().ok())
            .expect("the response must start with a status line")
    }

    /// Parse an absolute-form target, unwrapping the result for assertions.
    fn forwarded(target: &str) -> ForwardDestination {
        forward_destination(target).unwrap()
    }

    #[test]
    fn forward_destination_http_defaults_to_port_80() {
        let parsed = forwarded("http://example.com/status/418");
        assert_eq!(parsed.destination.host, "example.com");
        assert_eq!(parsed.destination.port, 80);
        assert!(!parsed.tls);
        assert_eq!(parsed.host_header.to_str().unwrap(), "example.com");
    }

    #[test]
    fn forward_destination_https_defaults_to_port_443() {
        let parsed = forwarded("https://example.com/");
        assert_eq!(parsed.destination.port, 443);
        assert!(parsed.tls);
    }

    #[test]
    fn forward_destination_keeps_explicit_port_in_host_header() {
        let parsed = forwarded("https://api.example.com:8443/x?y=1");
        assert_eq!(parsed.destination.port, 8443);
        assert_eq!(parsed.host_header.to_str().unwrap(), "api.example.com:8443");
    }

    #[test]
    fn forward_destination_strips_userinfo_from_host_header() {
        let parsed = forwarded("http://user:secret@example.com:8080/");
        assert_eq!(parsed.host_header.to_str().unwrap(), "example.com:8080");
        assert_eq!(parsed.destination.host, "example.com");
    }

    #[test]
    fn forward_destination_rejects_origin_form() {
        assert!(forward_destination("/status/418").is_none());
    }

    #[test]
    fn forward_destination_rejects_non_http_schemes() {
        assert!(forward_destination("ftp://example.com/file").is_none());
    }

    #[test]
    fn forward_destination_rejects_hosts_filters_and_the_gate_would_read_apart() {
        // Filters see `Host`, held equal to this authority; the gate checks
        // the canonical host. Every spelling where the two differ is refused.
        for target in [
            "http://[blocked.example]/",
            "http://[1.2.3.4]/",
            "http://blocked.example./",
            "http://BLOCKED.example/",
            "http://blocked..example/",
            "http://10.1/",
            "http://[2001:DB8::1]/",
            "http://[2001:db8:0:0:0:0:0:1]/",
            "http://[::ffff:93.184.216.34]/",
        ] {
            assert!(forward_destination(target).is_none(), "{target} must be refused");
        }
        assert_eq!(forwarded("http://[::1]:8080/").destination.host, "::1");
        assert_eq!(forwarded("http://[2001:db8::1]/").destination.host, "2001:db8::1");
        assert_eq!(forwarded("http://93.184.216.34/").destination.host, "93.184.216.34");
    }

    #[test]
    fn forward_destination_refuses_a_port_out_of_range() {
        // `Authority` accepts any digits as a port; reading this one as
        // absent would check and dial port 80 instead.
        for target in [
            "http://origin.example:65536/",
            "http://origin.example:99999999999/",
            "http://user@origin.example:65536/",
        ] {
            assert!(forward_destination(target).is_none(), "{target} must be refused");
        }
    }

    #[test]
    fn forward_destination_reads_an_empty_port_as_the_default() {
        // RFC 3986 Section 3.2.3: an empty port means the scheme's default.
        assert_eq!(forwarded("http://origin.example:/").destination.port, 80);
        assert_eq!(forwarded("https://origin.example:/").destination.port, 443);
        assert_eq!(forwarded("http://user@origin.example:8080/").destination.port, 8080);
        assert_eq!(forwarded("http://[::1]:8080/").destination.port, 8080);
    }

    #[test]
    fn forward_destination_spells_the_port_one_way_in_its_host_header() {
        // RFC 3986 Section 6.2.3: each spelling names the same socket, so a
        // filter matching `Host` must see it one way.
        for (target, host) in [
            ("http://origin.example:08080/", "origin.example:8080"),
            ("http://origin.example:/", "origin.example"),
            ("http://origin.example:80/", "origin.example"),
            ("http://origin.example:080/", "origin.example"),
            ("https://origin.example:443/", "origin.example"),
            ("https://origin.example:80/", "origin.example:80"),
            ("http://[::1]:0080/", "[::1]"),
            ("https://[2001:db8::1]:08443/", "[2001:db8::1]:8443"),
        ] {
            assert_eq!(forwarded(target).host_header.to_str().unwrap(), host, "{target}");
        }
    }

    /// The `Host` a raw HTTP/1 request carries once [`set_forward_host`] has
    /// run on it, `None` when it carries none.
    async fn host_after_set_forward_host(raw: &str) -> Option<String> {
        use tokio::io::AsyncWriteExt as _;

        let (mut client, server) = tokio::io::duplex(65_536);
        client.write_all(raw.as_bytes()).await.unwrap();
        let mut session = Session::new_h1(Box::new(server));
        assert!(session.read_request().await.unwrap(), "the request head must parse");
        set_forward_host(&mut session).unwrap();
        session
            .req_header()
            .headers
            .get(http::header::HOST)
            .map(|host| host.to_str().unwrap().to_owned())
    }

    #[tokio::test]
    async fn filters_see_the_canonical_host_an_absolute_form_target_names() {
        for (raw, host) in [
            // HTTP/1.0 lets the client omit `Host`; the target still names it.
            (
                "GET http://origin.example:8080/ HTTP/1.0\r\n\r\n",
                Some("origin.example:8080"),
            ),
            // A padded or default port reaches the filters spelled one way.
            (
                "GET http://origin.example:08080/ HTTP/1.1\r\nHost: origin.example:08080\r\n\r\n",
                Some("origin.example:8080"),
            ),
            (
                "GET http://origin.example:80/ HTTP/1.0\r\nHost: origin.example:80\r\n\r\n",
                Some("origin.example"),
            ),
            // HTTP/1.1 requires `Host`: admission refuses the request without one.
            ("GET http://origin.example/ HTTP/1.1\r\n\r\n", None),
            // Origin-form and invalid targets keep the client's `Host`.
            (
                "GET / HTTP/1.1\r\nHost: origin.example:08080\r\n\r\n",
                Some("origin.example:08080"),
            ),
            (
                "GET http://ORIGIN.example/ HTTP/1.1\r\nHost: ORIGIN.example\r\n\r\n",
                Some("ORIGIN.example"),
            ),
        ] {
            assert_eq!(host_after_set_forward_host(raw).await.as_deref(), host, "{raw:?}");
        }
    }

    #[test]
    fn only_a_target_with_an_empty_path_and_no_query_names_the_whole_server() {
        for target in [
            "http://origin.example",
            "http://origin.example:8080",
            "https://user@[::1]:443",
        ] {
            assert!(
                names_whole_server(target.as_bytes()),
                "{target} names the server as a whole"
            );
        }
        for target in [
            "http://origin.example/",
            "http://origin.example?q=1",
            "http://origin.example/path",
            "/",
            "*",
        ] {
            assert!(!names_whole_server(target.as_bytes()), "{target} names a resource");
        }
    }

    #[test]
    fn origin_and_asterisk_form_targets_are_not_absolute_form() {
        for target in ["/", "/status/418?q=1", "*"] {
            assert!(
                matches!(classify_target(target.as_bytes()), ForwardTarget::NotAbsolute),
                "{target} names no forward destination"
            );
        }
    }

    #[test]
    fn absolute_form_targets_without_a_forward_destination_are_invalid() {
        // Each is absolute-form, so it must not fall back to a reverse-proxy
        // route the pipeline selected.
        for target in [
            "http://origin.example:0/",
            "ftp://origin.example/file",
            "http://ORIGIN.example/",
            "http://origin.example./",
            "http:///no-authority",
            "not a target",
        ] {
            assert!(
                matches!(classify_target(target.as_bytes()), ForwardTarget::Invalid),
                "{target} must be refused as an invalid absolute-form target"
            );
        }
        assert!(matches!(classify_target(b"http://\xff/"), ForwardTarget::Invalid));
    }

    #[test]
    fn absolute_form_targets_name_their_destination() {
        assert!(
            matches!(
                classify_target(b"https://origin.example:8443/path"),
                ForwardTarget::Destination(parsed)
                    if parsed.destination.host == "origin.example" && parsed.destination.port == 8443 && parsed.tls
            ),
            "an https target names its host, port, and TLS"
        );
    }

    /// A dial address for upstream-building tests.
    fn dial(address: &str) -> std::net::SocketAddr {
        address.parse().unwrap()
    }

    /// Idle timeout for upstream-building tests.
    const IDLE: Duration = Duration::from_secs(120);

    #[test]
    fn destination_upstream_dials_the_checked_address_with_the_name_as_host() {
        let parsed = forwarded("http://api.example.com:8080/");
        let upstream = build_destination_upstream(&parsed, dial("93.184.216.34:8080"), IDLE).unwrap();
        // The checked address is dialed as is, so nothing resolves the
        // client's name again; the Host header keeps the name it sent.
        assert_eq!(&*upstream.address, "93.184.216.34:8080");
        assert!(upstream.tls.is_none(), "plain http must not originate TLS");
        assert_eq!(
            upstream
                .authority
                .as_ref()
                .and_then(|value| value.to_str().ok())
                .unwrap(),
            "api.example.com:8080"
        );
    }

    #[test]
    fn destination_upstream_https_verifies_the_name_while_dialing_the_address() {
        let parsed = forwarded("https://api.example.com/");
        let upstream = build_destination_upstream(&parsed, dial("[2001:db8::1]:443"), IDLE).unwrap();
        assert_eq!(&*upstream.address, "[2001:db8::1]:443");
        let tls = upstream.tls.as_ref().unwrap();
        assert_eq!(
            tls.sni(),
            Some("api.example.com"),
            "SNI is the name, never fully qualified"
        );
    }

    #[test]
    fn destination_upstream_bounds_connect_reads_and_writes() {
        let parsed = forwarded("http://api.example.com/");
        let upstream =
            build_destination_upstream(&parsed, dial("93.184.216.34:80"), Duration::from_millis(1500)).unwrap();
        let options = &upstream.connection;
        assert_eq!(options.connection_timeout, Some(UPSTREAM_CONNECT_TIMEOUT));
        assert_eq!(options.total_connection_timeout, Some(UPSTREAM_CONNECT_TIMEOUT));
        assert_eq!(options.read_timeout, Some(Duration::from_millis(1500)));
        assert_eq!(options.write_timeout, Some(Duration::from_millis(1500)));
    }

    #[tokio::test]
    async fn names_resolve_through_the_per_call_resolver_and_private_answers_are_refused() {
        let destination = forwarded("http://localhost:8080/").destination;
        let config: ForwardProxyConfig = serde_yaml::from_str("enabled: true\n").unwrap();
        let allowing = ForwardProxyRuntime::try_from_config(&config, &allowing_private_upstreams()).unwrap();
        let addrs = checked_dial_addresses(&allowing, &destination)
            .await
            .expect("localhost must resolve");
        assert!(
            addrs.iter().all(|addr| addr.ip().is_loopback() && addr.port() == 8080),
            "{addrs:?}"
        );
        assert!(
            checked_dial_addresses(&runtime("enabled: true\n"), &destination)
                .await
                .is_none(),
            "a name answering with a private address is refused without allow_private_upstreams"
        );
    }

    #[tokio::test]
    async fn ip_literal_destinations_are_dialed_as_given() {
        let config: ForwardProxyConfig = serde_yaml::from_str("enabled: true\n").unwrap();
        let allowing = ForwardProxyRuntime::try_from_config(&config, &allowing_private_upstreams()).unwrap();
        for (target, expected) in [
            ("http://10.0.0.1:8080/", "10.0.0.1:8080"),
            ("http://[::1]:8080/", "[::1]:8080"),
        ] {
            let addrs = checked_dial_addresses(&allowing, &forwarded(target).destination)
                .await
                .unwrap();
            assert_eq!(addrs, [expected.parse::<std::net::SocketAddr>().unwrap()], "{target}");
        }
    }

    #[test]
    fn forward_destination_stores_ipv6_host_bare() {
        let parsed = forwarded("http://[fd00::1]:8080/");
        assert_eq!(parsed.destination.host, "fd00::1");
        assert_eq!(
            parsed.host_header.to_str().unwrap(),
            "[fd00::1]:8080",
            "the Host header keeps the brackets HTTP requires"
        );
    }

    #[test]
    fn private_ipv6_literal_destinations_are_refused() {
        // With the brackets kept, `[::1]` did not parse as an IP and slipped
        // past the private-address check.
        let forward_proxy = runtime("enabled: true\n");
        for target in ["http://[::1]/", "http://[fd00::1]:8080/", "https://[64:ff9b::a00:1]/"] {
            let parsed = forwarded(target);
            assert!(
                forward_proxy.private_literal_refused(&parsed.destination.host, parsed.destination.port),
                "{target} must be refused"
            );
        }
        // An IPv4-mapped spelling is not canonical, so it is refused at parse
        // and never reaches the dial.
        assert!(forward_destination("https://[::ffff:10.0.0.1]/").is_none());
    }
}
