// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Send a hedged request and return the first successful response.
//!
//! The load balancer has already chosen the primary endpoint. This module
//! buffers the request, races that primary against the copies `HedgeRace`
//! admits, and answers the client itself. A route whose policy cannot start
//! a second attempt keeps the normal single-upstream path.

use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::Duration,
};

use bytes::{Bytes, BytesMut};
use http::HeaderMap;
use pingora_core::Result;
use pingora_proxy::Session;
use praxis_core::{
    config::DEFAULT_MAX_BUFFER_BYTES,
    connectivity::Upstream,
    egress::PeerSpec,
    health::{ClusterHealthState, HealthRegistry},
    hedge::{HedgeAttempt, HedgeDelivery, drive},
    subrequest::{SubRequest, SubRequestClient, SubRequestError, SubResponse},
};
use praxis_filter::{EndpointReselector, FilterPipeline, TerminalResponse};

use super::super::super::context::PingoraRequestCtx;
use crate::http::body_limit::{BodyLimitPhase, body_limit_rejection};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Exchange budget when the retry policy sets no per-try timeout.
const DEFAULT_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(60);

/// Status returned when every attempt failed before an HTTP response.
const BAD_GATEWAY: u16 = 502;

// -----------------------------------------------------------------------------
// Dispatch
// -----------------------------------------------------------------------------

/// Body captured for every hedged attempt.
enum PreparedBody {
    /// Bytes to replay. Empty for a request that has no body.
    Ready(Bytes),
    /// The body is larger than the selected-upstream limit.
    TooLarge {
        /// Size the body would reach after adding the rejected chunk.
        attempted: usize,
        /// Selected-upstream buffering limit.
        limit: usize,
    },
}

/// Shared inputs for one attempt.
#[derive(Clone)]
struct AttemptPlan {
    /// Sub-request client that dials the attempt.
    client: SubRequestClient,
    /// Cluster reselector used to build the upstream and release load.
    reselector: Arc<EndpointReselector>,
    /// Request method.
    method: http::Method,
    /// Request target.
    uri: http::Uri,
    /// Request headers, before the per-attempt `Host` override.
    headers: HeaderMap,
    /// Request body replayed to every attempt.
    body: Bytes,
    /// `insecure_options.allow_private_upstreams` for this pipeline.
    allow_private: bool,
    /// Buffered response ceiling.
    limit: usize,
    /// Retry policy per-try timeout, when the cluster set one.
    per_try_ms: Option<u64>,
    /// SNI captured from the primary upstream.
    sni: Option<Arc<str>>,
    /// Cluster name for per-attempt health and metrics.
    cluster: Option<Arc<str>>,
    /// Health registry used to record each finished attempt.
    health: Option<HealthRegistry>,
    /// Protocol version the client used, copied onto the request `Via`.
    client_version: http::Version,
    /// Last attempt that failed before an HTTP response.
    misses: Arc<Mutex<Option<SubRequestError>>>,
}

/// Releases the load-balancer in-flight slot when the attempt ends or is cancelled.
struct Release {
    /// Cluster reselector that counted this attempt.
    reselector: Arc<EndpointReselector>,
    /// Endpoint whose slot is released.
    address: Arc<str>,
}

impl Drop for Release {
    fn drop(&mut self) {
        self.reselector.release(self.address.as_ref());
    }
}

/// Race the route when its policy can start more than the primary attempt.
///
/// Returns `Ok(true)` when this function has written the client response.
#[expect(
    clippy::too_many_lines,
    reason = "body capture, the race, and the client response stay on one path"
)]
#[expect(clippy::large_stack_frames, reason = "Pingora session types are large")]
pub(in crate::http) async fn dispatch(
    pipeline: &FilterPipeline,
    session: &mut Session,
    ctx: &mut PingoraRequestCtx,
) -> Result<bool> {
    if !should_dispatch(session, ctx) {
        return Ok(false);
    }
    let Some(client) = pipeline.subrequest_client().cloned() else {
        return Ok(false);
    };
    let body = match prepare_body(pipeline, session, ctx).await {
        Ok(PreparedBody::Ready(body)) => body,
        Ok(PreparedBody::TooLarge { attempted, limit }) => {
            return Ok(reject_oversized(session, ctx, limit, attempted).await);
        },
        Err(error) => return preparation_failed(ctx, error),
    };
    let plan = match AttemptPlan::from_request(client, ctx, session, body) {
        Ok(plan) => plan,
        Err(error) => return preparation_failed(ctx, error),
    };
    let raced = tokio::select! {
        biased;
        delivery = Box::pin(race_attempts(ctx, plan)) => Ok(delivery),
        closed = session.as_downstream_mut().read_body_or_idle(true) => Err(closed),
    };
    let (delivery, miss) = match raced {
        Ok(pair) => pair,
        Err(closed) => return client_closed(ctx, closed),
    };
    if let HedgeDelivery::Failed {
        status: None,
        response: None,
    } = &delivery
    {
        end_lease(ctx);
        return Err(match miss {
            Some(
                SubRequestError::ResponseTooLargeWithStatus { actual, limit, .. }
                | SubRequestError::ResponseTooLarge { actual, limit },
            ) => super::super::connected_to_upstream::local_response_size_error(
                ctx,
                actual,
                limit,
                "hedged upstream response exceeds configured body limit",
            ),
            miss => upstream_failure(miss),
        });
    }
    note_delivery_winner(ctx, &delivery);
    end_lease(ctx);
    let terminal = terminal_for(session, pipeline, delivery);
    Box::pin(super::terminal_responses::run_terminal_response(
        pipeline, session, ctx, terminal,
    ))
    .await;
    Ok(true)
}

/// The client went away during the race. No response was written, so return
/// the read error. A clean completion is still a close: H1 `finish` would
/// otherwise reuse the connection.
fn client_closed(ctx: &mut PingoraRequestCtx, closed: Result<Option<Bytes>>) -> Result<bool> {
    end_lease(ctx);
    let error = match closed {
        Err(error) => error.into_down(),
        Ok(_) => pingora_core::Error::new_down(pingora_core::ErrorType::ConnectionClosed),
    };
    ctx.stamp_error_type(crate::http::pingora::metrics::error_type_for(
        error.etype(),
        error.esource(),
    ));
    Err(error)
}

/// Whether this request should leave the single-upstream path.
fn should_dispatch(session: &Session, ctx: &PingoraRequestCtx) -> bool {
    if ctx.connection_upgraded
        || is_upgrade(session)
        || !ctx.request_is_idempotent
        || is_grpc(session)
        || is_event_stream(session)
    {
        return false;
    }
    let Some(policy) = ctx.hedge_policy.as_ref() else {
        return false;
    };
    policy.max_attempts() > 1
        && ctx.endpoint_reselector.is_some()
        && ctx.upstream.as_ref().is_some_and(|upstream| {
            ctx.attempted_endpoints
                .last()
                .is_some_and(|picked| picked.as_ref() == upstream.address.as_ref())
        })
}

/// `CONNECT` and `Upgrade` stay on the single connection.
fn is_upgrade(session: &Session) -> bool {
    session.req_header().method == http::Method::CONNECT
        || session.req_header().headers.contains_key(http::header::UPGRADE)
}

/// Unary gRPC carries status in trailers this path cannot relay.
fn is_grpc(session: &Session) -> bool {
    has_header_prefix(session, http::header::CONTENT_TYPE, b"application/grpc")
}

/// An event stream has to stay on the streaming path.
fn is_event_stream(session: &Session) -> bool {
    contains_header_ascii(
        &session.req_header().headers,
        http::header::ACCEPT,
        b"text/event-stream",
    )
}

/// `header`'s value starts with `prefix`, ignoring ASCII case.
fn has_header_prefix(session: &Session, header: http::HeaderName, prefix: &[u8]) -> bool {
    session.req_header().headers.get(header).is_some_and(|value| {
        value
            .as_bytes()
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
    })
}

/// `header`'s value contains `needle`, ignoring ASCII case.
fn contains_header_ascii(headers: &HeaderMap, header: http::HeaderName, needle: &[u8]) -> bool {
    headers.get_all(header).iter().any(|value| {
        value
            .as_bytes()
            .windows(needle.len())
            .any(|window| window.eq_ignore_ascii_case(needle))
    })
}

/// Release preparation resources and let the final error handler respond.
fn preparation_failed(ctx: &mut PingoraRequestCtx, error: Box<pingora_core::Error>) -> Result<bool> {
    release_selected(ctx);
    end_lease(ctx);
    Err(error)
}

/// Reject a body the hedge cannot replay, and drop the primary's load slot.
async fn reject_oversized(session: &mut Session, ctx: &mut PingoraRequestCtx, limit: usize, attempted: usize) -> bool {
    release_selected(ctx);
    end_lease(ctx);
    ctx.stamp_error_type(crate::http::pingora::metrics::ERROR_TYPE_FILTER_REJECT);
    let rejection = body_limit_rejection(
        limit,
        u64::try_from(attempted).unwrap_or(u64::MAX),
        BodyLimitPhase::Hedge,
    );
    super::super::super::convert::send_rejection_for(session, rejection, ctx).await;
    true
}

// -----------------------------------------------------------------------------
// Body
// -----------------------------------------------------------------------------

/// Take the buffered body, or read it from the client.
async fn prepare_body(
    pipeline: &FilterPipeline,
    session: &mut Session,
    ctx: &mut PingoraRequestCtx,
) -> Result<PreparedBody> {
    let limit = pipeline.selected_upstream_request_body_limit();
    if let Some(chunks) = ctx.adapted_request_body.take() {
        return Ok(concat(chunks, limit));
    }
    if let Some(chunks) = ctx.pre_read_body.take() {
        return Ok(concat(chunks, limit));
    }
    read_downstream(pipeline, session, ctx, limit).await
}

/// Join buffered chunks, refusing a body past `limit`.
fn concat(chunks: VecDeque<Bytes>, limit: usize) -> PreparedBody {
    let mut buf = BytesMut::new();
    for chunk in chunks {
        let attempted = buf.len().saturating_add(chunk.len());
        if attempted > limit {
            return PreparedBody::TooLarge { attempted, limit };
        }
        buf.extend_from_slice(&chunk);
    }
    PreparedBody::Ready(buf.freeze())
}

/// Read the client body until it ends or passes `limit`.
///
/// Chunks read here have not been through `request_body_filter`. Adapted and
/// pre-read bodies already have, so this is the only path that runs it.
async fn read_downstream(
    pipeline: &FilterPipeline,
    session: &mut Session,
    ctx: &mut PingoraRequestCtx,
    limit: usize,
) -> Result<PreparedBody> {
    if expects_continue(session) {
        session.write_continue_response().await?;
    }
    let mut buf = BytesMut::new();
    loop {
        let mut piece = session
            .downstream_session
            .read_request_body()
            .await
            .map_err(pingora_core::Error::into_down)?;
        let end_of_stream = piece.is_none();
        super::super::request_body_filter::execute(pipeline, &mut piece, end_of_stream, ctx).await?;
        let Some(chunk) = piece else {
            if end_of_stream {
                return Ok(PreparedBody::Ready(buf.freeze()));
            }
            continue;
        };
        let attempted = buf.len().saturating_add(chunk.len());
        if attempted > limit {
            return Ok(PreparedBody::TooLarge { attempted, limit });
        }
        buf.extend_from_slice(&chunk);
        if end_of_stream {
            return Ok(PreparedBody::Ready(buf.freeze()));
        }
    }
}

/// The client asked for `100 Continue` before sending the body.
fn expects_continue(session: &Session) -> bool {
    session
        .req_header()
        .headers
        .get(http::header::EXPECT)
        .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"100-continue"))
}

// -----------------------------------------------------------------------------
// Race
// -----------------------------------------------------------------------------

/// Dial the attempts [`drive`] asks for and return its decision.
async fn race_attempts(
    ctx: &PingoraRequestCtx,
    plan: AttemptPlan,
) -> (HedgeDelivery<SubResponse>, Option<SubRequestError>) {
    let Some(policy) = ctx.hedge_policy.as_ref() else {
        return (no_response(), None);
    };
    let Some(primary) = ctx.upstream.as_ref().map(|upstream| Arc::clone(&upstream.address)) else {
        return (no_response(), None);
    };
    let misses = Arc::clone(&plan.misses);
    let delivery = Box::pin(drive_plan(Box::new(plan), primary, policy, ctx)).await;
    let miss = misses.lock().ok().and_then(|mut slot| slot.take());
    (delivery, miss)
}

/// No attempt could be started.
fn no_response() -> HedgeDelivery<SubResponse> {
    HedgeDelivery::Failed {
        status: None,
        response: None,
    }
}

/// Run the race for a prepared plan.
async fn drive_plan(
    plan: Box<AttemptPlan>,
    primary: Arc<str>,
    policy: &praxis_core::config::HedgePolicy,
    ctx: &PingoraRequestCtx,
) -> HedgeDelivery<SubResponse> {
    let registry = ctx
        .pinned_pipeline
        .as_ref()
        .and_then(|pinned| pinned.health_registry().cloned());
    let cluster = ctx.cluster.clone();
    let reselector = Arc::clone(&plan.reselector);
    drive(
        policy.start_race(),
        move |exclude| next_address(&primary, &reselector, registry.as_ref(), cluster.as_deref(), exclude),
        move |address| {
            let plan = plan.clone();
            Box::pin(run_attempt(plan, address))
        },
    )
    .await
}

/// Next endpoint. The first call is the primary the load balancer already counted.
fn next_address(
    primary: &Arc<str>,
    reselector: &EndpointReselector,
    registry: Option<&HealthRegistry>,
    cluster: Option<&str>,
    exclude: &[Arc<str>],
) -> Option<Arc<str>> {
    if exclude.is_empty() {
        return Some(Arc::clone(primary));
    }
    reselector
        .select_address(health_state(registry, cluster), exclude)
        .and_then(|address| {
            if exclude.iter().any(|started| started.as_ref() == address.as_ref()) {
                reselector.release(address.as_ref());
                None
            } else {
                Some(address)
            }
        })
}

/// Health snapshot for `cluster`, when the pipeline has a registry.
fn health_state<'a>(registry: Option<&'a HealthRegistry>, cluster: Option<&str>) -> Option<&'a ClusterHealthState> {
    let registry = registry?;
    let cluster = cluster?;
    registry.get(cluster)
}

/// Dial one attempt. Dropping the future releases its load slot and drops the exchange.
async fn run_attempt(plan: Box<AttemptPlan>, address: Arc<str>) -> HedgeAttempt<SubResponse> {
    let _release = Release {
        reselector: Arc::clone(&plan.reselector),
        address: Arc::clone(&address),
    };
    let upstream = Box::new(prepared_upstream(plan.as_ref(), Arc::clone(&address)));
    let peer = PeerSpec::from_upstream(upstream.as_ref(), plan.allow_private);
    let Ok(mut peer) = Box::pin(peer).await else {
        // The peer was never dialed, so this is not a passive-health failure.
        // Keep the miss so a race that never gets an HTTP response is still an
        // upstream connect error for the client.
        remember_miss(
            &plan.misses,
            SubRequestError::Connect("upstream peer could not be built".to_owned()),
        );
        return missed();
    };
    // Runtime trust anchors apply only where the cluster set no CA of its own;
    // the backend makes that call when it dials.
    peer.trust_anchors = plan.client.upstream_ca();
    let (attempt, transport_fault, miss) = Box::pin(exchange(plan.as_ref(), upstream.as_ref(), Box::new(peer))).await;
    let observed = observed_status(attempt.status, miss.as_ref());
    if let Some(miss) = miss {
        remember_miss(&plan.misses, miss);
    }
    observe(
        plan.cluster.as_ref(),
        plan.health.as_ref(),
        address.as_ref(),
        observed,
        transport_fault,
    );
    attempt
}

/// Keep a halting response-size failure when a sibling later fails.
fn remember_miss(misses: &Mutex<Option<SubRequestError>>, miss: SubRequestError) {
    if let Ok(mut slot) = misses.lock()
        && !slot.as_ref().is_some_and(halts_for_size)
    {
        *slot = Some(miss);
    }
}

/// Whether a local size failure prevents further hedge attempts.
fn halts_for_size(error: &SubRequestError) -> bool {
    match error {
        SubRequestError::ResponseTooLarge { .. } => true,
        SubRequestError::ResponseTooLargeWithStatus { status, .. } => !(500..600).contains(status),
        _ => false,
    }
}

/// Send `upstream` and map a transport failure to a missed attempt.
///
/// The flag is true only for a connect, I/O, or deadline failure. An HTTP
/// response, including a 5xx, is classified from its status. Admission, an
/// already-open circuit, a local request error, and a body that is too large
/// to buffer are not evidence about that endpoint.
#[expect(
    clippy::large_stack_frames,
    reason = "the exchange future is built on the stack before it is boxed"
)]
async fn exchange(
    plan: &AttemptPlan,
    upstream: &Upstream,
    peer: Box<PeerSpec>,
) -> (HedgeAttempt<SubResponse>, bool, Option<SubRequestError>) {
    let request = Box::new(subrequest_from(plan, upstream.authority.clone()));
    let timeout = exchange_timeout(plan.per_try_ms);
    let exchange = plan
        .client
        .execute_abandon_neutral(peer.as_ref(), request.as_ref(), plan.limit, timeout, None);
    match Box::pin(exchange).await {
        Ok(response) => answered(response),
        Err(err) => missed_exchange(err),
    }
}

/// A response arrived. Its status decides whether the race is won.
fn answered(response: SubResponse) -> (HedgeAttempt<SubResponse>, bool, Option<SubRequestError>) {
    let status = response.status;
    (
        HedgeAttempt {
            status: Some(status),
            response: Some(response),
            halt: false,
        },
        false,
        None,
    )
}

/// The verified upstream head status, when one was reported.
fn observed_status(status: Option<u16>, miss: Option<&SubRequestError>) -> Option<u16> {
    status.or(match miss {
        Some(SubRequestError::ResponseTooLargeWithStatus { status, .. }) => Some(*status),
        _ => None,
    })
}

/// No HTTP response. A non-5xx size failure stops new attempts; only a connect,
/// I/O, or deadline failure counts against the endpoint.
fn missed_exchange(err: SubRequestError) -> (HedgeAttempt<SubResponse>, bool, Option<SubRequestError>) {
    let halt = halts_for_size(&err);
    let fault = endpoint_transport_fault(&err);
    (
        HedgeAttempt {
            status: None,
            response: None,
            halt,
        },
        fault,
        Some(err),
    )
}

/// Connect, I/O, and deadline errors are the endpoint's. The same set is a
/// circuit-breaker failure.
fn endpoint_transport_fault(err: &SubRequestError) -> bool {
    matches!(
        err,
        SubRequestError::Connect(_) | SubRequestError::Io(_) | SubRequestError::DeadlineExceeded
    )
}

/// Upstream for `address`, with the primary's SNI and the retry per-try budget.
fn prepared_upstream(plan: &AttemptPlan, address: Arc<str>) -> Upstream {
    let mut upstream = plan.reselector.build_upstream(address);
    if let Some(sni) = &plan.sni
        && let Some(tls) = upstream.tls.as_mut()
        && tls.sni().is_none()
    {
        tls.set_sni(Arc::clone(sni));
    }
    tighten(&mut upstream, plan.per_try_ms);
    upstream
}

/// Shrink the connection budget to the retry policy's per-try timeout.
fn tighten(upstream: &mut Upstream, per_try_ms: Option<u64>) {
    let Some(per_try_ms) = per_try_ms else {
        return;
    };
    let timeout = Duration::from_millis(per_try_ms);
    let opts = Arc::make_mut(&mut upstream.connection);
    opts.connection_timeout = Some(timeout);
    opts.total_connection_timeout = Some(timeout);
    opts.read_timeout = Some(timeout);
    opts.write_timeout = Some(timeout);
}

/// Build the replayed sub-request, applying this attempt's `Host`.
///
/// A cluster authority wins. Otherwise an HTTP/2 request that carried
/// `:authority` and no `Host` keeps the URI authority, so a name-based
/// backend does not fall through to the endpoint address.
fn subrequest_from(plan: &AttemptPlan, authority: Option<http::HeaderValue>) -> SubRequest {
    let mut headers = plan.headers.clone();
    if let Some(authority) = authority {
        headers.insert(http::header::HOST, authority);
    } else if !headers.contains_key(http::header::HOST)
        && let Some(host) = plan
            .uri
            .authority()
            .and_then(|uri_authority| http::HeaderValue::from_str(uri_authority.as_str()).ok())
    {
        headers.insert(http::header::HOST, host);
    }
    super::super::via::append_map_via(&mut headers, plan.client_version);
    SubRequest {
        method: plan.method.clone(),
        uri: plan.uri.clone(),
        headers,
        body: plan.body.clone(),
    }
}

/// Record a finished attempt. Successes are left to the logging hook, which
/// sees only the winner. A 5xx or a connect, I/O, or deadline miss is
/// recorded here because that hook never sees the losing attempt. An error
/// the endpoint did not cause is not recorded.
fn observe(
    cluster: Option<&Arc<str>>,
    health: Option<&HealthRegistry>,
    address: &str,
    status: Option<u16>,
    transport_fault: bool,
) {
    let Some(cluster) = cluster else {
        return;
    };
    let endpoint_fault = match status {
        Some(code) => code >= 500,
        None => transport_fault,
    };
    if endpoint_fault
        && let Some(health) = health.and_then(|registry| registry.get(cluster.as_ref()))
        && let Some(idx) = health.endpoint_index(address)
    {
        super::super::health_util::record_hedge_attempt(health.as_ref(), cluster, idx, true);
    }
    let cluster_label = ::metrics::SharedString::from(Arc::clone(cluster));
    match status {
        Some(status) => crate::http::pingora::metrics::record_upstream_request(
            cluster_label,
            ::metrics::SharedString::from(Arc::<str>::from(address)),
            crate::http::pingora::metrics::status_class(status),
        ),
        None if transport_fault => crate::http::pingora::metrics::record_upstream_connect_failure(cluster_label),
        None => {},
    }
}

/// An attempt that ended before a usable HTTP response.
fn missed<T>() -> HedgeAttempt<T> {
    HedgeAttempt {
        status: None,
        response: None,
        halt: false,
    }
}

/// SNI already chosen for the primary upstream.
fn primary_sni(ctx: &PingoraRequestCtx) -> Option<Arc<str>> {
    ctx.upstream.as_ref()?.tls.as_ref()?.sni().map(Arc::from)
}

/// Whole-exchange deadline for one attempt.
///
/// The retry policy's per-try timeout is that deadline. A cluster that only
/// sets a handshake or read timeout does not turn that into the exchange
/// budget: a slow hedged response would otherwise become a 502. Hedge
/// `per_try_timeout_ms` is the delay before the next copy, not this deadline.
fn exchange_timeout(per_try_ms: Option<u64>) -> Duration {
    per_try_ms.map_or(DEFAULT_ATTEMPT_TIMEOUT, Duration::from_millis)
}

impl AttemptPlan {
    /// Capture the client request and the cluster dial settings.
    fn from_request(client: SubRequestClient, ctx: &PingoraRequestCtx, session: &Session, body: Bytes) -> Result<Self> {
        let Some(reselector) = ctx.endpoint_reselector.clone() else {
            return Err(pingora_core::Error::explain(
                pingora_core::ErrorType::InternalError,
                "hedged request has no endpoint reselector",
            ));
        };
        let req = session.req_header();
        let pinned = ctx.pinned_pipeline.as_ref();
        Ok(Self {
            client,
            reselector,
            method: req.method.clone(),
            uri: request_uri(ctx, &req.uri)?,
            headers: req.headers.clone(),
            body,
            allow_private: pinned.is_some_and(|pipeline| pipeline.allow_private_upstreams()),
            limit: pinned.map_or(DEFAULT_MAX_BUFFER_BYTES, |pipeline| pipeline.response_buffer_limit()),
            per_try_ms: ctx.retry_policy.as_ref().and_then(|policy| policy.per_try_timeout_ms),
            sni: primary_sni(ctx),
            cluster: ctx.cluster.clone(),
            health: pinned.and_then(|pipeline| pipeline.health_registry().cloned()),
            client_version: ctx.client_http_version.unwrap_or(http::Version::HTTP_11),
            misses: Arc::new(Mutex::new(None)),
        })
    }
}

/// Upstream target, including a validated path rewrite.
fn request_uri(ctx: &PingoraRequestCtx, original: &http::Uri) -> Result<http::Uri> {
    let uri = if let Some(new_path) = ctx.rewritten_path.as_deref() {
        replace_path(original, new_path)?
    } else {
        original.clone()
    };
    let Some(base) = ctx.upstream.as_ref().and_then(|upstream| upstream.base_path.as_deref()) else {
        return Ok(uri);
    };
    prefix_base_path(uri, base)
}

/// Keep the original scheme and authority, and replace only the path.
fn replace_path(original: &http::Uri, new_path: &str) -> Result<http::Uri> {
    let rewritten = rewritten_uri(new_path)?;
    let mut parts = original.clone().into_parts();
    parts.path_and_query = rewritten.path_and_query().cloned();
    http::Uri::from_parts(parts).map_err(|err| {
        pingora_core::Error::because(
            pingora_core::ErrorType::InvalidHTTPHeader,
            format!("request target is not valid with rewritten path {new_path}"),
            err,
        )
        .into_down()
    })
}

/// Apply a route path rewrite. The path must be an origin-form path.
fn rewritten_uri(new_path: &str) -> Result<http::Uri> {
    if !new_path.starts_with('/') || new_path.starts_with("//") {
        return Err(pingora_core::Error::explain(
            pingora_core::ErrorType::InternalError,
            format!("rewritten path must start with / but not //: {new_path}"),
        ));
    }
    let uri = new_path.parse::<http::Uri>().map_err(|err| {
        pingora_core::Error::explain(
            pingora_core::ErrorType::InternalError,
            format!("invalid rewritten path: {new_path}: {err}"),
        )
    })?;
    if uri.scheme().is_some() || uri.authority().is_some() {
        return Err(pingora_core::Error::explain(
            pingora_core::ErrorType::InternalError,
            format!("rewritten path contains scheme or authority: {new_path}"),
        ));
    }
    if super::super::path_traversal::has_dot_dot_traversal(uri.path()) {
        return Err(pingora_core::Error::explain(
            pingora_core::ErrorType::InternalError,
            format!("rewritten path contains '..' traversal: {new_path}"),
        ));
    }
    Ok(uri)
}

/// Prepend the cluster base path, keeping the query and any URI authority.
///
/// The asterisk-form target of a server-wide `OPTIONS` (RFC 9112 Section
/// 3.2.4) names no resource, so it is left as `*`, as the single-upstream
/// path leaves it; prefixed, it would ask about a resource such as `/api*`.
fn prefix_base_path(uri: http::Uri, base: &str) -> Result<http::Uri> {
    if uri.path() == "*" {
        return Ok(uri);
    }
    let path_and_query = uri
        .path_and_query()
        .map_or_else(|| "/".to_owned(), |path| path.as_str().to_owned());
    let mut parts = uri.into_parts();
    parts.path_and_query = Some(
        http::uri::PathAndQuery::try_from(format!("{base}{path_and_query}")).map_err(|err| {
            pingora_core::Error::because(
                pingora_core::ErrorType::InvalidHTTPHeader,
                format!("request path is not valid with base path {base} prepended"),
                err,
            )
        })?,
    );
    http::Uri::from_parts(parts).map_err(|err| {
        pingora_core::Error::because(
            pingora_core::ErrorType::InvalidHTTPHeader,
            format!("request target is not valid with base path {base} prepended"),
            err,
        )
    })
}

// -----------------------------------------------------------------------------
// Response
// -----------------------------------------------------------------------------

/// Record only a ready hedge winner as a forwarded endpoint.
fn note_delivery_winner<T>(ctx: &mut PingoraRequestCtx, delivery: &HedgeDelivery<T>) {
    if let HedgeDelivery::Ready { address, .. } = delivery {
        note_winner(ctx, address);
    }
}

/// Point passive health at the endpoint that won.
fn note_winner(ctx: &mut PingoraRequestCtx, address: &Arc<str>) {
    ctx.upstream_contacted = true;
    ctx.extensions
        .insert(praxis_filter::UpstreamForwardedEndpoint(Arc::clone(address)));
    ctx.selected_endpoint_index = Some(endpoint_index(ctx, address.as_ref()));
    if let Some(reselector) = &ctx.endpoint_reselector {
        ctx.upstream = Some(reselector.build_upstream(Arc::clone(address)));
    }
}

/// Health index for `address`, or [`usize::MAX`] when the registry has no such endpoint.
fn endpoint_index(ctx: &PingoraRequestCtx, address: &str) -> usize {
    let registry = ctx.pinned_pipeline.as_ref().and_then(|pinned| pinned.health_registry());
    let cluster = ctx.cluster.as_deref();
    health_state(registry, cluster)
        .and_then(|health| health.endpoint_index(address))
        .unwrap_or(usize::MAX)
}

/// Drop the primary's in-flight slot when this request never spawned an attempt.
fn release_selected(ctx: &PingoraRequestCtx) {
    if let (Some(reselector), Some(upstream)) = (&ctx.endpoint_reselector, &ctx.upstream) {
        reselector.release(upstream.address.as_ref());
    }
}

/// Return the cluster admission slot now, before the response phase would.
fn end_lease(ctx: &mut PingoraRequestCtx) {
    ctx.filter_metadata.remove("lb.selected");
    if let Some(lease) = &ctx.cluster_admission {
        lease.release();
    }
}

/// Client response for the race decision.
fn terminal_for(
    session: &mut Session,
    pipeline: &FilterPipeline,
    delivery: HedgeDelivery<SubResponse>,
) -> TerminalResponse {
    match delivery {
        HedgeDelivery::Ready { response, .. } => from_response(session, pipeline, response),
        HedgeDelivery::Failed { status, response } => response.map_or_else(
            || TerminalResponse::new(client_status(status)),
            |response| from_response(session, pipeline, response),
        ),
    }
}

/// Copy a sub-request response into a terminal response.
///
/// The winner skips the rest of `response_filter`. Compression and both `Via`
/// directions still run: the request entry was added when the attempt was
/// built, and the response entry records the upstream protocol.
fn from_response(session: &mut Session, pipeline: &FilterPipeline, mut response: SubResponse) -> TerminalResponse {
    super::super::via::append_map_via(&mut response.headers, response.version);
    if let Some(header) = pingora_response(response.status, &response.headers) {
        super::super::compression::adjust_compression(session, &header, pipeline.compression_config());
    }
    let mut terminal = TerminalResponse::new(client_status(Some(response.status))).with_headers(response.headers);
    if !response.body.is_empty() {
        terminal = terminal.with_body(response.body);
    }
    terminal
}

/// Pingora header for compression adjustment. A status outside `100..=999` is skipped.
fn pingora_response(status: u16, headers: &HeaderMap) -> Option<pingora_http::ResponseHeader> {
    let code = http::StatusCode::from_u16(status).ok()?;
    let mut header = pingora_http::ResponseHeader::build(code, Some(headers.len())).ok()?;
    for (name, value) in headers {
        let _append = header.append_header(name.clone(), value.clone());
    }
    Some(header)
}

/// Map a status-less miss onto the error `fail_to_proxy` already answers.
fn upstream_failure(miss: Option<SubRequestError>) -> Box<pingora_core::Error> {
    use pingora_core::ErrorType;
    match miss {
        Some(SubRequestError::Connect(message)) if io_is_timeout(&message) => {
            pingora_core::Error::new_up(ErrorType::ConnectTimedout)
        },
        Some(SubRequestError::Connect(_)) => pingora_core::Error::new_up(ErrorType::ConnectError),
        Some(SubRequestError::DeadlineExceeded | SubRequestError::StreamIdleTimeout { .. }) => {
            pingora_core::Error::new_up(ErrorType::ReadTimedout)
        },
        Some(SubRequestError::Io(message)) if io_is_timeout(&message) => {
            pingora_core::Error::new_up(ErrorType::ReadTimedout)
        },
        Some(
            SubRequestError::Io(_)
            | SubRequestError::ResponseTooLarge { .. }
            | SubRequestError::ResponseTooLargeWithStatus { .. },
        ) => pingora_core::Error::new_up(ErrorType::ReadError),
        Some(SubRequestError::CircuitOpen { .. } | SubRequestError::AdmissionTimeout { .. }) => {
            pingora_core::Error::new_up(ErrorType::ConnectError)
        },
        Some(_) | None => {
            pingora_core::Error::explain(ErrorType::InternalError, "hedged request failed before a response")
        },
    }
}

/// A miss whose message names a timeout, matching `fail_to_proxy`.
fn io_is_timeout(message: &str) -> bool {
    message.to_ascii_lowercase().contains("timeout")
}

/// Map an attempt status onto a status [`TerminalResponse`] can send.
fn client_status(status: Option<u16>) -> u16 {
    match status {
        Some(status) if (200..=599).contains(&status) => status,
        _ => BAD_GATEWAY,
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, reason = "tests")]
mod tests {
    use super::*;

    #[test]
    fn accept_sse_in_later_field_stays_streaming() {
        for values in [
            vec!["text/event-stream", "application/json"],
            vec!["application/json", "text/event-stream"],
            vec!["application/json, text/event-stream"],
            vec!["application/json", "TEXT/EVENT-STREAM"],
        ] {
            let mut headers = HeaderMap::new();
            for value in values {
                headers.append(http::header::ACCEPT, value.parse().unwrap());
            }
            assert!(
                contains_header_ascii(&headers, http::header::ACCEPT, b"text/event-stream"),
                "every Accept field must participate in the SSE gate"
            );
        }
        let mut headers = HeaderMap::new();
        headers.append(http::header::ACCEPT, "application/json".parse().unwrap());
        headers.append(http::header::ACCEPT, "text/plain".parse().unwrap());
        assert!(!contains_header_ascii(
            &headers,
            http::header::ACCEPT,
            b"text/event-stream"
        ));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "compare authentic winner and failed race affinity evidence"
    )]
    fn successful_hedge_marks_only_winning_endpoint_for_stickiness() {
        let mut ctx = PingoraRequestCtx::default();
        let winner: Arc<str> = Arc::from("10.0.0.2:80");
        note_delivery_winner(
            &mut ctx,
            &HedgeDelivery::Ready {
                address: Arc::clone(&winner),
                response: (),
            },
        );
        assert_eq!(
            ctx.extensions
                .get::<praxis_filter::UpstreamForwardedEndpoint>()
                .map(|marker| &marker.0),
            Some(&winner),
            "a real hedge winner must be eligible for header affinity"
        );
        drop(ctx);

        let mut failed = PingoraRequestCtx::default();
        note_delivery_winner(
            &mut failed,
            &HedgeDelivery::<()>::Failed {
                status: Some(502),
                response: None,
            },
        );
        assert!(
            failed
                .extensions
                .get::<praxis_filter::UpstreamForwardedEndpoint>()
                .is_none(),
            "a failed race cannot establish a header binding"
        );
        drop(failed);
    }

    #[test]
    fn preparation_rejection_reaches_the_final_error_handler() {
        let mut ctx = PingoraRequestCtx {
            pending_rejection: Some(praxis_filter::Rejection::status(413)),
            ..PingoraRequestCtx::default()
        };
        let error = preparation_failed(
            &mut ctx,
            pingora_core::Error::new(pingora_core::ErrorType::HTTPStatus(413)),
        )
        .expect_err("a pending rejection must not be mistaken for a delivered response");

        assert_eq!(error.etype(), &pingora_core::ErrorType::HTTPStatus(413));
        assert_eq!(
            ctx.pending_rejection.as_ref().map(|rejection| rejection.status),
            Some(413)
        );
        drop(ctx);
    }

    #[test]
    fn client_status_keeps_final_http_statuses() {
        assert_eq!(client_status(Some(200)), 200);
        assert_eq!(client_status(Some(404)), 404);
        assert_eq!(client_status(Some(503)), 503);
        assert_eq!(
            client_status(Some(101)),
            BAD_GATEWAY,
            "a 1xx cannot be the client response"
        );
        assert_eq!(client_status(None), BAD_GATEWAY);
    }

    #[test]
    fn only_transport_errors_count_against_the_endpoint() {
        assert!(endpoint_transport_fault(&SubRequestError::Connect(
            "refused".to_owned()
        )));
        assert!(endpoint_transport_fault(&SubRequestError::Io("reset".to_owned())));
        assert!(endpoint_transport_fault(&SubRequestError::DeadlineExceeded));
        assert!(!endpoint_transport_fault(&SubRequestError::AdmissionTimeout {
            max_connections: 8
        }));
        assert!(!endpoint_transport_fault(&SubRequestError::CircuitOpen {
            peer: "10.0.0.1:80".to_owned()
        }));
        assert!(!endpoint_transport_fault(&SubRequestError::InvalidRequest(
            "bad".to_owned()
        )));
        assert!(!endpoint_transport_fault(&SubRequestError::ResponseTooLarge {
            actual: 20,
            limit: 10
        }));
    }

    #[test]
    fn concat_stops_at_the_limit() {
        let chunks = VecDeque::from([Bytes::from_static(b"hello"), Bytes::from_static(b"!")]);
        assert!(matches!(
            concat(chunks, 5),
            PreparedBody::TooLarge { attempted: 6, limit: 5 }
        ));
        let chunks = VecDeque::from([Bytes::from_static(b"hi")]);
        let PreparedBody::Ready(body) = concat(chunks, 5) else {
            panic!("a short body is replayable");
        };
        assert_eq!(body.as_ref(), b"hi");
    }

    #[test]
    fn rewrite_keeps_the_authority_of_an_h2_target() {
        let original = "https://api.example.com/v1/users".parse::<http::Uri>().unwrap();
        let ctx = PingoraRequestCtx {
            rewritten_path: Some("/users".to_owned()),
            ..PingoraRequestCtx::default()
        };
        let uri = request_uri(&ctx, &original).unwrap();
        drop(ctx);
        assert_eq!(
            uri.authority().map(http::uri::Authority::as_str),
            Some("api.example.com"),
            "the rewrite keeps the h2 authority"
        );
        assert_eq!(uri.path(), "/users", "and still replaces the path");
    }

    #[test]
    fn base_path_leaves_the_asterisk_target_alone() {
        // RFC 9112 Section 3.2.4: `OPTIONS *` asks about the server as a
        // whole; `/api*` would ask about a resource.
        let ctx = PingoraRequestCtx {
            upstream: Some(Upstream {
                address: Arc::from("127.0.0.1:8080"),
                authority: None,
                base_path: Some(Arc::from("/api")),
                connection: Arc::new(praxis_core::connectivity::ConnectionOptions::default()),
                tls: None,
            }),
            ..PingoraRequestCtx::default()
        };
        let asterisk = request_uri(&ctx, &http::Uri::from_static("*")).unwrap();
        let resource = request_uri(&ctx, &http::Uri::from_static("/users?page=2")).unwrap();
        drop(ctx);
        assert_eq!(asterisk.to_string(), "*", "the asterisk target is not prefixed");
        assert_eq!(resource.to_string(), "/api/users?page=2", "a resource target still is");
    }

    #[test]
    fn observed_attempts_add_one_upstream_metric_each_with_their_real_class() {
        use crate::http::pingora::metrics::{install_prometheus_recorder, render_prometheus};

        let _recorder = install_prometheus_recorder();
        let cluster: Arc<str> = Arc::from("hedge-metric-test");

        observe(Some(&cluster), None, "10.9.8.1:80", Some(200), false);
        observe(Some(&cluster), None, "10.9.8.2:80", Some(503), false);
        observe(Some(&cluster), None, "10.9.8.3:80", None, false);

        let body = render_prometheus().expect("recorder should render");
        for expected in [
            "praxis_upstream_requests_total{cluster=\"hedge-metric-test\",endpoint=\"10.9.8.1:80\",status_class=\"2xx\"} 1",
            "praxis_upstream_requests_total{cluster=\"hedge-metric-test\",endpoint=\"10.9.8.2:80\",status_class=\"5xx\"} 1",
        ] {
            assert!(body.contains(expected), "missing `{expected}`:\n{body}");
        }
        assert!(
            !body.contains("endpoint=\"10.9.8.3:80\""),
            "a status-less overflow must not invent an upstream request:\n{body}"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one sequence compares health for a 5xx, 2xx, and status-less cap"
    )]
    fn a_declared_5xx_reaches_health_but_a_local_cap_does_not() {
        use std::collections::HashMap;

        use praxis_core::health::{ClusterHealthEntry, EndpointHealth};

        let cluster: Arc<str> = Arc::from("backend");
        let address = "10.0.0.1:80";
        let registry = |threshold| -> HealthRegistry {
            let entry = ClusterHealthEntry::new(
                vec![EndpointHealth::new()],
                vec![Arc::from(address)],
                Some(threshold),
                Some(1),
            );
            Arc::new(HashMap::from([(Arc::clone(&cluster), Arc::new(entry))]))
        };
        let healthy = |registry: &HealthRegistry| {
            registry
                .get(cluster.as_ref())
                .and_then(|health| health.endpoints().first())
                .is_some_and(EndpointHealth::is_healthy)
        };

        let five_xx = registry(1);
        observe(Some(&cluster), Some(&five_xx), address, Some(503), false);
        assert!(!healthy(&five_xx), "a verified 5xx head is an endpoint failure");

        let two_xx = registry(1);
        observe(Some(&cluster), Some(&two_xx), address, Some(200), false);
        assert!(healthy(&two_xx), "a verified 2xx head is not a failure");

        let local_cap = registry(1);
        observe(Some(&cluster), Some(&local_cap), address, None, false);
        assert!(
            healthy(&local_cap),
            "a body-only local cap has no upstream failure signal"
        );
    }

    #[test]
    fn declared_size_keeps_the_real_status_but_body_overflow_does_not_invent_one() {
        let declared = SubRequestError::ResponseTooLargeWithStatus {
            actual: 5,
            limit: 4,
            status: 200,
        };
        assert_eq!(observed_status(None, Some(&declared)), Some(200));
        assert_eq!(
            observed_status(
                None,
                Some(&SubRequestError::ResponseTooLargeWithStatus {
                    actual: 5,
                    limit: 4,
                    status: 503,
                })
            ),
            Some(503)
        );
        assert_eq!(
            observed_status(None, Some(&SubRequestError::ResponseTooLarge { actual: 5, limit: 4 })),
            None,
            "a body-only overflow has no verified head status to report"
        );
    }

    #[test]
    fn a_declared_5xx_does_not_halt_the_race_but_a_local_cap_does() {
        let ok = SubRequestError::ResponseTooLargeWithStatus {
            actual: 5,
            limit: 4,
            status: 200,
        };
        let unavailable = SubRequestError::ResponseTooLargeWithStatus {
            actual: 5,
            limit: 4,
            status: 503,
        };
        let overflow = SubRequestError::ResponseTooLarge { actual: 5, limit: 4 };

        assert!(missed_exchange(ok).0.halt, "a local cap does not start another copy");
        assert!(
            !missed_exchange(unavailable).0.halt,
            "a real 5xx leaves the race free to try another endpoint"
        );
        assert!(missed_exchange(overflow).0.halt, "a body overflow is the local cap");
    }

    #[test]
    fn local_size_miss_survives_a_sibling_failure_in_either_order() {
        for size_first in [false, true] {
            let misses = Mutex::new(None);
            let size = SubRequestError::ResponseTooLargeWithStatus {
                actual: 5,
                limit: 4,
                status: 200,
            };
            if size_first {
                remember_miss(&misses, size);
                remember_miss(&misses, SubRequestError::DeadlineExceeded);
            } else {
                remember_miss(&misses, SubRequestError::DeadlineExceeded);
                remember_miss(&misses, size);
            }
            assert!(
                matches!(
                    misses.lock().unwrap().as_ref(),
                    Some(SubRequestError::ResponseTooLargeWithStatus { status: 200, .. })
                ),
                "the local size failure must survive, size_first={size_first}"
            );
        }
    }

    #[test]
    fn oversized_upstream_5xx_does_not_override_a_later_transport_error() {
        let misses = Mutex::new(None);
        remember_miss(
            &misses,
            SubRequestError::ResponseTooLargeWithStatus {
                actual: 5,
                limit: 4,
                status: 503,
            },
        );
        remember_miss(&misses, SubRequestError::DeadlineExceeded);
        assert!(matches!(
            misses.lock().unwrap().as_ref(),
            Some(SubRequestError::DeadlineExceeded)
        ));
    }

    #[test]
    fn a_local_size_failure_is_not_retried_and_keeps_its_cause() {
        let mut ctx = PingoraRequestCtx::default();
        let error = crate::http::pingora::handler::connected_to_upstream::local_response_size_error(
            &mut ctx,
            5,
            4,
            "hedged upstream response exceeds configured body limit",
        );

        assert_eq!(error.etype(), &pingora_core::ErrorType::HTTPStatus(BAD_GATEWAY));
        assert!(!error.retry(), "a local cap must not consume a retry");
        assert!(ctx.response_size_limit_exceeded);
        assert_eq!(
            ctx.error_type,
            Some(crate::http::pingora::metrics::ERROR_TYPE_RESPONSE_SIZE_LIMIT)
        );
        drop(ctx);
    }

    #[test]
    fn a_statusless_timeout_is_an_upstream_read_timeout() {
        let error = upstream_failure(Some(SubRequestError::DeadlineExceeded));
        assert!(
            matches!(error.etype(), pingora_core::ErrorType::ReadTimedout),
            "a deadline is a 504"
        );
        assert!(
            matches!(error.esource(), pingora_core::ErrorSource::Upstream),
            "fail_to_proxy stamps an upstream timeout"
        );
    }

    #[test]
    fn a_statusless_admission_or_circuit_is_an_upstream_connect_error() {
        for miss in [
            SubRequestError::AdmissionTimeout { max_connections: 8 },
            SubRequestError::CircuitOpen {
                peer: "10.0.0.1:80".to_owned(),
            },
            SubRequestError::Connect("upstream peer could not be built".to_owned()),
        ] {
            let error = upstream_failure(Some(miss));
            assert!(
                matches!(error.etype(), pingora_core::ErrorType::ConnectError),
                "a status-less admission, circuit, or connect miss is a 502"
            );
            assert!(
                matches!(error.esource(), pingora_core::ErrorSource::Upstream),
                "fail_to_proxy stamps an upstream connect error"
            );
        }
    }

    #[test]
    fn a_connect_timeout_is_an_upstream_connect_timeout() {
        let error = upstream_failure(Some(SubRequestError::Connect(
            "timeout while connecting to upstream".to_owned(),
        )));
        assert!(
            matches!(error.etype(), pingora_core::ErrorType::ConnectTimedout),
            "a connect timeout is a 504"
        );
        assert!(
            matches!(error.esource(), pingora_core::ErrorSource::Upstream),
            "fail_to_proxy stamps an upstream connect timeout"
        );
    }
}
