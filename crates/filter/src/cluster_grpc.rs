// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! A one-RPC Tower service backed by a named cluster, usable by tonic clients.
//!
//! Resolve a shared [`ClusterRef`] through the chain-binding factory, construct
//! [`GrpcCluster`] once, and call [`GrpcCluster::prepare`] for each RPC. Pass the
//! resulting service to the generated client's `new` constructor, not to a
//! `tonic::transport::Channel`. Core owns DNS, TLS and HTTP/2 pooling; tonic
//! owns message encoding, decoding and status. The caller owns the RPC deadline.
//!
//! This is a transport API, not an outbound HTTP filter-chain executor. It does
//! not run credential injection or HTTP body filters. Callers must not use it
//! to bypass a configured outbound chain. See `docs/developing/cluster-grpc.md`.
//!
//! [`GrpcCluster`]: crate::cluster_grpc::GrpcCluster
//! [`GrpcCluster::prepare`]: crate::cluster_grpc::GrpcCluster::prepare

use std::{
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
};

use bytes::Bytes;
use http::{Request, Response, Uri, header::HOST};
use http_body::{Body, Frame, SizeHint};
use praxis_core::{
    connectivity::Upstream,
    egress::{
        Connector as _, EgressError, PeerSpec,
        hyper::{DuplexBody, HyperConnector},
    },
    health::ClusterHealthState,
    subrequest::SubRequestConnector,
};
use praxis_tls::CachedCaCerts;
use tower_service::Service;

use crate::{ClusterRef, FilterError, HttpFilterContext, cluster_ref::ClusterLease};

/// Most idle connections retained by one cluster client.
const POOL_CAPACITY: usize = 16;

/// A reusable named-cluster client. Clones share selection state and connections.
#[derive(Clone, Debug)]
pub struct GrpcCluster {
    /// Shared cluster configuration and admission state.
    cluster: ClusterRef,
    /// Core's TLS-aware, bounded HTTP/2 pool.
    connector: HyperConnector,
}

impl GrpcCluster {
    /// Bind a resolved cluster, rejecting unsupported policies before serving.
    ///
    /// # Errors
    ///
    /// Requires `http.version: h2`, certificate verification when TLS is enabled,
    /// no base path or read/write timeouts, and no explicit retry policy except
    /// `max_retries: 0`. The RPC caller supplies a deadline instead.
    pub fn new(cluster: ClusterRef) -> Result<Self, FilterError> {
        cluster.entry().validate_grpc()?;
        Ok(Self {
            cluster,
            connector: HyperConnector::new(POOL_CAPACITY),
        })
    }

    /// Admit and select one endpoint for one RPC without changing `ctx` routing.
    ///
    /// The context supplies health and any configured load-balancing hash key,
    /// never the callout's authority or TLS name. Both stream halves retain the
    /// admission and endpoint lease until completion or cancellation. Reconnects
    /// happen only on a new RPC, with checked DNS and no replay of the old RPC.
    ///
    /// # Errors
    ///
    /// Fails if the cluster is full or has no selectable endpoint. Selection
    /// uses the cluster's existing unhealthy-endpoint panic-mode behavior.
    pub fn prepare(&self, ctx: &HttpFilterContext<'_>) -> Result<GrpcCall, FilterError> {
        let admission = self.cluster.admit()?;
        let (upstream, lease) = self.cluster.select(ctx, &[], &admission)?;
        let upstream = self.cluster.entry().callout_upstream(upstream.address);
        let health = ctx
            .health_registry
            .and_then(|registry| registry.get(self.cluster.name()))
            .cloned();
        let trust_anchors = ctx
            .subrequest_client
            .and_then(praxis_core::subrequest::SubRequestClient::upstream_ca);
        Ok(GrpcCall {
            connector: self.connector.clone(),
            selected: Some(SelectedCall {
                upstream,
                trust_anchors,
                runtime: ctx.subrequest_client.map(|client| client.connector().clone()),
                lease,
                health,
            }),
        })
    }
}

/// A single-use service for a generated gRPC client. Prepare a new one per RPC.
pub struct GrpcCall {
    /// The shared pool, independent of the downstream proxy backend.
    connector: HyperConnector,
    /// Consumed at dispatch; a second call is rejected rather than replayed.
    selected: Option<SelectedCall>,
}

/// Selected destination and policy retained until its one service call starts.
struct SelectedCall {
    /// Destination fixed by the named cluster's selection.
    upstream: Upstream,
    /// Runtime roots used only when the cluster has no CA of its own.
    trust_anchors: Option<Arc<CachedCaCerts>>,
    /// Runtime admission shared with ordinary HTTP callouts.
    runtime: Option<SubRequestConnector>,
    /// Cluster admission and endpoint load.
    lease: ClusterLease,
    /// Health state captured at selection.
    health: Option<ClusterHealthState>,
}

impl<B> Service<Request<B>> for GrpcCall
where
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    type Error = FilterError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;
    type Response = Response<RpcBody<DuplexBody>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(if self.selected.is_some() {
            Ok(())
        } else {
            Err("gRPC service already used; prepare a new RPC".into())
        })
    }

    fn call(&mut self, req: Request<B>) -> Self::Future {
        let selected = self.selected.take();
        let connector = self.connector.clone();
        Box::pin(async move {
            let selected = selected.ok_or("gRPC service already used; prepare a new RPC")?;
            dispatch(&connector, selected, req).await
        })
    }
}

/// A body retaining RPC admission while its upload or download is live.
pub struct RpcBody<B> {
    /// Incrementally polled frames; no whole-body buffering.
    body: Pin<Box<B>>,
    /// Released on terminal polling or cancellation.
    lease: Option<Arc<RpcLease>>,
    /// Only the response reports transport health, not application upload errors.
    observe: bool,
}

impl<B: Body> Body for RpcBody<B> {
    type Data = B::Data;
    type Error = B::Error;

    fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<B::Data>, B::Error>>> {
        let this = self.get_mut();
        let result = this.body.as_mut().poll_frame(cx);
        if (matches!(result, Poll::Ready(None | Some(Err(_)))) || this.body.is_end_stream())
            && let Some(lease) = this.lease.take()
        {
            let failed = matches!(result, Poll::Ready(Some(Err(_))));
            if this.observe {
                lease.report(failed);
            } else if failed {
                lease.reported.store(true, Ordering::Release);
            }
        }
        result
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

/// RPC lifetime and one terminal transport-health observation.
struct RpcLease {
    /// Shared runtime capacity held until both halves release the RPC.
    _permit: Option<tokio::sync::OwnedSemaphorePermit>,
    /// Existing selection and cluster admission, released by its Drop.
    lease: ClusterLease,
    /// Snapshot of this pipeline generation's health state.
    health: Option<ClusterHealthState>,
    /// Prevent duplicate health observations from error and completion paths.
    reported: AtomicBool,
}

impl RpcLease {
    /// Report connectivity only: application gRPC statuses do not imply bad transport.
    fn report(&self, failure: bool) {
        if !self.reported.swap(true, Ordering::AcqRel)
            && let Some(health) = &self.health
        {
            let transition = health.observe_passive(self.lease.index, failure);
            if transition.is_some() {
                tracing::debug!(
                    endpoint_index = self.lease.index,
                    ?transition,
                    "gRPC passive health transition"
                );
            }
        }
    }
}

/// Resolve policy before dialing, preserving a fixed destination for this RPC.
async fn dispatch<B>(
    connector: &HyperConnector,
    selected: SelectedCall,
    request: Request<B>,
) -> Result<Response<RpcBody<DuplexBody>>, FilterError>
where
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let SelectedCall {
        upstream,
        trust_anchors,
        runtime,
        lease,
        health,
    } = selected;
    let budget = upstream.connection.connect_budget();
    let started = tokio::time::Instant::now();
    let peer = peer_for_call(&upstream, trust_anchors, budget).await?;
    let permit = runtime_permit(runtime, budget.saturating_sub(started.elapsed())).await?;
    let lease = Arc::new(RpcLease {
        _permit: permit,
        lease,
        health,
        reported: AtomicBool::new(false),
    });
    let request = rpc_request(request, &upstream, &lease)?;
    let remaining = budget.saturating_sub(started.elapsed());
    match connector.send_duplex(&peer, request, remaining).await {
        Ok(response) => Ok(finish_response(response, lease)),
        Err(error) => {
            report_transport_error(&lease, error.kind());
            Err(error.into())
        },
    }
}

/// Wait for the same runtime slot as HTTP callouts before checking out or
/// opening a connection. A standalone filter context can omit the client.
async fn runtime_permit(
    runtime: Option<SubRequestConnector>,
    remaining: std::time::Duration,
) -> Result<Option<tokio::sync::OwnedSemaphorePermit>, FilterError> {
    let Some(runtime) = runtime else { return Ok(None) };
    Ok(runtime.try_acquire_permit(remaining).await?)
}

/// Resolve the selected cluster endpoint and attach the runtime trust policy.
async fn peer_for_call(
    upstream: &Upstream,
    trust_anchors: Option<Arc<CachedCaCerts>>,
    budget: std::time::Duration,
) -> Result<PeerSpec, FilterError> {
    let mut peer = tokio::time::timeout(budget, PeerSpec::from_upstream(upstream, false)).await??;
    peer.trust_anchors = trust_anchors;
    Ok(peer)
}

/// Preserve the cluster-owned destination while attaching RPC-lifetime state.
fn rpc_request<B>(
    mut request: Request<B>,
    upstream: &Upstream,
    lease: &Arc<RpcLease>,
) -> Result<Request<RpcBody<B>>, FilterError>
where
    B: Body<Data = Bytes> + Send + 'static,
{
    *request.uri_mut() = rpc_uri(upstream, request.uri())?;
    request.headers_mut().remove(HOST);
    Ok(request.map(|body| RpcBody {
        body: Box::pin(body),
        lease: Some(Arc::clone(lease)),
        observe: false,
    }))
}

/// Finish an already-ended response before Tonic can discard its body.
fn finish_response(response: Response<DuplexBody>, lease: Arc<RpcLease>) -> Response<RpcBody<DuplexBody>> {
    let ended = response.body().is_end_stream();
    if ended {
        lease.report(false);
    }
    response.map(|body| RpcBody {
        body: Box::pin(body),
        lease: (!ended).then_some(lease),
        observe: true,
    })
}

/// Count only a contacted peer's transport failure toward passive health.
fn report_transport_error(lease: &RpcLease, error: &EgressError) {
    if matches!(
        error,
        EgressError::Connect(_) | EgressError::Io(_) | EgressError::Aborted(_) | EgressError::Refused(_)
    ) {
        lease.report(true);
    }
}

/// Only the generated method path comes from the caller, never the destination.
fn rpc_uri(upstream: &Upstream, method: &Uri) -> Result<Uri, FilterError> {
    let authority = upstream
        .authority
        .as_ref()
        .map(|value| value.to_str())
        .transpose()?
        .unwrap_or(&upstream.address);
    Ok(Uri::builder()
        .scheme(if upstream.tls.is_some() { "https" } else { "http" })
        .authority(authority)
        .path_and_query(method.path_and_query().map_or("/", http::uri::PathAndQuery::as_str))
        .build()?)
}

#[cfg(test)]
mod tests;
