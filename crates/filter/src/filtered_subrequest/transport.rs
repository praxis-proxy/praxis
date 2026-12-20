// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Transport peer construction and failure classification.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

#[cfg(feature = "chain-binding")]
use praxis_core::connectivity::classify_ip;
use praxis_core::{
    connectivity::Upstream,
    egress::{PeerSpec, UpstreamPeerError},
    subrequest::{RequestProgress, SubRequestError},
};

use super::TransportFailure;
use crate::StreamTerminationCause;

/// Resolve a Praxis [`Upstream`] into a dialable [`PeerSpec`].
///
/// The spec carries the upstream's TLS material (CA, client cert, verify
/// toggle) and connection options (timeouts). The server name comes from
/// the cluster config or is derived from the address (hostname, or IP for IP
/// SAN verification), and a TLS peer left with no name is refused.
///
/// A sub-request upstream hostname that resolves into a private or reserved
/// range is refused unless `allow_private`
/// (`insecure_options.allow_private_upstreams`) is set or the host is
/// trusted.
pub(super) async fn build_peer(upstream: &Upstream, allow_private: bool) -> Result<PeerSpec, UpstreamPeerError> {
    PeerSpec::from_upstream(upstream, allow_private).await
}

/// One transport peer paired with the address it is reported as: the address
/// it dials, or a staged cluster's configured endpoint.
pub(super) type BuiltPeer = (Arc<str>, Result<PeerSpec, UpstreamPeerError>);

/// Build one peer per staged fallback address, or the single peer for
/// `upstream`, before `attempt_deadline`, each paired with the address it
/// dials.
///
/// Each fallback peer reuses `upstream`'s authority, TLS, and connection
/// options; only the transport socket address varies. Peer construction may
/// resolve a hostname, so it counts against the attempt: `None` when the
/// deadline passes first.
pub(super) async fn build_peers(
    upstream: &Upstream,
    fallback_addresses: &[std::net::SocketAddr],
    allow_private: bool,
    attempt_deadline: Instant,
) -> Option<Vec<BuiltPeer>> {
    build_peers_with(upstream, fallback_addresses, attempt_deadline, |target| async move {
        build_peer(&target, allow_private).await
    })
    .await
}

/// [`build_peers`] with the per-address peer construction supplied by
/// `build`.
pub(super) async fn build_peers_with<Build, Built>(
    upstream: &Upstream,
    fallback_addresses: &[std::net::SocketAddr],
    attempt_deadline: Instant,
    build: Build,
) -> Option<Vec<BuiltPeer>>
where
    Build: Fn(Upstream) -> Built + Sync,
    Built: Future<Output = Result<PeerSpec, UpstreamPeerError>> + Send,
{
    let all = async {
        if fallback_addresses.len() <= 1 {
            return vec![(Arc::clone(&upstream.address), build(upstream.clone()).await)];
        }
        let mut built = Vec::with_capacity(fallback_addresses.len());
        for address in fallback_addresses {
            let mut target = upstream.clone();
            target.address = Arc::from(address.to_string());
            built.push((Arc::clone(&target.address), build(target).await));
        }
        built
    };
    tokio::time::timeout_at(attempt_deadline.into(), all).await.ok()
}

/// Build one peer per address a staged cluster's endpoint resolves to, in
/// dial order, before `attempt_deadline`.
///
/// Every peer is paired with the configured endpoint, not its own address, so
/// `Host`, credentials, retries, and the reported endpoint stay the same
/// whichever address answers. Later cloud metadata addresses are dropped; the
/// caller refuses the callout when the first is one.
#[cfg(feature = "chain-binding")]
pub(super) async fn build_cluster_peers(
    upstream: &Upstream,
    allow_private: bool,
    attempt_deadline: Instant,
    stream_peer: Option<std::net::SocketAddr>,
) -> Option<Vec<BuiltPeer>> {
    let resolving = PeerSpec::candidates_from_upstream(upstream, allow_private);
    let endpoint = || Arc::clone(&upstream.address);
    match tokio::time::timeout_at(attempt_deadline.into(), resolving).await.ok()? {
        Ok(peers) => Some(
            peers
                .into_iter()
                .enumerate()
                .filter(|(index, peer)| *index == 0 || !classify_ip(&peer.address.ip()).is_cloud_metadata())
                // A reply belongs to the original stream's peer. Fail closed if
                // it no longer appears among the validated addresses.
                .filter(|(_, peer)| stream_peer.is_none_or(|address| address == peer.address))
                .map(|(_, peer)| (endpoint(), Ok(peer)))
                .collect(),
        ),
        Err(error) => Some(vec![(endpoint(), Err(error))]),
    }
}

/// Charge the `previous` failed dial to the attempt's connect `budget`, when
/// it has one, and bound the next dial, of `peer`, by what is left. `false`
/// when nothing is left and `peer` must not be dialed.
///
/// Only connecting is charged: a wait for local admission says nothing about
/// the endpoint, and the attempt deadline already bounds it.
pub(super) fn cap_fallback_connect(
    peer: &mut Result<PeerSpec, UpstreamPeerError>,
    budget: &mut Option<Duration>,
    previous: Option<&RequestProgress>,
) -> bool {
    let Some(budget) = budget else {
        return true;
    };
    let spent = previous.map_or(Duration::ZERO, RequestProgress::since_dial_started);
    *budget = budget.saturating_sub(spent);
    if let Ok(peer) = peer {
        Arc::make_mut(&mut peer.connection).limit_connect_to(*budget);
    }
    !budget.is_zero()
}

/// Convert transport failures into a gateway status and error classification.
pub(super) fn classify_transport_failure(error: &SubRequestError) -> (u16, TransportFailure) {
    match error {
        SubRequestError::AdmissionTimeout { .. } | SubRequestError::AdmissionUnavailable { .. } => {
            (503, TransportFailure::AdmissionTimeout)
        },
        SubRequestError::CircuitOpen { .. } => (503, TransportFailure::CircuitOpen),
        SubRequestError::Connect(_) => (502, TransportFailure::Connect),
        SubRequestError::InvalidRequest(_) => (502, TransportFailure::InvalidRequest),
        SubRequestError::DeadlineExceeded => (504, TransportFailure::DeadlineExceeded),
        SubRequestError::ResponseTooLarge { actual, limit } => (
            502,
            TransportFailure::ResponseTooLarge {
                actual: *actual,
                limit: *limit,
            },
        ),
        _ => (502, TransportFailure::Io),
    }
}

/// Convert transition-level transport metadata into completion-hook metadata.
pub(super) fn stream_termination_cause(kind: TransportFailure) -> StreamTerminationCause {
    match kind {
        TransportFailure::AdmissionTimeout => StreamTerminationCause::AdmissionTimeout,
        TransportFailure::CircuitOpen => StreamTerminationCause::CircuitOpen,
        TransportFailure::Connect => StreamTerminationCause::Connect,
        TransportFailure::Io | TransportFailure::InvalidRequest => StreamTerminationCause::Io,
        TransportFailure::DeadlineExceeded => StreamTerminationCause::DeadlineExceeded,
        TransportFailure::ResponseTooLarge { .. } => StreamTerminationCause::ResponseTooLarge,
    }
}

/// Map transport detail to the provider-neutral completion classification.
pub(super) fn termination_cause(error: &SubRequestError) -> StreamTerminationCause {
    match error {
        SubRequestError::AdmissionTimeout { .. } | SubRequestError::AdmissionUnavailable { .. } => {
            StreamTerminationCause::AdmissionTimeout
        },
        SubRequestError::CircuitOpen { .. } => StreamTerminationCause::CircuitOpen,
        SubRequestError::Connect(_) => StreamTerminationCause::Connect,
        SubRequestError::DeadlineExceeded => StreamTerminationCause::DeadlineExceeded,
        SubRequestError::StreamIdleTimeout { .. } => StreamTerminationCause::IdleTimeout,
        SubRequestError::ResponseTooLarge { .. } => StreamTerminationCause::ResponseTooLarge,
        _ => StreamTerminationCause::Io,
    }
}

/// Whether a filter error is the step deadline expiring.
pub(super) fn is_step_deadline(error: &(dyn std::error::Error + 'static)) -> bool {
    matches!(
        error.downcast_ref::<SubRequestError>(),
        Some(SubRequestError::DeadlineExceeded)
    )
}

/// Publish only the current attempt's observed forwarding, including cancellation.
pub(super) fn publish_forwarding(
    ctx: &mut crate::HttpFilterContext<'_>,
    forwarding: Option<&(Arc<str>, RequestProgress)>,
) {
    ctx.extensions.remove::<crate::UpstreamForwardedEndpoint>();
    if let Some((endpoint, progress)) = forwarding
        && progress.forwarded()
    {
        ctx.extensions
            .insert(crate::UpstreamForwardedEndpoint(Arc::clone(endpoint)));
    }
}
