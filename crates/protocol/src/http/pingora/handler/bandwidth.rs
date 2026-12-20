// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Protocol-side waits for bandwidth reservations.
//!
//! Filters only prepare charges. The paced writer admits download bytes. An upload wait is
//! a deadline: Hyper races it with the upstream response and the read
//! timeout. HTTP upload limits require the Hyper backend.
//! A cancelled wait refunds bytes that were not sent.

#[cfg(feature = "pingora")]
use pingora_proxy::Session;
#[cfg(feature = "bandwidth")]
use praxis_filter::DownstreamConnectionId;
#[cfg(all(feature = "bandwidth", feature = "hyper"))]
use praxis_filter::cancel_upload_pace;
#[cfg(all(feature = "bandwidth", feature = "hyper"))]
use praxis_filter::commit_upload_pace;
#[cfg(feature = "pingora")]
use praxis_filter::download_grants_pending;
use praxis_filter::{ConnectionAlive, RequestExtensions};
#[cfg(feature = "hyper")]
use tokio::time::Instant;

#[cfg(feature = "pingora")]
use super::super::context::PingoraRequestCtx;

/// Remember the downstream connection on this request.
pub(in crate::http) fn remember_connection(
    extensions: &mut RequestExtensions,
    id: u64,
    alive: Option<ConnectionAlive>,
) {
    #[cfg(feature = "bandwidth")]
    {
        extensions.insert(DownstreamConnectionId(id));
        if let Some(alive) = alive {
            extensions.insert(alive);
        }
    }
    #[cfg(not(feature = "bandwidth"))]
    let _ = (extensions, id, alive);
}

/// Turn a pointer address into the connection key the filter stores.
pub(in crate::http) fn pointer_key(addr: usize) -> u64 {
    u64::try_from(addr).unwrap_or(u64::MAX)
}

/// Do not release reserved upload bytes before this instant.
#[cfg(feature = "hyper")]
#[derive(Clone, Copy, Debug)]
struct UploadRelease(
    /// The instant the reserved bytes may be sent.
    Instant,
);

/// When reserved upload bytes may be sent, if a wait is still outstanding.
#[must_use]
#[cfg(feature = "hyper")]
pub(in crate::http) fn upload_release_at(extensions: &RequestExtensions) -> Option<Instant> {
    extensions.get::<UploadRelease>().map(|release| release.0)
}

/// Commit the upload grants and clear their deadline.
///
/// Call this once the deadline has passed and the bytes are about to be sent.
#[cfg(feature = "hyper")]
pub(in crate::http) fn release_upload(extensions: &mut RequestExtensions) {
    let release = extensions.remove::<UploadRelease>();
    #[cfg(feature = "bandwidth")]
    if release.is_some() {
        commit_upload_pace(extensions);
    }
    #[cfg(not(feature = "bandwidth"))]
    let _ = release;
}

/// Refund upload grants whose deadline was never released.
#[cfg(feature = "hyper")]
pub(in crate::http) fn cancel_upload_hold(extensions: &mut RequestExtensions) {
    let release = extensions.remove::<UploadRelease>();
    #[cfg(feature = "bandwidth")]
    if release.is_some() {
        cancel_upload_pace(extensions);
    }
    #[cfg(not(feature = "bandwidth"))]
    let _ = release;
}

/// Force an upload deadline. Tests use this without a real reservation.
#[cfg(all(test, feature = "hyper"))]
pub(in crate::http) fn hold_upload_until(extensions: &mut RequestExtensions, deadline: Instant) {
    extensions.insert(UploadRelease(deadline));
}

/// Write a local body with bounded grants, or use the ordinary unpaced path.
#[cfg(feature = "pingora")]
pub(in crate::http) async fn write_download(
    session: &mut Session,
    extensions: Option<&mut RequestExtensions>,
    body: Option<bytes::Bytes>,
    end: bool,
) -> pingora_core::Result<()> {
    #[cfg(feature = "bandwidth")]
    if let Some(extensions) = extensions.filter(|extensions| praxis_filter::limits_download(extensions)) {
        return super::body_prefix::write_chunk(session, extensions, body, end).await;
    }
    #[cfg(not(feature = "bandwidth"))]
    let _ = extensions;
    session.write_response_body(body, end).await
}

/// Downstream head captured after response filters, so a body wait can send it first.
#[cfg(feature = "pingora")]
struct PacedResponseHead(pingora_http::ResponseHeader);

/// Downstream version that decides how a paced head is framed.
#[cfg(feature = "pingora")]
pub(in crate::http) fn downstream_version(session: &Session) -> http::Version {
    if session.as_downstream().is_http2() {
        http::Version::HTTP_2
    } else {
        session.req_header().version
    }
}

/// Finalize downstream framing before saving the head for the first body callback.
///
/// Pingora can queue the head and DATA in one batch. Both copies need the same
/// framing so the buffered HTTP/1 writer flushes even a burst with no delay.
#[cfg(feature = "pingora")]
pub(super) fn prepare_response_head(
    session: &Session,
    header: &mut pingora_http::ResponseHeader,
    ctx: &mut PingoraRequestCtx,
) {
    if paced_download_has_body(session, header, &ctx.extensions) {
        frame_flushed_head(header, downstream_version(session));
        ctx.extensions.insert(PacedResponseHead(header.clone()));
    }
}

/// Deliver DATA in the hook when pacing or an absolute H2 deadline bounds each write.
/// Pingora otherwise starts a new relative timeout for each DATA task in a batch.
#[cfg(feature = "pingora")]
pub(super) fn write_in_hook(session: &Session, extensions: &RequestExtensions) -> bool {
    #[cfg(feature = "bandwidth")]
    if praxis_filter::limits_download(extensions) {
        return true;
    }
    session.as_downstream().is_http2() && extensions.get::<praxis_core::grpc::GrpcDeadline>().is_some()
}

/// Whether this head can carry a body written in the hook.
#[cfg(feature = "pingora")]
fn paced_download_has_body(
    session: &Session,
    header: &pingora_http::ResponseHeader,
    extensions: &RequestExtensions,
) -> bool {
    write_in_hook(session, extensions)
        && !header.status.is_informational()
        && header.status != http::StatusCode::NO_CONTENT
        && header.status != http::StatusCode::NOT_MODIFIED
        && session.req_header().method != http::Method::HEAD
}

/// Drop content-length so a later body wait does not leave the head buffered.
///
/// A pending reservation can wait even when the current burst covers it.
#[cfg(feature = "pingora")]
pub(in crate::http) fn frame_paced_head(
    header: &mut pingora_http::ResponseHeader,
    extensions: &RequestExtensions,
    version: http::Version,
) {
    if download_grants_pending(extensions) {
        frame_flushed_head(header, version);
    }
}

/// Drop content-length so an HTTP/1 write flushes the head.
///
/// Pingora flushes a response head when it has no content-length. HTTP/1.1
/// then uses chunked framing, which also flushes each later body chunk.
/// HTTP/2 already sends the head as its own frame.
#[cfg(feature = "pingora")]
fn frame_flushed_head(header: &mut pingora_http::ResponseHeader, version: http::Version) {
    if version == http::Version::HTTP_2 {
        return;
    }
    let _removed = header.remove_header("content-length");
    let _cleared = header.remove_header("transfer-encoding");
    if version == http::Version::HTTP_11 {
        let _inserted = header.insert_header("transfer-encoding", "chunked");
    }
}

/// Informational heads leave the HTTP/1 body writer uninitialized until the final head.
#[cfg(feature = "pingora")]
fn final_head_written(session: &Session) -> bool {
    session
        .response_written()
        .is_some_and(|head| !head.status.is_informational() || head.status == http::StatusCode::SWITCHING_PROTOCOLS)
}

/// Write the queued head before a paced payload. A failed write leaves no grant to settle.
#[cfg(feature = "pingora")]
pub(super) async fn ensure_final_head(
    session: &mut Session,
    ctx: &mut PingoraRequestCtx,
) -> pingora_core::Result<bool> {
    if final_head_written(session) {
        return Ok(true);
    }
    match send_flushed_head(session, ctx).await {
        Ok(false) if download_grants_pending(&ctx.extensions) => {
            praxis_filter::cancel_download_pace(&mut ctx.extensions);
            Err(pingora_core::Error::explain(
                pingora_core::ErrorType::InternalError,
                "paced response body has no final response head",
            ))
        },
        Err(error) => {
            praxis_filter::cancel_download_pace(&mut ctx.extensions);
            Err(error)
        },
        Ok(written) => Ok(written),
    }
}

/// Write and flush the stashed head. `false` when there is nothing to send.
#[cfg(feature = "pingora")]
async fn send_flushed_head(session: &mut Session, ctx: &mut PingoraRequestCtx) -> pingora_core::Result<bool> {
    let Some(PacedResponseHead(mut header)) = ctx.extensions.remove::<PacedResponseHead>() else {
        return Ok(false);
    };
    let version = downstream_version(session);
    if header.version == http::Version::HTTP_2 && version != http::Version::HTTP_2 {
        header.set_version(version);
    }
    frame_paced_head(&mut header, &ctx.extensions, version);
    session.write_response_header(Box::new(header), false).await?;
    Ok(true)
}

/// Error used when the bandwidth filter drops the connection.
///
/// `reason` is the filter's close cause, so a full table, a missing
/// address, and an unparseable address stay distinct in the log.
#[cfg(feature = "pingora")]
pub(super) fn close_error(reason: &'static str) -> Box<pingora_core::Error> {
    tracing::warn!(%reason, "closing connection");
    pingora_core::Error::explain(pingora_core::ErrorType::InternalError, reason)
}
