// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Request-phase filter execution.
//!
//! The request phase is decomposed into themed sibling modules: the
//! `pipeline` module holds the entry point and pipeline runner, and
//! delegates validation, pre-read buffering, header mutation, body
//! handling, request-scoped utilities, and terminal response delivery to
//! the remaining modules.

#[cfg(feature = "pingora")]
use bytes::Bytes;
#[cfg(feature = "pingora")]
use pingora_proxy::Session;

#[cfg(feature = "pingora")]
use crate::http::pingora::{context::PingoraRequestCtx, metrics};

/// Request body handling for the selected-upstream phase.
mod body_handling;
/// Pre-read error classification and client disconnect handling.
#[cfg(feature = "pingora")]
mod error_handling;
/// Header mutation application for pre-read and request-phase filters.
pub(in crate::http) mod header_mutations;
/// Hedged upstream attempts for a route that configured `hedge_policy`.
#[cfg(all(feature = "pingora", feature = "hedged-requests"))]
mod hedge;
/// Request-phase entry point and pipeline runner.
pub(in crate::http) mod pipeline;
/// Request-head phase execution, before `StreamBuffer` pre-read.
pub(in crate::http) mod request_head;
/// Request utilities: span creation, snapshotting, and validation.
pub(in crate::http) mod request_utils;
/// StreamBuffer pre-read logic and TRACE response construction.
pub(in crate::http) mod stream_buffer;
/// Terminal response delivery (buffered and streaming).
pub(in crate::http) mod terminal_responses;
/// Max-Forwards handling for TRACE and OPTIONS.
pub(in crate::http) mod validation;

#[cfg(all(feature = "pingora", feature = "hedged-requests"))]
pub(in crate::http) use hedge::dispatch as dispatch_hedged;
#[cfg(feature = "pingora")]
pub(in crate::http) use pipeline::execute;

/// Run request-phase work until it completes or the downstream closes.
///
/// This is only safe after the request body has been fully consumed: the
/// downstream body reader is the cancellation signal, not a second owner of
/// request-body reads.
#[cfg(feature = "pingora")]
pub(in crate::http) async fn run_until_downstream_closes<T, F>(
    session: &mut Session,
    work: F,
) -> Result<T, pingora_core::Result<Option<Bytes>>>
where
    F: Future<Output = T>,
{
    // `read_body_or_idle(true)` is a cancellation probe only after Pingora
    // has consumed the request body.  On HTTP/1.1 it otherwise owns the same
    // reader as the normal body pump and may consume a valid upload chunk.
    if !session.is_body_done() {
        return Ok(work.await);
    }
    tokio::select! {
        biased;
        result = Box::pin(work) => Ok(result),
        closed = session.as_downstream_mut().read_body_or_idle(true) => Err(closed),
    }
}

/// Run response-phase work until it completes or the downstream closes.
///
/// HTTP/2 watches the stream for a reset without reading the request body,
/// so it also cancels during a full-duplex upload. HTTP/1.x falls back to
/// [`run_until_downstream_closes`], which only probes once the request body
/// is done.
///
/// `work` is held inline, so callers box a large hook future.
#[cfg(feature = "pingora")]
pub(in crate::http) async fn run_response_until_downstream_closes<T, F>(
    session: &mut Session,
    work: F,
) -> pingora_core::Result<T>
where
    F: Future<Output = T>,
{
    let Some(closed) = session.as_downstream_mut().watch_h2_stream_close() else {
        return run_until_downstream_closes(session, work)
            .await
            .map_err(downstream_close_error);
    };
    tokio::select! {
        biased;
        result = work => Ok(result),
        closed = closed => Err(match closed {
            Ok(reason) => pingora_core::Error::explain(
                pingora_core::ErrorType::H2Error,
                format!("downstream reset the stream during a response hook: {reason}"),
            ),
            Err(error) => error,
        }
        .into_down()),
    }
}

/// Account for a downstream that closed while a response hook was pending.
///
/// The hook's uncommitted download grant is refunded, and the response stays
/// incomplete.
#[cfg(feature = "pingora")]
pub(in crate::http) fn record_downstream_close(ctx: &mut PingoraRequestCtx, error: &pingora_core::Error) {
    praxis_filter::cancel_download_pace(&mut ctx.extensions);
    ctx.ended_by_client = true;
    ctx.stamp_error_type(metrics::error_type_for(error.etype(), error.esource()));
}

/// Turn a downstream closure result into the error used by request handlers.
#[cfg(feature = "pingora")]
pub(in crate::http) fn downstream_close_error(closed: pingora_core::Result<Option<Bytes>>) -> Box<pingora_core::Error> {
    match closed {
        Err(error) => error.into_down(),
        Ok(_) => pingora_core::Error::new_down(pingora_core::ErrorType::ConnectionClosed),
    }
}

#[cfg(feature = "managed-websocket")]
mod managed_websocket;
