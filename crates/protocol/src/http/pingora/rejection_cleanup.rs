// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Bounded HTTP/1 lingering cleanup after a completed local response.

use std::time::Duration;

use pingora_core::protocols::http::{ServerSession, v1::server::HttpSession};
use pingora_proxy::Session;

use super::context::PingoraRequestCtx;

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Total budget for shutdown and discarded upload data.
const LINGER_TIMEOUT: Duration = Duration::from_secs(30);
/// Let in-flight bytes drain after the write half-close before checking capacity.
const PRESSURE_CHECK_INTERVAL: Duration = Duration::from_millis(250);
/// Upload discard budget, checked between Pingora body reads.
const LINGER_BYTES: usize = 134_217_728; // 128 MiB

/// Half-close and discard an unread HTTP/1 upload before final connection close.
///
/// Uses Pingora's transport shutdown for plaintext and TLS. Reusable sessions,
/// completed uploads, upgraded connections, and HTTP/2 streams are untouched.
/// Called after completion logging, when Pingora has released the upstream.
/// Once either connection limit fills, stop lingering at the next check.
/// The request context keeps both permits until Pingora closes the connection.
/// The byte budget can be exceeded by the final native body-read chunk.
/// This stages the close as described by [RFC 9112 Section 9.6].
///
/// [RFC 9112 Section 9.6]: https://datatracker.ietf.org/doc/html/rfc9112#section-9.6
pub(super) async fn finish_rejection(session: &mut Session, ctx: &PingoraRequestCtx) {
    let ServerSession::H1(downstream) = session.downstream_session.as_mut() else {
        return;
    };
    if downstream.response_written().is_none()
        || downstream.will_keepalive()
        || downstream.was_upgraded()
        || downstream.is_body_done()
    {
        return;
    }
    match tokio::time::timeout(LINGER_TIMEOUT, linger(downstream, ctx)).await {
        Ok(Ok(())) => {},
        Ok(Err(error)) => tracing::debug!(%error, "rejected upload cleanup stopped"),
        Err(_elapsed) => tracing::debug!("rejected upload cleanup reached its deadline"),
    }
}

/// Finish the response before admission pressure can interrupt a pending read.
async fn linger(session: &mut HttpSession, ctx: &PingoraRequestCtx) -> pingora_core::Result<()> {
    session.shutdown().await;

    let PingoraRequestCtx {
        _connection_permit: listener,
        _global_connection_permit: global,
        ..
    } = ctx;
    let discard = discard_upload(session, LINGER_BYTES);
    if listener.is_none() && global.is_none() {
        return discard.await;
    }

    // A capacity check must not restart the native read timeout or byte budget.
    let mut discard = std::pin::pin!(discard);
    loop {
        tokio::select! {
            result = &mut discard => return result,
            () = tokio::time::sleep(PRESSURE_CHECK_INTERVAL) => {
                if listener.iter().chain(global).any(|permit| permit.semaphore().available_permits() == 0) {
                    tracing::debug!("ending rejected upload cleanup at the connection limit");
                    return Ok(());
                }
            },
        }
    }
}

/// Discard framed data after Pingora shuts down the response write side.
async fn discard_upload(session: &mut HttpSession, budget: usize) -> pingora_core::Result<()> {
    let mut remaining = budget;
    while remaining > 0 {
        let Some(chunk) = session.read_body_bytes().await? else {
            return Ok(());
        };
        remaining = remaining.saturating_sub(chunk.len());
    }
    tracing::debug!(budget, "rejected upload cleanup reached its byte budget");
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::{
        io::{AsyncReadExt as _, AsyncWriteExt as _},
        sync::Semaphore,
    };

    use super::*;
    use crate::http::pingora::convert::send_rejection;

    #[tokio::test(start_paused = true)]
    async fn rejection_half_closes_before_waiting_for_unread_body()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let (mut session, mut client) =
            session_for(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\n").await?;
        let started = tokio::time::Instant::now();
        let receive = async {
            let mut response = Vec::new();
            client.read_to_end(&mut response).await?;
            Ok::<_, std::io::Error>((response, started.elapsed()))
        };

        let ((), received) = tokio::join!(
            send_and_cleanup(&mut session, praxis_filter::Rejection::status(403)),
            receive
        );
        let (response, received_at) = received?;

        assert!(
            response.starts_with(b"HTTP/1.1 403"),
            "all early rejections must deliver their status"
        );
        assert_eq!(
            received_at,
            Duration::ZERO,
            "the client must see EOF before upload cleanup completes"
        );
        assert_eq!(
            started.elapsed(),
            LINGER_TIMEOUT,
            "an unfinished upload must have a total deadline"
        );
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn listener_pressure_preserves_delivery_and_both_permits_until_close()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let listener = Arc::new(Semaphore::new(1));
        let global = Arc::new(Semaphore::new(2));
        let ctx = PingoraRequestCtx {
            _connection_permit: Some(Arc::clone(&listener).try_acquire_owned()?),
            _global_connection_permit: Some(Arc::clone(&global).try_acquire_owned()?),
            ..PingoraRequestCtx::default()
        };
        let (mut session, mut client) =
            session_for(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\n").await?;
        let rejection = praxis_filter::Rejection::status(413).with_body("too large");
        send_rejection(&mut session, rejection).await;
        let started = tokio::time::Instant::now();
        let mut response = Vec::new();
        let receive = async {
            tokio::time::timeout(Duration::from_secs(1), client.read_to_end(&mut response)).await??;
            Ok::<_, std::io::Error>(started.elapsed())
        };
        let ((), received) = tokio::join!(finish_rejection(&mut session, &ctx), receive);

        assert_eq!(received?, Duration::ZERO, "response EOF must precede lingering");
        assert!(response.starts_with(b"HTTP/1.1 413") && response.ends_with(b"too large"));
        assert_eq!(started.elapsed(), PRESSURE_CHECK_INTERVAL);
        assert_eq!(listener.available_permits(), 0);
        assert_eq!(global.available_permits(), 1);
        drop(session);
        drop(ctx);
        assert_eq!(listener.available_permits(), 1);
        assert_eq!(global.available_permits(), 2);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn global_pressure_interrupts_an_already_pending_upload_read()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let listener = Arc::new(Semaphore::new(2));
        let global = Arc::new(Semaphore::new(2));
        let ctx = PingoraRequestCtx {
            _connection_permit: Some(listener.try_acquire_owned()?),
            _global_connection_permit: Some(Arc::clone(&global).try_acquire_owned()?),
            ..PingoraRequestCtx::default()
        };
        let (mut session, _client) = session_for(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\n").await?;
        send_rejection(&mut session, praxis_filter::Rejection::status(403)).await;
        {
            let mut cleanup = std::pin::pin!(finish_rejection(&mut session, &ctx));

            tokio::select! {
                () = &mut cleanup => return Err("spare capacity must preserve the normal linger budget".into()),
                () = tokio::time::sleep(Duration::from_secs(2)) => {},
            }
            let _active = Arc::clone(&global).try_acquire_owned()?;
            tokio::time::timeout(Duration::from_secs(1), &mut cleanup).await?;
            assert_eq!(global.available_permits(), 0, "cleanup must only borrow the permit");
        }
        drop(session);
        drop(ctx);
        assert_eq!(
            global.available_permits(),
            2,
            "the closed session must release its slot"
        );
        Ok(())
    }

    #[tokio::test]
    async fn pressure_checks_preserve_the_native_body_read_timeout()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let ctx = PingoraRequestCtx {
            _connection_permit: Some(Arc::new(Semaphore::new(2)).try_acquire_owned()?),
            ..PingoraRequestCtx::default()
        };
        let (mut session, _client) = session_for(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 8\r\n\r\n").await?;
        send_rejection(&mut session, praxis_filter::Rejection::status(403)).await;
        let ServerSession::H1(downstream) = session.downstream_session.as_mut() else {
            return Err("expected an HTTP/1 session".into());
        };
        // Pingora's short native timers advance in real time.
        downstream.set_read_timeout(Some(Duration::from_millis(600)));
        let result = tokio::time::timeout(Duration::from_secs(3), linger(downstream, &ctx)).await?;
        drop(ctx);
        let Err(error) = result else {
            return Err("cleanup ended before the native timeout".into());
        };
        assert_eq!(error.etype(), &pingora_core::ErrorType::ReadTimedout);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn active_upload_can_finish_during_lingering_cleanup() -> Result<(), Box<dyn std::error::Error + Send + Sync>>
    {
        let (mut session, mut client) = session_for(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 8\r\n\r\n").await?;
        let upload = async {
            tokio::time::sleep(Duration::from_secs(6)).await;
            client.write_all(b"rejected").await
        };

        let (uploaded, ()) = tokio::join!(
            upload,
            send_and_cleanup(&mut session, praxis_filter::Rejection::status(429))
        );
        uploaded?;

        assert!(
            session.downstream_session.is_body_done(),
            "the response half-close must leave upload reads usable"
        );
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn successful_terminal_response_drains_the_upload_with_spare_capacity()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        use praxis_filter::{FilterPipeline, FilterRegistry, TerminalResponse};

        use crate::http::pingora::handler::request_filter::terminal_responses::run_terminal_response;

        let (mut session, client) =
            session_for(b"POST / HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: 8\r\n\r\n").await?;
        session.set_keepalive(None);
        let mut ctx = PingoraRequestCtx {
            _connection_permit: Some(Arc::new(Semaphore::new(2)).try_acquire_owned()?),
            ..PingoraRequestCtx::default()
        };
        let pipeline = FilterPipeline::build(&mut [], &FilterRegistry::with_builtins())?;
        run_terminal_response(
            &pipeline,
            &mut session,
            &mut ctx,
            TerminalResponse::new(200).with_body("ok"),
        )
        .await;
        let ((), uploaded) = tokio::join!(
            finish_rejection(&mut session, &ctx),
            finish_upload_after_response(client)
        );
        drop(ctx);
        uploaded?;
        let ServerSession::H1(downstream) = session.downstream_session.as_mut() else {
            return Err("expected an HTTP/1 session".into());
        };
        assert!(downstream.is_body_done(), "the server consumed the whole upload");
        assert_eq!(downstream.body_bytes_read(), 8);
        Ok(())
    }

    /// Finish the upload only after the terminal response has reached the client.
    async fn finish_upload_after_response(
        mut client: tokio::io::DuplexStream,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), client.read_to_end(&mut response)).await??;
        assert!(
            response.starts_with(b"HTTP/1.1 200") && response.ends_with(b"ok"),
            "the entire response must arrive before the upload finishes"
        );
        tokio::time::sleep(PRESSURE_CHECK_INTERVAL.saturating_mul(2)).await;
        client.write_all(b"finished").await?;
        Ok(())
    }

    #[tokio::test]
    async fn discard_stops_at_the_native_read_crossing_the_budget()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let (mut session, _client) =
            session_for(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\nrejected").await?;
        let ServerSession::H1(downstream) = session.downstream_session.as_mut() else {
            return Err("expected an HTTP/1 session".into());
        };

        discard_upload(downstream, 4).await?;

        assert!(
            !downstream.is_body_done(),
            "cleanup must stop without waiting for the remaining body"
        );
        assert_eq!(
            downstream.body_bytes_read(),
            8,
            "the byte budget is checked between native reads"
        );
        Ok(())
    }

    #[tokio::test]
    async fn complete_preserved_response_keeps_keepalive() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let (mut session, _client) = session_for(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").await?;
        session.set_keepalive(Some(60));

        send_and_cleanup(
            &mut session,
            praxis_filter::Rejection::status(204).preserving_keepalive(),
        )
        .await;

        assert!(
            session
                .downstream_session
                .as_http1()
                .is_some_and(HttpSession::will_keepalive)
        );
        Ok(())
    }

    #[tokio::test]
    async fn disconnected_upload_ends_cleanup() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let (mut session, mut client) =
            session_for(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\n").await?;
        client.shutdown().await?;

        tokio::time::timeout(
            Duration::from_secs(1),
            send_and_cleanup(&mut session, praxis_filter::Rejection::status(401)),
        )
        .await?;

        assert_eq!(
            session.response_written().map(|header| header.status.as_u16()),
            Some(401)
        );
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    /// Run response delivery and subsequent transport cleanup as distinct phases.
    async fn send_and_cleanup(session: &mut Session, rejection: praxis_filter::Rejection) {
        send_rejection(session, rejection).await;
        finish_rejection(session, &PingoraRequestCtx::default()).await;
    }

    /// Parse an HTTP/1 request with a live downstream peer.
    async fn session_for(
        raw: &[u8],
    ) -> Result<(Session, tokio::io::DuplexStream), Box<dyn std::error::Error + Send + Sync>> {
        let (mut client, server) = tokio::io::duplex(1024);
        client.write_all(raw).await?;
        let mut session = Session::new_h1(Box::new(server));
        assert!(session.read_request().await?, "the test request must parse");
        Ok((session, client))
    }
}
