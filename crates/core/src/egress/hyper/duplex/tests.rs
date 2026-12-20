// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Early responses must not leave uploads on connections offered for reuse.

use std::{
    convert::Infallible,
    sync::atomic::{AtomicUsize, Ordering},
};

use http_body_util::Empty;
use tokio::{
    net::TcpListener,
    sync::{Notify, oneshot},
};

use super::*;
use crate::{connectivity::ConnectionOptions, egress::Connector as _};

/// Bound setup separately from the outer exchange timeout.
fn setup_deadline() -> Result<Instant, &'static str> {
    Instant::now()
        .checked_add(Duration::from_secs(1))
        .ok_or("invalid setup budget")
}

#[tokio::test]
async fn early_response_closes_an_upload_waiting_for_first_send_capacity() -> Result<(), Box<dyn std::error::Error>> {
    early_response_closes_upload(0, true, false).await
}

#[tokio::test]
async fn early_response_closes_data_queued_in_h2_after_body_eof() -> Result<(), Box<dyn std::error::Error>> {
    early_response_closes_upload(1, false, false).await
}

#[tokio::test]
async fn early_response_closes_a_delayed_empty_upload() -> Result<(), Box<dyn std::error::Error>> {
    early_response_closes_upload(0, false, true).await
}

#[tokio::test]
async fn expired_streaming_setup_returns_the_unused_socket() -> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let accepts = Arc::new(AtomicUsize::new(0));
    let task = tokio::spawn(serve(listener, 1, Arc::clone(&accepts), Arc::new(Notify::new())));
    let _server = tokio_util::task::AbortOnDropHandle::new(task);
    let mut peer = PeerSpec::plain(address);
    peer.connection = Arc::new(ConnectionOptions {
        http_version: UpstreamHttpVersion::H2,
        ..ConnectionOptions::default()
    });
    let connector = HyperConnector::new(1);
    let timeout = Duration::from_secs(1);
    acquire(&connector, &peer, timeout, true).await?.finish(true);
    let lease = acquire(&connector, &peer, timeout, false).await?;
    assert!(
        lease.for_dispatch(Instant::now()).is_err(),
        "a late streaming request must not be sent"
    );
    let request = Request::builder()
        .method("POST")
        .uri(format!("http://{address}/next"))
        .body(Empty::<Bytes>::new())?;
    let response = tokio::time::timeout(timeout, connector.send_duplex(&peer, request, setup_deadline()?)).await??;
    tokio::time::timeout(timeout, response.into_body().collect()).await??;
    assert_eq!(accepts.load(Ordering::SeqCst), 1, "the warm socket must survive");
    Ok(())
}

#[tokio::test]
async fn duplex_rejects_connect_before_opening_a_connection() -> Result<(), Box<dyn std::error::Error>> {
    let mut peer = PeerSpec::plain("127.0.0.1:1".parse()?);
    peer.connection = Arc::new(ConnectionOptions {
        http_version: UpstreamHttpVersion::H2,
        ..ConnectionOptions::default()
    });
    let request = Request::builder()
        .method(Method::CONNECT)
        .uri("http://unused/")
        .body(Empty::<Bytes>::new())?;
    let result = HyperConnector::new(1)
        .send_duplex(&peer, request, setup_deadline()?)
        .await;

    assert!(
        matches!(result, Err(error) if matches!(error.kind(), EgressError::InvalidRequest(message) if message.contains("CONNECT"))),
        "CONNECT must be refused before the connector opens a socket"
    );
    Ok(())
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// Exercise both the body consumer's pending frame and h2's queued bytes.
#[expect(
    clippy::too_many_lines,
    reason = "keeps the early-response sequence and its ownership assertions together"
)]
async fn early_response_closes_upload(
    window: u32,
    end_hint: bool,
    empty: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let accepts = Arc::new(AtomicUsize::new(0));
    let polled = Arc::new(Notify::new());
    let task = tokio::spawn(serve(listener, window, Arc::clone(&accepts), Arc::clone(&polled)));
    let _server = tokio_util::task::AbortOnDropHandle::new(task);
    let mut peer = PeerSpec::plain(address);
    peer.connection = Arc::new(ConnectionOptions {
        http_version: UpstreamHttpVersion::H2,
        ..ConnectionOptions::default()
    });
    let connector = HyperConnector::new(16);
    let (sender, receiver) = oneshot::channel();
    let (dropped, released) = oneshot::channel();
    let body = FinalFrame {
        receiver,
        polled,
        consumed: false,
        end_hint,
    };
    let request = Request::builder()
        .method("POST")
        .uri(format!("http://{address}/early"))
        .body(body)?;
    let response = tokio::time::timeout(
        Duration::from_secs(3),
        connector.send_duplex(&peer, request, setup_deadline()?),
    )
    .await??;
    let final_frame = (!empty).then(|| Bytes::from_owner(Payload { dropped: Some(dropped) }));
    sender
        .send(final_frame)
        .map_err(|_payload| "upload closed before ending")?;
    tokio::time::timeout(Duration::from_secs(3), response.into_body().collect()).await??;
    if !empty {
        tokio::time::timeout(Duration::from_secs(3), released)
            .await
            .map_err(|_elapsed| "upload payload remained alive after response EOF")??;
    }
    let next_request = Request::builder()
        .method("POST")
        .uri(format!("http://{address}/next"))
        .body(Empty::<Bytes>::new())?;
    let next_response = tokio::time::timeout(
        Duration::from_secs(3),
        connector.send_duplex(&peer, next_request, setup_deadline()?),
    )
    .await??;
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        2,
        "the early-response connection must not be reused"
    );
    tokio::time::timeout(Duration::from_secs(3), next_response.into_body().collect()).await??;
    Ok(())
}

/// Own every accepted connection until the test finishes.
async fn serve(listener: TcpListener, window: u32, accepts: Arc<AtomicUsize>, polled: Arc<Notify>) {
    let mut connections = tokio::task::JoinSet::new();
    while let Ok((socket, _)) = listener.accept().await {
        accepts.fetch_add(1, Ordering::SeqCst);
        let polled = Arc::clone(&polled);
        connections.spawn(async move {
            let mut connection = h2::server::Builder::new()
                .initial_window_size(window)
                .handshake::<_, Bytes>(socket)
                .await?;
            let mut streams = tokio::task::JoinSet::new();
            while let Some(request) = connection.accept().await {
                let (request, respond) = request?;
                streams.spawn(reply_early(request, respond, window, Arc::clone(&polled)));
            }
            Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
        });
    }
}

/// Finish the response while retaining the upload without granting more credit.
async fn reply_early(
    request: Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    window: u32,
    polled: Arc<Notify>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let early = request.uri().path() == "/early";
    let mut input = request.into_body();
    let mut output = respond.send_response(
        Response::builder()
            .header("content-type", "application/grpc")
            .body(())?,
        false,
    )?;
    if early {
        if window == 0 {
            polled.notified().await;
        } else {
            let chunk = input.data().await.ok_or("upload ended before its first byte")??;
            assert_eq!(chunk.len(), 1, "only the first byte has send credit");
        }
    }
    let mut trailers = http::HeaderMap::new();
    trailers.insert("grpc-status", "0".parse()?);
    output.send_trailers(trailers)?;
    if early {
        std::future::pending::<()>().await;
    }
    drop(input);
    Ok(())
}

/// A finite body gated until the peer's zero/small receive window is known.
struct FinalFrame {
    /// Whether the final frame has been yielded.
    consumed: bool,
    /// Exercise both an explicit final-frame hint and a later EOF poll.
    end_hint: bool,
    /// Signals that the final frame has reached hyper's consumer.
    polled: Arc<Notify>,
    /// Released by the test only after response headers arrive.
    receiver: oneshot::Receiver<Option<Bytes>>,
}

impl Body for FinalFrame {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        let this = self.get_mut();
        if this.consumed {
            return Poll::Ready(None);
        }
        let data = std::task::ready!(Pin::new(&mut this.receiver).poll(cx));
        this.consumed = true;
        this.polled.notify_one();
        Poll::Ready(data.ok().flatten().map(|bytes| Ok(Frame::data(bytes))))
    }

    fn is_end_stream(&self) -> bool {
        self.end_hint && self.consumed
    }
}

/// Observe release of the bytes, including every clone held inside h2.
struct Payload {
    /// Notifies the test once no transport buffer retains the payload.
    dropped: Option<oneshot::Sender<()>>,
}

impl AsRef<[u8]> for Payload {
    fn as_ref(&self) -> &[u8] {
        b"blocked upload"
    }
}

impl Drop for Payload {
    fn drop(&mut self) {
        if let Some(dropped) = self.dropped.take() {
            let _result = dropped.send(());
        }
    }
}
