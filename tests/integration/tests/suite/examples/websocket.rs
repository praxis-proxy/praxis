// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Tests for the `WebSocket` proxy example configuration.

use std::collections::HashMap;

use futures::{SinkExt as _, StreamExt as _};
use praxis_test_utils::{free_port, start_websocket_echo_backend};
use tokio_tungstenite::{connect_async, tungstenite::Message};

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn websocket_example_config_proxies_upgrade() {
    let ws_backend = start_websocket_echo_backend().await;
    let proxy_port = free_port();
    let config = super::load_example_config(
        "protocols/websocket.yaml",
        proxy_port,
        HashMap::from([("127.0.0.1:3000", ws_backend.port())]),
    );
    let _proxy = praxis_test_utils::start_proxy(&config);

    let url = format!("ws://127.0.0.1:{proxy_port}/");
    let (mut ws, resp) = connect_async(&url)
        .await
        .expect("WebSocket handshake failed through example config");

    assert_eq!(resp.status(), 101, "example config should proxy WebSocket upgrade");

    ws.send(Message::Text("example-test".into())).await.unwrap();
    let echo = ws.next().await.unwrap().unwrap();
    assert_eq!(
        echo,
        Message::Text("example-test".into()),
        "example config should echo messages bidirectionally"
    );

    ws.close(None).await.unwrap();
}

#[cfg(feature = "managed-websocket")]
mod managed {
    use std::sync::atomic::Ordering;

    use praxis_filter::{
        FilterAction, FilterError, HttpFilter, HttpFilterContext,
        managed_websocket::{
            ManagedWebSocketApplication, ManagedWebSocketContext, ManagedWebSocketDecision, ManagedWebSocketIo,
        },
    };
    use praxis_test_utils::{
        http_get, http_post, registry_with, start_proxy_with_registry, start_request_counting_backend,
    };

    use super::*;

    /// Embedded application's one-message echo endpoint.
    struct Echo;

    #[async_trait::async_trait]
    impl HttpFilter for Echo {
        fn name(&self) -> &'static str {
            "managed_echo"
        }

        fn can_claim_managed_websocket(&self) -> bool {
            true
        }

        fn managed_websocket_path(&self) -> Option<&str> {
            Some("/echo")
        }

        async fn on_request(&self, _: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
            Ok(FilterAction::Continue)
        }

        async fn on_managed_websocket(&self, _: &ManagedWebSocketContext) -> ManagedWebSocketDecision {
            ManagedWebSocketDecision::Claim(Box::new(Self))
        }
    }

    #[async_trait::async_trait]
    impl ManagedWebSocketApplication for Echo {
        async fn run(
            self: Box<Self>,
            _: ManagedWebSocketContext,
            io: &mut dyn ManagedWebSocketIo,
        ) -> Result<(), FilterError> {
            if let Some(message) = io.receive().await? {
                io.send(message).await?;
            }
            Ok(())
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reserved_get_and_http_post_share_one_listener() {
        let (backend, requests) = start_request_counting_backend("origin");
        let port = free_port();
        let mut config = super::super::load_example_config(
            "protocols/websocket.yaml",
            port,
            HashMap::from([("127.0.0.1:3000", backend.port())]),
        );
        config.filter_chains[0]
            .filters
            .insert(0, serde_yaml::from_str("filter: managed_echo").unwrap());
        let registry = registry_with("managed_echo", || Box::new(Echo));
        let proxy = start_proxy_with_registry(&config, &registry);

        let initial_requests = requests.load(Ordering::SeqCst);
        let (mut socket, _) = connect_async(format!("ws://{}/echo", proxy.addr())).await.unwrap();
        socket.send(Message::text("hello")).await.unwrap();
        assert_eq!(socket.next().await.unwrap().unwrap(), Message::text("hello"));
        socket.close(None).await.unwrap();
        assert_eq!(http_get(proxy.addr(), "/echo", None).0, 400);
        assert_eq!(requests.load(Ordering::SeqCst), initial_requests);
        assert_eq!(http_post(proxy.addr(), "/echo", "hello"), (200, "origin".into()));
        assert_eq!(http_get(proxy.addr(), "/other", None), (200, "origin".into()));
        assert_eq!(requests.load(Ordering::SeqCst), initial_requests + 2);
    }
    #[cfg(feature = "chain-binding")]
    mod callout {
        use std::time::{Duration, Instant};

        use praxis_filter::{CalloutOutcome, CalloutResponse, OutboundHttpRequirements, SubRequest};
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

        use super::*;

        struct Bridge;

        #[async_trait::async_trait]
        impl HttpFilter for Bridge {
            fn name(&self) -> &'static str {
                "managed_bridge"
            }

            fn can_claim_managed_websocket(&self) -> bool {
                true
            }

            fn managed_websocket_path(&self) -> Option<&str> {
                Some("/bridge")
            }

            fn outbound_http_requirements(&self) -> Option<OutboundHttpRequirements> {
                Some(OutboundHttpRequirements {
                    requires_streaming: true,
                    ..Default::default()
                })
            }

            async fn on_request(&self, _: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
                Ok(FilterAction::Continue)
            }

            async fn on_managed_websocket(&self, _: &ManagedWebSocketContext) -> ManagedWebSocketDecision {
                ManagedWebSocketDecision::Claim(Box::new(Self))
            }
        }

        #[async_trait::async_trait]
        impl ManagedWebSocketApplication for Bridge {
            async fn run(
                self: Box<Self>,
                context: ManagedWebSocketContext,
                io: &mut dyn ManagedWebSocketIo,
            ) -> Result<(), FilterError> {
                use praxis_filter::managed_websocket::ManagedWebSocketMessage::Text;
                let Some(Text(input)) = io.receive().await? else {
                    return Ok(());
                };
                let request = SubRequest {
                    method: "POST".parse().unwrap(),
                    uri: "/inference".parse().unwrap(),
                    headers: Default::default(),
                    body: input.into(),
                };
                let deadline = Instant::now() + Duration::from_secs(30);
                let operation = async {
                    let result = context.send_http(&request, 1024, 1024, deadline).await?;
                    let CalloutOutcome::Response(CalloutResponse::Streaming { mut body, .. }) = result.outcome else {
                        return Err("expected streaming response".into());
                    };
                    let mut pending = Vec::new();
                    while let Some(chunk) = body.next_chunk().await? {
                        pending.extend_from_slice(&chunk);
                        while let Some(end) = pending.windows(2).position(|bytes| bytes == b"\n\n") {
                            let event = pending.drain(..end + 2).collect::<Vec<_>>();
                            io.send(Text(String::from_utf8(event).unwrap())).await?;
                        }
                    }
                    Ok(())
                };
                tokio::select! {
                    () = context.closed() => Ok(()),
                    result = tokio::time::timeout_at(deadline.into(), operation) => result.unwrap().inspect_err(|error| eprintln!("{error}")),
                }
            }
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn managed_callout_streams_and_cancels() {
            tokio::time::timeout(Duration::from_secs(10), async {
                let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let backend_port = backend.local_addr().unwrap().port();
                let upstream = tokio::spawn(async move {
                    let (mut stream, headers) = loop {
                        let (stream, _) = backend.accept().await.unwrap();
                        let mut stream = BufReader::new(stream);
                        let mut headers = String::new();
                        loop {
                            let mut line = String::new();
                            assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
                            if line == "\r\n" { break; }
                            headers.push_str(&line);
                        }
                        if headers.starts_with("GET / HTTP/") {
                            stream.get_mut().write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            ).await.unwrap();
                        } else {
                            break (stream, headers);
                        }
                    };
                    assert!(headers.starts_with("POST /inference HTTP/"), "unexpected request: {headers:?}");
                    let mut request_body = [0; 5];
                    stream.read_exact(&mut request_body).await.unwrap();
                    assert_eq!(&request_body, b"hello");
                    let wire = stream.get_mut();
                    wire.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n6\r\ndata: \r\n").await.unwrap();
                    wire.write_all(b"7\r\nfirst\n\n\r\n").await.unwrap();
                    // Keep the response open. EOF here proves the cancelled exchange
                    // disposed of the incomplete upstream connection.
                    assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
                });
                let mut config = super::super::super::load_example_config(
                    "protocols/websocket.yaml",
                    free_port(),
                    HashMap::from([("127.0.0.1:3000", backend_port)]),
                );
                let outbound = config.filter_chains[0].filters.clone();
                let mut entry = serde_yaml::from_str::<serde_yaml::Value>("filter: managed_bridge").unwrap();
                entry["outbound_chain"] = serde_yaml::from_str("name: bridge_backend").unwrap();
                entry["outbound_chain"]["filters"] = serde_yaml::to_value(outbound).unwrap();
                config.filter_chains[0].filters.insert(0, serde_yaml::from_value(entry).unwrap());
                let registry = registry_with("managed_bridge", || Box::new(Bridge));
                let proxy = praxis_test_utils::start_full_proxy_with_registry(&config, &registry);
                let (mut socket, _) = loop {
                    match connect_async(format!("ws://{}/bridge", proxy.addr())).await {
                        Ok(socket) => break socket,
                        Err(tokio_tungstenite::tungstenite::Error::Io(error))
                            if error.kind() == std::io::ErrorKind::ConnectionRefused =>
                        {
                            tokio::time::sleep(Duration::from_millis(20)).await;
                        },
                        Err(error) => panic!("managed handshake failed: {error}"),
                    }
                };
                socket.send(Message::text("hello")).await.unwrap();
                assert_eq!(socket.next().await.unwrap().unwrap(), Message::text("data: first\n\n"));
                socket.close(None).await.unwrap();
                upstream.await.unwrap();
            }).await.unwrap();
        }
    }
}
