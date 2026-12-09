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
}
