// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! An external filter uses the public cluster RPC API through a real proxy.

use std::{collections::HashMap, sync::Arc, time::Duration};

use praxis_filter::{
    FilterAction, FilterError, FilterRegistry, HttpFilter, HttpFilterContext, Rejection, cluster_grpc::GrpcCluster,
};
use praxis_test_utils::{free_port, http_get, start_full_proxy_with_registry};
use tokio::{net::TcpListener, sync::mpsc};
use tokio_stream::wrappers::ReceiverStream;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cluster_grpc_example_streams_through_an_embedded_filter() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        while let Ok((socket, _)) = listener.accept().await {
            connections.spawn(async move {
                let mut connection = h2::server::handshake(socket).await.unwrap();
                let mut exchanges = tokio::task::JoinSet::new();
                while let Some(request) = connection.accept().await {
                    let (request, mut response) = request.unwrap();
                    assert_eq!(request.uri().path(), "/test.Echo/Chat");
                    let mut sender = response
                        .send_response(
                            http::Response::builder()
                                .header("content-type", "application/grpc")
                                .body(())
                                .unwrap(),
                            false,
                        )
                        .unwrap();
                    let mut body = request.into_body();
                    exchanges.spawn(async move {
                        while let Some(chunk) = body.data().await {
                            let chunk = chunk.unwrap();
                            body.flow_control().release_capacity(chunk.len()).unwrap();
                            sender.send_data(chunk, false).unwrap();
                        }
                        let mut trailers = http::HeaderMap::new();
                        trailers.insert("grpc-status", "0".parse().unwrap());
                        sender.send_trailers(trailers).unwrap();
                    });
                }
            });
        }
    });
    let config = super::load_example_config(
        "protocols/cluster-grpc-callout.yaml",
        free_port(),
        HashMap::from([("127.0.0.1:3000", port)]),
    );
    let mut registry = FilterRegistry::with_builtins();
    registry
        .register_chain_binding(
            "grpc_bridge",
            Arc::new(|config, binding| {
                let name = bridge_cluster(config)?;
                let filter: Box<dyn HttpFilter> = Box::new(Bridge {
                    rpc: GrpcCluster::new(binding.cluster(name)?)?,
                });
                Ok(filter)
            }),
        )
        .unwrap();
    let proxy = start_full_proxy_with_registry(&config, &registry);
    let (status, body) = http_get(proxy.addr(), "/", None);
    assert_eq!((status, body.as_str()), (200, "first,second"));
    drop(proxy);
    task.abort();
}

/// The binding factory owns this setting, but the RPC transport cannot run an HTTP chain.
fn bridge_cluster(config: &serde_yaml::Value) -> Result<&str, FilterError> {
    if config.get("outbound_chain").is_some() {
        return Err("grpc_bridge does not support outbound_chain".into());
    }
    config
        .get("cluster")
        .and_then(serde_yaml::Value::as_str)
        .ok_or_else(|| "missing cluster".into())
}

#[test]
fn cluster_grpc_example_rejects_an_unhandled_outbound_chain() {
    let config = serde_yaml::from_str("cluster: processor\noutbound_chain: outbound").unwrap();
    let error = bridge_cluster(&config).unwrap_err();
    assert!(error.to_string().contains("outbound_chain"));
}

/// Example embedder's protocol adapter; no transport policy is implemented here.
struct Bridge {
    /// Named service resolved at pipeline construction.
    rpc: GrpcCluster,
}

#[async_trait::async_trait]
impl HttpFilter for Bridge {
    fn name(&self) -> &'static str {
        "grpc_bridge"
    }

    async fn on_request(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        let call = self.rpc.prepare(ctx)?;
        let result = tokio::time::timeout(Duration::from_secs(3), async move {
            let mut client = tonic::client::Grpc::new(call);
            let (sender, receiver) = mpsc::channel(1);
            let response = client
                .streaming(
                    tonic::Request::new(ReceiverStream::new(receiver)),
                    http::uri::PathAndQuery::from_static("/test.Echo/Chat"),
                    tonic_prost::ProstCodec::<String, String>::default(),
                )
                .await?;
            let mut response = response.into_inner();
            sender.send("first".to_owned()).await?;
            let first = response.message().await?.ok_or("missing first response")?;
            sender.send("second".to_owned()).await?;
            let second = response.message().await?.ok_or("missing second response")?;
            drop(sender);
            assert_eq!(response.message().await?, None, "RPC must finish after both replies");
            Ok::<_, FilterError>(format!("{first},{second}"))
        })
        .await??;
        Ok(FilterAction::Reject(Rejection::status(200).with_body(result)))
    }
}
