// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Live adapters must reject local routes even without the protocol coordinator.

#![forbid(unsafe_code)]

#[cfg(test)]
#[path = "../examples/local_http/handler.rs"]
mod handler;

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "adapter admission fixtures and assertions")]
mod tests {
    use std::{collections::HashMap, sync::Arc};

    use praxis_filter::{FilterFactory, FilterPipeline, FilterRegistry};
    use praxis_protocol::ListenerPipelines;

    use super::handler;

    /// Build a valid route owner using only the filter feature.
    fn local_pipeline() -> Arc<FilterPipeline> {
        let mut registry = FilterRegistry::with_builtins();
        registry
            .register(
                "upload_count",
                FilterFactory::Http(Arc::new(|_| Ok(Box::new(handler::UploadCount::default())))),
            )
            .unwrap();
        let entry = serde_yaml::from_str("filter: upload_count").unwrap();
        Arc::new(FilterPipeline::build(&mut [entry], &registry).unwrap())
    }

    #[test]
    fn local_route_swap_preserves_live_pipeline() {
        let registry = FilterRegistry::with_builtins();
        let original = Arc::new(FilterPipeline::build(&mut [], &registry).unwrap());
        let replacement = local_pipeline();
        let live = ListenerPipelines::with_protocols(
            HashMap::from([("web".into(), Arc::clone(&original))]),
            HashMap::from([("web".into(), praxis_core::config::ProtocolKind::Http)]),
        );

        live.swap("web", replacement);
        let slot = live.get("web").unwrap();
        assert!(Arc::ptr_eq(&slot.load_full(), &original));

        let ordinary = Arc::new(FilterPipeline::build(&mut [], &registry).unwrap());
        live.swap("web", Arc::clone(&ordinary));
        assert!(Arc::ptr_eq(&slot.load_full(), &ordinary));
    }

    /// A configured HTTP listener for direct adapter registration tests.
    #[cfg(any(feature = "pingora", feature = "hyper"))]
    fn local_adapter_config() -> praxis_core::config::Config {
        praxis_core::config::Config::from_yaml(
            r#"
listeners:
  - name: web
    address: "127.0.0.1:0"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: upload_count
"#,
        )
        .unwrap()
    }

    /// An embedder cannot install a local-route pipeline through the raw Pingora server.
    #[cfg(feature = "pingora")]
    #[test]
    fn pingora_adapter_gate_rejects_local_routes() {
        use praxis_protocol::http::{HttpHandlerOptions, load_http_handler_with_options};

        let config = local_adapter_config();
        let pipeline = local_pipeline();
        praxis_tls::provider::install();
        let mut server = pingora_core::server::Server::new(None).unwrap();
        let result = load_http_handler_with_options(
            &mut server,
            config.listeners.first().unwrap(),
            Arc::new(arc_swap::ArcSwap::from(pipeline)),
            &mut Vec::new(),
            praxis_core::server::LifecycleHandle::new(),
            &HttpHandlerOptions::default(),
        );
        assert!(
            matches!(&result, Err(praxis_core::ProxyError::Config(message)) if message.contains("local HTTP serving is unsupported by this adapter")),
            "{result:?}"
        );
    }

    /// An embedder cannot register a local-route pipeline on the Hyper runtime.
    #[cfg(feature = "hyper")]
    #[test]
    fn hyper_adapter_gate_rejects_local_routes() {
        let config = local_adapter_config();
        let pipeline = local_pipeline();
        let pipelines = ListenerPipelines::new(HashMap::from([("web".into(), pipeline)]));
        let mut runtime = praxis_core::server::HyperRuntime::new(&config);
        let result = praxis_protocol::http::HyperHttp::register_on(&mut runtime, &config, &pipelines);
        assert!(
            matches!(&result, Err(praxis_core::ProxyError::Config(message)) if message.contains("local HTTP serving is unsupported by this adapter")),
            "{result:?}"
        );
    }
}
