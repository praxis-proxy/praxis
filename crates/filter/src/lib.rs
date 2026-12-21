// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

#![deny(unreachable_pub)]
#![expect(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::impl_trait_in_params,
    clippy::iter_over_hash_type,
    clippy::min_ident_chars,
    clippy::mod_module_files,
    clippy::partial_pub_fields,
    clippy::shadow_unrelated,
    clippy::single_char_lifetime_names,
    clippy::struct_field_names,
    clippy::wildcard_enum_match_arm,
    reason = "TODO(conventions-sync): fix violations and remove"
)]

//! Filter pipeline engine for Praxis.
//!
//! `praxis-filter` sits between `protocol` and `core` in the crate
//! dependency flow `server -> protocol -> filter -> core -> tls`. It
//! turns the validated configuration from [`praxis_core`] into an
//! executable request/response processing pipeline that the protocol
//! adapters drive. This is where "what processing a request receives"
//! is defined, as opposed to "where a request goes" (runtime routing
//! performed by the [`RouterFilter`]).
//!
//! Key entry types:
//! - [`HttpFilter`] and [`TcpFilter`]: the traits every built-in and external filter implements, each with a
//!   `from_config` factory.
//! - [`FilterRegistry`]: maps filter names to factories and builds filters from config; extend it with the
//!   [`register_filters!`] macro.
//! - [`FilterPipeline`]: the resolved, ordered chain executed per request, including conditional branch chains.
//! - [`FilterResultSet`]: filters record results here without knowing about branches; the pipeline executor reads them
//!   to evaluate branch conditions and dispatch.
//! - [`BodyAccess`] / [`BodyMode`]: body access and buffering, so streaming filters can process chunks without
//!   buffering whole bodies.
//!
//! Built-in filters live under [`builtins`], organized by protocol and
//! category.

mod actions;
mod any_filter;
#[cfg(feature = "bandwidth")]
mod bandwidth;
#[cfg(not(feature = "bandwidth"))]
mod bandwidth_absent;
mod binding;
pub mod body;
pub mod builtins;
#[cfg(feature = "policy-engine")]
mod client_address;
/// Named-cluster streaming gRPC transports for external filters.
#[cfg(feature = "cluster-grpc")]
pub mod cluster_grpc;
#[cfg(feature = "chain-binding")]
mod cluster_ref;
mod condition;
mod context;
#[cfg(feature = "chain-binding")]
mod credentials;
mod error_response;
mod extensions;
mod factory;
mod filter;
mod filtered_subrequest;
mod grpc_response;
pub mod jobs;
pub mod json_ops;
pub mod json_size;
pub(crate) mod load_balancing;
#[cfg(feature = "managed-websocket")]
pub mod managed_websocket;
mod metadata;
mod metrics;
#[cfg(feature = "chain-binding")]
mod outbound_http;
pub(crate) mod path_match;
mod pipeline;
mod registration;
mod registry;
mod results;
mod route_decision;
pub mod sse;
mod tcp_filter;
mod trace_context;
#[cfg(feature = "udp-proxy")]
mod udp_filter;

/// Test-only helpers.
#[cfg(test)]
pub(crate) mod test_support {
    use praxis_core::subrequest::SubRequestConnector;

    /// Build a connector, installing the crypto provider first.
    ///
    /// Tests construct connectors directly and so never reach the server
    /// bootstrap that installs the provider. Pingora builds a TLS client
    /// config during construction, and rustls has no implicit fallback — the
    /// Pingora fork enables `custom-provider` — so this would otherwise
    /// panic. Idempotent.
    pub(crate) fn connector(keepalive_pool_size: usize, max_connections: Option<usize>) -> SubRequestConnector {
        praxis_tls::provider::install();
        SubRequestConnector::new(keepalive_pool_size, max_connections)
    }

    /// A loopback address that refuses every connection for as long as the
    /// returned socket lives.
    ///
    /// Hold the client end of an established loopback connection. Its local
    /// port stays reserved and refuses incoming connections on Linux and macOS.
    #[expect(clippy::unwrap_used, reason = "test helper")]
    pub(crate) fn refusing_addr() -> (std::net::TcpStream, std::net::SocketAddr) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let socket = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (_accepted, _) = listener.accept().unwrap();
        let addr = socket.local_addr().unwrap();
        (socket, addr)
    }
}

#[cfg(feature = "bound-upstream-request-body")]
pub use actions::BoundUpstreamBodyOutcome;
pub use actions::{
    FilterAction, Rejection, SelectedUpstreamBodyOutcome, StreamingResponseBody, StreamingTerminalResponse,
    TerminalResponse,
};
pub use any_filter::AnyFilter;
#[cfg(feature = "bandwidth")]
pub use bandwidth::{
    ConnectionAlive, DownloadLimited, DownstreamConnectionId, PaceReservation, TcpBandwidthPacer, cancel_bandwidth,
    cancel_download_pace, cancel_upload_pace, commit_download_pace, commit_upload_pace, connection_close_reason,
    download_grants_pending, download_pace_delay, limits_download, reserve_generated_download, settle_bandwidth,
    settle_download_write, upload_pace_delay,
};
#[cfg(not(feature = "bandwidth"))]
pub use bandwidth_absent::{
    ConnectionAlive, cancel_bandwidth, cancel_download_pace, cancel_upload_pace, commit_download_pace,
    commit_upload_pace, connection_close_reason, download_grants_pending, download_pace_delay,
    reserve_generated_download, settle_bandwidth, settle_download_write, upload_pace_delay,
};
pub use binding::ChainBindingContext;
#[cfg(feature = "chain-binding")]
pub use binding::ChainBindingHttpFactory;
pub use body::{BodyAccess, BodyBuffer, BodyBufferOverflow, BodyCapabilities, BodyMode, BodyRequirement};
#[cfg(feature = "basic-auth-filter")]
pub use builtins::BasicAuthFilter;
#[cfg(feature = "bandwidth")]
pub use builtins::{BandwidthLimitFilter, BandwidthMode};
pub use builtins::{
    CircuitBreakerFilter, ContainsValue, CredentialInjectionFilter, DisallowedOriginMode, EndpointLease,
    EndpointReselector, EndpointSelectorFilter, GuardrailsAction, GuardrailsFilter, LoadBalancerFilter, PiiKind,
    RateLimitMode, RateLimitScope, RedirectStatus, RouterFilter, RuleTargetKind, SessionStore, SessionStoreRegistry,
    StickySessionsFilter, access_record_already_emitted, bodyless_response, emit_access_record, encode_trailer_frame,
    has_dot_dot_traversal, http::payload_processing::compression_config::CompressionConfig, mark_access_record_emitted,
    normalize_rewritten_path, shutdown_access_log_sinks,
};
#[cfg(feature = "policy-engine")]
pub use builtins::{
    PolicyFilter, PolicyPluginFactoryFn, PolicyResponseContext, PolicyResponseOutput, PolicySecretProviderFactoryFn,
    fips_crypto_blocker, register_policy_plugin_factory, register_secret_provider_factory,
};
/// Why a `policy` filter registered by another factory cannot run under
/// `PRAXIS_REQUIRE_FIPS`: this build has no Policy capability evidence for it.
#[cfg(not(feature = "policy-engine"))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "matches the signature of the policy-engine build"
)]
pub fn fips_crypto_blocker() -> Option<String> {
    Some("this build has no Policy crypto capability evidence for a `policy` filter".to_owned())
}
#[cfg(feature = "bandwidth")]
pub(crate) use bandwidth::HeldOutput;
#[cfg(feature = "bandwidth")]
pub use bandwidth::{take_download as take_download_pace, take_upload as take_upload_pace};
#[cfg(all(not(feature = "bandwidth"), feature = "iterative-request-router"))]
pub(crate) use bandwidth_absent::HeldOutput;
#[cfg(feature = "chain-binding")]
pub use cluster_ref::ClusterRef;
pub use condition::{should_execute, should_execute_response, should_execute_response_ref};
pub use context::{
    HttpFilterContext, PendingHeaderResult, Request, Response, StreamTermination, StreamTerminationCause,
    SubRequestResponseMode, TrustedHeaderMutation,
};
#[cfg(feature = "chain-binding")]
pub use credentials::{DeferredCredential, PendingCredentials};
pub use error_response::{
    ErrorResponseContext, ErrorResponseFormatter, ErrorResponseFormatterHandle, FormattedErrorResponse,
};
pub use extensions::{
    AuthenticatedIdentity, ClientResponseHeadersCommitted, ClusterNotContacted, ExportedSpanTraceId, RequestExtensions,
    ResponseTrailersPending, UpstreamForwardedEndpoint,
};
#[cfg(feature = "udp-proxy")]
pub use factory::UdpFilterFactory;
pub use factory::{
    EmptyFilterConfig, FilterFactory, HttpFilterFactory, TcpFilterFactory, http_builtin, parse_filter_config,
    tcp_builtin,
};
pub use filter::{Filter, FilterContext, FilterError, HttpFilter};
pub use filtered_subrequest::{
    CalloutOutcome, CalloutResponse, CalloutResponseTooLarge, ClassifiedCallout, FilteredSubrequestExecutor,
    StagedResponseMode, StagedUpstream, StagedUpstreamFallback, StreamBodySuppressed, SubrequestRuntime,
};
#[cfg(feature = "chain-binding")]
pub use filtered_subrequest::{DialedEndpoint, StagedCluster};
pub use grpc_response::GrpcErrorMapping;
pub use load_balancing::slow_start::{SlowStartGeneration, SlowStartRegistry};
pub use metadata::{FilterMetadata, MetadataLimit, MetadataRejected};
#[cfg(feature = "upstream-binding")]
pub use pipeline::catalog::{ClusterApplicationCatalog, ClusterApplicationMetadata, ClusterMetadataDeclaration};
pub use pipeline::{
    FilterPipeline, PipelineExtension, RequiredBodyProcessing,
    introspection::{BodyAccessInfo, BranchConditionInfo, BranchIntrospection, FilterIntrospection},
    subrequest::{IterationState, NextIterationBody},
};
pub use praxis_core::{
    config::{FailureMode, FilterEntry},
    subrequest::{StreamLimits, StreamingSubResponse, SubRequest, SubResponse, SubResponseBody},
};
pub use praxis_tls::TlsPeerIdentity;
pub use registry::{FilterRegistry, SecurityClass};
pub use results::{FilterResultSet, matches_filter_result};
pub use route_decision::{
    CredentialReference, CredentialRequirement, CredentialStrategy, KubernetesSecretReference, RouteDecision,
    RouteDecisionError, RouteDecisionPublisher,
};
#[cfg(feature = "bandwidth")]
pub use tcp_filter::TcpConnectState;
pub use tcp_filter::{TcpFilter, TcpFilterContext, TcpLbSelection};
pub use trace_context::TraceContext;
#[cfg(feature = "udp-proxy")]
pub use udp_filter::{UdpCloseEvent, UdpFilter, UdpFilterContext};

// -----------------------------------------------------------------------------
// Custom Filter Registration
// -----------------------------------------------------------------------------

// Registration macros are defined in the registration module and
// automatically exported to the crate root via #[macro_export].

/// Test utilities for filter unit tests.
///
/// Provides builders for minimal HTTP requests, filter contexts, and
/// responses to simplify filter testing across the crate.
#[expect(clippy::expect_used, reason = "test utilities")]
#[expect(clippy::allow_attributes, reason = "test utilities conditionally used")]
pub(crate) mod test_utils {
    use std::sync::LazyLock;

    use http::{HeaderMap, Method, Uri};
    use praxis_core::id::IdGenerator;

    use crate::{HttpFilterContext, Request};

    /// Deterministic ID generator for tests (seed=0).
    #[allow(dead_code, reason = "used by test modules")]
    static TEST_ID_GENERATOR: LazyLock<IdGenerator> = LazyLock::new(|| IdGenerator::with_seed(0));

    /// Build a minimal HTTP request for filter unit tests.
    #[allow(dead_code, reason = "used by test modules")]
    pub(crate) fn make_request(method: Method, path: &str) -> Request {
        Request {
            method,
            uri: path.parse::<Uri>().expect("invalid URI in test"),
            headers: HeaderMap::new(),
        }
    }

    /// Build a default [`HttpFilterContext`] for filter unit tests.
    #[allow(dead_code, reason = "used by test modules")]
    #[allow(
        clippy::too_many_lines,
        reason = "test context constructor mirrors all context fields"
    )]
    pub(crate) fn make_filter_context(req: &Request) -> HttpFilterContext<'_> {
        HttpFilterContext {
            buffered_request_body: None,
            body_done_indices: Vec::new(),
            branch_iterations: std::collections::HashMap::new(),
            grpc_completion: None,
            client_addr: None,
            client_socket_addr: None,
            local_socket_addr: None,
            cluster: None,
            current_filter_id: None,
            downstream_tls: false,
            extensions: crate::extensions::RequestExtensions::default(),
            executed_branch_filters: Vec::new(),
            executed_filter_indices: Vec::new(),
            extra_request_headers: Vec::new(),
            request_headers_to_remove: Vec::new(),
            request_headers_to_set: Vec::new(),
            request_header_mutations: Vec::new(),
            filter_metadata: crate::FilterMetadata::default(),
            prior_pre_read_mutations: Vec::new(),
            pre_read_mutations: Vec::new(),
            structured_metadata: std::collections::HashMap::new(),
            filter_results: std::collections::HashMap::new(),
            filter_state: std::collections::HashMap::new(),
            health_registry: None,
            id_generator: &TEST_ID_GENERATOR,
            kv_stores: None,
            session_stores: None,
            metrics_route: None,
            peer_identity: None,
            subrequest_client: None,
            job_handle: None,
            subrequest_response_mode: crate::SubRequestResponseMode::Buffered,
            request: req,
            request_body_bytes: 0,
            request_body_mode: crate::body::BodyMode::Stream,
            request_start: std::time::Instant::now(),
            response_body_bytes: 0,
            response_delivery_complete: Some(false),
            response_body_mode: crate::body::BodyMode::Stream,
            response_header: None,
            upstream_head_ended_stream: false,
            response_headers_modified: false,
            upstream_reached: false,
            rewritten_path: None,
            selected_endpoint_index: None,
            attempted_endpoints: Vec::new(),
            retry_policy: None,
            route_retry_policy: None,
            hedge_policy: None,
            cluster_admission: None,
            endpoint_lease: None,
            endpoint_reselector: None,
            pinned_endpoint_address: None,
            time_source: &praxis_core::time::SystemTimeSource,
            upstream: None,
        }
    }

    /// Build a minimal OK response for filter unit tests.
    #[allow(dead_code, reason = "used by test modules")]
    pub(crate) fn make_response() -> crate::context::Response {
        crate::context::Response {
            headers: HeaderMap::new(),
            status: http::StatusCode::OK,
        }
    }

    /// Returns a shared Prometheus recorder handle for metrics tests.
    ///
    /// The global recorder is installed at most once per process. All
    /// test modules that need to verify Prometheus output must use this
    /// function instead of creating their own recorder.
    #[cfg(test)]
    pub(crate) fn install_metrics_recorder() -> &'static metrics_exporter_prometheus::PrometheusHandle {
        use std::sync::OnceLock;
        static HANDLE: OnceLock<metrics_exporter_prometheus::PrometheusHandle> = OnceLock::new();
        HANDLE.get_or_init(|| {
            metrics_exporter_prometheus::PrometheusBuilder::new()
                .install_recorder()
                .expect("failed to install test Prometheus recorder")
        })
    }

    /// Parse the complete activity sample, rejecting numeric-prefix matches.
    #[cfg(test)]
    pub(crate) fn filter_activity_sample(handle: &metrics_exporter_prometheus::PrometheusHandle, filter: &str) -> f64 {
        let prefix = format!("praxis_filter_active{{filter=\"{filter}\"}} ");
        handle
            .render()
            .lines()
            .find_map(|line| line.strip_prefix(&prefix))
            .expect("the hook must register its activity gauge")
            .parse()
            .expect("activity gauge values must be numeric")
    }

    /// The built-ins plus `test_route_publisher`, which publishes a decision
    /// for its `cluster`, and `test_credential_binder`.
    #[cfg(test)]
    pub(crate) fn route_decision_registry() -> crate::FilterRegistry {
        let mut registry = crate::FilterRegistry::with_builtins();
        let publisher = crate::FilterFactory::Http(std::sync::Arc::new(|config| {
            let cluster = config
                .get("cluster")
                .and_then(serde_yaml::Value::as_str)
                .ok_or("test_route_publisher needs a cluster")?;
            Ok(Box::new(RoutePublisherFilter {
                cluster: cluster.to_owned(),
                publisher: crate::RouteDecisionPublisher::new(),
            }))
        }));
        let binder = crate::FilterFactory::Http(std::sync::Arc::new(|_| Ok(Box::new(CredentialBinderFilter))));
        for (name, factory) in [("test_route_publisher", publisher), ("test_credential_binder", binder)] {
            registry.register(name, factory).expect("test filter names are unique");
        }
        registry
    }

    /// Publishes a decision that needs no credential.
    #[cfg(test)]
    struct RoutePublisherFilter {
        /// The cluster every request goes to.
        cluster: String,

        /// The handle under test.
        publisher: crate::RouteDecisionPublisher,
    }

    #[cfg(test)]
    #[async_trait::async_trait]
    impl crate::HttpFilter for RoutePublisherFilter {
        fn name(&self) -> &'static str {
            "test_route_publisher"
        }

        fn route_decision_publisher(&self) -> Option<&crate::RouteDecisionPublisher> {
            Some(&self.publisher)
        }

        fn selected_clusters(&self) -> Vec<String> {
            vec![self.cluster.clone()]
        }

        fn selects_cluster(&self) -> bool {
            true
        }

        async fn on_request(&self, ctx: &mut HttpFilterContext<'_>) -> Result<crate::FilterAction, crate::FilterError> {
            let decision = crate::RouteDecision::new(
                "test_route_publisher",
                &self.cluster,
                "candidate",
                crate::CredentialRequirement::NotRequired,
            )?;
            self.publisher.publish(ctx, decision)?;
            Ok(crate::FilterAction::Continue)
        }
    }

    /// Declares that it binds a routed credential, and binds nothing.
    #[cfg(test)]
    struct CredentialBinderFilter;

    #[cfg(test)]
    #[async_trait::async_trait]
    impl crate::HttpFilter for CredentialBinderFilter {
        fn name(&self) -> &'static str {
            "test_credential_binder"
        }

        fn binds_route_credential(&self) -> bool {
            true
        }

        async fn on_request(
            &self,
            _ctx: &mut HttpFilterContext<'_>,
        ) -> Result<crate::FilterAction, crate::FilterError> {
            Ok(crate::FilterAction::Continue)
        }
    }

    /// Renders the current Prometheus metrics output as a string.
    #[cfg(test)]
    pub(crate) fn render_metrics() -> String {
        install_metrics_recorder().render()
    }

    /// Capture `tracing` output emitted synchronously by `f` on this thread.
    #[cfg(test)]
    pub(crate) fn capture_logs<F: FnOnce()>(f: F) -> String {
        use std::sync::{Arc, Mutex};

        #[derive(Clone)]
        struct Buffer(Arc<Mutex<Vec<u8>>>);

        impl std::io::Write for Buffer {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().expect("buffer lock").extend_from_slice(buf);
                Ok(buf.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let buffer = Buffer(Arc::new(Mutex::new(Vec::new())));
        let writer = buffer.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .finish();
        tracing::subscriber::with_default(subscriber, f);
        let bytes = buffer.0.lock().expect("buffer lock").clone();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    /// The rendered value of exactly the Prometheus series `series` (metric
    /// name plus full label set, e.g. `name{label="v"}`), if recorded.
    #[cfg(test)]
    pub(crate) fn metric_value(series: &str) -> Option<String> {
        render_metrics()
            .lines()
            .find_map(|line| line.strip_prefix(series)?.strip_prefix(' ').map(str::to_owned))
    }

    /// One cluster's health fixture: name, endpoint addresses, and the
    /// indices of the endpoints to mark unhealthy.
    #[cfg(all(test, feature = "fallback-cluster"))]
    pub(crate) type HealthFixture<'a> = (&'a str, &'a [&'a str], &'a [usize]);

    /// Build a [`HealthRegistry`] covering several clusters at once.
    ///
    /// [`HealthRegistry`]: praxis_core::health::HealthRegistry
    #[cfg(all(test, feature = "fallback-cluster"))]
    pub(crate) fn multi_health_registry(clusters: &[HealthFixture<'_>]) -> praxis_core::health::HealthRegistry {
        use std::sync::Arc;

        use praxis_core::health::{ClusterHealthEntry, EndpointHealth};

        let map = clusters
            .iter()
            .map(|(name, endpoints, unhealthy)| {
                let entry = Arc::new(ClusterHealthEntry::new(
                    endpoints.iter().map(|_| EndpointHealth::new()).collect(),
                    endpoints.iter().map(|addr| Arc::from(*addr)).collect(),
                    None,
                    None,
                ));
                for index in *unhealthy {
                    entry
                        .endpoints()
                        .get(*index)
                        .expect("unhealthy index in range")
                        .mark_unhealthy();
                }
                (Arc::from(*name), entry)
            })
            .collect();
        Arc::new(map)
    }

    /// Build a [`Cluster`] whose `fallback_cluster` is `fallback`.
    ///
    /// [`Cluster`]: praxis_core::config::Cluster
    #[cfg(all(test, feature = "fallback-cluster"))]
    pub(crate) fn cluster_with_fallback(
        name: &str,
        endpoints: &[&str],
        fallback: &str,
    ) -> praxis_core::config::Cluster {
        praxis_core::config::Cluster {
            fallback_cluster: Some(std::sync::Arc::from(fallback)),
            ..praxis_core::config::Cluster::with_defaults(name, endpoints.iter().map(|s| (*s).into()).collect())
        }
    }
}

pub use filtered_subrequest::TransportFailure as CalloutTransportFailure;
#[cfg(feature = "chain-binding")]
pub use outbound_http::{OutboundHttpClient, OutboundHttpOutcome, OutboundHttpRequirements};
