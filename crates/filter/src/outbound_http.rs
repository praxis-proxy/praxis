// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! HTTP client scoped to an individual filter invocation.

use std::{sync::Arc, time::Instant};

use praxis_core::{connectivity::PreparedTarget, subrequest::SubRequestClient};

use crate::{
    CalloutOutcome, FilterError, FilterPipeline, FilteredSubrequestExecutor, HttpFilterContext, RequestExtensions,
    StagedResponseMode, StagedUpstream, StagedUpstreamFallback, SubRequest, SubrequestRuntime,
};

/// Transport requirements declared by a filter that adopts Core binding.
#[derive(Clone, Copy, Debug, Default)]
pub struct OutboundHttpRequirements {
    /// The caller always supplies a staged destination.
    pub caller_stages_destination: bool,
    /// Validate the chain for streaming delivery. Such calls stream by default and
    /// can request buffered delivery for individual exchanges.
    pub requires_streaming: bool,
}

impl OutboundHttpRequirements {
    /// Validate caller input and stage the selected transport mode before dispatch.
    fn prepare(
        self,
        extensions: &mut RequestExtensions,
        mode: Option<crate::SubRequestResponseMode>,
    ) -> Result<(), FilterError> {
        use crate::SubRequestResponseMode::Streaming;

        if self.caller_stages_destination
            && extensions.get::<StagedUpstream>().is_none()
            && extensions.get::<crate::StagedCluster>().is_none()
        {
            return Err("outbound HTTP callout requires a staged destination".into());
        }
        // A caller may also stage the mode in its extensions; an explicit mode
        // replaces it below, so check whichever one the executor will apply.
        let effective = mode.or_else(|| extensions.get::<StagedResponseMode>().map(|staged| staged.0));
        if effective == Some(Streaming) && !self.requires_streaming {
            return Err("outbound HTTP caller must declare streaming support".into());
        }
        if let Some(selected) = mode.or_else(|| self.requires_streaming.then_some(Streaming)) {
            extensions.insert(StagedResponseMode(selected));
        }
        Ok(())
    }
}

/// A configured chain and its caller's requirements.
#[derive(Clone)]
pub(crate) struct BoundOutboundHttp {
    /// Resolved pipeline configured once for this filter instance.
    pub(crate) pipeline: Arc<FilterPipeline>,
    /// Constraints that apply to every dispatch through this client.
    pub(crate) requirements: OutboundHttpRequirements,
}

/// Context projected into each outbound operation.
enum CalloutOrigin {
    /// Ordinary HTTP filter invocation.
    Request,
    /// Managed session with its accepted identity.
    #[cfg(feature = "managed-websocket")]
    Session(Option<crate::AuthenticatedIdentity>),
}

/// Owned handle for dispatching through the active filter's outbound chain.
pub struct OutboundHttpClient {
    /// The active filter's binding.
    binding: BoundOutboundHttp,
    /// Shared low-level transport.
    client: SubRequestClient,
    /// Request attributes inherited by the outbound chain.
    runtime: SubrequestRuntime,
    /// Nesting depth of the originating exchange.
    depth: u8,
    /// Accepted WebSocket metadata, when this client belongs to a session.
    origin: CalloutOrigin,
}

/// A classified callout result and the transport failure behind any synthetic response.
pub struct OutboundHttpOutcome {
    /// Response or size-limit outcome seen by the caller.
    pub outcome: CalloutOutcome,
    /// Transport failure behind a synthesized gateway response, when present.
    pub transport_failure: Option<crate::CalloutTransportFailure>,
    /// Transport dials started for this callout (zero if rejected before dial).
    pub dial_attempts: u32,
}

impl OutboundHttpClient {
    /// Capture the client and binding for the active invocation.
    pub(crate) fn from_context(ctx: &HttpFilterContext<'_>) -> Option<Self> {
        ctx.current_filter_id?;
        Some(Self {
            binding: ctx.extensions.outbound.binding.clone()?,
            client: ctx.subrequest_client()?.clone(),
            depth: ctx.extensions.outbound.depth,
            origin: CalloutOrigin::Request,
            runtime: SubrequestRuntime::from_context(ctx),
        })
    }

    /// Build a session client for the accepted top-level claimant.
    #[cfg(feature = "managed-websocket")]
    #[doc(hidden)]
    pub fn for_managed_websocket(
        pipeline: &FilterPipeline,
        index: usize,
        runtime: SubrequestRuntime,
        identity: Option<crate::AuthenticatedIdentity>,
    ) -> Option<Self> {
        Some(Self {
            binding: pipeline.filters.get(index)?.outbound_http.clone()?,
            client: pipeline.subrequest_client()?.clone(),
            runtime,
            depth: 0,
            origin: CalloutOrigin::Session(identity),
        })
    }

    /// Send through the bound chain with a validated URL target.
    ///
    /// # Errors
    ///
    /// Returns a filter or transport setup error. Managed WebSocket clients
    /// require the outbound chain to select the destination.
    #[expect(
        clippy::too_many_arguments,
        reason = "the validated target is additional to the standard call arguments"
    )]
    pub async fn send_prepared(
        &self,
        target: PreparedTarget,
        request: SubRequest,
        mut extensions: RequestExtensions,
        mode: Option<crate::SubRequestResponseMode>,
        max_response_bytes: usize,
        deadline: Instant,
    ) -> Result<OutboundHttpOutcome, FilterError> {
        #[cfg(feature = "managed-websocket")]
        if matches!(self.origin, CalloutOrigin::Session(_)) {
            return Err("managed WebSocket HTTP callouts require a chain-selected destination".into());
        }
        extensions.insert(StagedUpstream::from_prepared_target(&target)?);
        extensions.insert(StagedUpstreamFallback::from_prepared_target(&target));
        let prepared = target.bind(request);
        Box::pin(self.send(prepared.request(), extensions, mode, max_response_bytes, deadline)).await
    }

    /// Send through the bound chain. Stage a destination in the extensions or
    /// leave it for the chain to select. Pass a mode to override the response
    /// shape for this exchange. Streaming requires a streaming-compatible binding.
    ///
    /// # Errors
    ///
    /// Returns a filter or transport setup error.
    #[expect(
        clippy::too_many_arguments,
        reason = "the caller supplies response mode, limit and deadline per exchange"
    )]
    pub async fn send(
        &self,
        request: &SubRequest,
        mut extensions: RequestExtensions,
        mode: Option<crate::SubRequestResponseMode>,
        max_response_bytes: usize,
        deadline: Instant,
    ) -> Result<OutboundHttpOutcome, FilterError> {
        let timeout = deadline.saturating_duration_since(Instant::now());
        let runtime = self.prepare_runtime(&mut extensions);
        self.binding.requirements.prepare(&mut extensions, mode)?;
        let executor = FilteredSubrequestExecutor::for_callout(
            self.client.clone(),
            runtime,
            self.depth,
            max_response_bytes,
            timeout,
        );
        let input = crate::filtered_subrequest::FilteredSubrequestInput::callout(
            &self.binding.pipeline,
            request,
            deadline,
            extensions,
        );
        let (outcome, transport_failure, dial_attempts) =
            executor.classify_callout(executor.execute_boxed(input).await)?;
        Ok(OutboundHttpOutcome {
            outcome,
            transport_failure,
            dial_attempts,
        })
    }

    /// Build fresh metadata for managed operations.
    fn prepare_runtime(&self, extensions: &mut RequestExtensions) -> SubrequestRuntime {
        #[cfg(not(feature = "managed-websocket"))]
        let _ = extensions;
        match &self.origin {
            CalloutOrigin::Request => self.runtime.clone(),
            #[cfg(feature = "managed-websocket")]
            CalloutOrigin::Session(identity) => {
                let mut runtime = self.runtime.clone();
                runtime.request_start = Instant::now();
                *extensions = RequestExtensions::default();
                if let Some(identity) = identity {
                    extensions.insert(identity.clone());
                }
                runtime
            },
        }
    }
}

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "test setup and contract assertions")]
#[allow(clippy::unwrap_used, clippy::expect_used, reason = "tests")]
mod tests {
    use async_trait::async_trait;

    use super::OutboundHttpRequirements;
    use crate::{
        BodyAccess, BodyMode, BodyRequirement, FilterAction, FilterError, FilterPipeline, FilterRegistry, HttpFilter,
        HttpFilterContext,
    };

    /// Test caller that declares how it uses the common client.
    struct TestCaller(OutboundHttpRequirements);

    #[async_trait]
    impl HttpFilter for TestCaller {
        fn name(&self) -> &'static str {
            "test_core_callout"
        }

        fn outbound_http_requirements(&self) -> Option<OutboundHttpRequirements> {
            Some(self.0)
        }

        async fn on_request(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
            let Some(client) = ctx.outbound_http() else {
                return Ok(FilterAction::Continue);
            };
            let request = crate::SubRequest {
                method: http::Method::GET,
                uri: http::Uri::from_static("/"),
                headers: http::HeaderMap::new(),
                body: bytes::Bytes::new(),
            };
            let response = Box::pin(client.send(
                &request,
                crate::RequestExtensions::default(),
                None,
                1024,
                std::time::Instant::now() + std::time::Duration::from_secs(5),
            ))
            .await
            .inspect_err(|error| {
                ctx.extensions
                    .get_or_insert_with(ObservedErrors::default)
                    .0
                    .push(error.to_string());
            })?;
            if let crate::CalloutOutcome::Response(crate::CalloutResponse::Buffered(response)) = response.outcome {
                ctx.extensions
                    .get_or_insert_with(ObservedStatuses::default)
                    .0
                    .push(response.status);
            }
            Ok(FilterAction::Continue)
        }
    }

    /// Records local replies from successive instances.
    #[derive(Default)]
    struct ObservedStatuses(Vec<u16>);

    /// Records callout errors seen by the caller.
    #[derive(Default)]
    struct ObservedErrors(Vec<String>);

    /// Chain filter recording the status its completion hook observes.
    struct CompletionProbe(std::sync::Arc<std::sync::Mutex<Vec<u16>>>);

    #[async_trait]
    impl HttpFilter for CompletionProbe {
        fn name(&self) -> &'static str {
            "test_completion_probe"
        }

        async fn on_request(&self, _ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
            Ok(FilterAction::Continue)
        }

        fn observes_request_completion(&self) -> bool {
            true
        }

        fn on_request_complete(&self, _ctx: &mut HttpFilterContext<'_>, status: u16) {
            self.0.lock().unwrap().push(status);
        }
    }

    /// Chain routing every callout to `addr`, after `extra` entries.
    fn routed_chain(addr: std::net::SocketAddr, extra: &str) -> String {
        format!(
            "{{name: routed, filters: [{extra}{{filter: router, routes: [{{path_prefix: /, cluster: backend}}]}}, {{filter: load_balancer, clusters: [{{name: backend, endpoints: ['{addr}']}}]}}]}}"
        )
    }

    /// Serve one fixed HTTP/1.1 response per connection.
    async fn spawn_backend() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = vec![0_u8; 8192];
                let _bytes_read = socket.read(&mut buf).await;
                let _written = socket
                    .write_all(b"HTTP/1.1 207 Multi-Status\r\ncontent-length: 2\r\n\r\nok")
                    .await;
            }
        });
        (addr, handle)
    }

    /// Run one request through `pipeline` with a live subrequest client.
    async fn run_callout(pipeline: &FilterPipeline) -> crate::RequestExtensions {
        let client = praxis_core::subrequest::SubRequestClient::new(crate::test_support::connector(1, None));
        let request = crate::test_utils::make_request(http::Method::GET, "/");
        let mut ctx = crate::test_utils::make_filter_context(&request);
        ctx.subrequest_client = Some(&client);
        let _outcome = pipeline.execute_http_request(&mut ctx).await;
        std::mem::take(&mut ctx.extensions)
    }

    /// Test filter that requires response buffering.
    struct BufferedResponse;

    #[async_trait]
    impl HttpFilter for BufferedResponse {
        fn name(&self) -> &'static str {
            "test_buffered_response"
        }

        fn referenced_files(&self) -> Vec<std::path::PathBuf> {
            vec![std::path::PathBuf::from("child-policy.yaml")]
        }

        async fn on_request(&self, _ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
            Ok(FilterAction::Continue)
        }

        fn response_body_access(&self) -> BodyAccess {
            BodyAccess::ReadWrite(BodyRequirement::Optional)
        }

        fn response_body_mode(&self) -> BodyMode {
            BodyMode::StreamBuffer { max_bytes: Some(1024) }
        }
    }

    #[test]
    fn outbound_only_documents_are_watched() {
        let registry = registry(OutboundHttpRequirements {
            caller_stages_destination: true,
            ..Default::default()
        });
        let pipeline = build(
            "- filter: test_core_callout\n  outbound_chain: {name: nested, filters: [{filter: test_buffered_response}]}",
            &registry,
        ).unwrap();
        assert_eq!(
            pipeline.referenced_files(),
            [std::path::PathBuf::from("child-policy.yaml")]
        );
    }

    /// Register a caller and a filter with a known buffering requirement.
    fn registry(requirements: OutboundHttpRequirements) -> FilterRegistry {
        let mut registry = FilterRegistry::with_builtins();
        registry
            .register(
                "test_core_callout",
                crate::FilterFactory::Http(std::sync::Arc::new(move |_| Ok(Box::new(TestCaller(requirements))))),
            )
            .unwrap();
        registry
            .register(
                "test_buffered_response",
                crate::FilterFactory::Http(std::sync::Arc::new(|_| Ok(Box::new(BufferedResponse)))),
            )
            .unwrap();
        registry
    }

    /// Build the standalone pipeline using the same common binding as serving.
    fn build(yaml: &str, registry: &FilterRegistry) -> Result<FilterPipeline, FilterError> {
        let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str(yaml).unwrap();
        FilterPipeline::build(&mut entries, registry)
    }

    /// Build like [`build`], allowing loopback test backends as chain endpoints.
    fn build_loopback(yaml: &str, registry: &FilterRegistry) -> FilterPipeline {
        let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str(yaml).unwrap();
        let insecure = praxis_core::config::InsecureOptions {
            allow_private_endpoints: true,
            ..Default::default()
        };
        FilterPipeline::build_with_chains(
            &mut entries,
            registry,
            &std::collections::HashMap::new(),
            &insecure,
            &[],
        )
        .unwrap()
    }

    #[test]
    fn common_binding_rejects_unresolved_and_unsupported_configuration() {
        let registry = registry(OutboundHttpRequirements::default());
        for (source, expected) in [
            (
                "- filter: test_core_callout\n  outbound_chain: missing",
                "unknown chain",
            ),
            (
                "- filter: request_id\n  outbound_chain: missing",
                "does not support outbound_chain",
            ),
            (
                "- filter: test_core_callout\n  outbound_chain: {name: nested, filters: [{filter: ip_acl, allow: [127.0.0.1/32]}]}",
                "select a destination",
            ),
            (
                "- filter: test_core_callout\n  outbound_chain: {name: nested, filters: []}",
                "select a destination",
            ),
        ] {
            let error = build(source, &registry).err().expect("invalid binding must fail");
            assert!(error.to_string().contains(expected), "{error}");
        }
    }

    #[tokio::test]
    async fn common_client_runs_only_the_active_instances_chain() {
        let registry = registry(OutboundHttpRequirements::default());
        let pipeline = build(
            "- filter: test_core_callout\n  outbound_chain: {name: first, filters: [{filter: static_response, status: 201}]}\n- filter: test_core_callout\n- filter: test_core_callout\n  outbound_chain: {name: second, filters: [{filter: static_response, status: 202}]}",
            &registry,
        ).unwrap();
        let client = praxis_core::subrequest::SubRequestClient::new(crate::test_support::connector(1, None));
        let request = crate::test_utils::make_request(http::Method::GET, "/");
        let mut ctx = crate::test_utils::make_filter_context(&request);
        ctx.subrequest_client = Some(&client);
        assert!(matches!(
            pipeline.execute_http_request(&mut ctx).await.unwrap(),
            FilterAction::Continue
        ));
        assert_eq!(ctx.extensions.get::<ObservedStatuses>().unwrap().0, [201, 202]);
        assert!(ctx.outbound_http().is_none(), "the binding is scoped to the invocation");
    }

    #[test]
    fn staged_streaming_requires_a_streaming_declaration() {
        use crate::{
            RequestExtensions, StagedResponseMode,
            SubRequestResponseMode::{Buffered, Streaming},
        };

        let staged = || {
            let mut extensions = RequestExtensions::default();
            extensions.insert(StagedResponseMode(Streaming));
            extensions
        };
        let undeclared = OutboundHttpRequirements::default();
        let error = undeclared
            .prepare(&mut staged(), None)
            .expect_err("a staged streaming mode must not bypass the declaration");
        assert!(error.to_string().contains("declare streaming support"), "{error}");

        let mut extensions = staged();
        undeclared
            .prepare(&mut extensions, Some(Buffered))
            .expect("an explicit buffered mode replaces the staged one");
        assert_eq!(
            extensions.get::<StagedResponseMode>(),
            Some(&StagedResponseMode(Buffered)),
            "the explicit mode is what the executor applies"
        );

        let declared = OutboundHttpRequirements {
            requires_streaming: true,
            ..OutboundHttpRequirements::default()
        };
        declared
            .prepare(&mut staged(), None)
            .expect("a streaming caller may stage streaming");
    }

    #[test]
    fn common_binding_rejects_cycles_and_excess_nesting() {
        let registry = registry(OutboundHttpRequirements::default());
        let looping: Vec<crate::FilterEntry> =
            serde_yaml::from_str("- filter: test_core_callout\n  outbound_chain: loop").unwrap();
        let chains = std::collections::HashMap::from([("loop", looping.as_slice())]);
        let mut top: Vec<crate::FilterEntry> =
            serde_yaml::from_str("- filter: test_core_callout\n  outbound_chain: loop").unwrap();
        let error = FilterPipeline::build_with_chains(
            &mut top,
            &registry,
            &chains,
            &praxis_core::config::InsecureOptions::default(),
            &[],
        )
        .err()
        .expect("a self-referencing chain must fail");
        assert!(error.to_string().contains("cycle detected"), "{error}");

        let mut nested = "{name: leaf, filters: [{filter: static_response, status: 200}]}".to_owned();
        for level in 0..=crate::binding::MAX_OUTBOUND_CHAIN_DEPTH {
            nested =
                format!("{{name: level{level}, filters: [{{filter: test_core_callout, outbound_chain: {nested}}}]}}");
        }
        let error = build(
            &format!("- filter: test_core_callout\n  outbound_chain: {nested}"),
            &registry,
        )
        .err()
        .expect("nesting past the maximum depth must fail");
        assert!(error.to_string().contains("nesting depth"), "{error}");
    }

    #[tokio::test]
    async fn common_client_forwards_to_the_upstream_the_chain_selects() {
        let (addr, backend) = spawn_backend().await;
        let registry = registry(OutboundHttpRequirements::default());
        let pipeline = build_loopback(
            &format!(
                "- filter: test_core_callout\n  outbound_chain: {}",
                routed_chain(addr, "")
            ),
            &registry,
        );
        let extensions = run_callout(&pipeline).await;
        assert_eq!(
            extensions.get::<ObservedStatuses>().map(|seen| seen.0.as_slice()),
            Some(&[207][..])
        );
        backend.abort();
    }

    #[tokio::test]
    async fn common_client_fails_a_callout_that_selects_no_destination() {
        let registry = registry(OutboundHttpRequirements::default());
        let pipeline = build(
            "- filter: test_core_callout\n  outbound_chain: {name: skipped, filters: [{filter: static_response, status: 200, conditions: [{when: {path_prefix: /never}}]}]}",
            &registry,
        )
        .unwrap();
        let extensions = run_callout(&pipeline).await;
        assert!(extensions.get::<ObservedStatuses>().is_none(), "nothing may answer");
        let errors = &extensions.get::<ObservedErrors>().expect("the callout must fail").0;
        assert!(
            matches!(errors.as_slice(), [error] if error.contains("did not resolve an upstream")),
            "{errors:?}"
        );
    }

    #[tokio::test]
    async fn common_client_completes_a_callout_that_fails_before_headers() {
        let (_socket, addr) = crate::test_support::refusing_addr();
        let statuses = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut registry = registry(OutboundHttpRequirements::default());
        let observed = std::sync::Arc::clone(&statuses);
        registry
            .register(
                "test_completion_probe",
                crate::FilterFactory::Http(std::sync::Arc::new(move |_| {
                    Ok(Box::new(CompletionProbe(std::sync::Arc::clone(&observed))))
                })),
            )
            .unwrap();
        let pipeline = build_loopback(
            &format!(
                "- filter: test_core_callout\n  outbound_chain: {}",
                routed_chain(addr, "{filter: test_completion_probe}, ")
            ),
            &registry,
        );
        let _extensions = run_callout(&pipeline).await;
        assert_eq!(
            *statuses.lock().unwrap(),
            [502],
            "completion runs once with the gateway status"
        );
    }

    #[cfg(feature = "iterative-request-router")]
    #[test]
    fn common_binding_resolves_named_and_inline_chains_in_irr_steps() {
        let registry = registry(OutboundHttpRequirements::default());
        let entries: Vec<crate::FilterEntry> =
            serde_yaml::from_str("- filter: static_response\n  status: 201").unwrap();
        let chains = std::collections::HashMap::from([("named-outbound", entries.as_slice())]);
        for outbound in [
            "named-outbound",
            "{name: inline, filters: [{filter: static_response, status: 202}]}",
        ] {
            let mut top: Vec<crate::FilterEntry> = serde_yaml::from_str(&format!(
                "- filter: iterative_request_router\n  initial_step: step\n  steps:\n    - name: step\n      filters:\n        - filter: test_core_callout\n          outbound_chain: {outbound}\n      on_result:\n        - default: true\n          done: true"
            )).unwrap();
            FilterPipeline::build_with_chains(
                &mut top,
                &registry,
                &chains,
                &praxis_core::config::InsecureOptions::default(),
                &[],
            )
            .unwrap();
        }
    }

    #[test]
    fn dispatch_rejects_streaming_without_a_validated_binding() {
        let error = OutboundHttpRequirements::default()
            .prepare(
                &mut crate::RequestExtensions::default(),
                Some(crate::SubRequestResponseMode::Streaming),
            )
            .expect_err("requesting incremental delivery needs a streaming-compatible binding");
        assert!(error.to_string().contains("declare streaming support"));
    }

    #[test]
    fn common_binding_requires_a_streaming_compatible_pipeline() {
        let registry = registry(OutboundHttpRequirements {
            caller_stages_destination: true,
            requires_streaming: true,
        });
        let error = build(
            "- filter: test_core_callout\n  outbound_chain: {name: nested, filters: [{filter: test_buffered_response}]}",
            &registry,
        )
        .err()
        .expect("a streaming caller cannot bind a response buffer");
        assert!(error.to_string().contains("requires response buffering"), "{error}");
    }
}
