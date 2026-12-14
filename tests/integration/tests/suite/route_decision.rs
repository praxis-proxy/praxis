// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! A route decision, and what later filters add for it, stay with the chosen
//! cluster through every attempt Praxis makes.

use std::sync::Arc;

use bytes::Bytes;
use praxis_core::config::{Config, HedgePolicy};
use praxis_filter::{
    BodyAccess, BodyMode, BodyRequirement, CredentialReference, CredentialRequirement, CredentialStrategy,
    FilterAction, FilterError, FilterFactory, FilterRegistry, HttpFilter, HttpFilterContext, RouteDecision,
    RouteDecisionPublisher, SelectedUpstreamBodyOutcome,
};
use praxis_test_utils::{
    free_port, http_get, http_post, start_echo_backend, start_full_proxy_with_registry,
    start_tagged_header_echo_backend,
};

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn a_retry_stays_in_the_decided_cluster() {
    let dead_port = free_port();
    let chosen = start_tagged_header_echo_backend("chosen");
    let other = start_tagged_header_echo_backend("other");
    let retry = "retry_policy: {max_retries: 2, retriable_conditions: [connect_failure]}";
    let proxy_port = free_port();
    let yaml = proxy_yaml(proxy_port, "", [dead_port, chosen.port()], other.port(), retry);
    let proxy = start_full_proxy_with_registry(&Config::from_yaml(&yaml).unwrap(), &registry());

    for _ in 0..4 {
        let (status, body) = http_get(proxy.addr(), "/", None);
        assert_eq!(status, 200, "a retry must reach the live endpoint");
        assert_chosen(&body);
    }
}

#[cfg(feature = "hedged-requests")]
#[test]
fn a_hedged_copy_stays_in_the_decided_cluster() {
    let slow_port = praxis_test_utils::start_slow_backend("slow", std::time::Duration::from_millis(800));
    let chosen = start_tagged_header_echo_backend("chosen");
    let other = start_tagged_header_echo_backend("other");
    let proxy_port = free_port();
    let yaml = proxy_yaml(proxy_port, "hedge: true", [slow_port, chosen.port()], other.port(), "");
    let proxy = start_full_proxy_with_registry(&Config::from_yaml(&yaml).unwrap(), &registry());

    for _ in 0..4 {
        let (status, body) = http_get(proxy.addr(), "/", None);
        assert_eq!(status, 200, "the faster endpoint must answer");
        assert_chosen(&body);
    }
}

#[test]
fn the_selected_upstream_body_phase_reads_the_decision() {
    let backends = [start_echo_backend(), start_echo_backend()];
    let proxy_port = free_port();
    let ports = [backends[0].port(), backends[1].port()];
    let yaml = proxy_yaml(proxy_port, "", ports, free_port(), "");
    let proxy = start_full_proxy_with_registry(&Config::from_yaml(&yaml).unwrap(), &registry());

    let (status, body) = http_post(proxy.addr(), "/", "payload");

    assert_eq!(status, 200, "the request must reach the backend");
    assert_eq!(
        body, "payload|chosen",
        "the body phase must read the decision the request phase published"
    );
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// A proxy with a `chosen` cluster of two endpoints beside an `other` cluster
/// the router never picks.
fn proxy_yaml(proxy_port: u16, publisher: &str, chosen: [u16; 2], other: u16, policy: &str) -> String {
    let [first, second] = chosen;
    format!(
        r#"
listeners:
  - name: default
    address: "127.0.0.1:{proxy_port}"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: test_publisher
        {publisher}
      - filter: test_binder
      - filter: load_balancer
        clusters:
          - name: chosen
            load_balancer_strategy: round_robin
            endpoints: ["127.0.0.1:{first}", "127.0.0.1:{second}"]
            {policy}
          - name: other
            endpoints: ["127.0.0.1:{other}"]
insecure_options:
  allow_private_endpoints: true
"#
    )
}

/// Assert the backend that answered is in `chosen` and got its credential.
fn assert_chosen(body: &str) {
    assert!(body.starts_with("chosen\n"), "the decided cluster must answer: {body}");
    assert!(
        body.to_lowercase().contains("x-upstream-key: chosen-key"),
        "every attempt must carry the decided cluster's key: {body}"
    );
}

/// The built-ins plus the two filters below.
fn registry() -> FilterRegistry {
    let mut registry = FilterRegistry::with_builtins();
    registry
        .register(
            "test_publisher",
            FilterFactory::Http(Arc::new(|config| {
                let hedge = config.get("hedge").is_some();
                Ok(Box::new(Publisher {
                    hedge: hedge.then(hedge_policy).transpose()?,
                    publisher: RouteDecisionPublisher::new(),
                }))
            })),
        )
        .unwrap();
    registry
        .register("test_binder", FilterFactory::Http(Arc::new(|_| Ok(Box::new(Binder)))))
        .unwrap();
    registry
}

/// Start a copy of every request right away.
fn hedge_policy() -> Result<Arc<HedgePolicy>, FilterError> {
    Ok(Arc::new(serde_yaml::from_str(
        "{initial_requests: 2, max_attempts: 2, budget_percent: 100}",
    )?))
}

/// Decides every request for `chosen`.
struct Publisher {
    /// Hedging to apply, as the built-in router would from its route.
    hedge: Option<Arc<HedgePolicy>>,

    /// The handle under test.
    publisher: RouteDecisionPublisher,
}

#[async_trait::async_trait]
impl HttpFilter for Publisher {
    fn name(&self) -> &'static str {
        "test_publisher"
    }

    fn route_decision_publisher(&self) -> Option<&RouteDecisionPublisher> {
        Some(&self.publisher)
    }

    fn selects_cluster(&self) -> bool {
        true
    }

    async fn on_request(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        let credential = CredentialRequirement::Required {
            reference: CredentialReference::kubernetes_secret("chosen-key", "grid", "token")?,
            strategy: CredentialStrategy::ApiKey,
        };
        let decision = RouteDecision::new("test_publisher", "chosen", "chosen-1", credential)?;
        self.publisher.publish(ctx, decision)?;
        ctx.hedge_policy.clone_from(&self.hedge);
        Ok(FilterAction::Continue)
    }
}

/// Sends the decided Secret's name as the key, and appends the decided cluster
/// to a request body.
struct Binder;

#[async_trait::async_trait]
impl HttpFilter for Binder {
    fn name(&self) -> &'static str {
        "test_binder"
    }

    fn binds_route_credential(&self) -> bool {
        true
    }

    fn request_body_mode(&self) -> BodyMode {
        BodyMode::StreamBuffer { max_bytes: Some(4096) }
    }

    fn selected_upstream_request_body_access(&self) -> BodyAccess {
        BodyAccess::ReadWrite(BodyRequirement::Optional)
    }

    async fn on_request(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        let Some(CredentialRequirement::Required {
            reference: CredentialReference::KubernetesSecret(secret),
            ..
        }) = ctx.route_decision().map(RouteDecision::credential)
        else {
            return Err("no credential was decided".into());
        };
        let key = secret.name().parse()?;
        ctx.request_headers_to_set
            .push((http::HeaderName::from_static("x-upstream-key"), key));
        Ok(FilterAction::Continue)
    }

    async fn on_selected_upstream_request_body(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        body: &mut Option<Bytes>,
    ) -> Result<SelectedUpstreamBodyOutcome, FilterError> {
        let (Some(bytes), Some(decision)) = (body.as_ref(), ctx.route_decision()) else {
            return Ok(SelectedUpstreamBodyOutcome::Continue);
        };
        let tagged = [bytes.as_ref(), b"|", decision.cluster().as_bytes()].concat();
        *body = Some(Bytes::from(tagged));
        Ok(SelectedUpstreamBodyOutcome::Continue)
    }
}
