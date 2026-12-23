// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! A distribution-owned routing policy using the experimental retry callback.

use std::sync::Arc;

use praxis_core::{
    config::RetryPolicy,
    connectivity::{ConnectionOptions, Upstream},
};
use praxis_filter::{
    ConnectFailureContext, ConnectFailureHandler, ConnectFailureHandlerHandle, ConnectFailureTarget, FilterAction,
    FilterError, FilterFactory, FilterRegistry, HttpFilter, HttpFilterContext, Response,
};
use serde::Deserialize;

/// A primary destination and a compatible backup speaking the same application API.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Router {
    /// Primary direct upstream address.
    primary: String,
    /// Compatible backup direct upstream address.
    backup: String,
}

/// Build the registry shared by the executable and its functional tests.
pub(super) fn registry() -> Result<FilterRegistry, FilterError> {
    let mut registry = FilterRegistry::with_builtins();
    registry.register(
        "example_connect_failover",
        FilterFactory::Http(Arc::new(|config| {
            Ok(Box::new(serde_yaml::from_value::<Router>(config.clone())?))
        })),
    )?;
    Ok(registry)
}

#[async_trait::async_trait]
impl HttpFilter for Router {
    fn name(&self) -> &'static str {
        "example_connect_failover"
    }

    fn selects_cluster(&self) -> bool {
        true
    }

    async fn on_request(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        ctx.cluster = Some(Arc::from("primary"));
        ctx.upstream = Some(upstream(&self.primary));
        ctx.retry_policy = Some(Arc::new(RetryPolicy {
            max_retries: Some(1),
            allow_non_idempotent: Some(true),
            ..RetryPolicy::legacy_default()
        }));
        ctx.extensions.insert(ConnectFailureHandlerHandle::new(self.clone()));
        Ok(FilterAction::Continue)
    }

    async fn on_response(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        let provider = ctx.selected_application_provider().map(str::to_owned);
        if let (Some(cluster), Some(Response { headers, .. })) = (&ctx.cluster, &mut ctx.response_header) {
            headers.insert("x-example-cluster", cluster.parse()?);
            if let Some(provider) = provider {
                headers.insert("x-example-provider", provider.parse()?);
            }
        }
        Ok(FilterAction::Continue)
    }
}

impl ConnectFailureHandler for Router {
    fn reselect(&self, _failure: &ConnectFailureContext<'_>) -> Result<Option<ConnectFailureTarget>, FilterError> {
        let mut target = ConnectFailureTarget::new("backup", upstream(&self.backup));
        target.headers_to_remove.push("authorization".parse()?);
        target.headers_to_set.insert("x-example-destination", "backup".parse()?);
        Ok(Some(target))
    }
}

/// Build a plaintext transport; production routing must supply destination-specific trust.
fn upstream(address: &str) -> Upstream {
    Upstream {
        address: Arc::from(address),
        authority: None,
        base_path: None,
        connection: Arc::new(ConnectionOptions::default()),
        tls: None,
    }
}
