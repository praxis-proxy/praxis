// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! HTTP-specific strategy wrapper that extracts the hash key from request context.

use std::sync::Arc;

use praxis_core::{config::LoadBalancerStrategy, health::ClusterHealthState};

use crate::{
    filter::HttpFilterContext,
    load_balancing::{endpoint::WeightedEndpoint, slow_start::EffectiveWeights, strategy as shared},
};

// -----------------------------------------------------------------------------
// Strategy
// -----------------------------------------------------------------------------

/// HTTP load-balancing strategy that delegates to shared strategies.
///
/// Extracts the consistent-hash key from the HTTP request (header or
/// URI path) before delegating to the protocol-agnostic implementation.
pub(super) struct Strategy {
    /// The protocol-agnostic strategy implementation.
    inner: shared::Strategy,
}

impl Strategy {
    /// Pick the next endpoint address, skipping unhealthy endpoints.
    ///
    /// Endpoints in `exclude` are skipped; if all are excluded, selection
    /// falls back to the full set.
    pub(super) fn select(
        &self,
        ctx: &HttpFilterContext<'_>,
        health: Option<&ClusterHealthState>,
        exclude: &[Arc<str>],
    ) -> Option<Arc<str>> {
        let hash_key = self.extract_hash_key(ctx);
        self.select_with_key(hash_key, health, exclude, None)
    }

    /// Pick the next endpoint, applying `weights` when slow start is scaling.
    pub(super) fn select_weighted(
        &self,
        ctx: &HttpFilterContext<'_>,
        health: Option<&ClusterHealthState>,
        exclude: &[Arc<str>],
        weights: Option<&EffectiveWeights>,
    ) -> Option<Arc<str>> {
        let hash_key = self.extract_hash_key(ctx);
        self.select_with_key(hash_key, health, exclude, weights)
    }

    /// Pick the next endpoint using a pre-captured hash key (for retries).
    pub(super) fn select_with_key(
        &self,
        hash_key: Option<&str>,
        health: Option<&ClusterHealthState>,
        exclude: &[Arc<str>],
        weights: Option<&EffectiveWeights>,
    ) -> Option<Arc<str>> {
        self.inner.select_weighted(hash_key, health, exclude, weights)
    }

    /// Called after a response arrives so that strategies that track in-flight
    /// request counts (e.g. `LeastConnections`) can decrement their counter.
    pub(super) fn release(&self, addr: &str) {
        self.inner.release(addr);
    }

    /// Borrow the shared strategy for direct endpoint accounting and tests.
    #[cfg(any(test, feature = "connect-failure-reselection"))]
    pub(super) fn inner(&self) -> &shared::Strategy {
        &self.inner
    }

    /// Extract the hash key from the HTTP context for hash-based strategies.
    ///
    /// Hash-based strategies (consistent-hash, Maglev, ring-hash) hash a
    /// configured header (falling back to the URI path); other strategies
    /// ignore the key.
    fn extract_hash_key<'a>(&self, ctx: &'a HttpFilterContext<'_>) -> Option<&'a str> {
        let header = match &self.inner {
            shared::Strategy::ConsistentHash(ch) => ch.header(),
            shared::Strategy::Maglev(m) => m.header(),
            shared::Strategy::RingHash(rh) => rh.header(),
            _ => return None,
        };
        let key: &str = header
            .and_then(|h| ctx.request.headers.get(h))
            .and_then(|v| v.to_str().ok())
            .unwrap_or_else(|| ctx.request.uri.path());
        Some(key)
    }

    /// Capture the hash key as an owned string for retry re-selection.
    pub(super) fn capture_hash_key(&self, ctx: &HttpFilterContext<'_>) -> Option<Arc<str>> {
        self.extract_hash_key(ctx).map(Arc::from)
    }
}

/// Create the appropriate strategy variant from the config.
pub(super) fn build_strategy(lb_strategy: &LoadBalancerStrategy, endpoints: Vec<WeightedEndpoint>) -> Strategy {
    Strategy {
        inner: shared::build_strategy(lb_strategy, endpoints),
    }
}
