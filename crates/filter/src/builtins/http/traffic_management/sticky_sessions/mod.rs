// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Sticky sessions filter: cookie-based, header-based, and learn-mode session persistence.
//!
//! Pins clients to specific upstream endpoints across requests using
//! a shared session-to-endpoint mapping. Supports graceful failover
//! when pinned endpoints become unhealthy.
//!
//! Each cluster must state where its bindings live via `storage`. The only
//! store today is `local`: an in-memory map private to this process.
//!
//! # YAML configuration
//!
//! ```yaml
//! filter: sticky_sessions
//! clusters:
//!   - name: app_backend
//!     type: cookie
//!     cookie_name: "_praxis_route"
//!     ttl_secs: 3600
//!     cookie_attributes:
//!       path: "/"
//!       http_only: true
//!       secure: true
//!       same_site: Lax
//!     failover: true
//!     max_entries: 100000
//!     eviction: lru
//!     storage: local
//! ```

pub(crate) mod config;
mod cookie;
mod store;

use std::{
    borrow::Cow,
    collections::HashMap,
    sync::{Arc, OnceLock},
    time::Duration,
};

use async_trait::async_trait;
use tracing::{debug, warn};

use self::config::{ClusterSessionConfig, CookieAttributes, PersistenceConfig, StickySessionsConfig, StorageConfig};
pub use self::store::{SessionStore, SessionStoreRegistry};
use crate::{
    FilterError, FilterMetadata,
    actions::FilterAction,
    extensions::FailoverOrigin,
    factory::parse_filter_config,
    filter::{HttpFilter, HttpFilterContext},
};

/// Metadata key for the session identifier extracted from the request.
const META_SESSION_KEY: &str = "sticky_sessions.session_key";
/// Metadata key naming the cluster whose config [`META_SESSION_KEY`] was
/// extracted under.
const META_SESSION_CLUSTER: &str = "sticky_sessions.session_cluster";
/// Maximum allowed session key length (bytes) to prevent memory exhaustion.
const MAX_SESSION_KEY_LEN: usize = 256;

// -----------------------------------------------------------------------------
// StickySessionsFilter
// -----------------------------------------------------------------------------

/// Sticky sessions HTTP filter.
///
/// On request: looks up session store for pinned endpoint, sets `ctx.pinned_endpoint_address`.
/// On response: injects session cookie or learns session ID from upstream.
pub struct StickySessionsFilter {
    /// Per-cluster session persistence configurations keyed by cluster name.
    configs: HashMap<Arc<str>, Arc<ClusterSessionConfig>>,
    /// Store Arcs frozen for this filter's pipeline generation.
    bound_stores: HashMap<Arc<str>, OnceLock<Arc<SessionStore>>>,
    /// Filter-owned session stores (used as fallback when pipeline stores are not set).
    stores: Arc<SessionStoreRegistry>,
}

impl StickySessionsFilter {
    /// Factory method called by the filter registry.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if the YAML configuration is malformed or
    /// fails validation.
    pub fn from_config(value: &serde_yaml::Value) -> Result<Box<dyn HttpFilter>, FilterError> {
        let config: StickySessionsConfig = parse_filter_config("sticky_sessions", value)?;
        for cluster_config in &config.clusters {
            cluster_config.validate().map_err(|e| FilterError::from(e.as_str()))?;
        }

        let configs: HashMap<Arc<str>, Arc<ClusterSessionConfig>> = config
            .clusters
            .into_iter()
            .map(|c| (Arc::<str>::from(c.name.as_str()), Arc::new(c)))
            .collect();

        let bound_stores = configs.keys().map(|name| (Arc::clone(name), OnceLock::new())).collect();
        let stores = Arc::new(SessionStoreRegistry::new());

        Ok(Box::new(Self {
            configs,
            bound_stores,
            stores,
        }))
    }

    /// Return the store frozen for this filter, or bind its local fallback.
    fn session_store(
        &self,
        ctx: &HttpFilterContext<'_>,
        cfg: &ClusterSessionConfig,
        cluster_name: &str,
    ) -> Arc<SessionStore> {
        let Some(slot) = self.bound_stores.get(cluster_name) else {
            return self.stores.get_or_create(
                cluster_name,
                cfg.max_entries.get(),
                Duration::from_secs(cfg.ttl_secs),
                cfg.eviction,
            );
        };
        Arc::clone(slot.get_or_init(|| {
            let registry = ctx.session_stores.unwrap_or(&self.stores);
            match cfg.storage {
                StorageConfig::Local => registry.get_or_create(
                    cluster_name,
                    cfg.max_entries.get(),
                    Duration::from_secs(cfg.ttl_secs),
                    cfg.eviction,
                ),
            }
        }))
    }

    /// Find a cookie's value across all `Cookie` request headers.
    ///
    /// HTTP/2 permits multiple `cookie` header fields (RFC 9113 §8.2.3), so
    /// examining only the first would make sessions flap for H2 clients.
    fn find_request_cookie(ctx: &HttpFilterContext<'_>, cookie_name: &str) -> Option<String> {
        ctx.request
            .headers
            .get_all(http::header::COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find_map(|h| cookie::extract_cookie_value(h, cookie_name).map(String::from))
    }

    /// Extract session key from the request based on persistence type.
    fn extract_session_key(cfg: &ClusterSessionConfig, ctx: &HttpFilterContext<'_>) -> Option<String> {
        let key = match &cfg.persistence {
            PersistenceConfig::Cookie { cookie_name, .. } | PersistenceConfig::Learn { cookie_name } => {
                Self::find_request_cookie(ctx, cookie_name)
            },
            PersistenceConfig::Header { header_name } => ctx
                .request
                .headers
                .get(header_name.as_str())?
                .to_str()
                .ok()
                .map(String::from),
        }?;

        if key.len() > MAX_SESSION_KEY_LEN {
            warn!(
                len = key.len(),
                max = MAX_SESSION_KEY_LEN,
                "session key too long, ignoring"
            );
            return None;
        }

        Some(key)
    }

    /// The request's session key, as extracted for `cluster`'s config.
    ///
    /// The recorded key is reused only when it was extracted for `cluster`;
    /// otherwise (failover to a `fallback_cluster`) it is re-read with `cfg`.
    /// With no recorded key it is read only after a failover, so a pinned hit
    /// still yields `None`.
    fn request_session_key<'c>(
        cfg: &ClusterSessionConfig,
        ctx: &'c HttpFilterContext<'_>,
        cluster: &str,
    ) -> Option<Cow<'c, str>> {
        let metadata = &ctx.filter_metadata;
        match (metadata.get(META_SESSION_KEY), metadata.get(META_SESSION_CLUSTER)) {
            (Some(key), Some(extracted_for)) if extracted_for == cluster => Some(Cow::Borrowed(key)),
            (Some(_), _) => Self::extract_session_key(cfg, ctx).map(Cow::Owned),
            (None, _)
                if ctx
                    .extensions
                    .get::<FailoverOrigin>()
                    .is_some_and(|origin| origin.routed.as_ref() != cluster) =>
            {
                Self::extract_session_key(cfg, ctx).map(Cow::Owned)
            },
            (None, _) => None,
        }
    }

    /// Check if an endpoint is healthy via the health registry.
    fn is_endpoint_healthy(ctx: &HttpFilterContext<'_>, cluster: &str, endpoint: &str) -> bool {
        ctx.health_registry
            .and_then(|r| r.get(cluster))
            .and_then(|state| {
                let idx = state.endpoint_index(endpoint)?;
                Some(state.endpoints().get(idx)?.is_healthy())
            })
            .unwrap_or(true)
    }

    /// The endpoint to bind `session_key` to after `served` answered.
    ///
    /// Normally `served`. A failover never looks up the fallback's pins, so its
    /// endpoint says nothing about the session's own: that pin stays while its
    /// endpoint is known to be healthy.
    fn endpoint_to_bind(
        ctx: &HttpFilterContext<'_>,
        store: &SessionStore,
        cluster: &str,
        session_key: &str,
        served: &Arc<str>,
    ) -> Arc<str> {
        let failed_over = ctx
            .extensions
            .get::<FailoverOrigin>()
            .is_some_and(|origin| origin.fallback.as_ref() == cluster);
        failed_over
            .then(|| store.get(session_key))
            .flatten()
            .filter(|pinned| {
                ctx.health_registry
                    .and_then(|registry| registry.get(cluster))
                    .and_then(|state| state.endpoints().get(state.endpoint_index(pinned)?))
                    .is_some_and(praxis_core::health::EndpointHealth::is_healthy)
            })
            .unwrap_or_else(|| Arc::clone(served))
    }

    /// Try to route to an existing pinned endpoint for the given session.
    ///
    /// Returns `true` if the request was routed (caller should short-circuit),
    /// `false` if no usable binding exists.
    fn apply_pinned_route(
        cfg: &ClusterSessionConfig,
        ctx: &mut HttpFilterContext<'_>,
        store: &SessionStore,
        cluster_name: &str,
        session_key: &str,
    ) -> bool {
        let Some(endpoint) = store.get(session_key) else {
            return false;
        };
        if Self::is_endpoint_healthy(ctx, cluster_name, &endpoint) {
            debug!(cluster = %cluster_name, session = %session_key, endpoint = %endpoint, "session affinity hit: routing to pinned endpoint");
            ctx.pinned_endpoint_address = Some(endpoint);
            return true;
        }
        if cfg.failover {
            // Keep the stale binding: the response phase re-pins this key to
            // the endpoint the load balancer actually served, and only keys
            // already present in the store are ever re-pinned.
            debug!(cluster = %cluster_name, session = %session_key, endpoint = %endpoint, "pinned endpoint unhealthy, failing over");
            false
        } else {
            debug!(cluster = %cluster_name, session = %session_key, endpoint = %endpoint, "pinned endpoint unhealthy, failover disabled — routing anyway");
            ctx.pinned_endpoint_address = Some(endpoint);
            true
        }
    }

    /// Handle response for cookie-type persistence.
    fn handle_cookie_response(
        cfg: &ClusterSessionConfig,
        ctx: &mut HttpFilterContext<'_>,
        store: &SessionStore,
        cluster_name: &str,
        endpoint: &Arc<str>,
    ) {
        // Skip binding work entirely when the exchange failed before response
        // headers: a Set-Cookie could never reach the client, so the binding
        // would be unreachable garbage.
        if ctx.response_header.is_none() {
            return;
        }

        let cookie_name = cfg.persistence.cookie_name().unwrap_or("_praxis_route");
        // A client-supplied cookie value is adopted only when it is already
        // bound in the store (an established session, possibly failing over);
        // any unknown value gets a fresh server-minted ID. Adopting unknown
        // client values would let an attacker flood the store with arbitrary
        // keys and evict legitimate sessions.
        let session_key = Self::request_session_key(cfg, ctx, cluster_name)
            .or_else(|| Self::find_request_cookie(ctx, cookie_name).map(Cow::Owned))
            .filter(|key| store.get(key).is_some())
            .unwrap_or_else(|| Cow::Owned(generate_session_id()));

        store.put(
            &session_key,
            Self::endpoint_to_bind(ctx, store, cluster_name, &session_key, endpoint),
        );

        let default_attrs;
        let cookie_attrs = if let Some(attrs) = cfg.persistence.cookie_attributes() {
            attrs
        } else {
            default_attrs = CookieAttributes::default();
            &default_attrs
        };
        let set_cookie = cookie::build_set_cookie(cookie_name, &session_key, cookie_attrs, cfg.ttl_secs);

        if let Some(resp) = ctx.response_header.as_mut()
            && let Ok(val) = http::header::HeaderValue::from_str(&set_cookie)
        {
            resp.headers.append(http::header::SET_COOKIE, val);
            ctx.response_headers_modified = true;
        }
    }

    /// Handle response for learn-mode persistence.
    #[expect(clippy::too_many_lines, reason = "ownership guard adds necessary validation lines")]
    fn handle_learn_response(
        cfg: &ClusterSessionConfig,
        ctx: &HttpFilterContext<'_>,
        store: &SessionStore,
        cluster_name: &str,
        endpoint: &Arc<str>,
    ) {
        let cookie_name = cfg.persistence.cookie_name().unwrap_or_default();
        if cookie_name.is_empty() {
            return;
        }

        let Some(resp) = ctx.response_header.as_ref() else {
            return;
        };

        for value in resp.headers.get_all(http::header::SET_COOKIE) {
            let Ok(header_str) = value.to_str() else {
                continue;
            };
            if let Some(session_id) = cookie::extract_set_cookie_value(header_str, cookie_name) {
                if session_id.len() > MAX_SESSION_KEY_LEN {
                    warn!(
                        len = session_id.len(),
                        max = MAX_SESSION_KEY_LEN,
                        "learned session ID too long, ignoring"
                    );
                    continue;
                }
                if let Some(existing_owner) = store.get(session_id)
                    && *existing_owner != **endpoint
                {
                    warn!(
                        session_id = %session_id,
                        existing_endpoint = %existing_owner,
                        claiming_endpoint = %endpoint,
                        "rejecting learn-mode overwrite from different endpoint"
                    );
                    continue;
                }
                debug!(
                    cookie_name = %cookie_name,
                    session_id = %session_id,
                    endpoint = %endpoint,
                    "learned session binding from upstream"
                );
                store.put(session_id, Arc::clone(endpoint));
                return;
            }
        }

        // Nothing learned from this response. If the client presented a key
        // that is already bound (e.g. its pinned endpoint just failed over),
        // re-pin that existing binding to the endpoint that actually served —
        // backends set their session cookie once, so failed-over sessions
        // would otherwise bounce on every request. Only keys already in the
        // store are re-pinned; unknown client values are never adopted.
        if let Some(session_key) = Self::request_session_key(cfg, ctx, cluster_name)
            && let Some(current) = store.get(&session_key)
            && current != *endpoint
            && current != Self::endpoint_to_bind(ctx, store, cluster_name, &session_key, endpoint)
        {
            debug!(
                session_id = %session_key,
                endpoint = %endpoint,
                "re-pinning existing session to serving endpoint after failover"
            );
            store.put(&session_key, Arc::clone(endpoint));
        }
    }

    /// Handle response for header-type persistence.
    fn handle_header_response(
        cfg: &ClusterSessionConfig,
        ctx: &HttpFilterContext<'_>,
        store: &SessionStore,
        cluster_name: &str,
        endpoint: &Arc<str>,
    ) {
        let Some(session_key) = Self::request_session_key(cfg, ctx, cluster_name) else {
            return;
        };
        let forwarded_to_endpoint = ctx
            .extensions
            .get::<crate::UpstreamForwardedEndpoint>()
            .is_some_and(|forwarded| forwarded.0 == *endpoint);
        if !ctx.upstream_reached || !forwarded_to_endpoint {
            return;
        }
        store.put(
            &session_key,
            Self::endpoint_to_bind(ctx, store, cluster_name, &session_key, endpoint),
        );
    }
}

#[async_trait]
impl HttpFilter for StickySessionsFilter {
    fn name(&self) -> &'static str {
        "sticky_sessions"
    }

    fn may_end_request(&self) -> bool {
        false
    }

    fn bind_session_stores(&self, registry: &Arc<SessionStoreRegistry>) {
        for (name, cfg) in &self.configs {
            if let Some(slot) = self.bound_stores.get(name) {
                let _bound = slot.get_or_init(|| match cfg.storage {
                    StorageConfig::Local => registry.get_or_create(
                        name,
                        cfg.max_entries.get(),
                        Duration::from_secs(cfg.ttl_secs),
                        cfg.eviction,
                    ),
                });
            }
        }
    }

    async fn on_request(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        let Some(cfg) = ctx.cluster_name().and_then(|name| self.configs.get(name)) else {
            return Ok(FilterAction::Continue);
        };

        // Clone the Arc, not the string: releases the ctx borrow for free.
        let Some(cluster_name) = ctx.cluster.clone() else {
            return Ok(FilterAction::Continue);
        };
        let store = self.session_store(ctx, cfg, &cluster_name);

        let Some(session_key) = Self::extract_session_key(cfg, ctx) else {
            return Ok(FilterAction::Continue);
        };

        if Self::apply_pinned_route(cfg, ctx, &store, &cluster_name, &session_key) {
            return Ok(FilterAction::Continue);
        }

        ctx.filter_metadata
            .insert(META_SESSION_KEY, session_key)
            .unwrap_or_else(FilterMetadata::log_loss);
        ctx.filter_metadata
            .insert(META_SESSION_CLUSTER, cluster_name.as_ref())
            .unwrap_or_else(FilterMetadata::log_loss);

        Ok(FilterAction::Continue)
    }

    async fn on_response(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        // Preserve request-side affinity and load balancer admission, but never
        // bind a session to a cluster the adapter bypassed.
        let Some(cfg) = ctx.attributed_cluster_name().and_then(|name| self.configs.get(name)) else {
            return Ok(FilterAction::Continue);
        };

        // Clone the Arc, not the string: releases the ctx borrow for free.
        let Some(cluster_name) = ctx.cluster.clone() else {
            return Ok(FilterAction::Continue);
        };
        let store = self.session_store(ctx, cfg, &cluster_name);

        let endpoint = match ctx.upstream.as_ref() {
            Some(u) => Arc::clone(&u.address),
            None => return Ok(FilterAction::Continue),
        };

        match &cfg.persistence {
            PersistenceConfig::Cookie { .. } => {
                Self::handle_cookie_response(cfg, ctx, &store, &cluster_name, &endpoint);
            },
            PersistenceConfig::Learn { .. } => Self::handle_learn_response(cfg, ctx, &store, &cluster_name, &endpoint),
            PersistenceConfig::Header { .. } => {
                Self::handle_header_response(cfg, ctx, &store, &cluster_name, &endpoint);
            },
        }

        Ok(FilterAction::Continue)
    }
}

/// Generate a random, opaque session identifier (16 hex characters).
///
/// Drawn from the thread-local CSPRNG so IDs minted for the same
/// endpoint at the same instant cannot collide or be predicted.
fn generate_session_id() -> String {
    format!("{:016x}", rand::random::<u64>())
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests;
