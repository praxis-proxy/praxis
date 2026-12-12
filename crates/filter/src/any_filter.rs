// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Protocol-tagged filter wrapper for storage in a mixed-protocol pipeline.

use praxis_core::config::ProtocolKind;

use crate::{filter::HttpFilter, tcp_filter::TcpFilter};

// -----------------------------------------------------------------------------
// AnyFilter
// -----------------------------------------------------------------------------

/// A filter of any protocol level, for storage in a pipeline.
///
/// Wraps either an [`HttpFilter`] or a [`TcpFilter`], preserving its
/// protocol level for compatibility checks during pipeline construction.
///
/// [`HttpFilter`]: crate::HttpFilter
/// [`TcpFilter`]: crate::TcpFilter
pub enum AnyFilter {
    /// An HTTP-level filter.
    Http(Box<dyn HttpFilter>),

    /// A TCP-level filter.
    Tcp(Box<dyn TcpFilter>),
}

impl AnyFilter {
    /// Bind a built-in HTTP filter to a candidate session-store generation.
    pub(crate) fn bind_session_stores(&self, registry: &std::sync::Arc<crate::SessionStoreRegistry>) {
        if let Self::Http(filter) = self {
            filter.bind_session_stores(registry);
        }
    }

    /// The filter's name.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Http(f) => f.name(),
            Self::Tcp(f) => f.name(),
        }
    }

    /// Attach slow-start tables for this filter when the pipeline is installed.
    #[cfg(feature = "slow-start")]
    pub fn bind_slow_start(&self, registry: &std::sync::Arc<crate::SlowStartRegistry>) {
        match self {
            Self::Http(f) => f.bind_slow_start(registry),
            Self::Tcp(f) => f.bind_slow_start(registry),
        }
    }

    /// Filesystem paths this filter reads configuration from, beyond the main
    /// Praxis config. Empty for TCP filters, which have no such surface.
    pub fn referenced_files(&self) -> Vec<std::path::PathBuf> {
        match self {
            Self::Http(f) => f.referenced_files(),
            Self::Tcp(_) => Vec::new(),
        }
    }

    /// The protocol level this filter operates at.
    pub fn protocol_level(&self) -> ProtocolKind {
        match self {
            Self::Http(_) => ProtocolKind::Http,
            Self::Tcp(_) => ProtocolKind::Tcp,
        }
    }

    /// Whether the filter can assign an upstream cluster.
    pub fn selects_cluster(&self) -> bool {
        match self {
            Self::Http(f) => f.selects_cluster(),
            Self::Tcp(_) => false,
        }
    }

    /// Whether this filter can assign an upstream endpoint address.
    pub fn selects_upstream_endpoint(&self) -> bool {
        match self {
            Self::Http(f) => f.selects_upstream_endpoint(),
            Self::Tcp(_) => false,
        }
    }

    /// Cluster names this filter may assign.
    pub fn selected_clusters(&self) -> Vec<String> {
        match self {
            Self::Http(f) => f.selected_clusters(),
            Self::Tcp(_) => Vec::new(),
        }
    }

    /// Forward a deferred access-record claim to the selected HTTP filter.
    ///
    /// The pipeline selects only the first top-level `access_log` instance
    /// whose own request conditions match and binds its invocation identity
    /// before calling this method. This forwarding method does not select
    /// eligible filters or bind their identity itself.
    ///
    /// Returns whether the access record was claimed, even if sampling or
    /// emit conditions suppress it. TCP filters cannot claim an HTTP record.
    pub fn emit_deferred_record(&self, ctx: &crate::HttpFilterContext<'_>, status: u16) -> bool {
        match self {
            Self::Http(f) => f.emit_deferred_record(ctx, status),
            Self::Tcp(_) => false,
        }
    }

    /// Forward terminal request completion to an HTTP filter.
    pub fn on_request_complete(&self, ctx: &mut crate::HttpFilterContext<'_>, status: u16) {
        if let Self::Http(filter) = self {
            filter.on_request_complete(ctx, status);
        }
    }

    /// Whether the HTTP filter needs the terminal completion hook.
    pub fn observes_request_completion(&self) -> bool {
        match self {
            Self::Http(filter) => filter.observes_request_completion(),
            Self::Tcp(_) => false,
        }
    }

    /// Cluster names this filter can load balance.
    pub fn load_balancer_clusters(&self) -> Vec<String> {
        match self {
            Self::Http(f) => f.load_balancer_clusters(),
            Self::Tcp(_) => Vec::new(),
        }
    }

    /// The `fallback_cluster` targets this filter can fail over to.
    pub fn fallback_clusters(&self) -> Vec<String> {
        match self {
            Self::Http(f) => f.fallback_clusters(),
            Self::Tcp(_) => Vec::new(),
        }
    }

    /// `(routed, fallback)` pairs this filter can fail over between.
    pub fn failover_routes(&self) -> Vec<(String, String)> {
        match self {
            Self::Http(f) => f.failover_routes(),
            Self::Tcp(_) => Vec::new(),
        }
    }

    /// The clusters this filter runs a circuit breaker for.
    pub fn circuit_breaker_clusters(&self) -> Vec<String> {
        match self {
            Self::Http(f) => f.circuit_breaker_clusters(),
            Self::Tcp(_) => Vec::new(),
        }
    }

    /// Whether the filter selects its target cluster from the frozen logical
    /// binding rather than a preceding router (a `cluster_source:
    /// bound_upstream` load balancer). TCP filters never do.
    #[cfg(feature = "upstream-binding")]
    pub fn consumes_bound_upstream(&self) -> bool {
        match self {
            Self::Http(f) => f.consumes_bound_upstream(),
            Self::Tcp(_) => false,
        }
    }

    /// Cluster names this filter can load balance from the frozen logical
    /// binding. TCP filters never consume HTTP request bindings.
    #[cfg(feature = "upstream-binding")]
    pub fn bound_upstream_clusters(&self) -> Vec<String> {
        match self {
            Self::Http(f) => f.bound_upstream_clusters(),
            Self::Tcp(_) => Vec::new(),
        }
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use async_trait::async_trait;

    use super::*;
    use crate::{
        actions::FilterAction,
        filter::{FilterError, HttpFilterContext},
    };

    #[test]
    fn http_variant_protocol_level() {
        let f = AnyFilter::Http(Box::new(StubHttpFilter));
        assert_eq!(
            f.protocol_level(),
            ProtocolKind::Http,
            "Http variant should report Http protocol"
        );
    }

    #[test]
    fn tcp_variant_protocol_level() {
        let f = AnyFilter::Tcp(Box::new(StubTcpFilter));
        assert_eq!(
            f.protocol_level(),
            ProtocolKind::Tcp,
            "Tcp variant should report Tcp protocol"
        );
    }

    #[test]
    fn http_variant_name() {
        let f = AnyFilter::Http(Box::new(StubHttpFilter));
        assert_eq!(
            f.name(),
            "stub_http",
            "Http variant should delegate name to inner filter"
        );
    }

    #[test]
    fn tcp_variant_name() {
        let f = AnyFilter::Tcp(Box::new(StubTcpFilter));
        assert_eq!(f.name(), "stub_tcp", "Tcp variant should delegate name to inner filter");
    }

    #[cfg(feature = "upstream-binding")]
    #[test]
    fn http_variant_cluster_capabilities_delegate_to_inner_filter() {
        let f = AnyFilter::Http(Box::new(ClusterSelectingHttpFilter));
        assert!(f.selects_cluster(), "Http variant should delegate selects_cluster");
        assert_eq!(
            f.selected_clusters(),
            vec!["web".to_owned()],
            "Http variant should delegate selected_clusters"
        );
        assert_eq!(
            f.load_balancer_clusters(),
            vec!["web".to_owned(), "api".to_owned()],
            "Http variant should delegate load_balancer_clusters"
        );
        assert!(
            f.consumes_bound_upstream(),
            "Http variant should delegate consumes_bound_upstream"
        );
        assert_eq!(
            f.bound_upstream_clusters(),
            vec!["web".to_owned(), "api".to_owned()],
            "Http variant should delegate bound_upstream_clusters"
        );
    }

    #[cfg(feature = "upstream-binding")]
    #[test]
    fn http_variant_default_cluster_capabilities_are_empty() {
        let f = AnyFilter::Http(Box::new(StubHttpFilter));
        assert!(
            !f.selects_cluster(),
            "Http variant should default to no cluster selection"
        );
        assert!(
            f.selected_clusters().is_empty(),
            "Http variant should default to no selected clusters"
        );
        assert!(
            f.load_balancer_clusters().is_empty(),
            "Http variant should default to no load-balancer clusters"
        );
        assert!(
            !f.consumes_bound_upstream(),
            "Http variant should default to not consuming the bound upstream"
        );
    }

    #[cfg(feature = "upstream-binding")]
    #[test]
    fn tcp_variant_has_no_http_cluster_capabilities() {
        let f = AnyFilter::Tcp(Box::new(StubTcpFilter));
        assert!(
            !f.selects_cluster(),
            "Tcp variant should not report HTTP cluster selection"
        );
        assert!(
            f.selected_clusters().is_empty(),
            "Tcp variant should not report selected HTTP clusters"
        );
        assert!(
            f.load_balancer_clusters().is_empty(),
            "Tcp variant should not report HTTP load-balancer clusters"
        );
        assert!(
            !f.consumes_bound_upstream(),
            "Tcp variant should not report consuming the bound upstream"
        );
    }

    #[test]
    fn http_variant_referenced_files_delegate_to_inner_filter() {
        let f = AnyFilter::Http(Box::new(ReferencingHttpFilter));
        assert_eq!(
            f.referenced_files(),
            vec![std::path::PathBuf::from("/etc/praxis/policy.yaml")],
            "Http variant should delegate referenced_files"
        );
    }

    #[test]
    fn http_variant_default_referenced_files_is_empty() {
        let f = AnyFilter::Http(Box::new(StubHttpFilter));
        assert!(
            f.referenced_files().is_empty(),
            "Http variant should default to no referenced files"
        );
    }

    #[test]
    fn tcp_variant_has_no_referenced_files() {
        let f = AnyFilter::Tcp(Box::new(StubTcpFilter));
        assert!(
            f.referenced_files().is_empty(),
            "Tcp variant should not report referenced files"
        );
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    /// Stub HTTP filter for protocol level tests.
    struct StubHttpFilter;

    #[async_trait]
    impl HttpFilter for StubHttpFilter {
        fn name(&self) -> &'static str {
            "stub_http"
        }

        async fn on_request(&self, _ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
            Ok(FilterAction::Continue)
        }
    }

    #[cfg(feature = "upstream-binding")]
    /// Stub HTTP filter with pipeline cluster capabilities.
    struct ClusterSelectingHttpFilter;

    #[cfg(feature = "upstream-binding")]
    #[async_trait]
    impl HttpFilter for ClusterSelectingHttpFilter {
        fn name(&self) -> &'static str {
            "cluster_http"
        }

        fn selects_cluster(&self) -> bool {
            true
        }

        fn selected_clusters(&self) -> Vec<String> {
            vec!["web".to_owned()]
        }

        fn load_balancer_clusters(&self) -> Vec<String> {
            vec!["web".to_owned(), "api".to_owned()]
        }

        #[cfg(feature = "upstream-binding")]
        fn consumes_bound_upstream(&self) -> bool {
            true
        }

        #[cfg(feature = "upstream-binding")]
        fn bound_upstream_clusters(&self) -> Vec<String> {
            vec!["web".to_owned(), "api".to_owned()]
        }

        async fn on_request(&self, _ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
            Ok(FilterAction::Continue)
        }
    }

    /// Stub HTTP filter that reads config from an external document.
    struct ReferencingHttpFilter;

    #[async_trait]
    impl HttpFilter for ReferencingHttpFilter {
        fn name(&self) -> &'static str {
            "referencing_http"
        }

        fn referenced_files(&self) -> Vec<std::path::PathBuf> {
            vec![std::path::PathBuf::from("/etc/praxis/policy.yaml")]
        }

        async fn on_request(&self, _ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
            Ok(FilterAction::Continue)
        }
    }

    /// Stub TCP filter for protocol level tests.
    struct StubTcpFilter;

    #[async_trait]
    impl TcpFilter for StubTcpFilter {
        fn name(&self) -> &'static str {
            "stub_tcp"
        }
    }
}
