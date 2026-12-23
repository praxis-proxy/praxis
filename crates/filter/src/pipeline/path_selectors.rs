// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! The request paths a built pipeline's filters match.

use super::{FilterPipeline, for_each_pipeline_filter};
use crate::{RequestPathSelector, any_filter::AnyFilter};

#[expect(
    clippy::multiple_inherent_impl,
    reason = "pipeline concerns are split across modules"
)]
impl FilterPipeline {
    /// Every path a built filter matches against the incoming request path,
    /// with the name of the filter that holds it: each filter's
    /// [`request_path_selectors`], branch chains included, and each
    /// managed-WebSocket reservation.
    ///
    /// [`request_path_selectors`]: crate::HttpFilter::request_path_selectors
    pub fn request_path_selectors(&self) -> Vec<(&'static str, RequestPathSelector)> {
        let mut selectors = Vec::new();
        for_each_pipeline_filter(&self.filters, &mut |entry| {
            if let AnyFilter::Http(filter) = &entry.filter {
                let name = filter.name();
                selectors.extend(
                    filter
                        .request_path_selectors()
                        .into_iter()
                        .map(|selector| (name, selector)),
                );
            }
        });
        #[cfg(feature = "managed-websocket")]
        self.push_websocket_reservations(&mut selectors);
        selectors
    }

    /// Add each managed-WebSocket reservation, an exact path, to `selectors`.
    #[cfg(feature = "managed-websocket")]
    fn push_websocket_reservations(&self, selectors: &mut Vec<(&'static str, RequestPathSelector)>) {
        for (path, &index) in &self.websocket_routes.owners {
            if let Some(AnyFilter::Http(filter)) = self.filters.get(index).map(|entry| &entry.filter) {
                let selector = RequestPathSelector {
                    key: "managed WebSocket path".to_owned(),
                    path: path.clone(),
                    matcher: praxis_core::config::PathSelectorMatch::Exact,
                };
                selectors.push((filter.name(), selector));
            }
        }
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "tests")]
mod tests {
    use std::sync::Arc;

    use async_trait::async_trait;

    use super::*;
    use crate::{FilterAction, FilterEntry, FilterError, FilterFactory, FilterRegistry, HttpFilter, HttpFilterContext};

    #[test]
    fn collects_a_selector_only_declared_in_an_inline_branch() {
        let pipeline = build(
            "
- filter: headers
  request_add: [{name: X-Branch, value: active}]
  branch_chains:
    - name: checks
      chains:
        - name: nested
          filters:
            - filter: selecting
",
        );
        assert_eq!(pipeline.request_path_selectors(), vec![("selecting", prefix("/api"))]);
    }

    #[test]
    fn collects_each_filters_selectors_with_its_name() {
        let pipeline = build("- filter: selecting\n- filter: selecting\n");

        let selectors = pipeline.request_path_selectors();
        assert_eq!(selectors.len(), 2, "one selector per built filter: {selectors:?}");
        assert!(
            selectors
                .iter()
                .all(|(name, selector)| *name == "selecting" && selector == &prefix("/api"))
        );
    }

    #[cfg(feature = "managed-websocket")]
    #[test]
    fn collects_managed_websocket_reservations_as_exact_paths() {
        let pipeline = build("- filter: reserving\n");

        let expected = RequestPathSelector {
            key: "managed WebSocket path".to_owned(),
            path: "/ws".to_owned(),
            matcher: praxis_core::config::PathSelectorMatch::Exact,
        };
        assert_eq!(pipeline.request_path_selectors(), vec![("reserving", expected)]);
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    /// A filter matching the request path against the prefix `/api`.
    struct Selecting;

    #[async_trait]
    impl HttpFilter for Selecting {
        fn name(&self) -> &'static str {
            "selecting"
        }

        async fn on_request(&self, _: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
            Ok(FilterAction::Continue)
        }

        fn request_path_selectors(&self) -> Vec<RequestPathSelector> {
            vec![prefix("/api")]
        }
    }

    /// A managed-WebSocket claimant reserving `/ws`.
    #[cfg(feature = "managed-websocket")]
    struct Reserving;

    #[cfg(feature = "managed-websocket")]
    #[async_trait]
    impl HttpFilter for Reserving {
        fn name(&self) -> &'static str {
            "reserving"
        }

        async fn on_request(&self, _: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
            Ok(FilterAction::Continue)
        }

        fn can_claim_managed_websocket(&self) -> bool {
            true
        }

        fn managed_websocket_path(&self) -> Option<&str> {
            Some("/ws")
        }
    }

    /// The `routes[0].prefix` selector for `path`.
    fn prefix(path: &str) -> RequestPathSelector {
        RequestPathSelector {
            key: "routes[0].prefix".to_owned(),
            path: path.to_owned(),
            matcher: praxis_core::config::PathSelectorMatch::Prefix,
        }
    }

    /// A pipeline built from the filter entries in `yaml`.
    fn build(yaml: &str) -> FilterPipeline {
        let mut registry = FilterRegistry::with_builtins();
        registry
            .register("selecting", FilterFactory::Http(Arc::new(|_| Ok(Box::new(Selecting)))))
            .unwrap();
        #[cfg(feature = "managed-websocket")]
        registry
            .register("reserving", FilterFactory::Http(Arc::new(|_| Ok(Box::new(Reserving)))))
            .unwrap();
        let mut entries: Vec<FilterEntry> = serde_yaml::from_str(yaml).unwrap();
        FilterPipeline::build_with_chains(
            &mut entries,
            &registry,
            &std::collections::HashMap::new(),
            &praxis_core::config::InsecureOptions::default(),
            &[],
        )
        .unwrap()
    }
}
