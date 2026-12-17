// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Build-time ownership of managed WebSocket endpoints.

use std::collections::HashMap;

use super::{FilterPipeline, filter::PipelineFilter, for_each_pipeline_filter};
use crate::{FilterError, HttpFilter, any_filter::AnyFilter};

/// Claimant indices in the pinned pipeline.
#[derive(Default)]
pub(super) struct Routes {
    /// Exclusive GET paths declared by top-level claimants.
    pub(super) owners: HashMap<String, usize>,
    /// Claimants without a reservation, in pipeline order.
    unreserved: Vec<usize>,
}

impl Routes {
    /// Validate declarations before installing a pipeline or reloading it.
    pub(super) fn compile(filters: &[PipelineFilter]) -> Result<Self, FilterError> {
        let mut routes = Self::default();
        for (index, entry) in filters.iter().enumerate() {
            for branch in &entry.branches {
                let mut nested = None;
                for_each_pipeline_filter(&branch.filters, &mut |child| {
                    if let AnyFilter::Http(filter) = &child.filter
                        && filter.managed_websocket_path().is_some()
                    {
                        nested = Some(filter.name());
                    }
                });
                if let Some(name) = nested {
                    return Err(
                        format!("managed WebSocket filter '{name}' must reserve paths at the top level").into(),
                    );
                }
            }
            if let AnyFilter::Http(filter) = &entry.filter {
                routes.register(index, filter.as_ref(), entry.failure_mode)?;
            }
        }
        Ok(routes)
    }

    /// Register a static reservation or an unreserved candidate.
    fn register(
        &mut self,
        index: usize,
        filter: &dyn HttpFilter,
        failure_mode: praxis_core::config::FailureMode,
    ) -> Result<(), FilterError> {
        let Some(path) = filter.managed_websocket_path() else {
            self.unreserved.push(index);
            return Ok(());
        };
        if failure_mode == praxis_core::config::FailureMode::Open {
            return Err(format!("managed WebSocket reservation '{path}' requires failure_mode: closed").into());
        }
        if !filter.can_claim_managed_websocket() {
            return Err(format!(
                "filter '{}' reserves '{path}' without WebSocket claim support",
                filter.name()
            )
            .into());
        }
        if !path.starts_with('/')
            || !path
                .parse::<http::uri::PathAndQuery>()
                .is_ok_and(|parsed| parsed.path() == path)
            || crate::has_dot_dot_traversal(path)
        {
            return Err(format!("managed WebSocket reservation '{path}' must be an exact URI path").into());
        }
        if self.owners.insert(path.to_owned(), index).is_some() {
            return Err(format!("duplicate managed WebSocket reservation for '{path}'").into());
        }
        Ok(())
    }
}

#[expect(
    clippy::multiple_inherent_impl,
    reason = "pipeline concerns are split across modules"
)]
impl FilterPipeline {
    /// Downstream GET reservations cannot be enforced by an outbound executor.
    #[cfg(any(feature = "chain-binding", feature = "iterative-request-router"))]
    pub(crate) fn reject_nested_websocket_reservations(&self) -> Result<(), FilterError> {
        if let Some(path) = self.websocket_routes.owners.keys().min() {
            return Err(format!("managed WebSocket reservation '{path}' requires a listener pipeline").into());
        }
        Ok(())
    }

    /// Resolve an exact path against the pinned generation, ignoring the query string.
    #[doc(hidden)]
    #[must_use]
    pub fn managed_websocket_owner(&self, path: &str) -> Option<usize> {
        self.websocket_routes.owners.get(path).copied()
    }

    /// Visit the reserved owner, or unreserved candidates in pipeline order.
    #[doc(hidden)]
    pub fn managed_websocket_candidates<'a>(
        &'a self,
        owner: Option<&'a usize>,
    ) -> impl Iterator<Item = (usize, &'a dyn HttpFilter)> {
        let indices = owner.map_or(self.websocket_routes.unreserved.as_slice(), std::slice::from_ref);
        indices
            .iter()
            .filter_map(|&index| match &self.filters.get(index)?.filter {
                AnyFilter::Http(filter) if filter.can_claim_managed_websocket() => Some((index, filter.as_ref())),
                AnyFilter::Http(_) | AnyFilter::Tcp(_) => None,
                #[cfg(feature = "udp-proxy")]
                AnyFilter::Udp(_) => None,
            })
    }
}
