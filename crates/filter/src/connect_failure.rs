// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Opt-in application destination selection after an admitted connect retry.

use std::sync::Arc;

use http::{HeaderMap, HeaderName};
use praxis_core::connectivity::Upstream;

use crate::{
    FilterError, Request, RequestExtensions, UpstreamForwardedEndpoint,
    extensions::{BoundUpstream, SelectedClusterApplication},
};

/// Why the retry could not reserve its replacement destination.
#[derive(Debug, thiserror::Error)]
pub enum ReplacementAdmissionError {
    /// The configured connection ceiling has been reached.
    #[error("replacement cluster at max_connections")]
    Full,
    /// The destination names multiple independent connection ceilings.
    #[error("ambiguous replacement cluster capacity")]
    Ambiguous,
}

/// A failed connection, before this request has been forwarded to any upstream.
///
/// The adapter calls a handler only after its replay, method, deadline and retry
/// budget guards admit another attempt. The retry count and deadline are not reset.
pub struct ConnectFailureContext<'req> {
    /// The selected request, including request-phase header transformations.
    pub request: &'req Request,
    /// The cluster whose connection failed.
    pub cluster: Option<&'req str>,
    /// The complete failed transport, including its TLS configuration.
    pub upstream: &'req Upstream,
    /// Number of retries already admitted, including this replacement attempt.
    pub retry: u32,
}

/// A complete alternative destination for an already admitted retry.
///
/// Routing extensions must apply authorization, eligibility and application
/// compatibility checks before returning a target. Any response attribution or
/// application affinity state should be shared with the installing filter and
/// updated to the replacement. Bodies are replayed unchanged; destinations that
/// need different body adaptation must not be returned.
pub struct ConnectFailureTarget {
    /// Replacement cluster, used by response filters and protocol metrics.
    pub cluster: Arc<str>,
    /// Full transport; TLS, authority and base path are never copied from the failure.
    pub upstream: Upstream,
    /// Headers to remove from the request before forwarding to the replacement.
    pub headers_to_remove: Vec<HeaderName>,
    /// Headers to replace, after removals. Framing headers must remain unchanged.
    pub headers_to_set: HeaderMap,
    /// Replacement origin-form path rewrite, or `None` to preserve the existing rewrite.
    pub rewritten_path: Option<String>,
    /// Declared application metadata for this destination only.
    application: Option<SelectedClusterApplication>,
}

impl ConnectFailureTarget {
    /// Select a transport without header or path overrides.
    #[must_use]
    pub fn new(cluster: impl Into<Arc<str>>, upstream: Upstream) -> Self {
        Self {
            cluster: cluster.into(),
            upstream,
            headers_to_remove: Vec::new(),
            headers_to_set: HeaderMap::new(),
            rewritten_path: None,
            application: None,
        }
    }

    /// Use the replacement cluster's protocol, provider and input modalities.
    /// Without this call the replacement is untagged.
    pub fn set_application(&mut self, options: &praxis_core::config::ClusterHttpOptions) {
        self.application = SelectedClusterApplication::new(
            options.application_protocol.clone(),
            options.application_provider.clone(),
            (!options.input_modalities.is_empty()).then(|| Arc::new(options.input_modalities.clone())),
        );
    }

    /// Install the replacement's application metadata in the adapter's response context.
    #[doc(hidden)]
    pub fn publish_application(&mut self, extensions: &mut RequestExtensions) {
        if let Some(application) = self.application.take() {
            extensions.insert(application);
        } else {
            extensions.remove::<SelectedClusterApplication>();
        }
    }
}

/// Select another application destination after a connection failure.
///
/// Install a [`ConnectFailureHandlerHandle`] in request extensions. The Pingora
/// adapter consumes it at most once per request, only from its connection-failure
/// hook, and never after any upstream request forwarding. HTTP responses, read
/// failures and write failures do not invoke it. Returning `None` keeps normal
/// transport retry behavior; an error aborts the retry.
///
/// The callback runs synchronously and must not block. It must decline requests
/// pinned to stored state unless the replacement can serve that same state.
pub trait ConnectFailureHandler: Send + Sync {
    /// Return a compatible alternative, decline replacement, or abort.
    ///
    /// # Errors
    ///
    /// Returns an error when reselection cannot safely complete.
    fn reselect(&self, failure: &ConnectFailureContext<'_>) -> Result<Option<ConnectFailureTarget>, FilterError>;
}

/// Cloneable request-extension handle for a connection-failure handler.
#[derive(Clone)]
pub struct ConnectFailureHandlerHandle {
    /// Shared implementation; request-specific state belongs in the installed value.
    handler: Arc<dyn ConnectFailureHandler>,
}

impl ConnectFailureHandlerHandle {
    /// Consume the request's handler unless routing is bound or forwarding began.
    ///
    /// Removing the handle bounds application reselection to one callback per
    /// request, even when the replacement itself cannot connect.
    pub fn take_from(extensions: &mut RequestExtensions) -> Option<Self> {
        let handler = extensions.remove::<Self>();
        if extensions.get::<BoundUpstream>().is_some() || extensions.get::<UpstreamForwardedEndpoint>().is_some() {
            return None;
        }
        handler
    }

    /// Wrap a handler for insertion into [`HttpFilterContext::extensions`].
    ///
    /// [`HttpFilterContext::extensions`]: crate::HttpFilterContext::extensions
    #[must_use]
    pub fn new(handler: impl ConnectFailureHandler + 'static) -> Self {
        Self {
            handler: Arc::new(handler),
        }
    }

    /// Ask the installed implementation for an alternative destination.
    ///
    /// # Errors
    ///
    /// Propagates the handler's failure.
    pub fn reselect(&self, failure: &ConnectFailureContext<'_>) -> Result<Option<ConnectFailureTarget>, FilterError> {
        self.handler.reselect(failure)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replacement_publishes_its_own_provider_and_can_clear_it() {
        let upstream = Upstream {
            address: Arc::from("backup:443"),
            authority: None,
            base_path: None,
            tls: None,
            connection: Arc::new(praxis_core::connectivity::ConnectionOptions::default()),
        };
        let mut target = ConnectFailureTarget::new("backup", upstream);
        let mut extensions = RequestExtensions::new();
        target.set_application(&praxis_core::config::ClusterHttpOptions {
            application_provider: Some(Arc::from("west")),
            ..Default::default()
        });
        target.publish_application(&mut extensions);
        assert_eq!(
            extensions
                .get::<SelectedClusterApplication>()
                .and_then(SelectedClusterApplication::provider),
            Some("west")
        );
        target.set_application(&praxis_core::config::ClusterHttpOptions::default());
        target.publish_application(&mut extensions);
        assert!(extensions.get::<SelectedClusterApplication>().is_none());
    }

    #[test]
    fn a_handler_can_be_consumed_only_once() -> Result<(), FilterError> {
        let mut extensions = RequestExtensions::new();
        extensions.insert(ConnectFailureHandlerHandle::new(Decline));
        let handler = ConnectFailureHandlerHandle::take_from(&mut extensions).ok_or("installed handler")?;
        let request = Request {
            method: http::Method::GET,
            uri: http::Uri::from_static("/"),
            headers: HeaderMap::new(),
        };
        let upstream = Upstream {
            address: Arc::from("primary:443"),
            authority: None,
            base_path: None,
            tls: None,
            connection: Arc::new(praxis_core::connectivity::ConnectionOptions::default()),
        };
        assert!(
            handler
                .reselect(&ConnectFailureContext {
                    request: &request,
                    cluster: Some("primary"),
                    upstream: &upstream,
                    retry: 1
                })?
                .is_none()
        );
        assert!(ConnectFailureHandlerHandle::take_from(&mut extensions).is_none());
        Ok(())
    }

    #[test]
    fn forwarded_requests_cannot_change_application_destination() {
        let mut extensions = RequestExtensions::new();
        extensions.insert(ConnectFailureHandlerHandle::new(Decline));
        extensions.insert(UpstreamForwardedEndpoint(Arc::from("primary:443")));
        assert!(ConnectFailureHandlerHandle::take_from(&mut extensions).is_none());
    }

    #[test]
    #[cfg(feature = "upstream-binding")]
    fn a_bound_application_cannot_be_replaced() {
        let mut extensions = RequestExtensions::new();
        extensions.insert(ConnectFailureHandlerHandle::new(Decline));
        extensions.insert(BoundUpstream::new(Arc::from("primary"), None, None));
        assert!(ConnectFailureHandlerHandle::take_from(&mut extensions).is_none());
    }

    // -----------------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------------

    /// A handler whose caller retains normal transport retries.
    struct Decline;

    impl ConnectFailureHandler for Decline {
        fn reselect(&self, _failure: &ConnectFailureContext<'_>) -> Result<Option<ConnectFailureTarget>, FilterError> {
            Ok(None)
        }
    }
}
