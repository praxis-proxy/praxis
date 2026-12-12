// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Iterative-router types and constants for sub-request execution.
//!
//! The transport executor lives in
//! [`praxis_core::subrequest::SubRequestClient`]. This module retains
//! only the IRR-specific iteration state, depth tracking, and
//! response-limit defaults.

use std::collections::HashMap;

use bytes::Bytes;
use http::HeaderMap;
use praxis_core::subrequest::{SubRequest, SubResponse};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Maximum response body size (10 MiB) to prevent unbounded
/// memory growth from sub-request responses.
#[cfg(feature = "iterative-request-router")]
const DEFAULT_MAX_RESPONSE_BYTES: usize = 10_485_760; // 10 MiB

/// Header for iterative-router loop prevention.
///
/// Re-exported from core where [`FrameworkHeaders::set_depth`]
/// uses it for injection.
///
/// [`FrameworkHeaders::set_depth`]: praxis_core::subrequest::FrameworkHeaders::set_depth
#[cfg(feature = "iterative-request-router")]
pub(crate) use praxis_core::subrequest::DEPTH_HEADER;

// -----------------------------------------------------------------------------
// Types
// -----------------------------------------------------------------------------

/// Per-request accumulator for state that persists across
/// iterations of the iterative request router.
///
/// Step chain filters can access this via
/// `ctx.extensions.get::<IterationState>()` to read the
/// previous response and accumulated cross-step data.
#[derive(Clone, Debug)]
pub struct IterationState {
    /// The original client request, preserved for reference.
    pub original_request: SubRequest,

    /// The most recent sub-request response.
    pub previous_response: Option<SubResponse>,

    /// Named data accumulator for cross-step state (e.g.,
    /// tool results, conversation history).
    pub accumulator: HashMap<String, Bytes>,

    /// Current iteration count (zero-indexed).
    pub(crate) iteration: u32,

    /// Maximum allowed iterations.
    pub(crate) max_iterations: u32,

    /// Overall deadline for the entire loop.
    pub(crate) deadline: std::time::Instant,

    /// Maximum response body bytes per sub-request.
    pub(crate) max_response_bytes: usize,

    /// Current iterative depth for loop prevention.
    pub(crate) depth: u8,
}

impl IterationState {
    /// Current iteration count, starting at zero.
    #[must_use]
    pub fn iteration(&self) -> u32 {
        self.iteration
    }

    /// Maximum iterations configured for this router.
    #[must_use]
    pub fn max_iterations(&self) -> u32 {
        self.max_iterations
    }

    /// Overall deadline shared by every step.
    #[must_use]
    pub fn deadline(&self) -> std::time::Instant {
        self.deadline
    }

    /// Maximum buffered response bytes per step.
    #[must_use]
    pub fn max_response_bytes(&self) -> usize {
        self.max_response_bytes
    }

    /// Current nesting depth used for loop prevention.
    #[must_use]
    pub fn depth(&self) -> u8 {
        self.depth
    }

    /// Approximate bytes retained by the framework-owned iteration state.
    ///
    /// Counts request and response metadata, bodies, and accumulator
    /// entries. Container allocation overhead is intentionally excluded;
    /// configured limits bound attacker-controlled payload bytes.
    #[must_use]
    pub fn retained_bytes(&self) -> usize {
        subrequest_bytes(&self.original_request)
            .saturating_add(self.previous_response.as_ref().map_or(0, subresponse_bytes))
            .saturating_add(
                self.accumulator
                    .iter()
                    .map(|(key, value)| key.len().saturating_add(value.len()))
                    .fold(0, usize::saturating_add),
            )
    }
}

/// Replacement body for the next iterative-router step.
///
/// External step filters can insert this into
/// [`HttpFilterContext::extensions`] to replace the body inherited
/// from the current step.
///
/// [`HttpFilterContext::extensions`]: crate::HttpFilterContext::extensions
#[derive(Clone, Debug)]
pub struct NextIterationBody(pub Bytes);

/// Approximate retained bytes for one request snapshot.
fn subrequest_bytes(request: &SubRequest) -> usize {
    request
        .method
        .as_str()
        .len()
        .saturating_add(
            request
                .uri
                .path_and_query()
                .map_or(0, |path_and_query| path_and_query.as_str().len()),
        )
        .saturating_add(header_bytes(&request.headers))
        .saturating_add(request.body.len())
}

/// Approximate retained bytes for one response snapshot.
fn subresponse_bytes(response: &SubResponse) -> usize {
    header_bytes(&response.headers).saturating_add(response.body.len())
}

/// Bytes retained by header names and values.
fn header_bytes(headers: &HeaderMap) -> usize {
    headers
        .iter()
        .map(|(name, value)| name.as_str().len().saturating_add(value.as_bytes().len()))
        .fold(0, usize::saturating_add)
}

/// Returns the default maximum response body size for sub-requests.
#[cfg(feature = "iterative-request-router")]
pub(crate) fn default_max_response_bytes() -> usize {
    DEFAULT_MAX_RESPONSE_BYTES
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::unwrap_used, reason = "tests")]
mod tests {
    use std::time::Duration;

    use super::*;

    #[cfg(feature = "iterative-request-router")]
    #[test]
    fn iteration_state_default_depth() {
        let state = IterationState {
            original_request: SubRequest {
                method: http::Method::GET,
                uri: "/".parse().unwrap(),
                headers: HeaderMap::new(),
                body: Bytes::new(),
            },
            previous_response: None,
            accumulator: HashMap::new(),
            iteration: 0,
            max_iterations: 10,
            deadline: std::time::Instant::now() + Duration::from_secs(30),
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            depth: 0,
        };
        assert_eq!(state.depth, 0, "initial depth should be zero");
        assert_eq!(state.iteration, 0, "initial iteration should be zero");
    }

    #[cfg(feature = "iterative-request-router")]
    #[test]
    fn default_max_response_bytes_is_10_mib() {
        assert_eq!(default_max_response_bytes(), 10_485_760, "default max should be 10 MiB");
    }

    #[test]
    fn retained_bytes_counts_payloads_headers_and_accumulator() {
        let mut headers = HeaderMap::new();
        headers.insert("x-test", "value".parse().unwrap());
        let mut accumulator = HashMap::new();
        accumulator.insert("key".to_owned(), Bytes::from_static(b"data"));
        let state = IterationState {
            original_request: SubRequest {
                method: http::Method::POST,
                uri: "/path".parse().unwrap(),
                headers,
                body: Bytes::from_static(b"request"),
            },
            previous_response: Some(SubResponse {
                version: http::Version::HTTP_11,
                status: 200,
                headers: HeaderMap::new(),
                body: Bytes::from_static(b"response"),
                trailers: None,
            }),
            accumulator,
            iteration: 1,
            max_iterations: 10,
            deadline: std::time::Instant::now() + Duration::from_secs(1),
            max_response_bytes: 1024,
            depth: 0,
        };

        assert_eq!(state.retained_bytes(), 42, "all retained payloads should be counted");
    }

    /// A body owner that makes release of the last Bytes reference observable.
    struct TrackedBody {
        bytes: Vec<u8>,
        drops: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl AsRef<[u8]> for TrackedBody {
        fn as_ref(&self) -> &[u8] {
            &self.bytes
        }
    }

    impl Drop for TrackedBody {
        fn drop(&mut self) {
            self.drops.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    fn tracked_body(length: usize, drops: &std::sync::Arc<std::sync::atomic::AtomicUsize>) -> Bytes {
        Bytes::from_owner(TrackedBody {
            bytes: vec![7; length],
            drops: std::sync::Arc::clone(drops),
        })
    }

    /// Construct an iteration with duplicate request headers and a previous body.
    fn iteration_with_history(original: Bytes, previous: Bytes) -> IterationState {
        let mut headers = HeaderMap::new();
        headers.append("x-key", "a".parse().unwrap());
        headers.append("x-key", "bc".parse().unwrap());
        IterationState {
            original_request: SubRequest {
                method: http::Method::POST,
                uri: "/a?b=1".parse().unwrap(),
                headers,
                body: original,
            },
            previous_response: Some(SubResponse {
                version: http::Version::HTTP_11,
                status: 200,
                headers: HeaderMap::new(),
                body: previous,
                trailers: None,
            }),
            accumulator: HashMap::new(),
            iteration: 1,
            max_iterations: 3,
            deadline: std::time::Instant::now() + Duration::from_secs(1),
            max_response_bytes: 1024,
            depth: 0,
        }
    }

    /// Replacing the previous response releases its owner and updates accounting.
    fn replace_history_response(state: &mut IterationState, drops: &std::sync::atomic::AtomicUsize) {
        state.previous_response = Some(SubResponse {
            version: http::Version::HTTP_11,
            status: 200,
            headers: HeaderMap::new(),
            body: Bytes::from_static(b"new"),
            trailers: None,
        });
        assert_eq!(
            drops.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "replaced response must be released"
        );
        assert_eq!(state.retained_bytes(), 4 + 6 + 6 + 7 + 11 + 3 + 3 + 13);
    }

    /// The original body stays live until the whole iteration is dropped.
    fn assert_original_lifetime(state: IterationState, drops: &std::sync::atomic::AtomicUsize) {
        assert_eq!(
            drops.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "original remains available for later steps"
        );
        drop(state);
        assert_eq!(
            drops.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "request exit releases original body"
        );
    }

    #[test]
    fn replacing_history_counts_current_state_and_releases_old_bodies() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        let original = Arc::new(AtomicUsize::new(0));
        let old_response = Arc::new(AtomicUsize::new(0));
        let replacement = Arc::new(AtomicUsize::new(0));
        let mut state = iteration_with_history(tracked_body(11, &original), tracked_body(7, &old_response));
        // POST + URI + both header entries + original + previous response.
        assert_eq!(state.retained_bytes(), 4 + 6 + 6 + 7 + 11 + 7);
        state
            .accumulator
            .insert("key".to_owned(), tracked_body(13, &replacement));
        assert_eq!(state.retained_bytes(), 4 + 6 + 6 + 7 + 11 + 7 + 3 + 13);
        replace_history_response(&mut state, &old_response);
        state.accumulator.remove("key");
        assert_eq!(
            replacement.load(Ordering::SeqCst),
            1,
            "removed history must be released"
        );
        assert_original_lifetime(state, &original);
    }

    #[test]
    #[allow(clippy::too_many_lines, reason = "comprehensive clone verification")]
    fn iteration_state_clone_with_populated_fields() {
        let mut accumulator = HashMap::new();
        accumulator.insert("key".to_owned(), Bytes::from_static(b"value"));

        let prev = SubResponse {
            version: http::Version::HTTP_11,
            status: 200,
            headers: {
                let mut h = HeaderMap::new();
                h.insert("content-type", "application/json".parse().unwrap());
                h
            },
            body: Bytes::from_static(b"previous response body"),
            trailers: None,
        };

        let state = IterationState {
            original_request: SubRequest {
                method: http::Method::POST,
                uri: "/v1/chat".parse().unwrap(),
                headers: HeaderMap::new(),
                body: Bytes::from_static(b"original body"),
            },
            previous_response: Some(prev),
            accumulator,
            iteration: 3,
            max_iterations: 10,
            deadline: std::time::Instant::now() + Duration::from_secs(30),
            max_response_bytes: 1024,
            depth: 2,
        };

        let cloned = state.clone();
        assert_eq!(cloned.iteration, 3, "iteration should survive clone");
        assert_eq!(cloned.depth, 2, "depth should survive clone");
        assert_eq!(
            cloned.max_response_bytes, 1024,
            "max_response_bytes should survive clone"
        );
        assert!(
            cloned.previous_response.is_some(),
            "previous_response should survive clone"
        );
        assert_eq!(
            cloned.previous_response.as_ref().unwrap().body,
            Bytes::from_static(b"previous response body"),
            "previous response body should survive clone"
        );
        assert_eq!(
            cloned.accumulator.get("key").unwrap(),
            &Bytes::from_static(b"value"),
            "accumulator entry should survive clone"
        );
        assert_eq!(
            cloned.original_request.body,
            Bytes::from_static(b"original body"),
            "original request body should survive clone"
        );
    }

    #[test]
    fn accessor_methods_expose_loop_state() {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let state = IterationState {
            original_request: SubRequest {
                method: http::Method::GET,
                uri: "/".parse().unwrap(),
                headers: HeaderMap::new(),
                body: Bytes::new(),
            },
            previous_response: None,
            accumulator: HashMap::new(),
            iteration: 3,
            max_iterations: 9,
            deadline,
            max_response_bytes: 2048,
            depth: 2,
        };

        assert_eq!(state.iteration(), 3, "iteration accessor must expose the count");
        assert_eq!(
            state.max_iterations(),
            9,
            "max_iterations accessor must expose the limit"
        );
        assert_eq!(state.deadline(), deadline, "deadline accessor must expose the instant");
        assert_eq!(
            state.max_response_bytes(),
            2048,
            "max_response_bytes accessor must expose the cap"
        );
        assert_eq!(state.depth(), 2, "depth accessor must expose the nesting level");
    }
}
