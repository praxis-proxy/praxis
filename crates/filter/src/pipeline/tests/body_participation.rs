// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Request-scoped pre-read requirements and dispatch.

use super::*;
use crate::{
    BodyRequirement,
    test_utils::{make_filter_context, make_request},
};

/// Buffered reader with an invocation counter.
struct ScopedBuffer {
    /// Number of body-hook invocations across requests.
    calls: Arc<AtomicUsize>,
}

#[async_trait]
impl HttpFilter for ScopedBuffer {
    fn name(&self) -> &'static str {
        "scoped_buffer"
    }

    async fn on_request(&self, _: &mut crate::HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        Ok(FilterAction::Continue)
    }

    fn request_body_access(&self) -> BodyAccess {
        BodyAccess::ReadOnly(BodyRequirement::Required)
    }

    fn request_body_mode(&self) -> BodyMode {
        BodyMode::StreamBuffer { max_bytes: Some(128) }
    }

    fn needs_request_context(&self) -> bool {
        true
    }

    async fn on_request_body(
        &self,
        _: &mut crate::HttpFilterContext<'_>,
        _: &mut Option<Bytes>,
        _: bool,
    ) -> Result<FilterAction, FilterError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(FilterAction::Continue)
    }
}

#[test]
fn request_body_participation_preserves_transfer_and_buffer_limits() {
    let calls = Arc::new(AtomicUsize::new(0));
    let mut pipeline = make_pipeline_with_conditions(vec![(Box::new(ScopedBuffer { calls }), inspection_conditions())]);
    pipeline.apply_body_limits(Some(64), None, false).unwrap();
    for (method, path, expected) in [
        (
            Method::POST,
            "/inspect?query=1",
            BodyMode::StreamBuffer { max_bytes: Some(64) },
        ),
        (Method::GET, "/inspect", BodyMode::SizeLimit { max_bytes: 64 }),
        (Method::POST, "/other", BodyMode::SizeLimit { max_bytes: 64 }),
    ] {
        assert_eq!(pipeline.request_body_mode_for(&make_request(method, path)), expected);
    }
    pipeline.apply_body_limits(None, None, true).unwrap();
    assert_eq!(
        pipeline.request_body_mode_for(&make_request(Method::POST, "/other")),
        BodyMode::Stream
    );
}

#[tokio::test]
async fn request_body_participation_does_not_block_unrelated_opaque_upgrades() {
    let pipeline = make_pipeline_with_conditions(vec![(
        Box::new(ScopedBuffer {
            calls: Arc::new(AtomicUsize::new(0)),
        }),
        inspection_conditions(),
    )]);
    for (path, blocked) in [("/other", false), ("/inspect", true)] {
        let request = make_request(Method::POST, path);
        let mut ctx = make_filter_context(&request);
        FilterPipeline::mark_opaque_upgrade_requested(&mut ctx.extensions);
        let action = pipeline.execute_http_request(&mut ctx).await.unwrap();
        assert_eq!(matches!(action, FilterAction::Reject(_)), blocked);
    }
}

#[tokio::test]
async fn request_body_participation_skips_hooks_even_when_another_filter_buffers() {
    let scoped = Arc::new(AtomicUsize::new(0));
    let unscoped = Arc::new(AtomicUsize::new(0));
    let pipeline = make_pipeline_with_conditions(vec![
        (
            Box::new(ScopedBuffer {
                calls: Arc::clone(&scoped),
            }),
            inspection_conditions(),
        ),
        (
            Box::new(ScopedBuffer {
                calls: Arc::clone(&unscoped),
            }),
            vec![],
        ),
    ]);
    let request = make_request(Method::POST, "/other");
    assert_eq!(
        pipeline.request_body_mode_for(&request),
        BodyMode::StreamBuffer { max_bytes: Some(128) }
    );
    let mut ctx = make_filter_context(&request);
    let mut body = Some(Bytes::from_static(b"unmodified"));
    let action = pipeline
        .execute_http_request_body(&mut ctx, &mut body, true)
        .await
        .unwrap();
    assert!(matches!(action, FilterAction::Continue));
    assert_eq!(scoped.load(Ordering::SeqCst), 0);
    assert_eq!(unscoped.load(Ordering::SeqCst), 1);
    assert_eq!(body.as_deref(), Some(b"unmodified".as_slice()));
}

/// Existing operator conditions shared by the endpoint-scoped tests.
fn inspection_conditions() -> Vec<praxis_core::config::Condition> {
    serde_yaml::from_str("- when:\n    methods: [POST]\n    path: /inspect").unwrap()
}

#[test]
fn request_body_participation_keeps_static_adapter_inventory_conservative() {
    let pipeline = make_pipeline_with_conditions(vec![(
        Box::new(ScopedBuffer {
            calls: Arc::new(AtomicUsize::new(0)),
        }),
        inspection_conditions(),
    )]);
    assert_eq!(
        pipeline.body_capabilities().request_body_mode,
        BodyMode::StreamBuffer { max_bytes: Some(128) }
    );
    assert_eq!(
        pipeline.request_body_mode_for(&make_request(Method::GET, "/other")),
        BodyMode::Stream
    );
    assert_eq!(
        pipeline.request_body_mode_for(&make_request(Method::POST, "/inspect")),
        BodyMode::StreamBuffer { max_bytes: Some(128) }
    );
}

/// A post-selection writer with a small, endpoint-scoped buffer.
struct ScopedSelectedWriter(Arc<AtomicUsize>);

#[async_trait]
impl HttpFilter for ScopedSelectedWriter {
    fn name(&self) -> &'static str {
        "scoped_selected_writer"
    }

    async fn on_request(&self, _: &mut crate::HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        Ok(FilterAction::Continue)
    }

    fn selected_upstream_request_body_access(&self) -> BodyAccess {
        BodyAccess::ReadWrite(BodyRequirement::Required)
    }

    fn request_body_mode(&self) -> BodyMode {
        BodyMode::StreamBuffer { max_bytes: Some(128) }
    }

    async fn on_selected_upstream_request_body(
        &self,
        _: &mut crate::HttpFilterContext<'_>,
        body: &mut Option<Bytes>,
    ) -> Result<crate::SelectedUpstreamBodyOutcome, FilterError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        *body = Some(Bytes::from(vec![b'x'; 129]));
        Ok(crate::SelectedUpstreamBodyOutcome::Continue)
    }
}

#[tokio::test]
async fn request_body_participation_selected_writer_does_not_buffer_or_cap_other_paths() {
    let calls = Arc::new(AtomicUsize::new(0));
    let mut pipeline = make_pipeline_with_conditions(vec![(
        Box::new(ScopedSelectedWriter(Arc::clone(&calls))),
        inspection_conditions(),
    )]);
    pipeline.apply_body_limits(Some(512), None, false).unwrap();
    for (path, expected) in [
        ("/other", BodyMode::SizeLimit { max_bytes: 512 }),
        ("/inspect", BodyMode::StreamBuffer { max_bytes: Some(128) }),
    ] {
        let request = make_request(Method::POST, path);
        let mut ctx = make_filter_context(&request);
        ctx.request_body_mode = pipeline.request_body_mode_for(&request);
        assert_eq!(ctx.request_body_mode, expected);
        assert!(matches!(
            pipeline.execute_http_request(&mut ctx).await.unwrap(),
            FilterAction::Continue
        ));
        let mut body = Some(Bytes::from(vec![b'a'; 256]));
        let action = pipeline
            .execute_http_selected_upstream_request_body(&mut ctx, &mut body)
            .await
            .unwrap();
        if path == "/other" {
            assert!(matches!(action, FilterAction::Continue));
            assert_eq!(body.unwrap().as_ref(), &[b'a'; 256]);
            assert_eq!(calls.load(Ordering::SeqCst), 0);
        } else {
            assert!(matches!(action, FilterAction::Continue));
            assert_eq!(pipeline.request_body_limit(ctx.request_body_mode), 128);
            assert_eq!(
                body.unwrap().len(),
                129,
                "transport admission checks the adapted output"
            );
            assert_eq!(calls.load(Ordering::SeqCst), 1);
        }
    }
}

#[cfg(feature = "bound-upstream-request-body")]
/// A bound-phase reader, with no pre-read hook to mask fast-path mistakes.
struct ScopedBoundReader;

#[cfg(feature = "bound-upstream-request-body")]
#[async_trait]
impl HttpFilter for ScopedBoundReader {
    fn name(&self) -> &'static str {
        "scoped_bound_reader"
    }

    async fn on_request(&self, _: &mut crate::HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        Ok(FilterAction::Continue)
    }

    fn bound_upstream_request_body_access(&self) -> BodyAccess {
        BodyAccess::ReadOnly(BodyRequirement::Required)
    }

    fn request_body_mode(&self) -> BodyMode {
        BodyMode::StreamBuffer { max_bytes: Some(64) }
    }
}

#[cfg(feature = "bound-upstream-request-body")]
#[test]
fn request_body_participation_checks_bound_phase_even_without_pre_read_readers() {
    let pipeline = make_pipeline_with_conditions(vec![(Box::new(ScopedBoundReader), inspection_conditions())]);
    assert!(pipeline.request_body_filter_indices.is_empty());
    assert_eq!(
        pipeline.request_body_mode_for(&make_request(Method::POST, "/other")),
        BodyMode::Stream
    );
    assert_eq!(
        pipeline.request_body_mode_for(&make_request(Method::POST, "/inspect")),
        BodyMode::StreamBuffer { max_bytes: Some(64) }
    );
}
