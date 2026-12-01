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
