// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Shared fixtures for the response-body pipeline timing and heap benchmarks.
//!
//! Probes do no work, so results isolate pipeline iteration, trait dispatch,
//! and context bookkeeping from any real filter's body processing.

use std::{hint::black_box, sync::Arc};

use async_trait::async_trait;
use bytes::Bytes;
use http::{HeaderMap, StatusCode};
use praxis_filter::{
    BodyAccess, BodyRequirement, FailureMode, FilterAction, FilterEntry, FilterError, FilterFactory, FilterPipeline,
    FilterRegistry, HttpFilter, HttpFilterContext, HttpFilterFactory, Request, Response,
};
use tokio::runtime::Runtime;

use crate::common::{bench_runtime, make_ctx};

/// Registered name of the read-only probe.
pub(crate) const READ_ONLY: &str = "bench_read_only_probe";

/// Registered name of the read-write probe.
const READ_WRITE: &str = "bench_read_write_probe";

/// Pipeline shapes: a label and the probes it chains, in pipeline order.
pub(crate) const SHAPES: [(&str, &[&str]); 5] = [
    ("none", &[]),
    ("read_only_1", &[READ_ONLY]),
    ("read_write_1", &[READ_WRITE]),
    ("read_only_4", &[READ_ONLY; 4]),
    ("read_write_4", &[READ_WRITE; 4]),
];

/// Chunks per response: a single chunk, a short stream, and 20 MiB of chunks.
pub(crate) const CHUNK_COUNTS: [u64; 3] = [1, 64, 1280];

/// Filter entries with no response conditions.
pub(crate) const NO_CONDITIONS: &str = "[]";

/// A response condition that matches [`ok_response`], so the probe still runs
/// while the pipeline takes the header-borrowing path on every chunk.
pub(crate) const STATUS_CONDITION: &str = "- when:\n    status: [200]";

/// One 16 KiB chunk, shared so each body is a refcount-free static view.
static CHUNK: [u8; 16_384] = [b'x'; 16_384];

/// No-op response-body filter declaring the given access.
struct Probe {
    /// Access declared to the pipeline.
    access: BodyAccess,
}

#[async_trait]
impl HttpFilter for Probe {
    fn name(&self) -> &'static str {
        "bench_probe"
    }

    async fn on_request(&self, _ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        Ok(FilterAction::Continue)
    }

    fn response_body_access(&self) -> BodyAccess {
        self.access
    }

    async fn on_response_body(
        &self,
        _ctx: &mut HttpFilterContext<'_>,
        body: &mut Option<Bytes>,
        _end_of_stream: bool,
    ) -> Result<FilterAction, FilterError> {
        black_box(body);
        Ok(FilterAction::Continue)
    }
}

/// Build a pipeline chaining `probes`, each gated by `response_conditions` YAML.
pub(crate) fn build_pipeline(probes: &[&str], response_conditions: &str) -> FilterPipeline {
    let mut entries: Vec<FilterEntry> = probes
        .iter()
        .map(|probe| FilterEntry {
            branch_chains: None,
            filter_type: (*probe).into(),
            config: serde_yaml::Value::Null,
            conditions: vec![],
            name: None,
            response_conditions: serde_yaml::from_str(response_conditions).expect("valid response conditions"),
            failure_mode: FailureMode::default(),
        })
        .collect();
    FilterPipeline::build(&mut entries, &probe_registry()).expect("probe pipeline builds")
}

/// Built-in registry plus the read-only and read-write probes.
fn probe_registry() -> FilterRegistry {
    let mut registry = FilterRegistry::with_builtins();
    for (name, access) in [
        (READ_ONLY, BodyAccess::ReadOnly(BodyRequirement::Optional)),
        (READ_WRITE, BodyAccess::ReadWrite(BodyRequirement::Optional)),
    ] {
        let factory: HttpFilterFactory = Arc::new(move |_| Ok(Box::new(Probe { access })));
        registry
            .register(name, FilterFactory::Http(factory))
            .expect("probe names are unique");
    }
    registry
}

/// A `200 OK` response head with no headers.
pub(crate) fn ok_response() -> Response {
    Response {
        headers: HeaderMap::new(),
        status: StatusCode::OK,
    }
}

/// A context for `request` after the request phase has run through `pipeline`.
///
/// Response-body dispatch checks each filter's request-phase flag on proxied
/// responses, so the baseline must include that check.
pub(crate) fn response_ctx<'req>(pipeline: &FilterPipeline, request: &'req Request) -> HttpFilterContext<'req> {
    let mut ctx = make_ctx(request);
    let action = bench_runtime()
        .block_on(pipeline.execute_http_request(&mut ctx))
        .expect("probes never fail");
    assert!(matches!(action, FilterAction::Continue), "probes always continue");
    assert!(
        ctx.executed_filter_indices.iter().all(|ran| *ran),
        "every probe runs in the request phase"
    );
    ctx
}

/// Send `chunks` body chunks through the pipeline, ending the stream on the last.
///
/// One `block_on` drives the whole stream, so per-chunk results carry the
/// awaited hook dispatch and only a share of the runtime entry.
pub(crate) fn run_stream(runtime: &Runtime, pipeline: &FilterPipeline, ctx: &mut HttpFilterContext<'_>, chunks: u64) {
    runtime.block_on(async {
        for remaining in (0..chunks).rev() {
            let mut body = Some(Bytes::from_static(&CHUNK));
            let action = pipeline
                .execute_http_response_body(ctx, &mut body, remaining == 0)
                .await
                .expect("probes never fail");
            assert!(matches!(action, FilterAction::Continue), "probes always continue");
            black_box(body);
        }
    });
}

/// Deliver end of stream with no body, as for an empty response.
pub(crate) fn run_eos_only(runtime: &Runtime, pipeline: &FilterPipeline, ctx: &mut HttpFilterContext<'_>) {
    let mut body = None;
    let action = runtime
        .block_on(pipeline.execute_http_response_body(ctx, &mut body, true))
        .expect("probes never fail");
    assert!(matches!(action, FilterAction::Continue), "probes always continue");
}
