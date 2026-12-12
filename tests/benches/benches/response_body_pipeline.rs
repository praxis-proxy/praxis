// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

#![forbid(unsafe_code)]

//! Criterion benchmark for the response-body filter pipeline.
//!
//! Throughput is reported per chunk. Each benchmark reuses one context and
//! one runtime, so results cover steady-state per-chunk dispatch, not
//! per-request or runtime setup.
//!
//! Run:
//! ```console
//! cargo bench -p praxis-tests-benches --bench response_body_pipeline -- --quick
//! ```

#![expect(clippy::min_ident_chars, clippy::expect_used, reason = "benchmarks")]

#[expect(
    clippy::too_many_lines,
    reason = "the shared context fixture enumerates all filter context fields"
)]
mod common;
mod response_body_workload;

use std::hint::black_box;

use common::{bench_runtime, make_request};
use criterion::{
    BenchmarkGroup, BenchmarkId, Criterion, Throughput, criterion_group, criterion_main, measurement::WallTime,
};
use praxis_filter::{FilterPipeline, HttpFilterContext};
use response_body_workload::{
    CHUNK_COUNTS, NO_CONDITIONS, READ_ONLY, SHAPES, STATUS_CONDITION, build_pipeline, ok_response, response_ctx,
    run_eos_only, run_stream,
};
use tokio::runtime::Runtime;

criterion_group!(benches, bench_stream, bench_eos_only, bench_needs_response_body_gate);
criterion_main!(benches);

/// Stream chunks through each pipeline shape and through one probe gated by
/// a matching response condition, all in one group so the summary covers every case.
fn bench_stream(c: &mut Criterion) {
    let runtime = bench_runtime();
    let request = make_request("/");
    let mut response = ok_response();
    let mut group = c.benchmark_group("response_body_stream");
    for (label, probes) in SHAPES {
        let pipeline = build_pipeline(probes, NO_CONDITIONS);
        let mut ctx = response_ctx(&pipeline, &request);
        bench_chunk_counts(&mut group, &runtime, label, &pipeline, &mut ctx);
    }
    let pipeline = build_pipeline(&[READ_ONLY], STATUS_CONDITION);
    let mut ctx = response_ctx(&pipeline, &request);
    ctx.response_header = Some(&mut response);
    bench_chunk_counts(
        &mut group,
        &runtime,
        "read_only_1_status_condition",
        &pipeline,
        &mut ctx,
    );
    group.finish();
}

/// Deliver a bodiless end of stream through each pipeline shape.
fn bench_eos_only(c: &mut Criterion) {
    let runtime = bench_runtime();
    let request = make_request("/");
    let mut group = c.benchmark_group("response_body_eos_only");
    for (label, probes) in SHAPES {
        let pipeline = build_pipeline(probes, NO_CONDITIONS);
        let mut ctx = response_ctx(&pipeline, &request);
        group.bench_function(label, |b| b.iter(|| run_eos_only(&runtime, &pipeline, &mut ctx)));
    }
    group.finish();
}

/// The protocol layer's per-chunk check that skips the pipeline when no
/// filter reads response bodies.
fn bench_needs_response_body_gate(c: &mut Criterion) {
    let pipeline = build_pipeline(&[], NO_CONDITIONS);
    let mut group = c.benchmark_group("response_body_gate");
    for chunks in CHUNK_COUNTS {
        group.throughput(Throughput::Elements(chunks));
        group.bench_function(BenchmarkId::new("none", chunks), |b| {
            b.iter(|| {
                for _ in 0..chunks {
                    black_box(black_box(&pipeline).body_capabilities().needs_response_body);
                }
            });
        });
    }
    group.finish();
}

/// Register one benchmark per chunk count for `pipeline`.
fn bench_chunk_counts(
    group: &mut BenchmarkGroup<'_, WallTime>,
    runtime: &Runtime,
    label: &str,
    pipeline: &FilterPipeline,
    ctx: &mut HttpFilterContext<'_>,
) {
    for chunks in CHUNK_COUNTS {
        group.throughput(Throughput::Elements(chunks));
        group.bench_function(BenchmarkId::new(label, chunks), |b| {
            b.iter(|| run_stream(runtime, pipeline, ctx, chunks));
        });
    }
}
