// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

#![forbid(unsafe_code)]

//! Heap allocation baseline for the synchronous response-body filter pipeline.
//!
//! Each case runs once to warm the context, then profiles repeated streams,
//! so totals cover steady-state dispatch rather than one-time context growth.
//!
//! Run:
//! ```console
//! cargo bench -p praxis-tests-benches --bench response_body_pipeline_heap --features dhat-heap
//! ```

#![expect(clippy::print_stdout, clippy::expect_used, reason = "benchmarks")]

#[expect(
    clippy::too_many_lines,
    reason = "the shared context fixture enumerates all filter context fields"
)]
#[expect(dead_code, reason = "the response-body pipeline is synchronous and needs no runtime")]
mod common;
mod response_body_workload;

use common::{make_ctx, make_request};
use response_body_workload::{
    CHUNK_COUNTS, NO_CONDITIONS, READ_ONLY, SHAPES, STATUS_CONDITION, build_pipeline, ok_response, run_eos_only,
    run_stream,
};

/// Counts every allocation so the profiler can report heap totals.
#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

/// Streams profiled per case.
const STREAMS: u64 = 20;

fn main() {
    println!("shape\tchunks\tstreams\ttotal_blocks\ttotal_bytes\tmax_bytes");
    let request = make_request("/");
    for (label, probes) in SHAPES {
        let pipeline = build_pipeline(probes, NO_CONDITIONS);
        let mut ctx = make_ctx(&request);
        for chunks in CHUNK_COUNTS {
            profile(label, &chunks.to_string(), || run_stream(&pipeline, &mut ctx, chunks));
        }
        profile(label, "eos_only", || run_eos_only(&pipeline, &mut ctx));
    }
    let mut response = ok_response();
    let pipeline = build_pipeline(&[READ_ONLY], STATUS_CONDITION);
    let mut ctx = make_ctx(&request);
    ctx.response_header = Some(&mut response);
    for chunks in CHUNK_COUNTS {
        profile("read_only_1_status_condition", &chunks.to_string(), || {
            run_stream(&pipeline, &mut ctx, chunks);
        });
    }
}

/// Warm `run` once, then print heap totals for [`STREAMS`] further runs.
fn profile(label: &str, chunks: &str, mut run: impl FnMut()) {
    run();
    let _profiler = dhat::Profiler::builder().testing().build();
    for _ in 0..STREAMS {
        run();
    }
    let stats = dhat::HeapStats::get();
    println!(
        "{label}\t{chunks}\t{STREAMS}\t{}\t{}\t{}",
        stats.total_blocks, stats.total_bytes, stats.max_bytes
    );
}
