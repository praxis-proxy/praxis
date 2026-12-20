// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

#![forbid(unsafe_code)]

//! Criterion benchmarks for `json_body` request rewrites and response removal.
//!
//! Run:
//! ```console
//! cargo bench -p praxis-tests-benches --bench json_body
//! cargo bench -p praxis-tests-benches --bench json_body -- spread/256kiB
//! cargo bench -p praxis-tests-benches --bench json_body -- json_body_response_remove
//! ```
//!
//! Request cases apply several tokenizer operations to chat completion bodies.
//! Response cases time the filter's end-of-stream hook on a buffered 64 KiB
//! body containing one long string, 900 records, or a dense numeric array.
//! Both inputs for each shape yield the same padded response with `/tag` absent.

#![allow(
    clippy::as_conversions,
    clippy::min_ident_chars,
    clippy::missing_docs_in_private_items,
    reason = "benchmarks"
)]

#[expect(
    clippy::too_many_lines,
    reason = "the shared context fixture enumerates all filter context fields"
)]
mod common;
mod json_body_workload;

use std::hint::black_box;

use bytes::Bytes;
use common::{bench_runtime, make_ctx, make_request};
use criterion::{BatchSize, BenchmarkId, Criterion, Throughput, criterion_group};
use json_body_workload::{BODY_SIZES, BodyLayout, body_for_layout, tokenizer_apply};
use praxis_filter::{FilterAction, builtins::JsonBodyFilter};
use serde_json::json;

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Input and output size for every response shape.
const RESPONSE_BYTES: usize = 65_536; // 64 KiB

// -----------------------------------------------------------------------------
// Benchmarks
// -----------------------------------------------------------------------------

criterion_group!(
    benches,
    bench_json_body_tokenizer,
    bench_json_body_tokenizer_spread,
    bench_response_remove
);

fn main() {
    benches();
}

fn bench_json_body_tokenizer(c: &mut Criterion) {
    bench_layout(c, "json_body_tokenizer", BodyLayout::Prefix, tokenizer_apply);
}

fn bench_json_body_tokenizer_spread(c: &mut Criterion) {
    bench_layout(c, "json_body_tokenizer_spread", BodyLayout::Spread, tokenizer_apply);
}

fn bench_layout<F>(c: &mut Criterion, group_name: &str, layout: BodyLayout, mut apply: F)
where
    F: FnMut(&[u8]) -> Vec<u8>,
{
    let mut group = c.benchmark_group(group_name);
    for &(label, _) in BODY_SIZES {
        let body = body_for_layout(layout, label);
        group.throughput(Throughput::Bytes(body.len() as u64));
        group.bench_with_input(BenchmarkId::from_parameter(label), &body, |b, body| {
            b.iter(|| black_box(apply(black_box(body))));
        });
    }
    group.finish();
}

/// Isolate one response removal with the target present or already absent.
#[expect(
    clippy::expect_used,
    reason = "invalid benchmark setup or filter errors must fail the run"
)]
fn bench_response_remove(criterion: &mut Criterion) {
    let runtime = bench_runtime();
    let request = make_request("/");
    let config = serde_yaml::from_str("response_remove: [/tag]").expect("valid removal configuration");
    let filter = JsonBodyFilter::from_config(&config).expect("valid response filter");
    let filter = filter.as_ref();
    let mut group = criterion.benchmark_group("json_body_response_remove");

    for (shape, records) in response_shapes() {
        let (tagged, redacted) = response_bodies(records);
        for (case, input) in [("present", &tagged), ("absent", &redacted)] {
            let setup = || (make_ctx(&request), Some(input.clone()));
            let remove = |(mut ctx, mut body)| async move {
                let action = filter
                    .on_response_body(&mut ctx, &mut body, true)
                    .await
                    .expect("valid JSON");
                // Criterion drops the context and output after stopping the timer.
                (action, body, ctx)
            };

            let (action, body, _ctx) = runtime.block_on(remove(setup()));
            assert!(matches!(action, FilterAction::BodyDone), "{shape}/{case} skipped");
            assert!(body.as_ref() == Some(&redacted), "{shape}/{case} wrong bytes");

            group.throughput(Throughput::Bytes(u64::try_from(input.len()).expect("size fits u64")));
            group.bench_function(BenchmarkId::new(shape, case), |bencher| {
                bencher
                    .to_async(&runtime)
                    .iter_batched(setup, remove, BatchSize::PerIteration);
            });
        }
    }
    group.finish();
}

// -----------------------------------------------------------------------------
// Benchmark Utilities
// -----------------------------------------------------------------------------

/// Dense arrays isolate the per-value cost of scanning integers and fractions.
fn response_shapes() -> [(&'static str, Option<serde_json::Value>); 4] {
    let records: Vec<_> = (0_usize..900)
        .map(|id| json!({"active": id.is_multiple_of(2), "id": id, "value": "a\"é".repeat(3)}))
        .collect();
    [
        ("string_64KiB", None),
        ("records_900_64KiB", Some(json!(records))),
        ("zeros_64KiB", Some(json!(vec![0; 32_725]))),
        ("decimals_64KiB", Some(json!([-0.34567, 0.45678].repeat(3_850)))),
    ]
}

/// Generate tagged JSON and its independently redacted, length-preserving counterpart.
#[expect(
    clippy::expect_used,
    reason = "the fixture must contain a padding field and fit in 64 KiB"
)]
fn response_bodies(records: Option<serde_json::Value>) -> (Bytes, Bytes) {
    let mut response = match records {
        None => json!({"pad": "", "tag": "private-fixture"}),
        Some(records) => json!({"pad": "", "records": records, "tag": "private-fixture"}),
    };
    let pad = RESPONSE_BYTES
        .checked_sub(response.to_string().len())
        .expect("records fit");
    *response.get_mut("pad").expect("pad field") = json!("k".repeat(pad));
    let tagged = Bytes::from(response.to_string());
    assert_eq!(tagged.len(), RESPONSE_BYTES, "tagged response must be 64 KiB");

    let tag = response.as_object_mut().and_then(|fields| fields.remove("tag"));
    assert_eq!(tag, Some(json!("private-fixture")), "expected the target field");
    let mut redacted = response.to_string().into_bytes();
    redacted.resize(RESPONSE_BYTES, b' ');
    (tagged, Bytes::from(redacted))
}
