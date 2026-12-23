// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

#![forbid(unsafe_code)]

//! Criterion benchmark for the `ratelimit.llm_output` usage scan on the
//! response hot path.
//!
//! One `policy` filter per pipeline, driven through a full request/response
//! exchange. Three configurations isolate the cost this adds:
//! `input_only_read_only` is the most a `body_access: read_only` operator
//! could run before the scan existed (`ratelimit.llm_input` only, so no
//! report is owed and no scan runs), `tokens_read_only` arms the
//! incremental scan on every chunk and reports at end of stream, and
//! `tokens_read_write` reports from the buffered body's full parse.
//! Throughput is bytes of response body per second, so the delta between
//! the first two is the scan's price on the streaming path.
//!
//! Run:
//! ```console
//! cargo bench -p praxis-tests-benches --features policy-builtins --bench usage_scan -- --quick
//! ```

#![expect(
    clippy::min_ident_chars,
    clippy::too_many_lines,
    clippy::expect_used,
    reason = "benchmarks"
)]

mod common;

use std::hint::black_box;

use common::{bench_runtime, make_ctx, make_request};
use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use praxis_filter::{
    BodyMode, FailureMode, FilterAction, FilterEntry, FilterError, FilterPipeline, FilterRegistry, Response,
};
use tokio::runtime::Runtime;

criterion_group!(benches, bench_usage_scan);
criterion_main!(benches);

// -----------------------------------------------------------------------------
// Fixtures
// -----------------------------------------------------------------------------

/// A token limiter bound to both LLM rate-limit hooks, as the example ships.
const TOKEN_LIMITER: &str = "engine_settings:
  dispatch: policy
plugins:
  - name: token-limit
    kind: ratelimit/limitador
    hooks: [ratelimit.llm_input, ratelimit.llm_output]
    config:
      namespace: usage-scan-tokens
      unit: tokens
      missing_usage_charge: 100
      bindings:
        model: llm.model.id
      limits:
        - max: 1000000000
          seconds: 3600
          variables: [model]
routes:
  - llm: \"*\"
    rate_limits: [token-limit]
";

/// The same limiter without `unit: tokens` and without the output hook: what
/// a `read_only` operator could run before the scan existed. No report is
/// ever owed, so the response path does no per-chunk work.
const INPUT_ONLY: &str = "engine_settings:
  dispatch: policy
plugins:
  - name: per-model
    kind: ratelimit/limitador
    hooks: [ratelimit.llm_input]
    config:
      namespace: usage-scan-input-only
      bindings:
        model: llm.model.id
      limits:
        - max: 1000000000
          seconds: 3600
          variables: [model]
routes:
  - llm: \"*\"
    rate_limits: [per-model]
";

/// A chat completion whose `usage` reports 60 tokens, padded to about
/// `content_len` bytes of content.
fn completion(content_len: usize) -> bytes::Bytes {
    let filler = "x".repeat(content_len);
    bytes::Bytes::from(format!(
        r#"{{"model":"m1","choices":[{{"message":{{"content":"{filler}"}}}}],"usage":{{"prompt_tokens":10,"completion_tokens":50,"total_tokens":60}}}}"#
    ))
}

/// An embeddings response whose `usage` reports 60 tokens, with `dimensions`
/// floats per vector: structured content, where the scan skips containers and
/// numbers rather than one long string.
fn embeddings(dimensions: usize) -> bytes::Bytes {
    let vector = (0..dimensions)
        .map(|index| format!("-0.{:08}", index.wrapping_mul(7_919) % 100_000_000))
        .collect::<Vec<_>>()
        .join(",");
    bytes::Bytes::from(format!(
        r#"{{"object":"list","data":[{{"object":"embedding","index":0,"embedding":[{vector}]}}],"model":"m1","usage":{{"prompt_tokens":10,"completion_tokens":50,"total_tokens":60}}}}"#
    ))
}

/// `body` split into `count` chunks of equal size (the last one shorter).
fn split_chunks(body: &bytes::Bytes, count: usize) -> Vec<bytes::Bytes> {
    let size = body.len().div_ceil(count);
    body.chunks(size).map(bytes::Bytes::copy_from_slice).collect()
}

// -----------------------------------------------------------------------------
// Benchmarks
// -----------------------------------------------------------------------------

/// Time a full request/response exchange per configuration, body size, and
/// chunk count.
fn bench_usage_scan(c: &mut Criterion) {
    let runtime = bench_runtime();
    let mut group = c.benchmark_group("usage_scan");
    let cases = [
        ("input_only_read_only", INPUT_ONLY, "read_only"),
        ("tokens_read_only", TOKEN_LIMITER, "read_only"),
        ("tokens_read_write", TOKEN_LIMITER, "read_write"),
    ];
    let bodies = [
        ("small", completion(8)),
        ("large", completion(65_400)),
        ("embeddings", embeddings(5_400)),
    ];
    let chunkings = [("1_chunk", 1_usize), ("16_chunks", 16_usize)];

    for (case, policy, body_access) in cases {
        let path = write_policy(case, policy);
        let pipeline = policy_pipeline(&path, body_access);
        for (body_label, body) in &bodies {
            for (chunk_label, count) in chunkings {
                let pieces = split_chunks(body, count);
                group.throughput(Throughput::Bytes(
                    u64::try_from(body.len()).expect("body length fits u64"),
                ));
                group.bench_with_input(
                    BenchmarkId::new(format!("{case}/{body_label}"), chunk_label),
                    &(body.clone(), pieces.clone()),
                    |b, (whole, pieces)| {
                        b.iter(|| one_exchange(&runtime, &pipeline, whole, pieces));
                    },
                );
            }
        }
    }
    group.finish();
}

/// One admitted inference request and its 2xx chunked response, the way the
/// protocol layer drives the pipeline for a single exchange: the merged
/// response body mode is applied to the context, and a buffered direction
/// freezes its accumulated body into the end-of-stream call, so filters see
/// one increment per chunk and the whole document at the end.
fn one_exchange(runtime: &Runtime, pipeline: &FilterPipeline, whole: &bytes::Bytes, pieces: &[bytes::Bytes]) {
    runtime.block_on(async {
        let mut request = make_request("/v1/chat/completions");
        request.method = Method::POST;
        request
            .headers
            .insert("content-type", HeaderValue::from_static("application/json"));
        let mut ctx = make_ctx(&request);
        expect_continue(&pipeline.execute_http_request(&mut ctx).await, "request head");
        let mut request_body = Some(bytes::Bytes::from_static(br#"{"model":"m1","messages":[]}"#));
        expect_continue(
            &pipeline
                .execute_http_request_body(&mut ctx, &mut request_body, true)
                .await,
            "request body",
        );

        let mut response = Response {
            headers: HeaderMap::new(),
            status: StatusCode::OK,
        };
        response
            .headers
            .insert("content-type", HeaderValue::from_static("application/json"));
        ctx.upstream_reached = true;
        ctx.response_header = Some(&mut response);
        ctx.response_body_mode = pipeline.body_capabilities().response_body_mode;
        expect_continue(&pipeline.execute_http_response(&mut ctx).await, "response head");

        let buffered = matches!(ctx.response_body_mode, BodyMode::StreamBuffer { .. });
        let (last, previous) = pieces.split_last().expect("the body has at least one chunk");
        for piece in previous {
            let mut chunk = Some(piece.clone());
            expect_continue(
                &pipeline.execute_http_response_body(&mut ctx, &mut chunk, false).await,
                "response body",
            );
            black_box(&chunk);
        }
        let mut chunk = Some(if buffered { whole.clone() } else { last.clone() });
        expect_continue(
            &pipeline.execute_http_response_body(&mut ctx, &mut chunk, true).await,
            "response body",
        );
        black_box(&chunk);
    });
}

/// Assert a pipeline phase continued; a denial would poison every following
/// iteration, so the benchmark stops instead of timing a 429 loop.
fn expect_continue(action: &Result<FilterAction, FilterError>, phase: &str) {
    assert!(
        matches!(action, Ok(FilterAction::Continue)),
        "{phase} must continue: {action:?}"
    );
}

// -----------------------------------------------------------------------------
// Setup
// -----------------------------------------------------------------------------

/// A one-filter `policy` pipeline over `policy_path` with `body_access`.
fn policy_pipeline(policy_path: &str, body_access: &str) -> FilterPipeline {
    let config = format!("config_path: {policy_path}\nbody_access: {body_access}\n");
    let mut entries = vec![FilterEntry {
        branch_chains: None,
        filter_type: "policy".into(),
        config: serde_yaml::from_str(&config).expect("valid policy entry"),
        conditions: vec![],
        name: None,
        response_conditions: serde_yaml::from_str("[]").expect("valid response conditions"),
        failure_mode: FailureMode::default(),
    }];
    FilterPipeline::build(&mut entries, &FilterRegistry::with_builtins()).expect("policy pipeline builds")
}

/// Write `policy` under the OS temp dir, named for this process and `case`.
fn write_policy(case: &str, policy: &str) -> String {
    let dir = std::env::temp_dir().join(format!("praxis-usage-scan-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create the bench temp dir");
    let path = dir.join(format!("{case}.yaml"));
    std::fs::write(&path, policy).expect("write the bench policy");
    path.to_str().expect("valid path").to_owned()
}
