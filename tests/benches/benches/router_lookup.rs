// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

#![forbid(unsafe_code)]

//! Criterion benchmarks for router path-prefix matching.

#![expect(
    clippy::min_ident_chars,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    reason = "benchmarks"
)]

mod common;

use std::hint::black_box;

use common::{bench_runtime, make_ctx, make_request};
use criterion::{BatchSize, BenchmarkId, Criterion, criterion_group, criterion_main};
use praxis_core::config::{PathMatch, Route};
use praxis_filter::{FilterAction, HttpFilter as _, RouterFilter};

// -----------------------------------------------------------------------------
// Benchmarks
// -----------------------------------------------------------------------------

criterion_group!(benches, bench_router_lookup, bench_lookup_scaling);
criterion_main!(benches);

/// Benchmark router lookup with varying table sizes and hit positions.
fn bench_router_lookup(c: &mut Criterion) {
    let rt = bench_runtime();

    let mut group = c.benchmark_group("router_lookup");

    for &n in &[10, 100, 500] {
        let router = RouterFilter::new(make_routes(n)).expect("valid routes");

        // Early hit (first route).
        group.bench_with_input(BenchmarkId::new("early_hit", n), &router, |b, router| {
            b.to_async(&rt).iter_batched(
                || make_request("/svc-0/data"),
                |req| async move {
                    let mut ctx = make_ctx(&req);
                    let _result = black_box(router.on_request(black_box(&mut ctx)).await.unwrap());
                },
                BatchSize::SmallInput,
            );
        });

        // Mid hit.
        let mid_path = format!("/svc-{}/data", n / 2);
        group.bench_with_input(BenchmarkId::new("mid_hit", n), &router, |b, router| {
            let p = mid_path.clone();
            b.to_async(&rt).iter_batched(
                || make_request(&p),
                |req| async move {
                    let mut ctx = make_ctx(&req);
                    let _result = black_box(router.on_request(black_box(&mut ctx)).await.unwrap());
                },
                BatchSize::SmallInput,
            );
        });

        // Fallback (no specific route matched).
        group.bench_with_input(BenchmarkId::new("fallback", n), &router, |b, router| {
            b.to_async(&rt).iter_batched(
                || make_request("/unknown"),
                |req| async move {
                    let mut ctx = make_ctx(&req);
                    let _result = black_box(router.on_request(black_box(&mut ctx)).await.unwrap());
                },
                BatchSize::SmallInput,
            );
        });
    }

    group.finish();
}

// -----------------------------------------------------------------------------
// Benchmark Utilities
// -----------------------------------------------------------------------------

/// Build a route table with `n` routes plus a catch-all.
fn make_routes(n: usize) -> Vec<Route> {
    let mut routes: Vec<Route> = (0..n)
        .map(|i| Route {
            path_match: PathMatch::Prefix {
                path_prefix: format!("/svc-{i}/"),
            },
            host: None,
            headers: None,
            cluster: format!("cluster-{i}").into(),
            retry_policy: None,
            hedge_policy: None,
        })
        .collect();

    routes.push(Route {
        path_match: PathMatch::Prefix {
            path_prefix: "/".to_owned(),
        },
        host: None,
        headers: None,
        cluster: "fallback".into(),
        retry_policy: None,
        hedge_policy: None,
    });

    routes
}

/// Exercise the production request hook with table construction and URI parsing outside the timer.
fn bench_lookup_scaling(c: &mut Criterion) {
    let rt = bench_runtime();
    let mut group = c.benchmark_group("router_lookup_scaling");
    for count in [4_usize, 4096, 16384] {
        let cohort = count.saturating_sub(3);
        let last = cohort.saturating_sub(1);
        let mut routes: Vec<_> = (0..cohort)
            .map(|index| scaling_prefix(format!("/svc-{index:05}")))
            .collect();
        // The sorted table has one longest route, two tied routes, then a fixed-width cohort.
        routes.extend([
            scaling_prefix("/unique-longest-prefix".to_owned()),
            scaling_prefix("/tied-prefix-one".to_owned()),
            scaling_prefix("/tied-prefix-two".to_owned()),
        ]);
        let router = RouterFilter::new(routes).expect("valid routes");
        let late = format!("/svc-{last:05}");
        for (case, prefix, hit) in [
            ("early", "/unique-longest-prefix", true),
            ("early_tied", "/tied-prefix-one", true),
            ("equal_length", "/svc-00000", true),
            ("late", late.as_str(), true),
            ("miss", "/absent", false),
        ] {
            let req = make_request(&format!("{prefix}/data"));
            let mut preflight_ctx = make_ctx(&req);
            let preflight_action = rt.block_on(router.on_request(&mut preflight_ctx)).unwrap();
            assert_eq!(
                preflight_ctx.cluster.as_deref(),
                hit.then_some(prefix),
                "{case} selected an unexpected cluster with {count} routes"
            );
            if hit {
                assert!(
                    matches!(preflight_action, FilterAction::Continue),
                    "{case} should continue with {count} routes"
                );
            } else {
                assert!(
                    matches!(preflight_action, FilterAction::Reject(rejection) if rejection.status == 404),
                    "{case} should return 404 with {count} routes"
                );
            }
            group.bench_function(BenchmarkId::new(case, count), |b| {
                b.to_async(&rt).iter(|| async {
                    let mut ctx = make_ctx(black_box(&req));
                    let action = router.on_request(&mut ctx).await.unwrap();
                    black_box((action, ctx.cluster))
                });
            });
        }
    }
    group.finish();
}

/// A prefix route without a catch-all or header constraints.
fn scaling_prefix(path_prefix: String) -> Route {
    Route {
        cluster: path_prefix.as_str().into(),
        path_match: PathMatch::Prefix { path_prefix },
        host: None,
        headers: None,
        retry_policy: None,
        hedge_policy: None,
    }
}
