// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

#![forbid(unsafe_code)]

//! Criterion benchmarks for minting TLS interception leaves.
//!
//! Covers a mint with a P-256 and an RSA-2048 CA, then a leaf cache hit and
//! an unrelated task's spawn, idle (`intercept/idle`) and while a background
//! task keeps misses for new hosts signing with an RSA-2048 CA
//! (`intercept/under_mint_load`). Signing runs on the blocking pool, so the
//! loaded numbers should stay close to the idle ones.

#![expect(
    clippy::min_ident_chars,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "benchmarks"
)]

use std::{
    hint::black_box,
    num::NonZeroUsize,
    sync::Arc,
    time::{Duration, SystemTime},
};

use criterion::{Criterion, criterion_group, criterion_main};
use praxis_tls::{
    intercept::{InterceptCa, LeafCache, LeafMinter, TunnelHost},
    test_utils::intercept::{TestCaFlaw, TestCaKey, gen_intercept_ca},
};
use tokio::runtime::Runtime;

// -----------------------------------------------------------------------------
// Benchmarks
// -----------------------------------------------------------------------------

criterion_group!(benches, bench_mint, bench_cache);
criterion_main!(benches);

/// Misses the background task starts at once, in each round.
const BURST: usize = 32;

/// Sign one leaf on the calling thread.
fn bench_mint(c: &mut Criterion) {
    let mut group = c.benchmark_group("intercept/mint");
    let host = TunnelHost::parse("api.example.com").unwrap();
    for (label, key) in [("p256", TestCaKey::P256), ("rsa2048", TestCaKey::Rsa(2048))] {
        let minter = minter(key);
        group.bench_function(label, |b| {
            b.iter(|| black_box(minter.mint(black_box(&host), SystemTime::now()).unwrap()));
        });
    }
    group.finish();
}

/// A cache hit, and an unrelated task's spawn, first idle, then while misses
/// keep signing.
fn bench_cache(c: &mut Criterion) {
    let runtime = runtime();
    let cache = Arc::new(LeafCache::new(
        minter(TestCaKey::Rsa(2048)),
        NonZeroUsize::new(1_024).unwrap(),
    ));
    let hot = TunnelHost::parse("hot.example.com").unwrap();
    runtime.block_on(cache.get(&hot)).unwrap();
    measure(c, "intercept/idle", &runtime, &cache, &hot);
    let load = runtime.spawn(keep_minting(Arc::clone(&cache)));
    measure(c, "intercept/under_mint_load", &runtime, &cache, &hot);
    load.abort();
}

/// Time a hit for `hot`, and an unrelated task's spawn and join.
fn measure(c: &mut Criterion, name: &str, runtime: &Runtime, cache: &LeafCache, hot: &TunnelHost) {
    let mut group = c.benchmark_group(name);
    group.bench_function("cache_hit", |b| {
        b.to_async(runtime)
            .iter(|| async { black_box(cache.get(black_box(hot)).await.unwrap()) });
    });
    group.bench_function("unrelated_task", |b| {
        b.to_async(runtime)
            .iter(|| async { tokio::spawn(async { black_box(1_u8) }).await.unwrap() });
    });
    group.finish();
}

// -----------------------------------------------------------------------------
// Helpers
// -----------------------------------------------------------------------------

/// Two workers, so the background misses and the measured task can run at
/// once, as on a proxy's runtime.
fn runtime() -> Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

/// A minter over a fresh CA with the given key.
fn minter(key: TestCaKey) -> LeafMinter {
    praxis_tls::provider::install();
    let ca = gen_intercept_ca(key, TestCaFlaw::None);
    let loaded = InterceptCa::load(&ca.cert_path, &ca.key_path).unwrap();
    LeafMinter::new(loaded, Duration::from_secs(86_400)).unwrap()
}

/// Miss for [`BURST`] new hosts at a time, round after round.
async fn keep_minting(cache: Arc<LeafCache>) {
    for round in 0_u64.. {
        let mut misses = tokio::task::JoinSet::new();
        for index in 0..BURST {
            let cache = Arc::clone(&cache);
            let host = TunnelHost::parse(&format!("host-{round}-{index}.example.com")).expect("host");
            misses.spawn(async move { cache.get(&host).await.map(drop) });
        }
        misses.join_all().await;
    }
}
