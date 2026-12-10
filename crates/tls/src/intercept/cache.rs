// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! The leaf cache: one leaf per tunnel host, minted once per refresh.

use std::{
    num::NonZeroUsize,
    sync::{Arc, Mutex, PoisonError},
    time::SystemTime,
};

use lru::LruCache;
use rustls::sign::CertifiedKey;
use tokio::sync::{OnceCell, Semaphore};

use super::{LeafMinter, MintedLeaf, TunnelHost};
use crate::TlsError;

/// Most mints signing at once, so a burst of new hosts can't fill the
/// blocking pool.
const CONCURRENT_MINTS: usize = 4;

/// A host's cache slot: empty until its first mint succeeds.
type Slot = Arc<OnceCell<MintedLeaf>>;

/// Leaves by tunnel host, least recently used evicted first.
///
/// The lock is held only to find or replace a host's slot, never while
/// signing or across an `.await`:
///
/// - Concurrent misses for one host share one mint; requests for other hosts don't wait on it.
/// - A failed mint leaves the slot empty, so the next request retries it.
/// - A leaf past its refresh time gets a new, empty slot, once.
///
/// Refresh times are wall-clock (`SystemTime`), because a monotonic clock
/// stops while the host is suspended and would keep serving an expired leaf.
pub struct LeafCache {
    /// Signs on the blocking pool.
    minter: Arc<LeafMinter>,

    /// Slots by normalized host.
    slots: Mutex<LruCache<String, Slot>>,

    /// Bounds concurrent mints to [`CONCURRENT_MINTS`].
    mint_permits: Arc<Semaphore>,
}

impl LeafCache {
    /// A cache of at most `entries` hosts' leaves, minted by `minter`.
    #[must_use]
    pub fn new(minter: LeafMinter, entries: NonZeroUsize) -> Self {
        Self {
            minter: Arc::new(minter),
            slots: Mutex::new(LruCache::new(entries)),
            mint_permits: Arc::new(Semaphore::new(CONCURRENT_MINTS)),
        }
    }

    /// The minter, for the CA it signs with.
    #[must_use]
    pub fn minter(&self) -> &LeafMinter {
        &self.minter
    }

    /// The leaf for `host`, minted on a miss or once its refresh time has
    /// passed.
    ///
    /// # Errors
    ///
    /// Returns [`TlsError::MintFailed`] when minting fails.
    pub async fn get(&self, host: &TunnelHost) -> Result<Arc<CertifiedKey>, TlsError> {
        let slot = self.slot(host.as_str(), SystemTime::now());
        let leaf = slot.get_or_try_init(|| self.mint(host)).await?;
        Ok(Arc::clone(&leaf.certified))
    }

    /// The slot for `key`, replaced when its leaf is due for refresh.
    fn slot(&self, key: &str, now: SystemTime) -> Slot {
        let mut slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        let slot = slots.get_or_insert_mut_ref(key, Slot::default);
        if slot.get().is_some_and(|leaf| leaf.refresh_at <= now) {
            *slot = Slot::default();
        }
        let current = Arc::clone(slot);
        drop(slots);
        current
    }

    /// Mint on the blocking pool, holding a permit until signing ends, even
    /// if the request that asked goes away.
    async fn mint(&self, host: &TunnelHost) -> Result<MintedLeaf, TlsError> {
        let failed = |detail: String| TlsError::MintFailed {
            host: host.as_str().to_owned(),
            detail,
        };
        let permit = Arc::clone(&self.mint_permits)
            .acquire_owned()
            .await
            .map_err(|err| failed(err.to_string()))?;
        let minter = Arc::clone(&self.minter);
        let target = host.clone();
        tokio::task::spawn_blocking(move || {
            let leaf = minter.mint(&target, SystemTime::now());
            drop(permit);
            leaf
        })
        .await
        .map_err(|err| failed(err.to_string()))?
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::expect_used, reason = "tests")]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::{
        intercept::InterceptCa,
        test_utils::intercept::{TestCaFlaw, TestCaKey, gen_intercept_ca},
    };

    /// A cache of `entries` leaves served for `validity`.
    fn cache(validity: Duration, entries: usize) -> LeafCache {
        LeafCache::new(minter(validity, |_| {}), NonZeroUsize::new(entries).expect("non-zero"))
    }

    /// A minter over a fresh P-256 CA, after `adjust` has had the loaded CA.
    fn minter(validity: Duration, adjust: impl FnOnce(&mut InterceptCa)) -> LeafMinter {
        crate::test_utils::ensure_crypto_provider();
        let ca = gen_intercept_ca(TestCaKey::P256, TestCaFlaw::None);
        let mut loaded = InterceptCa::load(&ca.cert_path, &ca.key_path).expect("valid CA");
        adjust(&mut loaded);
        LeafMinter::new(loaded, validity).expect("minter")
    }

    /// A parsed host.
    fn host(name: &str) -> TunnelHost {
        TunnelHost::parse(name).expect("valid host")
    }

    /// The leaf for `name`.
    async fn leaf(cache: &LeafCache, name: &str) -> Arc<CertifiedKey> {
        cache.get(&host(name)).await.expect("mint")
    }

    #[tokio::test]
    async fn a_hit_returns_the_cached_leaf() {
        let cache = cache(Duration::from_secs(3_600), 8);
        let first = leaf(&cache, "api.example.com").await;
        assert!(Arc::ptr_eq(&first, &leaf(&cache, "api.example.com").await), "hit");
        assert!(
            Arc::ptr_eq(&first, &leaf(&cache, "API.Example.com.").await),
            "same host"
        );
        assert!(
            !Arc::ptr_eq(&first, &leaf(&cache, "www.example.com").await),
            "another host"
        );
    }

    #[tokio::test]
    async fn the_least_recently_used_host_is_evicted() {
        let cache = cache(Duration::from_secs(3_600), 2);
        let first = leaf(&cache, "a.example.com").await;
        let second = leaf(&cache, "b.example.com").await;
        assert!(
            Arc::ptr_eq(&first, &leaf(&cache, "a.example.com").await),
            "a is now newest"
        );
        leaf(&cache, "c.example.com").await;
        assert!(Arc::ptr_eq(&first, &leaf(&cache, "a.example.com").await), "a survives");
        assert!(
            !Arc::ptr_eq(&second, &leaf(&cache, "b.example.com").await),
            "b was evicted"
        );
    }

    #[tokio::test]
    async fn a_leaf_due_for_refresh_is_replaced_once() {
        let cache = cache(Duration::ZERO, 8);
        let first = leaf(&cache, "api.example.com").await;
        let now = SystemTime::now();
        let replaced = cache.slot("api.example.com", now);
        assert!(replaced.get().is_none(), "an expired leaf gets an empty slot");
        assert!(
            Arc::ptr_eq(&replaced, &cache.slot("api.example.com", now)),
            "replaced once"
        );
        assert!(
            !Arc::ptr_eq(&first, &leaf(&cache, "api.example.com").await),
            "minted again"
        );
    }

    #[tokio::test]
    async fn concurrent_misses_share_one_mint() {
        let cache = Arc::new(cache(Duration::from_secs(3_600), 8));
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..8 {
            let cache = Arc::clone(&cache);
            tasks.spawn(async move { leaf(&cache, "api.example.com").await });
        }
        let leaves = tasks.join_all().await;
        let first = leaves.first().expect("eight leaves");
        assert!(leaves.iter().all(|other| Arc::ptr_eq(first, other)), "one mint");
    }

    #[tokio::test]
    async fn a_pending_mint_does_not_hold_up_other_hosts() {
        let cache = cache(Duration::from_secs(3_600), 8);
        let stuck = cache.slot("stuck.example.com", SystemTime::now());
        let pending = tokio::spawn(async move {
            stuck.get_or_init(std::future::pending::<MintedLeaf>).await;
        });
        tokio::task::yield_now().await;
        let other = tokio::time::timeout(Duration::from_secs(10), cache.get(&host("api.example.com"))).await;
        assert!(other.is_ok_and(|leaf| leaf.is_ok()), "another host mints meanwhile");
        pending.abort();
    }

    #[tokio::test]
    async fn a_failed_mint_is_not_cached() {
        let expired = minter(Duration::from_secs(3_600), |ca| ca.not_after = 0);
        let cache = LeafCache::new(expired, NonZeroUsize::new(8).expect("non-zero"));
        for attempt in 0..2 {
            let failed = cache.get(&host("api.example.com")).await;
            assert!(matches!(failed, Err(TlsError::MintFailed { .. })), "attempt {attempt}");
            let slot = cache.slot("api.example.com", SystemTime::now());
            assert!(slot.get().is_none(), "the slot stays empty for a retry");
        }
    }
}
