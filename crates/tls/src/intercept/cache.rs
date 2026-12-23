// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! The leaf cache: one leaf per tunnel host, minted once per refresh.

use std::{
    num::NonZeroUsize,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::SystemTime,
};

use lru::LruCache;
use rustls::sign::CertifiedKey;
use tokio::sync::{OnceCell, OwnedSemaphorePermit, Semaphore, TryAcquireError};
use tracing::debug;

use super::{InterceptError, LeafMinter, MintedLeaf, TunnelHost};

/// Most mints signing at once, so a burst of new hosts can't fill the
/// blocking pool.
const CONCURRENT_MINTS: usize = 4;

/// Most mints waiting or signing at once. Past this a mint fails at once
/// rather than queue: with an RSA-2048 CA the queue drains in about 32 ms.
pub const MAX_PENDING_MINTS: usize = 256;

/// One mint of a host's leaf, shared by every request waiting on it.
type Slot = Arc<MintSlot>;

/// One mint of a host's leaf: its result, and the pending-mint permit a new
/// host's lookup reserved for it.
#[derive(Default)]
struct MintSlot {
    /// The mint's result, set once. A failure goes to every request already
    /// waiting, and the next lookup replaces the slot to mint again.
    result: OnceCell<Result<MintedLeaf, InterceptError>>,

    /// The permit a new host's lookup reserved, until the mint takes it and
    /// holds it through signing.
    reserved: Mutex<Option<OwnedSemaphorePermit>>,
}

/// Leaves by tunnel host, least recently used evicted first.
///
/// The lock is held only to look up or update a host's entry, never while
/// signing or across an `.await`:
///
/// - Concurrent misses for one host share one mint, its pending-mint permit and its result; requests for other hosts
///   don't wait on it.
/// - A mint runs in a task of its own, so it fills the cache even if the request that started it goes away.
/// - A failed mint fails the requests waiting on it and leaves nothing cached, so the next request mints again.
/// - A leaf past its refresh time is still served while one background mint replaces it, and a failed refresh is
///   retried by the next request. Only a host without a valid leaf waits for a mint.
/// - A leaf not yet valid, because the clock went back, is minted again.
/// - Past [`MAX_PENDING_MINTS`], a host that needs a mint fails at once, and a new host doesn't displace a cached one.
/// - A host outside the CA chain's name constraints fails at once, taking no entry.
///
/// Refresh times are wall-clock (`SystemTime`), because a monotonic clock
/// stops while the host is suspended and would keep serving an expired leaf.
pub struct LeafCache {
    /// Mints in tasks of their own.
    queue: MintQueue,

    /// Entries by normalized host.
    entries: Mutex<LruCache<String, Entry>>,
}

/// A host's leaves.
#[derive(Default)]
struct Entry {
    /// The newest mint: running, filled, or failed.
    current: Slot,

    /// The leaf `current` replaces, served while `current` mints.
    previous: Option<MintedLeaf>,

    /// Set while a background mint refreshes `current`.
    refreshing: Arc<AtomicBool>,
}

/// What a request finds in its host's entry.
enum Lookup {
    /// A leaf to serve.
    Hit(Arc<CertifiedKey>),

    /// A leaf to serve while the request refreshes the slot in the
    /// background, clearing the flag when the mint ends.
    Stale(Arc<CertifiedKey>, Slot, Arc<AtomicBool>),

    /// No valid leaf: the request waits for the slot's mint. A request that
    /// added the entry holds the reservation of the slot's permit.
    Miss(Slot, Option<Reservation>),
}

/// The hold a new host's request keeps on the permit reserved in its slot.
/// Dropped before a mint takes the permit, as when the request's runtime
/// shuts down first, it returns the permit, so the next mint takes its own.
struct Reservation(Slot);

/// Mints leaves on the blocking pool within the concurrency limits.
#[derive(Clone)]
struct MintQueue {
    /// Signs the leaves.
    minter: Arc<LeafMinter>,

    /// Held while signing: [`CONCURRENT_MINTS`] permits.
    signing: Arc<Semaphore>,

    /// Held from a mint's start to its end: [`MAX_PENDING_MINTS`] permits.
    pending: Arc<Semaphore>,
}

impl LeafCache {
    /// A cache of at most `entries` hosts' leaves, minted by `minter`.
    #[must_use]
    pub fn new(minter: LeafMinter, entries: NonZeroUsize) -> Self {
        Self {
            queue: MintQueue {
                minter: Arc::new(minter),
                signing: Arc::new(Semaphore::new(CONCURRENT_MINTS)),
                pending: Arc::new(Semaphore::new(MAX_PENDING_MINTS)),
            },
            entries: Mutex::new(LruCache::new(entries)),
        }
    }

    /// The minter, for the CA it signs with.
    #[must_use]
    pub fn minter(&self) -> &LeafMinter {
        &self.queue.minter
    }

    /// The leaf for `host`. A miss waits for a mint; a leaf past its refresh
    /// time is returned while its replacement mints in the background.
    ///
    /// # Errors
    ///
    /// Returns [`InterceptError::MintFailed`] when minting fails, or when
    /// [`MAX_PENDING_MINTS`] mints are already pending.
    pub async fn get(&self, host: &TunnelHost) -> Result<Arc<CertifiedKey>, InterceptError> {
        self.get_at(host, SystemTime::now()).await
    }

    /// [`get`](Self::get), as of `now`.
    async fn get_at(&self, host: &TunnelHost, now: SystemTime) -> Result<Arc<CertifiedKey>, InterceptError> {
        let lookup = self.lookup(host, now)?;
        match lookup {
            Lookup::Hit(cert) => Ok(cert),
            Lookup::Stale(cert, slot, refreshing) => {
                self.refresh(slot, host, refreshing);
                Ok(cert)
            },
            Lookup::Miss(slot, reservation) => tokio::spawn(self.queue.clone().fill(slot, host.clone(), reservation))
                .await
                .map_err(|err| InterceptError::MintFailed {
                    host: host.as_str().to_owned(),
                    detail: err.to_string(),
                })?,
        }
    }

    /// Look up `host`'s entry at `now`. A new host's entry is added only with
    /// a pending-mint permit for its first mint, taken under the lock, so a
    /// burst of new hosts displaces no more cached ones than can mint. The
    /// permit waits in the entry's slot for whichever request's task mints
    /// first, and the request that added the entry holds its reservation.
    fn lookup(&self, host: &TunnelHost, now: SystemTime) -> Result<Lookup, InterceptError> {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let lookup = if let Some(entry) = entries.get_mut(host.as_str()) {
            entry.lookup(now)
        } else {
            self.queue.minter.check_host(host)?;
            let permit = Arc::clone(&self.queue.pending)
                .try_acquire_owned()
                .map_err(|err| queue_full(host, &err))?;
            let entry = entries.get_or_insert_mut_ref(host.as_str(), || Entry::reserved(permit));
            let slot = Arc::clone(&entry.current);
            Lookup::Miss(Arc::clone(&slot), Some(Reservation(slot)))
        };
        drop(entries);
        Ok(lookup)
    }

    /// Mint `host`'s next leaf into `slot` in the background, then clear
    /// `refreshing` so the next request retries a failed refresh. The flag
    /// clears however the task ends, a panic or a shutdown included.
    fn refresh(&self, slot: Slot, host: &TunnelHost, refreshing: Arc<AtomicBool>) {
        let fill = self.queue.clone().fill(slot, host.clone(), None);
        let done = RefreshDone(refreshing);
        drop(tokio::spawn(async move {
            if let Err(err) = fill.await {
                debug!(%err, "refreshing a tunnel leaf failed; serving the previous one until it expires");
            }
            drop(done);
        }));
    }
}

impl MintSlot {
    /// The leaf, once a mint succeeds.
    fn leaf(&self) -> Option<&MintedLeaf> {
        self.result.get().and_then(|result| result.as_ref().ok())
    }

    /// Whether the slot's mint failed.
    fn failed(&self) -> bool {
        self.result.get().is_some_and(Result::is_err)
    }

    /// The permit reserved for the slot's mint, unless a mint took it.
    fn take_reserved(&self) -> Option<OwnedSemaphorePermit> {
        self.reserved.lock().unwrap_or_else(PoisonError::into_inner).take()
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        drop(self.0.take_reserved());
    }
}

impl Entry {
    /// A new host's entry, its first mint covered by `permit`.
    fn reserved(permit: OwnedSemaphorePermit) -> Self {
        Self {
            current: Arc::new(MintSlot {
                result: OnceCell::new(),
                reserved: Mutex::new(Some(permit)),
            }),
            ..Self::default()
        }
    }

    /// What a request at `now` gets. A leaf due for refresh moves to
    /// `previous` and is served until it expires; the first request to find
    /// no refresh running starts one. A failed mint's slot is replaced.
    fn lookup(&mut self, now: SystemTime) -> Lookup {
        if let Some(leaf) = self.current.leaf() {
            if leaf.fresh_at(now) {
                self.previous = None;
                return Lookup::Hit(Arc::clone(&leaf.certified));
            }
            self.previous = Some(leaf.clone());
            self.current = Slot::default();
        } else if self.current.failed() {
            self.current = Slot::default();
        }
        let stale = self
            .previous
            .as_ref()
            .filter(|leaf| leaf.valid_at(now))
            .map(|leaf| Arc::clone(&leaf.certified));
        let Some(stale) = stale else {
            self.previous = None;
            return Lookup::Miss(Arc::clone(&self.current), None);
        };
        if self.refreshing.swap(true, Ordering::AcqRel) {
            return Lookup::Hit(stale);
        }
        Lookup::Stale(stale, Arc::clone(&self.current), Arc::clone(&self.refreshing))
    }
}

impl MintQueue {
    /// Wait for `slot`'s one mint, running it unless another request's task
    /// already is, and return its result. A new host's request holds its
    /// `reservation` until then, returning the permit if it goes first.
    async fn fill(
        self,
        slot: Slot,
        host: TunnelHost,
        reservation: Option<Reservation>,
    ) -> Result<Arc<CertifiedKey>, InterceptError> {
        let result = slot
            .result
            .get_or_init(|| {
                let reserved = slot.take_reserved();
                self.mint(host, reserved)
            })
            .await;
        drop(reservation);
        result
            .as_ref()
            .map(|leaf| Arc::clone(&leaf.certified))
            .map_err(Clone::clone)
    }

    /// The pending-mint permit a mint holds: the one `reserved` for it, or a
    /// new one, failing at once when [`MAX_PENDING_MINTS`] mints are pending.
    fn pending_permit(
        &self,
        host: &TunnelHost,
        reserved: Option<OwnedSemaphorePermit>,
    ) -> Result<OwnedSemaphorePermit, InterceptError> {
        reserved.map_or_else(
            || {
                Arc::clone(&self.pending)
                    .try_acquire_owned()
                    .map_err(|err| queue_full(host, &err))
            },
            Ok,
        )
    }

    /// Mint on the blocking pool, holding a signing permit until signing
    /// ends and a [pending-mint permit](Self::pending_permit) until the mint
    /// ends.
    async fn mint(
        self,
        host: TunnelHost,
        reserved: Option<OwnedSemaphorePermit>,
    ) -> Result<MintedLeaf, InterceptError> {
        let failed = |detail: String| InterceptError::MintFailed {
            host: host.as_str().to_owned(),
            detail,
        };
        let pending = self.pending_permit(&host, reserved)?;
        let signing = self
            .signing
            .acquire_owned()
            .await
            .map_err(|err| failed(err.to_string()))?;
        let minter = self.minter;
        let target = host.clone();
        let leaf = tokio::task::spawn_blocking(move || {
            let leaf = minter.mint(&target, SystemTime::now());
            drop(signing);
            leaf
        })
        .await
        .map_err(|err| failed(err.to_string()));
        drop(pending);
        leaf?
    }
}

/// Clears a host's refresh flag when its refresh task ends or is dropped.
struct RefreshDone(Arc<AtomicBool>);

impl Drop for RefreshDone {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// The error for a mint the queue refused.
fn queue_full(host: &TunnelHost, err: &TryAcquireError) -> InterceptError {
    InterceptError::MintFailed {
        host: host.as_str().to_owned(),
        detail: format!("{MAX_PENDING_MINTS} certificates are already waiting to be minted ({err})"),
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(
    clippy::expect_used,
    clippy::significant_drop_tightening,
    reason = "tests, each holding its cache, whose entries can hold permits, to the end"
)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::{
        intercept::InterceptCa,
        test_utils::intercept::{TestCaFlaw, TestCaKey, gen_intercept_ca},
    };

    /// The validity the tests mint with.
    const HOUR: Duration = Duration::from_secs(3_600);

    /// How long a test waits for a background mint.
    const PATIENCE: Duration = Duration::from_secs(10);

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

    /// `name`'s newest minted leaf, without touching the LRU order.
    fn current(cache: &LeafCache, name: &str) -> Option<Arc<CertifiedKey>> {
        let entries = cache.entries.lock().expect("unpoisoned");
        entries
            .peek(name)
            .and_then(|entry| entry.current.leaf())
            .map(|leaf| Arc::clone(&leaf.certified))
    }

    /// Whether `name` has a refresh running.
    fn refreshing(cache: &LeafCache, name: &str) -> bool {
        let entries = cache.entries.lock().expect("unpoisoned");
        entries
            .peek(name)
            .is_some_and(|entry| entry.refreshing.load(Ordering::Acquire))
    }

    /// Wait until `done` holds.
    async fn wait_until(done: impl Fn() -> bool + Send + Sync) -> bool {
        tokio::time::timeout(PATIENCE, async {
            while !done() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .is_ok()
    }

    /// The slot a lookup waits on, if it is a miss.
    fn missed(lookup: Lookup) -> Option<Slot> {
        match lookup {
            Lookup::Miss(slot, _) => Some(slot),
            Lookup::Hit(_) | Lookup::Stale(..) => None,
        }
    }

    /// The slot and reservation of a new host's lookup.
    fn reserved(lookup: Lookup) -> Option<(Slot, Reservation)> {
        match lookup {
            Lookup::Miss(slot, Some(reservation)) => Some((slot, reservation)),
            Lookup::Miss(_, None) | Lookup::Hit(_) | Lookup::Stale(..) => None,
        }
    }

    /// Hold `count` pending-mint permits.
    fn hold(cache: &LeafCache, count: usize) -> Vec<tokio::sync::SemaphorePermit<'_>> {
        std::iter::repeat_with(|| cache.queue.pending.try_acquire().expect("a free permit"))
            .take(count)
            .collect()
    }

    #[tokio::test]
    async fn a_hit_returns_the_cached_leaf() {
        let cache = cache(HOUR, 8);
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
        let cache = cache(HOUR, 2);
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
    async fn a_leaf_due_for_refresh_is_served_while_its_replacement_mints() {
        let cache = cache(HOUR, 8);
        let api = host("api.example.com");
        let first = leaf(&cache, "api.example.com").await;
        let due = SystemTime::now()
            .checked_add(HOUR + Duration::from_secs(60))
            .expect("in range");
        let served = cache.get_at(&api, due).await.expect("served");
        assert!(Arc::ptr_eq(&first, &served), "the old leaf is served without waiting");
        let meanwhile = cache.lookup(&api, due).expect("lookup");
        assert!(
            matches!(&meanwhile, Lookup::Hit(cert) if Arc::ptr_eq(cert, &first)),
            "later requests get the old leaf too, without starting another refresh"
        );
        let landed = wait_until(|| {
            current(&cache, "api.example.com").is_some_and(|cert| !Arc::ptr_eq(&cert, &first))
                && !refreshing(&cache, "api.example.com")
        })
        .await;
        assert!(landed, "the background mint replaces the leaf");
        let refreshed = current(&cache, "api.example.com").expect("refreshed");
        assert!(
            Arc::ptr_eq(&refreshed, &leaf(&cache, "api.example.com").await),
            "and is served"
        );
    }

    #[tokio::test]
    async fn a_failed_refresh_is_retried_by_the_next_request() {
        let cache = cache(HOUR, 8);
        let api = host("api.example.com");
        let first = leaf(&cache, "api.example.com").await;
        let held = hold(&cache, MAX_PENDING_MINTS);
        let due = SystemTime::now()
            .checked_add(HOUR + Duration::from_secs(60))
            .expect("in range");
        let served = cache.get_at(&api, due).await.expect("served");
        assert!(Arc::ptr_eq(&first, &served), "a full queue still serves the old leaf");
        assert!(
            wait_until(|| !refreshing(&cache, "api.example.com")).await,
            "the refresh fails"
        );
        assert!(current(&cache, "api.example.com").is_none(), "and publishes nothing");
        drop(held);
        let retried = cache.get_at(&api, due).await.expect("served");
        assert!(Arc::ptr_eq(&first, &retried), "the next request gets the old leaf too");
        let replaced = wait_until(|| {
            current(&cache, "api.example.com").is_some_and(|cert| !Arc::ptr_eq(&cert, &first))
                && !refreshing(&cache, "api.example.com")
        })
        .await;
        assert!(replaced, "and its refresh publishes the replacement");
    }

    #[tokio::test]
    async fn an_expired_or_not_yet_valid_leaf_is_minted_again() {
        let cache = cache(HOUR, 8);
        let api = host("api.example.com");
        leaf(&cache, "api.example.com").await;
        let expired = SystemTime::now().checked_add(3 * HOUR).expect("in range");
        let earlier = SystemTime::now().checked_sub(2 * HOUR).expect("in range");
        for (when, label) in [(expired, "past its notAfter"), (earlier, "before its notBefore")] {
            leaf(&cache, "api.example.com").await;
            let slot = missed(cache.lookup(&api, when).expect("lookup")).expect("a miss");
            assert!(slot.leaf().is_none(), "{label}: requests wait for a new mint");
            let again = missed(cache.lookup(&api, when).expect("lookup")).expect("a miss");
            assert!(Arc::ptr_eq(&slot, &again), "{label}: replaced once");
        }
    }

    #[tokio::test]
    async fn an_abandoned_mint_still_fills_the_cache() {
        let cache = Arc::new(cache(HOUR, 8));
        let caller = {
            let cache = Arc::clone(&cache);
            tokio::spawn(async move { leaf(&cache, "api.example.com").await })
        };
        tokio::task::yield_now().await;
        caller.abort();
        let filled = wait_until(|| current(&cache, "api.example.com").is_some()).await;
        assert!(filled, "the mint finished without the request that started it");
    }

    #[tokio::test]
    async fn concurrent_misses_share_one_mint() {
        let cache = Arc::new(cache(HOUR, 8));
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
    async fn any_request_for_a_new_host_mints_with_its_reserved_permit() {
        let cache = cache(HOUR, 8);
        let api = host("api.example.com");
        let held = hold(&cache, MAX_PENDING_MINTS.saturating_sub(1));
        let now = SystemTime::now();
        let (first, reservation) =
            reserved(cache.lookup(&api, now).expect("the last permit")).expect("a new host's miss");
        let second = missed(cache.lookup(&api, now).expect("the same host")).expect("a miss");
        let minted = cache.queue.clone().fill(second, api.clone(), None).await;
        let minted =
            minted.expect("the second request's task, reaching the slot first, mints with the reserved permit");
        let first_fill = cache.queue.clone().fill(first, api, Some(reservation));
        let shared = first_fill.await.expect("the same leaf");
        assert!(Arc::ptr_eq(&minted, &shared), "one mint");
        assert_eq!(
            cache.queue.pending.available_permits(),
            1,
            "the reserved permit is returned"
        );
        drop(held);
    }

    #[tokio::test]
    async fn a_new_host_holds_one_pending_permit_while_it_mints() {
        let cache = cache(HOUR, 8);
        let api = host("api.example.com");
        let signers = u32::try_from(CONCURRENT_MINTS).expect("fits");
        let signing = cache
            .queue
            .signing
            .try_acquire_many(signers)
            .expect("every signing permit");
        let now = SystemTime::now();
        let (first, reservation) = reserved(cache.lookup(&api, now).expect("lookup")).expect("a new host's miss");
        let second = missed(cache.lookup(&api, now).expect("lookup")).expect("a miss");
        let minting = tokio::spawn(cache.queue.clone().fill(second, api.clone(), None));
        let started = wait_until(|| first.reserved.lock().expect("unpoisoned").is_none()).await;
        assert!(started, "the second request's task takes the reserved permit");
        assert_eq!(
            cache.queue.pending.available_permits(),
            MAX_PENDING_MINTS.saturating_sub(1),
            "one permit for the host while it waits to sign, not one per request"
        );
        drop(signing);
        let minted = minting.await.expect("joins").expect("mints");
        let shared = cache.queue.clone().fill(first, api, Some(reservation)).await;
        assert!(Arc::ptr_eq(&minted, &shared.expect("the same leaf")), "one mint");
        assert_eq!(
            cache.queue.pending.available_permits(),
            MAX_PENDING_MINTS,
            "the reserved permit is returned once the mint ends"
        );
    }

    #[tokio::test]
    async fn a_request_gone_before_its_mint_starts_returns_the_reserved_permit() {
        let cache = cache(HOUR, 8);
        let api = host("api.example.com");
        let now = SystemTime::now();
        let (slot, reservation) = reserved(cache.lookup(&api, now).expect("lookup")).expect("a new host's miss");
        drop(cache.queue.clone().fill(slot, api.clone(), Some(reservation)));
        assert_eq!(
            cache.queue.pending.available_permits(),
            MAX_PENDING_MINTS,
            "a request's task dropped before it runs, as by its runtime shutting down, returns the permit"
        );
        let signers = u32::try_from(CONCURRENT_MINTS).expect("fits");
        let signing = cache
            .queue
            .signing
            .try_acquire_many(signers)
            .expect("every signing permit");
        let again = missed(cache.lookup(&api, now).expect("lookup")).expect("a miss");
        let minting = tokio::spawn(cache.queue.clone().fill(again, api, None));
        let counted =
            wait_until(|| cache.queue.pending.available_permits() == MAX_PENDING_MINTS.saturating_sub(1)).await;
        assert!(counted, "the next request's mint takes a permit of its own");
        drop(signing);
        assert!(minting.await.expect("joins").is_ok(), "and mints");
    }

    #[tokio::test]
    async fn requests_waiting_on_a_failed_mint_share_its_failure() {
        let expired = minter(HOUR, |ca| ca.not_after = 0);
        let cache = LeafCache::new(expired, NonZeroUsize::new(8).expect("non-zero"));
        let api = host("api.example.com");
        let now = SystemTime::now();
        let (slot, reservation) = reserved(cache.lookup(&api, now).expect("lookup")).expect("a new host's miss");
        let waiting = missed(cache.lookup(&api, now).expect("lookup")).expect("a miss");
        let (first, second) = tokio::join!(
            cache
                .queue
                .clone()
                .fill(Arc::clone(&slot), api.clone(), Some(reservation)),
            cache.queue.clone().fill(waiting, api.clone(), None),
        );
        assert!(first.is_err() && second.is_err(), "both requests fail");
        assert!(
            slot.failed(),
            "with the failure of the slot's one mint, which neither retried"
        );
        let retry = missed(cache.lookup(&api, now).expect("lookup")).expect("a miss");
        assert!(
            !Arc::ptr_eq(&slot, &retry),
            "a later request mints again, in a new slot"
        );
    }

    #[tokio::test]
    async fn a_pending_mint_does_not_hold_up_other_hosts() {
        let cache = cache(HOUR, 8);
        let stuck = missed(
            cache
                .lookup(&host("stuck.example.com"), SystemTime::now())
                .expect("lookup"),
        )
        .expect("a miss");
        let pending = tokio::spawn(async move {
            stuck
                .result
                .get_or_init(std::future::pending::<Result<MintedLeaf, InterceptError>>)
                .await;
        });
        tokio::task::yield_now().await;
        let other = tokio::time::timeout(PATIENCE, cache.get(&host("api.example.com"))).await;
        assert!(other.is_ok_and(|leaf| leaf.is_ok()), "another host mints meanwhile");
        pending.abort();
    }

    #[tokio::test]
    async fn a_full_queue_fails_new_hosts_at_once_without_evicting() {
        let cache = cache(HOUR, 8);
        let cached = leaf(&cache, "api.example.com").await;
        let held = hold(&cache, MAX_PENDING_MINTS);
        let refused = cache.get(&host("new.example.com")).await;
        assert!(
            matches!(&refused, Err(InterceptError::MintFailed { detail, .. }) if detail.contains("already waiting")),
            "{refused:?}"
        );
        let added = cache.entries.lock().expect("unpoisoned").contains("new.example.com");
        assert!(!added, "a refused host takes no entry");
        assert!(
            Arc::ptr_eq(&cached, &leaf(&cache, "api.example.com").await),
            "hits still serve"
        );
        drop(held);
        assert!(cache.get(&host("new.example.com")).await.is_ok(), "then it mints");
    }

    #[tokio::test]
    async fn a_burst_of_new_hosts_displaces_only_as_many_as_can_mint() {
        let cache = cache(HOUR, 8);
        let hot: Vec<String> = (0..8).map(|index| format!("hot-{index}.example.com")).collect();
        for name in &hot {
            leaf(&cache, name).await;
        }
        let held = hold(&cache, MAX_PENDING_MINTS.saturating_sub(1));
        let now = SystemTime::now();
        let burst: Vec<_> = (0..5)
            .map(|index| cache.lookup(&host(&format!("new-{index}.example.com")), now))
            .collect();
        assert_eq!(
            burst.iter().filter(|lookup| lookup.is_ok()).count(),
            1,
            "every lookup lands before any mint task runs, as in a burst, and one permit was free"
        );
        let survivors = hot.iter().filter(|name| current(&cache, name).is_some()).count();
        assert_eq!(survivors, 7, "only the admitted host displaced a cached one");
        drop(held);
    }

    #[test]
    fn a_refresh_task_dropped_before_it_ends_clears_its_flag() {
        let flag = Arc::new(AtomicBool::new(true));
        let done = RefreshDone(Arc::clone(&flag));
        let task = async move {
            std::future::pending::<()>().await;
            drop(done);
        };
        drop(task);
        assert!(!flag.load(Ordering::Acquire), "the next request can refresh again");
    }

    #[tokio::test]
    async fn a_host_outside_the_name_constraints_fails_without_an_entry() {
        crate::test_utils::ensure_crypto_provider();
        let ca = gen_intercept_ca(TestCaKey::P256, TestCaFlaw::NameConstrained);
        let loaded = InterceptCa::load(&ca.cert_path, &ca.key_path).expect("valid CA");
        let cache = LeafCache::new(LeafMinter::new(loaded, HOUR).expect("minter"), NonZeroUsize::MIN);
        let cached = leaf(&cache, "api.example.com").await;
        let refused = cache.get(&host("example.org")).await;
        assert!(matches!(refused, Err(InterceptError::MintFailed { .. })), "{refused:?}");
        assert!(
            Arc::ptr_eq(&cached, &leaf(&cache, "api.example.com").await),
            "nothing was evicted"
        );
    }

    #[tokio::test]
    async fn a_failed_mint_is_not_cached() {
        let expired = minter(HOUR, |ca| ca.not_after = 0);
        let cache = LeafCache::new(expired, NonZeroUsize::new(8).expect("non-zero"));
        for attempt in 0..2 {
            let failed = cache.get(&host("api.example.com")).await;
            assert!(
                matches!(failed, Err(InterceptError::MintFailed { .. })),
                "attempt {attempt}"
            );
            assert!(
                current(&cache, "api.example.com").is_none(),
                "nothing is cached, so the next request retries"
            );
        }
    }
}
