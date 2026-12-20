// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Thread-safe session-to-endpoint mapping with sliding TTL and bounded capacity.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use dashmap::{DashMap, mapref::entry::Entry};

use super::{ObservedBinding, config::EvictionPolicy};

/// Maximum second chances granted per eviction under the LRU policy.
/// Bounds the per-insert eviction cost independent of store size: an
/// eviction re-queues at most this many recently-accessed entries before
/// the next candidate is evicted unconditionally.
const EVICTION_SECOND_CHANCES: usize = 8;

// -----------------------------------------------------------------------------
// SessionEntry
// -----------------------------------------------------------------------------

/// A single session mapping entry with temporal metadata.
struct SessionEntry {
    /// The upstream endpoint address this session is pinned to.
    endpoint: Arc<str>,
    /// When the entry was last accessed (for sliding TTL / LRU).
    last_accessed: Instant,
    /// When the entry's key was last placed in the eviction queue.
    /// An entry accessed since its enqueue gets a second chance under
    /// the LRU policy (clock algorithm).
    enqueued_at: Instant,
    /// Generation of this entry's current eviction-queue occurrence.
    /// A key can appear in the queue more than once (removed and re-put:
    /// the stale occurrence lingers until popped or compacted); only the
    /// occurrence whose generation matches is this entry's — the rest are
    /// stale and must never evict it nor survive compaction.
    generation: u64,
}

// -----------------------------------------------------------------------------
// SessionStore
// -----------------------------------------------------------------------------

/// Thread-safe, bounded, TTL-aware session-to-endpoint mapping.
///
/// Uses `DashMap` for lock-free concurrent access across async workers.
/// Entries expire after `ttl` of inactivity (sliding window) and are lazily
/// evicted on access. When at capacity, entries are evicted according to the
/// configured policy. An opportunistic sweep runs every `ttl / 2` to bound
/// stale entry accumulation.
pub struct SessionStore {
    /// Concurrent map of session key → entry.
    map: DashMap<Arc<str>, SessionEntry>,
    /// Upper bound on entries before eviction kicks in.
    max_entries: u64,
    /// Idle timeout; entries not accessed within this window expire.
    ttl: Duration,
    /// Strategy used to pick a victim when at capacity.
    eviction: EvictionPolicy,
    /// Monotonic timestamp (ms) of the last opportunistic sweep.
    last_sweep_ms: AtomicU64,
    /// The `Instant` epoch used to compute relative ms timestamps.
    epoch: Instant,
    /// Insertion-ordered `(key, generation)` occurrences for eviction
    /// (clock / second-chance).
    ///
    /// Every new key is pushed on insert; occurrences that are stale —
    /// the key was since removed (expired on access, swept, or explicitly
    /// removed), or removed and re-put so the entry's generation moved on
    /// — are lazily discarded on pop, so each occurrence is touched at
    /// most once beyond its bounded second chances — amortized O(1)
    /// eviction with no scan of the map.
    eviction_queue: Mutex<VecDeque<(Arc<str>, u64)>>,
    /// Monotonic source of queue-occurrence generations.
    next_generation: AtomicU64,
}

impl SessionStore {
    /// Create a new store with the given bounds.
    #[must_use]
    pub(crate) fn new(max_entries: u64, ttl: Duration, eviction: EvictionPolicy) -> Self {
        Self {
            map: DashMap::with_capacity(max_entries.min(1024) as usize),
            max_entries,
            ttl,
            eviction,
            last_sweep_ms: AtomicU64::new(0),
            epoch: Instant::now(),
            eviction_queue: Mutex::new(VecDeque::new()),
            next_generation: AtomicU64::new(0),
        }
    }

    /// Look up the endpoint for a session key.
    ///
    /// Returns `None` if not found or expired. Expired entries are removed lazily,
    /// re-checking expiry under the shard lock so a binding refreshed by a
    /// concurrent `put` between the check and the removal survives.
    /// On hit, updates `last_accessed` for LRU tracking. An expired hit
    /// triggers an opportunistic sweep; a key absent from the map returns
    /// immediately.
    pub(super) fn get(&self, key: &str) -> Option<Arc<str>> {
        let mut entry = self.map.get_mut(key)?;
        let now = Instant::now();
        if now.duration_since(entry.last_accessed) >= self.ttl {
            drop(entry);
            self.map
                .remove_if(key, |_, entry| now.duration_since(entry.last_accessed) >= self.ttl);
            self.maybe_sweep(now);
            return None;
        }
        entry.last_accessed = now;
        Some(Arc::clone(&entry.endpoint))
    }

    /// Run `sweep_expired` if at least `ttl / 2` has elapsed since the last sweep.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "monotonic ms since epoch won't exceed u64 in practice"
    )]
    fn maybe_sweep(&self, now: Instant) {
        let now_ms = now.duration_since(self.epoch).as_millis() as u64;
        let last = self.last_sweep_ms.load(Ordering::Relaxed);
        let sweep_interval_ms = self.ttl.as_millis() as u64 / 2;

        if now_ms.saturating_sub(last) >= sweep_interval_ms
            && self
                .last_sweep_ms
                .compare_exchange(last, now_ms, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            self.sweep_expired();
        }
    }

    /// Refresh or replace only the binding this request observed. A late
    /// response cannot overwrite a winner or resurrect an expired session.
    /// Return whether the key is still live and its cookie can be renewed.
    pub(super) fn rebind(&self, binding: &ObservedBinding, endpoint: &Arc<str>) -> bool {
        let Some(mut entry) = self.map.get_mut(binding.key.as_str()) else {
            return false;
        };
        let now = Instant::now();
        if now.duration_since(entry.last_accessed) >= self.ttl {
            return false;
        }
        if entry.endpoint == binding.endpoint {
            entry.endpoint = Arc::clone(endpoint);
            entry.last_accessed = now;
        }
        true
    }

    /// Insert or update a session mapping.
    ///
    /// If at capacity and the key is new, evicts one entry according to policy.
    /// An update keeps the entry's original eviction-queue position
    /// (creation order), so TTL-policy eviction age is preserved. A new key
    /// also triggers the periodic expiry sweep: bindings whose keys are never
    /// looked up again (a client per session id) would otherwise expire
    /// unseen and hold the store at capacity.
    pub(super) fn put(&self, key: &str, endpoint: Arc<str>) {
        if let Some(mut existing) = self.map.get_mut(key) {
            existing.endpoint = endpoint;
            existing.last_accessed = Instant::now();
            return;
        }
        self.insert_new(key, endpoint);
    }

    /// Two simultaneous misses for the same key must keep the first binding.
    pub(super) fn bind_if_absent(&self, key: &str, endpoint: Arc<str>) {
        if !self.map.contains_key(key) {
            self.insert_new(key, endpoint);
        }
    }

    /// Make space and claim a vacant key, rechecking under the shard lock.
    fn insert_new(&self, key: &str, endpoint: Arc<str>) {
        self.maybe_sweep(Instant::now());

        // Evict until under the bound: a concurrent-put race can leave the
        // queue momentarily behind the map (insert done, enqueue pending), so
        // a single eviction could come up victimless and leave the store
        // permanently one over capacity. Looping while an eviction succeeds
        // converges any overshoot; a victimless attempt breaks out.
        while self.map.len() as u64 >= self.max_entries {
            if !self.evict_one() {
                break;
            }
        }

        let now = Instant::now();
        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed);
        // The owned key is materialized only here, on the new-entry path:
        // update callers pass a borrow and allocate nothing.
        let key: Arc<str> = Arc::from(key);
        let queued_key = Arc::clone(&key);
        let Entry::Vacant(slot) = self.map.entry(key) else {
            return;
        };
        drop(slot.insert(SessionEntry {
            endpoint,
            last_accessed: now,
            enqueued_at: now,
            generation,
        }));
        // Enqueue after the insert so evict_one's lazy-discard invariant
        // (every queued key was in the map at enqueue time) holds. The
        // queue lock is never taken while holding a map shard guard.
        self.enqueue_occurrence(queued_key, generation);
    }

    /// Push a new key's queue occurrence, compacting the queue when it has
    /// outgrown the capacity bound.
    ///
    /// Below capacity, nothing pops the queue, yet map entries removed by
    /// expiry (lazy on access, or the sweep) leave their queue entries
    /// behind — churn of short-lived keys would grow the queue without
    /// bound. Compact when it exceeds twice the capacity bound: at most
    /// one occurrence carries a live entry's current generation (a key
    /// removed and re-put leaves stale lower-generation occurrences
    /// behind, which must not survive or the queue grows unbounded under
    /// recurring-key churn), so the retained length is bounded by the
    /// map size — plus at most one just-gone-stale occurrence per key
    /// raced by a concurrent remove-and-re-put, discarded on its next
    /// pop or compaction — and the amortized cost per insert is O(1).
    /// Relative order is kept, preserving TTL-policy creation order.
    #[expect(clippy::expect_used, reason = "poisoned mutex is unrecoverable")]
    fn enqueue_occurrence(&self, key: Arc<str>, generation: u64) {
        let mut queue = self.eviction_queue.lock().expect("eviction queue lock poisoned");
        queue.push_back((key, generation));
        if queue.len() as u64 > self.max_entries.saturating_mul(2) {
            queue.retain(|(k, occurrence_generation)| {
                self.map
                    .get(k.as_ref())
                    .is_some_and(|entry| entry.generation == *occurrence_generation)
            });
        }
    }

    /// Remove a session mapping.
    #[cfg(test)]
    pub(super) fn remove(&self, key: &str) {
        self.map.remove(key);
    }

    /// Current number of entries (includes potentially expired ones).
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.map.len()
    }

    /// Whether the store is empty.
    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Remove expired entries. Called opportunistically from `maybe_sweep`
    /// on a lookup miss; capacity pressure is handled by `evict_one`.
    pub(super) fn sweep_expired(&self) {
        let now = Instant::now();
        self.map
            .retain(|_, entry| now.duration_since(entry.last_accessed) < self.ttl);
    }

    /// Evict a single entry via the insertion-ordered queue (clock /
    /// second-chance), in amortized O(1) without scanning the map.
    ///
    /// Earlier implementations scanned map entries on every insert at
    /// capacity — a full O(n) sweep-plus-scan at first, then a "bounded"
    /// sample whose positional skip still walked O(n) entries. Because
    /// session keys can be fully client-controlled (header mode), an
    /// attacker sending distinct keys keeps the store at capacity and turns
    /// each O(1) request into O(n) work under shard locks — an
    /// algorithmic-complexity `DoS`. The queue removes the scan entirely:
    /// pop the oldest-enqueued occurrence; discard it if the map no longer
    /// holds the key or the entry's generation moved on (the key was
    /// removed and re-put; evicting the fresh entry off a stale occurrence
    /// would break eviction-order semantics). Each stale occurrence is
    /// popped at most once, paid for by its insert. For a live occurrence,
    /// under LRU give an entry accessed since its enqueue a second chance
    /// (bounded by `EVICTION_SECOND_CHANCES`), else evict. Under the TTL
    /// policy queue order IS creation order, so eviction is exact; under
    /// LRU the clock approximation replaces the old sampled approximation.
    #[expect(clippy::expect_used, reason = "poisoned mutex is unrecoverable")]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "the queue guard must span the pop/requeue loop"
    )]
    fn evict_one(&self) -> bool {
        let now = Instant::now();
        let mut queue = self.eviction_queue.lock().expect("eviction queue lock poisoned");
        let mut chances = 0_usize;

        while let Some((key, generation)) = queue.pop_front() {
            let Some(mut entry) = self.map.get_mut(key.as_ref()) else {
                // Key already gone (expired on access, swept, or removed):
                // lazily discard its queue occurrence.
                continue;
            };
            if entry.generation != generation {
                // Stale occurrence of a key that was removed and re-put:
                // the entry's current occurrence sits later in the queue.
                continue;
            }

            if chances < EVICTION_SECOND_CHANCES && self.earns_second_chance(&entry, now) {
                chances += 1;
                let regeneration = self.next_generation.fetch_add(1, Ordering::Relaxed);
                entry.enqueued_at = now;
                entry.generation = regeneration;
                drop(entry);
                queue.push_back((key, regeneration));
                continue;
            }

            drop(entry);
            // The shard lock was released above, so the key may have expired
            // and been re-put since; only evict the entry this occurrence saw.
            if self
                .map
                .remove_if(key.as_ref(), |_, current| current.generation == generation)
                .is_some()
            {
                return true;
            }
        }
        // Queue drained without a victim: possible only when a concurrent
        // put's enqueue is still pending behind its map insert.
        false
    }

    /// Whether LRU eviction should requeue `entry` rather than evict it: it
    /// has not expired and was accessed since it was enqueued.
    fn earns_second_chance(&self, entry: &SessionEntry, now: Instant) -> bool {
        matches!(self.eviction, EvictionPolicy::Lru)
            && now.duration_since(entry.last_accessed) < self.ttl
            && entry.last_accessed > entry.enqueued_at
    }

    /// Current eviction-queue length, for bound assertions.
    #[cfg(test)]
    pub(super) fn eviction_queue_len(&self) -> usize {
        #[expect(clippy::expect_used, reason = "poisoned mutex is unrecoverable")]
        self.eviction_queue.lock().expect("eviction queue lock poisoned").len()
    }
}

// -----------------------------------------------------------------------------
// SessionStoreRegistry
// -----------------------------------------------------------------------------

/// Store identity includes the effective bounds, so distinct listener
/// configurations cannot replace one another's bindings.
#[derive(Clone, Eq, Hash, PartialEq)]
struct StoreKey {
    /// Configured cluster name.
    cluster: Arc<str>,
    /// Maximum stored sessions.
    max_entries: u64,
    /// Sliding session lifetime.
    ttl: Duration,
    /// Eviction rule.
    eviction: u8,
}

/// Mutable generation data guarded as one unit for atomic first admission.
#[derive(Default)]
struct RegistryState {
    /// Stores carried from the previous generation or created for this one.
    stores: HashMap<StoreKey, Arc<SessionStore>>,
    /// Keys bound to filters in this candidate generation.
    used: HashSet<StoreKey>,
}

/// Registry of per-cluster session stores, shared across pipeline reloads.
///
/// A candidate generation copies its predecessor's stores, binds filters to
/// exact-bound Arcs, then publishes only the keys those filters used after
/// the complete reload has passed its last fallible step.
pub struct SessionStoreRegistry {
    /// Per-generation store set and binding marks.
    state: Mutex<RegistryState>,
}

impl SessionStoreRegistry {
    /// Create a new empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Mutex::new(RegistryState::default()),
        }
    }

    /// Copy strong store references into an isolated candidate generation.
    /// Building into this copy cannot change the live registry if validation
    /// or the final logging-baseline update fails.
    #[must_use]
    pub fn candidate(&self) -> Self {
        let state = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        Self {
            state: Mutex::new(RegistryState {
                stores: state.stores.clone(),
                used: HashSet::new(),
            }),
        }
    }

    /// Discard stores this pipeline did not bind, including their strong Arcs.
    ///
    /// A listener retains this isolated registry while serving old pipelines,
    /// so it must not keep another listener's retired stores alive.
    pub fn prune_unused(&self) {
        let mut state = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let used = state.used.clone();
        state.stores.retain(|key, _| used.contains(key));
    }

    /// Number of distinct store configurations retained by this registry.
    #[must_use]
    pub fn len(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .stores
            .len()
    }

    /// Publish exactly the stores bound by a validated candidate generation.
    ///
    /// The candidate still holds its Arcs for new pipelines. Old pipelines
    /// retain their own Arcs until their in-flight requests finish.
    pub fn publish(&self, candidate: &Self) {
        let mut candidate_state = candidate
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let used = candidate_state.used.clone();
        candidate_state.stores.retain(|key, _| used.contains(key));
        let published = candidate_state.stores.clone();
        drop(candidate_state);
        *self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = RegistryState {
            stores: published,
            used,
        };
    }

    /// Carry stores still owned by a listener whose old pipeline remains bound.
    ///
    /// The source registry is a fixed generation, so retaining its used keys
    /// cannot accumulate metadata from arbitrarily many retired reloads.
    pub fn retain_used_from(&self, source: &Self) {
        let source_state = source.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let retained: Vec<_> = source_state
            .used
            .iter()
            .filter_map(|key| {
                source_state
                    .stores
                    .get(key)
                    .map(|store| (key.clone(), Arc::clone(store)))
            })
            .collect();
        drop(source_state);
        let mut state = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        for (key, store) in retained {
            state.used.insert(key.clone());
            state.stores.entry(key).or_insert(store);
        }
    }

    /// Atomically bind one exact configuration within this generation.
    #[must_use]
    pub(super) fn get_or_create(
        &self,
        cluster: &str,
        max_entries: u64,
        ttl: Duration,
        eviction: EvictionPolicy,
    ) -> Arc<SessionStore> {
        let key = StoreKey {
            cluster: Arc::from(cluster),
            max_entries,
            ttl,
            eviction: match eviction {
                EvictionPolicy::Lru => 0,
                EvictionPolicy::Ttl => 1,
            },
        };
        let mut state = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        state.used.insert(key.clone());
        Arc::clone(
            state
                .stores
                .entry(key)
                .or_insert_with(|| Arc::new(SessionStore::new(max_entries, ttl, eviction))),
        )
    }

    /// Whether the registry contains any stores.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .stores
            .is_empty()
    }
}

impl Default for SessionStoreRegistry {
    fn default() -> Self {
        Self::new()
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(
    clippy::disallowed_methods,
    reason = "sync tests need thread::sleep for TTL verification"
)]
mod tests {
    use std::thread;

    use super::*;

    #[test]
    fn put_and_get() {
        let store = SessionStore::new(100, Duration::from_secs(3600), EvictionPolicy::Lru);
        store.put("sess1", "10.0.0.1:80".into());
        assert_eq!(store.get("sess1").as_deref(), Some("10.0.0.1:80"));
    }

    #[test]
    fn get_missing_returns_none() {
        let store = SessionStore::new(100, Duration::from_secs(3600), EvictionPolicy::Lru);
        assert!(store.get("nonexistent").is_none());
    }

    #[test]
    fn expired_entry_returns_none() {
        let store = SessionStore::new(100, Duration::from_millis(1), EvictionPolicy::Lru);
        store.put("sess1", "10.0.0.1:80".into());
        thread::sleep(Duration::from_millis(5));
        assert!(store.get("sess1").is_none());
        assert!(store.is_empty());
    }

    #[test]
    fn rebind_cannot_restore_a_missing_or_expired_key() {
        let store = SessionStore::new(100, Duration::ZERO, EvictionPolicy::Lru);
        let observed = ObservedBinding {
            key: "session".into(),
            endpoint: Arc::from("10.0.0.1:80"),
        };
        let replacement = Arc::from("10.0.0.2:80");
        assert!(!store.rebind(&observed, &replacement), "missing key must stay absent");
        assert!(store.is_empty());

        store.put(&observed.key, Arc::clone(&observed.endpoint));
        assert!(!store.rebind(&observed, &replacement), "expired key cannot renew");
        assert!(store.get(&observed.key).is_none());
    }

    #[test]
    fn remove_entry() {
        let store = SessionStore::new(100, Duration::from_secs(3600), EvictionPolicy::Lru);
        store.put("sess1", "10.0.0.1:80".into());
        store.remove("sess1");
        assert!(store.get("sess1").is_none());
    }

    #[test]
    fn eviction_at_capacity() {
        let store = SessionStore::new(2, Duration::from_secs(3600), EvictionPolicy::Lru);
        store.put("a", "ep1".into());
        thread::sleep(Duration::from_millis(1));
        store.put("b", "ep2".into());

        drop(store.get("a"));
        thread::sleep(Duration::from_millis(1));

        store.put("c", "ep3".into());

        assert!(store.get("a").is_some(), "recently accessed 'a' should survive");
        assert!(
            store.get("b").is_none(),
            "least-recently-accessed 'b' should be evicted"
        );
        assert!(store.get("c").is_some(), "newly inserted 'c' should be present");
    }

    #[test]
    fn sweep_removes_expired() {
        let store = SessionStore::new(100, Duration::from_millis(1), EvictionPolicy::Lru);
        store.put("a", "ep1".into());
        store.put("b", "ep2".into());
        thread::sleep(Duration::from_millis(5));
        store.sweep_expired();
        assert_eq!(store.len(), 0);
    }

    #[test]
    fn inserting_a_new_key_sweeps_bindings_that_expired_unseen() {
        let store = SessionStore::new(100, Duration::from_millis(1), EvictionPolicy::Lru);
        store.put("a", "ep1".into());
        store.put("b", "ep2".into());
        thread::sleep(Duration::from_millis(5));
        store.put("c", "ep3".into());
        assert_eq!(
            store.len(),
            1,
            "bindings nobody looks up again must be swept once they expire"
        );
    }

    #[test]
    fn registry_stores_and_retrieves() {
        let reg = SessionStoreRegistry::new();
        let store = reg.get_or_create("cluster-a", 100, Duration::from_secs(60), EvictionPolicy::Lru);
        let same = reg.get_or_create("cluster-a", 100, Duration::from_secs(60), EvictionPolicy::Lru);
        let other = reg.get_or_create("cluster-b", 100, Duration::from_secs(60), EvictionPolicy::Lru);
        assert!(Arc::ptr_eq(&store, &same));
        assert!(!Arc::ptr_eq(&store, &other));
    }

    #[test]
    fn sliding_ttl_refreshes_on_access() {
        let store = SessionStore::new(100, Duration::from_millis(50), EvictionPolicy::Lru);
        store.put("sess1", "10.0.0.1:80".into());

        for _ in 0..5 {
            thread::sleep(Duration::from_millis(30));
            assert!(
                store.get("sess1").is_some(),
                "entry should still be alive because access resets the sliding TTL"
            );
        }

        thread::sleep(Duration::from_millis(60));
        assert!(
            store.get("sess1").is_none(),
            "entry should expire after idle period exceeds TTL"
        );
    }

    #[test]
    fn queue_eviction_always_finds_a_victim() {
        let cap = (EVICTION_SECOND_CHANCES as u64) * 3;
        let store = SessionStore::new(cap, Duration::from_secs(3600), EvictionPolicy::Lru);
        for i in 0..cap {
            store.put(&format!("seed-{i}"), "ep".into());
        }
        for i in 0..cap * 2 {
            store.put(&format!("new-{i}"), "ep".into());
            assert_eq!(
                store.map.len() as u64,
                cap,
                "every at-capacity insert must evict exactly one victim (insert {i})"
            );
        }
    }

    #[test]
    fn eviction_queue_stays_bounded_under_below_capacity_churn() {
        let cap = 8_u64;
        let store = SessionStore::new(cap, Duration::from_secs(3600), EvictionPolicy::Lru);
        for i in 0..200 {
            let key = format!("churn-{i}");
            store.put(&key, "ep".into());
            store.remove(&key);
        }
        assert!(
            store.eviction_queue_len() as u64 <= cap * 2,
            "eviction queue must stay bounded under churn, got {}",
            store.eviction_queue_len()
        );
    }

    #[test]
    fn eviction_queue_stays_bounded_under_recurring_key_churn() {
        let cap = 8_u64;
        let store = SessionStore::new(cap, Duration::from_secs(3600), EvictionPolicy::Lru);
        for _ in 0..1_000 {
            store.put("recurring", "ep".into());
            store.remove("recurring");
        }
        assert!(
            store.eviction_queue_len() as u64 <= cap * 2,
            "eviction queue must stay bounded under recurring-key churn, got {}",
            store.eviction_queue_len()
        );
    }

    #[test]
    fn stale_queue_occurrence_does_not_evict_recreated_entry() {
        let store = SessionStore::new(2, Duration::from_secs(3600), EvictionPolicy::Ttl);
        store.put("a", "ep1".into());
        store.put("victim", "ep2".into());
        store.remove("a");
        store.put("a", "ep3".into());

        store.put("newer", "ep4".into());
        assert!(
            store.get("victim").is_none(),
            "the oldest-created live entry must be the victim"
        );
        assert!(
            store.get("a").is_some(),
            "a re-created entry must not be evicted via its stale queue occurrence"
        );
        assert!(store.get("newer").is_some(), "new entry present");
    }

    #[test]
    fn hot_entries_bounded_second_chances_still_evict() {
        let store = SessionStore::new(2, Duration::from_secs(3600), EvictionPolicy::Lru);
        store.put("a", "ep1".into());
        store.put("b", "ep2".into());
        drop(store.get("a"));
        drop(store.get("b"));

        store.put("c", "ep3".into());
        assert_eq!(store.len(), 2, "hot entries must not prevent eviction");
        assert!(store.get("c").is_some(), "the new entry must be present");
    }

    #[test]
    fn ttl_policy_evicts_oldest_created_exactly() {
        let store = SessionStore::new(2, Duration::from_secs(3600), EvictionPolicy::Ttl);
        store.put("old", "ep1".into());
        thread::sleep(Duration::from_millis(1));
        store.put("young", "ep2".into());
        drop(store.get("old"));

        store.put("newer", "ep3".into());
        assert!(store.get("old").is_none(), "TTL policy evicts the oldest-created entry");
        assert!(store.get("young").is_some(), "younger entry survives");
        assert!(store.get("newer").is_some(), "new entry present");
    }

    #[test]
    fn eviction_at_capacity_is_bounded_not_linear() {
        let cap = 30_000_u64;
        let store = SessionStore::new(cap, Duration::from_secs(3600), EvictionPolicy::Lru);
        for i in 0..cap {
            store.put(&format!("k{i}"), "ep".into());
        }
        let started = Instant::now();
        for i in 0..3_000 {
            store.put(&format!("x{i}"), "ep".into());
        }
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(3),
            "eviction at capacity must be sub-linear; 3000 inserts took {elapsed:?}"
        );
        assert!(store.len() as u64 <= cap, "store must stay within capacity");
    }

    #[test]
    fn put_updates_existing_entry() {
        let store = SessionStore::new(100, Duration::from_secs(3600), EvictionPolicy::Lru);
        store.put("sess1", "10.0.0.1:80".into());
        store.put("sess1", "10.0.0.2:80".into());
        assert_eq!(store.get("sess1").as_deref(), Some("10.0.0.2:80"));
        assert_eq!(store.len(), 1);
    }
}
