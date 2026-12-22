// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Hot-swappable serving state for protocol adapters.
//!
//! [`ListenerPipelines`] lives in the protocol crate because it is
//! the interface between protocol adapters (which invoke filter
//! execution) and the filter engine (which owns [`FilterPipeline`]).
//!
//! The whole serving generation — every bound listener's pipeline, its
//! administrative metadata, and its service usage — lives in one
//! [`ServingSnapshot`] behind a single [`ArcSwap`]. A hot reload builds
//! the next snapshot off to the side and publishes it with one atomic
//! store, so adapters, the admin API, and reloads can never observe a
//! torn generation. In-flight requests hold an [`Arc`] to the previous
//! pipelines, so they drain safely while new requests pick up the
//! replacement.
//!
//! Protocol adapters read their listener's pipeline through a
//! [`ListenerPipelineHandle`]: a dense slot index into the current
//! snapshot, resolved in O(1) lock-free time without hashing the
//! listener name on the request hot path.
//!
//! [`FilterPipeline`]: praxis_filter::FilterPipeline
//! [`ArcSwap`]: arc_swap::ArcSwap

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::Arc,
};

use arc_swap::{ArcSwap, Guard};
use praxis_core::config::ProtocolKind;
use praxis_filter::{FilterPipeline, FilterRegistry, ServiceGeneration};

use crate::http::pingora::health::ListenerMeta;

// -----------------------------------------------------------------------------
// ServingSnapshot
// -----------------------------------------------------------------------------

/// One complete serving generation: every bound listener's pipeline, its
/// admin metadata, and its service usage, published atomically.
///
/// A reload composes the next snapshot off to the side and installs it with a
/// single [`ArcSwap::swap`], so readers either see the whole previous
/// generation or the whole next one — never a mix of the two.
///
/// [`ArcSwap::swap`]: arc_swap::ArcSwap::swap
#[derive(Clone)]
#[expect(
    clippy::partial_pub_fields,
    reason = "the dense slot vector is the handle's private data path; admin readers use `pipelines`"
)]
pub struct ServingSnapshot {
    /// Monotonic generation counter, advanced by every publication.
    pub generation_id: u64,
    /// The service generation this snapshot serves, so traffic, readiness,
    /// and admin views observe one atomic generation.
    pub services: Arc<ServiceGeneration>,
    /// Bound listener name -> serving pipeline, for admin introspection.
    pub pipelines: HashMap<String, Arc<FilterPipeline>>,
    /// Bound listener name -> transport and chain metadata, for `GET /api/pipelines`.
    pub listener_meta: HashMap<String, ListenerMeta>,
    /// service name -> listener names referencing it.
    pub usage: BTreeMap<String, BTreeSet<String>>,
    /// Dense per-slot pipelines indexed by [`ListenerPipelineHandle`] slot.
    ///
    /// Kept crate-private so the per-request data path goes through
    /// [`ListenerPipelineHandle`] and the admin path through
    /// [`Self::pipelines`].
    pub(crate) slots: Vec<Arc<FilterPipeline>>,
}

impl ServingSnapshot {
    /// Empty snapshot stored at shutdown to release all pipeline leases.
    ///
    /// The service generation is empty too, so the snapshot holds no service
    /// leases after the store.
    #[must_use]
    pub fn empty(generation_id: u64) -> Self {
        Self {
            generation_id,
            services: Arc::new(ServiceGeneration::empty(generation_id)),
            pipelines: HashMap::new(),
            listener_meta: HashMap::new(),
            usage: BTreeMap::new(),
            slots: Vec::new(),
        }
    }
}

// -----------------------------------------------------------------------------
// ListenerPipelineHandle
// -----------------------------------------------------------------------------

/// O(1) lock-free reader for one bound listener's serving pipeline.
///
/// Wraps the single [`ArcSwap`] holding the current [`ServingSnapshot`], the
/// listener's dense slot index assigned when it binds, and an empty fallback
/// pipeline served after [`ServingSnapshot::empty`] releases every lease at
/// shutdown. [`Self::load_full`] indexes the snapshot's dense slot vector —
/// no `HashMap` hashing and no locks on the per-request hot path.
///
/// Standalone pipelines (unit tests, embedding entry points) build a handle
/// with [`Self::from_pointee`] or [`Self::from`].
///
/// [`ArcSwap`]: arc_swap::ArcSwap
#[derive(Clone)]
pub struct ListenerPipelineHandle {
    /// The server's single serving snapshot store.
    serving: Arc<ArcSwap<ServingSnapshot>>,
    /// Dense slot index of this listener inside every snapshot.
    slot: usize,
    /// Empty pipeline served when the snapshot no longer carries this slot.
    fallback: Arc<FilterPipeline>,
}

impl ListenerPipelineHandle {
    /// Wrap a standalone pipeline for unit tests and embedding entry points.
    ///
    /// The handle owns a private snapshot store, so loads always return
    /// `pipeline` and never observe reloads.
    #[must_use]
    pub fn from_pointee(pipeline: FilterPipeline) -> Self {
        Self::from(Arc::new(pipeline))
    }

    /// Load the current pipeline for this listener's slot.
    ///
    /// Falls back to the static empty pipeline when the snapshot's slot
    /// vector no longer carries this slot (e.g. after shutdown release).
    pub fn load(&self) -> Arc<FilterPipeline> {
        self.load_full()
    }

    /// Load the current pipeline for this listener's slot as an owned [`Arc`].
    pub fn load_full(&self) -> Arc<FilterPipeline> {
        let snap = self.serving.load();
        snap.slots
            .get(self.slot)
            .cloned()
            .unwrap_or_else(|| Arc::clone(&self.fallback))
    }
}

impl From<Arc<FilterPipeline>> for ListenerPipelineHandle {
    fn from(pipeline: Arc<FilterPipeline>) -> Self {
        let snapshot = ServingSnapshot {
            generation_id: 0,
            services: Arc::new(ServiceGeneration::empty(0)),
            pipelines: HashMap::new(),
            listener_meta: HashMap::new(),
            usage: BTreeMap::new(),
            slots: vec![Arc::clone(&pipeline)],
        };
        Self {
            serving: Arc::new(ArcSwap::from_pointee(snapshot)),
            slot: 0,
            fallback: pipeline,
        }
    }
}

/// The empty pipeline a handle serves once its slot leaves the snapshot.
#[expect(clippy::expect_used, reason = "an empty pipeline is infallible to build")]
fn empty_fallback() -> Arc<FilterPipeline> {
    Arc::new(FilterPipeline::build(&mut [], &FilterRegistry::with_builtins()).expect("empty pipeline is infallible"))
}

// -----------------------------------------------------------------------------
// ListenerPipelines
// -----------------------------------------------------------------------------

/// Maps listener names to their resolved [`FilterPipeline`]s.
///
/// Every pipeline, its admin metadata, and its service usage live in one
/// [`ServingSnapshot`] behind a single [`ArcSwap`], so a hot reload publishes
/// the whole generation atomically. Protocol adapters reach their listener
/// through the O(1) [`Arc`] of [`ListenerPipelineHandle`] returned by
/// [`Self::get`].
///
/// ```
/// use std::{collections::HashMap, sync::Arc};
///
/// use praxis_filter::{FilterPipeline, FilterRegistry};
/// use praxis_protocol::ListenerPipelines;
///
/// let registry = FilterRegistry::with_builtins();
/// let pipeline = Arc::new(FilterPipeline::build(&mut [], &registry).unwrap());
///
/// let mut map = HashMap::new();
/// map.insert("web".to_owned(), pipeline);
/// let pipelines = ListenerPipelines::new(map);
///
/// assert!(pipelines.get("web").is_some());
/// assert!(pipelines.get("missing").is_none());
/// ```
///
/// [`ArcSwap`]: arc_swap::ArcSwap
pub struct ListenerPipelines {
    /// Protective action state shared only by this server's adapters and sampler.
    overload: Arc<praxis_core::overload::Signal>,
    /// The single atomic serving state shared by every adapter and admin reader.
    serving: Arc<ArcSwap<ServingSnapshot>>,
    /// Immutable per-bound-listener handle with its dense slot index.
    handles: HashMap<String, Arc<ListenerPipelineHandle>>,
    /// The protocol each listener's pipelines are resolved for.
    ///
    /// A protocol handler is bound once, for the process lifetime, and
    /// executes only filters of its own protocol. Snapshot publications
    /// replace the pipeline in a slot but never this record, so a reload can
    /// tell whether a rebuilt pipeline still matches the handler it targets.
    protocols: HashMap<String, (ProtocolKind, bool)>,
}

impl ListenerPipelines {
    /// The server-scoped controller, stable across filter pipeline reloads.
    pub fn overload(&self) -> Arc<praxis_core::overload::Signal> {
        Arc::clone(&self.overload)
    }

    /// Create from a map of listener name to pipeline.
    ///
    /// Called by the server during startup after building filter pipelines
    /// from the loaded configuration. The map becomes generation one of the
    /// serving snapshot, without admin metadata.
    pub fn new(pipelines: HashMap<String, Arc<FilterPipeline>>) -> Self {
        Self::with_protocols(pipelines, HashMap::new())
    }

    /// Create from a map of listener name to pipeline, recording the
    /// protocol each listener's pipeline was resolved for.
    ///
    /// ```
    /// use std::{collections::HashMap, sync::Arc};
    ///
    /// use praxis_core::config::ProtocolKind;
    /// use praxis_filter::{FilterPipeline, FilterRegistry};
    /// use praxis_protocol::ListenerPipelines;
    ///
    /// let registry = FilterRegistry::with_builtins();
    /// let pipeline = Arc::new(FilterPipeline::build(&mut [], &registry).unwrap());
    ///
    /// let mut map = HashMap::new();
    /// map.insert("db".to_owned(), pipeline);
    /// let mut protocols = HashMap::new();
    /// protocols.insert("db".to_owned(), ProtocolKind::Tcp);
    /// let pipelines = ListenerPipelines::with_protocols(map, protocols);
    ///
    /// assert_eq!(pipelines.protocol("db"), Some(ProtocolKind::Tcp));
    /// ```
    pub fn with_protocols(
        pipelines: HashMap<String, Arc<FilterPipeline>>,
        protocols: HashMap<String, ProtocolKind>,
    ) -> Self {
        Self::with_serving_state(
            pipelines,
            protocols
                .into_iter()
                .map(|(name, kind)| (name, (kind, false)))
                .collect(),
            HashMap::new(),
        )
    }

    /// Keep the startup protocol and HTTP/1 restriction alongside each bound pipeline.
    pub fn with_bound_protocols(
        pipelines: HashMap<String, Arc<FilterPipeline>>,
        protocols: HashMap<String, (ProtocolKind, bool)>,
    ) -> Self {
        Self::with_serving_state(pipelines, protocols, HashMap::new())
    }

    /// Build generation one of the serving snapshot: bound pipelines with
    /// their protocols and admin metadata.
    ///
    /// Called by the server's config-to-runtime bridge at startup and when
    /// building a reload candidate; [`Self::with_bound_protocols`] is the
    /// metadata-free variant.
    #[must_use]
    pub fn with_serving_state(
        pipelines: HashMap<String, Arc<FilterPipeline>>,
        protocols: HashMap<String, (ProtocolKind, bool)>,
        listener_meta: HashMap<String, ListenerMeta>,
    ) -> Self {
        Self::with_serving_generation(
            pipelines,
            protocols,
            listener_meta,
            BTreeMap::new(),
            Arc::new(ServiceGeneration::empty(0)),
        )
    }

    /// [`Self::with_serving_state`] carrying the startup generation's service
    /// usage and the service generation its pipelines were activated against,
    /// so generation one already reflects the provisioned services.
    #[must_use]
    pub fn with_serving_generation(
        pipelines: HashMap<String, Arc<FilterPipeline>>,
        protocols: HashMap<String, (ProtocolKind, bool)>,
        listener_meta: HashMap<String, ListenerMeta>,
        usage: BTreeMap<String, BTreeSet<String>>,
        services: Arc<ServiceGeneration>,
    ) -> Self {
        let fallback = empty_fallback();
        let serving = Arc::new(ArcSwap::from_pointee(ServingSnapshot::empty(0)));
        let handles: HashMap<_, _> = pipelines
            .keys()
            .enumerate()
            .map(|(slot, name)| {
                let handle = ListenerPipelineHandle {
                    serving: Arc::clone(&serving),
                    slot,
                    fallback: Arc::clone(&fallback),
                };
                (name.clone(), Arc::new(handle))
            })
            .collect();
        let this = Self {
            overload: Arc::default(),
            serving,
            handles,
            protocols,
        };
        let snapshot = this.build_snapshot(1, services, pipelines, listener_meta, usage);
        this.serving.store(Arc::new(snapshot));
        this
    }

    /// The protocol a listener's pipelines are resolved for, if recorded.
    ///
    /// Fixed at construction: a snapshot publication never changes it.
    pub fn protocol(&self, listener_name: &str) -> Option<ProtocolKind> {
        self.protocols.get(listener_name).map(|(kind, _)| *kind)
    }

    /// Whether this bound listener accepts only HTTP/1.x, if its protocol was recorded.
    pub fn http1_only(&self, listener_name: &str) -> Option<bool> {
        self.protocols.get(listener_name).map(|(_, http1_only)| *http1_only)
    }

    /// Get the O(1) pipeline handle for a bound listener.
    ///
    /// Called once when a protocol adapter binds its listener; the returned
    /// [`Arc`] keeps the handle alive for the handler's lifetime while
    /// [`ListenerPipelineHandle::load`] reads the current pipeline without
    /// locks or name hashing.
    pub fn get(&self, listener_name: &str) -> Option<&Arc<ListenerPipelineHandle>> {
        self.handles.get(listener_name)
    }

    /// Load the current serving snapshot behind a borrow-guard.
    ///
    /// Admin handlers use this single load guard to read pipelines and
    /// listener metadata from one coherent generation.
    pub fn snapshot(&self) -> Guard<Arc<ServingSnapshot>> {
        self.serving.load()
    }

    /// Load the current serving snapshot as an owned [`Arc`].
    ///
    /// Reload uses this to compose the next generation without holding a
    /// borrow-guard across the atomic publication.
    pub fn snapshot_full(&self) -> Arc<ServingSnapshot> {
        self.serving.load_full()
    }

    /// Compose a serving snapshot from per-listener pieces.
    ///
    /// `pipelines` must carry an entry for every bound listener (reload
    /// fills retained ones from the current snapshot first); entries for
    /// names without a bound handler are ignored, and a missing entry falls
    /// back to the handle's empty pipeline. `services` is the service
    /// generation the pipelines were activated against, carried so readers
    /// see one coherent generation. The dense slot vector is rebuilt so
    /// every handle's index stays valid.
    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "one snapshot carries the whole serving generation"
    )]
    pub fn build_snapshot(
        &self,
        generation_id: u64,
        services: Arc<ServiceGeneration>,
        mut pipelines: HashMap<String, Arc<FilterPipeline>>,
        listener_meta: HashMap<String, ListenerMeta>,
        usage: BTreeMap<String, BTreeSet<String>>,
    ) -> ServingSnapshot {
        let mut bound = HashMap::with_capacity(self.handles.len());
        let mut slots: Vec<Option<Arc<FilterPipeline>>> = self.handles.values().map(|_| None).collect();
        for (name, handle) in &self.handles {
            let pipeline = pipelines.remove(name).unwrap_or_else(|| Arc::clone(&handle.fallback));
            if let Some(slot) = slots.get_mut(handle.slot) {
                *slot = Some(Arc::clone(&pipeline));
            }
            bound.insert(name.clone(), pipeline);
        }
        ServingSnapshot {
            generation_id,
            services,
            pipelines: bound,
            listener_meta,
            usage,
            slots: slots.into_iter().flatten().collect(),
        }
    }

    /// Publish the next serving snapshot in one atomic store.
    ///
    /// Returns the retired generation; drop it outside any publication
    /// critical section so retired pipeline destructors run on the caller's
    /// thread once in-flight requests drain.
    pub fn store_snapshot(&self, next: ServingSnapshot) -> Arc<ServingSnapshot> {
        self.serving.swap(Arc::new(next))
    }

    /// Atomically replace the pipeline for a single listener.
    ///
    /// A thin helper for tests and embedding entry points: it clones the
    /// current snapshot, replaces this listener's pipeline, and stores the
    /// next generation. Production reloads publish a whole snapshot built
    /// from the new config via [`Self::build_snapshot`] and
    /// [`Self::store_snapshot`] instead. No-op if the listener name is
    /// absent. An unsupported managed WebSocket reservation retains the
    /// installed pipeline and logs a configuration error.
    ///
    /// ```
    /// use std::{collections::HashMap, sync::Arc};
    ///
    /// use praxis_filter::{FilterPipeline, FilterRegistry};
    /// use praxis_protocol::ListenerPipelines;
    ///
    /// let registry = FilterRegistry::with_builtins();
    /// let old = Arc::new(FilterPipeline::build(&mut [], &registry).unwrap());
    /// let new = Arc::new(FilterPipeline::build(&mut [], &registry).unwrap());
    ///
    /// let mut map = HashMap::new();
    /// map.insert("web".to_owned(), old);
    /// let pipelines = ListenerPipelines::new(map);
    ///
    /// pipelines.swap("web", new);
    /// pipelines.swap(
    ///     "nonexistent",
    ///     Arc::new(FilterPipeline::build(&mut [], &registry).unwrap()),
    /// );
    /// ```
    pub fn swap(&self, listener_name: &str, new_pipeline: Arc<FilterPipeline>) {
        let Some(handle) = self.handles.get(listener_name) else {
            return;
        };
        if let Err(error) =
            crate::http::validate_managed_websocket_support(listener_name, self.protocol(listener_name), &new_pipeline)
        {
            tracing::warn!(%error, "refusing incompatible listener pipeline");
            return;
        }
        let current = self.serving.load();
        let mut next = (**current).clone();
        next.generation_id = next.generation_id.saturating_add(1);
        next.pipelines
            .insert(listener_name.to_owned(), Arc::clone(&new_pipeline));
        if let Some(slot) = next.slots.get_mut(handle.slot) {
            *slot = new_pipeline;
        }
        self.serving.store(Arc::new(next));
    }

    /// Every filesystem path any filter in any listener's pipeline reads
    /// configuration from, de-duplicated.
    ///
    /// Two listeners can share a filter chain, so the same document would
    /// otherwise appear more than once and be watched and hashed repeatedly.
    pub fn referenced_files(&self) -> Vec<std::path::PathBuf> {
        let mut seen = BTreeSet::new();
        let snap = self.serving.load();
        for pipeline in snap.pipelines.values() {
            for path in pipeline.referenced_files() {
                seen.insert(path);
            }
        }
        seen.into_iter().collect()
    }

    /// Returns an iterator over bound listener names.
    ///
    /// Used during config reload to iterate over all listeners when
    /// composing the next snapshot or collecting referenced files for
    /// watching. A listener removed from the config stays bound, so it
    /// keeps appearing here across arbitrarily many reloads.
    pub fn listener_names(&self) -> impl Iterator<Item = &str> {
        self.handles.keys().map(String::as_str)
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    reason = "tests"
)]
mod tests {
    use super::*;
    #[test]
    fn get_returns_pipeline() {
        let pipelines = make_pipelines(&["web"]);
        assert!(pipelines.get("web").is_some(), "should find 'web' pipeline");
    }

    #[test]
    fn get_returns_none_for_missing() {
        let pipelines = make_pipelines(&["web"]);
        assert!(pipelines.get("missing").is_none(), "should return None for missing");
    }

    #[test]
    fn swap_replaces_pipeline_pointer() {
        let pipelines = make_pipelines(&["web"]);
        let old_ptr = Arc::as_ptr(&pipelines.get("web").unwrap().load());

        let registry = FilterRegistry::with_builtins();
        let new_pipeline = Arc::new(FilterPipeline::build(&mut [], &registry).unwrap());
        pipelines.swap("web", Arc::clone(&new_pipeline));

        let new_ptr = Arc::as_ptr(&pipelines.get("web").unwrap().load());
        assert_ne!(old_ptr, new_ptr, "swap should replace the pipeline pointer");
    }

    #[test]
    fn old_guard_remains_valid_after_swap() {
        let pipelines = make_pipelines(&["web"]);
        let old_guard = pipelines.get("web").unwrap().load();
        let old_ptr = Arc::as_ptr(&old_guard);

        let registry = FilterRegistry::with_builtins();
        let new_pipeline = Arc::new(FilterPipeline::build(&mut [], &registry).unwrap());
        pipelines.swap("web", new_pipeline);

        let still_old_ptr = Arc::as_ptr(&old_guard);
        assert_eq!(
            old_ptr, still_old_ptr,
            "old guard should still point to the original pipeline"
        );
    }

    #[test]
    fn swap_nonexistent_is_noop() {
        let pipelines = make_pipelines(&["web"]);
        let registry = FilterRegistry::with_builtins();
        let new_pipeline = Arc::new(FilterPipeline::build(&mut [], &registry).unwrap());
        pipelines.swap("nonexistent", new_pipeline);
        assert!(pipelines.get("web").is_some(), "existing pipeline should be unaffected");
    }

    #[test]
    fn get_returns_a_handle_backed_by_the_serving_snapshot() {
        let pipelines = make_pipelines(&["web"]);
        let handle = Arc::clone(pipelines.get("web").unwrap());
        let loaded = handle.load();
        assert!(
            Arc::ptr_eq(&loaded, &pipelines.get("web").unwrap().load_full()),
            "the handle and the direct lookup must observe one snapshot"
        );
        drop(loaded);
    }

    #[test]
    fn listener_pipeline_handle_loads_slot_in_o1_and_falls_back_on_empty_snapshot() {
        let registry = FilterRegistry::with_builtins();
        let first = Arc::new(FilterPipeline::build(&mut [], &registry).unwrap());
        let second = Arc::new(FilterPipeline::build(&mut [], &registry).unwrap());
        let pipelines = ListenerPipelines::new(HashMap::from([("web".to_owned(), Arc::clone(&first))]));

        let handle = Arc::clone(pipelines.get("web").unwrap());
        assert!(
            Arc::ptr_eq(&handle.load_full(), &first),
            "generation one serves the startup pipeline"
        );

        pipelines.swap("web", Arc::clone(&second));
        assert!(
            Arc::ptr_eq(&handle.load_full(), &second),
            "the handle follows the atomic snapshot store"
        );

        let weak = Arc::downgrade(&second);
        drop(second);
        let retired = pipelines.store_snapshot(ServingSnapshot::empty(2));
        drop(retired);
        let fallback = handle.load_full();
        assert!(
            fallback.is_empty(),
            "the empty generation must serve the static empty fallback pipeline"
        );
        assert!(
            weak.upgrade().is_none(),
            "storing the empty snapshot must release the previous pipeline Arc"
        );
    }

    #[test]
    fn standalone_handle_always_serves_its_pipeline() {
        let registry = FilterRegistry::with_builtins();
        let pipeline = Arc::new(FilterPipeline::build(&mut [], &registry).unwrap());
        let handle = ListenerPipelineHandle::from(Arc::clone(&pipeline));
        assert!(
            Arc::ptr_eq(&handle.load_full(), &pipeline),
            "a standalone handle keeps serving the pipeline it wrapped"
        );
        assert!(
            Arc::ptr_eq(&handle.load(), &pipeline),
            "load and load_full agree on the wrapped pipeline"
        );
    }

    #[test]
    fn protocol_is_recorded_at_construction() {
        let registry = FilterRegistry::with_builtins();
        let mut map = HashMap::new();
        map.insert(
            "web".to_owned(),
            Arc::new(FilterPipeline::build(&mut [], &registry).unwrap()),
        );
        let mut protocols = HashMap::new();
        protocols.insert("web".to_owned(), ProtocolKind::Tcp);

        let pipelines = ListenerPipelines::with_protocols(map, protocols);

        assert_eq!(pipelines.protocol("web"), Some(ProtocolKind::Tcp));
        assert_eq!(
            pipelines.protocol("missing"),
            None,
            "unknown listeners have no protocol"
        );
    }

    #[test]
    fn protocol_survives_swap() {
        let registry = FilterRegistry::with_builtins();
        let mut map = HashMap::new();
        map.insert(
            "web".to_owned(),
            Arc::new(FilterPipeline::build(&mut [], &registry).unwrap()),
        );
        let mut protocols = HashMap::new();
        protocols.insert("web".to_owned(), ProtocolKind::Http);
        let pipelines = ListenerPipelines::with_protocols(map, protocols);

        pipelines.swap("web", Arc::new(FilterPipeline::build(&mut [], &registry).unwrap()));

        assert_eq!(
            pipelines.protocol("web"),
            Some(ProtocolKind::Http),
            "a swap replaces the pipeline, never the protocol the handler was bound for"
        );
    }

    #[test]
    fn new_records_no_protocol() {
        let pipelines = make_pipelines(&["web"]);
        assert_eq!(pipelines.protocol("web"), None);
    }

    #[test]
    fn referenced_files_empty_without_listeners() {
        let pipelines = make_pipelines(&[]);
        assert!(
            pipelines.referenced_files().is_empty(),
            "no listeners means no referenced documents"
        );
    }

    #[test]
    fn referenced_files_empty_when_no_filter_declares_one() {
        let pipelines = make_pipelines(&["web"]);
        assert!(
            pipelines.referenced_files().is_empty(),
            "a pipeline of non-declaring filters contributes nothing"
        );
    }

    #[test]
    fn referenced_files_collects_across_listeners() {
        let pipelines =
            make_pipelines_with_documents(&[("web", "/etc/praxis/web.yaml"), ("api", "/etc/praxis/api.yaml")]);
        assert_eq!(
            pipelines.referenced_files(),
            vec![
                std::path::PathBuf::from("/etc/praxis/api.yaml"),
                std::path::PathBuf::from("/etc/praxis/web.yaml"),
            ],
            "every listener's documents must be collected, sorted by the BTreeSet"
        );
    }

    #[test]
    fn referenced_files_dedupes_a_document_shared_by_two_listeners() {
        let shared = "/etc/praxis/shared.yaml";
        let pipelines = make_pipelines_with_documents(&[("web", shared), ("api", shared)]);
        assert_eq!(
            pipelines.referenced_files(),
            vec![std::path::PathBuf::from(shared)],
            "a shared document must appear once"
        );
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    /// A filter that declares the document named by its `document:` config key.
    struct DocumentReaderFilter {
        document: std::path::PathBuf,
    }

    #[async_trait::async_trait]
    impl praxis_filter::HttpFilter for DocumentReaderFilter {
        fn name(&self) -> &'static str {
            "document_reader"
        }

        fn referenced_files(&self) -> Vec<std::path::PathBuf> {
            vec![self.document.clone()]
        }

        async fn on_request(
            &self,
            _ctx: &mut praxis_filter::HttpFilterContext<'_>,
        ) -> Result<praxis_filter::FilterAction, praxis_filter::FilterError> {
            Ok(praxis_filter::FilterAction::Continue)
        }
    }

    /// Build [`ListenerPipelines`] where each named listener runs a single filter
    /// declaring the given document.
    fn make_pipelines_with_documents(listeners: &[(&str, &str)]) -> ListenerPipelines {
        let mut registry = FilterRegistry::with_builtins();
        registry
            .register(
                "document_reader",
                praxis_filter::FilterFactory::Http(Arc::new(|cfg: &serde_yaml::Value| {
                    let document = cfg
                        .get("document")
                        .and_then(serde_yaml::Value::as_str)
                        .ok_or_else(|| praxis_filter::FilterError::from("document_reader: missing document"))?;
                    let filter: Box<dyn praxis_filter::HttpFilter> = Box::new(DocumentReaderFilter {
                        document: std::path::PathBuf::from(document),
                    });
                    Ok(filter)
                })),
            )
            .unwrap();

        let mut map = HashMap::new();
        for (listener, document) in listeners {
            let yaml = format!("- filter: document_reader\n  document: {document}\n");
            let mut entries: Vec<praxis_core::config::FilterEntry> = serde_yaml::from_str(&yaml).unwrap();
            let pipeline = Arc::new(FilterPipeline::build(&mut entries, &registry).unwrap());
            map.insert((*listener).to_owned(), pipeline);
        }
        ListenerPipelines::new(map)
    }

    /// Build [`ListenerPipelines`] with empty pipelines for the given names.
    fn make_pipelines(names: &[&str]) -> ListenerPipelines {
        let registry = FilterRegistry::with_builtins();
        let mut map = HashMap::new();
        for name in names {
            let pipeline = Arc::new(FilterPipeline::build(&mut [], &registry).unwrap());
            map.insert((*name).to_owned(), pipeline);
        }
        ListenerPipelines::new(map)
    }
}
