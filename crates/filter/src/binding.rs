// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Outbound subrequest chain binding.
//!
//! A *chain-binding filter* is an application-provided HTTP filter (for
//! example an AI callout) that owns a prebuilt outbound [`FilterPipeline`].
//! Rather than parsing and building its outbound chain on every request, the
//! filter binds the chain once at construction time through a
//! [`ChainBindingContext`] and stores the resulting pipeline.
//!
//! Since the service-registry unification, [`ChainBindingContext`] is the
//! unified pipeline build context: a type alias for
//! [`PipelineBuildContext`], so `bind_chain`, `cluster`, and
//! `build_nested_step_pipeline` have exactly one implementation, and nested
//! builds (branches, IRR steps, bound outbound chains) share the parent
//! listener's build state — budgets, cycle-detection stack, and the
//! service-reference ledger.
//!
//! The context is handed to the filter's factory by the pipeline builder. It
//! resolves a [`ChainRef`] into a [`FilterPipeline`] via
//! [`ChainBindingContext::bind_chain`]:
//!
//! - **Named** references resolve against the top-level `filter_chains`, so outbound chains can be shared and reused.
//! - **Inline** references embed their filters directly.
//!
//! Nested filters resolve through the *active* [`FilterRegistry`], so
//! application-registered filters are available inside outbound chains.
//! Reference cycles and excessive nesting are rejected during construction —
//! before the pipeline is activated — so an invalid outbound chain fails the
//! build (and any hot reload) instead of the request.
//!
//! [`ChainRef`]: praxis_core::config::ChainRef
//! [`FilterPipeline`]: crate::FilterPipeline
//! [`FilterRegistry`]: crate::FilterRegistry
//! [`PipelineBuildContext`]: crate::context_build::PipelineBuildContext

use std::cell::RefCell;
#[cfg(feature = "chain-binding")]
use std::{collections::HashMap, sync::Arc};

use crate::FilterError;

/// Maximum nesting depth permitted when resolving outbound chain references.
///
/// Bounds inline-chain recursion (which carries no name for the cycle
/// detector to catch) and caps how deep one outbound chain may pull in
/// further outbound chains before the build is rejected.
#[cfg(feature = "chain-binding")]
pub(crate) const MAX_OUTBOUND_CHAIN_DEPTH: usize = 10;

/// Factory for an application filter that binds an outbound chain at
/// construction time.
///
/// Registered via [`FilterRegistry::register_chain_binding`]. The factory
/// receives the filter's configuration and a [`ChainBindingContext`] through
/// which it resolves its configured outbound chain into a prebuilt
/// [`FilterPipeline`]. It is an [`Arc`]'d closure so callers can capture
/// application state (clients, credentials providers) at registration time.
///
/// [`FilterRegistry::register_chain_binding`]: crate::FilterRegistry::register_chain_binding
/// [`FilterPipeline`]: crate::FilterPipeline
#[cfg(feature = "chain-binding")]
pub type ChainBindingHttpFactory = Arc<
    dyn Fn(&serde_yaml::Value, &ChainBindingContext<'_>) -> Result<Box<dyn crate::filter::HttpFilter>, FilterError>
        + Send
        + Sync,
>;

/// Construction-time handle a chain-binding filter uses to resolve its
/// outbound chains, named clusters, and nested step pipelines.
///
/// A thin wrapper over the unified [`PipelineBuildContext`] so existing
/// chain-binding callers keep their historical surface: every HTTP and TCP
/// pipeline construction path hands the same underlying context around,
/// and `bind_chain`, `cluster`, and `build_nested_step_pipeline` delegate
/// to its single implementation, sharing the parent listener's build state
/// (budgets, cycle-detection stack, service-reference ledger).
///
/// [`PipelineBuildContext`]: crate::context_build::PipelineBuildContext
pub struct ChainBindingContext<'a> {
    /// The unified build context this handle delegates to.
    #[cfg_attr(
        not(any(feature = "iterative-request-router", feature = "chain-binding")),
        expect(
            dead_code,
            reason = "read only by the gated bind_chain / build_nested_step_pipeline paths"
        )
    )]
    context: &'a crate::context_build::PipelineBuildContext<'a>,
}

#[cfg_attr(
    not(any(feature = "chain-binding", feature = "iterative-request-router")),
    expect(
        single_use_lifetimes,
        reason = "the gated constructor and delegating methods are the only `'a` users"
    )
)]
impl<'a> ChainBindingContext<'a> {
    /// Wrap the unified build context (crate-internal).
    #[cfg(any(feature = "chain-binding", feature = "iterative-request-router"))]
    pub(crate) fn new(context: &'a crate::context_build::PipelineBuildContext<'a>) -> Self {
        Self { context }
    }

    /// Run `f` with a standalone binding context: no top-level named chains, a
    /// fresh cycle-detection stack, and fresh budgets, using the given registry
    /// and insecure posture at outbound depth zero.
    ///
    /// This is the fallback for a registry factory that needs a
    /// [`ChainBindingContext`] but is invoked outside a chain-aware build — e.g.
    /// [`FilterRegistry::create`], or building an `iterative_request_router`
    /// directly (its `from_config`/test entry points). With no containing build
    /// to inherit from, named-chain resolution is unavailable and every shared
    /// budget starts empty; the real listener path builds through
    /// [`FilterPipeline::build_with_chains`], which threads the true context.
    ///
    /// [`FilterRegistry::create`]: crate::FilterRegistry::create
    /// [`FilterPipeline::build_with_chains`]: crate::FilterPipeline::build_with_chains
    #[cfg(feature = "iterative-request-router")]
    pub(crate) fn with_standalone<R>(
        registry: &crate::registry::FilterRegistry,
        insecure: &praxis_core::config::InsecureOptions,
        f: impl FnOnce(&ChainBindingContext<'_>) -> R,
    ) -> R {
        crate::context_build::PipelineBuildContext::with_standalone(registry, insecure, |ctx| {
            f(&ChainBindingContext::new(ctx))
        })
    }

    /// Resolve a chain reference into a prebuilt outbound
    /// [`FilterPipeline`](crate::FilterPipeline).
    ///
    /// Named references resolve against the top-level `filter_chains`; inline
    /// references embed their filters directly. Nested filters resolve through
    /// the active registry, so application-registered filters are available.
    /// Reference cycles and excessive nesting are rejected here, before the
    /// pipeline is activated.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if the reference is unknown, forms a cycle,
    /// exceeds the maximum nesting depth, or any nested filter fails to build.
    #[cfg(feature = "chain-binding")]
    pub fn bind_chain(&self, chain_ref: &praxis_core::config::ChainRef) -> Result<crate::FilterPipeline, FilterError> {
        self.context.bind_chain(chain_ref)
    }

    /// Resolve a top-level cluster into a handle a callout can be staged at.
    ///
    /// The name must match a top-level `clusters:` declaration. Calling this
    /// from a chain-binding factory makes an unknown name fail config load
    /// (and hot reload) rather than a request. Within one pipeline build the
    /// same name always yields the same handle.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if no top-level cluster has this name, or its
    /// TLS material or authority override cannot be prepared, or a literal
    /// endpoint is a cloud metadata address.
    #[cfg(feature = "chain-binding")]
    pub fn cluster(&self, name: &str) -> Result<crate::ClusterRef, FilterError> {
        self.context.cluster(name)
    }

    /// Build a nested step pipeline (an `iterative_request_router` step) as a
    /// continuation of the containing build, reusing this context's registry,
    /// named-chain table, cycle-detection stack, insecure posture, and shared
    /// materialization/branch budgets.
    ///
    /// Unlike [`Self::bind_chain`], the caller supplies the step's own filter
    /// entries rather than a [`ChainRef`]: an IRR step is not an outbound-chain
    /// binding, so no cycle-detection name is pushed here and no
    /// outbound-chain-only validation (terminal-filter rejection, HTTP-only
    /// enforcement) applies — IRR runs the step through its own structural
    /// checks. Threading the shared state is the point: a chain-binding filter
    /// nested in a step resolves top-level named chains, and cycles, outbound
    /// nesting limits, the global filter/branch budgets, and the
    /// service-reference ledger carry across the IRR boundary rather than
    /// resetting.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if any step filter fails to build, a nested chain
    /// reference is unknown or forms a cycle, or a shared budget is exceeded.
    ///
    /// [`ChainRef`]: praxis_core::config::ChainRef
    #[cfg(feature = "iterative-request-router")]
    pub(crate) fn build_nested_step_pipeline(
        &self,
        entries: &mut [praxis_core::config::FilterEntry],
    ) -> Result<crate::FilterPipeline, FilterError> {
        self.context.build_nested_step_pipeline(entries)
    }
}

// -----------------------------------------------------------------------------
// ResolutionStack
// -----------------------------------------------------------------------------

/// Tracks the named chains currently being resolved so reference cycles are
/// rejected during construction instead of recursing until a depth or
/// instance limit trips.
///
/// The stack is shared across the whole pipeline build (branch resolution and
/// outbound binding alike) via a shared reference. [`bind_chain`] takes `&self`
/// so the public API stays ergonomic, so mutation goes through interior
/// mutability rather than a `&mut` in any public signature.
///
/// [`bind_chain`]: ChainBindingContext::bind_chain
pub(crate) struct ResolutionStack {
    /// Names currently being resolved, innermost last.
    active: RefCell<Vec<Box<str>>>,

    /// Factories for independent HTTP subrequests, shared by every step and callout in this build.
    #[cfg(all(
        feature = "bandwidth",
        any(feature = "chain-binding", feature = "iterative-request-router")
    ))]
    pub(crate) subrequest_registry: std::cell::OnceCell<crate::registry::FilterRegistry>,

    /// Cluster handles resolved so far in this build, by name.
    ///
    /// The stack is the one value shared by every binding context of a build,
    /// so it also carries this cache: every filter that names a cluster gets
    /// the same [`ClusterRef`], sharing its balancer state and retry budget.
    ///
    /// [`ClusterRef`]: crate::ClusterRef
    #[cfg(feature = "chain-binding")]
    pub(crate) clusters: RefCell<HashMap<Arc<str>, crate::ClusterRef>>,

    /// Warning and traversal limits shared by all inline outbound bindings in this build.
    #[cfg(feature = "chain-binding")]
    pub(crate) inline_deprecations: RefCell<praxis_core::config::InlineChainDeprecations>,
}

impl ResolutionStack {
    /// Create an empty resolution stack.
    pub(crate) fn new() -> Self {
        Self {
            active: RefCell::new(Vec::new()),
            #[cfg(all(
                feature = "bandwidth",
                any(feature = "chain-binding", feature = "iterative-request-router")
            ))]
            subrequest_registry: std::cell::OnceCell::new(),
            #[cfg(feature = "chain-binding")]
            clusters: RefCell::new(HashMap::new()),
            #[cfg(feature = "chain-binding")]
            inline_deprecations: RefCell::default(),
        }
    }

    /// Push `name` onto the stack, returning a guard that pops it on drop.
    ///
    /// Returns an error naming the cycle if `name` is already being resolved.
    pub(crate) fn enter(&self, name: &str) -> Result<ResolutionGuard<'_>, FilterError> {
        let mut active = self.active.borrow_mut();
        if let Some(start) = active.iter().position(|n| n.as_ref() == name) {
            let mut path: Vec<&str> = active.iter().skip(start).map(Box::as_ref).collect();
            path.push(name);
            return Err(format!("chain reference cycle detected: {}", path.join(" -> ")).into());
        }
        active.push(Box::from(name));
        Ok(ResolutionGuard { stack: self })
    }

    /// Every cluster handle resolved during the build, consuming the stack.
    #[cfg(all(feature = "chain-binding", feature = "slow-start"))]
    pub(crate) fn into_clusters(self) -> Vec<crate::ClusterRef> {
        self.clusters.into_inner().into_values().collect()
    }
}

/// Pops the most recently entered chain name when dropped, keeping the
/// resolution stack balanced across early returns and panics.
pub(crate) struct ResolutionGuard<'a> {
    /// The stack to pop on drop.
    stack: &'a ResolutionStack,
}

impl Drop for ResolutionGuard<'_> {
    fn drop(&mut self) {
        self.stack.active.borrow_mut().pop();
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[cfg(feature = "chain-binding")]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "tests"
)]
mod tests {
    use std::{
        cell::Cell,
        sync::{
            Mutex,
            atomic::{AtomicBool, Ordering},
        },
    };

    use async_trait::async_trait;
    use praxis_core::config::{
        BranchChainConfig, ChainRef, ClusterDeclarations, FailureMode, FilterEntry, InsecureOptions, MAX_BRANCH_DEPTH,
        SkipPipelineChecks,
    };

    use super::*;
    #[cfg(feature = "slow-start")]
    use crate::ClusterRef;
    use crate::{FilterAction, FilterFactory, FilterPipeline, FilterRegistry, HttpFilter, HttpFilterContext};

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    // A no-op filter standing in for an application callout.
    struct ProbeFilter;

    #[async_trait]
    impl HttpFilter for ProbeFilter {
        fn name(&self) -> &'static str {
            "test_callout"
        }

        async fn on_request(&self, _ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
            Ok(FilterAction::Continue)
        }
    }

    // Register a chain-binding callout filter that resolves the `outbound_chain`
    // key of its config and records the number of filters it bound into `sink`.
    fn register_probe(registry: &mut FilterRegistry, sink: Arc<Mutex<Option<usize>>>) {
        registry
            .register_chain_binding(
                "test_callout",
                Arc::new(move |config: &serde_yaml::Value, ctx: &ChainBindingContext<'_>| {
                    let raw = config
                        .get("outbound_chain")
                        .cloned()
                        .ok_or_else(|| FilterError::from("missing outbound_chain"))?;
                    let chain_ref: ChainRef = serde_yaml::from_value(raw)
                        .map_err(|e| FilterError::from(format!("bad outbound_chain: {e}")))?;
                    let pipeline = ctx.bind_chain(&chain_ref)?;
                    *sink.lock().expect("sink lock") = Some(pipeline.len());
                    let filter: Box<dyn HttpFilter> = Box::new(ProbeFilter);
                    Ok(filter)
                }),
            )
            .expect("register chain binding");
    }

    // Parse a `Vec<FilterEntry>` from YAML.
    fn entries(yaml: &str) -> Vec<FilterEntry> {
        serde_yaml::from_str(yaml).expect("parse entries")
    }

    // A minimal filter entry with no branches or config.
    fn make_entry(filter_type: &str) -> FilterEntry {
        FilterEntry {
            branch_chains: None,
            conditions: vec![],
            config: serde_yaml::Value::Mapping(serde_yaml::Mapping::new()),
            failure_mode: FailureMode::default(),
            filter_type: filter_type.to_owned(),
            name: None,
            response_conditions: vec![],
        }
    }

    // A one-filter chain whose branch fans out over `refs` named references to
    // `target`. Nesting these multiplies the materialized instance count,
    // mirroring the expansion the instance ceiling guards against.
    fn fanout_chain(target: &str, refs: usize, branch: &str) -> Vec<FilterEntry> {
        vec![FilterEntry {
            branch_chains: Some(vec![BranchChainConfig {
                chains: std::iter::repeat_with(|| ChainRef::Named(target.to_owned()))
                    .take(refs)
                    .collect(),
                max_iterations: None,
                name: branch.to_owned(),
                on_result: None,
                rejoin: "next".to_owned(),
            }]),
            ..make_entry("request_id")
        }]
    }

    // A reference chain-binding callout that owns a prebuilt outbound pipeline.
    //
    // This is the pattern an application callout (for example an AI provider
    // filter) follows: bind the outbound chain once at construction, hold it as
    // an `Arc<FilterPipeline>`, and delegate the framework's nesting hooks so the
    // bound pipeline participates in runtime-resource propagation, hot-reload
    // file discovery, and insecure-option application.
    struct OutboundCallout {
        outbound: Arc<FilterPipeline>,
    }

    #[async_trait]
    impl HttpFilter for OutboundCallout {
        fn name(&self) -> &'static str {
            "outbound_callout"
        }

        fn visit_nested_pipelines(&mut self, visitor: &mut dyn FnMut(&mut FilterPipeline)) {
            if let Some(pipeline) = Arc::get_mut(&mut self.outbound) {
                visitor(pipeline);
            } else {
                debug_assert!(false, "outbound pipeline must be uniquely owned during configuration");
            }
        }

        fn referenced_files(&self) -> Vec<std::path::PathBuf> {
            self.outbound.referenced_files()
        }

        fn apply_insecure_options(&self, options: &InsecureOptions) {
            self.outbound.apply_insecure_options(options);
        }

        async fn on_request(&self, _ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
            Ok(FilterAction::Continue)
        }
    }

    // Register the reference callout, binding whatever `outbound_chain` resolves
    // to into a prebuilt pipeline owned by the returned filter.
    fn register_outbound_callout(registry: &mut FilterRegistry) {
        registry
            .register_chain_binding(
                "outbound_callout",
                Arc::new(|config: &serde_yaml::Value, ctx: &ChainBindingContext<'_>| {
                    let raw = config
                        .get("outbound_chain")
                        .cloned()
                        .ok_or_else(|| FilterError::from("missing outbound_chain"))?;
                    let chain_ref: ChainRef = serde_yaml::from_value(raw)
                        .map_err(|e| FilterError::from(format!("bad outbound_chain: {e}")))?;
                    let outbound = ctx.bind_chain(&chain_ref)?;
                    let filter: Box<dyn HttpFilter> = Box::new(OutboundCallout {
                        outbound: Arc::new(outbound),
                    });
                    Ok(filter)
                }),
            )
            .expect("register outbound_callout");
    }

    // A nested filter, placed inside an outbound chain, that declares a
    // referenced document so a test can prove the bound pipeline is reachable by
    // hot-reload file discovery.
    struct OutboundProbeFilter;

    #[async_trait]
    impl HttpFilter for OutboundProbeFilter {
        fn name(&self) -> &'static str {
            "outbound_probe"
        }

        fn referenced_files(&self) -> Vec<std::path::PathBuf> {
            vec![std::path::PathBuf::from("/etc/praxis/outbound-probe-doc.yaml")]
        }

        async fn on_request(&self, _ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
            Ok(FilterAction::Continue)
        }
    }

    fn register_outbound_probe(registry: &mut FilterRegistry) {
        registry
            .register(
                "outbound_probe",
                FilterFactory::Http(Arc::new(|_| Ok(Box::new(OutboundProbeFilter)))),
            )
            .expect("register outbound_probe");
    }

    // A custom (non-builtin) filter that declares it can return a terminal
    // response and does so. Its name is not a hard-coded builtin terminal name,
    // so name-based detection would miss it; capability-based detection must
    // still reject it inside an outbound chain.
    struct CustomTerminalFilter;

    #[async_trait]
    impl HttpFilter for CustomTerminalFilter {
        fn name(&self) -> &'static str {
            "custom_terminal"
        }

        fn produces_terminal_response(&self) -> bool {
            true
        }

        async fn on_request(&self, _ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
            Ok(FilterAction::TerminalResponse(Box::new(crate::TerminalResponse::new(
                200,
            ))))
        }
    }

    fn register_custom_terminal(registry: &mut FilterRegistry) {
        registry
            .register(
                "custom_terminal",
                FilterFactory::Http(Arc::new(|_| Ok(Box::new(CustomTerminalFilter)))),
            )
            .expect("register custom_terminal");
    }

    // A nested filter that records whether `apply_insecure_options` reached it.
    struct InsecureSinkFilter {
        applied: Arc<AtomicBool>,
    }

    #[async_trait]
    impl HttpFilter for InsecureSinkFilter {
        fn name(&self) -> &'static str {
            "insecure_sink"
        }

        fn apply_insecure_options(&self, _options: &InsecureOptions) {
            self.applied.store(true, Ordering::SeqCst);
        }

        async fn on_request(&self, _ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
            Ok(FilterAction::Continue)
        }
    }

    fn register_insecure_sink(registry: &mut FilterRegistry, applied: Arc<AtomicBool>) {
        registry
            .register(
                "insecure_sink",
                FilterFactory::Http(Arc::new(move |_| {
                    let filter: Box<dyn HttpFilter> = Box::new(InsecureSinkFilter {
                        applied: Arc::clone(&applied),
                    });
                    Ok(filter)
                })),
            )
            .expect("register insecure_sink");
    }

    #[test]
    fn binds_inline_outbound_chain() {
        let sink = Arc::new(Mutex::new(None));
        let mut registry = FilterRegistry::with_builtins();
        register_probe(&mut registry, Arc::clone(&sink));

        let mut top = entries(
            "
- filter: test_callout
  outbound_chain:
    name: outbound
    filters:
      - filter: request_id
      - filter: headers
",
        );
        let chains = HashMap::new();
        FilterPipeline::build_with_chains(&mut top, &registry, &chains, &InsecureOptions::default(), &[])
            .expect("build pipeline");

        assert_eq!(
            *sink.lock().expect("sink lock"),
            Some(2),
            "callout should bind the 2-filter inline outbound chain"
        );
    }

    #[test]
    fn warns_about_deprecated_fields_in_bound_inline_chains() {
        let mut registry = FilterRegistry::with_builtins();
        register_probe(&mut registry, Arc::new(Mutex::new(None)));
        let mut top = entries(
            "
- filter: test_callout
  outbound_chain:
    name: outbound
    filters:
      - filter: credential_injection
        clusters:
          - {name: api, header: authorization, value: fixture, strip_client_credential: false}
",
        );
        let log = tempfile::NamedTempFile::new().expect("open warning capture");
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(log.reopen().expect("open warning writer"))
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            FilterPipeline::build_with_chains(&mut top, &registry, &HashMap::new(), &InsecureOptions::default(), &[])
                .expect("build bound pipeline");
        });
        let messages = std::fs::read_to_string(log.path()).expect("read warnings");
        assert!(
            messages.contains("outbound].filters[0].clusters[0].strip_client_credential"),
            "bound chain warning should identify the inline chain and deprecated field: {messages}"
        );
    }

    #[test]
    fn binds_named_outbound_chain() {
        let sink = Arc::new(Mutex::new(None));
        let mut registry = FilterRegistry::with_builtins();
        register_probe(&mut registry, Arc::clone(&sink));

        let outbound = entries("- filter: request_id\n- filter: headers\n- filter: compression\n");
        let chains: HashMap<&str, &[FilterEntry]> = HashMap::from([("outbound", outbound.as_slice())]);
        let mut top = entries("- filter: test_callout\n  outbound_chain: outbound\n");
        FilterPipeline::build_with_chains(&mut top, &registry, &chains, &InsecureOptions::default(), &[])
            .expect("build pipeline");

        assert_eq!(
            *sink.lock().expect("sink lock"),
            Some(3),
            "callout should resolve the named outbound chain against filter_chains"
        );
    }

    #[test]
    fn unknown_named_outbound_chain_errors() {
        let sink = Arc::new(Mutex::new(None));
        let mut registry = FilterRegistry::with_builtins();
        register_probe(&mut registry, Arc::clone(&sink));

        let chains = HashMap::new();
        let mut top = entries("- filter: test_callout\n  outbound_chain: missing\n");
        let err = FilterPipeline::build_with_chains(&mut top, &registry, &chains, &InsecureOptions::default(), &[])
            .err()
            .expect("build should fail");

        assert!(
            err.to_string().contains("unknown chain") && err.to_string().contains("missing"),
            "an outbound reference to an undefined chain must fail the build: {err}"
        );
    }

    #[test]
    fn direct_cycle_rejected() {
        let sink = Arc::new(Mutex::new(None));
        let mut registry = FilterRegistry::with_builtins();
        register_probe(&mut registry, Arc::clone(&sink));

        let a = entries("- filter: test_callout\n  outbound_chain: a\n");
        let chains: HashMap<&str, &[FilterEntry]> = HashMap::from([("a", a.as_slice())]);
        let mut top = entries("- filter: test_callout\n  outbound_chain: a\n");
        let err = FilterPipeline::build_with_chains(&mut top, &registry, &chains, &InsecureOptions::default(), &[])
            .err()
            .expect("build should fail");

        assert!(
            err.to_string().contains("cycle") && err.to_string().contains("a -> a"),
            "a chain that binds itself must be rejected as a cycle, not a depth error: {err}"
        );
    }

    #[test]
    fn indirect_cycle_rejected() {
        let sink = Arc::new(Mutex::new(None));
        let mut registry = FilterRegistry::with_builtins();
        register_probe(&mut registry, Arc::clone(&sink));

        let a = entries("- filter: test_callout\n  outbound_chain: b\n");
        let b = entries("- filter: test_callout\n  outbound_chain: a\n");
        let chains: HashMap<&str, &[FilterEntry]> = HashMap::from([("a", a.as_slice()), ("b", b.as_slice())]);
        let mut top = entries("- filter: test_callout\n  outbound_chain: a\n");
        let err = FilterPipeline::build_with_chains(&mut top, &registry, &chains, &InsecureOptions::default(), &[])
            .err()
            .expect("build should fail");

        assert!(
            err.to_string().contains("cycle") && err.to_string().contains("a -> b -> a"),
            "an a -> b -> a cycle across outbound chains must be reported as a cycle: {err}"
        );
    }

    #[test]
    fn excessive_nesting_rejected() {
        let sink = Arc::new(Mutex::new(None));
        let mut registry = FilterRegistry::with_builtins();
        register_probe(&mut registry, Arc::clone(&sink));

        let names: Vec<String> = (0..=MAX_OUTBOUND_CHAIN_DEPTH).map(|i| format!("c{i}")).collect();
        let owned: Vec<Vec<FilterEntry>> = (0..=MAX_OUTBOUND_CHAIN_DEPTH)
            .map(|i| entries(&format!("- filter: test_callout\n  outbound_chain: c{}\n", i + 1)))
            .collect();
        let chains: HashMap<&str, &[FilterEntry]> = names
            .iter()
            .zip(owned.iter())
            .map(|(name, e)| (name.as_str(), e.as_slice()))
            .collect();
        let mut top = entries("- filter: test_callout\n  outbound_chain: c0\n");
        let err = FilterPipeline::build_with_chains(&mut top, &registry, &chains, &InsecureOptions::default(), &[])
            .err()
            .expect("build should fail");

        assert!(
            err.to_string().contains("nesting depth"),
            "an outbound chain nested past the maximum depth must be rejected: {err}"
        );
    }

    // -------------------------------------------------------------------------
    // Inline-cluster safety gating (issue #1074, F1)
    // -------------------------------------------------------------------------

    #[test]
    fn inline_outbound_chain_ssrf_endpoint_rejected() {
        let mut registry = FilterRegistry::with_builtins();
        register_outbound_callout(&mut registry);

        let mut top = entries(
            "
- filter: outbound_callout
  outbound_chain:
    name: outbound
    filters:
      - filter: load_balancer
        clusters:
          - name: web
            endpoints:
              - address: \"127.0.0.1:80\"
",
        );
        let chains = HashMap::new();
        let err = FilterPipeline::build_with_chains(&mut top, &registry, &chains, &InsecureOptions::default(), &[])
            .err()
            .expect("build should fail");

        assert!(
            err.to_string().contains("sensitive address"),
            "an inline outbound-chain endpoint resolving to a sensitive address must be rejected \
             unless insecure_options.allow_private_endpoints is set: {err}"
        );
    }

    #[test]
    fn inline_outbound_chain_ssrf_endpoint_allowed_with_flag() {
        let mut registry = FilterRegistry::with_builtins();
        register_outbound_callout(&mut registry);

        let mut top = entries(
            "
- filter: outbound_callout
  outbound_chain:
    name: outbound
    filters:
      - filter: load_balancer
        clusters:
          - name: web
            endpoints:
              - address: \"127.0.0.1:80\"
",
        );
        let chains = HashMap::new();
        let insecure = InsecureOptions {
            allow_private_endpoints: true,
            skip_pipeline_checks: SkipPipelineChecks {
                lb_without_router: true,
                ..SkipPipelineChecks::default()
            },
            ..InsecureOptions::default()
        };
        FilterPipeline::build_with_chains(&mut top, &registry, &chains, &insecure, &[])
            .expect("outbound chain with an opted-in private endpoint must build");
    }

    // -------------------------------------------------------------------------
    // Materialization budget across binding boundaries (issue #1074, F2)
    // -------------------------------------------------------------------------

    #[test]
    fn outbound_binding_does_not_reset_materialization_budget() {
        let mut registry = FilterRegistry::with_builtins();
        register_probe(&mut registry, Arc::new(Mutex::new(None)));

        let leaf = vec![make_entry("request_id")];
        let c1 = fanout_chain("leaf", 20, "b1");
        let c2 = fanout_chain("c1", 20, "b2");
        let c3 = fanout_chain("c2", 20, "b3");
        let outbound = fanout_chain("c3", 7, "b_out");
        let chains: HashMap<&str, &[FilterEntry]> = HashMap::from([
            ("leaf", leaf.as_slice()),
            ("c1", c1.as_slice()),
            ("c2", c2.as_slice()),
            ("c3", c3.as_slice()),
            ("outbound", outbound.as_slice()),
        ]);

        let mut top = entries(
            "
- filter: test_callout
  outbound_chain: outbound
- filter: test_callout
  outbound_chain: outbound
",
        );
        let err = FilterPipeline::build_with_chains(&mut top, &registry, &chains, &InsecureOptions::default(), &[])
            .err()
            .expect("two ~59k outbound bindings must exceed the shared 100k budget");

        assert!(
            err.to_string().contains("filter instances"),
            "binding an outbound chain must not reset the materialization budget: {err}"
        );
    }

    // -------------------------------------------------------------------------
    // Total-branch budget across binding boundaries (issue #1074)
    //
    // `MAX_TOTAL_BRANCHES` bounds config complexity across the whole build, not
    // each chain in isolation. Bound outbound chains never appear in
    // `Config::filter_chains`, so the whole-config `validate_branch_chains` pass
    // never counts their branches. If each binding counted its branches from a
    // fresh zero, several bindings could each stay under the ceiling while
    // exceeding it collectively — and the branches already present in the
    // listener config would go uncounted. The budget must accumulate across the
    // whole build.
    // -------------------------------------------------------------------------

    // Build the YAML for an outbound-binding callout whose inline outbound chain
    // defines `branches` branch chains, packed at the per-filter cap of 16, each
    // resolving against the known named chain `utility` so only the branch name
    // (not an inline sub-chain name) counts toward the total-branch ceiling.
    fn outbound_callout_with_branches(branches: usize) -> String {
        use std::fmt::Write as _;
        let mut s = String::from("- filter: outbound_callout\n  outbound_chain:\n    name: outbound\n    filters:\n");
        let mut emitted = 0;
        while emitted < branches {
            s.push_str("      - filter: request_id\n        branch_chains:\n");
            for _ in 0..16 {
                if emitted >= branches {
                    break;
                }
                writeln!(s, "          - name: br_{emitted}\n            chains: [utility]").unwrap();
                emitted += 1;
            }
        }
        s
    }

    #[test]
    fn outbound_bindings_share_total_branch_budget() {
        let mut registry = FilterRegistry::with_builtins();
        register_outbound_callout(&mut registry);

        let utility = entries("- filter: headers\n");
        let chains: HashMap<&str, &[FilterEntry]> = HashMap::from([("utility", utility.as_slice())]);

        let top_yaml = format!(
            "{}{}",
            outbound_callout_with_branches(144),
            outbound_callout_with_branches(144)
        );
        let mut top = entries(&top_yaml);
        let err = FilterPipeline::build_with_chains(&mut top, &registry, &chains, &InsecureOptions::default(), &[])
            .err()
            .expect("two 144-branch outbound bindings must exceed the shared 256-branch ceiling");

        assert!(
            err.to_string().contains("total branch count") && err.to_string().contains("256"),
            "binding an outbound chain must not reset the total-branch budget: {err}"
        );
    }

    #[test]
    fn outbound_binding_branch_budget_counts_listener_branches() {
        let mut registry = FilterRegistry::with_builtins();
        register_outbound_callout(&mut registry);

        let utility = entries("- filter: headers\n");
        let chains: HashMap<&str, &[FilterEntry]> = HashMap::from([("utility", utility.as_slice())]);

        let mut listener_branches = {
            use std::fmt::Write as _;
            let mut s = String::new();
            let mut emitted = 0;
            while emitted < 144 {
                s.push_str("- filter: request_id\n  branch_chains:\n");
                for _ in 0..16 {
                    if emitted >= 144 {
                        break;
                    }
                    writeln!(s, "    - name: top_br_{emitted}\n      chains: [utility]").unwrap();
                    emitted += 1;
                }
            }
            s
        };
        listener_branches.push_str(&outbound_callout_with_branches(144));

        let mut top = entries(&listener_branches);
        let err = FilterPipeline::build_with_chains(&mut top, &registry, &chains, &InsecureOptions::default(), &[])
            .err()
            .expect("listener branches plus a bound chain's branches must exceed the shared ceiling");

        assert!(
            err.to_string().contains("total branch count") && err.to_string().contains("256"),
            "the bound chain's branch budget must count the listener's existing branches: {err}"
        );
    }

    // Build top-level filter entries defining `count` branch chains (packed at
    // the 16-per-filter cap), each resolving to the known named chain `utility`
    // so only the branch name — not an inline sub-chain name — counts toward the
    // total-branch ceiling. `prefix` keeps branch names unique within the chain.
    fn filters_with_branches(count: usize, prefix: &str) -> String {
        use std::fmt::Write as _;
        let mut s = String::new();
        let mut emitted = 0;
        while emitted < count {
            s.push_str("- filter: request_id\n  branch_chains:\n");
            for _ in 0..16 {
                if emitted >= count {
                    break;
                }
                writeln!(s, "    - name: {prefix}_{emitted}\n      chains: [utility]").unwrap();
                emitted += 1;
            }
        }
        s
    }

    #[test]
    fn reused_named_outbound_chain_counts_branches_once() {
        let mut registry = FilterRegistry::with_builtins();
        register_outbound_callout(&mut registry);

        let utility = entries("- filter: headers\n");
        let outbound_yaml = filters_with_branches(130, "nb");
        let outbound = entries(&outbound_yaml);
        let chains: HashMap<&str, &[FilterEntry]> =
            HashMap::from([("utility", utility.as_slice()), ("outbound", outbound.as_slice())]);

        let mut top = entries(
            "
- filter: outbound_callout
  outbound_chain: outbound
- filter: outbound_callout
  outbound_chain: outbound
",
        );
        FilterPipeline::build_with_chains(&mut top, &registry, &chains, &InsecureOptions::default(), &[])
            .expect("a shared named outbound chain's branches must be counted once, not per binding");
    }

    #[test]
    fn outbound_named_and_inline_branches_share_config_wide_budget() {
        let mut registry = FilterRegistry::with_builtins();
        register_outbound_callout(&mut registry);

        let utility = entries("- filter: headers\n");
        let named_yaml = filters_with_branches(200, "nb");
        let named = entries(&named_yaml);
        let chains: HashMap<&str, &[FilterEntry]> =
            HashMap::from([("utility", utility.as_slice()), ("named_ob", named.as_slice())]);

        let top_yaml = format!(
            "- filter: outbound_callout\n  outbound_chain: named_ob\n{}",
            outbound_callout_with_branches(100)
        );
        let mut top = entries(&top_yaml);
        let err = FilterPipeline::build_with_chains(&mut top, &registry, &chains, &InsecureOptions::default(), &[])
            .err()
            .expect("a bound named chain (200) plus an inline chain (100) must exceed the config-wide 256 ceiling");

        assert!(
            err.to_string().contains("total branch count") && err.to_string().contains("256"),
            "the branch budget must span the whole configuration, not just the listener's own branches: {err}"
        );
    }

    // -------------------------------------------------------------------------
    // Outbound-depth vs branch-depth decoupling (issue #1074, F5)
    // -------------------------------------------------------------------------

    #[test]
    fn outbound_binding_branch_depth_starts_fresh() {
        let mut registry = FilterRegistry::with_builtins();
        register_outbound_callout(&mut registry);

        let intermediate = MAX_BRANCH_DEPTH - 1;
        let leaf = vec![make_entry("request_id")];
        let owned: Vec<Vec<FilterEntry>> = (1..=intermediate)
            .map(|i| {
                let target = if i == intermediate {
                    "leaf".to_owned()
                } else {
                    format!("d{}", i + 1)
                };
                fanout_chain(&target, 1, &format!("b{i}"))
            })
            .collect();
        let names: Vec<String> = (1..=intermediate).map(|i| format!("d{i}")).collect();
        let outbound = fanout_chain("d1", 1, "b0");

        let mut chains: HashMap<&str, &[FilterEntry]> =
            HashMap::from([("leaf", leaf.as_slice()), ("outbound", outbound.as_slice())]);
        for (name, chain) in names.iter().zip(owned.iter()) {
            chains.insert(name.as_str(), chain.as_slice());
        }

        let mut top = entries("- filter: outbound_callout\n  outbound_chain: outbound\n");
        FilterPipeline::build_with_chains(&mut top, &registry, &chains, &InsecureOptions::default(), &[])
            .expect("an outbound chain nested to the maximum branch depth must build");
    }

    // -------------------------------------------------------------------------
    // Outbound-pipeline ordering validation (issue #1074, F3)
    // -------------------------------------------------------------------------

    #[test]
    fn outbound_chain_ordering_violation_rejected() {
        let mut registry = FilterRegistry::with_builtins();
        register_outbound_callout(&mut registry);

        let mut top = entries(
            "
- filter: outbound_callout
  outbound_chain:
    name: outbound
    filters:
      - filter: load_balancer
        clusters:
          - name: web
            endpoints:
              - address: \"192.0.2.1:80\"
",
        );
        let chains = HashMap::new();
        let err = FilterPipeline::build_with_chains(&mut top, &registry, &chains, &InsecureOptions::default(), &[])
            .err()
            .expect("build should fail");

        assert!(
            err.to_string().contains("without a preceding router"),
            "an outbound chain whose load_balancer has no cluster selector must fail ordering \
             validation, not bind silently: {err}"
        );
    }

    #[test]
    fn outbound_chain_ordering_violation_downgraded_with_skip_flag() {
        let mut registry = FilterRegistry::with_builtins();
        register_outbound_callout(&mut registry);

        let mut top = entries(
            "
- filter: outbound_callout
  outbound_chain:
    name: outbound
    filters:
      - filter: load_balancer
        clusters:
          - name: web
            endpoints:
              - address: \"192.0.2.1:80\"
",
        );
        let chains = HashMap::new();
        let insecure = InsecureOptions {
            skip_pipeline_checks: SkipPipelineChecks {
                lb_without_router: true,
                ..SkipPipelineChecks::default()
            },
            ..InsecureOptions::default()
        };
        FilterPipeline::build_with_chains(&mut top, &registry, &chains, &insecure, &[])
            .expect("outbound chain must build when the ordering check is skipped");
    }

    // -------------------------------------------------------------------------
    // Review remediation: branch-chain constraint enforcement
    //
    // Inline outbound chains never appear in `Config::filter_chains`, so the
    // whole-config `validate_branch_chains` pass never sees them. Their branch
    // chains must still face the same core constraints — notably the
    // `max_iterations <= 100` ceiling that bounds re-entrant request loops —
    // instead of bypassing them and permitting an extremely long loop.
    // -------------------------------------------------------------------------

    #[test]
    fn outbound_chain_branch_max_iterations_over_ceiling_rejected() {
        let mut registry = FilterRegistry::with_builtins();
        register_outbound_callout(&mut registry);

        let mut top = entries(
            "
- filter: outbound_callout
  outbound_chain:
    name: outbound
    filters:
      - filter: request_id
        branch_chains:
          - name: loop
            max_iterations: 101
            rejoin: next
            chains:
              - name: sub
                filters:
                  - filter: headers
",
        );
        let chains = HashMap::new();
        let err = FilterPipeline::build_with_chains(&mut top, &registry, &chains, &InsecureOptions::default(), &[])
            .err()
            .expect("build should fail");

        assert!(
            err.to_string().contains("max_iterations") && err.to_string().contains("101"),
            "an outbound-chain branch exceeding the max_iterations ceiling must be rejected at \
             build time, not activate an unbounded re-entrant loop: {err}"
        );
    }

    // -------------------------------------------------------------------------
    // Review remediation: protocol-level suitability of bound filters
    //
    // A filtered sub-request runs an HTTP pipeline. A TCP-level filter placed in
    // an outbound chain builds without error but the HTTP executor silently
    // skips it at runtime, so the invalid configuration activates and behaves
    // unlike what the operator wrote. Reject it at build time.
    // -------------------------------------------------------------------------

    #[test]
    fn outbound_chain_with_tcp_filter_rejected() {
        let mut registry = FilterRegistry::with_builtins();
        register_outbound_callout(&mut registry);

        let mut top = entries(
            "
- filter: outbound_callout
  outbound_chain:
    name: outbound
    filters:
      - filter: tcp_access_log
",
        );
        let chains = HashMap::new();
        let err = FilterPipeline::build_with_chains(&mut top, &registry, &chains, &InsecureOptions::default(), &[])
            .err()
            .expect("build should fail");

        assert!(
            err.to_string().contains("tcp_access_log")
                && (err.to_string().contains("TCP") || err.to_string().contains("HTTP")),
            "a TCP-level filter in an HTTP outbound chain must be rejected at build time, not \
             silently skipped at runtime: {err}"
        );
    }

    #[test]
    fn outbound_chain_with_branch_nested_tcp_filter_rejected() {
        let mut registry = FilterRegistry::with_builtins();
        register_outbound_callout(&mut registry);

        let mut top = entries(
            "
- filter: outbound_callout
  outbound_chain:
    name: outbound
    filters:
      - filter: request_id
        branch_chains:
          - name: b1
            chains:
              - name: inner
                filters:
                  - filter: tcp_access_log
",
        );
        let chains = HashMap::new();
        let err = FilterPipeline::build_with_chains(&mut top, &registry, &chains, &InsecureOptions::default(), &[])
            .err()
            .expect("build should fail");

        assert!(
            err.to_string().contains("tcp_access_log")
                && (err.to_string().contains("TCP") || err.to_string().contains("HTTP")),
            "a TCP-level filter nested inside a branch of an HTTP outbound chain must be rejected at \
             build time, not silently skipped at runtime: {err}"
        );
    }

    // -------------------------------------------------------------------------
    // Review remediation: terminal filters rejected in outbound chains
    //
    // A terminal filter (e.g. `iterative_request_router`) can short-circuit the
    // request phase with a response and no upstream. The filtered sub-request
    // executor forwards to a resolved upstream and never surfaces that response,
    // so it drops the terminal action and then errors that no upstream resolved.
    // Reject terminal filters at build time instead.
    // -------------------------------------------------------------------------

    #[cfg(feature = "cloud-events-filter")]
    #[test]
    fn outbound_chain_with_request_completion_observer_is_accepted() {
        let mut registry = FilterRegistry::with_builtins();
        register_outbound_callout(&mut registry);
        let mut top = entries(
            "
- filter: outbound_callout
  outbound_chain:
    name: outbound
    filters:
      - filter: cloud_events
        on: request_complete
        destination: https://events.example.test/events
        source: urn:praxis:test
        type: test.event
",
        );
        let chains = HashMap::new();
        FilterPipeline::build_with_chains(&mut top, &registry, &chains, &InsecureOptions::default(), &[])
            .expect("an outbound chain can contain completion observers");
    }

    #[cfg(feature = "cloud-events-filter")]
    #[test]
    fn outbound_chain_keeps_supported_cloud_events_phases() {
        let mut registry = FilterRegistry::with_builtins();
        register_outbound_callout(&mut registry);
        for phase in ["response_headers", "response_complete"] {
            let yaml = format!(
                "- filter: outbound_callout\n  outbound_chain:\n    name: outbound\n    filters:\n      - filter: cloud_events\n        on: {phase}\n        destination: https://events.example.test/events\n        source: urn:praxis:test\n        type: test.event\n"
            );
            let mut top = entries(&yaml);
            let chains = HashMap::new();
            FilterPipeline::build_with_chains(&mut top, &registry, &chains, &InsecureOptions::default(), &[])
                .unwrap_or_else(|error| panic!("{phase} remains supported in outbound chains: {error}"));
        }
    }

    #[cfg(feature = "iterative-request-router")]
    #[test]
    #[expect(clippy::too_many_lines, reason = "inline valid-IRR YAML fixture")]
    fn outbound_chain_with_terminal_filter_rejected() {
        let mut registry = FilterRegistry::with_builtins();
        register_outbound_callout(&mut registry);

        let mut top = entries(
            "
- filter: outbound_callout
  outbound_chain:
    name: outbound
    filters:
      - filter: iterative_request_router
        initial_step: only
        max_iterations: 3
        steps:
          - name: only
            filters:
              - filter: router
                routes:
                  - path_prefix: \"/\"
                    cluster: svc
              - filter: load_balancer
                clusters:
                  - name: svc
                    endpoints:
                      - \"192.0.2.1:80\"
            on_result:
              - default: true
                done: true
",
        );
        let chains = HashMap::new();
        let err = FilterPipeline::build_with_chains(&mut top, &registry, &chains, &InsecureOptions::default(), &[])
            .err()
            .expect("build should fail");

        assert!(
            err.to_string().contains("terminal") && err.to_string().contains("iterative_request_router"),
            "a terminal filter in an outbound chain must be rejected at build time, not activate \
             and drop its terminal response at runtime: {err}"
        );
    }

    #[cfg(feature = "iterative-request-router")]
    #[test]
    #[expect(clippy::too_many_lines, reason = "inline valid-IRR YAML fixture nested in a branch")]
    fn outbound_chain_with_branch_nested_terminal_filter_rejected() {
        let mut registry = FilterRegistry::with_builtins();
        register_outbound_callout(&mut registry);

        let mut top = entries(
            "
- filter: outbound_callout
  outbound_chain:
    name: outbound
    filters:
      - filter: request_id
        branch_chains:
          - name: b1
            chains:
              - name: inner
                filters:
                  - filter: iterative_request_router
                    initial_step: only
                    max_iterations: 3
                    steps:
                      - name: only
                        filters:
                          - filter: router
                            routes:
                              - path_prefix: \"/\"
                                cluster: svc
                          - filter: load_balancer
                            clusters:
                              - name: svc
                                endpoints:
                                  - \"192.0.2.1:80\"
                        on_result:
                          - default: true
                            done: true
",
        );
        let chains = HashMap::new();
        let err = FilterPipeline::build_with_chains(&mut top, &registry, &chains, &InsecureOptions::default(), &[])
            .err()
            .expect("build should fail");

        assert!(
            err.to_string().contains("terminal") && err.to_string().contains("iterative_request_router"),
            "a terminal filter nested inside a branch of an outbound chain must be rejected at build \
             time, not activate and drop its terminal response at runtime: {err}"
        );
    }

    #[test]
    fn outbound_chain_with_custom_terminal_filter_rejected() {
        let mut registry = FilterRegistry::with_builtins();
        register_outbound_callout(&mut registry);
        register_custom_terminal(&mut registry);

        let mut top = entries(
            "
- filter: outbound_callout
  outbound_chain:
    name: outbound
    filters:
      - filter: custom_terminal
",
        );
        let chains = HashMap::new();
        let err = FilterPipeline::build_with_chains(&mut top, &registry, &chains, &InsecureOptions::default(), &[])
            .err()
            .expect("build should fail");

        assert!(
            err.to_string().contains("terminal") && err.to_string().contains("custom_terminal"),
            "a custom filter that declares it produces terminal responses must be rejected in an \
             outbound chain, not escape because its name is not a hard-coded builtin: {err}"
        );
    }

    // -------------------------------------------------------------------------
    // Review remediation: bound chains face the top-level per-chain filter cap
    // and empty-predicate condition validation
    //
    // A bound outbound chain never appears in `Config::filter_chains`, so the
    // whole-config `validate_filter_chains` walk never sees it. Without an
    // explicit bind-time check it would bypass the per-chain filter cardinality
    // limit and the `when`/`unless` empty-predicate validation top-level chains
    // face.
    // -------------------------------------------------------------------------

    #[test]
    fn outbound_chain_over_filter_limit_rejected() {
        let mut registry = FilterRegistry::with_builtins();
        register_outbound_callout(&mut registry);

        let filters_yaml = "      - filter: request_id\n".repeat(101);
        let top_yaml =
            format!("- filter: outbound_callout\n  outbound_chain:\n    name: outbound\n    filters:\n{filters_yaml}");
        let mut top = entries(&top_yaml);
        let chains = HashMap::new();
        let err = FilterPipeline::build_with_chains(&mut top, &registry, &chains, &InsecureOptions::default(), &[])
            .err()
            .expect("build should fail");

        assert!(
            err.to_string().contains("too many filters") && err.to_string().contains("101"),
            "an outbound chain exceeding the per-chain filter limit must be rejected at build time, \
             not build unbounded: {err}"
        );
    }

    #[test]
    fn outbound_chain_empty_condition_rejected() {
        let mut registry = FilterRegistry::with_builtins();
        register_outbound_callout(&mut registry);

        let mut top = entries(
            "
- filter: outbound_callout
  outbound_chain:
    name: outbound
    filters:
      - filter: request_id
        conditions:
          - unless: {}
",
        );
        let chains = HashMap::new();
        let err = FilterPipeline::build_with_chains(&mut top, &registry, &chains, &InsecureOptions::default(), &[])
            .err()
            .expect("build should fail");

        assert!(
            err.to_string().contains("condition 0 is empty"),
            "an outbound chain filter with an empty condition predicate must be rejected at build \
             time, the same as a top-level chain: {err}"
        );
    }

    #[test]
    fn outbound_chain_branch_nested_empty_condition_rejected() {
        let mut registry = FilterRegistry::with_builtins();
        register_outbound_callout(&mut registry);

        let mut top = entries(
            "
- filter: outbound_callout
  outbound_chain:
    name: outbound
    filters:
      - filter: request_id
        branch_chains:
          - name: b1
            chains:
              - name: inner
                filters:
                  - filter: headers
                    conditions:
                      - unless: {}
",
        );
        let chains = HashMap::new();
        let err = FilterPipeline::build_with_chains(&mut top, &registry, &chains, &InsecureOptions::default(), &[])
            .err()
            .expect("build should fail");

        assert!(
            err.to_string().contains("condition 0 is empty"),
            "an empty condition predicate nested inside a branch of an outbound chain must be \
             rejected at build time: {err}"
        );
    }

    // -------------------------------------------------------------------------
    // Reload / runtime-propagation contract (issue #1074, requirement 4)
    // -------------------------------------------------------------------------

    #[test]
    fn outbound_chain_surfaces_referenced_files_for_reload() {
        let mut registry = FilterRegistry::with_builtins();
        register_outbound_callout(&mut registry);
        register_outbound_probe(&mut registry);

        let mut top = entries(
            "
- filter: outbound_callout
  outbound_chain:
    name: outbound
    filters:
      - filter: outbound_probe
",
        );
        let chains = HashMap::new();
        let parent = FilterPipeline::build_with_chains(&mut top, &registry, &chains, &InsecureOptions::default(), &[])
            .expect("build pipeline");

        assert!(
            parent
                .referenced_files()
                .contains(&std::path::PathBuf::from("/etc/praxis/outbound-probe-doc.yaml")),
            "the rebuilt parent must surface documents referenced inside the bound outbound chain so \
             editing them triggers a hot reload"
        );
    }

    #[test]
    fn outbound_chain_surfaces_branch_nested_referenced_files_for_reload() {
        let mut registry = FilterRegistry::with_builtins();
        register_outbound_callout(&mut registry);
        register_outbound_probe(&mut registry);

        let mut top = entries(
            "
- filter: outbound_callout
  outbound_chain:
    name: outbound
    filters:
      - filter: request_id
        branch_chains:
          - name: b1
            chains:
              - name: inner
                filters:
                  - filter: outbound_probe
",
        );
        let chains = HashMap::new();
        let parent = FilterPipeline::build_with_chains(&mut top, &registry, &chains, &InsecureOptions::default(), &[])
            .expect("build pipeline");

        assert!(
            parent
                .referenced_files()
                .contains(&std::path::PathBuf::from("/etc/praxis/outbound-probe-doc.yaml")),
            "the rebuilt parent must surface documents referenced by filters nested inside a branch of \
             the bound outbound chain so editing them triggers a hot reload"
        );
    }

    #[test]
    fn outbound_pipeline_receives_and_retains_runtime_resources() {
        let mut registry = FilterRegistry::with_builtins();
        register_outbound_callout(&mut registry);

        let outbound = with_context(&registry, &[], |ctx| {
            let chain_ref = ChainRef::Inline {
                name: "outbound".to_owned(),
                filters: entries("- filter: request_id\n- filter: headers\n"),
            };
            ctx.bind_chain(&chain_ref).expect("bind outbound chain")
        });
        let mut callout = OutboundCallout {
            outbound: Arc::new(outbound),
        };

        assert!(
            !callout.outbound.records_filter_duration_metrics(),
            "the bound pipeline starts with metrics recording disabled"
        );

        callout.visit_nested_pipelines(&mut |pipeline| pipeline.set_record_filter_duration_metrics(true));

        assert!(
            callout.outbound.records_filter_duration_metrics(),
            "a runtime resource set on the parent must propagate into the bound outbound pipeline"
        );

        let mut observed = false;
        callout.visit_nested_pipelines(&mut |pipeline| observed = pipeline.records_filter_duration_metrics());
        assert!(
            observed,
            "the propagated runtime resource must persist on the bound outbound pipeline"
        );
    }

    #[test]
    fn outbound_chain_receives_insecure_options() {
        let applied = Arc::new(AtomicBool::new(false));
        let mut registry = FilterRegistry::with_builtins();
        register_outbound_callout(&mut registry);
        register_insecure_sink(&mut registry, Arc::clone(&applied));

        let mut top = entries(
            "
- filter: outbound_callout
  outbound_chain:
    name: outbound
    filters:
      - filter: insecure_sink
",
        );
        let chains = HashMap::new();
        let parent = FilterPipeline::build_with_chains(&mut top, &registry, &chains, &InsecureOptions::default(), &[])
            .expect("build pipeline");

        parent.apply_insecure_options(&InsecureOptions::default());

        assert!(
            applied.load(Ordering::SeqCst),
            "insecure options applied to the parent must reach filters inside the bound outbound chain"
        );
    }

    #[test]
    fn outbound_chain_applies_insecure_options_to_branch_nested_filters() {
        let applied = Arc::new(AtomicBool::new(false));
        let mut registry = FilterRegistry::with_builtins();
        register_outbound_callout(&mut registry);
        register_insecure_sink(&mut registry, Arc::clone(&applied));

        let mut top = entries(
            "
- filter: outbound_callout
  outbound_chain:
    name: outbound
    filters:
      - filter: request_id
        branch_chains:
          - name: b1
            chains:
              - name: inner
                filters:
                  - filter: insecure_sink
",
        );
        let chains = HashMap::new();
        let parent = FilterPipeline::build_with_chains(&mut top, &registry, &chains, &InsecureOptions::default(), &[])
            .expect("build pipeline");

        parent.apply_insecure_options(&InsecureOptions::default());

        assert!(
            applied.load(Ordering::SeqCst),
            "insecure options applied to the parent must reach filters nested inside a branch of the \
             bound outbound chain"
        );
    }

    #[test]
    #[expect(clippy::too_many_lines, reason = "two-version reload with explicit YAML fixtures")]
    fn rebuilt_outbound_pipeline_reflects_config_change() {
        let sink = Arc::new(Mutex::new(None));
        let mut registry = FilterRegistry::with_builtins();
        register_probe(&mut registry, Arc::clone(&sink));
        let chains = HashMap::new();

        let mut v1 = entries(
            "
- filter: test_callout
  outbound_chain:
    name: outbound
    filters:
      - filter: request_id
      - filter: headers
",
        );
        FilterPipeline::build_with_chains(&mut v1, &registry, &chains, &InsecureOptions::default(), &[])
            .expect("build v1");
        assert_eq!(
            *sink.lock().expect("sink lock"),
            Some(2),
            "v1 binds a 2-filter outbound chain"
        );

        let mut v2 = entries(
            "
- filter: test_callout
  outbound_chain:
    name: outbound
    filters:
      - filter: request_id
      - filter: headers
      - filter: compression
",
        );
        FilterPipeline::build_with_chains(&mut v2, &registry, &chains, &InsecureOptions::default(), &[])
            .expect("build v2");
        assert_eq!(
            *sink.lock().expect("sink lock"),
            Some(3),
            "rebuilding after a config change must re-bind the outbound chain from the new config"
        );
    }

    // -------------------------------------------------------------------------
    // Cluster References
    // -------------------------------------------------------------------------

    // A top-level cluster declaration with one endpoint.
    fn declared_cluster(name: &str) -> praxis_core::config::Cluster {
        serde_yaml::from_str(&format!("name: {name}\nendpoints: [\"127.0.0.1:9\"]\n")).expect("cluster yaml")
    }

    // Run `f` with a build context over `registry` whose top-level clusters
    // are `clusters`, mirroring what a listener build assembles.
    fn with_context<R>(
        registry: &FilterRegistry,
        clusters: &[praxis_core::config::Cluster],
        f: impl FnOnce(&ChainBindingContext<'_>) -> R,
    ) -> R {
        let stack = ResolutionStack::new();
        let chains: HashMap<&str, &[FilterEntry]> = HashMap::new();
        let insecure = InsecureOptions::default();
        let (budget, branches) = (Cell::new(0), Cell::new(0));
        let decls = ClusterDeclarations::new(clusters);
        let service_refs = RefCell::new(Vec::new());
        let usage = RefCell::new(std::collections::BTreeSet::new());
        let ctx = crate::context_build::PipelineBuildContext::new(
            registry,
            crate::context_build::ServiceBuildView::empty(),
            &chains,
            "",
            &insecure,
            &decls,
            &stack,
            &budget,
            &branches,
            &service_refs,
            &usage,
        );
        f(&ChainBindingContext::new(&ctx))
    }

    // Run `f` with a binding context whose top-level clusters are `clusters`.
    fn with_cluster_ctx<R>(
        clusters: &[praxis_core::config::Cluster],
        f: impl FnOnce(&ChainBindingContext<'_>) -> R,
    ) -> R {
        with_context(&FilterRegistry::with_builtins(), clusters, f)
    }

    #[test]
    fn cluster_resolves_a_top_level_declaration() {
        let clusters = [declared_cluster("weather-mcp")];
        let name = with_cluster_ctx(&clusters, |ctx| {
            ctx.cluster("weather-mcp").expect("declared cluster").name().to_owned()
        });
        assert_eq!(name, "weather-mcp");
    }

    #[test]
    fn cluster_rejects_literal_cloud_metadata_endpoints() {
        for endpoint in ["169.254.169.254:80", "[fd00:ec2::254]:80"] {
            let yaml = format!("name: upstream\nendpoints: ['127.0.0.1:8080', '{endpoint}']");
            let clusters = [serde_yaml::from_str(&yaml).expect("cluster yaml")];
            let Err(error) = with_cluster_ctx(&clusters, |ctx| ctx.cluster("upstream")) else {
                panic!("binding accepted metadata endpoint {endpoint}");
            };
            assert!(error.to_string().contains("is a cloud metadata address"), "{error}");
        }
    }

    #[test]
    fn cluster_reports_unset_http_options_and_plaintext() -> Result<(), FilterError> {
        let clusters = [declared_cluster("upstream")];
        let cluster = with_cluster_ctx(&clusters, |ctx| ctx.cluster("upstream"))?;

        assert_eq!(cluster.authority(), None);
        assert_eq!(cluster.base_path(), None);
        assert!(!cluster.uses_tls());
        Ok(())
    }

    #[test]
    fn cluster_reports_fixed_authority_normalized_path_and_tls() -> Result<(), FilterError> {
        let clusters = [serde_yaml::from_str(
            r#"
name: upstream
endpoints: ["127.0.0.1:8443"]
http:
  authority: Storage.Example:443
  base_path: /storage/
tls: {}
"#,
        )?];
        let cluster = with_cluster_ctx(&clusters, |ctx| ctx.cluster("upstream"))?;

        assert_eq!(cluster.authority(), Some("Storage.Example:443"));
        assert_eq!(cluster.base_path(), Some("/storage"));
        assert!(cluster.uses_tls());
        Ok(())
    }

    #[test]
    fn cluster_reports_no_fixed_authority_or_prefix_for_endpoint_authority_and_root_path() -> Result<(), FilterError> {
        let clusters = [serde_yaml::from_str(
            r#"
name: upstream
endpoints: ["127.0.0.1:80", "127.0.0.1:8080"]
http:
  authority: { from: endpoint }
  base_path: /
"#,
        )?];
        let cluster = with_cluster_ctx(&clusters, |ctx| ctx.cluster("upstream"))?;

        assert_eq!(cluster.authority(), None);
        assert_eq!(cluster.base_path(), None);
        Ok(())
    }

    #[test]
    fn cluster_rejects_an_unknown_name() {
        let clusters = [declared_cluster("weather-mcp")];
        let Err(error) = with_cluster_ctx(&clusters, |ctx| ctx.cluster("nope")) else {
            panic!("an undeclared cluster must fail to bind");
        };
        assert!(
            error.to_string().contains("unknown cluster 'nope'"),
            "error must name the missing cluster: {error}"
        );
    }

    #[test]
    fn cluster_returns_the_same_handle_for_the_same_name() {
        let clusters = [declared_cluster("weather-mcp")];
        with_cluster_ctx(&clusters, |ctx| {
            let first = ctx.cluster("weather-mcp").expect("first bind");
            let second = ctx.cluster("weather-mcp").expect("second bind");
            assert!(
                first.ptr_eq(&second),
                "one build must hand out one shared handle per cluster"
            );
        });
    }

    // A registry with a chain-binding filter that binds cluster `name` and
    // hands the handle to the test through `held`.
    #[cfg(feature = "slow-start")]
    fn cluster_holder_registry(name: &'static str, held: &Arc<Mutex<Option<ClusterRef>>>) -> FilterRegistry {
        let sink = Arc::clone(held);
        let mut registry = FilterRegistry::with_builtins();
        registry
            .register_chain_binding(
                "test_cluster_holder",
                Arc::new(move |_config: &serde_yaml::Value, ctx: &ChainBindingContext<'_>| {
                    *sink.lock().expect("sink lock") = Some(ctx.cluster(name)?);
                    let filter: Box<dyn HttpFilter> = Box::new(ProbeFilter);
                    Ok(filter)
                }),
            )
            .expect("register test_cluster_holder");
        registry
    }

    #[cfg(feature = "slow-start")]
    #[test]
    fn issued_cluster_refs_open_their_ramp_on_install() {
        let held: Arc<Mutex<Option<ClusterRef>>> = Arc::new(Mutex::new(None));
        let registry = cluster_holder_registry("ramped", &held);
        let clusters: Vec<praxis_core::config::Cluster> = serde_yaml::from_str(
            "- name: ramped\n  slow_start:\n    window_ms: 30000\n  endpoints: [\"127.0.0.1:9\", \"127.0.0.1:10\"]\n",
        )
        .expect("clusters yaml");
        let mut top = entries("- filter: test_cluster_holder\n");
        let mut pipeline = FilterPipeline::build_with_chains(
            &mut top,
            &registry,
            &HashMap::new(),
            &InsecureOptions::default(),
            &clusters,
        )
        .expect("build pipeline");
        let cluster = held.lock().expect("held lock").clone().expect("factory ran");
        assert!(!cluster.ramp_attached(), "the ramp attaches only on install");

        pipeline.set_slow_start_registry(Arc::new(crate::SlowStartRegistry::new()));

        assert!(
            cluster.ramp_attached(),
            "installing the pipeline must attach the ramp of every cluster its filters bound"
        );
    }
}
