// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Unified pipeline build context (HTTP + TCP).
//!
//! Every pipeline construction path — top-level listener chains, branch
//! sub-chains, `iterative_request_router` steps, and chain-binding outbound
//! callouts — resolves through one [`PipelineBuildContext`], so a filter
//! built anywhere in a listener's tree sees the same registry, named-chain
//! table, cycle-detection stack, budgets, and service-reference ledger.
//!
//! The context exists only while a pipeline is being built; it never
//! reaches [`FilterPipeline`] at request time. Filters that need a
//! registry-managed service declare a late-bound [`ServiceRef`] with
//! [`PipelineBuildContext::reference`], which type-checks the name against
//! the validated `services:` section at build time and records an
//! [`ErasedRef`] activation slot in the returned [`PreparedPipeline`]. The
//! server composition layer binds activated instances into those slots
//! after provisioning.
//!
//! [`FilterPipeline`]: crate::FilterPipeline
//! [`ServiceRef`]: crate::service::ServiceRef

use std::{
    any::{TypeId, type_name},
    cell::{Cell, RefCell},
    collections::{BTreeSet, HashMap},
    sync::Arc,
};

#[cfg(feature = "chain-binding")]
use praxis_core::config::ChainRef;
#[cfg(feature = "chain-binding")]
use praxis_core::config::{
    validate_chain_entries_branch_chains, validate_chain_entries_cardinality, validate_chain_entries_conditions,
    validate_chain_entries_inline_clusters,
};
use praxis_core::{
    config::{ClusterDeclarations, FilterEntry, InsecureOptions},
    subrequest::SubRequestConnector,
};

#[cfg(feature = "chain-binding")]
use crate::ClusterRef;
#[cfg(feature = "chain-binding")]
use crate::binding::MAX_OUTBOUND_CHAIN_DEPTH;
use crate::{
    AnyFilter, FilterError, FilterPipeline, FilterRegistry,
    binding::ResolutionStack,
    factory::FilterFactory,
    filter::HttpFilter,
    service::{ServiceEntry, ServiceError, ServiceGeneration, ServiceRef, ValidatedServices},
    tcp_filter::TcpFilter,
};

// -----------------------------------------------------------------------------
// ServiceBuildView
// -----------------------------------------------------------------------------

/// The read-only view of a validated `services:` section a pipeline build
/// resolves references against.
///
/// Build-time reference checks are side-effect-free: [`Self::reference`]
/// verifies the name exists and its payload type matches `T` using the
/// validation-time `TypeId`, then returns an unbound [`ServiceRef`] — no
/// service is constructed.
///
/// [`ServiceRef`]: crate::service::ServiceRef
#[derive(Clone, Copy)]
pub struct ServiceBuildView<'a> {
    /// The validated instances, or `None` when the build has no services.
    validated: Option<&'a ValidatedServices>,
}

impl<'a> ServiceBuildView<'a> {
    /// A view over no services: every reference fails with
    /// [`ServiceError::UnknownService`].
    #[must_use]
    pub const fn empty() -> Self {
        Self { validated: None }
    }

    /// A view over `validated` (`None` behaves like [`Self::empty`]).
    #[must_use]
    pub const fn new(validated: Option<&'a ValidatedServices>) -> Self {
        Self { validated }
    }

    /// An unbound [`ServiceRef`] to the service called `name`, type-checked
    /// against the validated payload `TypeId`.
    ///
    /// # Errors
    ///
    /// Returns [`ServiceError::UnknownService`] when no instance was
    /// validated under `name` (including when the view is empty), and
    /// [`ServiceError::TypeMismatch`] when the instance's payload type is
    /// not `T`.
    #[expect(
        clippy::trivially_copy_pass_by_ref,
        reason = "the frozen contract pins `reference` to `&self`"
    )]
    pub fn reference<T: Send + Sync + 'static>(&self, name: &str) -> Result<ServiceRef<T>, ServiceError> {
        let validated = self
            .validated
            .ok_or_else(|| ServiceError::UnknownService { name: name.to_owned() })?;
        let (_, type_id, declared_type_name, _) = validated.identity(name)?;
        if type_id != TypeId::of::<T>() {
            return Err(ServiceError::TypeMismatch {
                name: name.to_owned(),
                expected: type_name::<T>(),
                actual: declared_type_name,
            });
        }
        Ok(ServiceRef::new(name))
    }
}

// -----------------------------------------------------------------------------
// ErasedRef
// -----------------------------------------------------------------------------

/// Activation closure recorded per reference: binds a handle minted from the
/// activated generation entry into the reference's slot (crate-internal).
pub(crate) type ErasedBind = Box<dyn Fn(&ServiceEntry) -> Result<(), ServiceError> + Send + Sync>;

/// A type-erased activation slot recorded at build time.
///
/// One slot exists per `ctx.reference` call — from a filter factory through
/// [`PipelineBuildContext::reference`], or from a pipeline extension through
/// [`ErasedRef::new`] — and every slot lands on the listener's
/// [`PreparedPipeline`] ledger. Activation (see [`PreparedPipeline::activate`])
/// binds the activated instance into the slot; the closure re-checks the
/// payload downcast then, so a type mismatch is impossible even across a hot
/// reload that re-provisions the service.
///
/// Filters only ever see the typed [`ServiceRef`]; this erased form exists so
/// the server composition layer can merge extension-declared references into
/// the same ledger the filter build recorded.
///
/// [`ServiceRef`]: crate::service::ServiceRef
/// [`PipelineBuildContext::reference`]: PipelineBuildContext::reference
/// [`PreparedPipeline::activate`]: PreparedPipeline::activate
pub struct ErasedRef {
    /// Name of the referenced service.
    pub(crate) name: String,
    /// Binds a handle minted from the activated instance into the slot.
    pub(crate) bind: ErasedBind,
}

impl ErasedRef {
    /// Erase a [`ServiceRef`] into its activation record.
    ///
    /// The bind closure clones the reference (sharing its activation slot),
    /// mints a typed handle from the activated generation entry, acquiring
    /// the instance lease the handle holds, and binds it into the slot,
    /// re-checking the payload downcast at activation time.
    ///
    /// [`ServiceRef`]: crate::service::ServiceRef
    #[must_use]
    pub fn new<T: Send + Sync + 'static>(reference: &ServiceRef<T>) -> Self {
        let name = reference.name().to_owned();
        let slot = reference.clone();
        ErasedRef {
            name: name.clone(),
            bind: Box::new(move |entry: &ServiceEntry| {
                let handle = entry.instance.handle::<T>(&name)?;
                slot.bind(handle).map_err(|_already_bound| {
                    ServiceError::Config(format!("service '{name}' was already activated"))
                })?;
                Ok(())
            }),
        }
    }
}

// -----------------------------------------------------------------------------
// ContextFilterFactory
// -----------------------------------------------------------------------------

/// Factory closure for an HTTP filter that resolves build-time context.
pub type HttpContextFilterFactory = Arc<
    dyn Fn(&serde_yaml::Value, &PipelineBuildContext<'_>) -> Result<Box<dyn HttpFilter>, FilterError> + Send + Sync,
>;

/// Factory closure for a TCP filter that resolves build-time context.
pub type TcpContextFilterFactory =
    Arc<dyn Fn(&serde_yaml::Value, &PipelineBuildContext<'_>) -> Result<Box<dyn TcpFilter>, FilterError> + Send + Sync>;

/// Factory closure for a datagram filter (feature-gated like `FilterFactory::Udp`).
#[cfg(feature = "udp-proxy")]
pub type UdpContextFilterFactory = Arc<
    dyn Fn(&serde_yaml::Value, &PipelineBuildContext<'_>) -> Result<Box<dyn crate::UdpFilter>, FilterError>
        + Send
        + Sync,
>;

/// A protocol-tagged factory whose closure receives the unified
/// [`PipelineBuildContext`].
///
/// Both HTTP and TCP (and, under `udp-proxy`, UDP) filters register through
/// this one type via [`FilterRegistry::register_with_context`] /
/// [`FilterRegistry::register_with_context_and_class`], and the built-in
/// factories that need build-time context (chain binding, the iterative
/// request router, `policy`) wrap their constructors into it.
///
/// [`FilterRegistry::register_with_context`]: crate::FilterRegistry::register_with_context
/// [`FilterRegistry::register_with_context_and_class`]: crate::FilterRegistry::register_with_context_and_class
#[derive(Clone)]
pub enum ContextFilterFactory {
    /// A factory for HTTP-level filters.
    Http(HttpContextFilterFactory),

    /// A factory for TCP-level filters.
    Tcp(TcpContextFilterFactory),

    /// A factory for datagram filters.
    #[cfg(feature = "udp-proxy")]
    Udp(UdpContextFilterFactory),
}

impl ContextFilterFactory {
    /// Wrap an HTTP context factory closure.
    #[must_use]
    pub fn http<F>(factory: F) -> Self
    where
        F: Fn(&serde_yaml::Value, &PipelineBuildContext<'_>) -> Result<Box<dyn HttpFilter>, FilterError>
            + Send
            + Sync
            + 'static,
    {
        Self::Http(Arc::new(factory))
    }

    /// Wrap a TCP context factory closure.
    #[must_use]
    pub fn tcp<F>(factory: F) -> Self
    where
        F: Fn(&serde_yaml::Value, &PipelineBuildContext<'_>) -> Result<Box<dyn TcpFilter>, FilterError>
            + Send
            + Sync
            + 'static,
    {
        Self::Tcp(Arc::new(factory))
    }

    /// Instantiate the filter through `ctx`, preserving its protocol level.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] when the factory closure rejects the config.
    pub(crate) fn create(
        &self,
        config: &serde_yaml::Value,
        ctx: &PipelineBuildContext<'_>,
    ) -> Result<AnyFilter, FilterError> {
        match self {
            Self::Http(factory) => Ok(AnyFilter::Http(factory(config, ctx)?)),
            Self::Tcp(factory) => Ok(AnyFilter::Tcp(factory(config, ctx)?)),
            #[cfg(feature = "udp-proxy")]
            Self::Udp(factory) => factory(config, ctx).map(AnyFilter::Udp),
        }
    }
}

impl From<FilterFactory> for ContextFilterFactory {
    /// Wrap a self-contained [`FilterFactory`] so it ignores the build
    /// context and builds exactly as before the unification.
    fn from(factory: FilterFactory) -> Self {
        match factory {
            FilterFactory::Http(factory) => Self::Http(Arc::new(
                move |config: &serde_yaml::Value, _ctx: &PipelineBuildContext<'_>| factory(config),
            )),
            FilterFactory::Tcp(factory) => Self::Tcp(Arc::new(
                move |config: &serde_yaml::Value, _ctx: &PipelineBuildContext<'_>| factory(config),
            )),
            #[cfg(feature = "udp-proxy")]
            FilterFactory::Udp(factory) => Self::Udp(Arc::new(
                move |config: &serde_yaml::Value, _ctx: &PipelineBuildContext<'_>| factory(config),
            )),
        }
    }
}

#[cfg(feature = "chain-binding")]
impl From<crate::binding::ChainBindingHttpFactory> for ContextFilterFactory {
    /// Adapt an application chain-binding factory (whose closure receives the
    /// historical [`ChainBindingContext`] handle) to the unified context.
    ///
    /// [`ChainBindingContext`]: crate::ChainBindingContext
    fn from(factory: crate::binding::ChainBindingHttpFactory) -> Self {
        Self::Http(Arc::new(
            move |config: &serde_yaml::Value, ctx: &PipelineBuildContext<'_>| {
                let binding = crate::binding::ChainBindingContext::new(ctx);
                factory(config, &binding)
            },
        ))
    }
}

// -----------------------------------------------------------------------------
// ServerBuildContext / PipelineBuildState / PipelineBuildContext
// -----------------------------------------------------------------------------

/// Server-level resources one pipeline build resolves against.
#[derive(Clone, Copy)]
pub struct ServerBuildContext<'a> {
    /// The registry every filter factory resolves through.
    pub filters: &'a FilterRegistry,

    /// The validated `services:` section, if the build may reference services.
    pub services: ServiceBuildView<'a>,

    /// Top-level cluster declarations, for resolving cluster references in
    /// inline outbound chains.
    pub top_level_clusters: &'a ClusterDeclarations<'a>,
}

/// Build-wide mutable state shared by every nested pipeline of one listener.
#[derive(Clone, Copy)]
pub struct PipelineBuildState<'a> {
    /// Name of the listener being built.
    pub listener: &'a str,

    /// Operator's declared insecure posture, threaded so nested chains are
    /// gated by the same SSRF/TLS-verify rules as top-level chains.
    pub insecure: &'a InsecureOptions,

    /// Shared cycle-detection stack (crate-internal).
    pub(crate) resolution: &'a ResolutionStack,

    /// Current *outbound* nesting depth: how many outbound bindings deep
    /// this pipeline sits, tracked independently of branch depth.
    pub outbound_depth: usize,

    /// Build-wide count of materialized filter instances, shared across
    /// branch resolution and outbound binding alike.
    pub instance_budget: &'a Cell<usize>,

    /// Build-wide count of branch *definitions*, checked against the core
    /// total-branch ceiling.
    pub branch_budget: &'a Cell<usize>,

    /// Service activation slots recorded by this build, shared across every
    /// nested pipeline so `ctx.reference` anywhere lands on the listener's
    /// ledger (crate-internal).
    pub(crate) service_refs: &'a RefCell<Vec<ErasedRef>>,

    /// Names of every service the build's filters reference.
    pub usage: &'a RefCell<BTreeSet<String>>,
}

/// The unified construction-time context threaded through HTTP and TCP
/// pipeline construction.
///
/// One context (and its shared [`PipelineBuildState`]) spans a listener's
/// whole build tree: top-level entries, branch sub-chains, IRR step
/// pipelines, and chain-binding outbound callouts all resolve through
/// copies of it, so cycles, budgets, and the service-reference ledger are
/// global to the build. It exists only during construction; it is never
/// stored on the serving [`FilterPipeline`].
///
/// [`FilterPipeline`]: crate::FilterPipeline
#[derive(Clone, Copy)]
pub struct PipelineBuildContext<'a> {
    /// Server-level build resources.
    pub server: ServerBuildContext<'a>,

    /// Build-wide shared state.
    pub pipeline: PipelineBuildState<'a>,

    /// Top-level named-chain lookup table (crate-internal).
    pub(crate) chains: &'a HashMap<&'a str, &'a [FilterEntry]>,
}

impl<'a> PipelineBuildContext<'a> {
    /// Assemble a top-level build context from the shared build resources.
    #[expect(
        clippy::too_many_arguments,
        reason = "bundles every shared build resource once per listener build"
    )]
    pub(crate) fn new(
        filters: &'a FilterRegistry,
        services: ServiceBuildView<'a>,
        chains: &'a HashMap<&'a str, &'a [FilterEntry]>,
        listener: &'a str,
        insecure: &'a InsecureOptions,
        top_level_clusters: &'a ClusterDeclarations<'a>,
        resolution: &'a ResolutionStack,
        instance_budget: &'a Cell<usize>,
        branch_budget: &'a Cell<usize>,
        service_refs: &'a RefCell<Vec<ErasedRef>>,
        usage: &'a RefCell<BTreeSet<String>>,
    ) -> Self {
        Self {
            server: ServerBuildContext {
                filters,
                services,
                top_level_clusters,
            },
            pipeline: PipelineBuildState {
                listener,
                insecure,
                resolution,
                outbound_depth: 0,
                instance_budget,
                branch_budget,
                service_refs,
                usage,
            },
            chains,
        }
    }

    /// Run `f` with a standalone build context: no named chains, no
    /// validated services, a fresh cycle-detection stack, and fresh budgets,
    /// at outbound depth zero.
    ///
    /// This is the fallback for a context-aware factory invoked outside a
    /// chain-aware build — [`FilterRegistry::create`] and an
    /// `iterative_request_router` built directly. With no containing build
    /// to inherit from, named-chain resolution is unavailable and every
    /// shared budget starts empty; the real listener path builds through
    /// [`FilterPipeline::prepare_with_context`].
    ///
    /// [`FilterRegistry::create`]: crate::FilterRegistry::create
    /// [`FilterPipeline::prepare_with_context`]: crate::FilterPipeline::prepare_with_context
    pub(crate) fn with_standalone<R>(
        filters: &FilterRegistry,
        insecure: &InsecureOptions,
        f: impl FnOnce(&PipelineBuildContext<'_>) -> R,
    ) -> R {
        let chains: HashMap<&str, &[FilterEntry]> = HashMap::new();
        let resolution = ResolutionStack::new();
        let instance_budget = Cell::new(0);
        let branch_budget = Cell::new(0);
        let service_refs = RefCell::new(Vec::new());
        let usage = RefCell::new(BTreeSet::new());
        let clusters = ClusterDeclarations::default();
        let ctx = PipelineBuildContext::new(
            filters,
            ServiceBuildView::empty(),
            &chains,
            "",
            insecure,
            &clusters,
            &resolution,
            &instance_budget,
            &branch_budget,
            &service_refs,
            &usage,
        );
        f(&ctx)
    }

    /// Run `f` with a staging ledger and commit its service references only
    /// if it returns `Ok`.
    ///
    /// A factory can call [`Self::reference`] (directly or through a nested
    /// `bind_chain` / `build_nested_step_pipeline`) and then fail or swallow a
    /// nested build error. Staging keeps such partial references out of the
    /// listener's [`PreparedPipeline`] unless the enclosing factory actually
    /// returns successfully.
    pub(crate) fn staged<R>(
        &self,
        f: impl FnOnce(&PipelineBuildContext<'_>) -> Result<R, FilterError>,
    ) -> Result<R, FilterError> {
        let service_refs = RefCell::new(Vec::new());
        let usage = RefCell::new(BTreeSet::new());
        let staged = PipelineBuildContext {
            server: self.server,
            pipeline: PipelineBuildState {
                listener: self.pipeline.listener,
                insecure: self.pipeline.insecure,
                resolution: self.pipeline.resolution,
                outbound_depth: self.pipeline.outbound_depth,
                instance_budget: self.pipeline.instance_budget,
                branch_budget: self.pipeline.branch_budget,
                service_refs: &service_refs,
                usage: &usage,
            },
            chains: self.chains,
        };
        let result = f(&staged)?;
        self.pipeline
            .service_refs
            .borrow_mut()
            .extend(service_refs.into_inner());
        self.pipeline.usage.borrow_mut().extend(usage.into_inner());
        Ok(result)
    }

    /// The registry's sub-request connector handed to `policy` filters.
    #[must_use]
    pub fn policy_connector(&self) -> Option<&SubRequestConnector> {
        self.server.filters.policy_connector()
    }

    /// Whether this build defers resource initialization for candidate
    /// validation (sinks, policy engine initialization).
    #[must_use]
    pub fn validation_only(&self) -> bool {
        self.server.filters.validation_only()
    }

    /// Resolve a typed, late-bound reference to the named service and
    /// record it on the listener's build ledger.
    ///
    /// The name and payload type are checked against the validated
    /// `services:` section now, at build time; the returned [`ServiceRef`]
    /// resolves only once the composition layer binds the activated
    /// instance into the recorded slot. Because the ledger
    /// (`service_refs` and `usage` on [`PipelineBuildState`]) is shared
    /// across every nested pipeline, a reference from a top-level filter, a
    /// branch chain, an IRR step, or a `bind_chain` outbound callout all
    /// land on the same [`PreparedPipeline`].
    ///
    /// # Errors
    ///
    /// Returns the [`ServiceError`] from [`ServiceBuildView::reference`]:
    /// [`ServiceError::UnknownService`] for an undeclared name and
    /// [`ServiceError::TypeMismatch`] for a wrong payload type. No service
    /// is constructed either way.
    ///
    /// [`ServiceRef`]: crate::service::ServiceRef
    pub fn reference<T: Send + Sync + 'static>(&self, name: &str) -> Result<ServiceRef<T>, ServiceError> {
        let reference = self.server.services.reference::<T>(name)?;
        self.pipeline.service_refs.borrow_mut().push(ErasedRef::new(&reference));
        self.pipeline.usage.borrow_mut().insert(name.to_owned());
        Ok(reference)
    }

    /// The registry nested sub-request pipelines resolve through: the
    /// executor's HTTP writer selection rather than the listener's.
    #[cfg(any(feature = "chain-binding", feature = "iterative-request-router"))]
    fn subrequest_registry(&self) -> &'a FilterRegistry {
        #[cfg(feature = "bandwidth")]
        {
            self.pipeline.resolution.subrequest_registry.get_or_init(|| {
                self.server
                    .filters
                    .for_protocol(praxis_core::config::ProtocolKind::Http)
            })
        }
        #[cfg(not(feature = "bandwidth"))]
        self.server.filters
    }

    /// A copy of this context for a nested sub-request pipeline (a bound
    /// outbound chain or an IRR step): filters resolve through the
    /// sub-request registry, and the shared state (budgets, cycle stack,
    /// service ledger, named chains) carries over unchanged.
    #[cfg(any(feature = "chain-binding", feature = "iterative-request-router"))]
    fn subrequest_context(&self) -> Self {
        let mut nested = *self;
        nested.server.filters = self.subrequest_registry();
        nested
    }

    /// A copy of this context at a deeper outbound nesting level.
    #[cfg(feature = "chain-binding")]
    fn with_outbound_depth(mut self, outbound_depth: usize) -> Self {
        self.pipeline.outbound_depth = outbound_depth;
        self
    }

    /// Resolve a chain reference into a prebuilt outbound [`FilterPipeline`].
    ///
    /// Named references resolve against the top-level `filter_chains`;
    /// inline references embed their filters directly. Nested filters
    /// resolve through the active registry, so application-registered
    /// filters are available. Reference cycles and excessive nesting are
    /// rejected here, before the pipeline is activated.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if the reference is unknown, forms a cycle,
    /// exceeds the maximum nesting depth, or any nested filter fails to
    /// build.
    ///
    /// [`FilterPipeline`]: crate::FilterPipeline
    #[cfg(feature = "chain-binding")]
    pub fn bind_chain(&self, chain_ref: &ChainRef) -> Result<FilterPipeline, FilterError> {
        self.staged(|ctx| ctx.bind_chain_inner(chain_ref))
    }

    /// Build a bound outbound chain against a staged ledger (private).
    #[cfg(feature = "chain-binding")]
    #[expect(
        clippy::too_many_lines,
        reason = "sequential bind-time validation mirrors the top-level chain checks one-to-one"
    )]
    fn bind_chain_inner(&self, chain_ref: &ChainRef) -> Result<FilterPipeline, FilterError> {
        if self.pipeline.outbound_depth >= MAX_OUTBOUND_CHAIN_DEPTH {
            return Err(format!("outbound chain nesting depth exceeds maximum ({MAX_OUTBOUND_CHAIN_DEPTH})").into());
        }
        let (name, mut entries) = self.resolve_ref(chain_ref)?;
        // Inline references never appear in `Config::filter_chains`, so
        // whole-config validation cannot resolve their cluster references;
        // named references are top-level chains it already resolved.
        if name.is_none() {
            praxis_core::config::resolve_chain_entries_references(
                "<inline>",
                &mut entries,
                self.server.top_level_clusters,
            )
            .map_err(|err| FilterError::from(err.to_string()))?;
        }
        // Named references participate in cycle detection; the guard pops
        // the name when this resolution returns. Inline references carry no
        // name to key on and are bounded by depth alone.
        let _guard = name.map(|n| self.pipeline.resolution.enter(n)).transpose()?;
        self.validate_bound_entries(name, &entries)?;
        // The bound pipeline is independent, so filter IDs restart at zero and
        // its branch nesting restarts at zero too — outbound binding is a fresh
        // pipeline boundary, not a continuation of the parent's branch depth.
        // Only the *outbound* depth advances (so runaway nested bindings are
        // still bounded), and the materialization budget is the parent build's,
        // forwarded so the whole build stays under one ceiling.
        let mut next_filter_id: usize = 0;
        let nested = self
            .subrequest_context()
            .with_outbound_depth(self.pipeline.outbound_depth + 1);
        let filters = crate::pipeline::build_branch::resolve_chain_filters_with_stack(
            &mut entries,
            &nested,
            0,
            &mut next_filter_id,
        )?;
        let pipeline = FilterPipeline::from_nested_filters(filters)?;
        Self::reject_non_http_filters(&pipeline, name)?;
        Self::reject_terminal_filters(&pipeline, name)?;
        // A bound outbound chain is a real pipeline, so hold it to the same
        // structural ordering validation top-level chains face — a
        // `load_balancer` with no cluster selector, a misplaced terminal
        // filter, etc. would otherwise 502 at request time instead of
        // failing the build.
        self.enforce_bound_ordering(&pipeline, &entries, name.unwrap_or("<inline>"))?;
        self.pipeline
            .resolution
            .inline_deprecations
            .borrow_mut()
            .warn(chain_ref);
        Ok(pipeline)
    }

    /// Resolve a top-level cluster into a handle a callout can be staged at.
    ///
    /// The name must match a top-level `clusters:` declaration. Calling this
    /// from a context-aware factory makes an unknown name fail config load
    /// (and hot reload) rather than a request. Within one pipeline build the
    /// same name always yields the same handle.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if no top-level cluster has this name, or its
    /// TLS material or authority override cannot be prepared, or a literal
    /// endpoint is a cloud metadata address.
    #[cfg(feature = "chain-binding")]
    pub fn cluster(&self, name: &str) -> Result<ClusterRef, FilterError> {
        if let Some(cached) = self.pipeline.resolution.clusters.borrow().get(name) {
            return Ok(cached.clone());
        }
        let declared = self
            .server
            .top_level_clusters
            .get(name)
            .ok_or_else(|| -> FilterError { format!("chain binding: unknown cluster '{name}'").into() })?;
        let resolved = ClusterRef::resolve(declared)?;
        self.pipeline
            .resolution
            .clusters
            .borrow_mut()
            .insert(Arc::clone(&declared.name), resolved.clone());
        Ok(resolved)
    }

    /// Build a nested step pipeline (an `iterative_request_router` step) as
    /// a continuation of the containing build, reusing this context's
    /// registry, named-chain table, cycle-detection stack, insecure posture,
    /// and shared materialization/branch budgets.
    ///
    /// Unlike [`Self::bind_chain`], the caller supplies the step's own
    /// filter entries: an IRR step is not an outbound-chain binding, so no
    /// cycle-detection name is pushed here and no outbound-chain-only
    /// validation (terminal-filter rejection, HTTP-only enforcement)
    /// applies — IRR runs the step through its own structural checks.
    /// Threading the shared state is the point: a context-aware filter
    /// nested in a step resolves top-level named chains, and cycles, the
    /// outbound nesting limit, the global filter/branch budgets, and the
    /// service-reference ledger carry across the IRR boundary rather than
    /// resetting.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if any step filter fails to build, a nested
    /// chain reference is unknown or forms a cycle, or a shared budget is
    /// exceeded.
    #[cfg(feature = "iterative-request-router")]
    pub(crate) fn build_nested_step_pipeline(
        &self,
        entries: &mut [FilterEntry],
    ) -> Result<FilterPipeline, FilterError> {
        self.staged(|ctx| ctx.build_nested_step_pipeline_inner(entries))
    }

    /// Build an IRR step pipeline against a staged ledger (private).
    #[cfg(feature = "iterative-request-router")]
    fn build_nested_step_pipeline_inner(&self, entries: &mut [FilterEntry]) -> Result<FilterPipeline, FilterError> {
        // Each step is an independent pipeline executed on its own
        // sub-request, so filter IDs restart at zero. The *outbound* depth
        // is forwarded unchanged — a step is a continuation, not another
        // outbound level — as are every other shared resource.
        let mut next_filter_id: usize = 0;
        let nested = self.subrequest_context();
        let filters =
            crate::pipeline::build_branch::resolve_chain_filters_with_stack(entries, &nested, 0, &mut next_filter_id)?;
        FilterPipeline::from_nested_filters(filters)
    }

    /// Instantiate an HTTP filter while reserving Core's common outbound key.
    #[cfg(feature = "chain-binding")]
    pub(crate) fn build_outbound_http(
        &self,
        name: &str,
        config: &serde_yaml::Value,
        outbound: &serde_yaml::Value,
    ) -> Result<(AnyFilter, crate::outbound_http::BoundOutboundHttp), FilterError> {
        let mut config = config.clone();
        if let Some(mapping) = config.as_mapping_mut() {
            mapping.remove("outbound_chain");
        }
        let filter = self.server.filters.create_with_context(name, &config, self)?;
        let requirements = match &filter {
            AnyFilter::Http(http) => http.outbound_http_requirements(),
            AnyFilter::Tcp(_) => None,
            #[cfg(feature = "udp-proxy")]
            AnyFilter::Udp(_) => None,
        }
        .ok_or_else(|| -> FilterError { format!("filter '{name}' does not support outbound_chain").into() })?;
        let reference = serde_yaml::from_value(outbound.clone())
            .map_err(|error| -> FilterError { format!("filter '{name}' outbound_chain: {error}").into() })?;
        let pipeline = self.bind_chain(&reference)?;
        pipeline.validate_outbound_http(requirements)?;
        Ok((
            filter,
            crate::outbound_http::BoundOutboundHttp {
                pipeline: Arc::new(pipeline),
                requirements,
            },
        ))
    }

    /// Apply the config-level gates a bound chain's entries would otherwise
    /// bypass by never appearing in `Config::filter_chains`.
    ///
    /// Runs the same per-chain filter cardinality cap, empty-predicate
    /// condition validation, inline-cluster SSRF/TLS gating, and
    /// branch-chain constraint checks (the re-entrant `max_iterations`
    /// ceiling, nesting depth, name uniqueness, chain-reference resolution,
    /// and the total-branch ceiling) the whole-config validation applies to
    /// top-level chains.
    ///
    /// Terminal-filter rejection happens after the pipeline is built, in
    /// [`Self::reject_terminal_filters`], so it can scan branch sub-chains
    /// too.
    #[cfg(feature = "chain-binding")]
    fn validate_bound_entries(&self, name: Option<&str>, entries: &[FilterEntry]) -> Result<(), FilterError> {
        let label = name.unwrap_or("<inline>");
        // A bound chain never appears in `Config::filter_chains`, so the
        // per-chain filter cap and empty-`when`/`unless` predicate validation the
        // whole-config walk applies never reach it — enforce both here.
        validate_chain_entries_cardinality(label, entries).map_err(|e| FilterError::from(e.to_string()))?;
        validate_chain_entries_conditions(label, entries).map_err(|e| FilterError::from(e.to_string()))?;
        // Inline clusters reachable only through this outbound chain never appear
        // in `Config::filter_chains`, so gate them with the operator's declared
        // posture — the same SSRF/insecure-TLS rules top-level clusters face.
        validate_chain_entries_inline_clusters(label, entries, self.pipeline.insecure)
            .map_err(|e| FilterError::from(e.to_string()))?;
        // Enforce the core branch constraints here too. `Named` branch refs
        // resolve against the same top-level chains the runtime builder sees.
        //
        // The total-branch ceiling bounds branch definitions across the whole
        // build. Only *inline* outbound chains need to accumulate into the shared
        // budget: they never appear in `Config::filter_chains`, so the whole-config
        // `validate_branch_chains` pass never counts them, and several inline
        // bindings could otherwise each stay under the ceiling while exceeding it
        // collectively. A *named* outbound chain is a top-level `filter_chain`,
        // so that pass already counted its branches once toward the config-wide
        // ceiling; re-counting them per binding would falsely reject the
        // documented shared/reused named-chain pattern. Named chains are therefore
        // validated standalone (against a zero baseline, always satisfied since the
        // config-wide total is already <= the ceiling) without touching the budget.
        let known_chains: std::collections::HashSet<&str> = self.chains.keys().copied().collect();
        if name.is_none() {
            let prior = self.pipeline.branch_budget.get();
            let total = validate_chain_entries_branch_chains(label, entries, &known_chains, prior)
                .map_err(|e| FilterError::from(e.to_string()))?;
            self.pipeline.branch_budget.set(total);
        } else {
            validate_chain_entries_branch_chains(label, entries, &known_chains, 0)
                .map_err(|e| FilterError::from(e.to_string()))?;
        }
        Ok(())
    }

    /// Reject a bound pipeline that holds a filter below the HTTP layer.
    ///
    /// A filtered sub-request runs only the HTTP request phase, so a TCP-level
    /// filter builds without error but the executor never invokes it — the
    /// config silently behaves unlike what the operator wrote.
    #[cfg(feature = "chain-binding")]
    fn reject_non_http_filters(pipeline: &FilterPipeline, name: Option<&str>) -> Result<(), FilterError> {
        let tcp_filters = pipeline.non_http_filters();
        if !tcp_filters.is_empty() {
            return Err(format!(
                "outbound chain '{}' contains TCP-level filter(s) [{}] that an HTTP filtered \
                 sub-request cannot run",
                name.unwrap_or("<inline>"),
                tcp_filters.join(", ")
            )
            .into());
        }
        Ok(())
    }

    /// Reject a bound pipeline that holds a terminal filter, at any depth.
    ///
    /// A terminal filter short-circuits the request phase with a response and no
    /// upstream. The filtered sub-request executor forwards to a resolved
    /// upstream and never surfaces such a response — it drops the terminal action
    /// and then errors that no upstream resolved — so reject terminal filters
    /// regardless of position (unlike a top-level chain, where a terminal filter
    /// is valid as the last entry). Scans branch sub-chains too, so one buried in
    /// a branch is caught at build time rather than activating at runtime.
    #[cfg(feature = "chain-binding")]
    fn reject_terminal_filters(pipeline: &FilterPipeline, name: Option<&str>) -> Result<(), FilterError> {
        let terminal = pipeline.terminal_filters();
        if !terminal.is_empty() {
            return Err(format!(
                "outbound chain '{}' contains terminal filter(s) [{}] that an HTTP filtered \
                 sub-request cannot run (it forwards to a resolved upstream and cannot surface a \
                 terminal response)",
                name.unwrap_or("<inline>"),
                terminal.join(", ")
            )
            .into());
        }
        Ok(())
    }

    /// Resolve a [`ChainRef`] into its optional cycle-detection name and an
    /// owned copy of its filter entries.
    ///
    /// Named references are looked up in the top-level `filter_chains`; inline
    /// references carry their filters directly and have no name to key cycle
    /// detection on.
    #[cfg(feature = "chain-binding")]
    fn resolve_ref<'r>(&self, chain_ref: &'r ChainRef) -> Result<(Option<&'r str>, Vec<FilterEntry>), FilterError> {
        match chain_ref {
            ChainRef::Named(name) => {
                let entries = self
                    .chains
                    .get(name.as_str())
                    .ok_or_else(|| FilterError::from(format!("outbound chain references unknown chain '{name}'")))?
                    .to_vec();
                Ok((Some(name.as_str()), entries))
            },
            ChainRef::Inline { filters, .. } => Ok((None, filters.clone())),
        }
    }

    /// Apply top-level structural ordering validation to a bound pipeline.
    ///
    /// Honors the operator's declared skip posture the same way the server's
    /// `validate_pipeline` does: downgrade to warnings under
    /// `skip_pipeline_validation`, otherwise reject the build.
    #[cfg(feature = "chain-binding")]
    fn enforce_bound_ordering(
        &self,
        pipeline: &FilterPipeline,
        entries: &[FilterEntry],
        chain_label: &str,
    ) -> Result<(), FilterError> {
        let errors = pipeline.ordering_errors(
            entries,
            self.pipeline.insecure.allow_open_security_filters,
            &self.pipeline.insecure.skip_pipeline_checks,
        );
        if self.pipeline.insecure.skip_pipeline_validation {
            for msg in &errors {
                tracing::warn!(outbound_chain = chain_label, "{msg}");
            }
        } else if !errors.is_empty() {
            return Err(format!(
                "outbound chain '{chain_label}' failed pipeline validation: {}",
                errors.join("; ")
            )
            .into());
        }
        Ok(())
    }
}

// -----------------------------------------------------------------------------
// PreparedPipeline
// -----------------------------------------------------------------------------

/// A fully built listener pipeline plus the service activation ledger its
/// filters recorded at build time.
///
/// Produced by [`FilterPipeline::prepare_with_context`]. `usage` names every
/// service the pipeline's filters reference (at any nesting depth), so the
/// composition layer can provision exactly the used closure; `refs` holds
/// one activation slot per reference call, to bind after provisioning.
/// The slots are crate-internal: filters keep their typed
/// [`ServiceRef`]s, and only the composition layer activates.
///
/// [`ServiceRef`]: crate::service::ServiceRef
pub struct PreparedPipeline {
    /// Name of the listener this pipeline serves.
    pub listener: String,

    /// The built pipeline.
    pub pipeline: Arc<FilterPipeline>,

    /// Service activation slots, one per `ctx.reference` call
    /// (crate-internal).
    pub(crate) refs: Vec<ErasedRef>,

    /// Names of every service the pipeline's filters reference.
    pub usage: BTreeSet<String>,
}

impl PreparedPipeline {
    /// Bind every recorded reference — filter and extension alike — to the
    /// activated instances of `generation`, returning the serving pipeline.
    ///
    /// Each recorded slot looks up its service in `generation` and binds a
    /// handle minted from that entry, acquiring the instance lease the handle
    /// holds. If any lookup or bind fails, dropping `self` on the error path
    /// drops the pipeline and every already-bound handle, releasing all
    /// acquired leases through RAII: a partially activated pipeline never
    /// serves.
    ///
    /// # Errors
    ///
    /// Returns the binder's [`ServiceError`]: `UnknownService` when
    /// `generation` does not serve a referenced service, `TypeMismatch` when
    /// the activated payload no longer matches the reference's type, and
    /// `Config` when a slot was somehow activated twice.
    ///
    /// [`ServiceError`]: crate::service::ServiceError
    pub fn activate(self, generation: &ServiceGeneration) -> Result<Arc<FilterPipeline>, ServiceError> {
        for erased in &self.refs {
            let entry = generation
                .entries
                .get(&erased.name)
                .ok_or_else(|| ServiceError::UnknownService {
                    name: erased.name.clone(),
                })?;
            (erased.bind)(entry)?;
        }
        Ok(self.pipeline)
    }

    /// Merge extension-recorded references into this listener's ledger.
    ///
    /// Pipeline extensions build outside [`PipelineBuildContext`], so the
    /// server composition layer records their references as
    /// [`ErasedRef`]s and merges them here; filter references and extension
    /// references then share one ledger, activated (and rolled back)
    /// together by [`Self::activate`].
    pub fn extend_references(&mut self, refs: Vec<ErasedRef>, usage: BTreeSet<String>) {
        self.refs.extend(refs);
        self.usage.extend(usage);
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
    clippy::panic,
    clippy::too_many_lines,
    clippy::manual_async_fn,
    reason = "tests; `create` must keep the frozen RPITIT signature"
)]
mod tests {
    use async_trait::async_trait;
    use parking_lot::Mutex;
    use praxis_core::config::{ServiceInstanceConfig, ServicePolicy, ServicePolicyOverrides, ServicesConfig};
    use serde::{Deserialize, Serialize};

    use super::*;
    use crate::{FilterAction, HttpFilterContext, SecurityClass, service::ServiceCtx};

    /// Payload of the test `pool` service factory.
    struct Pool;

    /// Config of the test `pool` service factory.
    #[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    struct PoolConfig {
        /// Pool size bound, so the config is a real mapping.
        #[serde(default)]
        connections: usize,
    }

    /// Test service factory building `Pool` payloads. Its `create` fails if
    /// ever polled, proving build-time reference checks construct nothing.
    struct PoolFactory;

    impl crate::service::ServiceFactory for PoolFactory {
        type Config = PoolConfig;
        type Service = Pool;

        fn create<'a>(
            &'a self,
            _cfg: &'a PoolConfig,
            _ctx: &'a ServiceCtx,
        ) -> impl Future<Output = Result<crate::service::Service<Pool>, ServiceError>> + Send + 'a {
            async { Err(ServiceError::Cancelled) }
        }

        fn redact_config(&self, cfg: &PoolConfig) -> PoolConfig {
            cfg.clone()
        }

        fn classify_change(&self, _old: &PoolConfig, _new: &PoolConfig) -> crate::service::ConfigChange {
            crate::service::ConfigChange::Restart
        }
    }

    /// Build a `ValidatedServices` with one `Pool` instance per given name.
    fn validated_pools(names: &[&str]) -> ValidatedServices {
        let mut factories = crate::service::ServiceFactoryRegistry::new();
        factories.register("pool", PoolFactory).unwrap();
        let cfg = ServicesConfig {
            instances: names
                .iter()
                .map(|name| {
                    (
                        (*name).to_owned(),
                        ServiceInstanceConfig {
                            service_type: "pool".to_owned(),
                            policy: ServicePolicyOverrides::default(),
                            config: serde_yaml::from_str("connections: 4").unwrap(),
                        },
                    )
                })
                .collect(),
            ..ServicesConfig::default()
        };
        ValidatedServices::validate(&cfg, &factories).unwrap()
    }

    /// Build a `ValidatedServices` with one `Pool` instance named
    /// `pg_pool:main`.
    fn validated_pool() -> ValidatedServices {
        validated_pools(&["pg_pool:main"])
    }

    /// One generation entry around a freshly erased `payload`, with the
    /// instance's lease tracker for observing lease counts.
    fn pool_entry<T: Send + Sync + 'static>(payload: Arc<T>) -> (ServiceEntry, crate::service::lease::LeaseTracker) {
        let instance =
            Arc::new(crate::service::Service::new(payload).erase("pool", crate::service::cleanup::CleanupScope::new()));
        let tracker = instance.tracker.clone();
        (
            ServiceEntry {
                instance,
                policy: ServicePolicy::default(),
                created_generation: 0,
            },
            tracker,
        )
    }

    /// A single-entry `ServiceGeneration` serving `name` with `entry`.
    fn generation_of(name: &str, entry: ServiceEntry) -> ServiceGeneration {
        let mut generation = ServiceGeneration::empty(0);
        generation.entries.insert(name.to_owned(), entry);
        generation
    }

    /// HTTP filter holding a late-bound pool reference.
    struct PoolHttpFilter {
        /// Reference declared at build time.
        #[expect(dead_code, reason = "build-time reference probe")]
        pool: ServiceRef<Pool>,
    }

    #[async_trait]
    impl HttpFilter for PoolHttpFilter {
        fn name(&self) -> &'static str {
            "pool_http"
        }

        async fn on_request(&self, _ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
            Ok(FilterAction::Continue)
        }
    }

    /// TCP filter holding a late-bound pool reference.
    struct PoolTcpFilter {
        /// Reference declared at build time.
        #[expect(dead_code, reason = "build-time reference probe")]
        pool: ServiceRef<Pool>,
    }

    #[async_trait]
    impl TcpFilter for PoolTcpFilter {
        fn name(&self) -> &'static str {
            "pool_tcp"
        }
    }

    /// Minimal no-op HTTP filter for standalone-error tests.
    struct NoopFilter;

    #[async_trait]
    impl HttpFilter for NoopFilter {
        fn name(&self) -> &'static str {
            "noop"
        }

        async fn on_request(&self, _ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
            Ok(FilterAction::Continue)
        }
    }

    /// Minimal no-op TCP filter for pipeline-mixing tests.
    struct NoopTcpFilter;

    #[async_trait]
    impl TcpFilter for NoopTcpFilter {
        fn name(&self) -> &'static str {
            "noop_tcp"
        }
    }

    /// Register an HTTP/TCP probe pair that resolve `pg_pool:main` through
    /// the unified context.
    fn register_pool_probes(registry: &mut FilterRegistry) {
        registry
            .register_with_context(
                "pool_http",
                ContextFilterFactory::http(|_config: &serde_yaml::Value, ctx: &PipelineBuildContext<'_>| {
                    let pool = ctx
                        .reference::<Pool>("pg_pool:main")
                        .map_err(|err| FilterError::from(err.to_string()))?;
                    let filter: Box<dyn HttpFilter> = Box::new(PoolHttpFilter { pool });
                    Ok(filter)
                }),
            )
            .unwrap();
        registry
            .register_with_context(
                "pool_tcp",
                ContextFilterFactory::tcp(|_config: &serde_yaml::Value, ctx: &PipelineBuildContext<'_>| {
                    let pool = ctx
                        .reference::<Pool>("pg_pool:main")
                        .map_err(|err| FilterError::from(err.to_string()))?;
                    let filter: Box<dyn TcpFilter> = Box::new(PoolTcpFilter { pool });
                    Ok(filter)
                }),
            )
            .unwrap();
    }

    /// A no-op chain-binding callout, mirroring an application filter that
    /// owns a prebuilt outbound pipeline.
    #[cfg(feature = "chain-binding")]
    struct ProbeCallout;

    #[cfg(feature = "chain-binding")]
    #[async_trait]
    impl HttpFilter for ProbeCallout {
        fn name(&self) -> &'static str {
            "probe_callout"
        }

        async fn on_request(&self, _ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
            Ok(FilterAction::Continue)
        }
    }

    /// Parse a `Vec<FilterEntry>` from YAML.
    fn parse_entries(yaml: &str) -> Vec<FilterEntry> {
        serde_yaml::from_str(yaml).expect("parse entries")
    }

    /// Prepare a listener pipeline over `entries`, resolving services against
    /// `validated`.
    fn prepare(
        entries: &mut [FilterEntry],
        registry: &FilterRegistry,
        validated: &ValidatedServices,
    ) -> PreparedPipeline {
        let chains: HashMap<&str, &[FilterEntry]> = HashMap::new();
        FilterPipeline::prepare_with_context(
            entries,
            registry,
            &chains,
            &InsecureOptions::default(),
            &[],
            "http_main",
            ServiceBuildView::new(Some(validated)),
        )
        .expect("prepare pipeline")
    }

    #[test]
    fn http_and_tcp_context_filters_resolve_service_ref_and_record_usage() {
        let mut registry = FilterRegistry::with_builtins();
        register_pool_probes(&mut registry);
        let validated = validated_pool();
        let mut entries = parse_entries("- filter: pool_http\n- filter: pool_tcp\n");

        let prepared = prepare(&mut entries, &registry, &validated);

        assert_eq!(
            prepared.listener, "http_main",
            "the prepared pipeline names its listener"
        );
        assert!(
            prepared.usage.contains("pg_pool:main"),
            "the referenced service name is recorded in usage"
        );
        assert_eq!(
            prepared.refs.len(),
            2,
            "one activation slot per reference call, HTTP and TCP alike"
        );
        assert!(
            prepared.refs.iter().all(|r| r.name == "pg_pool:main"),
            "each slot names the service it will bind"
        );
        assert_eq!(
            prepared.pipeline.len(),
            2,
            "both context filters materialize into the pipeline"
        );

        // Activating against a `Pool` generation binds both recorded slots:
        // the binder re-checks the payload downcast at activation time, so a
        // `Pool` instance satisfies both the HTTP and the TCP filter's slots.
        let (entry, _tracker) = pool_entry(Arc::new(Pool));
        let generation = generation_of("pg_pool:main", entry);
        let activated = prepared
            .activate(&generation)
            .expect("a matching Pool payload activates both slots");
        assert_eq!(activated.len(), 2, "activation returns the built pipeline unchanged");

        // A mistyped activation is rejected rather than binding the wrong type.
        let mut entries = parse_entries("- filter: pool_http\n");
        let prepared = prepare(&mut entries, &registry, &validated);
        let (bad_entry, _bad_tracker) = pool_entry(Arc::new(NoopFilter));
        let Err(err) = prepared.activate(&generation_of("pg_pool:main", bad_entry)) else {
            panic!("a wrong payload type must fail the activation bind");
        };
        assert!(
            matches!(err, ServiceError::TypeMismatch { .. }),
            "the activation-time downcast rejects a mistyped payload: {err:?}"
        );
    }

    #[test]
    fn nested_branch_irr_and_outbound_chains_propagate_service_refs_to_prepared_pipeline() {
        let mut registry = FilterRegistry::with_builtins();
        register_pool_probes(&mut registry);
        let validated = validated_pool();
        let mut entries = parse_entries(
            "
- filter: pool_http
- filter: headers
  branch_chains:
    - name: side
      rejoin: next
      chains:
        - name: inline
          filters:
            - filter: pool_http
",
        );

        let prepared = prepare(&mut entries, &registry, &validated);

        assert_eq!(
            prepared.refs.len(),
            2,
            "top-level and branch-chain probes both append to the listener's ledger"
        );
        assert!(
            prepared.usage.contains("pg_pool:main"),
            "the usage set carries the branch-chain reference too"
        );

        // The same propagation across a chain-binding `bind_chain` boundary
        // and an IRR `build_nested_step_pipeline` continuation: both share
        // the parent listener's PipelineBuildState.
        #[cfg(all(feature = "chain-binding", feature = "iterative-request-router"))]
        {
            registry
                .register_chain_binding(
                    "probe_callout",
                    Arc::new(|config: &serde_yaml::Value, ctx: &crate::ChainBindingContext<'_>| {
                        let raw = config
                            .get("outbound_chain")
                            .cloned()
                            .ok_or_else(|| FilterError::from("missing outbound_chain"))?;
                        let chain_ref: ChainRef = serde_yaml::from_value(raw)
                            .map_err(|err| FilterError::from(format!("bad outbound_chain: {err}")))?;
                        // A bound outbound chain containing the context probe.
                        ctx.bind_chain(&chain_ref)?;
                        // An IRR-style step pipeline containing the context probe.
                        let mut step = parse_entries("- filter: pool_http\n");
                        ctx.build_nested_step_pipeline(&mut step)?;
                        let filter: Box<dyn HttpFilter> = Box::new(ProbeCallout);
                        Ok(filter)
                    }),
                )
                .unwrap();
            let mut entries = parse_entries(
                "
- filter: probe_callout
  outbound_chain:
    name: outbound
    filters:
      - filter: pool_http
",
            );
            let prepared = prepare(&mut entries, &registry, &validated);
            assert_eq!(
                prepared.refs.len(),
                2,
                "outbound-chain and step-pipeline probes propagate to the parent ledger"
            );
            assert!(
                prepared.usage.contains("pg_pool:main"),
                "the usage set spans the bind_chain and step boundaries"
            );
        }
    }

    #[cfg(all(feature = "chain-binding", feature = "iterative-request-router"))]
    #[test]
    fn failed_nested_builds_do_not_leak_references_when_a_factory_swallows_errors() {
        let mut registry = FilterRegistry::with_builtins();
        register_pool_probes(&mut registry);
        let validated = validated_pool();
        registry
            .register_with_context(
                "swallow_ref",
                ContextFilterFactory::http(|_config: &serde_yaml::Value, ctx: &PipelineBuildContext<'_>| {
                    let pool = ctx
                        .reference::<Pool>("pg_pool:main")
                        .map_err(|err| FilterError::from(err.to_string()))?;
                    let chain_ref: ChainRef =
                        serde_yaml::from_str("name: outbound\nfilters:\n  - filter: pool_http\n  - filter: missing\n")
                            .unwrap();
                    let _bind_err = ctx
                        .bind_chain(&chain_ref)
                        .err()
                        .expect("the nested chain must fail after recording its probe reference");
                    let mut step = parse_entries("- filter: pool_http\n- filter: missing\n");
                    let _step_err = ctx
                        .build_nested_step_pipeline(&mut step)
                        .err()
                        .expect("the nested step must fail after recording its probe reference");
                    let filter: Box<dyn HttpFilter> = Box::new(PoolHttpFilter { pool });
                    Ok(filter)
                }),
            )
            .unwrap();
        let mut entries = parse_entries("- filter: swallow_ref\n");

        let prepared = prepare(&mut entries, &registry, &validated);

        assert_eq!(
            prepared.refs.len(),
            1,
            "only the factory's own successful reference survives; failed nested builds are staged"
        );
        assert!(
            prepared.usage.contains("pg_pool:main"),
            "the surviving reference still records usage"
        );
    }

    #[test]
    fn reference_rejects_undeclared_service_or_wrong_type_id() {
        struct WrongPayload;

        let validated = validated_pool();
        let view = ServiceBuildView::new(Some(&validated));

        let Err(err) = view.reference::<Pool>("missing") else {
            panic!("an undeclared service must fail to resolve");
        };
        assert!(
            matches!(&err, ServiceError::UnknownService { name } if name == "missing"),
            "an undeclared service fails with UnknownService: {err:?}"
        );

        let Err(err) = view.reference::<WrongPayload>("pg_pool:main") else {
            panic!("a wrong payload type must fail to resolve");
        };
        assert!(
            matches!(&err, ServiceError::TypeMismatch { name, expected, .. }
                if name == "pg_pool:main" && expected.contains("WrongPayload")),
            "a wrong payload type fails with TypeMismatch naming both types: {err:?}"
        );

        let Err(err) = ServiceBuildView::empty().reference::<Pool>("pg_pool:main") else {
            panic!("an empty view has no services to resolve");
        };
        assert!(
            matches!(err, ServiceError::UnknownService { .. }),
            "an empty view has no services to resolve: {err:?}"
        );

        // Through the build context the same rejections apply, and nothing
        // is recorded on the ledger for a failed reference.
        let registry = FilterRegistry::with_builtins();
        PipelineBuildContext::with_standalone(&registry, &InsecureOptions::default(), |ctx| {
            let Err(err) = ctx.reference::<Pool>("pg_pool:main") else {
                panic!("a standalone context carries no validated services");
            };
            assert!(
                matches!(err, ServiceError::UnknownService { .. }),
                "a standalone context carries no validated services: {err:?}"
            );
        });
    }

    #[test]
    fn standalone_create_on_context_filter_returns_actionable_error() {
        let mut registry = FilterRegistry::with_builtins();
        registry
            .register_with_context(
                "my_ctx_filter",
                ContextFilterFactory::http(|_config: &serde_yaml::Value, _ctx: &PipelineBuildContext<'_>| {
                    let filter: Box<dyn HttpFilter> = Box::new(NoopFilter);
                    Ok(filter)
                }),
            )
            .unwrap();
        registry
            .register_with_context_and_class(
                "sec_ctx_filter",
                ContextFilterFactory::tcp(|_config: &serde_yaml::Value, _ctx: &PipelineBuildContext<'_>| {
                    let filter: Box<dyn TcpFilter> = Box::new(NoopTcpFilter);
                    Ok(filter)
                }),
                SecurityClass::Security,
            )
            .unwrap();
        assert!(
            registry.is_security_filter("sec_ctx_filter"),
            "register_with_context_and_class records the security class"
        );

        let err = registry
            .create("my_ctx_filter", &serde_yaml::Value::Null)
            .err()
            .expect("standalone create must refuse a context-dependent filter");
        assert!(
            err.to_string().contains("my_ctx_filter"),
            "the error names the filter: {err}"
        );
        assert!(
            err.to_string().contains("build_with_chains") && err.to_string().contains("prepare_with_context"),
            "the error directs the caller to the context-aware build path: {err}"
        );
        PipelineBuildContext::with_standalone(&registry, &InsecureOptions::default(), |ctx| {
            let http_f = registry
                .create_with_context("my_ctx_filter", &serde_yaml::Value::Null, ctx)
                .unwrap();
            assert_eq!(http_f.name(), "noop");
            let tcp_f = registry
                .create_with_context("sec_ctx_filter", &serde_yaml::Value::Null, ctx)
                .unwrap();
            assert_eq!(tcp_f.name(), "noop_tcp");
        });
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let sctx = ServiceCtx::new(rt.handle().clone(), crate::service::cleanup::CleanupScope::new());
        assert!(
            rt.block_on(crate::service::ServiceFactory::create(
                &PoolFactory,
                &PoolConfig { connections: 4 },
                &sctx
            ))
            .is_err()
        );
    }

    #[test]
    fn existing_builtin_irr_policy_and_chain_binding_filters_build_unchanged() {
        let mut registry = FilterRegistry::with_builtins().with_validation_only(true);
        registry
            .register(
                "plain_tcp",
                FilterFactory::Tcp(Arc::new(|_| {
                    let filter: Box<dyn TcpFilter> = Box::new(NoopTcpFilter);
                    Ok(filter)
                })),
            )
            .unwrap();
        #[cfg(feature = "chain-binding")]
        registry
            .register_chain_binding(
                "chain_probe",
                Arc::new(|config: &serde_yaml::Value, ctx: &crate::ChainBindingContext<'_>| {
                    let raw = config
                        .get("outbound_chain")
                        .cloned()
                        .ok_or_else(|| FilterError::from("missing outbound_chain"))?;
                    let chain_ref: ChainRef = serde_yaml::from_value(raw)
                        .map_err(|err| FilterError::from(format!("bad outbound_chain: {err}")))?;
                    ctx.bind_chain(&chain_ref)?;
                    let filter: Box<dyn HttpFilter> = Box::new(ProbeCallout);
                    Ok(filter)
                }),
            )
            .unwrap();

        let mut entries = parse_entries(
            "
- filter: request_id
- filter: headers
- filter: access_log
- filter: plain_tcp
",
        );
        #[cfg(feature = "chain-binding")]
        entries.extend(parse_entries(
            "- filter: chain_probe\n  outbound_chain:\n    name: outbound\n    filters:\n      - filter: request_id\n",
        ));
        #[cfg(feature = "iterative-request-router")]
        entries.extend(parse_entries(
            "
- filter: iterative_request_router
  initial_step: only
  steps:
    - name: only
      filters:
        - filter: request_id
",
        ));
        let expected = entries.len();

        let chains: HashMap<&str, &[FilterEntry]> = HashMap::new();
        let pipeline =
            FilterPipeline::build_with_chains(&mut entries, &registry, &chains, &InsecureOptions::default(), &[])
                .expect("existing filters build through the unified context path");
        assert_eq!(
            pipeline.len(),
            expected,
            "every entry materializes exactly one filter, HTTP, TCP, and context-built alike"
        );

        // The `policy` builtin routes through its context wrapper to
        // `build_policy` rather than the requires-context rejection.
        #[cfg(feature = "policy-engine")]
        {
            let err = registry
                .create("policy", &serde_yaml::from_str("environment: prod").unwrap())
                .err()
                .expect("an invalid policy config must still fail");
            assert!(
                !err.to_string().contains("build context"),
                "policy builds standalone through its wrapper, not the requires-context error: {err}"
            );
            assert!(
                err.to_string().contains("config_path"),
                "the failure comes from policy config parsing: {err}"
            );
        }

        PipelineBuildContext::with_standalone(&registry, &InsecureOptions::default(), |ctx| {
            assert!(
                ctx.policy_connector().is_none(),
                "default registry has no policy connector"
            );
            assert!(ctx.validation_only(), "for_validation registry is validation_only");
        });
        let pcfg = PoolConfig { connections: 4 };
        assert_eq!(crate::service::ServiceFactory::redact_config(&PoolFactory, &pcfg), pcfg);
        assert_eq!(
            crate::service::ServiceFactory::classify_change(&PoolFactory, &pcfg, &pcfg),
            crate::service::ConfigChange::Restart
        );
    }

    #[test]
    fn prepared_pipeline_activate_binds_filter_and_extension_service_refs() {
        // A context filter that shares its reference out, so the test can
        // observe the slot the way the extension path does.
        let captured = Arc::new(Mutex::new(None::<ServiceRef<Pool>>));
        let captured_in_filter = Arc::clone(&captured);
        let mut registry = FilterRegistry::with_builtins();
        registry
            .register_with_context(
                "capture_pool",
                ContextFilterFactory::http(move |_config: &serde_yaml::Value, ctx: &PipelineBuildContext<'_>| {
                    let pool = ctx
                        .reference::<Pool>("pg_pool:main")
                        .map_err(|err| FilterError::from(err.to_string()))?;
                    captured_in_filter.lock().replace(pool.clone());
                    let filter: Box<dyn HttpFilter> = Box::new(PoolHttpFilter { pool });
                    Ok(filter)
                }),
            )
            .unwrap();
        let validated = validated_pool();
        let mut entries = parse_entries("- filter: capture_pool\n");
        let mut prepared = prepare(&mut entries, &registry, &validated);

        // The extension half of the ledger: a reference recorded outside
        // filter construction and merged in, as the server composition
        // layer's `ExtensionContext::reference` does.
        let view = ServiceBuildView::new(Some(&validated));
        let extension_ref = view.reference::<Pool>("pg_pool:main").unwrap();
        prepared.extend_references(
            vec![ErasedRef::new(&extension_ref)],
            BTreeSet::from(["pg_pool:main".to_owned()]),
        );

        let filter_ref = captured
            .lock()
            .take()
            .expect("the filter factory ran and captured its reference");
        assert!(
            filter_ref.get().is_err(),
            "the filter's reference is unbound before activation"
        );
        assert!(
            extension_ref.get().is_err(),
            "the extension's reference is unbound before activation"
        );

        let (entry, tracker) = pool_entry(Arc::new(Pool));
        let generation = generation_of("pg_pool:main", entry);
        let activated = prepared
            .activate(&generation)
            .expect("activation binds every recorded reference");
        assert!(
            filter_ref.get().is_ok(),
            "the filter's reference resolves after activation"
        );
        assert!(
            extension_ref.get().is_ok(),
            "the extension's reference resolves after activation"
        );

        // Lease evidence: bound handles keep the instance leased, and
        // dropping the pipeline plus every reference clone releases each
        // acquired lease (the tracker refuses re-acquisition once retired
        // and drained).
        tracker.retire();
        assert!(
            tracker.try_acquire().is_some(),
            "the bound handles hold leases on the activated instance"
        );
        drop(activated);
        drop(filter_ref);
        drop(extension_ref);
        drop(captured);
        assert!(
            tracker.try_acquire().is_none(),
            "dropping the pipeline and the references releases every lease"
        );
    }

    #[test]
    fn partial_activation_failure_releases_already_acquired_leases() {
        let mut registry = FilterRegistry::with_builtins();
        registry
            .register_with_context(
                "pool_a_probe",
                ContextFilterFactory::http(|_config: &serde_yaml::Value, ctx: &PipelineBuildContext<'_>| {
                    let pool = ctx
                        .reference::<Pool>("pool:a")
                        .map_err(|err| FilterError::from(err.to_string()))?;
                    let filter: Box<dyn HttpFilter> = Box::new(PoolHttpFilter { pool });
                    Ok(filter)
                }),
            )
            .unwrap();
        let validated = validated_pools(&["pool:a", "pool:b"]);
        let mut entries = parse_entries("- filter: pool_a_probe\n");
        let mut prepared = prepare(&mut entries, &registry, &validated);

        // The extension references `pool:b`; the filter references `pool:a`.
        let view = ServiceBuildView::new(Some(&validated));
        let extension_ref = view.reference::<Pool>("pool:b").unwrap();
        prepared.extend_references(
            vec![ErasedRef::new(&extension_ref)],
            BTreeSet::from(["pool:b".to_owned()]),
        );

        // A generation serving only `pool:a`: the first slot binds and
        // acquires a lease, the second fails the generation lookup.
        let (entry_a, tracker_a) = pool_entry(Arc::new(Pool));
        let generation = generation_of("pool:a", entry_a);
        let Err(err) = prepared.activate(&generation) else {
            panic!("activation must fail when a referenced service is missing from the generation");
        };
        assert!(
            matches!(&err, ServiceError::UnknownService { name } if name == "pool:b"),
            "the missing service is named in the failure: {err:?}"
        );

        // The lease acquired for `pool:a` before the failure was released by
        // the rollback drop: the retired tracker is fully drained, so a
        // fresh acquisition is refused.
        tracker_a.retire();
        assert!(
            tracker_a.try_acquire().is_none(),
            "the failed activation must release the lease acquired for pool:a"
        );
    }
}
