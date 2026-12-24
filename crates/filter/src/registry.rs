// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Filter registry: maps filter type names to their factory functions.

use std::collections::HashMap;

use praxis_core::{config::InsecureOptions, subrequest::SubRequestConnector};

#[cfg(feature = "iterative-request-router")]
use crate::binding::ChainBindingContext;
#[cfg(feature = "chain-binding")]
use crate::binding::ChainBindingHttpFactory;
#[cfg(any(feature = "iterative-request-router", feature = "policy-engine"))]
use crate::filter::HttpFilter;
use crate::{
    any_filter::AnyFilter,
    context_build::{ContextFilterFactory, PipelineBuildContext},
    factory::{FilterFactory, HttpFilterFactoryFn, TcpFilterFactoryFn, http_builtin, tcp_builtin},
    filter::FilterError,
};

// -----------------------------------------------------------------------------
// SecurityClass
// -----------------------------------------------------------------------------

/// Classifies whether a filter is security-critical.
///
/// Security-class filters enforce access control, authentication, rate
/// limiting, or other protective policies. This metadata enables future
/// validation (e.g. preventing `SkipTo` from bypassing security filters).
///
/// ```
/// use praxis_filter::SecurityClass;
///
/// assert_eq!(SecurityClass::default(), SecurityClass::Standard);
/// ```
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum SecurityClass {
    /// A security-critical filter (e.g. `cors`, `csrf`, `ip_acl`).
    Security,

    /// A non-security filter (default).
    #[default]
    Standard,
}

// -----------------------------------------------------------------------------
// FilterRegistration
// -----------------------------------------------------------------------------

/// A filter factory paired with its [`SecurityClass`] metadata.
#[derive(Clone)]
struct FilterRegistration {
    /// The factory function that creates filter instances.
    factory: RegisteredFilterFactory,

    /// Whether this filter is security-critical.
    security_class: SecurityClass,
}

/// A normal public factory or a built-in factory that also needs
/// access to build-time context (the registry, named chains, or validated
/// services) when a containing pipeline build is available.
#[derive(Clone)]
enum RegisteredFilterFactory {
    /// A context-aware factory (HTTP, TCP, or UDP), plus whether it can only
    /// build through a containing pipeline build context (`true`) or also
    /// standalone (`false`).
    ///
    /// `true` makes [`FilterRegistry::create`] reject the filter with an
    /// error directing the caller to the context-aware build path; `false`
    /// builds through a standalone context (empty chains, fresh budgets).
    Context(ContextFilterFactory, bool),

    /// Built-in with HTTP and TCP implementations; HTTP is the default.
    #[cfg(feature = "bandwidth")]
    Dual {
        /// HTTP constructor.
        http: HttpFilterFactoryFn,
        /// TCP constructor.
        tcp: TcpFilterFactoryFn,
        /// Constructor selected for the current listener.
        selected: Option<FilterFactory>,
    },

    /// The built-in access log filter, which opens sinks only for serving candidates.
    AccessLog,
}

/// Factory for a built-in HTTP filter that builds nested step pipelines as a
/// continuation of the containing pipeline build.
///
/// It receives the full [`ChainBindingContext`] rather than a bare registry, so
/// a nested chain-binding filter resolves top-level named chains and the shared
/// cycle-detection stack, outbound-nesting depth, and materialization/branch
/// budgets carry across the boundary. The context also supplies the operator's
/// declared [`InsecureOptions`], so inline outbound clusters are gated
/// (SSRF/TLS-verify) by the containing build's real posture rather than an
/// unconditional strict default. Used by `iterative_request_router`.
///
/// [`ChainBindingContext`]: crate::ChainBindingContext
#[cfg(feature = "iterative-request-router")]
type RegistryHttpFilterFactory =
    fn(&serde_yaml::Value, &ChainBindingContext<'_>) -> Result<Box<dyn HttpFilter>, FilterError>;

impl RegisteredFilterFactory {
    /// Instantiate the registered filter without a containing build.
    ///
    /// A factory that requires the pipeline build context cannot resolve its
    /// chains or services here, so this path rejects it with an error naming
    /// the filter and directing the caller to [`FilterPipeline::build_with_chains`]
    /// or [`FilterPipeline::prepare_with_context`]. Context-free factories build
    /// through a standalone context (empty chains, fresh budgets, strict
    /// default posture).
    ///
    /// [`FilterPipeline::build_with_chains`]: crate::FilterPipeline::build_with_chains
    /// [`FilterPipeline::prepare_with_context`]: crate::FilterPipeline::prepare_with_context
    fn create(
        &self,
        name: &str,
        config: &serde_yaml::Value,
        registry: &FilterRegistry,
    ) -> Result<AnyFilter, FilterError> {
        match self {
            Self::Context(factory, false) => {
                PipelineBuildContext::with_standalone(registry, &InsecureOptions::default(), |ctx| {
                    factory.create(config, ctx)
                })
            },
            Self::Context(_, true) => Err(format!(
                "filter '{name}' requires the pipeline build context (it binds chains or references services) \
                 and must be built through FilterPipeline::build_with_chains or FilterPipeline::prepare_with_context"
            )
            .into()),
            #[cfg(feature = "bandwidth")]
            Self::Dual { http, selected, .. } => selected
                .as_ref()
                .map_or_else(|| http(config).map(AnyFilter::Http), |factory| factory.create(config)),
            Self::AccessLog => registry.build_access_log(config),
        }
    }

    /// Instantiate the registered filter as part of the containing build
    /// behind `ctx`, which carries the active registry, named-chain table,
    /// shared budgets, and validated services.
    fn create_with_context(
        &self,
        config: &serde_yaml::Value,
        ctx: &PipelineBuildContext<'_>,
    ) -> Result<AnyFilter, FilterError> {
        match self {
            Self::Context(factory, _) => ctx.staged(|ctx| factory.create(config, ctx)),
            #[cfg(feature = "bandwidth")]
            Self::Dual { http, selected, .. } => selected
                .as_ref()
                .map_or_else(|| http(config).map(AnyFilter::Http), |factory| factory.create(config)),
            Self::AccessLog => ctx.server.filters.build_access_log(config),
        }
    }
}

// -----------------------------------------------------------------------------
// FilterRegistry
// -----------------------------------------------------------------------------

/// Registry of available filter types.
///
/// ```
/// use praxis_filter::FilterRegistry;
///
/// let registry = FilterRegistry::with_builtins();
/// let mut names = registry.available_filters();
/// names.sort();
/// assert!(names.contains(&"load_balancer"));
/// assert!(names.contains(&"request_id"));
/// assert!(names.contains(&"router"));
/// ```
#[derive(Clone)]
pub struct FilterRegistry {
    /// Maps filter names to their registrations (factory + metadata).
    filters: HashMap<String, FilterRegistration>,

    /// Sub-request connector handed to `policy` filters at construction.
    policy_connector: Option<SubRequestConnector>,
    /// Whether resource initialization is disabled for candidate validation.
    validation_only: bool,
}

impl FilterRegistry {
    /// Select dual built-ins for a listener, preserving custom registrations.
    #[must_use]
    pub fn for_protocol(&self, protocol: praxis_core::config::ProtocolKind) -> Self {
        self.for_transport(protocol, None)
    }

    /// Select constructors compatible with the published Pingora HTTP and TCP writers.
    #[must_use]
    pub fn for_pingora_protocol(&self, protocol: praxis_core::config::ProtocolKind) -> Self {
        self.for_transport(protocol, Some(false))
    }

    /// Bind filter factories to the protocols this Pingora listener can actually serve.
    #[must_use]
    pub fn for_pingora_listener(&self, listener: &praxis_core::config::Listener) -> Self {
        self.for_transport(listener.protocol, Some(listener.http1_only))
    }

    /// Bind built-in factories at configuration time, including those used in branch chains.
    fn for_transport(&self, protocol: praxis_core::config::ProtocolKind, pingora_http1_only: Option<bool>) -> Self {
        #[cfg(feature = "bandwidth")]
        {
            let mut registry = self.clone();
            if protocol.is_udp() {
                return registry;
            }
            for (name, entry) in &mut registry.filters {
                if let RegisteredFilterFactory::Dual { http, tcp, selected } = &mut entry.factory {
                    let factory = match (protocol == praxis_core::config::ProtocolKind::Http, pingora_http1_only) {
                        (true, Some(http1_only)) if name == "bandwidth_limit" => {
                            FilterFactory::Http(std::sync::Arc::new(move |config| {
                                crate::BandwidthLimitFilter::from_pingora_config(config, http1_only)
                            }))
                        },
                        (true, _) => http_builtin(*http),
                        (false, _) => tcp_builtin(*tcp),
                    };
                    *selected = Some(factory);
                }
            }
            registry
        }
        #[cfg(not(feature = "bandwidth"))]
        {
            let _ = (protocol, pingora_http1_only);
            self.clone()
        }
    }

    /// Creates a registry with only the built-in filters.
    #[must_use]
    pub fn with_builtins() -> Self {
        let mut filters = HashMap::new();
        register_http_builtins(&mut filters);
        register_tcp_builtins(&mut filters);
        #[cfg(feature = "udp-proxy")]
        register_udp_builtins(&mut filters);
        Self {
            filters,
            policy_connector: None,
            validation_only: false,
        }
    }

    /// Registers a custom filter factory with [`SecurityClass::Standard`].
    ///
    /// Returns an error if a filter with the same name is already registered.
    ///
    /// ```
    /// use praxis_filter::{FilterFactory, FilterRegistry, http_builtin};
    ///
    /// let mut registry = FilterRegistry::with_builtins();
    /// let err = registry
    ///     .register(
    ///         "router",
    ///         FilterFactory::Http(std::sync::Arc::new(|_| Err("unused".into()))),
    ///     )
    ///     .unwrap_err();
    /// assert!(err.to_string().contains("duplicate filter name"));
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if the name is already registered.
    pub fn register(&mut self, name: &str, factory: FilterFactory) -> Result<(), FilterError> {
        self.register_with_class(name, factory, SecurityClass::Standard)
    }

    /// Registers a custom filter factory with an explicit [`SecurityClass`].
    ///
    /// ```
    /// use praxis_filter::{FilterFactory, FilterRegistry, SecurityClass};
    ///
    /// let mut registry = FilterRegistry::with_builtins();
    /// let factory = FilterFactory::Http(std::sync::Arc::new(|_| Err("unused".into())));
    /// registry
    ///     .register_with_class("my_auth", factory, SecurityClass::Security)
    ///     .unwrap();
    /// assert!(registry.is_security_filter("my_auth"));
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if the name is already registered.
    pub fn register_with_class(
        &mut self,
        name: &str,
        factory: FilterFactory,
        security_class: SecurityClass,
    ) -> Result<(), FilterError> {
        if self.filters.contains_key(name) {
            return Err(format!("duplicate filter name: '{name}'").into());
        }
        self.filters.insert(
            name.to_owned(),
            FilterRegistration {
                factory: RegisteredFilterFactory::Context(ContextFilterFactory::from(factory), false),
                security_class,
            },
        );
        Ok(())
    }

    /// Registers an application HTTP filter that binds an outbound subrequest
    /// chain at construction time, with [`SecurityClass::Standard`].
    ///
    /// The factory receives a [`ChainBindingContext`] and resolves its
    /// configured outbound chain into a prebuilt [`FilterPipeline`]. This is
    /// the mechanism application callout filters (e.g. Praxis AI) use to bind
    /// reusable outbound chains against the active registry.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if the name is already registered.
    ///
    /// # Examples
    ///
    /// Register an application callout that binds its `outbound_chain` once at
    /// construction. Building — or hot-reloading — a pipeline that names the
    /// callout resolves and prebuilds the outbound chain against the active
    /// registry, so a missing filter, a reference cycle, or excessive nesting
    /// fails the build instead of a request:
    ///
    /// ```
    /// use std::{collections::HashMap, sync::Arc};
    ///
    /// use async_trait::async_trait;
    /// use praxis_core::config::{ChainRef, FilterEntry, InsecureOptions};
    /// use praxis_filter::{
    ///     ChainBindingContext, FilterAction, FilterError, FilterPipeline, FilterRegistry, HttpFilter,
    ///     HttpFilterContext,
    /// };
    ///
    /// // The application filter owns the prebuilt outbound pipeline.
    /// struct AiCallout {
    ///     outbound: Arc<FilterPipeline>,
    /// }
    ///
    /// #[async_trait]
    /// impl HttpFilter for AiCallout {
    ///     fn name(&self) -> &'static str {
    ///         "ai_callout"
    ///     }
    ///
    ///     // Delegate the framework's nesting hooks so the bound pipeline joins
    ///     // runtime-resource propagation, hot-reload file discovery, and
    ///     // insecure-option application.
    ///     fn visit_nested_pipelines(&mut self, visitor: &mut dyn FnMut(&mut FilterPipeline)) {
    ///         if let Some(pipeline) = Arc::get_mut(&mut self.outbound) {
    ///             visitor(pipeline);
    ///         }
    ///     }
    ///     fn referenced_files(&self) -> Vec<std::path::PathBuf> {
    ///         self.outbound.referenced_files()
    ///     }
    ///     fn apply_insecure_options(&self, options: &InsecureOptions) {
    ///         self.outbound.apply_insecure_options(options);
    ///     }
    ///
    ///     async fn on_request(
    ///         &self,
    ///         _ctx: &mut HttpFilterContext<'_>,
    ///     ) -> Result<FilterAction, FilterError> {
    ///         Ok(FilterAction::Continue)
    ///     }
    /// }
    ///
    /// let mut registry = FilterRegistry::with_builtins();
    /// registry
    ///     .register_chain_binding(
    ///         "ai_callout",
    ///         Arc::new(|config: &serde_yaml::Value, ctx: &ChainBindingContext<'_>| {
    ///             let raw = config
    ///                 .get("outbound_chain")
    ///                 .cloned()
    ///                 .ok_or_else(|| FilterError::from("ai_callout: missing outbound_chain"))?;
    ///             let chain_ref: ChainRef = serde_yaml::from_value(raw)
    ///                 .map_err(|e| FilterError::from(format!("ai_callout: bad outbound_chain: {e}")))?;
    ///             // Resolve + prebuild the outbound chain against the active registry.
    ///             let outbound = ctx.bind_chain(&chain_ref)?;
    ///             let filter: Box<dyn HttpFilter> = Box::new(AiCallout {
    ///                 outbound: Arc::new(outbound),
    ///             });
    ///             Ok(filter)
    ///         }),
    ///     )
    ///     .unwrap();
    ///
    /// // Building a pipeline that uses the callout binds its outbound chain now,
    /// // before any request is served; a hot reload rebuilds it the same way.
    /// let mut top: Vec<FilterEntry> = serde_yaml::from_str(
    ///     "- filter: ai_callout\n  outbound_chain:\n    name: outbound\n    filters:\n      - filter: request_id\n",
    /// )
    /// .unwrap();
    /// let chains: HashMap<&str, &[FilterEntry]> = HashMap::new();
    /// FilterPipeline::build_with_chains(&mut top, &registry, &chains, &InsecureOptions::default(), &[])
    ///     .expect("the outbound chain is validated and bound at build time");
    /// ```
    ///
    /// [`ChainBindingContext`]: crate::ChainBindingContext
    /// [`FilterPipeline`]: crate::FilterPipeline
    #[cfg(feature = "chain-binding")]
    pub fn register_chain_binding(&mut self, name: &str, factory: ChainBindingHttpFactory) -> Result<(), FilterError> {
        self.register_chain_binding_with_class(name, factory, SecurityClass::Standard)
    }

    /// Registers a chain-binding filter with an explicit [`SecurityClass`].
    ///
    /// See [`register_chain_binding`](Self::register_chain_binding).
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if the name is already registered.
    #[cfg(feature = "chain-binding")]
    pub fn register_chain_binding_with_class(
        &mut self,
        name: &str,
        factory: ChainBindingHttpFactory,
        security_class: SecurityClass,
    ) -> Result<(), FilterError> {
        if self.filters.contains_key(name) {
            return Err(format!("duplicate filter name: '{name}'").into());
        }
        self.filters.insert(
            name.to_owned(),
            FilterRegistration {
                // A chain-binding factory resolves its `outbound_chain` (and
                // any service references) through the build context, so it
                // cannot build standalone; `create` points the caller at the
                // context-aware build path.
                factory: RegisteredFilterFactory::Context(factory.into(), true),
                security_class,
            },
        );
        Ok(())
    }

    /// Registers a context-aware filter factory with [`SecurityClass::Standard`].
    ///
    /// The factory's closure receives the unified
    /// [`PipelineBuildContext`]
    /// and may resolve named chains, clusters, and validated services
    /// (`ctx.reference::<T>(name)`). Both HTTP and TCP factories register
    /// through [`ContextFilterFactory::http`] and [`ContextFilterFactory::tcp`].
    /// Because such a factory needs the containing build, standalone
    /// [`create`](Self::create) rejects it with an error directing the caller
    /// to [`FilterPipeline::build_with_chains`] or
    /// [`FilterPipeline::prepare_with_context`].
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if the name is already registered.
    ///
    /// [`FilterPipeline::build_with_chains`]: crate::FilterPipeline::build_with_chains
    /// [`FilterPipeline::prepare_with_context`]: crate::FilterPipeline::prepare_with_context
    pub fn register_with_context(&mut self, name: &str, factory: ContextFilterFactory) -> Result<(), FilterError> {
        self.register_with_context_and_class(name, factory, SecurityClass::Standard)
    }

    /// Registers a context-aware filter factory with an explicit
    /// [`SecurityClass`].
    ///
    /// See [`register_with_context`](Self::register_with_context).
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if the name is already registered.
    pub fn register_with_context_and_class(
        &mut self,
        name: &str,
        factory: ContextFilterFactory,
        security_class: SecurityClass,
    ) -> Result<(), FilterError> {
        if self.filters.contains_key(name) {
            return Err(format!("duplicate filter name: '{name}'").into());
        }
        self.filters.insert(
            name.to_owned(),
            FilterRegistration {
                factory: RegisteredFilterFactory::Context(factory, true),
                security_class,
            },
        );
        Ok(())
    }

    /// Instantiates a filter by type name and config.
    ///
    /// ```
    /// use praxis_filter::FilterRegistry;
    ///
    /// let registry = FilterRegistry::with_builtins();
    /// let filter = registry.create(
    ///     "router",
    ///     &serde_yaml::from_str("routes:\n  - path_prefix: \"/\"\n    cluster: web").unwrap(),
    /// );
    /// assert!(filter.is_ok());
    ///
    /// let err = registry
    ///     .create("nonexistent", &serde_yaml::Value::Null)
    ///     .err()
    ///     .expect("should fail for unknown type");
    /// assert!(err.to_string().contains("unknown filter type"));
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if the filter type is unknown or instantiation fails.
    pub fn create(&self, name: &str, config: &serde_yaml::Value) -> Result<AnyFilter, FilterError> {
        let registration = self
            .filters
            .get(name)
            .ok_or_else(|| -> FilterError { format!("unknown filter type: '{name}'").into() })?;
        registration.factory.create(name, config, self)
    }

    /// Whether a registered factory owns its outbound chain binding.
    ///
    /// True for factories that require the pipeline build context (registered
    /// via `register_chain_binding*` or `register_with_context*`): they parse
    /// their own `outbound_chain` and bind it through the context, so the
    /// generic per-entry `outbound_chain` wrapper must not intercept the key.
    #[cfg(feature = "chain-binding")]
    pub(crate) fn owns_outbound_binding(&self, name: &str) -> bool {
        self.filters
            .get(name)
            .is_some_and(|registration| matches!(registration.factory, RegisteredFilterFactory::Context(_, true)))
    }

    /// Instantiates a filter as part of the containing build behind `ctx`,
    /// so context-aware factories can bind chains and resolve services.
    ///
    /// Used by the branch-aware pipeline builder. Non-context filters ignore
    /// the context and behave exactly as under [`create`](Self::create).
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if the filter type is unknown or instantiation
    /// fails.
    pub(crate) fn create_with_context(
        &self,
        name: &str,
        config: &serde_yaml::Value,
        ctx: &PipelineBuildContext<'_>,
    ) -> Result<AnyFilter, FilterError> {
        let registration = self
            .filters
            .get(name)
            .ok_or_else(|| -> FilterError { format!("unknown filter type: '{name}'").into() })?;
        registration.factory.create_with_context(config, ctx)
    }

    /// Returns the names of all registered filter types.
    pub fn available_filters(&self) -> Vec<&str> {
        self.filters.keys().map(String::as_str).collect()
    }

    /// Returns `true` if the named filter has [`SecurityClass::Security`].
    ///
    /// Returns `false` for unknown filter names.
    ///
    /// ```
    /// use praxis_filter::FilterRegistry;
    ///
    /// let registry = FilterRegistry::with_builtins();
    /// assert!(registry.is_security_filter("cors"));
    /// assert!(registry.is_security_filter("ip_acl"));
    /// assert!(!registry.is_security_filter("router"));
    /// assert!(!registry.is_security_filter("nonexistent"));
    /// ```
    pub fn is_security_filter(&self, name: &str) -> bool {
        self.filters
            .get(name)
            .is_some_and(|r| r.security_class == SecurityClass::Security)
    }

    /// Returns the names of all filters with [`SecurityClass::Security`].
    ///
    /// ```
    /// use praxis_filter::FilterRegistry;
    ///
    /// let registry = FilterRegistry::with_builtins();
    /// let mut sec = registry.security_filters();
    /// sec.sort();
    /// assert!(sec.contains(&"cors"));
    /// assert!(sec.contains(&"csrf"));
    /// assert!(sec.contains(&"ip_acl"));
    /// assert!(!sec.contains(&"router"));
    /// ```
    pub fn security_filters(&self) -> Vec<&str> {
        self.filters
            .iter()
            .filter(|(_, r)| r.security_class == SecurityClass::Security)
            .map(|(name, _)| name.as_str())
            .collect()
    }

    /// The sub-request connector handed to [`set_policy_connector`], if any.
    ///
    /// [`set_policy_connector`]: Self::set_policy_connector
    #[must_use]
    pub fn policy_connector(&self) -> Option<&SubRequestConnector> {
        self.policy_connector.as_ref()
    }

    /// Hands the sub-request `connector` to the `policy` filters this registry
    /// builds, so their outbound calls (JWKS fetches, token exchanges) share
    /// one runtime's keepalive pool, admission limit, and circuit breaker.
    /// Without one, each policy filter opens a connection pool of its own.
    ///
    /// Set it on a registry that belongs to one runtime: runtimes sharing a
    /// registry share its connector too. The Praxis server sets it on its own
    /// copy of the registry each time it builds pipelines.
    ///
    /// Available whatever the features, so a host need not know whether
    /// `policy-engine` was turned on through feature unification. Without it,
    /// nothing reads the connector.
    ///
    /// ```
    /// use praxis_core::subrequest::SubRequestConnector;
    /// use praxis_filter::FilterRegistry;
    /// praxis_tls::provider::install(); // required before any connector is built
    ///
    /// let connector = SubRequestConnector::new(64, None);
    /// let mut registry = FilterRegistry::with_builtins();
    /// registry.set_policy_connector(&connector);
    ///
    /// let held = registry
    ///     .policy_connector()
    ///     .expect("a connector was handed over");
    /// assert!(std::ptr::eq(held.connector(), connector.connector()));
    /// ```
    pub fn set_policy_connector(&mut self, connector: &SubRequestConnector) {
        self.policy_connector = Some(connector.clone());
    }

    /// Select whether built-in policy plugins and access-log writers defer initialization.
    ///
    /// Custom factories still run and should keep validation free of network
    /// and worker startup side effects.
    #[must_use]
    pub fn with_validation_only(mut self, validation_only: bool) -> Self {
        self.validation_only = validation_only;
        self
    }

    /// Whether built-in policy plugins and access-log writers defer
    /// initialization for this registry (crate-internal, read through the
    /// pipeline build context).
    pub(crate) fn validation_only(&self) -> bool {
        self.validation_only
    }

    /// Resolve an access log filter without opening a sink during validation.
    fn build_access_log(&self, config: &serde_yaml::Value) -> Result<AnyFilter, FilterError> {
        crate::builtins::AccessLogFilter::from_config_with_mode(config, self.validation_only).map(AnyFilter::Http)
    }

    /// Builds a `policy` filter over this registry's sub-request connector.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if the config fails to parse or the filter
    /// fails to construct.
    #[cfg(feature = "policy-engine")]
    pub(crate) fn build_policy(&self, config: &serde_yaml::Value) -> Result<crate::PolicyFilter, FilterError> {
        crate::PolicyFilter::from_config_with_connector(config, self.policy_connector.clone(), self.validation_only)
    }
}

// -----------------------------------------------------------------------------
// Filter Factory - Registration
// -----------------------------------------------------------------------------

/// Registers all built-in HTTP filter factories.
#[expect(clippy::too_many_lines, reason = "one line per filter, will grow")]
fn register_http_builtins(filters: &mut HashMap<String, FilterRegistration>) {
    use crate::builtins::{
        CircuitBreakerFilter, CompressionFilter, CorsFilter, CredentialInjectionFilter, CsrfFilter,
        ForwardedHeadersFilter, GrpcDetectionFilter, GrpcStatusFilter, GrpcTimeoutFilter, GrpcWebFilter, HeaderFilter,
        IpAclFilter, JsonBodyFieldFilter, JsonBodyFilter, JsonRpcFilter, PathRewriteFilter, RateLimitFilter,
        RedirectFilter, RequestIdFilter, StaticResponseFilter, TimeoutFilter, TraceContextFilter, UrlRewriteFilter,
    };

    #[cfg(feature = "bandwidth")]
    register_dual_security(
        filters,
        "bandwidth_limit",
        crate::BandwidthLimitFilter::from_config,
        crate::BandwidthLimitFilter::from_config_tcp,
    );
    filters.insert(
        "access_log".to_owned(),
        FilterRegistration {
            factory: RegisteredFilterFactory::AccessLog,
            security_class: SecurityClass::Standard,
        },
    );
    #[cfg(feature = "basic-auth-filter")]
    register_http_security(filters, "basic_auth", crate::BasicAuthFilter::from_config);
    #[cfg(feature = "cloud-events-filter")]
    register_http(filters, "cloud_events", crate::builtins::CloudEventsFilter::from_config);
    register_http(filters, "circuit_breaker", CircuitBreakerFilter::from_config);
    register_http(filters, "compression", CompressionFilter::from_config);
    register_http_security(filters, "cors", CorsFilter::from_config);
    #[cfg(feature = "policy-engine")]
    register_http_policy(filters, "policy");
    register_http_security(filters, "csrf", CsrfFilter::from_config);
    register_http_security(filters, "credential_injection", CredentialInjectionFilter::from_config);
    register_http(
        filters,
        "endpoint_selector",
        crate::builtins::EndpointSelectorFilter::from_config,
    );
    register_http(
        filters,
        "head_classifier",
        crate::builtins::HeadClassifierFilter::from_config,
    );
    register_http(filters, "headers", HeaderFilter::from_config);
    register_http_security(filters, "forwarded_headers", ForwardedHeadersFilter::from_config);
    register_http(filters, "grpc_detection", GrpcDetectionFilter::from_config);
    register_http(filters, "grpc_status", GrpcStatusFilter::from_config);
    register_http(filters, "grpc_timeout", GrpcTimeoutFilter::from_config);
    register_http(filters, "grpc_web", GrpcWebFilter::from_config);
    register_http_security(filters, "guardrails", crate::GuardrailsFilter::from_config);
    register_http_security(filters, "ip_acl", IpAclFilter::from_config);
    #[cfg(feature = "iterative-request-router")]
    register_http_with_registry(
        filters,
        "iterative_request_router",
        crate::builtins::IterativeRequestRouterFilter::from_config_with_binding,
    );
    register_http(filters, "load_balancer", crate::LoadBalancerFilter::from_config);
    register_http(filters, "path_rewrite", PathRewriteFilter::from_config);
    register_http_security(filters, "rate_limit", RateLimitFilter::from_config);
    register_http(filters, "redirect", RedirectFilter::from_config);
    register_http(filters, "request_id", RequestIdFilter::from_config);
    register_http(filters, "router", crate::RouterFilter::from_config);
    register_http(filters, "static_response", StaticResponseFilter::from_config);
    register_http(filters, "sticky_sessions", crate::StickySessionsFilter::from_config);
    register_http(filters, "timeout", TimeoutFilter::from_config);
    register_http(filters, "trace_context", TraceContextFilter::from_config);
    register_http(filters, "url_rewrite", UrlRewriteFilter::from_config);
    register_http(filters, "json_body", JsonBodyFilter::from_config);
    register_http(filters, "json_body_field", JsonBodyFieldFilter::from_config);
    register_http(filters, "json_rpc", JsonRpcFilter::from_config);
    #[cfg(feature = "spiffe")]
    register_http_security(
        filters,
        "peer_identity_trust",
        crate::builtins::PeerIdentityTrustFilter::from_config,
    );
}

/// Registers a single HTTP filter factory with [`SecurityClass::Standard`].
fn register_http(filters: &mut HashMap<String, FilterRegistration>, name: &str, factory_fn: HttpFilterFactoryFn) {
    insert_registration(filters, name, http_builtin(factory_fn), SecurityClass::Standard);
}

/// Registers a built-in HTTP filter whose nested configuration must
/// resolve against the same registry as its containing pipeline.
///
/// The fn-pointer factory receives the unified build context (the historical
/// `ChainBindingContext`), so a nested chain-binding filter resolves
/// top-level named chains and the shared cycle-detection stack and budgets
/// carry across the boundary. It also builds standalone (through a
/// standalone context), matching the pre-unification behavior.
#[cfg(feature = "iterative-request-router")]
fn register_http_with_registry(
    filters: &mut HashMap<String, FilterRegistration>,
    name: &str,
    factory_fn: RegistryHttpFilterFactory,
) {
    let prev = filters.insert(
        name.to_owned(),
        FilterRegistration {
            factory: RegisteredFilterFactory::Context(
                ContextFilterFactory::Http(std::sync::Arc::new(
                    move |config: &serde_yaml::Value, ctx: &PipelineBuildContext<'_>| {
                        let binding = ChainBindingContext::new(ctx);
                        factory_fn(config, &binding)
                    },
                )),
                false,
            ),
            security_class: SecurityClass::Standard,
        },
    );
    debug_assert!(prev.is_none(), "duplicate built-in filter name: '{name}'");
}

/// Registers the built-in `policy` filter under `name` with
/// [`SecurityClass::Security`]. It takes the registry's sub-request connector
/// at construction, resolved through the build context (or the standalone
/// context under [`FilterRegistry::create`]).
#[cfg(feature = "policy-engine")]
fn register_http_policy(filters: &mut HashMap<String, FilterRegistration>, name: &str) {
    let context_factory = ContextFilterFactory::http(|config: &serde_yaml::Value, ctx: &PipelineBuildContext<'_>| {
        ctx.server.filters.build_policy(config).map(|filter| {
            let boxed: Box<dyn HttpFilter> = Box::new(filter);
            boxed
        })
    });
    let prev = filters.insert(
        name.to_owned(),
        FilterRegistration {
            factory: RegisteredFilterFactory::Context(context_factory, false),
            security_class: SecurityClass::Security,
        },
    );
    debug_assert!(prev.is_none(), "duplicate built-in filter name: '{name}'");
}

/// Registers a single HTTP filter factory with [`SecurityClass::Security`].
fn register_http_security(
    filters: &mut HashMap<String, FilterRegistration>,
    name: &str,
    factory_fn: HttpFilterFactoryFn,
) {
    insert_registration(filters, name, http_builtin(factory_fn), SecurityClass::Security);
}

/// Registers all built-in TCP filter factories.
fn register_tcp_builtins(filters: &mut HashMap<String, FilterRegistration>) {
    register_tcp(filters, "sni_router", crate::builtins::SniRouterFilter::from_config);
    register_tcp(
        filters,
        "tcp_access_log",
        crate::builtins::TcpAccessLogFilter::from_config,
    );
    register_tcp(
        filters,
        "tcp_load_balancer",
        crate::builtins::TcpLoadBalancerFilter::from_config,
    );
}

/// Registers one filter that has both an HTTP and a TCP factory.
#[cfg(feature = "bandwidth")]
fn register_dual_security(
    filters: &mut HashMap<String, FilterRegistration>,
    name: &str,
    http: HttpFilterFactoryFn,
    tcp: TcpFilterFactoryFn,
) {
    let previous = filters.insert(
        name.to_owned(),
        FilterRegistration {
            factory: RegisteredFilterFactory::Dual {
                http,
                tcp,
                selected: None,
            },
            security_class: SecurityClass::Security,
        },
    );
    debug_assert!(previous.is_none(), "duplicate built-in filter name: '{name}'");
}

/// Registers a single TCP filter factory with [`SecurityClass::Standard`].
fn register_tcp(filters: &mut HashMap<String, FilterRegistration>, name: &str, factory_fn: TcpFilterFactoryFn) {
    insert_registration(filters, name, tcp_builtin(factory_fn), SecurityClass::Standard);
}

/// Inserts a [`FilterRegistration`] into the map, asserting no duplicates.
fn insert_registration(
    filters: &mut HashMap<String, FilterRegistration>,
    name: &str,
    factory: FilterFactory,
    security_class: SecurityClass,
) {
    let prev = filters.insert(
        name.to_owned(),
        FilterRegistration {
            factory: RegisteredFilterFactory::Context(ContextFilterFactory::from(factory), false),
            security_class,
        },
    );
    debug_assert!(prev.is_none(), "duplicate built-in filter name: '{name}'");
}

/// Register a datagram factory.
#[cfg(feature = "udp-proxy")]
fn register_udp(
    filters: &mut HashMap<String, FilterRegistration>,
    name: &str,
    factory: crate::factory::UdpFilterFactoryFn,
) {
    insert_registration(
        filters,
        name,
        FilterFactory::Udp(std::sync::Arc::new(factory)),
        SecurityClass::Standard,
    );
}

/// Register UDP-only filters.
#[cfg(feature = "udp-proxy")]
fn register_udp_builtins(filters: &mut HashMap<String, FilterRegistration>) {
    register_udp(
        filters,
        "udp_access_log",
        crate::builtins::UdpAccessLogFilter::from_config,
    );
    register_udp(
        filters,
        "udp_load_balancer",
        crate::builtins::UdpLoadBalancerFilter::from_config,
    );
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
    clippy::cognitive_complexity,
    clippy::too_many_lines,
    clippy::stable_sort_primitive,
    reason = "tests"
)]
mod tests {
    #[cfg(feature = "bandwidth")]
    #[test]
    fn bandwidth_registry_selects_tcp_without_changing_http_or_custom_factories() {
        let mut registry = FilterRegistry::with_builtins();
        let config = serde_yaml::from_str("mode: per_connection\nupload_bytes_per_sec: 1000").unwrap();
        let tcp = registry.for_protocol(praxis_core::config::ProtocolKind::Tcp);
        assert!(
            matches!(tcp.create("bandwidth_limit", &config), Ok(AnyFilter::Tcp(_))),
            "TCP listeners need the TCP factory"
        );
        assert!(
            matches!(registry.create("bandwidth_limit", &config), Ok(AnyFilter::Http(_))),
            "the shared registry must keep its HTTP default"
        );
        registry
            .register(
                "custom",
                http_builtin(crate::builtins::http::RequestIdFilter::from_config),
            )
            .unwrap();
        let tcp = registry.for_protocol(praxis_core::config::ProtocolKind::Tcp);
        assert!(
            matches!(tcp.create("custom", &serde_yaml::Value::Null), Ok(AnyFilter::Http(_))),
            "protocol selection must preserve custom registrations"
        );
    }

    #[cfg(feature = "bandwidth")]
    #[test]
    fn reselecting_http_applies_pingora_bandwidth_validation() {
        use praxis_core::config::ProtocolKind;

        let config = serde_yaml::from_str("mode: per_connection\nupload_bytes_per_sec: 100").unwrap();
        let generic = FilterRegistry::with_builtins().for_protocol(ProtocolKind::Http);
        assert!(matches!(
            generic.create("bandwidth_limit", &config),
            Ok(AnyFilter::Http(_))
        ));
        let pingora = generic.for_pingora_protocol(ProtocolKind::Http);
        assert!(
            matches!(pingora.create("bandwidth_limit", &config), Err(error) if error.to_string().contains("Pingora"))
        );
        let generic = pingora.for_protocol(ProtocolKind::Http);
        assert!(matches!(
            generic.create("bandwidth_limit", &config),
            Ok(AnyFilter::Http(_))
        ));
    }

    use super::*;

    #[test]
    fn builtins_registered() {
        let registry = FilterRegistry::with_builtins();
        let mut names = registry.available_filters();
        names.sort();

        assert!(names.contains(&"access_log"), "access_log should be registered");
        #[cfg(feature = "bandwidth")]
        assert!(
            names.contains(&"bandwidth_limit"),
            "bandwidth_limit should be registered"
        );
        #[cfg(feature = "basic-auth-filter")]
        assert!(names.contains(&"basic_auth"), "basic_auth should be registered");
        assert!(
            names.contains(&"circuit_breaker"),
            "circuit_breaker should be registered"
        );
        assert!(names.contains(&"compression"), "compression should be registered");
        assert!(names.contains(&"cors"), "cors should be registered");
        assert!(names.contains(&"csrf"), "csrf should be registered");
        assert!(
            names.contains(&"credential_injection"),
            "credential_injection should be registered"
        );
        assert!(
            names.contains(&"endpoint_selector"),
            "endpoint_selector should be registered"
        );
        assert!(
            names.contains(&"forwarded_headers"),
            "forwarded_headers should be registered"
        );
        assert!(names.contains(&"grpc_detection"), "grpc_detection should be registered");
        assert!(names.contains(&"grpc_status"), "grpc_status should be registered");
        assert!(names.contains(&"grpc_timeout"), "grpc_timeout should be registered");
        assert!(names.contains(&"grpc_web"), "grpc_web should be registered");
        assert!(names.contains(&"guardrails"), "guardrails should be registered");
        assert!(
            names.contains(&"head_classifier"),
            "head_classifier should be registered"
        );
        assert!(names.contains(&"headers"), "headers should be registered");
        assert!(names.contains(&"ip_acl"), "ip_acl should be registered");
        assert!(names.contains(&"load_balancer"), "load_balancer should be registered");
        assert!(names.contains(&"path_rewrite"), "path_rewrite should be registered");
        assert!(names.contains(&"rate_limit"), "rate_limit should be registered");
        assert!(names.contains(&"redirect"), "redirect should be registered");
        assert!(names.contains(&"request_id"), "request_id should be registered");
        assert!(names.contains(&"router"), "router should be registered");
        assert!(names.contains(&"sni_router"), "sni_router should be registered");
        assert!(
            names.contains(&"static_response"),
            "static_response should be registered"
        );
        assert!(
            names.contains(&"sticky_sessions"),
            "sticky_sessions should be registered"
        );
        assert!(names.contains(&"tcp_access_log"), "tcp_access_log should be registered");
        assert!(
            names.contains(&"tcp_load_balancer"),
            "tcp_load_balancer should be registered"
        );
        assert!(names.contains(&"timeout"), "timeout should be registered");
        assert!(names.contains(&"trace_context"), "trace_context should be registered");
        assert!(names.contains(&"url_rewrite"), "url_rewrite should be registered");
        assert!(names.contains(&"json_body"), "json_body should be registered");
        assert!(
            names.contains(&"json_body_field"),
            "json_body_field should be registered"
        );
        #[cfg(feature = "iterative-request-router")]
        assert!(
            names.contains(&"iterative_request_router"),
            "iterative_request_router should be registered"
        );
        assert!(names.contains(&"json_rpc"), "json_rpc should be registered");
        #[cfg(feature = "spiffe")]
        assert!(
            names.contains(&"peer_identity_trust"),
            "peer_identity_trust should be registered"
        );
        #[cfg(feature = "policy-engine")]
        assert!(names.contains(&"policy"), "policy should be registered");
    }

    #[test]
    fn unknown_filter_errors() {
        let registry = FilterRegistry::with_builtins();
        match registry.create("nonexistent", &serde_yaml::Value::Null) {
            Err(e) => assert!(
                e.to_string().contains("unknown filter type"),
                "error should mention unknown filter type"
            ),
            Ok(_) => panic!("expected error for unknown filter type"),
        }
    }

    #[test]
    fn register_custom_filter_succeeds() {
        let mut registry = FilterRegistry::with_builtins();
        let factory = FilterFactory::Http(std::sync::Arc::new(|_| Err("unused".into())));
        assert!(
            registry.register("my_custom", factory).is_ok(),
            "registering a unique name should succeed"
        );
        assert!(
            registry.available_filters().contains(&"my_custom"),
            "custom filter should appear in available filters"
        );
    }

    #[test]
    fn register_duplicate_builtin_errors() {
        let mut registry = FilterRegistry::with_builtins();
        let factory = FilterFactory::Http(std::sync::Arc::new(|_| Err("unused".into())));
        let err = registry.register("router", factory).unwrap_err();
        assert!(
            err.to_string().contains("duplicate filter name: 'router'"),
            "error should name the duplicate: {err}"
        );
    }

    #[test]
    fn register_duplicate_custom_errors() {
        let mut registry = FilterRegistry::with_builtins();
        let factory_a = FilterFactory::Http(std::sync::Arc::new(|_| Err("a".into())));
        let factory_b = FilterFactory::Http(std::sync::Arc::new(|_| Err("b".into())));
        registry.register("my_filter", factory_a).unwrap();
        let err = registry.register("my_filter", factory_b).unwrap_err();
        assert!(
            err.to_string().contains("duplicate filter name: 'my_filter'"),
            "error should name the duplicate: {err}"
        );
    }

    #[test]
    fn security_class_default_is_standard() {
        assert_eq!(
            SecurityClass::default(),
            SecurityClass::Standard,
            "default SecurityClass should be Standard"
        );
    }

    #[test]
    fn builtin_security_filters_classified() {
        let registry = FilterRegistry::with_builtins();
        #[allow(unused_mut, reason = "mutated only with basic-auth-filter, bandwidth, or spiffe")]
        let mut expected_security = vec![
            "cors",
            "credential_injection",
            "csrf",
            "forwarded_headers",
            "guardrails",
            "ip_acl",
            "rate_limit",
        ];
        #[cfg(feature = "bandwidth")]
        expected_security.push("bandwidth_limit");
        #[cfg(feature = "basic-auth-filter")]
        expected_security.push("basic_auth");
        #[cfg(feature = "spiffe")]
        expected_security.push("peer_identity_trust");

        for name in &expected_security {
            assert!(
                registry.is_security_filter(name),
                "{name} should be classified as Security"
            );
        }
    }

    #[test]
    fn builtin_standard_filters_not_classified_as_security() {
        let registry = FilterRegistry::with_builtins();
        let expected_standard = [
            "access_log",
            "circuit_breaker",
            "compression",
            "headers",
            "load_balancer",
            "router",
            "sticky_sessions",
            "timeout",
        ];

        for name in &expected_standard {
            assert!(
                !registry.is_security_filter(name),
                "{name} should be classified as Standard"
            );
        }
    }

    #[test]
    fn is_security_filter_returns_false_for_unknown() {
        let registry = FilterRegistry::with_builtins();
        assert!(
            !registry.is_security_filter("nonexistent"),
            "unknown filter should not be classified as Security"
        );
    }

    #[test]
    fn security_filters_returns_all_security_names() {
        let registry = FilterRegistry::with_builtins();
        let mut sec = registry.security_filters();
        sec.sort();

        #[cfg(feature = "basic-auth-filter")]
        assert!(sec.contains(&"basic_auth"), "basic_auth should be in security_filters");
        #[cfg(feature = "bandwidth")]
        assert!(
            sec.contains(&"bandwidth_limit"),
            "bandwidth_limit should be in security_filters"
        );
        assert!(sec.contains(&"cors"), "cors should be in security_filters");
        assert!(
            sec.contains(&"credential_injection"),
            "credential_injection should be in security_filters"
        );
        assert!(sec.contains(&"csrf"), "csrf should be in security_filters");
        assert!(
            sec.contains(&"forwarded_headers"),
            "forwarded_headers should be in security_filters"
        );
        assert!(sec.contains(&"guardrails"), "guardrails should be in security_filters");
        assert!(sec.contains(&"ip_acl"), "ip_acl should be in security_filters");
        #[cfg(feature = "spiffe")]
        assert!(
            sec.contains(&"peer_identity_trust"),
            "peer_identity_trust should be in security_filters"
        );
        assert!(sec.contains(&"rate_limit"), "rate_limit should be in security_filters");
        assert!(!sec.contains(&"router"), "router should not be in security_filters");
    }

    #[test]
    fn register_with_class_security() {
        let mut registry = FilterRegistry::with_builtins();
        let factory = FilterFactory::Http(std::sync::Arc::new(|_| Err("unused".into())));
        registry
            .register_with_class("my_auth", factory, SecurityClass::Security)
            .unwrap();
        assert!(
            registry.is_security_filter("my_auth"),
            "custom filter registered with Security class should be security"
        );
        assert!(
            registry.security_filters().contains(&"my_auth"),
            "custom Security filter should appear in security_filters()"
        );
    }

    #[test]
    fn register_with_class_standard() {
        let mut registry = FilterRegistry::with_builtins();
        let factory = FilterFactory::Http(std::sync::Arc::new(|_| Err("unused".into())));
        registry
            .register_with_class("my_logger", factory, SecurityClass::Standard)
            .unwrap();
        assert!(
            !registry.is_security_filter("my_logger"),
            "custom filter registered with Standard class should not be security"
        );
    }

    #[test]
    fn register_defaults_to_standard() {
        let mut registry = FilterRegistry::with_builtins();
        let factory = FilterFactory::Http(std::sync::Arc::new(|_| Err("unused".into())));
        registry.register("my_custom", factory).unwrap();
        assert!(
            !registry.is_security_filter("my_custom"),
            "register() should default to Standard security class"
        );
    }

    #[test]
    fn register_with_class_duplicate_errors() {
        let mut registry = FilterRegistry::with_builtins();
        let factory = FilterFactory::Http(std::sync::Arc::new(|_| Err("unused".into())));
        let err = registry
            .register_with_class("router", factory, SecurityClass::Security)
            .unwrap_err();
        assert!(
            err.to_string().contains("duplicate filter name: 'router'"),
            "register_with_class should reject duplicates: {err}"
        );
    }
}
