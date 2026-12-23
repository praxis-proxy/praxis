// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Validation for clusters defined inline in load-balancer filter configs.
//!
//! The `load_balancer` and `tcp_load_balancer` filters accept a `clusters:`
//! list inside their opaque filter config. Those clusters must pass the same
//! validation as top-level `clusters:` — endpoint weight ceiling, SSRF
//! endpoint gating, insecure-TLS gating, timeouts — otherwise the inline
//! form silently bypasses every safety check (`validate_clusters` runs only
//! over `Config::clusters`).

use std::{
    cell::Cell,
    collections::{HashMap, HashSet},
    sync::Arc,
};

use super::cluster::validate_clusters;
use crate::{
    config::{ChainRef, Cluster, Endpoint, FilterChainConfig, FilterEntry, InsecureOptions, Listener, ProtocolKind},
    errors::ProxyError,
};

/// Filter type names whose config may define inline clusters.
const CLUSTER_BEARING_FILTERS: &[&str] = &[
    "load_balancer",
    "tcp_load_balancer",
    #[cfg(feature = "udp-proxy")]
    "udp_load_balancer",
];

/// Filter type whose config nests filter entries under `steps[].filters`.
pub(in crate::config) const STEP_BEARING_FILTER: &str = "iterative_request_router";

// -----------------------------------------------------------------------------
// Inline Cluster Validation
// -----------------------------------------------------------------------------

/// Validate inline `clusters:` lists in every load-balancer filter entry,
/// including entries nested in inline branch chains.
pub(super) fn validate_inline_clusters(
    chains: &[FilterChainConfig],
    top_level_clusters: &[Cluster],
    insecure_options: &InsecureOptions,
) -> Result<(), ProxyError> {
    for chain in chains {
        validate_chain_entries_inline_clusters_with_declarations(
            &chain.name,
            &chain.filters,
            top_level_clusters,
            insecure_options,
        )?;
    }
    Ok(())
}

/// Validate inline `clusters:` lists in a single chain's filter entries.
///
/// This is the entry-level slice of the whole-config `validate_inline_clusters`
/// pass: it gates one list of [`FilterEntry`] under a given logical chain name,
/// recursing into
/// inline branch chains and `iterative_request_router` steps exactly as the
/// whole-config pass does. It exists so outbound chains bound at pipeline-build
/// time — which never appear in `Config::filter_chains` — are held to the same
/// SSRF and insecure-TLS rules as top-level `clusters:` instead of bypassing
/// them.
///
/// It does not check `fallback_cluster`, which needs the top-level `clusters:`
/// declarations; use [`validate_chain_entries_inline_clusters_with_declarations`]
/// for that.
///
/// # Errors
///
/// Returns [`ProxyError::Config`] if any inline cluster is malformed, names a
/// duplicate, or fails endpoint/TLS validation under `insecure_options`.
pub fn validate_chain_entries_inline_clusters(
    chain_name: &str,
    entries: &[FilterEntry],
    insecure_options: &InsecureOptions,
) -> Result<(), ProxyError> {
    for entry in entries {
        validate_entry(chain_name, entry, None, insecure_options)?;
    }
    Ok(())
}

/// Validate inline `clusters:` lists in a single chain's filter entries,
/// including their `fallback_cluster` settings.
///
/// Runs every check of [`validate_chain_entries_inline_clusters`], and also
/// validates each `fallback_cluster` against `top_level_clusters`, the
/// config's top-level `clusters:` list. Failover reads health from those
/// declarations, so both the routed cluster and its fallback must have one.
///
/// # Errors
///
/// Returns [`ProxyError::Config`] if any inline cluster is malformed, names a
/// duplicate, or fails endpoint/TLS/fallback validation under `insecure_options`.
pub fn validate_chain_entries_inline_clusters_with_declarations(
    chain_name: &str,
    entries: &[FilterEntry],
    top_level_clusters: &[Cluster],
    insecure_options: &InsecureOptions,
) -> Result<(), ProxyError> {
    for entry in entries {
        validate_entry(chain_name, entry, Some(top_level_clusters), insecure_options)?;
    }
    Ok(())
}

/// Validate one filter entry and recurse into its inline branch chains.
///
/// `fallback_cluster` settings are validated against `top_level_clusters`
/// when given, and skipped when it is `None`.
fn validate_entry(
    chain_name: &str,
    entry: &FilterEntry,
    top_level_clusters: Option<&[Cluster]>,
    insecure_options: &InsecureOptions,
) -> Result<(), ProxyError> {
    if CLUSTER_BEARING_FILTERS.contains(&entry.filter_type.as_str()) {
        validate_entry_clusters(chain_name, entry, top_level_clusters, insecure_options)?;
    }

    for branch in entry.branch_chains.as_deref().unwrap_or_default() {
        for chain_ref in &branch.chains {
            if let ChainRef::Inline { name, filters } = chain_ref {
                for nested in filters {
                    validate_entry(name, nested, top_level_clusters, insecure_options)?;
                }
            }
        }
    }

    if entry.filter_type == STEP_BEARING_FILTER {
        for nested in extract_step_filters(chain_name, entry)? {
            validate_entry(chain_name, &nested, top_level_clusters, insecure_options)?;
        }
    }
    Ok(())
}

/// Validate the inline `clusters:` list of one load-balancer filter entry,
/// checking `fallback_cluster` only when `top_level_clusters` is given.
fn validate_entry_clusters(
    chain_name: &str,
    entry: &FilterEntry,
    top_level_clusters: Option<&[Cluster]>,
    insecure_options: &InsecureOptions,
) -> Result<(), ProxyError> {
    let clusters = extract_clusters(chain_name, entry)?;
    validate_inline_names(chain_name, &entry.filter_type, &clusters)?;
    validate_clusters(&clusters, insecure_options).map_err(|err| {
        ProxyError::Config(format!(
            "chain '{chain_name}': filter '{}': inline {err}",
            entry.filter_type
        ))
    })?;
    #[cfg(feature = "fallback-cluster")]
    if let Some(top_level_clusters) = top_level_clusters {
        super::fallback::validate_fallback_clusters(
            &format!("chain '{chain_name}': filter '{}'", entry.filter_type),
            &clusters,
            top_level_clusters,
        )?;
    }
    #[cfg(not(feature = "fallback-cluster"))]
    let _ = top_level_clusters;
    Ok(())
}

/// Collect every inline cluster declared across all chains.
///
/// Walks the same tree as [`validate_inline_clusters`] — `load_balancer` and
/// `tcp_load_balancer` filters, including those nested in inline branch chains
/// and `iterative_request_router` steps — but returns the parsed clusters
/// instead of validating them. Callers use it to cross-reference config that
/// depends on the full set of declared cluster identifiers (top-level *and*
/// inline), such as `selected_upstream` condition matchers.
///
/// # Errors
///
/// Returns [`ProxyError::Config`] if any inline `clusters:` list is malformed.
/// In practice this never fires when called after [`validate_inline_clusters`],
/// which has already parsed every list.
pub(super) fn collect_inline_clusters(chains: &[FilterChainConfig]) -> Result<Vec<Cluster>, ProxyError> {
    let mut out = Vec::new();
    for chain in chains {
        for entry in &chain.filters {
            collect_entry_inline_clusters(&chain.name, entry, &mut out)?;
        }
    }
    Ok(out)
}

/// Collect inline clusters from one filter entry, recursing into inline branch
/// chains and `iterative_request_router` steps (mirrors [`validate_entry`]).
fn collect_entry_inline_clusters(
    chain_name: &str,
    entry: &FilterEntry,
    out: &mut Vec<Cluster>,
) -> Result<(), ProxyError> {
    if CLUSTER_BEARING_FILTERS.contains(&entry.filter_type.as_str()) {
        out.extend(extract_clusters(chain_name, entry)?);
    }

    for branch in entry.branch_chains.as_deref().unwrap_or_default() {
        for chain_ref in &branch.chains {
            if let ChainRef::Inline { name, filters } = chain_ref {
                for nested in filters {
                    collect_entry_inline_clusters(name, nested, out)?;
                }
            }
        }
    }

    if entry.filter_type == STEP_BEARING_FILTER {
        for nested in extract_step_filters(chain_name, entry)? {
            collect_entry_inline_clusters(chain_name, &nested, out)?;
        }
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// Inline Cluster References
// -----------------------------------------------------------------------------

/// Resolve inline cluster references against top-level declarations.
///
/// An inline cluster that shares a name with a top-level cluster is a
/// reference: it must not declare `health_check`. If it omits `endpoints`,
/// they are filled in from the declaration. If it declares its own
/// `endpoints` and they diverge, validation warns and keeps the inline
/// list. An inline cluster with no top-level namesake must declare
/// `endpoints`.
///
/// Runs before [`validate_inline_clusters`] so filled endpoints pass the
/// same SSRF and TLS gating as declared ones.
///
/// # Errors
///
/// Returns [`ProxyError::Config`] on an invariant violation or a malformed
/// inline `clusters:` list.
pub(super) fn resolve_inline_cluster_references(
    chains: &mut [FilterChainConfig],
    top_level: &[Cluster],
) -> Result<(), ProxyError> {
    let declarations = ClusterDeclarations::new(top_level);
    for chain in chains {
        for entry in &mut chain.filters {
            resolve_entry_references(&chain.name, entry, &declarations)?;
        }
    }
    Ok(())
}

/// Resolve references in one chain's filter entries: the entry-level slice
/// of `resolve_inline_cluster_references` for outbound chains bound at
/// pipeline-build time, which never appear in `Config::filter_chains`.
/// Pass the same `declarations` for every binding of one build so they share
/// its endpoint-copy allowance.
///
/// # Errors
///
/// Returns [`ProxyError::Config`] on an invariant violation, a malformed
/// inline `clusters:` list, or when filling exceeds the endpoint-copy allowance.
pub fn resolve_chain_entries_references(
    chain_name: &str,
    entries: &mut [FilterEntry],
    declarations: &ClusterDeclarations<'_>,
) -> Result<(), ProxyError> {
    for entry in entries {
        resolve_entry_references(chain_name, entry, declarations)?;
    }
    Ok(())
}

/// Resolve one filter entry's references, recursing into inline branch
/// chains and `iterative_request_router` steps. Returns whether anything
/// was filled in.
///
/// # Errors
///
/// Returns [`ProxyError::Config`] on an invariant violation or a malformed
/// inline `clusters:` list.
fn resolve_entry_references(
    chain_name: &str,
    entry: &mut FilterEntry,
    declarations: &ClusterDeclarations<'_>,
) -> Result<bool, ProxyError> {
    let mut changed = false;
    if CLUSTER_BEARING_FILTERS.contains(&entry.filter_type.as_str()) {
        let mut clusters = extract_clusters(chain_name, entry)?;
        if fill_references(chain_name, &entry.filter_type, &mut clusters, declarations)? {
            write_clusters(entry, &clusters)?;
            changed = true;
        }
    }
    if let Some(branches) = entry.branch_chains.as_mut() {
        for branch in branches {
            for chain_ref in &mut branch.chains {
                if let ChainRef::Inline { name, filters } = chain_ref {
                    for nested in filters {
                        changed |= resolve_entry_references(name, nested, declarations)?;
                    }
                }
            }
        }
    }
    if entry.filter_type == STEP_BEARING_FILTER {
        changed |= resolve_step_references(chain_name, entry, declarations)?;
    }
    Ok(changed)
}

/// Resolve references in one entry's `iterative_request_router` steps,
/// writing filled entries back into the step filter lists.
///
/// # Errors
///
/// Returns [`ProxyError::Config`] on an invariant violation, a malformed
/// step filter list, or a serialization failure writing entries back.
fn resolve_step_references(
    chain_name: &str,
    entry: &mut FilterEntry,
    declarations: &ClusterDeclarations<'_>,
) -> Result<bool, ProxyError> {
    let serde_yaml::Value::Mapping(mapping) = &mut entry.config else {
        return Ok(false);
    };
    let Some(serde_yaml::Value::Sequence(steps)) = mapping.get_mut("steps") else {
        return Ok(false);
    };
    let mut changed = false;
    for step in steps.iter_mut() {
        let serde_yaml::Value::Mapping(step_map) = step else {
            continue;
        };
        if let Some(filters_value) = step_map.get_mut("filters") {
            changed |= resolve_step_filters(chain_name, &entry.filter_type, filters_value, declarations)?;
        }
    }
    Ok(changed)
}

/// Resolve references in one step's filter list, writing the list back
/// when anything was filled.
///
/// # Errors
///
/// Returns [`ProxyError::Config`] on a malformed step filter list, a
/// reference violation, or a serialization failure writing entries back.
fn resolve_step_filters(
    chain_name: &str,
    filter_type: &str,
    filters_value: &mut serde_yaml::Value,
    declarations: &ClusterDeclarations<'_>,
) -> Result<bool, ProxyError> {
    let mut filters: Vec<FilterEntry> = serde_yaml::from_value(filters_value.clone()).map_err(|err| {
        ProxyError::Config(format!(
            "chain '{chain_name}': filter '{filter_type}': invalid step filters: {err}"
        ))
    })?;
    let mut filled = false;
    for filter_entry in &mut filters {
        filled |= resolve_entry_references(chain_name, filter_entry, declarations)?;
    }
    if filled {
        *filters_value = serde_yaml::to_value(&filters).map_err(|err| {
            ProxyError::Config(format!(
                "chain '{chain_name}': filter '{filter_type}': cannot write back step filters: {err}"
            ))
        })?;
    }
    Ok(filled)
}

/// Ceiling on the endpoint bytes copied into inline clusters by reference
/// filling, per [`ClusterDeclarations`].
///
/// Each reference clones its declaration's endpoints, so a small config can
/// expand far beyond [`MAX_YAML_BYTES`](crate::config) once many references
/// point at one large declaration. Filling runs on every reload inside the
/// live proxy, so the expansion is capped before it is cloned.
const MAX_FILLED_ENDPOINT_BYTES: usize = 16_777_216; // 16 MiB

/// Top-level cluster declarations that inline clusters reference, with the
/// shared allowance for copying their endpoints.
///
/// One value spans a whole build, so every inline binding draws on the same
/// `MAX_FILLED_ENDPOINT_BYTES` (16 MiB) allowance rather than each getting its own.
#[derive(Debug)]
pub struct ClusterDeclarations<'clusters> {
    /// The top-level `clusters:` declarations.
    clusters: &'clusters [Cluster],

    /// Endpoint bytes that may still be copied.
    remaining: Cell<usize>,
}

impl Default for ClusterDeclarations<'_> {
    fn default() -> Self {
        Self::new(&[])
    }
}

impl<'clusters> ClusterDeclarations<'clusters> {
    /// Wrap `clusters` with the full `MAX_FILLED_ENDPOINT_BYTES` (16 MiB) allowance.
    #[must_use]
    pub fn new(clusters: &'clusters [Cluster]) -> Self {
        Self {
            clusters,
            remaining: Cell::new(MAX_FILLED_ENDPOINT_BYTES),
        }
    }

    /// The top-level declarations this set wraps.
    #[must_use]
    pub fn as_slice(&self) -> &'clusters [Cluster] {
        self.clusters
    }

    /// The top-level declaration named `name`, if any.
    ///
    /// ```
    /// use praxis_core::config::{Cluster, ClusterDeclarations};
    ///
    /// let clusters = [Cluster::with_defaults(
    ///     "backend",
    ///     vec!["10.0.0.1:80".into()],
    /// )];
    /// let declarations = ClusterDeclarations::new(&clusters);
    /// assert!(declarations.get("backend").is_some());
    /// assert!(declarations.get("missing").is_none());
    /// ```
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&'clusters Cluster> {
        self.clusters.iter().find(|declared| declared.name.as_ref() == name)
    }

    /// The top-level declaration named `name`, if any.
    fn find(&self, name: &Arc<str>) -> Option<&Cluster> {
        self.clusters.iter().find(|declared| &declared.name == name)
    }

    /// Deduct the size of `endpoints` before they are cloned into `name`.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError::Config`] when the copy would exceed the
    /// remaining allowance.
    fn charge(&self, context: &str, name: &str, endpoints: &[Endpoint]) -> Result<(), ProxyError> {
        let size = endpoints
            .iter()
            .map(endpoint_bytes)
            .fold(0_usize, usize::saturating_add);
        let remaining = self.remaining.get().checked_sub(size).ok_or_else(|| {
            ProxyError::Config(format!(
                "{context}: cluster '{name}': filling referenced endpoints would exceed the \
                 {MAX_FILLED_ENDPOINT_BYTES}-byte limit on endpoints copied by cluster references"
            ))
        })?;
        self.remaining.set(remaining);
        Ok(())
    }
}

/// Heap bytes an endpoint's strings occupy: address, zone, and metadata.
fn endpoint_bytes(endpoint: &Endpoint) -> usize {
    let metadata = endpoint.metadata().iter().fold(0_usize, |total, (key, value)| {
        total.saturating_add(key.len()).saturating_add(value.len())
    });
    endpoint
        .address()
        .len()
        .saturating_add(endpoint.zone().map_or(0, str::len))
        .saturating_add(metadata)
}

/// Enforce the reference invariant on one inline `clusters:` list and fill
/// referenced endpoints. Returns whether anything was filled in.
///
/// # Errors
///
/// Returns [`ProxyError::Config`] when a cluster declares `health_check`
/// inline (where it never runs) or declares neither endpoints nor a
/// matching top-level cluster.
fn fill_references(
    chain_name: &str,
    filter_type: &str,
    clusters: &mut [Cluster],
    declarations: &ClusterDeclarations<'_>,
) -> Result<bool, ProxyError> {
    let context = format!("chain '{chain_name}': filter '{filter_type}'");
    let mut filled = false;
    for cluster in clusters {
        #[cfg(feature = "udp-proxy")]
        if filter_type == "udp_load_balancer" {
            filled |= fill_udp_reference(&context, cluster, declarations)?;
            continue;
        }
        filled |= fill_cluster_reference(&context, cluster, declarations)?;
    }
    Ok(filled)
}

/// Enforce the reference invariant on one inline cluster and fill referenced
/// endpoints. Returns whether endpoints were filled in.
///
/// A cluster matching a top-level declaration by name either omits its
/// endpoints (they are filled in from the declaration) or declares its own;
/// a divergent copy only warns, because the inline list stays the routing
/// truth while health checks track the top-level declaration.
///
/// # Errors
///
/// Returns [`ProxyError::Config`] when the cluster declares `health_check`
/// inline (where it never runs) or declares neither endpoints nor a
/// matching top-level cluster.
fn fill_cluster_reference(
    context: &str,
    cluster: &mut Cluster,
    declarations: &ClusterDeclarations<'_>,
) -> Result<bool, ProxyError> {
    if cluster.health_check.is_some() {
        return Err(ProxyError::Config(format!(
            "{context}: cluster '{}' declares health_check inline, where it never runs; \
             declare it on a top-level cluster",
            cluster.name
        )));
    }
    let Some(declared) = declarations.find(&cluster.name) else {
        if cluster.endpoints.is_empty() {
            return Err(ProxyError::Config(format!(
                "{context}: cluster '{}' declares no endpoints and matches no top-level cluster",
                cluster.name
            )));
        }
        return Ok(false);
    };
    if cluster.endpoints.is_empty() {
        declarations.charge(context, &cluster.name, &declared.endpoints)?;
        cluster.endpoints = declared.endpoints.clone();
        return Ok(true);
    }
    if !endpoints_match(&cluster.endpoints, &declared.endpoints) {
        tracing::warn!(
            "{context}: cluster '{}' inline endpoints diverge from its top-level namesake; \
             health checks track the top-level declaration",
            cluster.name
        );
    }
    Ok(false)
}

/// Normalized endpoint identity: address, weight, priority, zone, and
/// sorted metadata pairs.
type EndpointKey = (String, u32, u32, Option<String>, Vec<(String, String)>);

/// Compare two endpoint lists for equality as multisets.
///
/// Order carries no meaning, and a plain string endpoint is equivalent to
/// an object form with default fields, so both lists are normalized to
/// [`EndpointKey`]s before comparing.
pub(super) fn endpoints_match(inline: &[Endpoint], declared: &[Endpoint]) -> bool {
    fn sort_key(endpoint: &Endpoint) -> EndpointKey {
        let metadata = {
            let mut pairs: Vec<(String, String)> = endpoint
                .metadata()
                .iter()
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect();
            pairs.sort_unstable();
            pairs
        };
        (
            endpoint.address().to_owned(),
            endpoint.weight(),
            endpoint.priority(),
            endpoint.zone().map(str::to_owned),
            metadata,
        )
    }
    let mut left: Vec<_> = inline.iter().map(sort_key).collect();
    let mut right: Vec<_> = declared.iter().map(sort_key).collect();
    left.sort_unstable();
    right.sort_unstable();
    left == right
}

/// Write a filled `clusters:` list back into a filter entry's config.
///
/// # Errors
///
/// Returns [`ProxyError::Config`] if the list cannot be serialized.
fn write_clusters(entry: &mut FilterEntry, clusters: &[Cluster]) -> Result<(), ProxyError> {
    let value = serde_yaml::to_value(clusters)
        .map_err(|err| ProxyError::Config(format!("cannot write back inline clusters: {err}")))?;
    if let serde_yaml::Value::Mapping(mapping) = &mut entry.config {
        mapping.insert(serde_yaml::Value::String("clusters".to_owned()), value);
    }
    Ok(())
}

/// Check named TCP and UDP targets against the selectors in their listener chains.
pub(super) fn validate_listener_cluster_selectors(
    listeners: &[Listener],
    chains: &[FilterChainConfig],
) -> Result<(), ProxyError> {
    // Chain names are unique (validated elsewhere), so index once
    // instead of scanning the chain list per listener reference.
    let chains_by_name: HashMap<&str, &FilterChainConfig> =
        chains.iter().map(|chain| (chain.name.as_str(), chain)).collect();

    for listener in listeners {
        #[cfg(feature = "udp-proxy")]
        if listener.protocol.is_udp() {
            validate_udp_selector(listener, &chains_by_name)?;
            continue;
        }
        if listener.protocol != ProtocolKind::Tcp {
            continue;
        }
        let Some(cluster_name) = listener.cluster.as_deref() else {
            continue;
        };

        if !listener_defines_cluster(listener, &chains_by_name, cluster_name, "tcp_load_balancer")? {
            return Err(ProxyError::Config(format!(
                "listener '{}': cluster '{cluster_name}' is not defined by any tcp_load_balancer \
                 filter in its chains (a TCP listener's cluster must name an inline \
                 tcp_load_balancer cluster)",
                listener.name
            )));
        }
    }
    Ok(())
}

/// Deserialize filter entries nested under an `iterative_request_router`
/// filter's `steps[].filters`.
///
/// These live in the opaque filter config exactly like inline branch
/// filters, and can themselves declare inline load-balancer clusters that
/// would otherwise bypass validation.
pub(super) fn extract_step_filters(chain_name: &str, entry: &FilterEntry) -> Result<Vec<FilterEntry>, ProxyError> {
    Ok(extract_indexed_step_filters(chain_name, entry)?
        .into_iter()
        .flat_map(|(_, filters)| filters)
        .collect())
}

/// A step's index in `steps` and the filters it declares.
pub(super) type IndexedStepFilters = (usize, Vec<FilterEntry>);

/// Like [`extract_step_filters`], but keeps each step's index in `steps`
/// next to its filters, so a caller can name the step in an error.
pub(super) fn extract_indexed_step_filters(
    chain_name: &str,
    entry: &FilterEntry,
) -> Result<Vec<IndexedStepFilters>, ProxyError> {
    let serde_yaml::Value::Mapping(mapping) = &entry.config else {
        return Ok(Vec::new());
    };
    let Some(serde_yaml::Value::Sequence(steps)) = mapping.get("steps") else {
        return Ok(Vec::new());
    };
    let mut indexed = Vec::new();
    for (step_idx, step) in steps.iter().enumerate() {
        let Some(step_filters) = step.as_mapping().and_then(|step_map| step_map.get("filters")) else {
            continue;
        };
        let parsed: Vec<FilterEntry> = serde_yaml::from_value(step_filters.clone()).map_err(|err| {
            ProxyError::Config(format!(
                "chain '{chain_name}': filter '{}': invalid step filters: {err}",
                entry.filter_type
            ))
        })?;
        indexed.push((step_idx, parsed));
    }
    Ok(indexed)
}

/// Deserialize the `clusters` key from an opaque filter config, if present.
///
/// A malformed list is an error here (with chain/filter context) rather
/// than a startup failure deep inside the filter factory.
fn extract_clusters(chain_name: &str, entry: &FilterEntry) -> Result<Vec<Cluster>, ProxyError> {
    let serde_yaml::Value::Mapping(mapping) = &entry.config else {
        return Ok(Vec::new());
    };
    let Some(clusters_value) = mapping.get("clusters") else {
        return Ok(Vec::new());
    };
    serde_yaml::from_value(clusters_value.clone()).map_err(|err| {
        ProxyError::Config(format!(
            "chain '{chain_name}': filter '{}': invalid inline clusters: {err}",
            entry.filter_type
        ))
    })
}

/// Reject duplicate cluster names within one filter's inline list.
fn validate_inline_names(chain_name: &str, filter_type: &str, clusters: &[Cluster]) -> Result<(), ProxyError> {
    let mut seen = HashSet::new();
    for cluster in clusters {
        if !seen.insert(&cluster.name) {
            return Err(ProxyError::Config(format!(
                "chain '{chain_name}': filter '{filter_type}': duplicate inline cluster name '{}'",
                cluster.name
            )));
        }
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// Utilities
// -----------------------------------------------------------------------------

/// UDP listeners select from the authoritative top-level pool and health view.
#[cfg(feature = "udp-proxy")]
fn fill_udp_reference(
    context: &str,
    cluster: &mut Cluster,
    declarations: &ClusterDeclarations<'_>,
) -> Result<bool, ProxyError> {
    let invalid = |reason: &str| ProxyError::Config(format!("{context}: UDP cluster '{}': {reason}", cluster.name));
    let declared = declarations
        .find(&cluster.name)
        .ok_or_else(|| invalid("requires a top-level declaration"))?;
    for definition in [&*cluster, declared] {
        definition.validate_udp_options().map_err(invalid)?;
    }
    if cluster.health_check.is_some() {
        return Err(invalid("declare health checks on the top-level cluster"));
    }
    if cluster.endpoints.is_empty() {
        if cluster.load_balancer_strategy != crate::config::LoadBalancerStrategy::default()
            && cluster.load_balancer_strategy != declared.load_balancer_strategy
        {
            return Err(invalid("configure the selection strategy on the top-level cluster"));
        }
        declarations.charge(context, &cluster.name, &declared.endpoints)?;
        cluster.endpoints = declared.endpoints.clone();
        cluster.load_balancer_strategy = declared.load_balancer_strategy.clone();
        return Ok(true);
    }
    if cluster.endpoints != declared.endpoints || cluster.load_balancer_strategy != declared.load_balancer_strategy {
        return Err(invalid(
            "inline endpoints and strategy must match the top-level declaration",
        ));
    }
    Ok(false)
}

/// Whether any matching selector in the listener's chains
/// defines an inline cluster named `cluster_name`.
///
/// Short-circuiting on the first match is equivalent to collecting
/// every name first: `validate_inline_clusters` has already parsed and
/// validated every inline list by the time this check runs, so
/// `extract_clusters` cannot surface a new error here.
fn listener_defines_cluster(
    listener: &Listener,
    chains_by_name: &HashMap<&str, &FilterChainConfig>,
    cluster_name: &str,
    selector: &str,
) -> Result<bool, ProxyError> {
    for chain_name in &listener.filter_chains {
        let Some(chain) = chains_by_name.get(chain_name.as_str()) else {
            continue;
        };
        for entry in &chain.filters {
            if entry.filter_type == selector
                && extract_clusters(&chain.name, entry)?
                    .iter()
                    .any(|cluster| cluster.name.as_ref() == cluster_name)
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Require precisely one selecting filter for pool routing and none for a fixed target.
#[cfg(feature = "udp-proxy")]
fn validate_udp_selector(listener: &Listener, chains: &HashMap<&str, &FilterChainConfig>) -> Result<(), ProxyError> {
    let selectors = listener
        .filter_chains
        .iter()
        .filter_map(|name| chains.get(name.as_str()))
        .flat_map(|chain| &chain.filters)
        .filter(|entry| entry.filter_type == "udp_load_balancer")
        .count();
    listener.validate_udp_selector_count(selectors)?;
    if let Some(cluster) = &listener.cluster
        && !listener_defines_cluster(listener, chains, cluster, "udp_load_balancer")?
    {
        return Err(ProxyError::Config(format!(
            "UDP listener '{}': cluster routing requires one udp_load_balancer naming its cluster '{cluster}'",
            listener.name
        )));
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::str_to_string,
    clippy::indexing_slicing,
    reason = "tests use unwrap/expect/indexing for brevity"
)]
mod tests {
    use crate::config::{Config, FilterChainConfig, Listener};

    /// Base YAML with an inline `load_balancer` cluster spliced in.
    fn config_with_inline_cluster(cluster_yaml: &str) -> String {
        format!(
            "listeners:\n  - name: main\n    address: \"127.0.0.1:18080\"\n    protocol: http\n    filter_chains: [chain]\nfilter_chains:\n  - name: chain\n    filters:\n      - filter: load_balancer\n        clusters:\n{cluster_yaml}"
        )
    }

    #[test]
    fn tcp_listener_unknown_chain_skipped_without_panic() {
        let listener: Listener = serde_yaml::from_str(
            "name: t\naddress: \"127.0.0.1:19999\"\nprotocol: tcp\ncluster: pool\nfilter_chains: [missing]\n",
        )
        .expect("listener yaml");
        let chains: Vec<FilterChainConfig> = Vec::new();
        let err = super::validate_listener_cluster_selectors(&[listener], &chains).unwrap_err();
        assert!(
            err.to_string().contains("pool"),
            "the undefined cluster must be reported even with an unknown chain: {err}"
        );
    }

    #[test]
    fn inline_cluster_weight_over_ceiling_rejected() {
        let yaml = config_with_inline_cluster(
            "          - name: web\n            endpoints:\n              - address: \"192.0.2.1:80\"\n                weight: 2000000000\n",
        );
        let err = Config::from_yaml(&yaml).unwrap_err();
        assert!(
            err.to_string().contains("weight") && err.to_string().contains("chain"),
            "inline endpoint weight must hit the same ceiling as top-level clusters: {err}"
        );
    }

    #[test]
    fn inline_cluster_insecure_tls_rejected_without_flag() {
        let yaml = config_with_inline_cluster(
            "          - name: web\n            tls:\n              verify: false\n            endpoints:\n              - address: \"192.0.2.1:443\"\n",
        );
        let err = Config::from_yaml(&yaml).unwrap_err();
        assert!(
            err.to_string().contains("verify"),
            "inline tls.verify: false must be gated like top-level clusters: {err}"
        );
    }

    #[test]
    fn inline_cluster_empty_endpoints_rejected() {
        let yaml = config_with_inline_cluster("          - name: web\n            endpoints: []\n");
        let err = Config::from_yaml(&yaml).unwrap_err();
        assert!(
            err.to_string().contains("endpoint"),
            "inline cluster without endpoints must be rejected: {err}"
        );
    }

    #[test]
    fn inline_cluster_duplicate_names_rejected() {
        let yaml = config_with_inline_cluster(
            "          - name: web\n            endpoints:\n              - address: \"192.0.2.1:80\"\n          - name: web\n            endpoints:\n              - address: \"192.0.2.2:80\"\n",
        );
        let err = Config::from_yaml(&yaml).unwrap_err();
        assert!(
            err.to_string().contains("duplicate inline cluster name"),
            "duplicate inline cluster names must be rejected: {err}"
        );
    }

    #[test]
    fn inline_cluster_malformed_list_rejected() {
        let yaml = config_with_inline_cluster("          - just-a-string\n");
        let err = Config::from_yaml(&yaml).unwrap_err();
        assert!(
            err.to_string().contains("invalid inline clusters"),
            "malformed inline clusters must fail validation with context: {err}"
        );
    }

    #[test]
    fn valid_inline_cluster_accepted() {
        let yaml = config_with_inline_cluster(
            "          - name: web\n            endpoints:\n              - address: \"192.0.2.1:80\"\n                weight: 5\n",
        );
        Config::from_yaml(&yaml).expect("valid inline cluster should pass validation");
    }

    #[test]
    fn tcp_listener_unknown_cluster_rejected() {
        let yaml = "listeners:\n  - name: db\n    address: \"127.0.0.1:15432\"\n    protocol: tcp\n    cluster: db_pool_typo\n    filter_chains: [tcp_lb]\nfilter_chains:\n  - name: tcp_lb\n    filters:\n      - filter: tcp_load_balancer\n        clusters:\n          - name: db_pool\n            endpoints: [\"10.0.0.1:5432\"]\ninsecure_options:\n  allow_private_endpoints: true\n";
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(
            err.to_string().contains("db_pool_typo") && err.to_string().contains("tcp_load_balancer"),
            "a TCP listener cluster typo must be rejected at startup: {err}"
        );
    }

    #[test]
    fn tcp_listener_known_cluster_accepted() {
        let yaml = "listeners:\n  - name: db\n    address: \"127.0.0.1:15432\"\n    protocol: tcp\n    cluster: db_pool\n    filter_chains: [tcp_lb]\nfilter_chains:\n  - name: tcp_lb\n    filters:\n      - filter: tcp_load_balancer\n        clusters:\n          - name: db_pool\n            endpoints: [\"10.0.0.1:5432\"]\ninsecure_options:\n  allow_private_endpoints: true\n";
        Config::from_yaml(yaml).expect("a TCP listener naming a defined tcp_load_balancer cluster must pass");
    }

    #[test]
    fn inline_cluster_in_iterative_router_step_validated() {
        let yaml = "listeners:\n  - name: main\n    address: \"127.0.0.1:18080\"\n    protocol: http\n    filter_chains: [main]\nfilter_chains:\n  - name: main\n    filters:\n      - filter: iterative_request_router\n        steps:\n          - name: call\n            filters:\n              - filter: load_balancer\n                clusters:\n                  - name: web\n                    endpoints:\n                      - address: \"192.0.2.1:80\"\n                        weight: 2000000000\n";
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(
            err.to_string().contains("weight"),
            "clusters inside iterative_request_router steps must be validated: {err}"
        );
    }

    #[test]
    fn inline_cluster_in_branch_chain_validated() {
        let yaml = "listeners:\n  - name: main\n    address: \"127.0.0.1:18080\"\n    protocol: http\n    filter_chains: [chain]\nfilter_chains:\n  - name: chain\n    filters:\n      - filter: header_static\n        headers:\n          x-a: b\n        branch_chains:\n          - name: br\n            chains:\n              - name: inline-sub\n                filters:\n                  - filter: load_balancer\n                    clusters:\n                      - name: web\n                        endpoints:\n                          - address: \"192.0.2.1:80\"\n                            weight: 2000000000\n            rejoin: next\n";
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(
            err.to_string().contains("weight"),
            "branch-chain inline clusters must be validated too: {err}"
        );
    }

    #[test]
    fn extract_step_filters_with_non_mapping_config() {
        use serde_yaml::Value;

        use crate::config::FilterEntry;

        let entry = FilterEntry {
            filter_type: super::STEP_BEARING_FILTER.to_string(),
            config: Value::String("not-a-mapping".to_string()),
            name: None,
            conditions: Vec::new(),
            response_conditions: Vec::new(),
            failure_mode: crate::config::filters::FailureMode::default(),
            branch_chains: None,
        };

        let result = super::extract_step_filters("test_chain", &entry);
        assert!(
            result.is_ok(),
            "non-mapping config should return empty vec without error"
        );
        assert!(
            result.unwrap().is_empty(),
            "should return empty vec for non-mapping config"
        );
    }

    #[test]
    fn extract_step_filters_with_non_sequence_steps() {
        use serde_yaml::{Mapping, Value};

        use crate::config::FilterEntry;

        let mut mapping = Mapping::new();
        mapping.insert(
            Value::String("steps".to_string()),
            Value::String("not-a-sequence".to_string()),
        );

        let entry = FilterEntry {
            filter_type: super::STEP_BEARING_FILTER.to_string(),
            config: Value::Mapping(mapping),
            name: None,
            conditions: Vec::new(),
            response_conditions: Vec::new(),
            failure_mode: crate::config::filters::FailureMode::default(),
            branch_chains: None,
        };

        let result = super::extract_step_filters("test_chain", &entry);
        assert!(result.is_ok(), "should handle non-sequence steps");
        assert!(result.unwrap().is_empty(), "should return empty vec");
    }

    #[test]
    fn extract_step_filters_with_non_mapping_step() {
        use serde_yaml::{Mapping, Value};

        use crate::config::FilterEntry;

        let mut mapping = Mapping::new();
        let steps = vec![Value::String("not-a-mapping".to_string())];
        mapping.insert(Value::String("steps".to_string()), Value::Sequence(steps));

        let entry = FilterEntry {
            filter_type: super::STEP_BEARING_FILTER.to_string(),
            config: Value::Mapping(mapping),
            name: None,
            conditions: Vec::new(),
            response_conditions: Vec::new(),
            failure_mode: crate::config::filters::FailureMode::default(),
            branch_chains: None,
        };

        let result = super::extract_step_filters("test_chain", &entry);
        assert!(result.is_ok(), "should skip non-mapping steps");
        assert!(result.unwrap().is_empty(), "should return empty vec");
    }

    #[test]
    fn extract_step_filters_with_missing_filters_key() {
        use serde_yaml::{Mapping, Value};

        use crate::config::FilterEntry;

        let mut step_map = Mapping::new();
        step_map.insert(Value::String("name".to_string()), Value::String("step1".to_string()));

        let mut mapping = Mapping::new();
        let steps = vec![Value::Mapping(step_map)];
        mapping.insert(Value::String("steps".to_string()), Value::Sequence(steps));

        let entry = FilterEntry {
            filter_type: super::STEP_BEARING_FILTER.to_string(),
            config: Value::Mapping(mapping),
            name: None,
            conditions: Vec::new(),
            response_conditions: Vec::new(),
            failure_mode: crate::config::filters::FailureMode::default(),
            branch_chains: None,
        };

        let result = super::extract_step_filters("test_chain", &entry);
        assert!(result.is_ok(), "should skip steps without filters key");
        assert!(result.unwrap().is_empty(), "should return empty vec");
    }

    #[test]
    fn extract_clusters_with_non_mapping_config() {
        use serde_yaml::Value;

        use crate::config::FilterEntry;

        let entry = FilterEntry {
            filter_type: "load_balancer".to_string(),
            config: Value::String("not-a-mapping".to_string()),
            name: None,
            conditions: Vec::new(),
            response_conditions: Vec::new(),
            failure_mode: crate::config::filters::FailureMode::default(),
            branch_chains: None,
        };

        let result = super::extract_clusters("test_chain", &entry);
        assert!(result.is_ok(), "non-mapping config should return empty vec");
        assert!(result.unwrap().is_empty(), "should return empty vec");
    }

    #[test]
    fn extract_clusters_with_missing_clusters_key() {
        use serde_yaml::{Mapping, Value};

        use crate::config::FilterEntry;

        let mut mapping = Mapping::new();
        mapping.insert(Value::String("other".to_string()), Value::String("value".to_string()));

        let entry = FilterEntry {
            filter_type: "load_balancer".to_string(),
            config: Value::Mapping(mapping),
            name: None,
            conditions: Vec::new(),
            response_conditions: Vec::new(),
            failure_mode: crate::config::filters::FailureMode::default(),
            branch_chains: None,
        };

        let result = super::extract_clusters("test_chain", &entry);
        assert!(result.is_ok(), "missing clusters key should return empty vec");
        assert!(result.unwrap().is_empty(), "should return empty vec");
    }

    #[test]
    fn tcp_listener_without_cluster_field() {
        let yaml = "listeners:\n  - name: tcp_no_cluster\n    address: \"127.0.0.1:19000\"\n    protocol: tcp\n    filter_chains: [tcp_lb]\nfilter_chains:\n  - name: tcp_lb\n    filters:\n      - filter: tcp_load_balancer\n        clusters:\n          - name: backend\n            endpoints: [\"10.0.0.1:5000\"]\ninsecure_options:\n  allow_private_endpoints: true\n";
        let config = Config::from_yaml(yaml).expect("should parse TCP listener without cluster field");
        assert_eq!(config.listeners.len(), 1);
        assert!(config.listeners[0].cluster.is_none());
    }

    #[test]
    fn http_listener_with_cluster_field_rejected() {
        let yaml = "listeners:\n  - name: http_listener\n    address: \"127.0.0.1:18080\"\n    protocol: http\n    cluster: tcp_only\n    filter_chains: [chain]\nfilter_chains:\n  - name: chain\n    filters:\n      - filter: load_balancer\n        clusters:\n          - name: web\n            endpoints: [\"192.0.2.1:80\"]\n";
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(
            err.to_string()
                .contains("listener 'http_listener': 'cluster' only applies to protocol: tcp"),
            "HTTP listener with a cluster field should be rejected: {err}"
        );
    }

    #[test]
    fn tcp_listener_referencing_missing_chain() {
        let yaml = "listeners:\n  - name: tcp_listener\n    address: \"127.0.0.1:19000\"\n    protocol: tcp\n    cluster: backend\n    filter_chains: [missing_chain]\nfilter_chains:\n  - name: different_chain\n    filters:\n      - filter: tcp_load_balancer\n        clusters:\n          - name: backend\n            endpoints: [\"10.0.0.1:5000\"]\ninsecure_options:\n  allow_private_endpoints: true\n";
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(
            err.to_string().contains("missing_chain"),
            "should report the missing chain name: {err}"
        );
    }

    #[test]
    fn validate_inline_clusters_with_empty_chains() {
        use super::{InsecureOptions, validate_inline_clusters};

        let chains = vec![];
        let insecure_options = InsecureOptions::default();
        let result = validate_inline_clusters(&chains, &[], &insecure_options);
        assert!(result.is_ok(), "empty chains should validate successfully");
    }

    #[test]
    fn tcp_load_balancer_filter_validated() {
        let yaml = "listeners:\n  - name: tcp_listener\n    address: \"127.0.0.1:19000\"\n    protocol: tcp\n    cluster: backend\n    filter_chains: [tcp_chain]\nfilter_chains:\n  - name: tcp_chain\n    filters:\n      - filter: tcp_load_balancer\n        clusters:\n          - name: backend\n            endpoints:\n              - address: \"192.0.2.1:80\"\n                weight: 2000000000\ninsecure_options:\n  allow_private_endpoints: true\n";
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(
            err.to_string().contains("weight"),
            "tcp_load_balancer inline clusters must be validated: {err}"
        );
    }

    #[test]
    fn branch_chain_with_named_reference() {
        let yaml = "listeners:\n  - name: main\n    address: \"127.0.0.1:18080\"\n    protocol: http\n    filter_chains: [chain]\nfilter_chains:\n  - name: chain\n    filters:\n      - filter: header_static\n        headers:\n          x-test: value\n        branch_chains:\n          - name: br\n            chains: [other_chain]\n            rejoin: next\n  - name: other_chain\n    filters:\n      - filter: load_balancer\n        clusters:\n          - name: web\n            endpoints: [\"192.0.2.1:80\"]\n";
        Config::from_yaml(yaml).expect("branch chain with named reference should be valid");
    }

    #[test]
    fn validate_chain_entries_empty_entries() {
        use super::{
            InsecureOptions, validate_chain_entries_inline_clusters,
            validate_chain_entries_inline_clusters_with_declarations,
        };

        let entries = vec![];
        let insecure_options = InsecureOptions::default();
        let plain = validate_chain_entries_inline_clusters("test_chain", &entries, &insecure_options);
        assert!(plain.is_ok(), "empty entries should validate successfully");
        let declared =
            validate_chain_entries_inline_clusters_with_declarations("test_chain", &entries, &[], &insecure_options);
        assert!(declared.is_ok(), "empty entries should validate successfully");
    }

    #[cfg(feature = "fallback-cluster")]
    #[test]
    fn chain_entries_fallback_checked_only_with_declarations() {
        use super::{
            InsecureOptions, validate_chain_entries_inline_clusters,
            validate_chain_entries_inline_clusters_with_declarations,
        };

        // `primary` falls back to `backup`, but neither has a top-level
        // health-checked declaration.
        let entries: Vec<FilterEntry> = serde_yaml::from_str(
            "- filter: load_balancer\n  clusters:\n    - name: primary\n      endpoints: [\"192.0.2.1:80\"]\n      fallback_cluster: backup\n    - name: backup\n      endpoints: [\"192.0.2.2:80\"]\n",
        )
        .expect("entries yaml");
        let insecure_options = InsecureOptions::default();
        validate_chain_entries_inline_clusters("chain", &entries, &insecure_options)
            .expect("the three-argument form does not check fallback_cluster");
        let err = validate_chain_entries_inline_clusters_with_declarations("chain", &entries, &[], &insecure_options)
            .unwrap_err();
        assert!(
            err.to_string().contains("fallback") || err.to_string().contains("health_check"),
            "the declaration-aware form checks fallback_cluster: {err}"
        );
    }

    #[test]
    fn extract_step_filters_with_valid_filters() {
        use serde_yaml::{Mapping, Value};

        use crate::config::FilterEntry;

        let mut step_map = Mapping::new();
        let filters_yaml = r#"
- filter: load_balancer
  clusters:
    - name: web
      endpoints: ["192.0.2.1:80"]
"#;
        let filters_value: Value = serde_yaml::from_str(filters_yaml).unwrap();
        step_map.insert(Value::String("filters".to_string()), filters_value);

        let mut mapping = Mapping::new();
        let steps = vec![Value::Mapping(step_map)];
        mapping.insert(Value::String("steps".to_string()), Value::Sequence(steps));

        let entry = FilterEntry {
            filter_type: super::STEP_BEARING_FILTER.to_string(),
            config: Value::Mapping(mapping),
            name: None,
            conditions: Vec::new(),
            response_conditions: Vec::new(),
            failure_mode: crate::config::filters::FailureMode::default(),
            branch_chains: None,
        };

        let result = super::extract_step_filters("test_chain", &entry);
        assert!(result.is_ok(), "should parse valid step filters");
        let filters = result.unwrap();
        assert_eq!(filters.len(), 1, "should extract one filter");
        assert_eq!(filters[0].filter_type, "load_balancer");
    }

    #[test]
    fn extract_step_filters_with_malformed_filters() {
        use serde_yaml::{Mapping, Value};

        use crate::config::FilterEntry;

        let mut step_map = Mapping::new();
        step_map.insert(
            Value::String("filters".to_string()),
            Value::String("not-valid-filters".to_string()),
        );

        let mut mapping = Mapping::new();
        let steps = vec![Value::Mapping(step_map)];
        mapping.insert(Value::String("steps".to_string()), Value::Sequence(steps));

        let entry = FilterEntry {
            filter_type: super::STEP_BEARING_FILTER.to_string(),
            config: Value::Mapping(mapping),
            name: None,
            conditions: Vec::new(),
            response_conditions: Vec::new(),
            failure_mode: crate::config::filters::FailureMode::default(),
            branch_chains: None,
        };

        let result = super::extract_step_filters("test_chain", &entry);
        assert!(result.is_err(), "malformed filters should return error");
        assert!(
            result.unwrap_err().to_string().contains("invalid step filters"),
            "error should mention invalid step filters"
        );
    }

    // -------------------------------------------------------------------------
    // Inline Cluster References
    // -------------------------------------------------------------------------

    use super::{ClusterDeclarations, resolve_chain_entries_references, resolve_inline_cluster_references};
    use crate::config::{ChainRef, Cluster, FilterEntry};

    /// One chain with a `load_balancer` inline `clusters:` list.
    fn lb_chain(clusters_yaml: &str) -> FilterChainConfig {
        serde_yaml::from_str(&format!(
            "name: chain\nfilters:\n  - filter: load_balancer\n    clusters:\n{clusters_yaml}"
        ))
        .expect("chain yaml")
    }

    fn top_level(clusters_yaml: &str) -> Vec<Cluster> {
        serde_yaml::from_str(clusters_yaml).expect("cluster yaml")
    }

    fn resolved_clusters(chains: &[FilterChainConfig]) -> Vec<Cluster> {
        super::extract_clusters("chain", &chains[0].filters[0]).expect("clusters")
    }

    /// A declaration whose endpoint copy costs just over 1 MiB.
    fn one_mib_declaration() -> Vec<Cluster> {
        top_level(&format!(
            "  - name: web\n    endpoints:\n      - address: \"10.0.0.1:80\"\n        metadata:\n          blob: \"{}\"\n",
            "x".repeat(1_048_576) // 1 MiB
        ))
    }

    /// `count` references to the `web` cluster, as an inline `clusters:` list.
    fn references(count: usize) -> String {
        "      - name: web\n".repeat(count)
    }

    /// Entries whose references sit in a main filter, an inline branch chain,
    /// and an `iterative_request_router` step, `count` references apiece.
    fn spread_entries(count: usize) -> Vec<FilterEntry> {
        let clusters = references(count);
        let nested = clusters.replace("      - name", "                  - name");
        let step = clusters.replace("      - name", "              - name");
        serde_yaml::from_str(&format!(
            "- filter: load_balancer\n  clusters:\n{clusters}\
             - filter: header_static\n  headers:\n    x-test: value\n  branch_chains:\n    - name: br\n      chains:\n        - name: inner\n          filters:\n            - filter: load_balancer\n              clusters:\n{nested}\
             - filter: iterative_request_router\n  steps:\n    - filters:\n        - filter: load_balancer\n          clusters:\n{step}"
        ))
        .expect("entries yaml")
    }

    #[test]
    fn references_expanding_past_endpoint_byte_limit_rejected() {
        let declared = one_mib_declaration();
        let mut chains = vec![lb_chain(&references(17))]; // 17 MiB expanded
        let err = resolve_inline_cluster_references(&mut chains, &declared).unwrap_err();
        assert!(
            err.to_string().contains("copied by cluster references"),
            "error should name the expansion limit: {err}"
        );
    }

    #[test]
    fn references_within_endpoint_byte_limit_accepted() {
        let declared = one_mib_declaration();
        let mut chains = vec![lb_chain(&references(8))]; // 8 MiB expanded
        resolve_inline_cluster_references(&mut chains, &declared).expect("under the limit resolves");
    }

    #[test]
    fn endpoint_byte_limit_spans_branch_chains_and_steps() {
        let declared = one_mib_declaration();
        let mut fits = spread_entries(5); // 5 MiB each, 15 MiB in all
        let fits_declarations = ClusterDeclarations::new(&declared);
        resolve_chain_entries_references("chain", &mut fits, &fits_declarations).expect("15 MiB fits");

        let mut overflows = spread_entries(6); // 6 MiB each, 18 MiB in all
        let overflow_declarations = ClusterDeclarations::new(&declared);
        let err = resolve_chain_entries_references("chain", &mut overflows, &overflow_declarations).unwrap_err();
        assert!(
            err.to_string().contains("copied by cluster references"),
            "nested references must draw on the same allowance: {err}"
        );
    }

    #[test]
    fn endpoint_byte_limit_shared_across_resolve_calls() {
        let declared = one_mib_declaration();
        let declarations = ClusterDeclarations::new(&declared);
        let mut first = spread_entries(2); // 6 MiB
        let mut second = spread_entries(4); // 12 MiB
        resolve_chain_entries_references("first", &mut first, &declarations).expect("first fits");
        let err = resolve_chain_entries_references("second", &mut second, &declarations).unwrap_err();
        assert!(
            err.to_string().contains("copied by cluster references"),
            "a second binding must not get a fresh allowance: {err}"
        );
    }

    #[test]
    fn reference_fills_endpoints_from_declaration() {
        let mut chains = vec![lb_chain("      - name: web\n")];
        let declared = top_level(
            "  - name: web\n    endpoints: [\"10.0.0.1:80\", \"10.0.0.2:80\"]\n    health_check:\n      type: tcp\n",
        );
        resolve_inline_cluster_references(&mut chains, &declared).expect("reference resolves");
        let clusters = resolved_clusters(&chains);
        assert_eq!(clusters[0].endpoints.len(), 2, "endpoints filled from declaration");
        assert_eq!(clusters[0].endpoints[0].address(), "10.0.0.1:80");
    }

    #[test]
    fn reference_resolved_through_config_validation() {
        let config = Config::from_yaml(
            "listeners:\n  - name: main\n    address: \"127.0.0.1:18080\"\n    protocol: http\n    filter_chains: [chain]\nclusters:\n  - name: web\n    endpoints: [\"192.0.2.1:80\"]\n    health_check:\n      type: tcp\nfilter_chains:\n  - name: chain\n    filters:\n      - filter: load_balancer\n        clusters:\n          - name: web\n",
        )
        .expect("config with a cluster reference validates");
        let entry = &config.filter_chains[0].filters[0];
        let clusters = super::extract_clusters("chain", entry).expect("clusters");
        assert_eq!(clusters[0].endpoints.len(), 1, "validation fills the reference");
    }

    #[test]
    fn inline_endpoints_matching_namesake_kept() {
        let mut chains = vec![lb_chain("      - name: web\n        endpoints: [\"10.0.0.1:80\"]\n")];
        let declared =
            top_level("  - name: web\n    endpoints: [\"10.0.0.1:80\"]\n    health_check:\n      type: tcp\n");
        resolve_inline_cluster_references(&mut chains, &declared).expect("matching duplicate resolves");
        let clusters = resolved_clusters(&chains);
        assert_eq!(clusters[0].endpoints.len(), 1, "matching inline endpoints kept as-is");
    }

    #[test]
    fn divergent_inline_endpoints_warn_not_reject() {
        let mut chains = vec![lb_chain("      - name: web\n        endpoints: [\"10.0.0.9:80\"]\n")];
        let declared =
            top_level("  - name: web\n    endpoints: [\"10.0.0.1:80\"]\n    health_check:\n      type: tcp\n");
        let warnings = capture_warnings(|| {
            resolve_inline_cluster_references(&mut chains, &declared).expect("divergent duplicate warns but resolves");
        });
        assert!(
            warnings
                .iter()
                .any(|message| message.contains("diverge") && message.contains("'web'")),
            "divergent inline endpoints must emit a warning naming the cluster: {warnings:?}"
        );
        let clusters = resolved_clusters(&chains);
        assert_eq!(
            clusters[0].endpoints[0].address(),
            "10.0.0.9:80",
            "inline endpoints stay the routing truth on divergence"
        );
    }

    /// Run `run` and return the formatted message of every WARN event it emits.
    fn capture_warnings(run: impl FnOnce()) -> Vec<String> {
        let messages = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::registry().with(WarnCapture(Arc::clone(&messages)));
        tracing::subscriber::with_default(subscriber, || {
            // Another test in this binary may install a global subscriber
            // concurrently, leaving callsite interest cached without this one.
            tracing::callsite::rebuild_interest_cache();
            run();
        });
        std::mem::take(&mut *messages.lock().unwrap())
    }

    /// Layer recording the formatted message of WARN events.
    struct WarnCapture(Arc<Mutex<Vec<String>>>);

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for WarnCapture {
        fn on_event(&self, event: &tracing::Event<'_>, _ctx: tracing_subscriber::layer::Context<'_, S>) {
            if *event.metadata().level() == tracing::Level::WARN {
                event.record(&mut MessageVisitor(&mut self.0.lock().unwrap()));
            }
        }
    }

    /// Field visitor capturing the event's formatted `message` field.
    struct MessageVisitor<'messages>(&'messages mut Vec<String>);

    impl tracing::field::Visit for MessageVisitor<'_> {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            if field.name() == "message" {
                self.0.push(format!("{value:?}"));
            }
        }

        fn record_str(&mut self, _field: &tracing::field::Field, _value: &str) {}
    }

    #[test]
    fn no_endpoints_no_namesake_rejected() {
        let mut chains = vec![lb_chain("      - name: web\n")];
        let err = resolve_inline_cluster_references(&mut chains, &top_level("[]")).unwrap_err();
        assert!(
            err.to_string().contains("declares no endpoints"),
            "endpoint-less unreferenced cluster rejected: {err}"
        );
    }

    #[test]
    fn inline_health_check_rejected() {
        let mut chains = vec![lb_chain(
            "      - name: web\n        endpoints: [\"10.0.0.1:80\"]\n        health_check:\n          type: tcp\n",
        )];
        let err = resolve_inline_cluster_references(&mut chains, &top_level("[]")).unwrap_err();
        assert!(
            err.to_string().contains("health_check"),
            "inline health_check rejected: {err}"
        );
    }

    #[test]
    fn unreferenced_cluster_with_endpoints_untouched() {
        let mut chains = vec![lb_chain(
            "      - name: web\n        endpoints: [\"10.0.0.1:80\"]\n        load_balancer_strategy: round_robin\n",
        )];
        resolve_inline_cluster_references(&mut chains, &top_level("[]")).expect("no namesake, no error");
        let clusters = resolved_clusters(&chains);
        assert_eq!(clusters[0].endpoints.len(), 1);
        assert_eq!(
            serde_yaml::to_string(&clusters[0].load_balancer_strategy)
                .expect("strategy serializes")
                .trim(),
            "round_robin",
            "other inline fields survive the pass"
        );
    }

    #[test]
    fn branch_chain_reference_resolved() {
        let mut chain: FilterChainConfig = serde_yaml::from_str(
            "name: chain\nfilters:\n  - filter: header_static\n    headers:\n      x-test: value\n    branch_chains:\n      - name: br\n        chains:\n          - name: inner\n            filters:\n              - filter: load_balancer\n                clusters:\n                  - name: web\n",
        )
        .expect("chain yaml");
        let declared =
            top_level("  - name: web\n    endpoints: [\"10.0.0.1:80\"]\n    health_check:\n      type: tcp\n");
        resolve_inline_cluster_references(std::slice::from_mut(&mut chain), &declared)
            .expect("branch reference resolves");
        let filters = chain.filters[0].branch_chains.as_ref().unwrap()[0]
            .chains
            .iter()
            .find_map(|chain_ref| match chain_ref {
                ChainRef::Inline { filters, .. } => Some(filters),
                ChainRef::Named(_) => None,
            })
            .unwrap();
        let clusters = super::extract_clusters("inner", &filters[0]).expect("clusters");
        assert_eq!(clusters[0].endpoints.len(), 1, "branch chain reference filled");
    }

    #[test]
    fn step_reference_resolved() {
        let mut chain: FilterChainConfig = serde_yaml::from_str(
            "name: chain\nfilters:\n  - filter: iterative_request_router\n    steps:\n      - filters:\n          - filter: load_balancer\n            clusters:\n              - name: web\n",
        )
        .expect("chain yaml");
        let declared =
            top_level("  - name: web\n    endpoints: [\"10.0.0.1:80\"]\n    health_check:\n      type: tcp\n");
        resolve_inline_cluster_references(std::slice::from_mut(&mut chain), &declared)
            .expect("step reference resolves");
        let steps = super::extract_step_filters("chain", &chain.filters[0]).expect("step filters");
        let clusters = super::extract_clusters("chain", &steps[0]).expect("clusters");
        assert_eq!(clusters[0].endpoints.len(), 1, "step reference filled");
    }

    // -------------------------------------------------------------------------
    // Endpoint Normalization (`endpoints_match`)
    // -------------------------------------------------------------------------

    use std::sync::{Arc, Mutex};

    use tracing_subscriber::layer::SubscriberExt as _;

    use crate::config::Endpoint;

    /// Parse an endpoint list from YAML.
    fn endpoints(yaml: &str) -> Vec<Endpoint> {
        serde_yaml::from_str(yaml).expect("endpoint yaml")
    }

    #[test]
    fn endpoints_match_ignores_list_order() {
        let inline = endpoints("- \"10.0.0.2:80\"\n- \"10.0.0.1:80\"\n- \"10.0.0.3:80\"\n");
        let declared = endpoints("- \"10.0.0.3:80\"\n- \"10.0.0.1:80\"\n- \"10.0.0.2:80\"\n");
        assert!(
            super::endpoints_match(&inline, &declared),
            "reordered endpoint lists are the same multiset and must match"
        );
    }

    #[test]
    fn endpoints_match_string_equals_default_object() {
        let inline = endpoints("- \"10.0.0.1:80\"\n");
        let declared = endpoints("- address: \"10.0.0.1:80\"\n");
        assert!(
            super::endpoints_match(&inline, &declared),
            "a plain string endpoint equals the object form with default fields"
        );
    }

    #[test]
    fn endpoints_match_duplicate_count_must_agree() {
        let inline = endpoints("- \"10.0.0.1:80\"\n- \"10.0.0.1:80\"\n");
        let declared = endpoints("- \"10.0.0.1:80\"\n");
        assert!(
            !super::endpoints_match(&inline, &declared),
            "the same endpoint repeated a different number of times is a divergence"
        );
    }

    #[test]
    fn endpoints_match_weight_difference_detected() {
        let inline = endpoints("- \"10.0.0.1:80\"\n");
        let declared = endpoints("- address: \"10.0.0.1:80\"\n  weight: 2\n");
        assert!(
            !super::endpoints_match(&inline, &declared),
            "a weight difference is a divergence"
        );
    }

    #[test]
    fn endpoints_match_priority_difference_detected() {
        let inline = endpoints("- address: \"10.0.0.1:80\"\n");
        let declared = endpoints("- address: \"10.0.0.1:80\"\n  priority: 1\n");
        assert!(
            !super::endpoints_match(&inline, &declared),
            "a priority difference is a divergence"
        );
    }

    #[test]
    fn endpoints_match_zone_difference_detected() {
        let inline = endpoints("- address: \"10.0.0.1:80\"\n");
        let declared = endpoints("- address: \"10.0.0.1:80\"\n  zone: us-east-1a\n");
        assert!(
            !super::endpoints_match(&inline, &declared),
            "a zone difference is a divergence"
        );
    }

    #[test]
    fn endpoints_match_metadata_difference_detected() {
        let inline = endpoints("- address: \"10.0.0.1:80\"\n");
        let declared = endpoints("- address: \"10.0.0.1:80\"\n  metadata:\n    version: canary\n");
        assert!(
            !super::endpoints_match(&inline, &declared),
            "a metadata difference is a divergence"
        );
    }
}
