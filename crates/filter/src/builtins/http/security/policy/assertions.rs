// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Applies policy-engine HTTP assertions to live requests and responses.
//!
//! Asserted names are replaced rather than merged. Request mutations therefore
//! account for Praxis draining its queues in remove -> set -> add order.

use std::collections::{BTreeSet, HashMap, HashSet};

use ppe::praxis_policy_core::{
    assertions::{AssertionsConfig, Direction, StripPattern},
    config::PolicyConfig,
    hooks::Extensions,
};

use super::{
    filter::{AssertedSecretHeaders, PolicyFilter},
    request_headers,
    routed_credential::{self, CredentialContract},
};
use crate::filter::HttpFilterContext;

// -----------------------------------------------------------------------------
// Assertion levels
// -----------------------------------------------------------------------------

/// Every `assertions:` block in a policy.
///
/// `groups:` folds into `global.bundles` at parse; both are read so this does
/// not depend on that fold.
pub(super) fn assertion_levels(config: &PolicyConfig) -> impl Iterator<Item = &AssertionsConfig> {
    config
        .global
        .assertions
        .iter()
        .chain(config.global.defaults.values().filter_map(|s| s.assertions.as_ref()))
        .chain(config.global.bundles.values().filter_map(|s| s.assertions.as_ref()))
        .chain(config.groups.values().filter_map(|s| s.assertions.as_ref()))
        .chain(config.routes.iter().filter_map(|r| r.assertions.as_ref()))
}

// -----------------------------------------------------------------------------
// GovernedNames
// -----------------------------------------------------------------------------

/// Header names governed by one direction's assertion blocks.
///
/// This is a conservative union across policy levels because the engine returns
/// rendered headers without identifying the contract that produced them.
///
/// The headers of a `credential:` block are not among them: they are removed
/// at bind time, and only on a route that opted in.
pub(super) struct GovernedNames {
    /// Lowercased names an entry targets.
    names: HashSet<String>,

    /// `strip:` patterns compiled over lowercase names.
    strip: Vec<StripPattern>,
}

impl GovernedNames {
    /// Collect one direction's names from every level of a parsed policy.
    pub(super) fn from_config(config: &PolicyConfig, direction: Direction) -> Self {
        let mut names = HashSet::new();
        let mut strip = Vec::new();

        for block in assertion_levels(config).filter_map(|level| direction.block_of(level)) {
            for entry in &block.headers {
                names.insert(entry.name.to_ascii_lowercase());
            }
            for pattern in &block.strip {
                strip.push(pattern.clone());
            }
        }

        Self { names, strip }
    }

    /// Whether any level governs this (already lowercased) name.
    pub(super) fn governs(&self, lowercase: &str) -> bool {
        self.names.contains(lowercase) || self.strip.iter().any(|pattern| pattern.matches_lowercase(lowercase))
    }

    /// Whether no level declares anything for this direction.
    pub(super) fn is_empty(&self) -> bool {
        self.names.is_empty() && self.strip.is_empty()
    }

    /// Return governed names in play in a stable order.
    fn candidates<'a>(&'a self, in_play: impl Iterator<Item = &'a str>) -> BTreeSet<String> {
        let mut out: BTreeSet<String> = self.names.iter().cloned().collect();
        if self.strip.is_empty() {
            return out;
        }
        for name in in_play {
            if self.strip.iter().any(|pattern| pattern.matches_lowercase(name)) {
                out.insert(name.to_owned());
            }
        }
        out
    }
}

// -----------------------------------------------------------------------------
// Request-side: queue the upstream mutations
// -----------------------------------------------------------------------------

/// Queue a rendered header, warning when Praxis cannot represent it.
fn queue_set(ctx: &mut HttpFilterContext<'_>, lowercase: &str, value: &str) -> bool {
    let (Ok(header), Ok(header_value)) = (
        http::header::HeaderName::try_from(lowercase),
        http::header::HeaderValue::try_from(value),
    ) else {
        tracing::warn!(
            target: "policy.filter",
            header = %lowercase,
            "asserted header is not representable on the wire; skipping",
        );
        return false;
    };
    request_headers::set(ctx, header, header_value);
    true
}

/// Queue a removal, or skip a name praxis cannot represent.
fn queue_remove(ctx: &mut HttpFilterContext<'_>, lowercase: &str) -> bool {
    let Ok(header) = http::header::HeaderName::try_from(lowercase) else {
        return false;
    };
    request_headers::remove(ctx, header);
    true
}

/// Apply rendered request assertions and return the queued set and remove counts.
///
/// Governed names are set unconditionally to replace duplicate inbound values.
/// Pending mutations are purged because later queue stages could otherwise
/// override the contract.
///
/// `binding` is the contract of a request whose provider credential is still
/// to be bound. Removals of the caller's credentials then wait for the bind:
/// this can run in the body pre-read, before the header phase of an earlier
/// filter that authenticates the caller.
pub(super) fn apply_request_assertions(
    ctx: &mut HttpFilterContext<'_>,
    extensions: Option<&Extensions>,
    governed: &GovernedNames,
    binding: Option<&CredentialContract>,
) -> (usize, usize) {
    let Some(asserted) = extensions.and_then(|ext| ext.http.as_ref()) else {
        return (0, 0);
    };
    ctx.extensions
        .insert(AssertedSecretHeaders(asserted.secret_headers.clone()));
    let inbound = PolicyFilter::snapshot_headers(ctx);
    // Folding names makes policy-authored and wire casing equivalent.
    let rendered: HashMap<String, String> = asserted
        .request_headers
        .iter()
        .map(|(name, value)| (name.to_ascii_lowercase(), value.clone()))
        .collect();

    let (mut set, mut removed) = govern_request(ctx, governed, &rendered);
    let (diffed_set, diffed_removed) = diff_request(ctx, governed, &inbound, &rendered, binding);
    set += diffed_set;
    removed += diffed_removed;
    (set, removed)
}

/// Remove every governed request header present, for an admission no policy
/// hook rendered. Returns the queued remove count.
///
/// Identity-only admission renders no assertion, so a client value under an
/// asserted or stripped name must not reach the upstream in its place.
pub(super) fn remove_governed_request_headers(ctx: &mut HttpFilterContext<'_>, governed: &GovernedNames) -> usize {
    govern_request(ctx, governed, &HashMap::new()).1
}

/// Collect request header names that assertion patterns may match.
///
/// Inbound names come from the request itself, because the snapshot omits
/// values that are not text.
fn names_in_play(ctx: &HttpFilterContext<'_>, rendered: &HashMap<String, String>) -> Vec<String> {
    ctx.request
        .headers
        .keys()
        .map(|name| name.as_str().to_owned())
        .chain(rendered.keys().cloned())
        .chain(request_headers::pending_names(ctx).map(|name| name.as_str().to_owned()))
        .chain(
            ctx.request_headers_to_set
                .iter()
                .map(|(name, _)| name.as_str().to_owned()),
        )
        .chain(
            ctx.extra_request_headers
                .iter()
                .map(|(name, _)| name.to_ascii_lowercase()),
        )
        .collect()
}

/// Apply assertions to governed request header names.
///
/// A value that cannot be sent is treated as not rendered, so the inbound
/// header never takes its place.
fn govern_request(
    ctx: &mut HttpFilterContext<'_>,
    governed: &GovernedNames,
    rendered: &HashMap<String, String>,
) -> (usize, usize) {
    if governed.is_empty() {
        return (0, 0);
    }
    let in_play = names_in_play(ctx, rendered);

    let mut set = 0;
    let mut removed = 0;
    for lowercase in governed.candidates(in_play.iter().map(String::as_str)) {
        let had_pending = request_headers::purge_pending(ctx, &lowercase);
        let present = had_pending || ctx.request.headers.contains_key(lowercase.as_str());
        if rendered
            .get(&lowercase)
            .is_some_and(|value| queue_set(ctx, &lowercase, value))
        {
            set += 1;
        } else if present && queue_remove(ctx, &lowercase) {
            removed += 1;
        }
    }
    (set, removed)
}

/// Apply plugin-written changes to ungoverned request header names.
fn diff_request(
    ctx: &mut HttpFilterContext<'_>,
    governed: &GovernedNames,
    inbound: &HashMap<String, String>,
    rendered: &HashMap<String, String>,
    binding: Option<&CredentialContract>,
) -> (usize, usize) {
    let mut set = 0;
    let mut removed = 0;

    for (lowercase, value) in rendered {
        if governed.governs(lowercase) || inbound.get(lowercase).is_some_and(|had| had == value) {
            continue;
        }
        if queue_set(ctx, lowercase, value) {
            set += 1;
        }
    }

    for lowercase in inbound.keys() {
        if governed.governs(lowercase) || rendered.contains_key(lowercase) {
            continue;
        }
        if binding.is_some_and(|contract| contract.strips(lowercase)) {
            routed_credential::defer_removal(ctx, lowercase);
            continue;
        }
        if queue_remove(ctx, lowercase) {
            removed += 1;
        }
    }

    (set, removed)
}

// -----------------------------------------------------------------------------
// Response-side: write the downstream headers
// -----------------------------------------------------------------------------

/// Snapshot response headers into the engine's case-normalized map.
///
/// Duplicate field-lines of the same header are comma-joined (RFC 7230 §3.2.2)
/// instead of collapsed to the last value, so a policy assertion sees the full
/// header value a spec-compliant recipient would.
pub(super) fn snapshot_response_headers(headers: &http::HeaderMap) -> HashMap<String, String> {
    let mut map: HashMap<String, String> = HashMap::new();
    for (name, value) in headers {
        let Ok(text) = value.to_str() else { continue };
        map.entry(name.as_str().to_ascii_lowercase())
            .and_modify(|acc| {
                acc.push_str(", ");
                acc.push_str(text);
            })
            .or_insert_with(|| text.to_owned());
    }
    map
}

/// Apply rendered response assertions and return the numbers set and removed.
///
/// Response headers are edited directly, so no pending mutation queues need to
/// be reconciled.
pub(super) fn apply_response_assertions(
    headers: &mut http::HeaderMap,
    extensions: Option<&Extensions>,
    governed: &GovernedNames,
) -> (usize, usize) {
    let Some(asserted) = extensions.and_then(|ext| ext.http.as_ref()) else {
        return (0, 0);
    };
    let upstream = snapshot_response_headers(headers);
    let rendered: HashMap<String, String> = asserted
        .response_headers
        .iter()
        .map(|(name, value)| (name.to_ascii_lowercase(), value.clone()))
        .collect();

    let (mut set, mut removed) = govern_response(headers, governed, &upstream, &rendered);
    let (diffed_set, diffed_removed) = diff_response(headers, governed, &upstream, &rendered);
    set += diffed_set;
    removed += diffed_removed;
    (set, removed)
}

/// Set a response header when its name and value are representable.
fn set_response_header(headers: &mut http::HeaderMap, lowercase: &str, value: &str) -> bool {
    let (Ok(name), Ok(value)) = (
        http::header::HeaderName::try_from(lowercase),
        http::header::HeaderValue::try_from(value),
    ) else {
        tracing::warn!(
            target: "policy.filter",
            header = %lowercase,
            "asserted response header is not representable on the wire; skipping",
        );
        return false;
    };
    let _previous = headers.insert(name, value);
    true
}

/// Remove a representable response header.
fn remove_response_header(headers: &mut http::HeaderMap, lowercase: &str) -> bool {
    let Ok(name) = http::header::HeaderName::try_from(lowercase) else {
        return false;
    };
    let _previous = headers.remove(&name);
    true
}

/// Apply assertions to governed response header names.
fn govern_response(
    headers: &mut http::HeaderMap,
    governed: &GovernedNames,
    upstream: &HashMap<String, String>,
    rendered: &HashMap<String, String>,
) -> (usize, usize) {
    if governed.is_empty() {
        return (0, 0);
    }
    let in_play: Vec<String> = upstream.keys().cloned().chain(rendered.keys().cloned()).collect();
    let mut set = 0;
    let mut removed = 0;
    for lowercase in governed.candidates(in_play.iter().map(String::as_str)) {
        if let Some(value) = rendered.get(&lowercase) {
            if set_response_header(headers, &lowercase, value) {
                set += 1;
            }
        } else if upstream.contains_key(&lowercase) && remove_response_header(headers, &lowercase) {
            removed += 1;
        }
    }
    (set, removed)
}

/// Apply plugin-written changes to ungoverned response header names.
fn diff_response(
    headers: &mut http::HeaderMap,
    governed: &GovernedNames,
    upstream: &HashMap<String, String>,
    rendered: &HashMap<String, String>,
) -> (usize, usize) {
    let mut set = 0;
    let mut removed = 0;
    for (lowercase, value) in rendered {
        if governed.governs(lowercase) || upstream.get(lowercase).is_some_and(|had| had == value) {
            continue;
        }
        if set_response_header(headers, lowercase, value) {
            set += 1;
        }
    }
    for lowercase in upstream.keys() {
        if governed.governs(lowercase) || rendered.contains_key(lowercase) {
            continue;
        }
        if remove_response_header(headers, lowercase) {
            removed += 1;
        }
    }
    (set, removed)
}

// -----------------------------------------------------------------------------
// Load-time: a response contract praxis cannot apply
// -----------------------------------------------------------------------------

/// Return response assertion levels unreachable from the response-header hook.
///
/// Entity routes resolve during the body phase, after response headers are
/// committed. Group bundles are omitted because an HTTP route can still make
/// them reachable; the engine reports partial coverage at runtime.
pub(super) fn unreachable_response_levels(config: &PolicyConfig) -> Vec<String> {
    let mut out = Vec::new();

    for (entity, section) in &config.global.defaults {
        if entity == ppe::praxis_policy_core::cmf::constants::ENTITY_HTTP {
            continue;
        }
        if section
            .assertions
            .as_ref()
            .and_then(|block| Direction::Response.block_of(block))
            .is_some()
        {
            out.push(format!("global.defaults.{entity}"));
        }
    }

    for (index, route) in config.routes.iter().enumerate() {
        if route.http.is_some() {
            continue;
        }
        if route
            .assertions
            .as_ref()
            .and_then(|block| Direction::Response.block_of(block))
            .is_some()
        {
            out.push(format!("routes[{index}] ({})", route_selector_label(route)));
        }
    }

    out.sort();
    out
}

/// Which selector a route was written with, for a diagnostic.
fn route_selector_label(route: &ppe::praxis_policy_core::config::RouteEntry) -> String {
    for (key, selector) in [
        ("tool", route.tool.as_ref()),
        ("resource", route.resource.as_ref()),
        ("prompt", route.prompt.as_ref()),
        ("llm", route.llm.as_ref()),
    ] {
        if let Some(selector) = selector {
            return format!("{key}: {}", selector.as_names().join(", "));
        }
    }
    "no selector".to_owned()
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::*;

    #[test]
    fn snapshot_response_headers_comma_joins_duplicate_field_lines() {
        let mut headers = http::HeaderMap::new();
        headers.append(http::header::HeaderName::from_static("x-flag"), "a".parse().unwrap());
        headers.append(http::header::HeaderName::from_static("x-flag"), "b".parse().unwrap());

        let snapshot = snapshot_response_headers(&headers);
        assert_eq!(
            snapshot.get("x-flag").map(String::as_str),
            Some("a, b"),
            "duplicate response field-lines must be comma-joined, not collapsed to the last value"
        );
    }
}
