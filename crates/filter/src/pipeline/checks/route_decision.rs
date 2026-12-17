// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Build-time validation for credential binders.
//!
//! A credential binder sets the credential of the cluster a router chose. For
//! every pipeline with one, these checks prove that:
//!
//! - exactly one router publishes the decision, at the top level, and every path to the binder passes it;
//! - no other filter chooses the cluster before that router, where it would keep the router from deciding, or after the
//!   binder, where it would send the credential elsewhere;
//! - no filter after the binder hands the request to an `iterative_request_router`, whose steps choose their own
//!   clusters;
//! - no path runs the binder again, when its credential is already spent;
//! - no other filter injects an upstream credential;
//! - no filter after the binder writes a header the binder sets or removes.
//!
//! They prove order, not that the binder always runs. Conditions and
//! `failure_mode: open` on it fall under the general security filter checks.
//!
//! A pipeline without a binder passes unchecked. An IRR step is checked on its
//! own, since it inherits no decision. None of these checks honor
//! `SkipPipelineChecks`.

use super::control_flow::{control_flow_edges, reachable_from};
use crate::{
    any_filter::AnyFilter,
    filter::HttpFilter,
    pipeline::{
        branch::{RejoinTarget, ResolvedBranch},
        filter::PipelineFilter,
    },
};

// -----------------------------------------------------------------------------
// Checks
// -----------------------------------------------------------------------------

/// Check the placement of every filter a credential binder depends on.
pub(in crate::pipeline) fn check_credential_binding(filters: &[PipelineFilter], errors: &mut Vec<String>) {
    let binders = find(filters, HttpFilter::binds_route_credential);
    let Some(binder) = binders.first() else {
        return;
    };
    check_other_injectors(filters, binder.name, errors);
    let Some(publisher) = sole_publisher(filters, binder.name, errors) else {
        return;
    };
    check_selectors_before(filters, publisher, errors);
    for binder in &binders {
        if check_binder_follows(filters, publisher, binder, errors) {
            check_after_binder(filters, publisher, binder, errors);
        }
    }
}

/// Refuse every other filter that sets an upstream credential, wherever it is.
fn check_other_injectors(filters: &[PipelineFilter], binder: &str, errors: &mut Vec<String>) {
    for injector in find(filters, HttpFilter::injects_upstream_credential) {
        errors.push(format!(
            "filter '{}' injects an upstream credential in a pipeline where '{binder}' \
             binds one; keep one of them",
            injector.name
        ));
    }
}

/// The index of the pipeline's one decision publisher, or the reason there is
/// none.
fn sole_publisher(filters: &[PipelineFilter], binder: &str, errors: &mut Vec<String>) -> Option<usize> {
    let publishers = find(filters, |filter| filter.route_decision_publisher().is_some());
    match publishers.as_slice() {
        [] => {
            errors.push(format!(
                "filter '{binder}' binds a routed credential, but no filter in this pipeline \
                 publishes a route decision; add a router that does, or remove the credential block"
            ));
            None
        },
        [publisher] if publisher.in_branch => {
            errors.push(format!(
                "filter '{}' publishes the route decision that '{binder}' binds a credential for, \
                 but sits in a branch; move it to the top level",
                publisher.name
            ));
            None
        },
        [publisher] => Some(publisher.host),
        several => {
            let names: Vec<&str> = several.iter().map(|publisher| publisher.name).collect();
            errors.push(format!(
                "filters '{}' each publish a route decision, but a request has only one; keep one of them",
                names.join("', '")
            ));
            None
        },
    }
}

/// Refuse a cluster selector that some path runs before the publisher.
fn check_selectors_before(filters: &[PipelineFilter], publisher: usize, errors: &mut Vec<String>) {
    let before = reachable_from(filters, 0, Some(publisher));
    let name = filters.get(publisher).map_or("", |pf| pf.filter.name());
    for selector in find(filters, HttpFilter::selects_cluster) {
        if selector.host != publisher && reached(&before, selector.host) {
            errors.push(format!(
                "filter '{}' selects a cluster before '{name}' publishes the route decision; \
                 remove it, so one filter chooses the upstream",
                selector.name
            ));
        }
    }
}

/// Refuse a binder that some path reaches without passing the publisher, and
/// report whether the binder always follows it.
fn check_binder_follows(
    filters: &[PipelineFilter],
    publisher: usize,
    binder: &Found<'_>,
    errors: &mut Vec<String>,
) -> bool {
    let undecided = reachable_from(filters, 0, Some(publisher));
    if binder.host == publisher || !reached(&undecided, binder.host) {
        return true;
    }
    let name = filters.get(publisher).map_or("", |pf| pf.filter.name());
    errors.push(format!(
        "filter '{}' binds a routed credential but can run before '{name}' publishes the \
         route decision; place '{name}' ahead of it, without conditions",
        binder.name
    ));
    false
}

/// Refuse anything after the binder that could send the bound request to
/// another cluster.
fn check_after_binder(filters: &[PipelineFilter], publisher: usize, binder: &Found<'_>, errors: &mut Vec<String>) {
    let reported = errors.len();
    let mut push = |name: &str, problem: &str| {
        errors.push(format!(
            "filter '{name}' {problem} after '{}' bound the upstream credential, which could reach \
             another cluster",
            binder.name
        ));
    };
    let later = after(filters, binder);
    for pf in &later {
        if filters.get(publisher).is_some_and(|node| std::ptr::eq(node, *pf)) {
            push(pf.filter.name(), "publishes again");
        } else if pf.filter.selects_cluster() {
            push(pf.filter.name(), "selects a cluster");
        } else if pf.filter.name() == "iterative_request_router" {
            push(pf.filter.name(), "starts its own exchange");
        }
    }
    if errors.len() == reported && later.iter().any(|pf| std::ptr::eq(*pf, binder.node)) {
        errors.push(format!(
            "filter '{}' can run again after it bound the upstream credential, which it does once; \
             remove the branch that re-enters at or before it",
            binder.name
        ));
    }
    check_header_writers(&later, binder, errors);
}

/// Refuse a filter after the binder that writes a header the binder owns,
/// where it would replace or join the bound credential.
fn check_header_writers(later: &[&PipelineFilter], binder: &Found<'_>, errors: &mut Vec<String>) {
    let AnyFilter::Http(bound) = &binder.node.filter else {
        return;
    };
    let owned = bound.route_credential_headers();
    for pf in later.iter().filter(|pf| !std::ptr::eq(**pf, binder.node)) {
        let AnyFilter::Http(filter) = &pf.filter else {
            continue;
        };
        if let Some(header) = owned.iter().find(|header| filter.may_write_request_header(header)) {
            errors.push(format!(
                "filter '{}' can write `{header}` after '{}' bound the upstream credential, which \
                 would replace or join it; move it ahead of '{}', or leave that header to it",
                pf.filter.name(),
                binder.name,
                binder.name
            ));
        }
    }
}

// -----------------------------------------------------------------------------
// Search Utilities
// -----------------------------------------------------------------------------

/// One filter, at any depth.
struct Found<'filter> {
    /// Filter type name.
    name: &'static str,

    /// Top-level position of the filter, or of the filter whose branch holds it.
    host: usize,

    /// Whether the filter sits in a branch.
    in_branch: bool,

    /// The filter itself.
    node: &'filter PipelineFilter,
}

/// Every HTTP filter at any depth that `matches`, in pipeline order.
fn find<Matches>(filters: &[PipelineFilter], matches: Matches) -> Vec<Found<'_>>
where
    Matches: Fn(&(dyn HttpFilter + 'static)) -> bool,
{
    walk(filters)
        .into_iter()
        .filter(|found| matches!(&found.node.filter, AnyFilter::Http(filter) if matches(filter.as_ref())))
        .collect()
}

/// Every filter at any depth, in pipeline order.
fn walk(filters: &[PipelineFilter]) -> Vec<Found<'_>> {
    /// Append `node` and everything in its branches.
    fn visit<'filter>(node: &'filter PipelineFilter, host: usize, in_branch: bool, out: &mut Vec<Found<'filter>>) {
        out.push(Found {
            name: node.filter.name(),
            host,
            in_branch,
            node,
        });
        for nested in node.branches.iter().flat_map(|branch| &branch.filters) {
            visit(nested, host, true, out);
        }
    }
    let mut out = Vec::new();
    for (host, node) in filters.iter().enumerate() {
        visit(node, host, false, &mut out);
    }
    out
}

/// Every filter that can run after `binder`.
///
/// Within the branches of the binder's own host, that is each filter declared
/// later, or all of them when a branch there can loop.
fn after<'filter>(filters: &'filter [PipelineFilter], binder: &Found<'filter>) -> Vec<&'filter PipelineFilter> {
    let mut later = vec![false; filters.len()];
    for (_, next) in control_flow_edges(filters)
        .into_iter()
        .filter(|(from, _)| *from == binder.host)
    {
        for (slot, reached) in later.iter_mut().zip(reachable_from(filters, next, None)) {
            *slot |= reached;
        }
    }
    let mut passed = filters.get(binder.host).is_some_and(|host| any_reentry(&host.branches));
    walk(filters)
        .into_iter()
        .filter(|found| {
            let follows = reached(&later, found.host) || (found.host == binder.host && found.in_branch && passed);
            passed |= std::ptr::eq(found.node, binder.node);
            follows
        })
        .map(|found| found.node)
        .collect()
}

/// Whether any branch, at any depth, jumps back to an earlier filter.
fn any_reentry(branches: &[ResolvedBranch]) -> bool {
    branches.iter().any(|branch| {
        matches!(branch.rejoin, RejoinTarget::ReEnter(_))
            || branch.filters.iter().any(|nested| any_reentry(&nested.branches))
    })
}

/// Whether the filter at `index` is marked in `reached`.
fn reached(marks: &[bool], index: usize) -> bool {
    marks.get(index).copied().unwrap_or(false)
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "tests")]
mod tests {
    use std::sync::Arc;

    use praxis_core::config::ResultMatch;

    use super::*;
    use crate::pipeline::{
        branch::ResolvedBranchCondition,
        test_filters::{
            credential_binder, credential_injector, lb_filter, noop_filter, publisher_filter, selector_filter,
        },
    };

    #[test]
    fn a_publisher_ahead_of_its_binder_passes() {
        assert_accepted(&[
            noop_filter("request_id"),
            publisher_filter("publisher"),
            credential_binder("binder"),
            lb_filter(&["openai"]),
        ]);
    }

    #[test]
    fn pipelines_without_a_binder_are_not_checked() {
        assert_accepted(&[
            selector_filter("router", &["openai"]),
            publisher_filter("first"),
            publisher_filter("second"),
            credential_injector("injector"),
            noop_filter("iterative_request_router"),
        ]);
    }

    #[test]
    fn a_binder_needs_a_publisher() {
        assert_refused(
            &[selector_filter("router", &["openai"]), credential_binder("binder")],
            "no filter in this pipeline publishes a route decision",
        );
    }

    #[test]
    fn two_publishers_are_refused() {
        assert_refused(
            &[
                publisher_filter("first"),
                publisher_filter("second"),
                credential_binder("binder"),
            ],
            "filters 'first', 'second' each publish a route decision",
        );
    }

    #[test]
    fn a_publisher_in_a_branch_is_refused() {
        let host = with_branch(
            noop_filter("host"),
            vec![publisher_filter("publisher")],
            RejoinTarget::Next,
        );
        assert_refused(&[host, credential_binder("binder")], "move it to the top level");
    }

    #[test]
    fn a_binder_ahead_of_the_publisher_is_refused() {
        assert_refused(
            &[credential_binder("binder"), publisher_filter("publisher")],
            "can run before 'publisher' publishes",
        );
    }

    #[test]
    fn a_path_around_the_publisher_is_refused() {
        let mut conditional = publisher_filter("publisher");
        conditional.conditions = path_condition();
        assert_refused(
            &[conditional, credential_binder("binder")],
            "can run before 'publisher' publishes",
        );

        let jump = with_conditional_branch(noop_filter("host"), vec![], RejoinTarget::SkipTo(2));
        assert_refused(
            &[jump, publisher_filter("publisher"), credential_binder("binder")],
            "can run before 'publisher' publishes",
        );
    }

    #[test]
    fn a_binder_in_a_branch_stands_where_its_host_does() {
        let binder_host = || {
            with_branch(
                noop_filter("host"),
                vec![credential_binder("binder")],
                RejoinTarget::Next,
            )
        };
        assert_accepted(&[publisher_filter("publisher"), binder_host()]);
        assert_refused(
            &[binder_host(), publisher_filter("publisher")],
            "can run before 'publisher' publishes",
        );

        let on_publisher = with_branch(
            publisher_filter("publisher"),
            vec![credential_binder("binder")],
            RejoinTarget::Next,
        );
        assert_accepted(&[on_publisher, lb_filter(&["openai"])]);
    }

    #[test]
    fn another_selector_ahead_of_the_publisher_is_refused() {
        assert_refused(
            &[
                selector_filter("router", &["openai"]),
                publisher_filter("publisher"),
                credential_binder("binder"),
            ],
            "filter 'router' selects a cluster before 'publisher'",
        );
    }

    #[test]
    fn a_selector_after_the_binder_is_refused() {
        assert_refused(
            &[
                publisher_filter("publisher"),
                credential_binder("binder"),
                selector_filter("router", &["anthropic"]),
            ],
            "filter 'router' selects a cluster after 'binder'",
        );

        let host = with_branch(
            noop_filter("host"),
            vec![credential_binder("binder"), selector_filter("router", &["anthropic"])],
            RejoinTarget::Next,
        );
        assert_refused(
            &[publisher_filter("publisher"), host],
            "filter 'router' selects a cluster after 'binder'",
        );
    }

    #[test]
    fn a_selector_in_a_looping_branch_is_refused_wherever_it_sits() {
        let host = with_branch(
            noop_filter("host"),
            vec![selector_filter("router", &["anthropic"]), credential_binder("binder")],
            RejoinTarget::ReEnter(1),
        );
        assert_refused(
            &[publisher_filter("publisher"), host],
            "filter 'router' selects a cluster after 'binder'",
        );
    }

    #[test]
    fn a_loop_back_to_the_publisher_is_refused() {
        let looper = with_conditional_branch(noop_filter("looper"), vec![], RejoinTarget::ReEnter(0));
        assert_refused(
            &[publisher_filter("publisher"), credential_binder("binder"), looper],
            "filter 'publisher' publishes again after 'binder'",
        );
    }

    #[test]
    fn a_loop_back_to_the_binder_is_refused() {
        let looper = with_conditional_branch(noop_filter("looper"), vec![], RejoinTarget::ReEnter(1));
        assert_refused(
            &[publisher_filter("publisher"), credential_binder("binder"), looper],
            "filter 'binder' can run again",
        );
    }

    #[test]
    fn an_iterative_request_router_after_the_binder_is_refused() {
        assert_refused(
            &[
                publisher_filter("publisher"),
                credential_binder("binder"),
                noop_filter("iterative_request_router"),
            ],
            "filter 'iterative_request_router' starts its own exchange after 'binder'",
        );
    }

    #[test]
    fn another_credential_injector_is_refused_anywhere() {
        let problem = "filter 'credential_injection' injects an upstream credential";
        assert_refused(
            &[
                credential_injector("credential_injection"),
                publisher_filter("publisher"),
                credential_binder("binder"),
            ],
            problem,
        );
        let branch = with_conditional_branch(
            noop_filter("host"),
            vec![credential_injector("credential_injection")],
            RejoinTarget::Next,
        );
        assert_refused(
            &[publisher_filter("publisher"), credential_binder("binder"), branch],
            problem,
        );
    }

    /// Builtins that write a request header named in their configuration, each
    /// with a configuration that writes `authorization`.
    const DECLARING_WRITERS: &[(&str, &str)] = &[
        ("endpoint_selector", "source_header: authorization"),
        ("headers", "request_set: [{ name: Authorization, value: x }]"),
        (
            "json_body",
            "request_extract: [{ pointer: /key, header: Authorization }]",
        ),
        ("json_body_field", "{ field: key, header: Authorization }"),
        ("json_rpc", "headers: { method: Authorization }"),
        ("request_id", "header_name: Authorization"),
    ];

    /// Every other builtin, with why it cannot write a header a binder owns.
    const OTHER_BUILTINS: &[(&str, &str)] = &[
        ("access_log", "writes no request header"),
        ("bandwidth_limit", "writes no request header"),
        ("basic_auth", "removes only `authorization`, before any set applies"),
        ("circuit_breaker", "writes no request header"),
        ("cloud_events", "writes no request header"),
        ("compression", "writes no request header"),
        ("cors", "writes response headers only"),
        ("credential_injection", "refused beside a binder as an injector"),
        ("csrf", "writes no request header"),
        (
            "forwarded_headers",
            "writes fixed `Forwarded` and `X-Forwarded-*` names",
        ),
        ("grpc_detection", "writes no request header"),
        ("grpc_status", "writes no request header"),
        ("grpc_timeout", "writes no request header"),
        ("grpc_web", "writes fixed `content-type` and `te`"),
        ("guardrails", "writes no request header"),
        ("head_classifier", "writes fixed `x-praxis-head-class`"),
        ("ip_acl", "writes no request header"),
        ("iterative_request_router", "refused after a binder"),
        ("load_balancer", "writes no request header"),
        ("path_rewrite", "writes no request header"),
        ("peer_identity_trust", "writes no request header"),
        (
            "policy",
            "declares its writes; needs a policy document, see the integration suite",
        ),
        ("rate_limit", "writes response headers only"),
        ("redirect", "writes no request header"),
        ("router", "writes no request header"),
        ("sni_router", "TCP filter"),
        ("static_response", "writes no request header"),
        ("sticky_sessions", "writes response cookies only"),
        ("tcp_access_log", "TCP filter"),
        ("tcp_load_balancer", "TCP filter"),
        ("timeout", "writes no request header"),
        ("trace_context", "writes fixed `x-request-id` and `traceparent`"),
        ("udp_access_log", "UDP filter"),
        ("udp_load_balancer", "UDP filter"),
        ("url_rewrite", "writes no request header"),
    ];

    #[test]
    fn every_builtin_that_writes_a_configured_request_header_declares_it() {
        let registry = crate::FilterRegistry::with_builtins();
        for name in registry.available_filters() {
            let declaring = DECLARING_WRITERS.iter().find(|(builtin, _)| *builtin == name);
            let other = OTHER_BUILTINS.iter().any(|(builtin, _)| *builtin == name);
            assert!(
                declaring.is_some() != other,
                "list builtin '{name}' in exactly one of DECLARING_WRITERS or OTHER_BUILTINS"
            );
            let Some((_, yaml)) = declaring else {
                continue;
            };
            let config: serde_yaml::Value = serde_yaml::from_str(yaml).unwrap();
            let built = registry.create(name, &config).unwrap();
            assert!(
                matches!(&built, AnyFilter::Http(filter) if filter.may_write_request_header("authorization")),
                "'{name}' must declare the `authorization` it writes with {yaml}"
            );
        }
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    fn errors_for(filters: &[PipelineFilter]) -> Vec<String> {
        let mut errors = Vec::new();
        check_credential_binding(filters, &mut errors);
        errors
    }

    fn assert_accepted(filters: &[PipelineFilter]) {
        let errors = errors_for(filters);
        assert!(errors.is_empty(), "the pipeline must build: {errors:?}");
    }

    fn assert_refused(filters: &[PipelineFilter], expected: &str) {
        let errors = errors_for(filters);
        assert!(
            matches!(errors.as_slice(), [only] if only.contains(expected)),
            "expected one error containing {expected:?}: {errors:?}"
        );
    }

    fn path_condition() -> Vec<praxis_core::config::Condition> {
        serde_yaml::from_str("[{when: {path_prefix: /v1}}]").unwrap()
    }

    fn with_branch(mut host: PipelineFilter, filters: Vec<PipelineFilter>, rejoin: RejoinTarget) -> PipelineFilter {
        host.branches = vec![ResolvedBranch {
            condition: None,
            filters,
            max_iterations: None,
            name: Arc::from("branch"),
            rejoin,
        }];
        host
    }

    fn with_conditional_branch(
        host: PipelineFilter,
        filters: Vec<PipelineFilter>,
        rejoin: RejoinTarget,
    ) -> PipelineFilter {
        let mut host = with_branch(host, filters, rejoin);
        host.branches[0].condition = Some(ResolvedBranchCondition {
            filter_name: Arc::from("host"),
            key: Arc::from("action"),
            matcher: ResultMatch::Exact("go".to_owned()),
        });
        host
    }
}
