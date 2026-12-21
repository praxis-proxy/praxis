// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Build-time ordering checks for health-based failover.
//!
//! A filter that acts on `ctx.cluster` ahead of a `load_balancer` with a
//! `fallback_cluster` sees the routed cluster, not the one that serves the
//! request after a failover. These checks reject (or warn about) such filters
//! on any path that reaches the load balancer.
//!
//! The checks consider every path the branch executor can take. Where only the
//! exact number of loop passes makes an order safe, they may still reject it.

use std::{
    cell::Cell,
    collections::{BTreeSet, HashMap},
};

use super::{PipelineFilter, RejoinTarget, ResolvedBranch, control_flow::always_answers};

// -----------------------------------------------------------------------------
// Checks
// -----------------------------------------------------------------------------

/// A credential binder ahead of a load balancer that can fail over.
///
/// The credential is chosen for the routed cluster, so a failover would carry
/// it to the fallback's upstream. The load balancer also refuses such a
/// failover at runtime; this rejects the configuration up front.
pub(in crate::pipeline) fn check_credentials_before_failover(filters: &[PipelineFilter], errors: &mut Vec<String>) {
    let binds = |pf: &PipelineFilter| {
        matches!(&pf.filter, crate::any_filter::AnyFilter::Http(filter)
            if filter.binds_route_credential() || filter.injects_upstream_credential())
    };
    let hit = source_may_precede_sink(filters, &binds, &|pf| !pf.filter.fallback_clusters().is_empty());
    if hit {
        errors.push(
            "a credential injector, route credential binder or credential_injection runs before a load_balancer with a fallback_cluster; \
             the credential is chosen for the routed cluster and a failover would send it \
             to the fallback. Place the credential filter after the load_balancer"
                .to_owned(),
        );
    }
}

/// A filter that can replace the endpoint behind a load balancer that can
/// fail over.
///
/// After a failover the request belongs to the backup cluster, so
/// `credential_injection` would send the backup's credential to whatever
/// address the later filter sets. Ahead of the load balancer the filter's
/// address stands and the request never fails over. A later `load_balancer`
/// keeps an endpoint that is already set.
pub(in crate::pipeline) fn check_endpoint_after_failover(filters: &[PipelineFilter], errors: &mut Vec<String>) {
    let sets_endpoint =
        |pf: &PipelineFilter| pf.filter.selects_upstream_endpoint() && pf.filter.name() != "load_balancer";
    let hit = source_may_precede_sink(filters, &|pf| !pf.filter.fallback_clusters().is_empty(), &sets_endpoint);
    if hit {
        errors.push(
            "a filter that sets the upstream endpoint, such as endpoint_selector, runs after a \
             load_balancer with a fallback_cluster; after a failover the endpoint it sets would \
             receive the fallback's credential. Place that filter before the load_balancer"
                .to_owned(),
        );
    }
}

/// `circuit_breaker` for a routed cluster ahead of a load balancer that can
/// fail that cluster over.
///
/// The token is taken for the routed cluster, so the fallback's outcomes trip
/// the routed cluster's breaker, and its open circuit rejects requests the
/// fallback could serve.
pub(in crate::pipeline) fn check_breaker_before_failover(filters: &[PipelineFilter], errors: &mut Vec<String>) {
    let (routed, _) = failover_clusters(filters);
    for cluster in routed {
        let hit = source_may_precede_sink(filters, &|pf| breaker_covers(pf, &cluster), &|pf| {
            pf.filter.failover_routes().iter().any(|(from, _)| *from == cluster)
        });
        if hit {
            errors.push(format!(
                "circuit_breaker for cluster '{cluster}' runs before a load_balancer that can fail \
                 it over; the fallback's outcomes would count against '{cluster}' and its open \
                 circuit would reject requests the fallback could serve. Place circuit_breaker \
                 after the load_balancer"
            ));
        }
    }
}

/// `circuit_breaker` for a fallback cluster ahead of the load balancer that
/// fails over to it: harmless, but failed-over requests skip the breaker.
pub(in crate::pipeline) fn check_breaker_before_failover_target(
    filters: &[PipelineFilter],
    warnings: &mut Vec<String>,
) {
    let (_, targets) = failover_clusters(filters);
    for cluster in targets {
        let hit = source_may_precede_sink(filters, &|pf| breaker_covers(pf, &cluster), &|pf| {
            pf.filter.failover_routes().iter().any(|(_, to)| *to == cluster)
        });
        if hit {
            warnings.push(format!(
                "circuit_breaker for fallback cluster '{cluster}' runs before the load_balancer \
                 that fails over to it; failed-over requests are not counted or rejected by it. \
                 Place circuit_breaker after the load_balancer to cover them"
            ));
        }
    }
}

/// Routed clusters with a fallback, and fallback targets, across all chains.
fn failover_clusters(filters: &[PipelineFilter]) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut routed = BTreeSet::new();
    let mut targets = BTreeSet::new();
    let mut stack: Vec<&[PipelineFilter]> = vec![filters];
    while let Some(chain) = stack.pop() {
        for pf in chain {
            for (from, to) in pf.filter.failover_routes() {
                routed.insert(from);
                targets.insert(to);
            }
            stack.extend(pf.branches.iter().map(|branch| branch.filters.as_slice()));
        }
    }
    (routed, targets)
}

/// Whether `pf` is a `circuit_breaker` with a breaker for `cluster`.
fn breaker_covers(pf: &PipelineFilter, cluster: &str) -> bool {
    pf.filter.circuit_breaker_clusters().iter().any(|c| c == cluster)
}

// -----------------------------------------------------------------------------
// Reachability
// -----------------------------------------------------------------------------

/// Filters to look for: does a `sink` run after a `source` on some path?
struct Precedence<'a> {
    /// Upper bound on attempts at each re-entry branch, by name.
    attempts: HashMap<&'a str, u32>,
    /// Filter whose effect may carry forward.
    source: &'a dyn Fn(&PipelineFilter) -> bool,
    /// Filter that must not run after a source.
    sink: &'a dyn Fn(&PipelineFilter) -> bool,
    /// Record sinks reached after a source (off during the fixpoint).
    record: Cell<bool>,
    /// A sink was reached after a source.
    hit: Cell<bool>,
}

impl<'a> Precedence<'a> {
    /// Look for `sink` filters running after `source` filters.
    fn new(
        filters: &'a [PipelineFilter],
        source: &'a dyn Fn(&PipelineFilter) -> bool,
        sink: &'a dyn Fn(&PipelineFilter) -> bool,
    ) -> Self {
        Self {
            attempts: reentry_attempts(filters, &vec![Some(false); filters.len()]),
            source,
            sink,
            record: Cell::new(false),
            hit: Cell::new(false),
        }
    }
}

/// Whether a sink may run after a source on any execution path.
///
/// Walks execution order (host, its branches, their rejoin targets) tracking
/// whether a source may already have run. Conditions only make a filter
/// optional, so a source anywhere on a reachable path counts. A filter no path
/// reaches (jumped over by an unconditional `SkipTo` or `Terminal`) is neither
/// a source nor a sink.
fn source_may_precede_sink(
    filters: &[PipelineFilter],
    source: &dyn Fn(&PipelineFilter) -> bool,
    sink: &dyn Fn(&PipelineFilter) -> bool,
) -> bool {
    let mut precedence = Precedence::new(filters, source, sink);
    // Counting every host finds all that may run. Recount from those alone,
    // so a copy that is jumped over spends no re-entry budget.
    let reachable = compute_top_level_states(filters, &precedence);
    precedence.attempts = reentry_attempts(filters, &reachable);
    let precedence = &precedence;
    let states = compute_top_level_states(filters, precedence);
    let mut edges = Vec::new();
    precedence.record.set(true);
    for ((index, pf), state) in filters.iter().enumerate().zip(&states) {
        if let Some(seen_in) = *state {
            edges.clear();
            top_level_edges(index, pf, seen_in, precedence, &mut edges);
        }
    }
    precedence.hit.get()
}

/// Per top-level index: `None` if unreachable, else may a source have run
/// before it?
fn compute_top_level_states(filters: &[PipelineFilter], precedence: &Precedence<'_>) -> Vec<Option<bool>> {
    let count = filters.len();
    let mut states: Vec<Option<bool>> = vec![None; count];
    if let Some(entry) = states.first_mut() {
        *entry = Some(false);
    }
    let mut edges = Vec::new();
    // Fixpoint: backward `ReEnter` edges can carry the state upstream.
    loop {
        let mut next = states.clone();
        for ((index, pf), state) in filters.iter().enumerate().zip(&states) {
            let Some(seen_in) = *state else { continue };
            edges.clear();
            top_level_edges(index, pf, seen_in, precedence, &mut edges);
            for &(target, reaches) in &edges {
                if let Some(slot) = next.get_mut(target) {
                    *slot = Some(slot.unwrap_or(false) || reaches);
                }
            }
        }
        if next == states {
            return states;
        }
        states = next;
    }
}

/// Record a hit when `pf` is a sink reached after a source.
fn flag_sink(pf: &PipelineFilter, seen_in: bool, precedence: &Precedence<'_>) {
    if precedence.record.get() && seen_in && (precedence.sink)(pf) {
        precedence.hit.set(true);
    }
}

/// Join two continuing paths; `None` is a path that ended.
fn join(left: Option<bool>, right: Option<bool>) -> Option<bool> {
    match (left, right) {
        (Some(a), Some(b)) => Some(a || b),
        (state, None) | (None, state) => state,
    }
}

/// Branches reached when the host lets a request continue. Only a failed
/// open iterative router can continue past an answering filter. It writes
/// no results, so a fallback condition must match a missing result.
fn continuing_branches(pf: &PipelineFilter) -> Option<impl Iterator<Item = &ResolvedBranch>> {
    let answering = always_answers(pf);
    if answering
        && !(pf.filter.name() == "iterative_request_router"
            && pf.failure_mode == praxis_core::config::FailureMode::Open)
    {
        return None;
    }
    Some(pf.branches.iter().filter(move |branch| {
        !answering
            || branch.condition.as_ref().is_none_or(|condition| {
                crate::matches_filter_result(
                    &HashMap::new(),
                    &condition.filter_name,
                    &condition.key,
                    &condition.matcher,
                )
            })
    }))
}

/// Whether every request that starts `branch` ends inside it.
fn always_ends(branch: &ResolvedBranch) -> bool {
    branch.filters.iter().any(nested_filter_ends)
}

/// Whether every request reaching this filter inside a branch ends there.
fn nested_filter_ends(pf: &PipelineFilter) -> bool {
    if !pf.conditions.is_empty() {
        return false;
    }
    let Some(branches) = continuing_branches(pf) else {
        return true;
    };
    for branch in branches {
        let ends = always_ends(branch);
        if ends_siblings(branch, ends) {
            return ends || matches!(branch.rejoin, RejoinTarget::Terminal);
        }
        // A jump out of a nested branch continues at the next filter.
        if matches!(branch.rejoin, RejoinTarget::SkipTo(_) | RejoinTarget::ReEnter(_)) && !ends {
            return false;
        }
    }
    false
}

/// Whether no later branch of the same host runs once `branch` is tried.
/// `ends` is [`always_ends`] for `branch`. A spent `ReEnter` is skipped, which
/// leaves its siblings a chance, but one that always ends is never spent.
fn ends_siblings(branch: &ResolvedBranch, ends: bool) -> bool {
    branch.condition.is_none() && (ends || matches!(branch.rejoin, RejoinTarget::SkipTo(_) | RejoinTarget::Terminal))
}

/// Only a top-level backward jump can revisit a nested host. Each such
/// branch has one shared budget across all visits to its enclosing filter.
/// Loops on hosts whose `reachable` state is `None` never run.
fn visit_limits(filters: &[PipelineFilter], reachable: &[Option<bool>]) -> Vec<u32> {
    let mut visits = vec![1_u32; filters.len()];
    for ((index, host), state) in filters.iter().enumerate().zip(reachable) {
        let Some(branches) = state.and_then(|_| continuing_branches(host)) else {
            continue;
        };
        for branch in branches {
            if let RejoinTarget::ReEnter(start) = branch.rejoin
                && !always_ends(branch)
                && let Some(span) = visits.get_mut(start..=index)
            {
                let budget = branch.max_iterations.unwrap_or(u32::MAX);
                for count in span {
                    *count = count.saturating_add(budget);
                }
            }
            if ends_siblings(branch, always_ends(branch)) {
                break;
            }
        }
    }
    visits
}

/// Upper bound on attempts at each re-entry branch. The executor counts them
/// by branch name, so every expansion of a named chain shares one budget.
/// Hosts whose `reachable` state is `None` never run and are left out.
fn reentry_attempts<'a>(filters: &'a [PipelineFilter], reachable: &[Option<bool>]) -> HashMap<&'a str, u32> {
    let mut attempts = HashMap::new();
    for ((host, visits), state) in filters.iter().zip(visit_limits(filters, reachable)).zip(reachable) {
        if state.is_some() {
            count_attempts(host, visits, &mut attempts);
        }
    }
    attempts
}

/// Add the re-entry attempts made while `host` is visited `visits` times.
fn count_attempts<'a>(host: &'a PipelineFilter, visits: u32, attempts: &mut HashMap<&'a str, u32>) {
    for branch in continuing_branches(host).into_iter().flatten() {
        let mut runs = visits;
        // The executor enforces the limit only on branches that re-enter.
        if matches!(branch.rejoin, RejoinTarget::ReEnter(_)) {
            let count = attempts.entry(branch.name.as_ref()).or_default();
            *count = count.saturating_add(visits);
            runs = branch.max_iterations.map_or(visits, |limit| visits.min(limit));
        }
        for pf in &branch.filters {
            count_attempts(pf, runs, attempts);
            if nested_filter_ends(pf) {
                break;
            }
        }
        if ends_siblings(branch, always_ends(branch)) {
            break;
        }
    }
}

/// Outgoing `(target, source_may_have_run)` edges of a top-level filter.
fn top_level_edges(
    index: usize,
    pf: &PipelineFilter,
    seen_in: bool,
    precedence: &Precedence<'_>,
    edges: &mut Vec<(usize, bool)>,
) {
    flag_sink(pf, seen_in, precedence);
    // A conditional host is skipped together with its branches.
    if !pf.conditions.is_empty() {
        edges.push((index + 1, seen_in));
    }
    let Some(branches) = continuing_branches(pf) else {
        return;
    };
    let mut carry = seen_in || (precedence.source)(pf);
    for branch in branches {
        let branch_seen = chain_exit(branch, carry, precedence);
        if branch_seen.is_none() && branch.condition.is_none() {
            return;
        }
        match branch.rejoin {
            RejoinTarget::Next => carry = branch_seen.unwrap_or(carry),
            RejoinTarget::Terminal if branch.condition.is_none() => return,
            RejoinTarget::Terminal => {},
            RejoinTarget::SkipTo(target) | RejoinTarget::ReEnter(target) => {
                if let Some(seen) = branch_seen {
                    edges.push((target, seen));
                }
                if matches!(branch.rejoin, RejoinTarget::SkipTo(_)) && branch.condition.is_none() {
                    return;
                }
            },
        }
    }
    edges.push((index + 1, carry));
}

/// State at the end of a branch sub-chain entered with `seen_in`, or `None`
/// when every path through it ends the request.
fn chain_exit(branch: &ResolvedBranch, seen_in: bool, precedence: &Precedence<'_>) -> Option<bool> {
    let mut carry = seen_in;
    for pf in &branch.filters {
        flag_sink(pf, carry, precedence);
        let skipped = (!pf.conditions.is_empty()).then_some(carry);
        let entry = carry || (precedence.source)(pf);
        carry = join(skipped, nested_branches_exit(pf, entry, precedence))?;
    }
    Some(carry)
}

/// State leaving a nested host, or `None` when every path ends the request.
/// Nested `SkipTo`/`ReEnter` continue at the next filter; a nested `Terminal`
/// ends the path.
fn nested_branches_exit(host: &PipelineFilter, entry: bool, precedence: &Precedence<'_>) -> Option<bool> {
    let mut carry = Some(entry);
    let mut exit = None;
    for branch in continuing_branches(host)? {
        let Some(current) = carry else { break };
        let branch_seen = chain_exit(branch, current, precedence);
        match branch.rejoin {
            RejoinTarget::Next if branch.condition.is_none() => carry = branch_seen,
            RejoinTarget::Next => carry = join(carry, branch_seen),
            RejoinTarget::Terminal => {
                if branch.condition.is_none() {
                    carry = None;
                }
            },
            RejoinTarget::SkipTo(_) | RejoinTarget::ReEnter(_) => {
                exit = join(exit, branch_seen);
                // Once the limit is spent, the executor skips this branch
                // before running its filters and tries the next sibling.
                let attempts = precedence.attempts.get(branch.name.as_ref()).copied().unwrap_or(0);
                let exhaustible = matches!(branch.rejoin, RejoinTarget::ReEnter(_))
                    && branch.max_iterations.is_some_and(|limit| attempts > limit);
                if branch.condition.is_none() && (!exhaustible || branch_seen.is_none()) {
                    carry = None;
                }
            },
        }
    }
    join(exit, carry)
}

#[cfg(test)]
mod tests {
    use super::{
        super::tests::{conditional_branch, make_branch_with_filters, make_condition, make_terminal_branch},
        *,
    };
    use crate::pipeline::test_filters::{
        credential_binder, credential_injector, endpoint_setter, fallback_lb, noop_filter,
    };

    #[test]
    fn a_filter_must_not_replace_the_endpoint_after_failover() {
        for (name, rejected) in [("endpoint_selector", true), ("custom", true), ("load_balancer", false)] {
            let mut filters = [
                fallback_lb("load_balancer", &["primary", "backup"], &["backup"]),
                endpoint_setter(name),
            ];
            let mut errors = Vec::new();
            check_endpoint_after_failover(&filters, &mut errors);
            assert_eq!(!errors.is_empty(), rejected, "{name}: {errors:?}");
            filters.reverse();
            errors.clear();
            check_endpoint_after_failover(&filters, &mut errors);
            assert!(errors.is_empty(), "a preset endpoint never fails over: {errors:?}");
        }
    }

    #[test]
    fn branches_after_an_answering_sibling_do_not_spend_a_shared_reentry_limit() {
        for conditional in [false, true] {
            let mut answer = noop_filter("static_response");
            if conditional {
                answer.conditions.push(make_condition());
            }
            let mut dead_host = noop_filter("inner");
            dead_host.branches = vec![
                make_branch_with_filters("answers", vec![answer]),
                make_branch_with_filters("after", vec![breaker_behind_reentry("retry")]),
            ];
            let mut first = noop_filter("wrapper");
            first
                .branches
                .push(conditional_branch("local", vec![dead_host], RejoinTarget::Next));
            let mut second = noop_filter("wrapper");
            second
                .branches
                .push(make_branch_with_filters("outer", vec![breaker_behind_reentry("retry")]));
            let path = [first, second, noop_filter("load_balancer")];
            let hit = source_may_precede_sink(&path, &|pf| pf.filter.name() == "circuit_breaker", &|pf| {
                pf.filter.name() == "load_balancer"
            });
            assert_eq!(hit, conditional, "a branch after an answering sibling never runs");
        }
    }

    #[test]
    fn a_reentry_that_always_answers_never_falls_through() {
        for conditional in [false, true] {
            let mut answer = noop_filter("static_response");
            if conditional {
                answer.conditions.push(make_condition());
            }
            let mut again = make_branch_with_filters("again", vec![answer]);
            again.rejoin = RejoinTarget::ReEnter(0);
            again.max_iterations = Some(1);
            let mut host = noop_filter("circuit_breaker");
            host.branches.push(again);
            let path = [host, noop_filter("load_balancer")];
            let hit = source_may_precede_sink(&path, &|pf| pf.filter.name() == "circuit_breaker", &|pf| {
                pf.filter.name() == "load_balancer"
            });
            assert_eq!(hit, conditional, "the limit is never spent when every pass answers");
        }
    }

    #[test]
    fn loops_after_an_answering_sibling_do_not_add_visits() {
        for conditional in [false, true] {
            let mut answer = noop_filter("static_response");
            if conditional {
                answer.conditions.push(make_condition());
            }
            let mut wrapper = noop_filter("wrapper");
            wrapper
                .branches
                .push(make_branch_with_filters("outer", vec![breaker_behind_reentry("retry")]));
            let mut looper = noop_filter("looper");
            looper.conditions.push(make_condition());
            let mut again = make_branch_with_filters("again", vec![]);
            again.rejoin = RejoinTarget::ReEnter(0);
            again.max_iterations = Some(1);
            looper.branches = vec![make_branch_with_filters("answers", vec![answer]), again];
            let path = [wrapper, looper, noop_filter("load_balancer")];
            let hit = source_may_precede_sink(&path, &|pf| pf.filter.name() == "circuit_breaker", &|pf| {
                pf.filter.name() == "load_balancer"
            });
            assert_eq!(hit, conditional, "a loop after an answering sibling never runs");
        }
    }

    #[test]
    fn failover_must_precede_a_custom_credential_injector() {
        let mut filters = [
            credential_injector("vault_key"),
            fallback_lb("load_balancer", &["primary", "backup"], &["backup"]),
        ];
        let mut errors = Vec::new();
        check_credentials_before_failover(&filters, &mut errors);
        assert_eq!(
            errors.len(),
            1,
            "any declared injector binds the routed cluster's secret"
        );
        filters.reverse();
        errors.clear();
        check_credentials_before_failover(&filters, &mut errors);
        assert!(
            errors.is_empty(),
            "after the failover it reads the serving cluster: {errors:?}"
        );
    }

    #[test]
    fn failover_must_precede_a_route_credential_binder() {
        let mut filters = [
            credential_binder("policy"),
            fallback_lb("load_balancer", &["primary", "backup"], &["backup"]),
        ];
        let mut errors = Vec::new();
        check_credentials_before_failover(&filters, &mut errors);
        assert_eq!(errors.len(), 1);
        filters.reverse();
        errors.clear();
        check_credentials_before_failover(&filters, &mut errors);
        assert!(errors.is_empty());
    }

    #[test]
    fn answering_filters_end_the_taken_path_before_failover() {
        for nested in [false, true] {
            for conditional in [false, true] {
                let mut answer = noop_filter("static_response");
                if conditional {
                    answer.conditions.push(make_condition());
                }
                let mut path = vec![noop_filter("circuit_breaker"), answer];
                if nested {
                    let mut host = noop_filter("request_id");
                    host.conditions.push(make_condition());
                    host.branches.push(make_branch_with_filters("local", path));
                    path = vec![host];
                }
                path.push(noop_filter("load_balancer"));
                let hit = source_may_precede_sink(&path, &|pf| pf.filter.name() == "circuit_breaker", &|pf| {
                    pf.filter.name() == "load_balancer"
                });
                assert_eq!(hit, conditional, "nested {nested}, conditional {conditional}");
            }
        }
    }

    #[test]
    fn fail_open_branch_matches_a_missing_result_only_when_negated() -> Result<(), &'static str> {
        use praxis_core::config::{FailureMode, ResultMatch};

        for negated in [false, true] {
            let mut host = noop_filter("iterative_request_router");
            host.failure_mode = FailureMode::Open;
            let mut branch = conditional_branch("fallback", vec![noop_filter("load_balancer")], RejoinTarget::Next);
            let condition = branch.condition.as_mut().ok_or("expected a result condition")?;
            condition.filter_name = "iterative_request_router".into();
            if negated {
                condition.matcher = ResultMatch::Not {
                    not: "success".to_owned(),
                };
            }
            host.branches.push(branch);
            let hit = source_may_precede_sink(
                &[noop_filter("circuit_breaker"), host],
                &|pf| pf.filter.name() == "circuit_breaker",
                &|pf| pf.filter.name() == "load_balancer",
            );
            assert_eq!(hit, negated);
        }
        Ok(())
    }

    #[test]
    fn fail_open_iterative_router_can_run_an_unconditional_failover_branch() {
        use praxis_core::config::FailureMode;

        for nested in [false, true] {
            for mode in [FailureMode::Open, FailureMode::Closed] {
                let mut host = noop_filter("iterative_request_router");
                host.failure_mode = mode;
                host.branches
                    .push(make_branch_with_filters("fallback", vec![noop_filter("load_balancer")]));
                if nested {
                    let mut outer = noop_filter("wrapper");
                    outer.branches.push(make_branch_with_filters("nested", vec![host]));
                    host = outer;
                }
                let hit = source_may_precede_sink(
                    &[noop_filter("circuit_breaker"), host],
                    &|pf| pf.filter.name() == "circuit_breaker",
                    &|pf| pf.filter.name() == "load_balancer",
                );
                assert_eq!(hit, mode == FailureMode::Open);
            }
        }
    }

    #[test]
    fn bounded_nested_reentry_can_reach_a_sibling_breaker_after_exhaustion() {
        for (outer_limit, limit, reaches) in [
            (1, Some(1), false),
            (2, Some(1), true),
            (2, Some(2), false),
            (2, None, false),
        ] {
            let mut reenter = make_branch_with_filters("retry", vec![]);
            reenter.rejoin = RejoinTarget::ReEnter(0);
            reenter.max_iterations = limit;
            let mut nested = noop_filter("request_id");
            nested.branches.push(reenter);
            nested
                .branches
                .push(make_branch_with_filters("later", vec![noop_filter("circuit_breaker")]));
            let mut host = noop_filter("wrapper");
            let mut outer = make_branch_with_filters("outer", vec![nested]);
            outer.rejoin = RejoinTarget::ReEnter(0);
            outer.max_iterations = Some(outer_limit);
            host.branches.push(outer);
            let hit = source_may_precede_sink(
                &[host, noop_filter("load_balancer")],
                &|pf| pf.filter.name() == "circuit_breaker",
                &|pf| pf.filter.name() == "load_balancer",
            );
            assert_eq!(hit, reaches);
        }
    }

    /// A host whose re-entry branch `name` hides a breaker until it is spent.
    fn breaker_behind_reentry(name: &str) -> PipelineFilter {
        let mut reenter = make_branch_with_filters(name, vec![]);
        reenter.rejoin = RejoinTarget::ReEnter(0);
        reenter.max_iterations = Some(1);
        let breaker = make_branch_with_filters("later", vec![noop_filter("circuit_breaker")]);
        let mut host = noop_filter("request_id");
        host.branches.extend([reenter, breaker]);
        host
    }

    #[test]
    fn copies_of_a_named_branch_share_one_reentry_limit() {
        let wrap = |filters| {
            let mut host = noop_filter("wrapper");
            host.branches.push(make_branch_with_filters("outer", filters));
            host
        };
        for (second, reaches) in [("retry", true), ("other", false)] {
            let copies = || (breaker_behind_reentry("retry"), breaker_behind_reentry(second));
            let (first, last) = copies();
            let one_host = vec![wrap(vec![first, last])];
            let (first, last) = copies();
            let two_hosts = vec![wrap(vec![first]), wrap(vec![last])];
            for mut path in [one_host, two_hosts] {
                path.push(noop_filter("load_balancer"));
                let hit = source_may_precede_sink(&path, &|pf| pf.filter.name() == "circuit_breaker", &|pf| {
                    pf.filter.name() == "load_balancer"
                });
                assert_eq!(hit, reaches, "second copy named {second}");
            }
        }
    }

    #[test]
    fn unreachable_copies_do_not_spend_a_shared_reentry_limit() {
        let host = |filters| {
            let mut host = noop_filter("wrapper");
            host.branches.push(make_branch_with_filters("outer", filters));
            host
        };
        let copy = || breaker_behind_reentry("retry");
        for (rejoin, reaches) in [(RejoinTarget::SkipTo(2), false), (RejoinTarget::Next, true)] {
            let jump = || {
                let mut over = make_branch_with_filters("over", vec![]);
                over.rejoin = rejoin.clone();
                let mut jump = noop_filter("jump");
                jump.branches.push(over);
                jump
            };
            let mut nested = jump();
            nested.branches.push(make_branch_with_filters("copy", vec![copy()]));
            let jumped_host = vec![jump(), host(vec![copy()]), host(vec![copy()])];
            let jumped_sibling = vec![host(vec![nested]), host(vec![copy()])];
            for mut path in [jumped_host, jumped_sibling] {
                path.push(noop_filter("load_balancer"));
                let hit = source_may_precede_sink(&path, &|pf| pf.filter.name() == "circuit_breaker", &|pf| {
                    pf.filter.name() == "load_balancer"
                });
                assert_eq!(hit, reaches, "only a copy that can run spends the limit");
            }
        }
    }

    #[test]
    fn unreachable_loops_do_not_add_visits() {
        for (rejoin, reaches) in [(RejoinTarget::SkipTo(3), false), (RejoinTarget::Next, true)] {
            let branch = |name: &'static str, branch_name: &str, target, limit| {
                let mut branch = make_branch_with_filters(branch_name, vec![]);
                branch.rejoin = target;
                branch.max_iterations = limit;
                let mut host = noop_filter(name);
                host.branches.push(branch);
                host
            };
            let mut wrapper = noop_filter("wrapper");
            wrapper
                .branches
                .push(make_branch_with_filters("outer", vec![breaker_behind_reentry("retry")]));
            let path = [
                wrapper,
                branch("jump", "over", rejoin, None),
                branch("looper", "again", RejoinTarget::ReEnter(0), Some(1)),
                noop_filter("load_balancer"),
            ];
            let hit = source_may_precede_sink(&path, &|pf| pf.filter.name() == "circuit_breaker", &|pf| {
                pf.filter.name() == "load_balancer"
            });
            assert_eq!(hit, reaches, "only a loop that can run revisits the wrapper");
        }
    }

    #[test]
    fn filters_after_an_answer_do_not_spend_a_shared_reentry_limit() {
        for conditional in [false, true] {
            let mut answer = noop_filter("static_response");
            if conditional {
                answer.conditions.push(make_condition());
            }
            let mut first = noop_filter("wrapper");
            let dead_copy = vec![answer, breaker_behind_reentry("retry")];
            first
                .branches
                .push(conditional_branch("local", dead_copy, RejoinTarget::Next));
            let mut second = noop_filter("wrapper");
            second
                .branches
                .push(make_branch_with_filters("outer", vec![breaker_behind_reentry("retry")]));
            let path = [first, second, noop_filter("load_balancer")];
            let hit = source_may_precede_sink(&path, &|pf| pf.filter.name() == "circuit_breaker", &|pf| {
                pf.filter.name() == "load_balancer"
            });
            assert_eq!(hit, conditional, "a copy after an unconditional answer never runs");
        }
    }

    #[test]
    fn a_limit_on_a_forward_branch_does_not_bound_nested_reentry() {
        for rejoin in [RejoinTarget::Next, RejoinTarget::SkipTo(1)] {
            let mut forward = make_branch_with_filters("forward", vec![breaker_behind_reentry("retry")]);
            forward.rejoin = rejoin;
            forward.max_iterations = Some(1);
            let mut host = noop_filter("wrapper");
            host.branches.push(forward);
            let mut looper = noop_filter("looper");
            let mut again = conditional_branch("again", vec![], RejoinTarget::ReEnter(0));
            again.max_iterations = Some(1);
            looper.branches.push(again);
            let hit = source_may_precede_sink(
                &[host, looper, noop_filter("load_balancer")],
                &|pf| pf.filter.name() == "circuit_breaker",
                &|pf| pf.filter.name() == "load_balancer",
            );
            assert!(hit, "the second visit spends the nested limit and runs the breaker");
        }
    }

    #[test]
    fn terminal_descendant_stops_failover_ordering_only_on_taken_paths() {
        for depth in 1..=2 {
            for conditional in [false, true] {
                let mut child = noop_filter("request_id");
                child.branches.push(make_terminal_branch("stop", vec![]));
                for _ in 1..depth {
                    let mut parent = noop_filter("wrapper");
                    parent.branches.push(make_branch_with_filters("nested", vec![child]));
                    child = parent;
                }
                let mut breaker = noop_filter("circuit_breaker");
                breaker.conditions.push(make_condition());
                breaker.branches.push(if conditional {
                    conditional_branch("optional", vec![child], RejoinTarget::Next)
                } else {
                    make_branch_with_filters("always", vec![child])
                });
                let hit = source_may_precede_sink(
                    &[breaker, noop_filter("load_balancer")],
                    &|pf| pf.filter.name() == "circuit_breaker",
                    &|pf| pf.filter.name() == "load_balancer",
                );
                assert_eq!(
                    hit, conditional,
                    "only a skipped branch reaches the load balancer, depth {depth}"
                );
            }
        }
    }
}
