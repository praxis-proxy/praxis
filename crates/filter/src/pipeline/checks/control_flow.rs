// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Which top-level filters a request can reach, and from where.
//!
//! Shared by the checks that prove one filter always runs before another.

use crate::pipeline::{
    branch::RejoinTarget,
    filter::{ANSWERING_FILTERS, PipelineFilter},
};

// -----------------------------------------------------------------------------
// Control Flow
// -----------------------------------------------------------------------------

/// Control-flow edges `(from, to)` over the top-level pipeline: the
/// fall-through `i -> i+1`, plus each `SkipTo`/`ReEnter` branch rejoin that
/// transfers control to another in-range filter. `Next` is the fall-through
/// already modeled and `Terminal` reaches no later filter, so neither adds an
/// edge. A filter that always ends the request, or always leaves through an
/// unconditional `SkipTo`/`Terminal` branch, has no fall-through.
pub(super) fn control_flow_edges(filters: &[PipelineFilter]) -> Vec<(usize, usize)> {
    let len = filters.len();
    let mut edges = Vec::new();
    for (idx, pf) in filters.iter().enumerate() {
        let unconditional_terminal = pf.conditions.is_empty() && always_answers(pf);
        let unconditional_skip = pf.conditions.is_empty()
            && pf.branches.iter().any(|branch| {
                branch.condition.is_none() && matches!(branch.rejoin, RejoinTarget::SkipTo(_) | RejoinTarget::Terminal)
            });
        if idx + 1 < len && !unconditional_terminal && !unconditional_skip {
            edges.push((idx, idx + 1));
        }
        for branch in &pf.branches {
            match branch.rejoin {
                RejoinTarget::SkipTo(target) | RejoinTarget::ReEnter(target) if target < len => {
                    edges.push((idx, target));
                },
                RejoinTarget::SkipTo(_) | RejoinTarget::ReEnter(_) | RejoinTarget::Terminal | RejoinTarget::Next => {},
            }
        }
    }
    edges
}

/// Top-level filters reachable from the filter at `start`.
///
/// With a `barrier`, the walk stops at that filter, so from the pipeline entry
/// the result is the set of filters some path reaches before the barrier has
/// run. A conditional barrier still lets control fall through to its successor,
/// since a request can skip it; its branch edges only run once it has run.
pub(super) fn reachable_from(filters: &[PipelineFilter], start: usize, barrier: Option<usize>) -> Vec<bool> {
    let mut successors = vec![Vec::new(); filters.len()];
    for (from, to) in control_flow_edges(filters) {
        let crosses_barrier =
            Some(from) == barrier && !(to == from + 1 && filters.get(from).is_some_and(|pf| !pf.conditions.is_empty()));
        if !crosses_barrier && let Some(next) = successors.get_mut(from) {
            next.push(to);
        }
    }
    let mut reached = vec![false; filters.len()];
    let mut pending = vec![start];
    while let Some(idx) = pending.pop() {
        if let Some(slot) = reached.get_mut(idx)
            && !*slot
        {
            *slot = true;
            pending.extend(successors.get(idx).into_iter().flatten().copied());
        }
    }
    reached
}

/// Whether the filter answers every request itself, so nothing after it runs
/// and a bound request that reaches it needs no load balancer.
///
/// Only the built-in filters in [`ANSWERING_FILTERS`] qualify. Declaring
/// terminal responses (see [`produces_terminal_response`]) says a filter *may* answer, which is
/// not enough to drop the path past it.
///
/// [`produces_terminal_response`]: crate::HttpFilter::produces_terminal_response
pub(super) fn always_answers(pf: &PipelineFilter) -> bool {
    ANSWERING_FILTERS.contains(&pf.filter.name())
}
