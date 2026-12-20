// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Policy header writes across grouped queues and ordered pre-read replay.

use http::{HeaderName, HeaderValue};

use crate::{HttpFilterContext, TrustedHeaderMutation};

/// Names written by pending ordered sets and adds: the header-phase log and
/// both pre-read passes.
pub(super) fn pending_names<'ctx>(ctx: &'ctx HttpFilterContext<'_>) -> impl Iterator<Item = &'ctx HeaderName> {
    ctx.prior_pre_read_mutations
        .iter()
        .chain(&ctx.pre_read_mutations)
        .chain(&ctx.request_header_mutations)
        .filter_map(|mutation| match mutation {
            TrustedHeaderMutation::Remove(_) => None,
            TrustedHeaderMutation::Set(name, _) | TrustedHeaderMutation::Add(name, _) => Some(name),
        })
}

/// Remove conflicting pending writes, reporting whether the header still needs
/// a removal: a set or add was pending, or a removal was purged.
///
/// The header-phase log is purged because it is applied after the grouped
/// queues, so an earlier `headers` filter would override the policy. Pre-read
/// writes remain until a later policy operation overrides them; the prior-pass
/// log is read-only.
pub(super) fn purge_pending(ctx: &mut HttpFilterContext<'_>, lowercase: &str) -> bool {
    let mut pending = pending_names(ctx).any(|name| name.as_str() == lowercase);
    ctx.request_headers_to_set.retain(|(name, _)| {
        let hit = name.as_str() == lowercase;
        pending |= hit;
        !hit
    });
    ctx.request_header_mutations.retain(|mutation| {
        let hit = matches!(
            mutation,
            TrustedHeaderMutation::Remove(name)
                | TrustedHeaderMutation::Set(name, _)
                | TrustedHeaderMutation::Add(name, _) if name.as_str() == lowercase
        );
        pending |= hit;
        !hit
    });
    ctx.extra_request_headers.retain(|(name, _)| {
        let hit = name.eq_ignore_ascii_case(lowercase);
        pending |= hit;
        !hit
    });
    pending
}

/// Replace a header in the active mutation representation and grouped state.
pub(super) fn set(ctx: &mut HttpFilterContext<'_>, name: HeaderName, value: HeaderValue) {
    purge_pending(ctx, name.as_str());
    if !ctx.pre_read_mutations.is_empty() {
        ctx.pre_read_mutations
            .push(TrustedHeaderMutation::Set(name.clone(), value.clone()));
    }
    ctx.request_headers_to_set.push((name, value));
}

/// Remove a header without allowing a preceding grouped add/set to revive it.
pub(super) fn remove(ctx: &mut HttpFilterContext<'_>, name: HeaderName) {
    purge_pending(ctx, name.as_str());
    if !ctx.pre_read_mutations.is_empty() {
        ctx.pre_read_mutations.push(TrustedHeaderMutation::Remove(name.clone()));
    }
    ctx.request_headers_to_remove.push(name);
}
