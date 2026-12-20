// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Publish pre-read header changes between body hooks and keep a forwarding log.

use std::sync::Arc;

use crate::{HttpFilterContext, Request, TrustedHeaderMutation, context::AppliedPreReadHeaders};

/// Which forwarding semantics to use for generic extra headers.
#[derive(Clone, Copy)]
pub(super) enum PreReadHeaderMode {
    /// The protocol adapter appends extra headers during pre-read.
    Proxy,
    /// A filtered subrequest replaces a header when adding a generic extra.
    FilteredSubrequest,
}

/// Effective header snapshot shared by the chunks of one request body pre-read.
///
/// Keep one instance for the entire pre-read. It stores a snapshot only after
/// a filter changes request headers.
#[doc(hidden)]
#[derive(Default)]
pub struct PreReadRequestHeaders(Option<Box<Request>>);

/// Retain the forwarding log even if a hook panics or its future is cancelled.
pub(super) struct PreReadHeaderPass<'a, 'r> {
    /// Main filter context, which still borrows the adapter's request.
    pub(super) ctx: &'a mut HttpFilterContext<'r>,
    /// Snapshot of the effective request and the boundary between mutation passes.
    pub(super) headers: PreReadHeaders,
    /// Stores the snapshot for the next chunk after the current hook ends.
    cached: &'a mut PreReadRequestHeaders,
}

impl<'a, 'r> PreReadHeaderPass<'a, 'r> {
    /// Begin a pre-read body pass with headers from previous chunks visible.
    pub(super) fn new(
        ctx: &'a mut HttpFilterContext<'r>,
        mode: PreReadHeaderMode,
        cached: &'a mut PreReadRequestHeaders,
    ) -> Self {
        if matches!(mode, PreReadHeaderMode::FilteredSubrequest) {
            ctx.start_filtered_pre_read();
        }
        let headers = PreReadHeaders::new(ctx, mode, cached.0.take());
        Self { ctx, headers, cached }
    }
}

impl Drop for PreReadHeaderPass<'_, '_> {
    fn drop(&mut self) {
        // A cancelled hook can leave writes in its queues. Keep the committed log.
        self.ctx.pre_read_mutations.clear();
        self.ctx.request_headers_to_remove.clear();
        self.ctx.request_headers_to_set.clear();
        self.ctx.extra_request_headers.clear();
        self.ctx.request_header_mutations.clear();
        self.cached.0 = self.headers.finish(self.ctx);
    }
}

/// The hook-visible request for one chunk of a pre-read.
///
/// The adapter retains its original request and applies the full log after
/// pre-read. Body hooks can copy this snapshot directly. The public queues
/// hold only mutations that have yet to be applied to the snapshot.
pub(super) struct PreReadHeaders {
    /// Snapshot and committed writes, allocated only after the first mutation.
    applied: Option<Arc<AppliedPreReadHeaders>>,
    /// Offset separating earlier chunks from this chunk's writes.
    prior_len: usize,
    /// Application semantics for extra headers.
    mode: PreReadHeaderMode,
}

impl PreReadHeaders {
    /// Begin this chunk with all changes made on previous chunks visible.
    fn new(ctx: &mut HttpFilterContext<'_>, mode: PreReadHeaderMode, request: Option<Box<Request>>) -> Self {
        let prior = std::mem::take(&mut ctx.prior_pre_read_mutations);
        let mut headers = Self {
            applied: None,
            prior_len: prior.len(),
            mode,
        };
        if let Some(request) = request {
            headers.applied = Some(Arc::new(AppliedPreReadHeaders {
                request,
                mutations: prior,
                ordered_start: None,
            }));
        } else if !prior.is_empty() {
            headers.apply(ctx.request, Vec::new(), prior);
        }
        headers.commit_hook(ctx);
        headers
    }

    /// The effective request, if headers have changed during pre-read.
    pub(super) fn request(&self) -> Option<&Request> {
        self.applied.as_deref().map(|applied| applied.request.as_ref())
    }

    /// Commit this hook's mutations before any later hook reads the request.
    pub(super) fn commit_hook(&mut self, ctx: &mut HttpFilterContext<'_>) {
        let filtered = matches!(self.mode, PreReadHeaderMode::FilteredSubrequest);
        let mut ordered = std::mem::take(&mut ctx.pre_read_mutations);
        let grouped = if filtered || ordered.is_empty() {
            ctx.grouped_pre_read_mutations(filtered)
        } else {
            Vec::new()
        };
        ordered.retain(valid_mutation);
        ctx.request_headers_to_remove.clear();
        ctx.request_headers_to_set.clear();
        ctx.extra_request_headers.clear();
        ctx.request_header_mutations.clear();
        if !grouped.is_empty() || !ordered.is_empty() {
            ctx.clear_applied_pre_read_headers();
            self.apply(ctx.request, grouped, ordered);
        }
        if let Some(committed) = &self.applied
            && !ctx.has_applied_pre_read_headers()
        {
            ctx.set_applied_pre_read_headers(Arc::clone(committed));
        }
    }

    /// Return the prior log and this chunk's log to the caller for forwarding.
    fn finish(&mut self, ctx: &mut HttpFilterContext<'_>) -> Option<Box<Request>> {
        ctx.clear_applied_pre_read_headers();
        let mut applied = Arc::unwrap_or_clone(self.applied.take()?);
        ctx.pre_read_mutations = applied.mutations.split_off(self.prior_len);
        ctx.prior_pre_read_mutations = applied.mutations;
        Some(applied.request)
    }

    /// Apply mutations to a snapshot without touching the adapter's request.
    fn apply(&mut self, original: &Request, grouped: Vec<TrustedHeaderMutation>, ordered: Vec<TrustedHeaderMutation>) {
        let filtered = matches!(self.mode, PreReadHeaderMode::FilteredSubrequest);
        let committed = self.applied.get_or_insert_with(|| {
            Arc::new(AppliedPreReadHeaders {
                request: Box::new(original.clone()),
                mutations: Vec::new(),
                ordered_start: filtered.then_some(0),
            })
        });
        let applied = Arc::make_mut(committed);
        let mut first = applied.mutations.len();
        if let Some(start) = &mut applied.ordered_start
            && !grouped.is_empty()
        {
            // A new grouped write belongs before earlier ordered mutations.
            // Rebuild only for that case so an ordered Add is never applied twice.
            if *start < first {
                applied.request.headers.clone_from(&original.headers);
                first = 0;
            }
            let position = *start;
            *start = start.saturating_add(grouped.len());
            applied.mutations.splice(position..position, grouped);
        } else {
            applied.mutations.extend(grouped);
        }
        applied.mutations.extend(ordered);
        for mutation in applied.mutations.iter().skip(first) {
            mutation.apply_to(&mut applied.request.headers);
        }
    }
}

/// Drop malformed adds before exposing them to the header map or to provenance lookups.
fn valid_mutation(mutation: &TrustedHeaderMutation) -> bool {
    let TrustedHeaderMutation::Add(name, value) = mutation else {
        return true;
    };
    match http::HeaderValue::from_bytes(value.as_bytes()) {
        Ok(_) => true,
        Err(error) => {
            tracing::warn!(header = %name, %error, "skipping invalid trusted pre-read add mutation");
            false
        },
    }
}

#[cfg(test)]
mod tests {
    use std::{
        future::{Future as _, pending},
        task::{Context, Poll, Waker},
    };

    use http::{HeaderName, HeaderValue, Method};

    use super::{PreReadHeaderMode, PreReadHeaderPass, PreReadRequestHeaders};
    use crate::{
        TrustedHeaderMutation,
        condition::{ConditionError, HeaderSource as _},
        context::EffectiveHeaders,
        test_utils::{make_filter_context, make_request},
    };

    /// Both condition lookups must identify the same ambiguous header.
    fn assert_ambiguous(effective: &EffectiveHeaders<'_, '_>, name: &HeaderName) {
        assert!(
            matches!(effective.header(name), Err(ConditionError::AmbiguousHeader { header }) if header == *name),
            "value lookup must reject conflicting values for {name}"
        );
        assert!(
            matches!(effective.contains(name), Err(ConditionError::AmbiguousHeader { header }) if header == *name),
            "presence lookup must reject conflicting values for {name}"
        );
    }

    #[test]
    fn conditions_see_only_the_surviving_values_in_the_snapshot() -> Result<(), &'static str> {
        let mut request = make_request(Method::POST, "/");
        let name = HeaderName::from_static("x-locale");
        request.headers.insert(name.clone(), HeaderValue::from_static("en"));
        let mut ctx = make_filter_context(&request);
        let mut cache = PreReadRequestHeaders::default();
        let mut pass = PreReadHeaderPass::new(&mut ctx, PreReadHeaderMode::Proxy, &mut cache);
        pass.ctx
            .pre_read_mutations
            .push(TrustedHeaderMutation::Add(name.clone(), "fr".to_owned()));
        pass.headers.commit_hook(pass.ctx);
        assert_ambiguous(&EffectiveHeaders(pass.ctx), &name);

        let opaque = HeaderValue::from_bytes(&[0xFF]).map_err(|_error| "invalid fixture")?;
        for value in [opaque, HeaderValue::from_static("es")] {
            pass.ctx
                .pre_read_mutations
                .push(TrustedHeaderMutation::Set(name.clone(), value));
            pass.headers.commit_hook(pass.ctx);
        }
        let effective = EffectiveHeaders(pass.ctx);
        assert_eq!(
            effective
                .header(&name)
                .map_err(|_error| "overwritten value")?
                .as_deref(),
            Some("es")
        );
        assert!(effective.contains(&name).map_err(|_error| "overwritten value")?);
        Ok(())
    }

    #[test]
    fn committed_extras_match_each_forwarding_path() -> Result<(), &'static str> {
        let mut request = make_request(Method::POST, "/");
        request.headers.append("x-example", HeaderValue::from_static("inbound"));
        for (mode, expected) in [
            (PreReadHeaderMode::Proxy, vec!["inbound", "added"]),
            (PreReadHeaderMode::FilteredSubrequest, vec!["added"]),
        ] {
            let mut ctx = make_filter_context(&request);
            let mut headers = PreReadRequestHeaders::default();
            {
                let mut pass = PreReadHeaderPass::new(&mut ctx, mode, &mut headers);
                pass.ctx
                    .extra_request_headers
                    .push(("x-example".into(), "added".to_owned()));
                pass.headers.commit_hook(pass.ctx);
                let current = pass.headers.request().ok_or("expected changed headers")?;
                assert_eq!(
                    current.headers.get_all("x-example").iter().collect::<Vec<_>>(),
                    expected
                );
                assert!(pass.ctx.extra_request_headers.is_empty());
            }
            let mut forwarded = request.headers.clone();
            for mutation in &ctx.pre_read_mutations {
                mutation.apply_to(&mut forwarded);
            }
            assert_eq!(forwarded.get_all("x-example").iter().collect::<Vec<_>>(), expected);
        }
        Ok(())
    }

    #[test]
    fn subrequests_keep_both_channels_and_apply_ordered_writes_last() -> Result<(), &'static str> {
        let request = make_request(Method::POST, "/");
        let mut ctx = make_filter_context(&request);
        let mut cache = PreReadRequestHeaders::default();
        let snapshot = {
            let mut pass = PreReadHeaderPass::new(&mut ctx, PreReadHeaderMode::FilteredSubrequest, &mut cache);
            pass.ctx.extra_request_headers.push(("x-grouped".into(), "kept".into()));
            pass.ctx.pre_read_mutations.push(TrustedHeaderMutation::Set(
                HeaderName::from_static("x-route"),
                HeaderValue::from_static("ordered"),
            ));
            pass.ctx.pre_read_mutations.push(TrustedHeaderMutation::Add(
                HeaderName::from_static("x-once"),
                "one".into(),
            ));
            pass.headers.commit_hook(pass.ctx);
            pass.ctx.extra_request_headers.push(("x-route".into(), "late".into()));
            pass.headers.commit_hook(pass.ctx);
            pass.headers.request().ok_or("missing snapshot")?.headers.clone()
        };
        assert_eq!(snapshot.get("x-grouped").ok_or("missing grouped header")?, "kept");
        assert_eq!(snapshot.get("x-route").ok_or("missing ordered header")?, "ordered");
        assert_eq!(snapshot.get_all("x-once").iter().count(), 1);
        let mut forwarded = request.headers.clone();
        for mutation in &ctx.pre_read_mutations {
            mutation.apply_to(&mut forwarded);
        }
        assert_eq!(snapshot, forwarded);
        Ok(())
    }

    #[test]
    fn subrequest_pending_extras_replace_even_after_an_unrelated_write() -> Result<(), &'static str> {
        use crate::PendingHeaderResult;

        let mut request = make_request(Method::POST, "/");
        let name = HeaderName::from_static("x-locale");
        request.headers.insert(name.clone(), HeaderValue::from_static("en"));
        let mut ctx = make_filter_context(&request);
        let mut cache = PreReadRequestHeaders::default();
        let mut pass = PreReadHeaderPass::new(&mut ctx, PreReadHeaderMode::FilteredSubrequest, &mut cache);
        let expected = PendingHeaderResult::Value("fr".to_owned());
        pass.ctx.extra_request_headers.push(("x-locale".into(), "fr".into()));
        assert_eq!(
            pass.ctx.request_header_change(&name).map_err(|_error| "first lookup")?,
            expected
        );
        pass.ctx.extra_request_headers.clear();
        pass.ctx
            .extra_request_headers
            .push(("x-other".into(), "changed".into()));
        pass.headers.commit_hook(pass.ctx);
        let snapshot = pass.headers.request().ok_or("missing snapshot")?;
        let mut scoped = pass.ctx.lend_pre_read_request(snapshot);
        let hook = scoped.as_mut();
        hook.extra_request_headers.push(("x-locale".into(), "fr".into()));
        assert_eq!(
            hook.pending_header_value(&name).map_err(|_error| "second lookup")?,
            expected
        );
        Ok(())
    }

    #[test]
    fn cancelled_hook_returns_its_filter_state() {
        let request = make_request(Method::POST, "/");
        let mut ctx = make_filter_context(&request);
        ctx.prior_pre_read_mutations.push(TrustedHeaderMutation::Set(
            HeaderName::from_static("x-example"),
            HeaderValue::from_static("trusted"),
        ));
        {
            let mut headers = PreReadRequestHeaders::default();
            let pass = PreReadHeaderPass::new(&mut ctx, PreReadHeaderMode::Proxy, &mut headers);
            if let Some(request) = pass.headers.request() {
                let mut hook = std::pin::pin!(async {
                    let mut scoped = pass.ctx.lend_pre_read_request(request);
                    let hook_ctx = scoped.as_mut();
                    hook_ctx.extensions.insert(42_u64);
                    hook_ctx
                        .request_headers_to_remove
                        .push(HeaderName::from_static("x-example"));
                    pending::<()>().await;
                });
                assert_eq!(
                    hook.as_mut().poll(&mut Context::from_waker(Waker::noop())),
                    Poll::Pending
                );
            }
        }
        assert_eq!(ctx.extensions.get::<u64>(), Some(&42));
        assert_eq!(ctx.prior_pre_read_mutations.len(), 1);
        assert!(ctx.pre_read_mutations.is_empty());
        assert!(ctx.request_headers_to_remove.is_empty());
    }
}
