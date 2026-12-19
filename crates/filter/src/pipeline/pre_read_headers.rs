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
        self.headers.finish(self.ctx);
        self.cached.0 = self.headers.request.take();
    }
}

/// The hook-visible request for one chunk of a pre-read.
///
/// The adapter retains its original request and applies the full log after
/// pre-read. Body hooks can copy this snapshot directly. The public queues
/// hold only mutations that have yet to be applied to the snapshot.
pub(super) struct PreReadHeaders {
    /// Snapshot created only when a filter changes headers.
    request: Option<Box<Request>>,
    /// All committed writes, independent of a hook's filter state.
    mutations: Option<Arc<AppliedPreReadHeaders>>,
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
            request,
            mutations: None,
            prior_len: prior.len(),
            mode,
        };
        if headers.request.is_none() {
            headers.apply(ctx.request, &prior);
        }
        if !prior.is_empty() {
            headers.mutations = Some(Arc::new(AppliedPreReadHeaders(prior)));
        }
        headers.commit_hook(ctx);
        headers
    }

    /// The effective request, if headers have changed during pre-read.
    pub(super) fn request(&self) -> Option<&Request> {
        self.request.as_deref()
    }

    /// Commit this hook's mutations before any later hook reads the request.
    pub(super) fn commit_hook(&mut self, ctx: &mut HttpFilterContext<'_>) {
        let mutations = if ctx.pre_read_mutations.is_empty() {
            ctx.grouped_pre_read_mutations(matches!(self.mode, PreReadHeaderMode::FilteredSubrequest))
        } else {
            let mut ordered = std::mem::take(&mut ctx.pre_read_mutations);
            ordered.retain(valid_mutation);
            ordered
        };
        ctx.request_headers_to_remove.clear();
        ctx.request_headers_to_set.clear();
        ctx.extra_request_headers.clear();
        ctx.request_header_mutations.clear();
        if !mutations.is_empty() {
            self.apply(ctx.request, &mutations);
            ctx.clear_applied_pre_read_headers();
            match &mut self.mutations {
                Some(committed) => Arc::make_mut(committed).0.extend(mutations),
                None => self.mutations = Some(Arc::new(AppliedPreReadHeaders(mutations))),
            }
        }
        if let Some(committed) = &self.mutations
            && !ctx.has_applied_pre_read_headers()
        {
            ctx.set_applied_pre_read_headers(Arc::clone(committed));
        }
    }

    /// Return the prior log and this chunk's log to the caller for forwarding.
    fn finish(&mut self, ctx: &mut HttpFilterContext<'_>) {
        ctx.clear_applied_pre_read_headers();
        if let Some(committed) = self.mutations.take() {
            let AppliedPreReadHeaders(mut mutations) = Arc::unwrap_or_clone(committed);
            ctx.pre_read_mutations = mutations.split_off(self.prior_len);
            ctx.prior_pre_read_mutations = mutations;
        }
    }

    /// Apply mutations to a snapshot without touching the adapter's request.
    fn apply(&mut self, original: &Request, mutations: &[TrustedHeaderMutation]) {
        if !mutations.is_empty() {
            let request = self.request.get_or_insert_with(|| Box::new(original.clone()));
            for mutation in mutations {
                mutation.apply_to(&mut request.headers);
            }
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
        test_utils::{make_filter_context, make_request},
    };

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
