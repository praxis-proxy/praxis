// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Removes the credentials an upstream echoes in its response head.
//!
//! The values come from what the request state already holds: the routed
//! credential's header, the delegated tokens' extension, and the admitted
//! identity's inbound tokens. Nothing new is stored, and no value is logged.

use http::{HeaderMap, HeaderName, HeaderValue};

use super::request_state::{RequestState, state};
use crate::HttpFilterContext;

/// The scheme a routed `bearer` credential is presented with.
const BEARER_PREFIX: &str = "Bearer ";

/// Remove from the response head the headers the routed credential and each
/// delegated token were sent in, and every value that contains a credential
/// this request handled: the routed secret, a delegated token, or a caller
/// token. Only the matching values of a header go. Bodies are not scanned.
pub(super) fn strip_echoes(ctx: &mut HttpFilterContext<'_>) {
    let Some(response) = ctx.response_header.take() else {
        return;
    };
    let removed = state(ctx).map_or(0, |state| strip(&mut response.headers, state));
    ctx.response_header = Some(response);
    if removed > 0 {
        ctx.response_headers_modified = true;
        tracing::debug!(target: "policy.filter", removed, "removed response headers that echo a credential");
    }
}

/// Remove the credential headers and echoes `state` knows of; returns how
/// many header names lost a value.
fn strip(headers: &mut HeaderMap, state: &RequestState) -> usize {
    let by_name = sent_names(state).filter(|name| headers.remove(name).is_some()).count();
    let secrets: Vec<&str> = secrets(state).filter(|secret| !secret.is_empty()).collect();
    by_name.saturating_add(remove_echoing_values(headers, &secrets))
}

/// The headers the routed credential and the delegated tokens were sent in.
fn sent_names(state: &RequestState) -> impl Iterator<Item = HeaderName> + '_ {
    let delegated = state
        .delegated
        .iter()
        .flat_map(|raw| raw.delegated_tokens.values())
        .filter_map(|token| HeaderName::try_from(token.outbound_header.as_str()).ok());
    state
        .credential
        .bound
        .iter()
        .map(|(name, _)| name.clone())
        .chain(delegated)
}

/// Every credential value this request handled.
fn secrets(state: &RequestState) -> impl Iterator<Item = &str> {
    let routed = state
        .credential
        .bound
        .iter()
        .filter_map(|(_, value)| routed_secret(value));
    let delegated = state.delegated.iter().flat_map(|raw| {
        let minted = raw.delegated_tokens.values().map(|token| token.token.as_str());
        minted.chain(raw.inbound_tokens.values().map(|token| token.token.as_str()))
    });
    let caller = state
        .identity
        .iter()
        .filter_map(|identity| identity.raw_credentials.as_ref())
        .flat_map(|raw| raw.inbound_tokens.values().map(|token| token.token.as_str()));
    routed.chain(delegated).chain(caller)
}

/// The secret in a routed credential's header value, without its scheme.
fn routed_secret(value: &HeaderValue) -> Option<&str> {
    let text = std::str::from_utf8(value.as_bytes()).ok()?;
    Some(text.strip_prefix(BEARER_PREFIX).unwrap_or(text))
}

/// Remove each value that contains one of `secrets`, keeping the others under
/// their name; returns how many header names lost a value.
fn remove_echoing_values(headers: &mut HeaderMap, secrets: &[&str]) -> usize {
    if secrets.is_empty() {
        return 0;
    }
    let mut echoing: Vec<HeaderName> = headers
        .iter()
        .filter(|(_, value)| echoes(value, secrets))
        .map(|(name, _)| name.clone())
        .collect();
    echoing.dedup();
    for name in &echoing {
        let kept: Vec<HeaderValue> = headers
            .get_all(name)
            .iter()
            .filter(|value| !echoes(value, secrets))
            .cloned()
            .collect();
        drop(headers.remove(name));
        for value in kept {
            headers.append(name.clone(), value);
        }
    }
    echoing.len()
}

/// Whether `value` contains any of `secrets`.
///
/// The search is linear in the header's length, not constant time: the
/// upstream that wrote the value already holds these credentials, and a
/// lossy decode keeps every UTF-8 secret matchable among opaque bytes.
fn echoes(value: &HeaderValue, secrets: &[&str]) -> bool {
    let text = String::from_utf8_lossy(value.as_bytes());
    secrets.iter().any(|secret| text.contains(secret))
}
