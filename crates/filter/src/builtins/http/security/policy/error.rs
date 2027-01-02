// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Maps the engine's `PluginViolation`s to praxis `Rejection`s.

use bytes::Bytes;
use ppe::{
    praxis_policy_apl_runtime::{ELICITATION_APPROVED_CODE, ELICITATION_PENDING_CODE, ELICITATION_UNAVAILABLE_CODE},
    praxis_policy_core::error::PluginViolation,
};

use crate::Rejection;

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// **Public response-header contract.** Echoes the originating
/// `PluginViolation.code` (e.g. `auth.invalid_token`, `apl.policy`,
/// `pii.detected`) on every policy-engine rejection so audit pipelines,
/// access logs, and downstream proxies can classify denials without
/// parsing the body. Sent on:
///
/// * HTTP 401 ([`auth_rejection`]) — identity / transport-level deny.
/// * HTTP 200 ([`json_rpc_error_rejection`]) — application-level deny wrapped in a JSON-RPC error envelope.
/// * HTTP 500 (`missing_protocol_metadata_rejection`) — `mcp.method` missing from filter metadata.
///
/// Operators consuming this in audit / SIEM pipelines should treat the
/// header value as a stable identifier (the code namespace is part of
/// the API contract). The codes themselves are minor information
/// disclosure — they name the rule that fired but never carry user
/// data or claims; acceptable on the deny path.
pub(super) const VIOLATION_HEADER: &str = "X-Policy-Violation";

/// JSON-RPC error code for gateway-side denials. Lives in the
/// implementation-defined `-32000` to `-32099` range carved out by the
/// JSON-RPC 2.0 spec for server errors. One code covers all of
/// `apl.policy`, `cedar.*`, `pii.*`, `delegation.*`, etc. — the
/// specific violation goes in `data.violation` so clients can switch
/// on a single code while still seeing the underlying reason.
const GATEWAY_DENIED_CODE: i64 = -32001;

/// HTTP status for an inference or generic HTTP denial without a usable status.
const DEFAULT_DENY_STATUS: u16 = 403;

/// Static, always-valid JSON-RPC deny envelope used only if
/// serializing the dynamic envelope in
/// [`json_rpc_error_envelope_bytes`] ever fails.
/// Keeps the deny path total without emitting an empty (fail-open) body.
const FALLBACK_DENY_ENVELOPE: &[u8] =
    br#"{"jsonrpc":"2.0","id":null,"error":{"code":-32001,"message":"denied by gateway","data":{"violation":"gateway.unknown"}}}"#;

/// Fallback provider error envelope for serialization failures.
const FALLBACK_LLM_DENY_ENVELOPE: &[u8] =
    br#"{"error":{"message":"denied by gateway","type":"policy_violation","code":"gateway.unknown"}}"#;

// -----------------------------------------------------------------------------
// Internal failure reasons
// -----------------------------------------------------------------------------

/// Client text for an internal failure with no more specific text.
const INTERNAL_FAILURE_TEXT: &str = "the gateway could not complete the request";

/// Code prefixes of dependency, transport and configuration failures, with
/// the fixed text a client sees in place of the engine's reason.
const INTERNAL_FAILURE_PREFIXES: [(&str, &str); 9] = [
    ("config.", INTERNAL_FAILURE_TEXT),
    ("delegation.", "the upstream credential could not be obtained"),
    ("elicitation.", "the approval could not be completed"),
    ("gateway.", INTERNAL_FAILURE_TEXT),
    ("metadata.", "request metadata could not be fetched"),
    ("parallel.", INTERNAL_FAILURE_TEXT),
    ("pdp:", "the policy decision could not be evaluated"),
    ("plugin:", "a policy plugin failed"),
    ("session.", "session state is unavailable"),
];

/// Retry signals under an internal prefix. Their reasons are built from
/// the bundle in `details`, which the client needs.
const RETRY_SIGNALS: [&str; 2] = ["elicitation.pending", "elicitation.approved"];

/// The fixed client text for `code` when it names an internal failure,
/// whose reason can carry endpoints, peer addresses, paths or error text.
///
/// Any other code, including every policy-authored one, returns `None`: APL
/// `deny` and PDP codes are an open namespace the operator chooses.
fn internal_failure_text(code: &str) -> Option<&'static str> {
    if RETRY_SIGNALS.contains(&code) {
        return None;
    }
    let text = match code {
        "auth.condition_error"
        | "auth.config_error"
        | "auth.directory_unavailable"
        | "auth.dpop_replay_unavailable"
        | "auth.introspection_unavailable"
        | "auth.jwks_unavailable"
        | "auth.mapping_failed"
        | "auth.misconfigured"
        | "auth.no_algorithms"
        | "auth.resolver_unavailable"
        | "auth.revocation_unavailable" => "authentication is unavailable",
        "cedar.evaluation_error" => "the policy decision could not be evaluated",
        "credential.bind_unavailable" | "credential.secret_unavailable" => "the upstream credential is unavailable",
        "quota.backend_unavailable" | "quota.egress_denied" | "quota.unsettled_debit" => "quota is unavailable",
        "identity.post_phase_unavailable"
        | "policy.crypto_failed"
        | "policy.envelope_replaced"
        | "policy.restrict_conflict" => INTERNAL_FAILURE_TEXT,
        _ => {
            return INTERNAL_FAILURE_PREFIXES
                .iter()
                .find(|(prefix, _)| code.starts_with(prefix))
                .map(|(_, text)| *text);
        },
    };
    Some(text)
}

/// The reason `violation` shows a client: its own, or fixed text for an
/// internal failure.
fn client_reason(violation: &PluginViolation) -> &str {
    internal_failure_text(&violation.code).unwrap_or(&violation.reason)
}

/// Log the reason of an internal failure, which the client does not see.
fn log_withheld_reason(violation: Option<&PluginViolation>) {
    if let Some(v) = violation.filter(|v| internal_failure_text(&v.code).is_some()) {
        tracing::warn!(
            target: "policy.filter",
            code = %v.code,
            reason = %v.reason,
            "policy denial for an internal failure; reason withheld from the client",
        );
    }
}

// -----------------------------------------------------------------------------
// auth_rejection (transport-level deny — HTTP 401)
// -----------------------------------------------------------------------------

/// Build an HTTP 401 rejection for transport-level authentication
/// failures (missing / invalid / wrong-audience JWT). Identity
/// failures are reported as HTTP 401
/// with a `WWW-Authenticate` header — clients are expected to react
/// to the status + header, not parse the body. The body is included
/// only as a short human-readable diagnostic, with fixed text in place of
/// an internal failure's reason (see [`internal_failure_text`]).
///
/// The violation's `code` is also surfaced via the
/// [`VIOLATION_HEADER`] response header so middleware (audit, logging,
/// downstream proxies) can classify denials without parsing the body.
///
/// The challenge is the violation's own `WWW-Authenticate` under
/// `http.headers` when it is safe (`identity/basic` sends `Basic realm=...`),
/// else `Bearer`.
///
/// TODO: once the gateway exposes its own `OAuth` Protected Resource
/// Metadata document, the `WWW-Authenticate` header should point at
/// it per RFC 9728 (`Bearer resource_metadata="..."`). Today we send
/// the minimum-compliant header.
///
/// [`VIOLATION_HEADER`]: VIOLATION_HEADER
pub(super) fn auth_rejection(violation: Option<&PluginViolation>) -> Rejection {
    log_withheld_reason(violation);
    let (code, reason) = match violation {
        Some(v) => (v.code.clone(), client_reason(v)),
        None => ("auth.unknown".to_owned(), "authentication required"),
    };
    let body = format!("{code}: {reason}");
    let challenge = violation.and_then(auth_challenge).unwrap_or("Bearer").to_owned();
    Rejection::status(401)
        .with_header("WWW-Authenticate", challenge)
        .with_header(VIOLATION_HEADER, code)
        .with_body(Bytes::from(body.into_bytes()))
}

/// The plugin's `WWW-Authenticate` challenge from `http.headers`, if safe.
///
/// Only the challenge is taken: these headers come from an identity plugin,
/// not from a policy author's `denyWith`, so the rest are not trusted.
fn auth_challenge(violation: &PluginViolation) -> Option<&str> {
    violation
        .details
        .get("http.headers")?
        .as_object()?
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("WWW-Authenticate"))?
        .1
        .as_str()
        .filter(|value| !value.trim().is_empty() && header_is_safe(value))
}

// -----------------------------------------------------------------------------
// json_rpc_error_rejection (application-level deny — HTTP 200 + JSON-RPC error)
// -----------------------------------------------------------------------------

/// Build a JSON-RPC error envelope rejection for application-level
/// denials (policy / PDP / PII / delegation failure / internal
/// errors) that the gateway catches BEFORE the upstream runs.
///
/// These are *protocol* errors reported via JSON-RPC error envelopes
/// inside an HTTP 200 response — not HTTP 4xx — so clients can
/// correlate the failure to the original request `id` and surface
/// the violation through their normal error UI.
///
/// ```json
/// {
///   "jsonrpc": "2.0",
///   "id": "<request id, preserving original type>",
///   "error": {
///     "code": -32001,
///     "message": "<the violation's reason, or fixed text for an internal failure>",
///     "data": { "violation": "<violation code>", "...": "<violation details>" }
///   }
/// }
/// ```
///
/// `code` defaults to `GATEWAY_DENIED_CODE` (`-32001`) but a violation
/// carrying a [`PluginViolation::proto_error_code`] overrides it — a
/// suspended human-in-the-loop elicitation surfaces as `-32120` so the
/// client can tell "pending approval" from a flat deny. `data` always
/// carries `violation` (the canonical classifier code) and additionally
/// every entry of the violation's `details` map — for a pending
/// elicitation, the bundle of `elicitation_id` / `approver` /
/// `expires_at` / `channel` the client needs to retry. An internal
/// failure (see [`internal_failure_text`]) shows fixed text and keeps its
/// `details` only when it carries a `proto_error_code`; its reason is
/// logged at warn.
pub(super) fn json_rpc_error_rejection(
    violation: Option<&PluginViolation>,
    request_id: &serde_json::Value,
) -> Rejection {
    let bytes = json_rpc_error_envelope_bytes(violation, request_id);
    let violation_code = violation.map_or_else(|| "gateway.unknown".to_owned(), |v| v.code.clone());
    Rejection::status(200)
        .with_header("Content-Type", "application/json")
        .with_header(VIOLATION_HEADER, violation_code)
        .with_body(bytes)
}

/// Build only the JSON-RPC error envelope bytes (no HTTP status, no
/// headers). Used by both:
///
/// * [`json_rpc_error_rejection`] — pre-upstream denies, where we get to build a full `Rejection` including headers.
/// * `on_response_body` — post-phase denies, where the HTTP status and headers have already been sent to the client;
///   the only thing left to mutate is the body bytes.
pub(super) fn json_rpc_error_envelope_bytes(
    violation: Option<&PluginViolation>,
    request_id: &serde_json::Value,
) -> Bytes {
    log_withheld_reason(violation);
    let (violation_code, reason) = match violation {
        Some(v) => (v.code.clone(), client_reason(v)),
        None => ("gateway.unknown".to_owned(), "denied by gateway"),
    };
    // Most denials share the single `GATEWAY_DENIED_CODE` (the specific rule
    // is in `data.violation`). But a violation MAY carry a `proto_error_code`
    // for the host to surface on the wire — e.g. a suspended human-in-the-loop
    // elicitation uses `-32120` ("not complete — retry with this id") so the
    // client can distinguish "pending approval" from a flat deny. Honor it
    // when present, and pass the violation's structured `details` (the
    // elicitation bundle: id / approver / expires_at / …) through `data`.
    let code = violation
        .and_then(|v| v.proto_error_code)
        .unwrap_or(GATEWAY_DENIED_CODE);
    // An internal failure's details can carry what its reason does, so only
    // a retry bundle (marked by its `proto_error_code`) survives.
    let mut data = serde_json::Map::new();
    if let Some(v) = violation.filter(|v| v.proto_error_code.is_some() || internal_failure_text(&v.code).is_none()) {
        for (key, val) in &v.details {
            data.insert(key.clone(), val.clone());
        }
    }
    // Canonical classifier code is authoritative — insert last so a stray
    // `violation` key in `details` can never shadow it.
    data.insert("violation".to_owned(), serde_json::Value::String(violation_code));
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {
            "code": code,
            "message": reason,
            "data": serde_json::Value::Object(data),
        }
    });
    // The envelope above is built entirely from owned `String`s and a
    // pre-parsed `request_id` Value, so `to_vec` is infallible in
    // practice. Fall back to a static, valid deny envelope rather than
    // an empty body if that ever changes: every caller is a deny path
    // that replaces the response body, so an empty body would weaken
    // (never strengthen) enforcement, and panicking mid-response-phase
    // is worse still.
    Bytes::from(serde_json::to_vec(&body).unwrap_or_else(|_| FALLBACK_DENY_ENVELOPE.to_vec()))
}

// -----------------------------------------------------------------------------
// http_authz_rejection (generic-HTTP deny — plain HTTP response)
// -----------------------------------------------------------------------------

/// Build a plain-HTTP rejection for a generic-HTTP (L7) authorization
/// denial. Unlike [`json_rpc_error_rejection`] (which wraps the
/// deny in an HTTP-200 JSON-RPC envelope), a non-MCP client expects a real
/// HTTP status.
///
/// Consumes the transpiled `denyWith` carried on the violation's `details`
/// map: `http.status` (default 403), `http.body` (default
/// `"<code>: <reason>"`, with fixed text for an internal failure's reason),
/// and `http.headers`. Header names/values
/// containing control characters are dropped as defense-in-depth against
/// response splitting. Always stamps `VIOLATION_HEADER`.
pub(super) fn http_authz_rejection(violation: Option<&PluginViolation>) -> Rejection {
    log_withheld_reason(violation);
    let (code, reason) = deny_identity(violation);
    let default_body = Bytes::from(format!("{code}: {reason}").into_bytes());
    deny_with_rejection(
        &code,
        violation.map(|v| &v.details),
        default_body,
        None,
        DEFAULT_DENY_STATUS,
    )
}

// -----------------------------------------------------------------------------
// llm_deny_rejection (inference deny — OpenAI-shaped error response)
// -----------------------------------------------------------------------------

/// Build an HTTP rejection with an OpenAI-compatible error envelope.
/// Policy `denyWith` values override its status, body, and headers.
/// Without a status override, use the supported PPE HTTP status or 403.
pub(super) fn llm_deny_rejection(violation: Option<&PluginViolation>) -> Rejection {
    let (code, _reason) = deny_identity(violation);
    deny_with_rejection(
        &code,
        violation.map(|v| &v.details),
        llm_error_envelope_bytes(violation),
        Some("application/json"),
        violation.and_then(inference_http_status).unwrap_or(DEFAULT_DENY_STATUS),
    )
}

/// Match the quota plugin's HTTP status contract. The same protocol field also
/// carries JSON-RPC codes, so the numeric value alone cannot identify HTTP.
fn inference_http_status(violation: &PluginViolation) -> Option<u16> {
    match (violation.code.as_str(), violation.proto_error_code) {
        ("quota.exhausted", Some(429)) => Some(429),
        _ => None,
    }
}

/// Whether the engine supplied an approval signal with client retry details.
fn is_approval_signal(violation: &PluginViolation) -> bool {
    matches!(
        violation.proto_error_code,
        Some(ELICITATION_PENDING_CODE | ELICITATION_APPROVED_CODE | ELICITATION_UNAVAILABLE_CODE)
    )
}

/// Build an OpenAI-compatible error envelope.
///
/// ```json
/// {"error":{"message":"<reason>","type":"policy_violation","code":"<violation code>"}}
/// ```
///
/// Approval signals use `policy_pending` and carry their retry details.
pub(super) fn llm_error_envelope_bytes(violation: Option<&PluginViolation>) -> Bytes {
    log_withheld_reason(violation);
    let (code, reason) = deny_identity(violation);
    let pending = violation.is_some_and(is_approval_signal);
    let details = pending
        .then(|| violation.map(|v| &v.details).filter(|d| !d.is_empty()))
        .flatten();
    llm_envelope(&reason, pending, &code, details)
}

/// Build an OpenAI-compatible error envelope no larger than `max_len`.
/// Optional fields are removed before the JSON is shortened.
pub(super) fn llm_error_envelope_bytes_within(violation: Option<&PluginViolation>, max_len: usize) -> Bytes {
    let full = llm_error_envelope_bytes(violation);
    if full.len() <= max_len {
        return full;
    }

    let (code, reason) = deny_identity(violation);
    let pending = violation.is_some_and(is_approval_signal);

    // Drop `details` first: the elicitation bundle is the largest optional
    // part and a client can re-fetch it.
    let bare = llm_envelope(&reason, pending, &code, None);
    if bare.len() <= max_len {
        return bare;
    }

    // Then shrink the message. Serialization escapes it, so a budget taken
    // from raw byte length can still overshoot — `he said "no"` costs 14
    // bytes as JSON, not 12. Give back the overshoot and retry rather than
    // dropping to the code-only tier on the first miss.
    let mut budget = max_len.saturating_sub(llm_envelope("", pending, &code, None).len());
    while budget > 0 {
        let shrunk = llm_envelope(truncate_on_char_boundary(&reason, budget), pending, &code, None);
        let Some(overshoot) = shrunk.len().checked_sub(max_len) else {
            return shrunk;
        };
        budget = budget.saturating_sub(overshoot.max(1));
    }

    // Keep the fallback valid JSON so clients see a denial, not a parse error.
    let code_only = serde_json::json!({ "error": { "code": code } });
    let code_only = serde_json::to_vec(&code_only).unwrap_or_else(|_| b"{}".to_vec());
    if code_only.len() <= max_len {
        return Bytes::from(code_only);
    }
    if max_len >= 2 {
        return Bytes::from_static(b"{}");
    }
    Bytes::new()
}

/// Serialize an OpenAI-compatible error envelope.
fn llm_envelope(
    message: &str,
    pending: bool,
    code: &str,
    details: Option<&std::collections::HashMap<String, serde_json::Value>>,
) -> Bytes {
    let mut error = serde_json::Map::new();
    error.insert("message".to_owned(), serde_json::Value::String(message.to_owned()));
    error.insert(
        "type".to_owned(),
        serde_json::Value::String(if pending { "policy_pending" } else { "policy_violation" }.to_owned()),
    );
    error.insert("code".to_owned(), serde_json::Value::String(code.to_owned()));
    if let Some(details) = details {
        let details: serde_json::Map<String, serde_json::Value> =
            details.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        error.insert("details".to_owned(), serde_json::Value::Object(details));
    }

    let body = serde_json::json!({ "error": serde_json::Value::Object(error) });
    // A deny path must retain a valid body if serialization ever changes.
    Bytes::from(serde_json::to_vec(&body).unwrap_or_else(|_| FALLBACK_LLM_DENY_ENVELOPE.to_vec()))
}

/// The longest prefix of `text` that fits `budget` bytes without
/// splitting a character.
fn truncate_on_char_boundary(text: &str, budget: usize) -> &str {
    if text.len() <= budget {
        return text;
    }
    let mut end = budget;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text.get(..end).unwrap_or("")
}

/// Return the body selected by the policy's `denyWith`, if any.
pub(super) fn deny_with_body(violation: Option<&PluginViolation>) -> Option<Bytes> {
    violation
        .map(|v| &v.details)
        .and_then(|d| d.get("http.body"))
        .and_then(serde_json::Value::as_str)
        .map(|body| Bytes::from(body.to_owned().into_bytes()))
}

/// The violation's code and client reason, or the generic deny pair.
fn deny_identity(violation: Option<&PluginViolation>) -> (String, String) {
    violation.map_or_else(
        || ("policy.deny".to_owned(), "access denied".to_owned()),
        |v| (v.code.clone(), client_reason(v).to_owned()),
    )
}

/// Build an HTTP denial, applying `denyWith` overrides from `details`.
/// Unsafe headers are dropped and `VIOLATION_HEADER` is always set.
#[expect(
    clippy::too_many_lines,
    reason = "linear denyWith mapping with per-header validation"
)]
fn deny_with_rejection(
    code: &str,
    details: Option<&std::collections::HashMap<String, serde_json::Value>>,
    default_body: Bytes,
    default_content_type: Option<&str>,
    default_status: u16,
) -> Rejection {
    let status = details
        .and_then(|d| d.get("http.status"))
        .map_or(default_status, |value| {
            value
                .as_u64()
                .and_then(|n| u16::try_from(n).ok())
                .filter(|s| (100..=599).contains(s))
                .unwrap_or(DEFAULT_DENY_STATUS)
        });

    let body = details
        .and_then(|d| d.get("http.body"))
        .and_then(serde_json::Value::as_str)
        .map_or(default_body, |b| Bytes::from(b.to_owned().into_bytes()));

    let deny_with_headers = details
        .and_then(|d| d.get("http.headers"))
        .and_then(serde_json::Value::as_object);

    let mut rejection = Rejection::status(status)
        .with_header(VIOLATION_HEADER, code.to_owned())
        .with_body(body);

    // A body an SDK is expected to parse needs its media type named, but
    // the policy's own header wins if it sets one.
    if let Some(content_type) = default_content_type {
        let overridden = deny_with_headers
            .is_some_and(|headers| headers.keys().any(|name| name.eq_ignore_ascii_case("content-type")));
        if !overridden {
            rejection = rejection.with_header("Content-Type", content_type.to_owned());
        }
    }

    if let Some(headers) = details
        .and_then(|d| d.get("http.headers"))
        .and_then(serde_json::Value::as_object)
    {
        for (name, value) in headers {
            let Some(value) = value.as_str() else { continue };
            // Reject control chars (CR/LF/NUL) to prevent response splitting.
            if header_is_safe(name) && header_is_safe(value) {
                rejection = rejection.with_header(name.clone(), value.to_owned());
            } else {
                tracing::warn!(
                    target: "policy.filter",
                    header = %name,
                    "dropping denyWith header with control characters",
                );
            }
        }
    }
    rejection
}

/// True if a header name/value carries no control characters.
fn header_is_safe(s: &str) -> bool {
    !s.chars().any(char::is_control)
}

// -----------------------------------------------------------------------------
// rate_limit_rejection (limiter deny — real HTTP status)
// -----------------------------------------------------------------------------

/// Statuses a limiter denial may carry; anything else falls back.
const RATE_LIMIT_STATUSES: [u16; 4] = [400, 401, 429, 503];

/// `details` keys a limiter denial may show the client.
const RATE_LIMIT_DETAILS: [&str; 4] = ["limit", "remaining", "retry_after_seconds", "window_seconds"];

/// A check a forwarded header value must pass.
type ValueCheck = fn(&str) -> bool;

/// The draft-03 headers a 429 forwards from `details["http.headers"]`, each
/// with the check its value must pass. Only the engine knows the counter's
/// expiry, so a missing `X-RateLimit-Reset` stays missing.
const RATE_LIMIT_HEADERS: [(&str, ValueCheck); 3] = [
    ("X-RateLimit-Limit", is_quota_policy),
    ("X-RateLimit-Remaining", is_count),
    ("X-RateLimit-Reset", is_count),
];

/// Longest `X-RateLimit-Limit` value forwarded, in bytes.
const MAX_QUOTA_POLICY_LEN: usize = 256;

/// Code, status and client text for a limiter code this filter does not know.
const UNKNOWN_LIMIT: (&str, u16, &str) = ("ratelimit.denied", 503, "request denied by rate limiting");

/// What a limiter denial puts on the wire, built only from fixed text and
/// validated detail fields: limiters run before authentication, so neither
/// the plugin's `reason` nor its other details reach the client.
struct LimitDenial {
    /// Normalized violation code.
    code: &'static str,
    /// Response status.
    status: u16,
    /// Fixed client text for the code.
    message: &'static str,
    /// Allowlisted, validated detail fields.
    fields: serde_json::Map<String, serde_json::Value>,
    /// Validated rate-limit headers, on a 429 only.
    headers: Vec<(&'static str, String)>,
}

impl LimitDenial {
    /// Map `violation` to its wire form.
    fn from_violation(violation: Option<&PluginViolation>) -> Self {
        let (code, declared, message) = violation
            .and_then(|v| known_limit_code(&v.code))
            .unwrap_or(UNKNOWN_LIMIT);
        let details = violation.map(|v| &v.details);
        let status = violation
            .and_then(|v| v.proto_error_code)
            .and_then(|n| u16::try_from(n).ok())
            .filter(|s| RATE_LIMIT_STATUSES.contains(s))
            .or_else(|| {
                details
                    .and_then(|d| d.get("http.status"))
                    .and_then(serde_json::Value::as_u64)
                    .and_then(|n| u16::try_from(n).ok())
                    .filter(|s| RATE_LIMIT_STATUSES.contains(s))
            })
            .unwrap_or(declared);
        let fields = RATE_LIMIT_DETAILS
            .iter()
            .filter_map(|key| {
                let value = details?.get(*key)?.as_u64()?;
                Some(((*key).to_owned(), serde_json::Value::from(value)))
            })
            .collect();
        Self {
            code,
            status,
            message,
            fields,
            headers: rate_limit_headers(details, status),
        }
    }

    /// Seconds for `Retry-After`, only when positive.
    fn retry_after(&self) -> Option<u64> {
        self.fields
            .get("retry_after_seconds")
            .and_then(serde_json::Value::as_u64)
            .filter(|secs| *secs > 0)
    }

    /// A rejection with this denial's status and headers and `body`.
    fn rejection(self, body: &serde_json::Value) -> Rejection {
        let bytes = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
        let mut rejection = Rejection::status(self.status)
            .with_header("Content-Type", "application/json")
            .with_header(VIOLATION_HEADER, self.code)
            .with_body(Bytes::from(bytes));
        if let Some(secs) = self.retry_after() {
            rejection = rejection.with_header("Retry-After", secs.to_string());
        }
        for (name, value) in self.headers {
            rejection = rejection.with_header(name, value);
        }
        if self.status == 401 {
            rejection = rejection.with_header("WWW-Authenticate", "Bearer");
        }
        rejection
    }
}

/// The [`RATE_LIMIT_HEADERS`] a denial with `status` forwards from
/// `details["http.headers"]`, in their canonical spelling.
///
/// Only a 429 carries them. A name is matched without regard to case; one
/// that appears more than once, or whose value fails its check, is dropped.
fn rate_limit_headers(
    details: Option<&std::collections::HashMap<String, serde_json::Value>>,
    status: u16,
) -> Vec<(&'static str, String)> {
    let Some(supplied) = details
        .filter(|_| status == 429)
        .and_then(|d| d.get("http.headers"))
        .and_then(serde_json::Value::as_object)
    else {
        return Vec::new();
    };
    RATE_LIMIT_HEADERS
        .iter()
        .filter_map(|(name, is_valid)| {
            let mut found = supplied.iter().filter(|(key, _)| key.eq_ignore_ascii_case(name));
            let (_, value) = found.next()?;
            let value = value.as_str().filter(|v| found.next().is_none() && is_valid(v));
            if value.is_none() {
                tracing::warn!(target: "policy.filter", header = %name, "dropping invalid rate-limit header");
            }
            Some((*name, value?.to_owned()))
        })
        .collect()
}

/// True for a non-negative integer of plain ASCII digits that fits `u64`.
fn is_count(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) && value.parse::<u64>().is_ok()
}

/// True for a bounded value of visible ASCII and spaces that starts and
/// ends with a visible character.
///
/// Spaces are allowed only inside, as in `2, 2;w=60`: HTTP/2 treats a value
/// with leading or trailing whitespace as malformed (RFC 9113, section 8.2.1).
/// Not parsed against the draft-03 grammar: the value is forwarded as the
/// engine wrote it, and a parameter it adds later must not drop it.
fn is_quota_policy(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_QUOTA_POLICY_LEN
        && !value.starts_with(' ')
        && !value.ends_with(' ')
        && value.bytes().all(|b| matches!(b, b' '..=b'~'))
}

/// `(code, declared status, client text)` for a limiter code Policy documents.
fn known_limit_code(code: &str) -> Option<(&'static str, u16, &'static str)> {
    Some(match code {
        "ratelimit.exceeded" => ("ratelimit.exceeded", 429, "rate limit exceeded"),
        "ratelimit.check_failed" => ("ratelimit.check_failed", 503, "rate limit check failed"),
        "ratelimit.unavailable" => ("ratelimit.unavailable", 503, "rate limiting is unavailable"),
        "ratelimit.no_identity" => ("ratelimit.no_identity", 401, "authentication required"),
        "ratelimit.no_http_method" => ("ratelimit.no_http_method", 400, "request method required"),
        "ratelimit.missing_attribute" => ("ratelimit.missing_attribute", 400, "request attribute missing"),
        "ratelimit.unsupported_attribute" => ("ratelimit.unsupported_attribute", 400, "request attribute unsupported"),
        _ => return None,
    })
}

/// Build the HTTP rejection for a limiter denial.
///
/// The status comes from `proto_error_code`, then `details["http.status"]`,
/// restricted to 400, 401, 429 and 503; otherwise the code's declared status,
/// or 503 for an unknown code. The JSON body carries the normalized code,
/// fixed text and only `retry_after_seconds`, as a non-negative integer. A
/// positive `retry_after_seconds` also sets `Retry-After`, and a 429 carries
/// the valid [`RATE_LIMIT_HEADERS`] the engine supplies.
pub(super) fn rate_limit_rejection(violation: Option<&PluginViolation>) -> Rejection {
    let denial = LimitDenial::from_violation(violation);
    let mut body = denial.fields.clone();
    body.insert("code".to_owned(), denial.code.into());
    body.insert("message".to_owned(), denial.message.into());
    denial.rejection(&serde_json::Value::Object(body))
}

/// [`rate_limit_rejection`] as a JSON-RPC error envelope that keeps the
/// request `id`, still under the denial's real HTTP status.
///
/// [`rate_limit_rejection`]: rate_limit_rejection
pub(super) fn rate_limit_json_rpc_rejection(
    violation: Option<&PluginViolation>,
    request_id: &serde_json::Value,
) -> Rejection {
    let denial = LimitDenial::from_violation(violation);
    let mut data = denial.fields.clone();
    data.insert("violation".to_owned(), denial.code.into());
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {
            "code": GATEWAY_DENIED_CODE,
            "message": denial.message,
            "data": serde_json::Value::Object(data),
        }
    });
    denial.rejection(&body)
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::unwrap_used, clippy::indexing_slicing, reason = "tests")]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn envelope(v: &PluginViolation) -> serde_json::Value {
        let bytes = json_rpc_error_envelope_bytes(Some(v), &serde_json::json!(1));
        serde_json::from_slice(&bytes).unwrap()
    }

    #[test]
    fn plain_violation_uses_default_deny_code() {
        let v = PluginViolation::new("apl.policy", "denied");
        let env = envelope(&v);
        assert_eq!(env["error"]["code"], GATEWAY_DENIED_CODE);
        assert_eq!(env["error"]["data"]["violation"], "apl.policy");
    }

    #[test]
    fn pending_violation_surfaces_proto_code_and_details() {
        let mut details = HashMap::new();
        details.insert("elicitation_id".to_owned(), serde_json::json!("elic-7"));
        details.insert("approver".to_owned(), serde_json::json!("alice"));
        let v = PluginViolation::new("elicitation.pending", "awaiting approval")
            .with_proto_error_code(-32120)
            .with_details(details);
        let env = envelope(&v);
        assert_eq!(
            env["error"]["code"], -32120,
            "pending code must reach the wire, not collapse to the generic deny code",
        );
        assert_eq!(
            env["error"]["data"]["elicitation_id"], "elic-7",
            "elicitation bundle must ride in `data` so the client can retry",
        );
        assert_eq!(
            env["error"]["data"]["approver"], "alice",
            "every `details` entry must reach `data`",
        );
        assert_eq!(
            env["error"]["data"]["violation"], "elicitation.pending",
            "canonical violation code must survive alongside the details",
        );
    }

    #[test]
    fn details_cannot_shadow_the_canonical_violation_key() {
        let mut details = HashMap::new();
        details.insert("violation".to_owned(), serde_json::json!("attacker-supplied"));
        let v = PluginViolation::new("apl.policy", "denied").with_details(details);
        let env = envelope(&v);
        assert_eq!(env["error"]["data"]["violation"], "apl.policy");
    }

    // -----------------------------------------------------------------------
    // Internal failure reasons
    // -----------------------------------------------------------------------

    /// Failures whose engine reasons name internal endpoints or peers.
    fn internal_failures() -> Vec<PluginViolation> {
        let leaky = "token exchange to https://keycloak.internal:8443/t never reached the IdP: \
                     circuit open for peer 10.0.0.1:443";
        let details = HashMap::from([("endpoint".to_owned(), serde_json::json!("https://keycloak.internal"))]);
        [
            "delegation.idp_unreachable",
            "delegation.egress_denied",
            "elicitation.op_unreachable",
            "metadata.timeout",
            "auth.jwks_unavailable",
            "auth.introspection_unavailable",
            "auth.resolver_unavailable",
            "credential.secret_unavailable",
            "session.load_failed",
            "plugin:audit",
            "pdp:Opa",
        ]
        .into_iter()
        .map(|code| PluginViolation::new(code, leaky).with_details(details.clone()))
        .collect()
    }

    /// Every client-facing rendering of `v`: bodies and header values.
    fn client_views(v: &PluginViolation) -> Vec<String> {
        let rejections = [
            auth_rejection(Some(v)),
            json_rpc_error_rejection(Some(v), &serde_json::json!(1)),
            http_authz_rejection(Some(v)),
            llm_deny_rejection(Some(v)),
        ];
        let mut views: Vec<String> = rejections
            .iter()
            .map(|r| {
                format!(
                    "{:?} {}",
                    r.headers,
                    String::from_utf8_lossy(r.body.as_deref().unwrap_or_default())
                )
            })
            .collect();
        views.push(String::from_utf8_lossy(&llm_error_envelope_bytes_within(Some(v), 64)).into_owned());
        views
    }

    #[test]
    fn internal_failure_reasons_are_withheld_from_clients() {
        for v in internal_failures() {
            for view in client_views(&v) {
                assert!(
                    !view.contains("keycloak.internal") && !view.contains("10.0.0.1"),
                    "{}: internal detail reached the client: {view}",
                    v.code
                );
            }
        }
    }

    #[test]
    fn internal_failures_keep_their_violation_code() {
        for v in internal_failures() {
            let env = envelope(&v);
            assert_eq!(env["error"]["data"]["violation"], v.code.as_str());
            assert_eq!(env["error"]["code"], GATEWAY_DENIED_CODE);
            assert!(!env["error"]["message"].as_str().unwrap().is_empty());
            let auth = auth_rejection(Some(&v));
            assert_eq!(header(&auth, VIOLATION_HEADER), Some(v.code.as_str()));
            let body = String::from_utf8(auth.body.unwrap().to_vec()).unwrap();
            assert!(body.starts_with(&format!("{}: ", v.code)), "{body}");
            assert_eq!(llm_envelope_json(Some(&v))["error"]["code"], v.code.as_str());
            let http = http_authz_rejection(Some(&v));
            assert_eq!(header(&http, VIOLATION_HEADER), Some(v.code.as_str()));
        }
    }

    #[test]
    fn policy_authored_reasons_reach_clients_unchanged() {
        for code in [
            "role.hr_required",
            "route.pre_invocation[0]",
            "cel.policy",
            "apl.policy",
            "pii.detected",
        ] {
            let v = PluginViolation::new(code, "only HR may read salaries");
            assert_eq!(envelope(&v)["error"]["message"], "only HR may read salaries", "{code}");
            assert_eq!(
                llm_envelope_json(Some(&v))["error"]["message"],
                "only HR may read salaries"
            );
            let http = http_authz_rejection(Some(&v));
            assert_eq!(
                http.body.as_deref(),
                Some(format!("{code}: only HR may read salaries").as_bytes())
            );
        }
    }

    #[test]
    fn a_retry_signal_keeps_its_bundle_but_not_an_internal_reason() {
        let details = HashMap::from([("elicitation_id".to_owned(), serde_json::json!("e-9"))]);
        let v = PluginViolation::new(
            "elicitation.store_unavailable",
            "elicitation lookup failed: redis://valkey.internal:6379 refused",
        )
        .with_proto_error_code(-32122)
        .with_details(details);
        let env = envelope(&v);
        assert_eq!(env["error"]["code"], -32122);
        assert_eq!(env["error"]["data"]["elicitation_id"], "e-9");
        assert!(!env.to_string().contains("valkey.internal"), "{env}");
    }

    #[test]
    fn a_policy_deny_with_body_still_applies_to_an_internal_failure() {
        let details = HashMap::from([
            ("http.status".to_owned(), serde_json::json!(503)),
            ("http.body".to_owned(), serde_json::json!("try later")),
        ]);
        let v = PluginViolation::new("session.load_failed", "valkey.internal down").with_details(details);
        let rejection = http_authz_rejection(Some(&v));
        assert_eq!(rejection.status, 503);
        assert_eq!(rejection.body.as_deref(), Some(b"try later".as_slice()));
    }

    // -----------------------------------------------------------------------
    // Inference envelope
    // -----------------------------------------------------------------------

    fn llm_envelope_json(v: Option<&PluginViolation>) -> serde_json::Value {
        serde_json::from_slice(&llm_error_envelope_bytes(v)).unwrap()
    }

    #[test]
    fn llm_envelope_carries_the_violation() {
        let v = PluginViolation::new("model_not_allowed", "model is not permitted");
        let env = llm_envelope_json(Some(&v));
        assert_eq!(env["error"]["message"], "model is not permitted");
        assert_eq!(env["error"]["type"], "policy_violation");
        assert_eq!(env["error"]["code"], "model_not_allowed");
        assert!(env["error"].get("details").is_none());
    }

    #[test]
    fn llm_envelope_without_a_violation_still_denies() {
        let env = llm_envelope_json(None);
        assert_eq!(env["error"]["code"], "policy.deny");
        assert_eq!(env["error"]["type"], "policy_violation");
        assert_eq!(env["error"]["message"], "access denied");
    }

    #[test]
    fn llm_envelope_carries_the_approval_bundle_for_each_approval_signal() {
        for code in [
            ELICITATION_PENDING_CODE,
            ELICITATION_APPROVED_CODE,
            ELICITATION_UNAVAILABLE_CODE,
        ] {
            let violation = PluginViolation::new("elicitation.test", "approval signal")
                .with_proto_error_code(code)
                .with_details(HashMap::from([("elicitation_id".to_owned(), serde_json::json!("e-1"))]));
            let env = llm_envelope_json(Some(&violation));
            assert_eq!(env["error"]["type"], "policy_pending", "{code}");
            assert_eq!(env["error"]["details"]["elicitation_id"], "e-1", "{code}");
        }
    }

    #[test]
    fn llm_explicit_denial_status_overrides_quota_status() {
        let violation = PluginViolation::new("quota.exhausted", "token budget exhausted")
            .with_proto_error_code(429)
            .with_details(HashMap::from([
                ("http.status".to_owned(), serde_json::json!(503)),
                ("http.body".to_owned(), serde_json::json!("try later")),
                ("http.headers".to_owned(), serde_json::json!({"Retry-After": "30"})),
            ]));
        let rejection = llm_deny_rejection(Some(&violation));
        assert_eq!(rejection.status, 503);
        assert_eq!(rejection.body, Some(Bytes::from_static(b"try later")));
        assert_eq!(header(&rejection, "Retry-After"), Some("30"));
    }

    #[test]
    fn llm_invalid_explicit_denial_status_falls_back_to_forbidden() {
        for invalid in [
            serde_json::json!(700),
            serde_json::json!("429"),
            serde_json::Value::Null,
        ] {
            let violation = PluginViolation::new("quota.exhausted", "token budget exhausted")
                .with_proto_error_code(429)
                .with_details(HashMap::from([("http.status".to_owned(), invalid)]));
            assert_eq!(llm_deny_rejection(Some(&violation)).status, 403);
        }
    }

    #[test]
    fn llm_absent_or_unrecognized_http_status_falls_back_to_forbidden() {
        assert_eq!(llm_deny_rejection(None).status, 403);
        for (code, proto_error) in [
            ("quota.exhausted", None),
            ("quota.exhausted", Some(200)),
            ("quota.exhausted", Some(503)),
            ("rpc.application_error", Some(429)),
            ("rpc.internal_error", Some(-32603)),
            ("elicitation.pending", Some(ELICITATION_PENDING_CODE)),
        ] {
            let mut violation = PluginViolation::new(code, "denied");
            violation.proto_error_code = proto_error;
            assert_eq!(llm_deny_rejection(Some(&violation)).status, 403, "{code}");
        }
    }

    #[test]
    fn llm_quota_status_does_not_change_generic_denial_statuses() {
        let violation = PluginViolation::new("quota.exhausted", "token budget exhausted").with_proto_error_code(429);
        assert_eq!(llm_deny_rejection(Some(&violation)).status, 429);
        assert_eq!(http_authz_rejection(Some(&violation)).status, 403);
        assert_eq!(
            json_rpc_error_rejection(Some(&violation), &serde_json::json!(1)).status,
            200
        );
    }

    #[test]
    fn a_fitting_envelope_is_returned_whole() {
        let v = PluginViolation::new("model_not_allowed", "model is not permitted");
        let full = llm_error_envelope_bytes(Some(&v));
        assert_eq!(llm_error_envelope_bytes_within(Some(&v), full.len()), full);
    }

    #[test]
    fn an_oversized_envelope_sheds_its_details_first() {
        let mut details = HashMap::new();
        details.insert("padding".to_owned(), serde_json::json!("x".repeat(200)));
        let mut v = PluginViolation::new("approval.pending", "awaiting approval");
        v.details = details;
        v.proto_error_code = Some(-32120);

        let bare = llm_error_envelope_bytes_within(Some(&v), 120);
        let env: serde_json::Value = serde_json::from_slice(&bare).unwrap();
        assert!(bare.len() <= 120);
        assert!(env["error"].get("details").is_none(), "details are dropped first");
        assert_eq!(
            env["error"]["message"], "awaiting approval",
            "the message survives while it fits",
        );
    }

    #[test]
    fn shortened_denials_preserve_the_error_type() {
        for (code, kind) in [(429, "policy_violation"), (ELICITATION_PENDING_CODE, "policy_pending")] {
            let violation = PluginViolation::new("inference.denied", "x".repeat(200)).with_proto_error_code(code);
            let fitted = llm_error_envelope_bytes_within(Some(&violation), 120);
            assert!(fitted.len() <= 120);
            let env: serde_json::Value = serde_json::from_slice(&fitted).unwrap();
            let message = env["error"]["message"].as_str().unwrap();
            assert!(!message.is_empty() && message.len() < 200);
            assert_eq!(env["error"]["type"], kind, "{code}");
        }
    }

    #[test]
    fn a_tighter_budget_truncates_the_message() {
        let v = PluginViolation::new("c", "m".repeat(200));
        let fitted = llm_error_envelope_bytes_within(Some(&v), 80);
        let env: serde_json::Value = serde_json::from_slice(&fitted).unwrap();
        assert!(fitted.len() <= 80);
        let message = env["error"]["message"].as_str().unwrap();
        assert!(!message.is_empty() && message.len() < 200, "got {message:?}");
    }

    #[test]
    fn an_escapable_message_still_uses_the_truncation_tier() {
        // Quotes double in length once serialized, so a budget taken from raw
        // bytes overshoots. The tier must retry rather than fall through.
        let v = PluginViolation::new("c", r#"he said "no" "#.repeat(20));
        let fitted = llm_error_envelope_bytes_within(Some(&v), 90);
        let env: serde_json::Value = serde_json::from_slice(&fitted).unwrap();
        assert!(fitted.len() <= 90);
        assert!(
            !env["error"]["message"].as_str().unwrap().is_empty(),
            "escaping must not collapse this to the code-only tier; got {env:?}",
        );
    }

    #[test]
    fn a_budget_too_small_for_a_message_keeps_the_code() {
        let v = PluginViolation::new("model_not_allowed", "m".repeat(200));
        let fitted = llm_error_envelope_bytes_within(Some(&v), 45);
        let env: serde_json::Value = serde_json::from_slice(&fitted).unwrap();
        assert!(fitted.len() <= 45);
        assert_eq!(env["error"]["code"], "model_not_allowed");
    }

    #[test]
    fn a_tiny_budget_still_yields_parseable_json() {
        let v = PluginViolation::new("model_not_allowed", "denied");
        for max_len in [2, 3, 10] {
            let fitted = llm_error_envelope_bytes_within(Some(&v), max_len);
            assert!(fitted.len() <= max_len, "budget {max_len}");
            assert!(
                serde_json::from_slice::<serde_json::Value>(&fitted).is_ok(),
                "budget {max_len} must stay parseable; got {fitted:?}",
            );
        }
    }

    #[test]
    fn a_budget_below_the_empty_object_yields_nothing() {
        let v = PluginViolation::new("c", "denied");
        for max_len in [0, 1] {
            assert!(
                llm_error_envelope_bytes_within(Some(&v), max_len).is_empty(),
                "budget {max_len} cannot hold even `{{}}`",
            );
        }
    }

    #[test]
    fn truncation_respects_multi_byte_boundaries() {
        // Three bytes per character, so every odd budget lands mid-character.
        let text = "日本語テキスト";
        for budget in 0..=text.len() {
            let cut = truncate_on_char_boundary(text, budget);
            assert!(cut.len() <= budget, "budget {budget} produced {cut:?}");
            assert!(text.starts_with(cut), "budget {budget} produced {cut:?}");
        }
        assert_eq!(truncate_on_char_boundary(text, 0), "");
        assert_eq!(truncate_on_char_boundary(text, 4), "日");
        assert_eq!(truncate_on_char_boundary(text, text.len()), text);
    }

    /// A limiter violation carrying `status` and `details`.
    fn limit_violation(code: &str, status: Option<i64>, details: serde_json::Value) -> PluginViolation {
        let details: HashMap<String, serde_json::Value> = serde_json::from_value(details).unwrap();
        let v = PluginViolation::new(code, "SENTINEL-REASON").with_details(details);
        match status {
            Some(status) => v.with_proto_error_code(status),
            None => v,
        }
    }

    /// The header `name`'s value, if present.
    fn header<'r>(rejection: &'r Rejection, name: &str) -> Option<&'r str> {
        rejection
            .headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    /// The rejection's body as JSON.
    fn body_json(rejection: &Rejection) -> serde_json::Value {
        serde_json::from_slice(rejection.body.as_ref().unwrap()).unwrap()
    }

    #[test]
    fn exceeded_limit_maps_to_429_with_retry_after_and_only_allowlisted_fields() {
        let v = limit_violation(
            "ratelimit.exceeded",
            Some(429),
            serde_json::json!({
                "http.status": 429, "limit": 2, "remaining": 0, "retry_after_seconds": 7,
                "window_seconds": 60, "namespace": "SENTINEL-NS", "limit_name": "SENTINEL-NAME"
            }),
        );
        let rejection = rate_limit_rejection(Some(&v));
        assert_eq!(rejection.status, 429);
        assert_eq!(header(&rejection, "Retry-After"), Some("7"));
        assert_eq!(header(&rejection, VIOLATION_HEADER), Some("ratelimit.exceeded"));
        let body = body_json(&rejection);
        let mut keys: Vec<_> = body.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        assert_eq!(
            keys,
            [
                "code",
                "limit",
                "message",
                "remaining",
                "retry_after_seconds",
                "window_seconds"
            ]
        );
        assert_eq!(body["limit"], 2);
        let wire = format!("{:?} {}", rejection.headers, body);
        assert!(!wire.contains("SENTINEL"), "plugin text leaked: {wire}");
    }

    #[test]
    fn each_known_code_falls_back_to_its_declared_status() {
        for (code, status) in [
            ("ratelimit.check_failed", 503),
            ("ratelimit.unavailable", 503),
            ("ratelimit.no_identity", 401),
            ("ratelimit.no_http_method", 400),
            ("ratelimit.missing_attribute", 400),
            ("ratelimit.unsupported_attribute", 400),
        ] {
            let v = limit_violation(code, None, serde_json::json!({}));
            let rejection = rate_limit_rejection(Some(&v));
            assert_eq!(rejection.status, status, "{code}");
            assert!(header(&rejection, "Retry-After").is_none(), "{code}");
            assert_eq!(body_json(&rejection)["code"], code);
        }
    }

    #[test]
    fn status_falls_back_to_details_then_to_the_declared_status() {
        let from_details = limit_violation("ratelimit.exceeded", None, serde_json::json!({"http.status": 503}));
        assert_eq!(rate_limit_rejection(Some(&from_details)).status, 503);
        let bad = limit_violation(
            "ratelimit.exceeded",
            Some(200),
            serde_json::json!({"http.status": "429", "retry_after_seconds": -3, "limit": "SENTINEL"}),
        );
        let rejection = rate_limit_rejection(Some(&bad));
        assert_eq!(rejection.status, 429, "an unlisted status falls back to the code's");
        assert!(header(&rejection, "Retry-After").is_none());
        let body = body_json(&rejection);
        assert!(body.get("limit").is_none() && body.get("retry_after_seconds").is_none());
        let zero = limit_violation(
            "ratelimit.exceeded",
            Some(429),
            serde_json::json!({"retry_after_seconds": 0}),
        );
        assert!(header(&rate_limit_rejection(Some(&zero)), "Retry-After").is_none());
    }

    #[test]
    fn unknown_limiter_code_gets_a_generic_503() {
        let v = limit_violation("SENTINEL-CODE", Some(418), serde_json::json!({}));
        let rejection = rate_limit_rejection(Some(&v));
        assert_eq!(rejection.status, 503);
        assert_eq!(header(&rejection, VIOLATION_HEADER), Some("ratelimit.denied"));
        assert!(!format!("{:?}", rejection.body).contains("SENTINEL"));
        assert_eq!(rate_limit_rejection(None).status, 503);
    }

    #[test]
    fn json_rpc_limit_denial_keeps_the_id_and_the_real_status() {
        let v = limit_violation(
            "ratelimit.exceeded",
            Some(429),
            serde_json::json!({"retry_after_seconds": 3, "secret": "SENTINEL"}),
        );
        let rejection = rate_limit_json_rpc_rejection(Some(&v), &serde_json::json!("req-9"));
        assert_eq!(rejection.status, 429);
        assert_eq!(header(&rejection, "Retry-After"), Some("3"));
        let body = body_json(&rejection);
        assert_eq!(body["id"], "req-9");
        assert_eq!(body["error"]["data"]["violation"], "ratelimit.exceeded");
        assert!(!body.to_string().contains("SENTINEL"));
    }

    /// A 429 `ratelimit.exceeded` violation carrying `headers` as
    /// `details["http.headers"]` next to the counter details.
    fn exceeded_with_headers(headers: serde_json::Value) -> PluginViolation {
        let mut details = serde_json::json!({
            "http.status": 429, "limit": 2, "remaining": 0, "retry_after_seconds": 7, "window_seconds": 60
        });
        details["http.headers"] = headers;
        limit_violation("ratelimit.exceeded", Some(429), details)
    }

    /// Every `X-RateLimit-*` header on `rejection`, as `(name, value)`.
    fn rate_limit_headers(rejection: &Rejection) -> Vec<(&str, &str)> {
        rejection
            .headers
            .iter()
            .filter(|(name, _)| name.to_ascii_lowercase().starts_with("x-ratelimit-"))
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect()
    }

    #[test]
    fn exceeded_limit_forwards_the_rate_limit_headers_ppe_supplies() {
        let v = exceeded_with_headers(serde_json::json!({
            "X-RateLimit-Limit": "2, 2;w=60",
            "X-RateLimit-Remaining": "0",
            "X-RateLimit-Reset": "42"
        }));
        let rejection = rate_limit_rejection(Some(&v));
        assert_eq!(
            rate_limit_headers(&rejection),
            [
                ("X-RateLimit-Limit", "2, 2;w=60"),
                ("X-RateLimit-Remaining", "0"),
                ("X-RateLimit-Reset", "42"),
            ]
        );
        assert_eq!(header(&rejection, "Retry-After"), Some("7"), "Retry-After is unchanged");
    }

    #[test]
    fn a_missing_reset_is_not_invented() {
        let v = exceeded_with_headers(serde_json::json!({
            "X-RateLimit-Limit": "2, 2;w=60",
            "X-RateLimit-Remaining": "0"
        }));
        let rejection = rate_limit_rejection(Some(&v));
        assert_eq!(
            rate_limit_headers(&rejection),
            [("X-RateLimit-Limit", "2, 2;w=60"), ("X-RateLimit-Remaining", "0")],
            "window_seconds is never turned into a reset"
        );
    }

    #[test]
    fn a_multi_counter_limit_is_forwarded_unchanged() {
        let v = exceeded_with_headers(serde_json::json!({"X-RateLimit-Limit": "1, 1;w=60, 2;w=60"}));
        let rejection = rate_limit_rejection(Some(&v));
        assert_eq!(header(&rejection, "X-RateLimit-Limit"), Some("1, 1;w=60, 2;w=60"));
    }

    #[test]
    fn malformed_rate_limit_values_are_dropped() {
        for (name, value) in [
            ("X-RateLimit-Remaining", serde_json::json!(0)),
            ("X-RateLimit-Remaining", serde_json::json!("-1")),
            ("X-RateLimit-Remaining", serde_json::json!("1.5")),
            ("X-RateLimit-Remaining", serde_json::json!("")),
            ("X-RateLimit-Reset", serde_json::json!(" 5")),
            ("X-RateLimit-Reset", serde_json::json!("99999999999999999999999")),
            ("X-RateLimit-Limit", serde_json::json!("")),
            ("X-RateLimit-Limit", serde_json::json!(" 2, 2;w=60")),
            ("X-RateLimit-Limit", serde_json::json!("2, 2;w=60 ")),
            ("X-RateLimit-Limit", serde_json::json!(" ")),
            ("X-RateLimit-Limit", serde_json::json!("2\r\nSet-Cookie: a=b")),
            ("X-RateLimit-Limit", serde_json::json!("2;w=60\u{7f}")),
            ("X-RateLimit-Limit", serde_json::json!("ünïcode")),
            ("X-RateLimit-Limit", serde_json::json!("1".repeat(257))),
            ("X-RateLimit-Limit", serde_json::json!(["2"])),
        ] {
            let v = exceeded_with_headers(serde_json::json!({ name: value.clone() }));
            let rejection = rate_limit_rejection(Some(&v));
            assert!(
                rate_limit_headers(&rejection).is_empty(),
                "{name}: {value} was forwarded"
            );
        }
        let longest = "1".repeat(256);
        let v = exceeded_with_headers(serde_json::json!({"X-RateLimit-Limit": longest}));
        assert_eq!(
            header(&rate_limit_rejection(Some(&v)), "X-RateLimit-Limit"),
            Some(longest.as_str())
        );
    }

    #[test]
    fn only_the_three_rate_limit_names_are_forwarded_in_canonical_case() {
        let v = exceeded_with_headers(serde_json::json!({
            "x-ratelimit-remaining": "0",
            "Set-Cookie": "SENTINEL=1",
            "Location": "https://SENTINEL.example",
            "X-RateLimit-Foo": "SENTINEL",
            "WWW-Authenticate": "SENTINEL"
        }));
        let rejection = rate_limit_rejection(Some(&v));
        assert_eq!(rate_limit_headers(&rejection), [("X-RateLimit-Remaining", "0")]);
        let wire = format!("{:?}", rejection.headers);
        assert!(!wire.contains("SENTINEL"), "an unlisted header leaked: {wire}");
    }

    #[test]
    fn a_name_sent_twice_in_different_case_is_dropped() {
        let v = exceeded_with_headers(serde_json::json!({
            "X-RateLimit-Remaining": "0",
            "x-ratelimit-remaining": "5",
            "X-RateLimit-Reset": "42"
        }));
        let rejection = rate_limit_rejection(Some(&v));
        assert_eq!(rate_limit_headers(&rejection), [("X-RateLimit-Reset", "42")]);
    }

    #[test]
    fn only_a_429_carries_rate_limit_headers() {
        let headers = serde_json::json!({"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "42"});
        for (code, status) in [
            ("ratelimit.check_failed", 503),
            ("ratelimit.no_identity", 401),
            ("ratelimit.missing_attribute", 400),
            ("ratelimit.exceeded", 503),
        ] {
            let v = limit_violation(
                code,
                Some(status),
                serde_json::json!({ "http.headers": headers.clone() }),
            );
            let rejection = rate_limit_rejection(Some(&v));
            assert_eq!(rejection.status, u16::try_from(status).unwrap(), "{code}");
            assert!(rate_limit_headers(&rejection).is_empty(), "{code} {status}");
        }
    }

    #[test]
    fn denial_bodies_carry_the_counter_details() {
        let without_headers = limit_violation(
            "ratelimit.exceeded",
            Some(429),
            serde_json::json!({"limit": 2, "remaining": 0, "retry_after_seconds": 7, "window_seconds": 60}),
        );
        let with_headers = exceeded_with_headers(serde_json::json!({"X-RateLimit-Remaining": "0"}));
        for v in [without_headers, with_headers] {
            let http = body_json(&rate_limit_rejection(Some(&v)));
            let data =
                body_json(&rate_limit_json_rpc_rejection(Some(&v), &serde_json::json!(1)))["error"]["data"].clone();
            for body in [&http, &data] {
                assert_eq!(body["limit"], 2, "{body}");
                assert_eq!(body["remaining"], 0, "{body}");
                assert_eq!(body["window_seconds"], 60, "{body}");
                assert_eq!(body["retry_after_seconds"], 7, "{body}");
            }
        }
    }

    #[test]
    fn json_rpc_limit_denial_carries_the_rate_limit_headers() {
        let v = exceeded_with_headers(serde_json::json!({
            "X-RateLimit-Limit": "2, 2;w=60",
            "X-RateLimit-Remaining": "0",
            "X-RateLimit-Reset": "42"
        }));
        let rejection = rate_limit_json_rpc_rejection(Some(&v), &serde_json::json!("req-1"));
        assert_eq!(rejection.status, 429);
        assert_eq!(rate_limit_headers(&rejection).len(), 3);
        assert_eq!(body_json(&rejection)["id"], "req-1");
    }
}
