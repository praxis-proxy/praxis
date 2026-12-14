// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! `PolicyFilter` — embeds the policy engine in-process to resolve and
//! validate identity, evaluate policy routes, optionally mint delegated
//! credentials, run the host plugins a policy names, emit audit records,
//! and optionally rewrite request/response bodies.

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use async_trait::async_trait;
use bytes::Bytes;
use ppe::{
    CredentialPlan,
    praxis_policy_core::{
        assertions::Direction,
        cmf::{
            CmfHook, Message, MessagePayload, Role,
            constants::{
                ENTITY_HTTP, ENTITY_LLM, ENTITY_NAME_GLOBAL, HOOK_CMF_LLM_INPUT, HOOK_CMF_LLM_OUTPUT,
                HOOK_CMF_PROMPT_POST_INVOKE, HOOK_CMF_PROMPT_PRE_INVOKE, HOOK_CMF_RESOURCE_POST_FETCH,
                HOOK_CMF_RESOURCE_PRE_FETCH, HOOK_CMF_TOOL_POST_INVOKE, HOOK_CMF_TOOL_PRE_INVOKE,
            },
        },
        config::{PolicyConfig, PolicyGroup, RouteEntry, route_bundle_names, route_entity_identity},
        context::PluginContextTable,
        delegation::HOOK_TOKEN_DELEGATE,
        engine::PolicyEngine,
        error::{PluginError, PluginViolation},
        executor::PipelineResult,
        extensions::{
            CompletionExtension, Credential, LLMExtension, LlmRequestDocument, MetaExtension, ProvenanceExtension,
            http::SecretHeaderProvenance,
        },
        hooks::{Extensions, HookTypeDef},
        http_hook::{HOOK_HTTP_REQUEST, HOOK_HTTP_RESPONSE, HttpHook, HttpPayload},
        identity::{HOOK_IDENTITY_RESOLVE, IdentityHook, IdentityPayload, TokenSource},
        ratelimit_hook::{
            HOOK_RATELIMIT_LLM_INPUT, HOOK_RATELIMIT_LLM_OUTPUT, HOOK_RATELIMIT_POST_IDENTITY,
            HOOK_RATELIMIT_PRE_IDENTITY,
        },
    },
    extensions::{ClientExtension, MCPExtension, SubjectExtension, ToolMetadata, WorkloadIdentity},
};
use praxis_core::{connectivity::CidrRange, subrequest::SubRequestConnector};

use super::{
    assertions::{
        GovernedNames, apply_request_assertions, apply_response_assertions, remove_governed_request_headers,
        snapshot_response_headers, unreachable_response_levels,
    },
    common_message_format::{entity_for_protocol_method, entity_for_protocol_method_post, mcp_entity_extension},
    config::{BodyAccessMode, PolicyFilterConfig, PolicyMode},
    construction::{
        FILE_SECRET_KIND, engine_error, head_identity_blocker, parse_trusted_proxies, refuse_fips_blockers,
        refuse_forwarded_query_credentials, require_dpop_external_base_url, require_file_secret_base_dir,
    },
    context::{PolicyResponseContext, PolicyResponseOutput},
    credential_echo,
    dpop_replay::DpopReplay,
    error::{
        VIOLATION_HEADER, auth_rejection, deny_with_body, json_rpc_error_envelope_bytes, json_rpc_error_rejection,
        llm_deny_rejection, llm_error_envelope_bytes_within, rate_limit_json_rpc_rejection, rate_limit_rejection,
    },
    host_plugins::PolicyPluginFactoryFn,
    json_rpc::{
        ParsedEnvelope, build_content_for_method, build_response_content_for_method, reserialize_json_rpc_body,
        reserialize_json_rpc_response_body, uninspectable_reason,
    },
    llm::{ParsedLlmRequest, ParsedLlmResponse, request_message, response_message},
    request_facts::{RequestFacts, RequestView},
    request_headers,
    request_state::{InferenceResponseKind, MetadataResponseDispatch, RequestState, state, state_mut},
    response_rules::{StreamResponsePolicy, metadata_only_policy, stream_response_policy},
    routed_credential::{self, CredentialContract, Refusal, ReplyFormat},
    secret_providers::secret_provider_registry,
    secret_refresh::SecretRefresher,
    transport::PolicyHttpTransport,
};
use crate::{
    AuthenticatedIdentity, FilterAction, FilterError, FilterMetadata, Rejection,
    body::{BodyAccess, BodyMode},
    extensions::{AuthorizedMcpTool, InferenceResponseHead, PreparedMcpTool},
    factory::parse_filter_config,
    filter::{HttpFilter, HttpFilterContext},
};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Empty request body used for parsing bodyless requests.
static EMPTY_BODY: Bytes = Bytes::new();

/// Extra wait past `init_timeout_secs` before giving up on the init thread.
const INIT_JOIN_GRACE: std::time::Duration = std::time::Duration::from_millis(500);

/// Detached initializations per policy and engine before new builds are refused.
const MAX_UNFINISHED_INITS: usize = 4;

/// Detached initialization threads across all policies, a ceiling on what
/// many distinct stalled policies can leave behind.
const MAX_UNFINISHED_INITS_TOTAL: usize = 32;

/// Engine handler budgets one response dispatch may use. The engine bounds
/// each handler by `engine_settings.plugin_timeout`, so a single budget would
/// cut short a hook that runs a second handler after the first.
const HANDLER_BUDGETS_PER_DISPATCH: u32 = 2;

/// Floor for the dispatch bound, so a `plugin_timeout` of zero leaves the
/// engine time to report its own timeout instead of failing every response.
const MIN_RESPONSE_DISPATCH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1); // 1 s

/// JSON-RPC 2.0 error code for a request object that is not valid.
const JSON_RPC_INVALID_REQUEST: i64 = -32_600;

/// Detached initialization threads that have not exited, in total and per
/// policy key.
struct InitCounts {
    /// All detached threads.
    total: usize,
    /// Detached threads per policy key.
    per_policy: std::collections::BTreeMap<u64, usize>,
}

impl InitCounts {
    /// No detached threads.
    const fn new() -> Self {
        Self {
            total: 0,
            per_policy: std::collections::BTreeMap::new(),
        }
    }
}

/// Detached initialization counts across policies and engines.
static UNFINISHED_INITS: std::sync::Mutex<InitCounts> = std::sync::Mutex::new(InitCounts::new());

/// The bound for one response-phase dispatch, given the engine's per-handler
/// timeout in seconds.
fn response_dispatch_timeout(plugin_timeout_secs: u64) -> std::time::Duration {
    std::time::Duration::from_secs(plugin_timeout_secs)
        .saturating_mul(HANDLER_BUDGETS_PER_DISPATCH)
        .max(MIN_RESPONSE_DISPATCH_TIMEOUT)
}

/// Initialization admission key for a policy's source, original contents and engine.
fn init_key(source: &str, yaml: &str, engine: &str) -> u64 {
    use std::hash::{Hash as _, Hasher as _};
    // Use the original contents for derived engines too, so a comment-only
    // edit gives every engine a fresh admission key.
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    (source, yaml, engine).hash(&mut hasher);
    hasher.finish()
}

/// A ticket for one initialization counted under `key`, or the refusal when
/// too many earlier ones are still blocked.
fn admit_init(key: u64) -> Result<InitTicket, FilterError> {
    InitTicket::admit(&UNFINISHED_INITS, key, MAX_UNFINISHED_INITS, MAX_UNFINISHED_INITS_TOTAL).ok_or_else(|| {
        format!(
            "policy: {MAX_UNFINISHED_INITS} earlier initializations are still blocked, \
             for example reading a file on a stalled mount; not starting another"
        )
        .into()
    })
}

/// Where one initialization thread is in its life.
#[derive(Clone, Copy, PartialEq, Eq)]
enum InitState {
    /// Running, and its caller is waiting.
    Running,
    /// Running after its caller gave up waiting.
    Detached,
    /// Exited.
    Done,
}

/// Lock `mutex`, recovering the value if a holder panicked.
fn lock<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// One initialization thread's lifecycle, shared by the caller and the thread.
struct InitTicket {
    /// The initialization thread's lifecycle state.
    state: Arc<std::sync::Mutex<InitState>>,
    /// Detached threads that have not exited.
    detached: &'static std::sync::Mutex<InitCounts>,
    /// The policy key the thread is counted under once detached.
    key: u64,
}

impl InitTicket {
    /// A ticket for a new thread of the policy `key`, or `None` when `max`
    /// detached threads of that policy, or `total_max` in all, are still
    /// running.
    fn admit(detached: &'static std::sync::Mutex<InitCounts>, key: u64, max: usize, total_max: usize) -> Option<Self> {
        // Count only detached threads, so overlapping healthy builds remain
        // admissible. Builds already running can detach after the cap is reached.
        let counts = lock(detached);
        let open = counts.total < total_max && counts.per_policy.get(&key).copied().unwrap_or(0) < max;
        drop(counts);
        open.then(|| Self {
            state: Arc::new(std::sync::Mutex::new(InitState::Running)),
            detached,
            key,
        })
    }

    /// The guard the thread holds until it exits.
    fn exit_guard(&self) -> InitExit {
        InitExit {
            state: Arc::clone(&self.state),
            detached: self.detached,
            key: self.key,
        }
    }

    /// Record that the caller stopped waiting; counts only if still running.
    #[expect(
        clippy::significant_drop_tightening,
        reason = "both locks are held across the state change on purpose"
    )]
    fn detach(&self) {
        let mut counts = lock(self.detached);
        let mut state = lock(&self.state);
        if *state == InitState::Running {
            *state = InitState::Detached;
            counts.total = counts.total.saturating_add(1);
            let per = counts.per_policy.entry(self.key).or_insert(0);
            *per = per.saturating_add(1);
        }
    }
}

/// Held by an initialization thread; dropping it marks the thread exited.
pub(super) struct InitExit {
    /// The ticket's shared state.
    state: Arc<std::sync::Mutex<InitState>>,
    /// Detached threads that have not exited.
    detached: &'static std::sync::Mutex<InitCounts>,
    /// The policy key the thread is counted under once detached.
    key: u64,
}

impl Drop for InitExit {
    #[expect(
        clippy::significant_drop_tightening,
        reason = "both locks are held across the state change on purpose"
    )]
    fn drop(&mut self) {
        let mut counts = lock(self.detached);
        let mut state = lock(&self.state);
        if *state == InitState::Detached {
            counts.total = counts.total.saturating_sub(1);
            if let Some(per) = counts.per_policy.get_mut(&self.key) {
                *per = per.saturating_sub(1);
                if *per == 0 {
                    counts.per_policy.remove(&self.key);
                }
            }
        }
        *state = InitState::Done;
    }
}

/// Wait for an initialization thread's result, detaching it unless it
/// succeeded in time.
fn await_init(
    outcome: &std::sync::mpsc::Receiver<Result<(), FilterError>>,
    ticket: &InitTicket,
    init_timeout: std::time::Duration,
) -> Result<(), FilterError> {
    // The grace lets a yielding provider report its own timeout first.
    let init = match outcome.recv_timeout(init_timeout.saturating_add(INIT_JOIN_GRACE)) {
        // The thread has only its engine reference left to drop, and the
        // caller holds another, so it is not counted while it exits.
        Ok(Ok(())) => return Ok(()),
        Ok(Err(error)) => Err(error),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(format!(
            "policy: PolicyEngine::initialize did not return within {}s (init_timeout_secs); \
             a plugin or secret provider is blocked, for example reading a file on a stalled mount",
            init_timeout.as_secs(),
        )
        .into()),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            Err("policy: PolicyEngine::initialize exited without a result".into())
        },
    };
    // A no-op once the thread has exited; otherwise it counts until it does.
    ticket.detach();
    init
}

/// How a response policy handled the custom extension namespace.
pub(super) enum ResponseCustomState {
    /// The policy did not return modified extensions.
    Unmodified,
    /// The policy returned a replacement custom namespace.
    Replaced(Arc<std::collections::HashMap<String, serde_json::Value>>),
    /// The policy explicitly removed the custom namespace.
    Removed,
}

// -----------------------------------------------------------------------------
// PolicyFilter
// -----------------------------------------------------------------------------

/// The `policy` filter embeds the Praxis Policy Engine (PPE)
/// for JWT and API-key authentication, authorization, identity delegation,
/// rate limiting and data protection across HTTP APIs, MCP tools, prompts
/// and resources, and AI inference requests.
///
/// Policies combine shared defaults and route-specific controls, with ordered
/// evaluation that stops on denial.
///
/// See the [PPE documentation] for policy configuration, plugin references
/// and worked examples.
///
/// Start with [Policy enforcement with PPE] for use cases, filter selection,
/// and the Core integration requirements.
///
/// It provides:
///
/// - **Identity and authorization:** independently validated user, agent and workload identities through JWTs, API
///   keys, OAuth token introspection or Kubernetes `TokenReview`, with optional revocation checks; attribute-based
///   rules, embedded Cedar, CEL and OPA/Rego decisions, and Kubernetes `SubjectAccessReview`.
///
/// - **Identity delegation:** act on behalf of a user or as an application or workload, select the delegation subject
///   and actor, and obtain upstream credentials scoped to the target audience and permissions through OAuth token
///   exchange, or retrieve upstream credentials from Vault KV v2.
///
/// - **Header controls:** project verified identity and claims into upstream headers, control response headers, and
///   strip configured names or prefixes.
///
/// - **Data protection:** input validation, MCP argument and tool-result redaction and masking, inference request
///   inspection, and session taint labels for data-flow controls across calls.
///
/// - **Rate limiting:** enforce request limits before authentication by client address, or after authentication by
///   resolved identity and claims, with configurable limits per policy route. Counters are local to each limiter
///   instance.
///
/// - **Approval and accountability:** out-of-band human approval through OIDC CIBA, and configurable decision and
///   effect auditing.
///
/// - **Extensibility:** host-provided plugins for content scanning, custom validation and audit destinations.
///
/// The engine runs in process as linked Rust crates. Available plugins depend
/// on build features. MCP body rewriting and response policy require
/// `body_access: read_write`; inference response content inspection covers
/// non-streaming JSON responses. Trusted host metadata can also be evaluated
/// at end of stream without buffering the response.
///
/// Registered under the YAML filter name `policy`. The default build
/// selects `policy-builtins`, which registers every Policy builtin plugin
/// kind, including `ratelimit/limitador`. A narrower build names `policy-engine` or individual `policy-*` builtins plus
/// one crypto backend; a policy naming a plugin kind the build did not compile in
/// fails to load. `identity/basic`, `identity/kubernetes-token-review`,
/// `oauth/introspection` and the `kubernetes-sar` PDP have no `policy-*`
/// feature of their own and come only with `policy-builtins`.
/// `--no-default-features` leaves the filter out.
///
/// Authentication uses `identity/jwt` for verified JWTs, including OIDC tokens
/// and SPIFFE JWT-SVIDs, or `identity/api-key` for opaque keys resolved through
/// a file or HTTP directory. JWT credentials can come from headers, cookies
/// or query parameters; header credentials can require `DPoP` proofs. Multiple
/// resolvers independently populate user, client and workload identity slots.
/// `identity/jwt` can discover its JWKS and algorithms from the issuer with
/// `decoding_key: { kind: oidc_discovery }`. `oauth/introspection` authenticates
/// opaque bearer tokens through RFC 7662 introspection, and
/// `identity/kubernetes-token-review` through a Kubernetes `TokenReview`. See
/// [Identity configuration].
///
/// `revocation:` lists `revocation.check` plugins, such as
/// `oauth/introspection`, that confirm each resolved identity's token is
/// still active. The engine runs them while evaluating the route, and a
/// checker that cannot answer denies the request.
/// `engine_settings.require_revocation: true` fails the load when a route
/// that authenticates callers has no checker.
///
/// The Kubernetes `TokenReview` resolver and the `kubernetes-sar` PDP
/// (`pdp(kubernetes-sar)` steps) call the API server through the policy
/// engine's HTTP client. List its host, such as `kubernetes.default.svc`, in
/// `trusted_private_endpoints`. The platform trust store must include the
/// cluster CA, for example through `SSL_CERT_FILE`.
///
/// `identity/basic` verifies a username and password against a directory.
/// Its failure limit counts per user and client address, the same address as
/// `http.client_address`, so set `trusted_proxies` behind a load balancer or
/// every caller shares the balancer's budget. A denial carries the plugin's
/// `Basic realm=...` challenge. Basic sends the password in the clear on
/// every request, so accept it only over TLS, and list `authorization` under
/// `assertions.request.strip` so the upstream never receives it. On an MCP
/// route the denial is the same HTTP 401, not a JSON-RPC error.
///
/// The JWT plugin maps verified OIDC claims into identity attributes through
/// `claim_mapper` presets (`standard`, `keycloak`, `auth0`, `cognito`,
/// `ibmverify`) or an inline `claim_map`. Custom maps select claim paths,
/// merge role and permission collections, and can deny when required claims
/// are missing. See [OIDC claim mapping].
///
/// The identity provider can establish a policy session by issuing a verified
/// JWT with a mapped, nonempty `session_id` claim. PPE binds that claim to the
/// authenticated subject.
/// Without the claim, PPE derives the session from the authenticated subject
/// and any available caller and gateway workload `client_id` values. If both
/// client IDs are absent, requests from the same subject share session labels
/// even when their caller workloads differ.
/// A request without a resolved subject has no policy session.
/// The filter ignores `X-Session-Id` for session selection unless the
/// `session_id_header` option names it. That option is off by default.
///
/// A mapped claim selects the session for label storage. It leaves
/// `agent.session_id` unset. A header named by `session_id_header` is
/// readable as `agent.asserted_session_id`. For a Limitador binding that used that attribute,
/// issue a nonempty string `session_id` claim on every applicable request,
/// grant the plugin `read_claims` and bind `claim.session_id` after identity
/// resolution. Include `subject.id` in the counter key to separate users who
/// share a claim value. A missing or unreadable binding returns HTTP 400.
///
/// Header assertions project verified identity and mapped claims onto the wire.
/// `assertions.request` sets upstream headers; `assertions.response` controls
/// headers sent to the client. Incoming values for asserted names are removed
/// before injection, even when the source is absent. An entry targeting
/// `Authorization`, `Proxy-Authorization`, `Cookie` or `Set-Cookie` needs
/// `allow_credential_target: true`, or the policy fails to load. `strip:`
/// removes additional header names or prefix patterns. Response contracts must be declared at `global`,
/// `global.defaults.http` or an `http:` route; other placements fail to load.
/// See [Header assertions].
///
/// At load, `policy` warns when an authentication resolver reads a credential
/// from a header outside `global.assertions.request`. The check includes
/// conditional authentication branches. A delegator removes caller credentials
/// only when it attaches a token. Before stripping a header, check whether
/// delegation writes to it. Request assertions and later filters can also
/// remove the delegated token. If delegation does not use that header, add it
/// to `global.assertions.request.strip`. With `dispatch: hooks`, use
/// `request_remove` in a `headers` filter after `policy`.
///
/// Request correlation is captured at this filter's first head, request, or body
/// callback and reused in response hooks. `request.trace_id` prefers the
/// exported root HTTP request span's trace ID, published when the `otel`
/// feature is compiled in and an exporter is configured, so an audit record
/// joins the trace a collector exports; the span-level and filter-level IDs
/// agree whenever an inbound trace was joined. Without an active exporter the
/// matching `trace_context` filter supplies it. `request.request_id` always
/// comes from that context, and `request.timestamp` is the capture time from
/// the request clock, in RFC 3339 UTC with millisecond precision, or absent if
/// the clock value cannot be represented. The pipeline
/// initializes matching top-level trace filters before executing the chain.
/// Missing trace context logs at debug and leaves the
/// request slot absent, or environment-only when `environment` is configured.
/// `request.span_id` is unset: no exported span ID is carried.
/// Head admission and body pre-read can run before ordinary request filters.
/// ID changes after the first policy callback do not update its snapshot.
///
/// Both IDs can originate from inbound client headers, depending on how the
/// `trace_context` and `request_id` filters are configured, so they are
/// client-influenced. Policy authors should use `request.request_id` and
/// `request.trace_id` for correlation and audit only, and base authorization
/// decisions on verified identity fields from the identity plugins.
///
/// On the body phase, the filter consumes protocol classifier filter metadata
/// (from the `praxis-ai` package) to dispatch the matching CMF
/// hook chain. Policy routes
/// (declared in the policy document) gate the tool/prompt/resource call by
/// role, attribute, or Cedar PDP decision. `delegate(...)` steps mint
/// audience-scoped tokens (RFC 8693) that the allow path attaches as
/// upstream headers.
///
/// Policies with `llm:` routes authorize the top-level request `model`
/// through `cmf.llm_input`, without classifier metadata. Missing,
/// unlisted, and ambiguous models fail closed by default.
///
/// OPA, CEL, and Cedar `pre_invocation` steps on `llm:` routes also read the
/// parsed request body as `llm.request` (`input.llm.request` in OPA, `context.llm.request`
/// in Cedar), so a rule can inspect `tools`, `messages`, or `input`. Only a
/// request attributed to a model carries it: a JSON body with a usable
/// top-level `model`, no JSON-RPC envelope, and no `mcp.method` metadata.
/// Other requests carry none. CEL and Cedar deny when a rule reads it, and
/// so does an OPA boolean or object decision, but an OPA deny set needs its
/// own guard. On allow the upstream receives the original bytes. A body
/// over `llm.max_request_bytes` receives HTTP 413 before any authorization
/// rule runs. Policy judges the body as it reaches this filter, so order
/// body-rewriting filters before `policy`.
/// For rule syntax, engine types, and absent-value behavior, see
/// [Structured request input] in the policy engine docs.
///
/// Chat Completions and Anthropic Messages requests also expose normalized
/// `llm.input.*` facts for instructions, offered tools, tool choice, completion
/// limits, sampling and stop sequences. Unsupported shapes, unknown fields
/// and malformed values leave these facts absent; rules that require them
/// should deny their absence. See the [normalized LLM input example].
///
/// OPA and CEL receive `args` on `tool:` routes as native JSON, so a
/// numeric ID in `args.ids` is compared with `13`, not `"13"`. A schema-backed
/// `cedar-direct` PDP must set `structured_context: true` or the policy fails
/// to load. Its schema must declare the optional `args` and `llm` context
/// fields its actions can receive, or those requests are denied.
///
/// `delegator/vault` retrieves upstream personal access tokens (PATs) or API keys
/// from Vault KV v2 instead of exchanging an OAuth token. Vault JWT authentication supports
/// caller-scoped access for users, clients and workloads; `AppRole` supports
/// credentials owned by this deployment (`subject: this_workload`). The
/// delegator is included in `policy-builtins` or selected individually with
/// `policy-delegator-vault`. Vault policies must enforce credential isolation.
/// See [Vault delegation recipes].
///
/// OAuth `delegate(...)` validates token-exchange responses by default. A
/// response must name an access-token or JWT `issued_token_type`. When the
/// step requests scopes, a granted scope that was neither requested nor
/// listed in `allowed_extra_scopes` is refused; a step that requests none
/// accepts the identity provider's defaults. When the minted token is a JWT,
/// its `aud` must contain the step's `audience`, and on a token exchange its
/// `sub` must match the caller. `strict_response_validation: false` turns
/// these checks off. A JWT with an unsupported `crit` header is rejected, and
/// an `env` secret provider with settings it does not use fails to load.
/// CEL `size()` counts code points, and `exists()` returns true when one
/// element matches even if another errors.
///
/// Every hook sees the downstream request as this filter first received
/// it: method, path, raw query, the validated host lowercased without a port,
/// the effective client address, and headers. Trusted reserved-prefix,
/// `context_headers` and `session_id_header` updates remain visible to later
/// hooks. The scheme is
/// `https` only when the downstream connection is TLS; `X-Forwarded-Proto`
/// is never trusted. Place `policy`
/// before `path_rewrite`, `url_rewrite` and header-rewriting filters so the
/// request it authorizes is the one the client sent. A `DPoP` issuer must set
/// `dpop.external_base_url`, so a proof's `htu` is never checked against the
/// client-sent `Host`.
///
/// `http.client_address` is the TCP peer, without a port. When the peer is in
/// `trusted_proxies`, it is the rightmost `X-Forwarded-For` hop outside those
/// ranges instead, or the leftmost hop when every hop is trusted; hops left of
/// the client are ignored; a malformed hop reached before it leaves no client
/// address. RFC 7239 `Forwarded` is not supported. Only
/// policy input changes: `ip_acl` and `forwarded_headers` still see the peer.
///
/// A limiter declared at `ratelimit.pre_identity` runs once per request
/// before the first identity resolution, on the HTTP coordinates (`http`,
/// `*`) and the request as first received; one declared at
/// `ratelimit.post_identity` runs once after the last, on the final route
/// and the resolved identity, before authorization and forwarding. A
/// rate-limit plugin declares exactly one stage, and two `policy` filters in
/// one chain each run every stage their limiters declare. A denial ends the request with
/// its declared status (429, 400, 401 or 503), fixed text per code, and only
/// the `limit`, `remaining`, `retry_after_seconds` and `window_seconds`
/// details; a positive `retry_after_seconds` sets
/// `Retry-After`. A 429 also carries the engine's `X-RateLimit-Limit`,
/// `X-RateLimit-Remaining` and `X-RateLimit-Reset` (draft-03, Reset in
/// seconds) when it supplies them. The plugin's reason is never sent. On a classified
/// JSON-RPC call the body is a JSON-RPC error carrying the request `id`,
/// under the same status. Counters belong to each limiter instance: they are
/// not shared between replicas and reset when the configuration reloads.
/// Each IPv6 /64 is one address key, so pair a per-address limit with a
/// coarser one.
///
/// Every other denial shows the client its violation code and the policy's
/// own reason, such as an APL `deny` or a PDP or plugin verdict, except for
/// internal failures: dependency, transport and configuration faults whose
/// reasons can name internal URLs, peer addresses and paths. For those the
/// client gets fixed text, `details` are dropped unless the violation carries
/// a `proto_error_code`, and the full reason is logged at warn. They are the
/// `delegation.*`, `elicitation.*` (except the `elicitation.pending` and
/// `elicitation.approved` retry signals), `metadata.*`, `session.*`,
/// `gateway.*`, `config.*`, `parallel.*`, `plugin:*` and `pdp:*` codes;
/// `auth.condition_error`, `auth.config_error`, `auth.directory_unavailable`,
/// `auth.dpop_replay_unavailable`, `auth.introspection_unavailable`,
/// `auth.jwks_unavailable`, `auth.mapping_failed`, `auth.misconfigured`,
/// `auth.no_algorithms`, `auth.resolver_unavailable` and
/// `auth.revocation_unavailable`; `cedar.evaluation_error`,
/// `credential.bind_unavailable`, `credential.secret_unavailable`,
/// `identity.post_phase_unavailable`, `policy.crypto_failed`,
/// `policy.envelope_replaced`, `policy.restrict_conflict`,
/// `quota.backend_unavailable`, `quota.egress_denied` and
/// `quota.unsettled_debit`. A route's `denyWith` status, body and headers
/// still apply.
///
/// `ratelimit.llm_input` runs once per inference request, after
/// `cmf.llm_input` allows it and before the upstream call, on the same LLM
/// extensions, so a request the content policy denies is never counted by
/// this stage; `ratelimit.post_identity` runs earlier and can still count
/// it. It does not run for requests that never reach `cmf.llm_input`, such
/// as an unmatched model or a classified JSON-RPC call. Its denials use the
/// same surface as the other stages.
///
/// `ratelimit.llm_output` settles a token limiter (`ratelimit/limitador` with
/// `unit: tokens`) on the tokens the model reports. It runs once per request
/// that `ratelimit.llm_input` admitted and whose upstream answered 2xx other
/// than an event stream, before `cmf.llm_output`. It only reports: a timeout,
/// error or denial is logged and never changes the response, and `failure_mode`
/// does not apply. The report reads `usage` from the buffered response, so a
/// token limiter needs `body_access: read_write` and the filter refuses to load
/// it under `read_only`. That buffering holds the first byte until the body
/// ends, and a body over `max_buffer_bytes` is aborted; an event stream is
/// passed through as it arrives. A body with no readable usage, or a usage of
/// zero, is charged the limiter's `missing_usage_charge`. The filter sets
/// `Accept-Encoding: identity` on the upstream request so the body is readable.
/// Response filters run in reverse, so a filter listed after `policy` sees the
/// response first: one that removes `usage` from the body leaves every request
/// on `missing_usage_charge`, and one that replaces the response, such as
/// `timeout`, skips the report. These responses are never charged: event
/// streams, non-2xx, locally generated responses, a response aborted at the
/// buffer cap, a request that ends before the body does (such as a client
/// disconnect), and the extra attempts of a hedged or retried call.
///
/// A route's `fetch(name)` step runs a `metadata/http` source, which calls an
/// endpoint whose scheme, host and port are fixed at load, through the policy
/// engine's HTTP client. Rules and assertions read the response as
/// `metadata.<name>`. See [Fetched metadata].
///
/// Policy can read a credential from a query parameter
/// (`credential: { kind: query_param, name: ... }`, with the `read_query`
/// capability). The filter does not rewrite the URL, so the parameter
/// reaches the upstream, and access logs, CDN logs and browser history
/// outside Policy can record it. A policy that combines a query credential
/// with `delegate(...)` fails to load. At request time, a delegated token is
/// never forwarded while an inbound credential sits where the filter cannot
/// strip it; that request receives HTTP 500
/// (`policy.unstrippable_credential`). A delegation none of whose tokens
/// forms a valid upstream header receives HTTP 500
/// (`policy.delegation_failed`) rather than forwarding the inbound one.
/// When a `delegate(...)` step mints nothing and the request still proceeds
/// (`on_error: continue`), the filter removes the inbound credential the
/// token would have replaced, so the upstream receives neither.
///
/// Credentials the filter handled do not reach the client in the response
/// head. It removes the header each delegated token and a routed credential
/// were sent in, and each response header value that contains a delegated
/// token, the routed secret or a caller token an identity plugin recorded,
/// such as a JWT (`identity/api-key` records none). Other values under the
/// same name stay. Response bodies are not scanned.
///
/// Vault delegation is separate from the policy's `secrets:` registry.
/// The filter registers the `env` and `file` secret providers, `vault` (Vault
/// KV v2) in builds with `policy-builtins` or `policy-secrets-vault`, and
/// every kind the embedding host adds with `register_secret_provider_factory`;
/// a host kind replaces a bundled one of the same name. A `secrets:` block
/// naming any other provider kind fails to load. A `file` provider with
/// `base_dir` opens each reference beneath that directory and refuses a
/// symlink that leaves it, and any absolute symlink; relative links inside
/// it, as in a Kubernetes secret volume, are followed. A `file` provider
/// without `base_dir` fails to load; `base_dir: /` explicitly allows any path
/// the proxy can read, with references written relative to `/`. These
/// guarantees and the requirement belong to
/// the bundled `file` provider: a host factory registered as `file` replaces
/// it and decides for itself what `base_dir` means. Vault calls go through the
/// policy engine's HTTP client, so a Vault at a private address needs
/// `trusted_private_endpoints`. A policy with an inference post hook builds a
/// second engine for the response, which reads every declared secret again
/// under its own `init_timeout_secs`: each build or reload logs in to Vault
/// twice, and either read failing fails construction.
///
/// Declared secret values are re-read off the request path every
/// `secrets.refresh_interval_secs` (60 by default, 5 to 86400), counted from
/// the end of the previous refresh. `0` turns refresh off and requires
/// `secrets.watch_files: false`. A policy declaring no values starts no
/// refresher. `env` values change only on restart.
///
/// With `secrets.watch_files`, the refresher watches each `file` provider's
/// `base_dir` and each value's directory. A change triggers a refresh about
/// 500 ms later, subject to a minimum gap of 5 s after the previous refresh
/// finishes. This covers a Kubernetes secret volume's `..data` swap; kubelet
/// propagation adds its own delay. Watching is best-effort and requires the
/// timer to pick up missed events and other layouts, such as a symlink higher
/// in the path changing.
///
/// Each engine refreshes providers in sequence, with a deadline of twice
/// `engine_settings.plugin_timeout` (at least 1 s). A provider that stalls
/// holds back later providers until that deadline. A synchronous `file` read
/// blocked in the operating system cannot be interrupted, but blocks only
/// its refresher. A failed read keeps the last good value until a later read
/// succeeds or the filter is rebuilt. A configuration reload rebuilds the
/// filter and re-reads every value.
///
/// Dropping the filter requests shutdown without waiting for an ongoing
/// refresh. A filter whose refresh thread cannot start logs an error and
/// continues without background refresh.
///
/// Refresh calls use a separate HTTP pool under the proxy's shared admission
/// limit and circuit breakers. They never wait for an admission slot: when
/// every slot is busy, the read fails without a retry in that pass and is
/// tried again on the next refresh. An admitted refresh holds a slot until
/// its call ends, so request-time calls may wait for capacity until their
/// deadlines.
///
/// Each engine uses a replacement once its refresh reads it. An engine whose
/// read fails keeps its old value, so engines can temporarily disagree. Each
/// assertion reads the current value; a request spanning a refresh can use
/// old and new values in different assertions.
///
/// Rotation does not revoke the old credential. Before revoking it at the
/// issuer or upstream, confirm the replacement is in use with an upstream
/// credential identifier or a controlled request. A successful reread can
/// still read the old value if a Kubernetes update has not reached the mount.
/// Rebuild any listener that uses the policy with refresh turned off.
///
/// See [Policy secret metrics] for provider health, last-success age and
/// alerting guidance. These metrics cover only filters that refresh.
/// Refresh failures are logged by secret name, provider and error class,
/// never by value or backend error text.
///
/// Host factories, the providers and plugins they build, and anything they
/// capture must not block when dropped; register them at startup or between
/// reloads, not while filters are being built. A read that blocks without
/// yielding fails construction at `init_timeout_secs`. While four
/// initializations of one policy are stuck, for example on a stalled mount,
/// new attempts for that policy are refused; they resume once those threads
/// exit, or right away for changed contents.
///
/// A `request.credential` block binds the credential of the provider a router
/// chose; see [Provider credentials]. Such a policy needs a filter ahead of it
/// that publishes a route decision, or the configuration is refused. After
/// routing, the filter removes the caller's credentials and sets the one header
/// the decision allows. A route that does not opt in is unaffected until the
/// router requires a credential for it: the request is then refused with
/// `credential.route_not_enabled`. A decision that no longer matches the
/// request's cluster is refused with `credential.cluster_mismatch`. When any
/// level opts in and the policy has entity routes, the filter buffers every
/// request body, so requests are decided before the credential is bound. Each bind or refusal logs the reference, the
/// secret's name and the outcome under the `policy.filter` target, never the value. A response
/// header that echoes the credential is removed, under any name.
///
/// Request-phase MCP entity rules can read the classifier-selected name or URI
/// as `mcp.tool.name` for `tools/call`, `mcp.prompt.name` for `prompts/get`, or
/// `mcp.resource.uri` for `resources/read`. The same coordinates remain
/// available in `meta.entity_type` and `meta.entity_name`. A string or numeric
/// JSON-RPC request ID is available as the string `provenance.message_id`.
/// Large numeric IDs can lose precision during parsing. Use a string ID
/// when you need exact request correlation.
/// Session and discovery calls omit the MCP and provenance extensions.
/// Descriptions, schemas, server IDs, namespaces, and annotations would
/// require an upstream MCP discovery catalog tied to the selected server.
/// See the [MCP request policy example] for APL predicates.
///
/// An MCP method that names no tool, prompt or resource, such as `initialize`,
/// `tools/list` or a notification, uses the policy's `http:` routes. So do a
/// bodyless `GET` that opens the server's stream, a bodyless `DELETE` that
/// ends a session, and a client's response to a server request. Give the MCP
/// path an `http:` route that opts in, or a router that requires a credential
/// refuses these requests with `credential.route_not_enabled`. Their
/// authorization rules go in `global`.
///
/// The caller's credentials are `authorization`, `x-api-key`, every header a
/// mapping presents on, and the header or cookie each credential this policy
/// read arrived in. List any other in `strip:`, such as one an earlier filter
/// checked. A policy that reads a credential from the query string cannot opt
/// in, because the URL is forwarded unchanged.
///
/// An `endpoint_selector` in the same chain picks an address without changing
/// the cluster, so the checks above pass and the key goes to that address.
/// Praxis does not check that the address belongs to the decided cluster. Use
/// one beside a routed credential only when every address its source can name
/// is an endpoint of that cluster, and set its `tls:` when the key must not
/// travel in plaintext.
///
/// In an `iterative_request_router` step, `policy` runs again each time the
/// step does. Steps after the first start without the caller's headers, so
/// authenticate the caller in a `policy` ahead of the router and keep each
/// step's policy to the provider credential.
///
/// The configured policy receives the full parsed inference request. Treat
/// policy documents and custom plugins as trusted: a rule or an explicit
/// outbound call can disclose fields it reads. Review policy authorship and
/// outbound endpoints before enabling structured request input.
///
/// On a policy with `llm:` routes, a bodyless request (a `GET`, `HEAD`,
/// `OPTIONS`, `TRACE` or `CONNECT` with no body), such as `GET /v1/models`,
/// runs the policy's HTTP authorization, delegation and request assertions
/// before it is admitted: a matching `http:` route, the `global` rules
/// otherwise. It carries no inference request, so a global rule that reads
/// `llm.request` denies it; keep such rules in `llm:` routes or
/// `global.defaults.llm`. A policy with neither HTTP rules nor request
/// assertions admits it on identity. A body with no usable `model` under
/// `llm.require_model: false` runs the same HTTP admission after parsing and
/// classification checks. On a policy with MCP entity routes, no inference routes and
/// `require_protocol_metadata: true`, a request of any method whose body is
/// zero bytes, such as a `GET` or `DELETE`, runs the same HTTP admission
/// instead of being rejected for missing classification. MCP-only policies
/// with `require_protocol_metadata: false` still admit unclassified requests
/// on identity alone and warn when HTTP rules or request assertions exist. Classified non-entity MCP methods
/// also retain their identity-only admission, unless a route opts in to a routed
/// credential, when they use the `http:` routes as described above. An
/// identity-only admission sets no asserted header, but still removes every
/// request header that any `assertions.request` entry targets or `strip:`
/// matches, so no client value under those names reaches the upstream.
///
/// On a policy with `llm:` routes, any request body without `mcp.method`
/// metadata that repeats a key within one JSON object, at any depth,
/// including keys that differ only in case,
/// receives HTTP 400 with violation code `llm.duplicate_key` before any
/// authorization rule runs, since backends disagree on which copy wins.
/// This covers bodies with no `model` and unclaimed JSON-RPC envelopes too.
/// The response names neither the key nor any value. A body that is not
/// valid JSON is not refused for being malformed: it carries no usable
/// `model`, so it is handled like any other body without one.
///
/// On a policy with entity routes, a request whose classifier set
/// `mcp.method` metadata gets the same check before the body phase resolves
/// identity or runs any route, whether or not the policy has `llm:` routes.
/// It covers every method, including ones that name no entity such as
/// `tools/list`, and every depth, including the envelope, `params` and tool
/// or prompt arguments. A body that repeats a key within one object, or holds
/// two keys that differ only in case such as `method` and `Method` or `name`
/// and `Name`, receives HTTP 400 with violation code `mcp.duplicate_key` and
/// a JSON-RPC `-32600` error whose `id` is `null`. A classifier and a
/// case-folding or first-wins upstream could otherwise read a method, tool
/// name or argument that policy never judged. A policy without entity routes
/// does not read MCP bodies and does not run this check.
///
/// A lone differently cased field such as `Tools` is not a duplicate.
/// `llm.request` keeps the wire spelling, so a rule checking only `tools`
/// will not see `Tools`. If an upstream accepts such aliases, cover them
/// explicitly in policy or require canonical field spelling at its boundary.
///
/// The `cmf.llm_input` message includes Anthropic document titles, context,
/// and inline text, in that order. Search results contribute title, source,
/// and content. This includes blocks inside tool results. Document URL and
/// file references and base64 data are skipped.
///
/// Policy reads a request body as sent and decodes no content coding. On a
/// policy with entity or `llm:` routes, a request whose `Content-Encoding`
/// names anything but `identity` (such as `gzip`, `deflate` or `br`)
/// receives HTTP 415 with violation code `policy.unsupported_content_encoding`
/// and `Accept-Encoding: identity`, even with `llm.require_model: false` or
/// `require_protocol_metadata: false`. Clients on these routes send
/// uncompressed bodies.
///
/// Rules see every request header line the upstream receives. A value is
/// read as UTF-8, and bytes that are not UTF-8 (`obs-text`) are replaced by
/// U+FFFD, so such a header is still present to policy, though no rule can
/// match its exact bytes.
///
/// The CMF prompt text that policy steps and scanners read is projected from
/// `system`, Responses `instructions`, `messages[].content`, legacy
/// `prompt`, and `input`. For Responses and embeddings `input`, only text
/// counts: a string, string items, and `input_text`, `text`,
/// `output_text`, `reasoning_text`, or `summary_text` parts. Message items
/// contribute their `content`. Every other item type, including tool calls,
/// tool outputs, and reasoning, contributes its `arguments`, `input`,
/// `output`, `text`, `content`, and `summary`. File search result `text`, code
/// interpreter `code` and output `logs`, and listed MCP tool `description`
/// are also projected. Token-ID arrays, images, and files are skipped.
///
/// A policy with `tool:`, `prompt:`, `resource:` or `llm:` routes holds every
/// request body until admission completes, under either `body_access`: no
/// byte reaches the upstream before the allow, whether or not a protocol
/// classifier also buffers. The hold is bounded by `max_buffer_bytes`, or
/// `llm.max_request_bytes` when the policy has `llm:` routes; a larger body
/// gets HTTP 413. Body hooks then run before any request-phase hook, so a
/// classifier must tag the request in its body phase, ahead of `policy`. A
/// policy with only `global:` and `http:` rules streams the request body.
///
/// `body_access: read_write` enables the JSON-RPC re-serialization
/// round-trip so policy field mutators (`redact()`, `assign()`) rewrite
/// the upstream request body and the downstream response. It also enables
/// `cmf.llm_output` for non-streaming inference responses. Policy field
/// mutators do not rewrite inference bodies.
///
/// When the upstream returns `text/event-stream` for a model with an output
/// check that needs a complete response, the filter returns HTTP 403 with
/// `llm.streaming_response_unsupported` before sending any event. This also
/// applies under `read_only` and when the request omits `stream`.
/// Responses that end at the headers are exempt. For APL policies, the
/// restriction covers the entire matched model route, even when a
/// request condition would skip the completion check.
///
/// Under `read_write`, a model with such a check also withholds any other
/// nonempty successful body that is not a JSON object, such as multi-line
/// NDJSON or a mislabeled event stream, with `llm.response_unreadable`. The
/// replacement keeps the upstream status and `Content-Type` and fits the
/// original body length, so a very short body gets a shorter envelope or
/// `{}`. A content-encoded body of this kind gets HTTP 403 at the headers
/// instead. Binary audio, image and video media types pass through;
/// `image/svg+xml` and other `+xml` or `+json` types do not count as binary.
///
/// Host filters can provide trusted response metadata through
/// `PolicyResponseContext`. The `cmf.llm_output` hook evaluates `custom.*`
/// values at end of stream, including under `read_only`, and returns
/// plugin-written values through `PolicyResponseOutput`. This path neither
/// buffers nor exposes response content. A host filter that supplies the
/// context must run after `policy` in the filter chain, since response-body
/// filters execute in reverse order.
///
/// `body_access: read_write` also enables response-phase `tool:`, `prompt:`,
/// and `resource:` rules, including attribute-only `post_invocation` rules.
/// Under `read_only`, these rules are skipped and a warning is emitted. A
/// response-only route adds no request-phase route rule; identity checks and
/// `global` policy still apply.
///
/// A tool, prompt, resource or model no route names still runs `global` and
/// `global.defaults.<entity>`, as a route stacks them: on its request, and
/// under `read_write` on its response, where an uninspectable response fails
/// closed as on a route. A `global.defaults.<entity>` authorization policy
/// turns on entity evaluation for its protocol as a route does, even with no
/// route of its type: `global.defaults.tool` alone, or beside only `llm:`
/// routes, still governs every tool call. `global` alone does not, so a policy
/// with only `global:` and `http:` rules keeps authorizing at the HTTP layer.
///
/// `result.<field>` rules apply to `tool:`, `prompt:`, and `resource:` routes.
/// On a `resource:` route, `result.content` (the entry's `text`) and
/// `result.mime_type` (`mimeType`) can be changed or removed; `uri` and `blob`
/// are never changed. An empty read and a prompt with no messages project
/// empty text. A `blob` entry projects no text, so a `result.content` rule that
/// needs text, or produces text for it, denies the read: binary data cannot be
/// inspected or redacted. On a `prompt:`
/// route, `result.content` is the first
/// message's text, and `result.description` is the prompt description; roles
/// and message order are kept. Removed text is sent as empty text, never as
/// the original. For host plugins on a `prompt:` route,
/// `PromptResult.content` is the authoritative text of the first message; an
/// edit to `messages[0]` that conflicts with it rejects the response.
///
/// A `resources/read` result supports zero or one `contents` entry. The entry
/// must be an object with a string `uri`, exactly one of a string `text` or
/// `blob`, and, if present, a string `mimeType`. A `prompts/get` result supports
/// zero or one message, with role `user` or `assistant` and one `text` content
/// block containing a string `text`; `description` must be a string when
/// present. Other prompt content types are uninspectable.
///
/// A `tools/call` result's `content` blocks may be `text` blocks with a
/// string `text`, embedded `resource` blocks with text in the entry shape
/// above, and `resource_link` blocks with a string `uri`. Embedded resource
/// text is result data, like a text block. Policy also reads the embedded
/// resource `uri` and `mimeType`, and the link's `uri`, `name`, `title`,
/// `description` and `mimeType`, as message text. `image`, `audio` and
/// embedded `blob` blocks, other block types, and a `content` that is not a
/// list are uninspectable: binary data cannot be scanned or redacted.
///
/// When a method has a response hook, a nonempty response that is malformed
/// or contains neither an inspectable result nor a valid JSON-RPC error
/// produces a filter error naming the cause. This applies to every response of
/// that method, including entities no route names: one `prompt:` response rule
/// makes every uninspectable `prompts/get` response fail. The pipeline's `failure_mode` controls that error:
/// `closed` fails the response; `open` passes the body through unfiltered.
/// Valid JSON-RPC errors reach prompt and resource hooks without result
/// content; tool errors continue unchanged.
///
/// Policies with MCP entity routes cannot declare `authorization:` on an
/// `http:` route. Use `global` for shared authorization; route-scoped
/// `authentication:` remains supported.
///
/// A `tool:`, `prompt:`, `resource:` or `llm:` route is an entity route even
/// when its only declaration is `authentication:`, its own or one inherited
/// from `global.defaults.<entity>` or a group. The request body is buffered
/// and classified, and that route's resolvers judge the caller.
///
/// Response-body hooks are awaited on the worker, for at most twice the
/// engine's per-plugin timeout (`engine_settings.plugin_timeout`, so 60
/// seconds by default); other requests on the worker keep running while a
/// hook waits on I/O. A hook that does not finish in time is cancelled and
/// the response fails under the filter's `failure_mode`: `closed` truncates
/// the response, `open` passes the body through unfiltered. A hook over
/// `PolicyResponseContext` alone is the exception: the response content has
/// already been released, so the response continues under either mode and the
/// host reads an `llm.response_context_unavailable` violation from
/// `PolicyResponseOutput`.
///
/// The bound is checked only when the hook yields. A policy evaluator that
/// computes without yielding holds its worker thread, so with
/// `runtime.work_stealing: false` or one runtime thread other requests wait
/// for it, and if it returns past the bound its verdict still applies.
///
/// Outbound policy calls share the proxy's sub-request limits and circuit
/// breaker, use HTTP/1.1, and keep a separate 1 MiB response ceiling. TLS uses the
/// platform trust store; cluster private CAs and client
/// certificates do not apply. A private destination requires
/// `trusted_private_endpoints` for a specific host, or `allow_private_idp`
/// to relax every callout.
///
/// An endpoint URL may name an IP address over `http`, but not over
/// `https`: an IP carries no SNI, and Pingora peers skip certificate
/// verification entirely when SNI is empty. Use a hostname for `https`.
///
/// # YAML configuration
///
/// Filter fields sit directly under the `- filter:` entry; there is no
/// `config:` wrapper. See `examples/configs/security/policy.yaml` for a
/// runnable example.
///
/// ```yaml
/// filter: policy
/// config_path: /etc/praxis/policy.yaml
/// body_access: read_write       # optional; default read_only
/// require_protocol_metadata: true    # optional; default true
/// init_timeout_secs: 30         # optional; default 30
/// max_buffer_bytes: 10485760
/// llm:
///   require_model: true
///   require_route: true
///   provider: openai
/// secrets:
///   refresh_interval_secs: 60   # optional; 0 turns refresh off, with watch_files: false
///   watch_files: true           # optional
/// ```
///
/// [PPE documentation]: https://github.com/praxis-proxy/policy/blob/main/docs/content/index.md
/// [Policy enforcement with PPE]: https://github.com/praxis-proxy/praxis/blob/main/docs/security/policy-enforcement.md
/// [Identity configuration]: https://github.com/praxis-proxy/policy/blob/main/docs/content/apl/identity.md
/// [OIDC claim mapping]: https://github.com/praxis-proxy/policy/blob/main/docs/content/guides/identity-delegation.md#reading-claims-the-way-your-idp-writes-them
/// [Header assertions]: https://github.com/praxis-proxy/policy/blob/main/docs/content/reference/assertions.md
/// [Fetched metadata]: https://github.com/praxis-proxy/policy/blob/main/docs/content/apl/metadata.md
/// [Provider credentials]: https://github.com/praxis-proxy/policy/blob/main/docs/content/guides/provider-credentials.md
/// [Policy secret metrics]: https://github.com/praxis-proxy/praxis/blob/main/docs/operating/observability.md#policy-secret-metrics
/// [Vault delegation recipes]: https://github.com/praxis-proxy/policy/blob/main/docs/content/guides/identity-delegation.md#recipe-8-a-users-vault-stored-credential
/// [Structured request input]: https://github.com/praxis-proxy/policy/blob/main/docs/content/apl/pdp.md#structured-request-input
/// [normalized LLM input example]: https://github.com/praxis-proxy/praxis/blob/main/examples/configs/security/policy-llm-input.yaml
/// [MCP request policy example]: https://github.com/praxis-proxy/praxis/blob/main/examples/configs/security/policy-mcp-request.yaml
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent facts derived from the policy document; they combine rather than \
              enumerate, so a state machine would not model them"
)]
pub struct PolicyFilter {
    /// Whether the policy resolves identity at all.
    authenticates: bool,
    /// Filter-level configuration parsed from the YAML block. Held so
    /// `request_body_access` / `request_body_mode` / their response
    /// counterparts can branch on `body_access` per request.
    cfg: PolicyFilterConfig,
    /// Policy engine plugin manager — owns the loaded plugin instances and
    /// dispatches hook chains. Wrapped in `Arc` so offloaded hook
    /// dispatches can hold their own handle without borrowing `&self`.
    mgr: Arc<PolicyEngine>,
    /// Policy engine view containing only post rules that can run without a response body.
    response_context_mgr: Option<Arc<PolicyEngine>>,
    /// Re-reads declared secret values in the background; dropping the
    /// filter stops it.
    _secret_refresher: Option<Box<SecretRefresher>>,
    /// Derived from the loaded policy: it declares per-entity routes
    /// (tool/prompt/resource/llm). When true, authorization runs at the
    /// body phase, once the request is attributed to an entity.
    entity_routes: bool,
    /// Whether the policy declares MCP entity routes.
    mcp_routes: bool,
    /// Whether a tool response hook can inspect classified tool responses.
    mcp_post_tool: bool,
    /// Whether a prompt response hook can inspect `prompts/get` responses.
    mcp_post_prompt: bool,
    /// Whether a resource response hook can inspect `resources/read` responses.
    mcp_post_resource: bool,
    /// Whether the policy declares inference routes.
    llm_routes: bool,
    /// Whether the policy declares inference response hooks.
    llm_post: bool,
    /// Inference output obligations that cannot be evaluated over an event stream.
    stream_response_policy: StreamResponsePolicy,
    /// Whether a limiter runs at `ratelimit.pre_identity`.
    limit_pre: bool,
    /// Whether a limiter runs at `ratelimit.post_identity`.
    limit_post: bool,
    /// Whether a limiter runs at `ratelimit.llm_input`.
    limit_llm_input: bool,
    /// Whether a limiter reports at `ratelimit.llm_output`.
    limit_llm_output: bool,
    /// Request-head admission mode.
    head: HeadAdmission,
    /// Whether identity resolution requires the matched route.
    route_judges_identity: bool,
    /// Whether `http.request` has work: a handler or request assertions.
    /// Without entity routes, the filter is a pure L7 policy authorized at
    /// `on_request`; unclassified inference fallbacks use the same rules in
    /// the body phase.
    http_request_policy: bool,
    /// The policy's routed provider credentials, when it declares any.
    credential: Option<CredentialContract>,
    /// Whether the policy mints delegated tokens, whose upstream headers are
    /// known only per request.
    delegates: bool,
    /// Header names governed by request assertions.
    request_assertions: GovernedNames,
    /// Header names governed by response assertions.
    response_assertions: GovernedNames,
    /// Response hook to dispatch when the policy has response work.
    response_hook: Option<&'static str>,
    /// Route table used to match inference models.
    llm_route_table: Option<Arc<PolicyConfig>>,
    /// Whether the inference request-mutator warning was emitted.
    llm_request_mutator_warned: AtomicBool,
    /// Whether the inference response-mutator warning was emitted.
    llm_response_mutator_warned: AtomicBool,
    /// Bound on one response-phase hook dispatch, derived from the engine's
    /// per-plugin timeout.
    response_dispatch_timeout: std::time::Duration,
    /// Proxies trusted to report the client in `X-Forwarded-For`.
    trusted_proxies: Vec<CidrRange>,
    /// Identity source: authenticate locally (`Standard`) or consume a prior
    /// `Standard` instance's verified identity (`Authorize`).
    mode: PolicyMode,
    /// Whether to publish the typed identity snapshot a paired `mode:
    /// authorize` instance consumes.
    ///
    /// `false` until pipeline construction confirms (via
    /// [`HttpFilter::enable_request_policy_identity_handoff`]) that some
    /// reachable `mode: authorize` instance actually pairs with this one.
    /// Gating on a pipeline-validated flag, rather than publishing on every
    /// request this instance's `mode` and route shape make eligible, avoids
    /// cloning the subject/client/workload claims on every ordinary request
    /// of a deployment that never uses `mode: authorize` at all.
    ///
    /// [`HttpFilter::enable_request_policy_identity_handoff`]: crate::filter::HttpFilter::enable_request_policy_identity_handoff
    publishes_identity_handoff: bool,
    /// The transport installed on the engine, kept so tests can see which
    /// connector policy calls go through.
    #[cfg(all(test, feature = "policy-builtins"))]
    transport: Arc<PolicyHttpTransport>,
}

/// Typed identity slots a `standard` policy instance publishes for a later
/// `mode: authorize` instance in the same request to consume.
///
/// Crate-private and never constructed outside this filter: carries only
/// already-verified slots (no raw token, no delegation chain), and exists
/// purely so `mode: authorize` can rebuild CEL identity facts
/// (`subject.claims.*`, etc.) with their original JSON types rather than the
/// flattened string projection in the cross-crate [`AuthenticatedIdentity`]
/// contract.
#[derive(Clone, Debug, Default)]
struct PolicyIdentitySnapshot {
    /// Verified caller and typed claims.
    subject: Option<SubjectExtension>,
    /// Verified client application.
    client: Option<ClientExtension>,
    /// Verified caller workload.
    caller_workload: Option<WorkloadIdentity>,
}

/// Request-head admission supported by the policy configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum HeadAdmission {
    /// No head admission when `context_headers` or `session_id_header`
    /// require later header values.
    Off,
    /// Pre-identity rate limiting with identity resolution deferred to the route.
    Defer,
    /// The pre-identity limiter and the identity gate.
    Gate,
}

impl HeadAdmission {
    /// Select head admission for `cfg` and an optional identity-resolution blocker.
    pub(super) fn for_policy(cfg: &PolicyFilterConfig, blocker: Option<&str>) -> Self {
        if !cfg.context_headers.is_empty() || cfg.session_id_header.is_some() {
            Self::Off
        } else if blocker.is_some() {
            Self::Defer
        } else {
            Self::Gate
        }
    }

    /// Warn when route-specific authentication prevents early identity rejection.
    fn warn_on_defer(cfg: &PolicyFilterConfig, blocker: &str, llm_routes: bool) {
        let buffering = if cfg.body_access == BodyAccessMode::ReadOnly && !llm_routes {
            format!(
                "; request bodies are buffered, up to max_buffer_bytes ({}) or more if another \
                 filter asks for more, within body_limits.max_buffer_bytes and max_request_bytes, \
                 and a larger body gets 413",
                cfg.max_buffer_bytes
            )
        } else {
            String::new()
        };
        tracing::warn!(
            target: "policy.filter",
            "policy: {}: {blocker}, so only the route judges identity and unauthenticated \
             requests are rejected once it does, after the body is read{buffering}",
            cfg.config_path,
        );
    }
}

/// The rate-limit stages a policy declares, for tests.
#[cfg(all(test, feature = "policy-builtins"))]
#[derive(Debug, Default, Eq, PartialEq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "one independent fact per stage; a policy can declare any combination"
)]
pub(super) struct DeclaredStages {
    /// A limiter runs at `ratelimit.pre_identity`.
    pub(super) pre: bool,
    /// A limiter runs at `ratelimit.post_identity`.
    pub(super) post: bool,
    /// A limiter runs at `ratelimit.llm_input`.
    pub(super) llm_input: bool,
    /// A limiter reports at `ratelimit.llm_output`.
    pub(super) llm_output: bool,
}

impl PolicyFilter {
    /// Construct a filter from a parsed config. Loads the policy document
    /// referenced by `cfg.config_path`, registers bundled plugin
    /// factories, wires the policy visitor, and initializes the manager.
    /// Errors abort filter chain construction at server startup —
    /// failing fast is what we want for misconfigured policy.
    ///
    /// Policy calls, including the JWKS fetches made while initializing, go
    /// through `subrequest_connector`, or through a pool of their own without
    /// one.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if the referenced YAML cannot be read,
    /// the policy document fails to parse, or initialization fails (e.g., a
    /// JWKS endpoint or a Vault holding declared secrets is unreachable).
    ///
    /// [`FilterError`]: FilterError
    pub(crate) fn new(
        cfg: PolicyFilterConfig,
        subrequest_connector: Option<SubRequestConnector>,
    ) -> Result<Self, FilterError> {
        Self::build(cfg, subrequest_connector, false)
    }

    /// Compile policy and optionally initialize runtime resources.
    #[expect(clippy::too_many_lines, reason = "linear construction and policy shape validation")]
    fn build(
        mut cfg: PolicyFilterConfig,
        subrequest_connector: Option<SubRequestConnector>,
        validation_only: bool,
    ) -> Result<Self, FilterError> {
        cfg.validate_context_headers()
            .map_err(|e| -> FilterError { format!("policy: {e}").into() })?;
        cfg.session_id_header = cfg
            .normalized_session_id_header()
            .map_err(|e| -> FilterError { format!("policy: {e}").into() })?;
        cfg.secrets
            .validate()
            .map_err(|e| -> FilterError { format!("policy: {e}").into() })?;
        if cfg
            .environment
            .as_ref()
            .is_some_and(|environment| environment.trim().is_empty())
        {
            return Err("policy: environment must contain a non-whitespace character".into());
        }
        // One copy of the host registrations serves the FIPS check and every
        // engine below, so a registration made mid-build reaches neither.
        let host = super::HostRegistrations::snapshot();
        refuse_fips_blockers(praxis_tls::provider::required(), &host)?;

        // Validate addressable, nonzero limits. The pipeline additionally clamps
        // accumulation to body_limits.max_buffer_bytes before invoking this filter.
        if cfg.max_buffer_bytes == 0 {
            return Err("policy: max_buffer_bytes must be > 0".into());
        }
        if cfg.max_buffer_bytes > praxis_core::config::MAX_BUFFER_BYTES {
            return Err(format!(
                "policy: max_buffer_bytes ({}) exceeds the maximum ({})",
                cfg.max_buffer_bytes,
                praxis_core::config::MAX_BUFFER_BYTES
            )
            .into());
        }
        if cfg.llm.max_request_bytes == 0 {
            return Err("policy: llm.max_request_bytes must be > 0".into());
        }
        if cfg.llm.max_request_bytes > praxis_core::config::MAX_BUFFER_BYTES {
            return Err(format!(
                "policy: llm.max_request_bytes ({}) exceeds the maximum ({})",
                cfg.llm.max_request_bytes,
                praxis_core::config::MAX_BUFFER_BYTES
            )
            .into());
        }

        // Reject a malformed pinned-endpoint entry at startup rather than let it
        // silently never match at request time.
        praxis_core::connectivity::validate_host_entries("policy", &cfg.trusted_private_endpoints)?;
        let trusted_proxies = parse_trusted_proxies(&cfg.trusted_proxies)?;

        let yaml = std::fs::read_to_string(&cfg.config_path).map_err(|e| -> FilterError {
            format!("policy: failed to read config_path {}: {e}", cfg.config_path).into()
        })?;

        let replay = DpopReplay::from_config(cfg.dpop_replay_store, &yaml)?;
        let session_store: Arc<dyn ppe::SessionStore> = Arc::new(ppe::MemorySessionStore::new());
        let mgr = Arc::new(PolicyEngine::default());
        Self::install_plugins(&mgr, Arc::clone(&session_store));
        replay.install(&mgr);

        // The lazy connection pool must not bind to the temporary init runtime.
        let transport = Self::http_transport(
            subrequest_connector,
            cfg.allow_private_idp,
            &cfg.trusted_private_endpoints,
        );
        if !mgr.set_http_transport(Arc::<PolicyHttpTransport>::clone(&transport)) {
            // Set-once, and this manager was just constructed, so a refusal
            // means the engine changed under us rather than a double install.
            tracing::warn!(
                target: "policy.filter",
                "policy: an HTTP transport was already installed on a fresh engine"
            );
        }

        let secret_providers = secret_provider_registry(&transport, &host.secret_providers)?;

        // Host-supplied factories, for `kind:` values the engine does not
        // bundle. After the builtins on purpose: the factory registry is
        // last-writer-wins, so a host registering a bundled `kind` replaces it,
        // which is how a deployment swaps an implementation without forking.
        //
        // Re-read on every construction, not drained. `PolicyFilter::new` runs
        // again on each hot reload, and a registry emptied by the first read
        // would fail the reload with "no factory registered" for a config that
        // had been serving traffic.
        let builtin_jwt = !host.plugins.iter().any(|(kind, _)| kind == "identity/jwt");
        replay.require_builtin_jwt(builtin_jwt)?;
        Self::register_host_plugins(&mgr, &host.plugins);

        // Parsed separately because the engine does not retain the document.
        // The DPoP check runs before the engine builds any plugin, since the
        // JWT factory reads keys and installs its crypto provider. A parse
        // error is reported after the engine's own, more specific one.
        let parsed = ppe::praxis_policy_core::config::parse_config(&yaml);
        if let Ok(document) = &parsed {
            require_dpop_external_base_url(document)?;
            refuse_forwarded_query_credentials(document)?;
            let host_file = host.secret_providers.iter().any(|(kind, _)| kind == FILE_SECRET_KIND);
            require_file_secret_base_dir(document, host_file)?;
            if validation_only {
                for (name, provider) in &document.secrets.providers {
                    secret_providers.build(name, provider)?;
                }
            }
        }
        if !mgr.set_secret_providers(secret_providers) {
            tracing::warn!(
                target: "policy.filter",
                "policy: secret providers were already registered on a fresh engine"
            );
        }
        mgr.load_config_yaml(&yaml)
            .map_err(|e: Box<PluginError>| engine_error("load_config_yaml", &cfg.config_path, &e))?;

        if builtin_jwt && let Ok(document) = &parsed {
            super::construction::validate_jwks_sources(&mgr, document)?;
        }
        if !validation_only {
            let key = init_key(&cfg.config_path, &yaml, "main");
            Self::initialize_policy(&mgr, &cfg.config_path, key, cfg.init_timeout_secs)?;
        }

        // Shared once here so moving it into the route table does not copy
        // the whole config through this frame.
        let policy_config = share_config(parsed, &cfg.config_path)?;
        let credential = CredentialContract::from_config(&policy_config)?;
        let delegates = mgr.has_hooks_for(HOOK_TOKEN_DELEGATE);

        // Derive the evaluation shape from the loaded policy so the filter
        // needs no operator-set mode. `has_hooks_for` reports whether a hook
        // was wired by the policy (registered handler or route annotation).
        let mode = cfg.mode;
        if mode == PolicyMode::Authorize && mgr.has_hooks_for(HOOK_IDENTITY_RESOLVE) {
            return Err(format!(
                "policy: {} is configured with mode: authorize, which consumes a prior policy \
                 instance's verified identity, but its policy document declares identity plugins \
                 or an `identity:` hook. Move authentication to a separate identity-only (mode: \
                 standard, the default) policy file ordered earlier in the chain.",
                cfg.config_path,
            )
            .into());
        }
        let http_global = mgr.has_hooks_for(HOOK_HTTP_REQUEST);
        // The engine installs a route's pre and post halves independently, so a
        // route whose only declarations are `result.<field>` pipelines or
        // `post_invocation` steps registers the post hook and no pre hook. Both
        // halves count toward `mcp_routes`: the response phase dispatches off
        // `entity_routes`, so a post-only policy needs it true.
        let mcp_pre = mgr.has_hooks_for(HOOK_CMF_TOOL_PRE_INVOKE)
            || mgr.has_hooks_for(HOOK_CMF_PROMPT_PRE_INVOKE)
            || mgr.has_hooks_for(HOOK_CMF_RESOURCE_PRE_FETCH);
        // Split by entity: each post hook evaluates with the content
        // projected from its response (`ToolResult`, `PromptResult`,
        // `Resource`), and an uninspectable response fails closed.
        let mut mcp_post_tool = mgr.has_hooks_for(HOOK_CMF_TOOL_POST_INVOKE);
        let mut mcp_post_prompt = mgr.has_hooks_for(HOOK_CMF_PROMPT_POST_INVOKE);
        let mut mcp_post_resource = mgr.has_hooks_for(HOOK_CMF_RESOURCE_POST_FETCH);
        let mcp_post = mcp_post_tool || mcp_post_prompt || mcp_post_resource;
        // A route whose only declaration is a credential or authentication
        // registers no hook, but its entity still has to be evaluated: only
        // the body names the route whose resolvers decide.
        let opted_in = credential.as_ref().is_some_and(CredentialContract::opted_in);
        let unhooked = |route: &RouteEntry| opted_in || route_authenticates(&policy_config, route);
        let mcp_routes = mcp_pre
            || mcp_post
            || policy_config
                .routes
                .iter()
                .any(|route| selects_mcp_entity(route) && unhooked(route));
        let mut llm_post = mgr.has_hooks_for(HOOK_CMF_LLM_OUTPUT);
        let limit_llm_input = mgr.has_hooks_for(HOOK_RATELIMIT_LLM_INPUT);
        let limit_llm_output = mgr.has_hooks_for(HOOK_RATELIMIT_LLM_OUTPUT);
        Self::refuse_read_only_report(&cfg, limit_llm_output)?;
        // A limiter-only policy must still take the inference path or it never runs.
        // A post-only route still needs request state for response dispatch.
        let llm_routes = mgr.has_hooks_for(HOOK_CMF_LLM_INPUT)
            || llm_post
            || limit_llm_input
            || policy_config
                .routes
                .iter()
                .any(|route| route.llm.is_some() && unhooked(route));
        let entity_routes = mcp_routes || llm_routes;
        // A name no route matches runs a catch-all built from `global` and
        // `global.defaults.<entity>`. `has_hooks_for` above counts one that
        // carries an entity default, which runs nowhere else, and leaves out a
        // `global`-only one, which `http.request` already runs. Once entity
        // hooks dispatch, judge an unrouted name's response by its catch-all,
        // `global` response rules included.
        mcp_post_tool |= mcp_routes && mgr.has_entity_catchall_for(HOOK_CMF_TOOL_POST_INVOKE);
        mcp_post_prompt |= mcp_routes && mgr.has_entity_catchall_for(HOOK_CMF_PROMPT_POST_INVOKE);
        mcp_post_resource |= mcp_routes && mgr.has_entity_catchall_for(HOOK_CMF_RESOURCE_POST_FETCH);
        llm_post |= llm_routes && mgr.has_entity_catchall_for(HOOK_CMF_LLM_OUTPUT);
        let mcp_post_prompt_resource = mcp_post_prompt || mcp_post_resource;

        let dispatch_timeout = response_dispatch_timeout(policy_config.engine_settings.plugin_timeout);
        let stream_response_policy = if llm_post {
            stream_response_policy(&yaml, &policy_config, &mgr)?
        } else {
            StreamResponsePolicy::default()
        };
        let response_context_mgr = if llm_post {
            metadata_only_policy(&yaml)?
                .map(|filtered| {
                    Self::load_policy_engine(
                        &filtered,
                        &cfg.config_path,
                        Arc::clone(&transport),
                        (!validation_only)
                            .then(|| (init_key(&cfg.config_path, &yaml, "response"), cfg.init_timeout_secs)),
                        Arc::clone(&session_store),
                        &host,
                        &replay,
                    )
                })
                .transpose()?
        } else {
            None
        };
        let request_assertions = GovernedNames::from_config(&policy_config, Direction::Request);
        let response_assertions = GovernedNames::from_config(&policy_config, Direction::Response);
        let http_request_policy = http_global || opted_in || !request_assertions.is_empty();
        if entity_routes && http_request_policy {
            for message in identity_only_fallback_warnings(&cfg, mcp_routes, llm_routes) {
                tracing::warn!(target: "policy.filter", "{message}");
            }
        }

        if llm_routes {
            Self::warn_on_inference_gaps(&policy_config, &cfg, llm_post);
        }
        Self::warn_on_inert_inference_defaults(&policy_config, llm_routes);
        super::credential_warning::warn_on_forwarded_credentials(&policy_config);
        Self::check_session_id_header(&cfg, &policy_config, &yaml)?;
        warn_on_rate_limits(&policy_config, &cfg.config_path);
        Self::warn_on_entity_response_gaps(&cfg, mcp_post_tool, mcp_post_prompt_resource);

        // Reject an `http:` route that no classified request can reach.
        if let Some(message) = Self::http_route_beside_entity_routes(&yaml, mcp_routes) {
            return Err(message.into());
        }

        // Reject controls that cannot reach the writable response-header phase.
        let unreachable = unreachable_response_levels(&policy_config);
        if !unreachable.is_empty() {
            return Err(format!(
                "policy: {} declares `assertions.response:` that praxis cannot apply. A response \
                 contract is applied at the response header phase, which carries the entity-less \
                 HTTP coordinates, so only `global:`, `global.defaults.http:` and an `http:` route \
                 can reach one. Move the block to one of those, or drop it.",
                unreachable.join(", "),
            )
            .into());
        }

        let response_hook =
            (mgr.has_hooks_for(HOOK_HTTP_RESPONSE) || !response_assertions.is_empty()).then_some(HOOK_HTTP_RESPONSE);

        let limit_pre = mgr.has_hooks_for(HOOK_RATELIMIT_PRE_IDENTITY);
        let blocker = entity_routes.then(|| head_identity_blocker(&policy_config)).flatten();
        let head = HeadAdmission::for_policy(&cfg, blocker.as_deref());
        if let Some(blocker) = blocker.as_deref() {
            HeadAdmission::warn_on_defer(&cfg, blocker, llm_routes);
        }
        let secret_refresher = (!validation_only)
            .then(|| {
                let engines = std::iter::once(&mgr)
                    .chain(response_context_mgr.as_ref())
                    .map(Arc::downgrade);
                SecretRefresher::start(
                    &cfg.secrets,
                    &policy_config.secrets,
                    &cfg.config_path,
                    engines.collect(),
                    dispatch_timeout,
                )
            })
            .flatten()
            .map(Box::new);
        let llm_route_table = llm_routes.then_some(policy_config);
        let limit_post = mgr.has_hooks_for(HOOK_RATELIMIT_POST_IDENTITY);

        Ok(Self {
            authenticates: mgr.has_hooks_for(HOOK_IDENTITY_RESOLVE),
            cfg,
            mgr,
            response_context_mgr,
            _secret_refresher: secret_refresher,
            entity_routes,
            mcp_routes,
            mcp_post_tool,
            mcp_post_prompt,
            mcp_post_resource,
            llm_routes,
            llm_post,
            stream_response_policy,
            limit_pre,
            limit_post,
            limit_llm_input,
            limit_llm_output,
            head,
            route_judges_identity: blocker.is_some(),
            http_request_policy,
            credential,
            delegates,
            request_assertions,
            response_assertions,
            response_hook,
            llm_route_table,
            llm_request_mutator_warned: AtomicBool::new(false),
            llm_response_mutator_warned: AtomicBool::new(false),
            response_dispatch_timeout: dispatch_timeout,
            trusted_proxies,
            mode,
            publishes_identity_handoff: false,
            #[cfg(all(test, feature = "policy-builtins"))]
            transport,
        })
    }

    /// Initialize a policy within `timeout_secs`, subject to initialization admission.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if initialization fails, exceeds its deadline,
    /// or cannot start.
    ///
    /// [`FilterError`]: crate::FilterError
    fn initialize_policy(
        manager: &Arc<PolicyEngine>,
        source: &str,
        key: u64,
        timeout_secs: u64,
    ) -> Result<(), FilterError> {
        let ticket = admit_init(key)?;
        let init_timeout = std::time::Duration::from_secs(timeout_secs);
        let config_path = source.to_owned();
        let (done, outcome) = std::sync::mpsc::sync_channel(1);
        let exit = ticket.exit_guard();
        let mgr = Arc::clone(manager);
        // A synchronous factory may run inside an async runtime, and a provider
        // can block without yielding. Both require a separate initialization thread.
        std::thread::Builder::new()
            .name("policy-init".to_owned())
            .spawn(move || {
                let init = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    run_initialize(&mgr, &config_path, init_timeout)
                }))
                .unwrap_or_else(|panic| Err(init_panic_error(&*panic)));
                let _unused = done.send(init);
                // The engine reference goes first, so a detached thread stays
                // counted until it is released.
                drop(mgr);
                drop(exit);
            })
            .map_err(|e| format!("policy: failed to spawn init thread: {e}"))?;
        // The channel deadline also bounds reads that a Tokio timeout cannot interrupt.
        await_init(&outcome, &ticket, init_timeout)
    }

    /// Load one PPE view of the policy document, with the host factories in
    /// `host`, and initialize it when `init` gives its admission key and
    /// timeout.
    #[expect(
        clippy::too_many_arguments,
        reason = "the engine inputs one filter build shares across its engines"
    )]
    fn load_policy_engine(
        yaml: &str,
        source: &str,
        transport: Arc<PolicyHttpTransport>,
        init: Option<(u64, u64)>,
        session_store: Arc<dyn ppe::SessionStore>,
        host: &super::HostRegistrations,
        replay: &DpopReplay,
    ) -> Result<Arc<PolicyEngine>, FilterError> {
        let manager = Arc::new(PolicyEngine::default());
        Self::install_plugins(&manager, session_store);
        replay.install(&manager);
        if !manager.set_secret_providers(secret_provider_registry(&transport, &host.secret_providers)?) {
            tracing::warn!(
                target: "policy.filter",
                "policy: secret providers were already registered on a fresh engine"
            );
        }
        if !manager.set_http_transport(transport) {
            tracing::warn!(
                target: "policy.filter",
                "policy: an HTTP transport was already installed on a fresh engine"
            );
        }
        Self::register_host_plugins(&manager, &host.plugins);
        manager
            .load_config_yaml(yaml)
            .map_err(|error: Box<PluginError>| -> FilterError {
                format!("policy: load_config_yaml failed for {source}: {error}").into()
            })?;

        if let Some((key, timeout_secs)) = init {
            Self::initialize_policy(&manager, source, key, timeout_secs)?;
        }
        Ok(manager)
    }

    /// Register a fresh factory from each host plugin registration in `makers`.
    fn register_host_plugins(manager: &PolicyEngine, makers: &[(String, PolicyPluginFactoryFn)]) {
        if !makers.is_empty() {
            tracing::info!(
                count = makers.len(),
                "policy: registering host-supplied plugin factories"
            );
        }
        for (kind, factory) in super::host_plugins::host_plugin_factories(makers) {
            tracing::debug!(target: "policy.filter", kind = %kind, "registering host plugin factory");
            manager.register_factory(kind, factory);
        }
    }

    /// Fill the detached-initialization cap of one policy's main engine, as
    /// stalled builds would; dropping the guards lets those builds exit.
    #[cfg(all(test, feature = "policy-builtins"))]
    pub(super) fn stall_inits(source: &str, yaml: &str) -> Vec<InitExit> {
        std::iter::from_fn(|| {
            let ticket = admit_init(init_key(source, yaml, "main")).ok()?;
            ticket.detach();
            Some(ticket.exit_guard())
        })
        .collect()
    }

    /// Test whether the validation filter initialized runtime resources.
    #[cfg(all(test, feature = "policy-builtins"))]
    pub(super) fn engine_is_initialized(&self) -> bool {
        self.mgr.is_initialized()
    }

    /// Test accessor for the main engine.
    #[cfg(all(test, feature = "policy-builtins"))]
    pub(super) fn engine(&self) -> &PolicyEngine {
        &self.mgr
    }

    /// Test accessor for the engine the response half dispatches to, if any.
    #[cfg(all(test, feature = "policy-builtins"))]
    pub(super) fn response_context_engine(&self) -> Option<&PolicyEngine> {
        self.response_context_mgr.as_deref()
    }

    /// Test accessor: whether a refresh thread runs for this filter.
    #[cfg(all(test, feature = "policy-builtins"))]
    #[expect(
        clippy::used_underscore_binding,
        reason = "the field is otherwise held only for its Drop"
    )]
    pub(super) fn refreshes_secrets(&self) -> bool {
        self._secret_refresher
            .as_ref()
            .is_some_and(|refresher| refresher.is_running())
    }

    /// Test accessor: reports when this filter's refresh thread exits.
    #[cfg(all(test, feature = "policy-builtins"))]
    #[expect(
        clippy::used_underscore_binding,
        reason = "the field is otherwise held only for its Drop"
    )]
    pub(super) fn secret_refresh_exited(&self) -> Option<super::secret_refresh::Exited> {
        self._secret_refresher.as_ref()?.exited()
    }

    /// Test accessor for every engine the filter owns.
    #[cfg(all(test, feature = "policy-builtins"))]
    pub(super) fn engines(&self) -> Vec<Arc<PolicyEngine>> {
        std::iter::once(&self.mgr)
            .chain(self.response_context_mgr.as_ref())
            .cloned()
            .collect()
    }

    /// Test accessor for the transport installed on the engine.
    #[cfg(all(test, feature = "policy-builtins"))]
    pub(super) fn transport(&self) -> &PolicyHttpTransport {
        &self.transport
    }

    /// Test accessor for the hook the response half dispatches, if any.
    #[cfg(all(test, feature = "policy-builtins"))]
    pub(super) fn response_hook(&self) -> Option<&'static str> {
        self.response_hook
    }

    /// Test accessor for the shape derived from the loaded policy:
    /// `(http_request_policy, entity_routes)`.
    #[cfg(all(test, feature = "policy-builtins"))]
    pub(super) fn derived_shape(&self) -> (bool, bool) {
        (self.http_request_policy, self.entity_routes)
    }

    /// Return the rate-limit stages this policy declares, for tests.
    #[cfg(all(test, feature = "policy-builtins"))]
    pub(super) fn limit_stages(&self) -> DeclaredStages {
        DeclaredStages {
            pre: self.limit_pre,
            post: self.limit_post,
            llm_input: self.limit_llm_input,
            llm_output: self.limit_llm_output,
        }
    }

    /// Return `(llm_routes, llm_post)` for tests.
    #[cfg(all(test, feature = "policy-builtins"))]
    pub(super) fn derived_llm_shape(&self) -> (bool, bool) {
        (self.llm_routes, self.llm_post)
    }

    /// Return the emitted request and response mutation-warning flags for tests.
    #[cfg(all(test, feature = "policy-builtins"))]
    pub(super) fn mutation_warning_flags(&self) -> (bool, bool) {
        (
            self.llm_request_mutator_warned.load(Ordering::Relaxed),
            self.llm_response_mutator_warned.load(Ordering::Relaxed),
        )
    }

    /// Warn about inference configurations that can skip policy evaluation.
    fn warn_on_inference_gaps(policy_config: &PolicyConfig, cfg: &PolicyFilterConfig, llm_post: bool) {
        let has_catch_all = policy_config
            .routes
            .iter()
            .filter_map(|route| route.llm.as_ref())
            .any(selector_matches_any_model);
        if !has_catch_all && !cfg.llm.require_route {
            tracing::warn!(
                target: "policy.filter",
                "policy declares `llm:` routes, no catch-all `llm: \"*\"` route, and \
                 `llm.require_route: false`: a model no route selects is evaluated by no policy at \
                 all and is admitted. Keep `llm.require_route: true` (default) to fail closed, or \
                 add a catch-all route that denies.",
            );
            Self::warn_on_list_form_catch_all(policy_config);
        }
        if llm_post {
            Self::warn_on_inference_response_gaps(cfg);
        }
    }

    /// Refuse a token limiter that reports usage under `body_access: read_only`.
    ///
    /// The report reads `usage` out of the buffered response, and `read_only`
    /// leaves the response streaming. Buffering it for the report would change
    /// delivery for every filter in the pipeline, and a report only observes, so
    /// the combination is refused instead of letting the budget silently never settle.
    fn refuse_read_only_report(cfg: &PolicyFilterConfig, limit_llm_output: bool) -> Result<(), FilterError> {
        if limit_llm_output && matches!(cfg.body_access, BodyAccessMode::ReadOnly) {
            return Err(format!(
                "policy: {}: a token rate limit reports usage from the response body, which \
                 `body_access: read_only` does not buffer: set `body_access: read_write`",
                cfg.config_path,
            )
            .into());
        }
        Ok(())
    }

    /// Report inference response rules that cannot cover every response.
    fn warn_on_inference_response_gaps(cfg: &PolicyFilterConfig) {
        if !matches!(cfg.body_access, BodyAccessMode::ReadWrite) {
            tracing::warn!(
                target: "policy.filter",
                "policy declares response-phase `llm:` rules (`post_invocation`) but \
                 `body_access` is `read_only`, which does not buffer the response: rules that \
                 need response content will not run. A host may still trigger metadata-only \
                 response policy by supplying `PolicyResponseContext`; otherwise set \
                 `body_access: read_write`.",
            );
        }
    }

    /// Warn when configured MCP entity response rules cannot run.
    fn warn_on_entity_response_gaps(cfg: &PolicyFilterConfig, post_tool: bool, post_prompt_resource: bool) {
        if post_tool && !matches!(cfg.body_access, BodyAccessMode::ReadWrite) {
            tracing::warn!(
                target: "policy.filter",
                "policy declares response-phase `tool:` rules (`result.<field>` or \
                 `post_invocation`) but `body_access` is `read_only`, which does not buffer the \
                 response: those rules will never run. Set `body_access: read_write` to enable \
                 them.",
            );
        }
        if post_prompt_resource && !matches!(cfg.body_access, BodyAccessMode::ReadWrite) {
            tracing::warn!(
                target: "policy.filter",
                "policy declares response-phase `prompt:` or `resource:` rules (`result.<field>` \
                 or `post_invocation`), but `body_access` is `read_only`, which does not buffer \
                 the response: those rules will never run. Set `body_access: read_write` to \
                 enable them.",
            );
        }
    }

    /// Return a load error for an `http:` authorization route alongside MCP
    /// entity routes, or `None` when no such route exists.
    pub(super) fn http_route_beside_entity_routes(yaml: &str, mcp_routes: bool) -> Option<String> {
        if !mcp_routes {
            return None;
        }
        // RouteEntry omits authorization steps, so inspect the raw YAML and
        // reject a parse failure rather than skip this check.
        let Ok(doc) = serde_yaml::from_str::<serde_yaml::Value>(yaml) else {
            return Some(
                "policy: praxis could not re-read the policy document to check the `http:` route \
                 contract. Refusing to load, because an `http:` route whose `authorization:` \
                 never runs cannot be ruled out."
                    .to_owned(),
            );
        };
        let routes = doc.get("routes").and_then(serde_yaml::Value::as_sequence)?;
        let offenders = routes
            .iter()
            .filter(|route| route.get("http").is_some() && route.get("authorization").is_some())
            .count();
        if offenders == 0 {
            return None;
        }
        Some(format!(
            "policy: {offenders} `http:` route(s) declare `authorization:` alongside MCP entity \
             routes. A tool, prompt, or resource call is evaluated against its entity route, so \
             those steps never gate one, though they would gate MCP messages that name no entity, \
             such as `initialize` or the server's stream. Move rules every MCP message must pass \
             into the `global` block, which every route layers in, or front non-MCP traffic with \
             a separate listener/filter. A route-scoped `authentication:` list or \
             `assertions.request.credential` opt-in is unaffected and may stay."
        ))
    }

    /// Warn which writers can set `session_id_header`, and refuse one that
    /// carries a credential: the value would become
    /// `agent.asserted_session_id`, which plugins and PDPs can read, and a
    /// session that changes with every token refresh. Kept out of line so it
    /// does not grow `build`'s stack frame.
    #[inline(never)]
    fn check_session_id_header(cfg: &PolicyFilterConfig, policy: &PolicyConfig, yaml: &str) -> Result<(), FilterError> {
        const CREDENTIAL_HEADERS: [&str; 4] = ["authorization", "proxy-authorization", "cookie", "set-cookie"];
        let Some(name) = cfg.session_id_header.as_deref() else {
            return Ok(());
        };
        let resolver_reads = super::credential_warning::resolver_headers(policy)
            .iter()
            .any(|header| header.eq_ignore_ascii_case(name));
        if CREDENTIAL_HEADERS.contains(&name) || resolver_reads {
            return Err(format!(
                "policy: session_id_header `{name}` carries a credential, which would become a session id that \
                 plugins can read; name a header that carries only the session"
            )
            .into());
        }
        Self::warn_on_session_id_header(name);
        if !Self::session_store_expires(yaml) {
            tracing::warn!(
                target: "policy.filter",
                "policy: session_id_header `{name}` is set but the policy's `global.session_store` has no \
                 `ttl_seconds`, so asserted sessions never expire: each subject's asserted budget \
                 (`max_sessions_per_subject`, 1,000 by default) fills, and its next new session is refused with \
                 `session.capacity_exceeded` until restart"
            );
        }
        Ok(())
    }

    /// Whether the policy's `global.session_store` sets `ttl_seconds`. A
    /// document that cannot be read as YAML here was refused earlier.
    fn session_store_expires(yaml: &str) -> bool {
        serde_yaml::from_str::<serde_yaml::Value>(yaml)
            .ok()
            .and_then(|doc| doc.get("global")?.get("session_store")?.get("ttl_seconds").cloned())
            .is_some_and(|ttl| !ttl.is_null())
    }

    /// Warn which writers can set `session_id_header` before policy reads it.
    fn warn_on_session_id_header(name: &str) {
        if praxis_core::reserved_headers::is_reserved(name) {
            tracing::warn!(
                target: "policy.filter",
                "policy: session_id_header `{name}` is a reserved name, so only a Praxis filter can set it, and a \
                 policy with entity or LLM routes or `body_access: read_write` reads it before any filter's \
                 `on_request` runs; only a write made before that counts, such as a `json_body_field` promotion, \
                 whose value comes from the client"
            );
        } else {
            tracing::warn!(
                target: "policy.filter",
                "policy: session_id_header `{name}` is not a reserved name, so Praxis uses its value as it arrives \
                 and a client that sends it picks its own policy session; a gateway in front of Praxis must set or \
                 strip it. Filters inside Praxis cannot reliably change it: a policy with entity or LLM routes or \
                 `body_access: read_write` reads it before any filter's `on_request` runs"
            );
        }
    }

    /// Warn when inference defaults have no route to apply them.
    fn warn_on_inert_inference_defaults(policy_config: &PolicyConfig, llm_routes: bool) {
        if llm_routes || !policy_config.global.defaults.contains_key(ENTITY_LLM) {
            return;
        }
        tracing::warn!(
            target: "policy.filter",
            "policy declares `global.defaults.llm` but neither it nor an `llm:` route has an \
             inference rule, so no inference call is evaluated and the default does not apply. \
             Add an `authorization:` rule to the default, or an `llm:` route.",
        );
    }

    /// Warn when a list containing `"*"` is mistaken for a catch-all.
    fn warn_on_list_form_catch_all(policy_config: &PolicyConfig) {
        let has_list_form = policy_config
            .routes
            .iter()
            .filter_map(|route| route.llm.as_ref())
            .any(selector_lists_any_model_literal);
        if has_list_form {
            tracing::warn!(
                target: "policy.filter",
                "policy declares an `llm:` route whose selector is a LIST containing \"*\": a list \
                 selector matches model names exactly, so that route selects only a model literally \
                 named `*`. Write the catch-all as the bare string `llm: \"*\"`.",
            );
        }
    }

    /// Build a filter from its YAML config without the runtime's sub-request
    /// connector, so its policy calls open a connection pool of their own.
    ///
    /// A [`FilterRegistry`] builds `policy` filters with the connector handed
    /// to [`FilterRegistry::set_policy_connector`] instead.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if the config block fails to parse
    /// as a `PolicyFilterConfig` or filter construction fails.
    ///
    /// [`FilterRegistry`]: crate::FilterRegistry
    /// [`FilterRegistry::set_policy_connector`]: crate::FilterRegistry::set_policy_connector
    /// [`FilterError`]: FilterError
    pub fn from_config(config: &serde_yaml::Value) -> Result<Box<dyn HttpFilter>, FilterError> {
        let cfg: PolicyFilterConfig = parse_filter_config("policy", config)?;
        Ok(Box::new(Self::new(cfg, None)?))
    }

    /// Build a filter from its YAML config whose policy calls go through
    /// `subrequest_connector`, or through a pool of their own without one.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if the config block fails to parse
    /// as a `PolicyFilterConfig` or filter construction fails.
    ///
    /// [`FilterError`]: FilterError
    pub(crate) fn from_config_with_connector(
        config: &serde_yaml::Value,
        subrequest_connector: Option<SubRequestConnector>,
        validation_only: bool,
    ) -> Result<Self, FilterError> {
        let cfg: PolicyFilterConfig = parse_filter_config("policy", config)?;
        Self::build(cfg, subrequest_connector, validation_only)
    }

    /// The current request's headers, lowercased, duplicate field lines
    /// comma-joined. Identity and policy input read [`RequestFacts`] instead;
    /// this is for comparing against what the upstream will receive.
    ///
    /// [`RequestFacts`]: RequestFacts
    pub(super) fn snapshot_headers(ctx: &HttpFilterContext<'_>) -> std::collections::HashMap<String, String> {
        super::request_facts::snapshot_headers(&ctx.request.headers)
    }

    /// Capture this pipeline instance's [`RequestFacts`] at its first callback.
    ///
    /// [`RequestFacts`]: RequestFacts
    fn capture_request_facts(&self, ctx: &mut HttpFilterContext<'_>) {
        if ctx.current_filter_id.is_some() && Self::stored_request_facts(ctx).is_none() {
            let facts = Arc::new(RequestFacts::capture(ctx, &self.trusted_proxies));
            state_mut(ctx).facts = Some(facts);
        }
    }

    /// Resolve `session_id_header` once, where this instance decides: at
    /// admission, or for entity routes at the end of the request body. It
    /// reads the effective headers, so an earlier filter's set or removal up
    /// to that point counts. An absent,
    /// empty, removed or ambiguous value leaves no asserted session, so the
    /// client's own value never outlives a trusted filter's change. So does a
    /// request that sends the header on more than one line or as non-text
    /// bytes, since the upstream might read a different value than policy.
    fn capture_asserted_session(&self, ctx: &mut HttpFilterContext<'_>) {
        let Some(name) = self.cfg.session_id_header.as_deref() else {
            return;
        };
        if state(ctx).is_some_and(|state| state.asserted_session.get().is_some()) {
            return;
        }
        let value = http::HeaderName::from_bytes(name.as_bytes())
            .ok()
            .and_then(|header| Self::effective_session_header(ctx, &header));
        let _already_set = state_mut(ctx).asserted_session.set(value);
    }

    /// The value `header` has for this filter: an earlier filter's write
    /// whatever the client sent, else the client's single line of text.
    fn effective_session_header(ctx: &HttpFilterContext<'_>, header: &http::HeaderName) -> Option<String> {
        use crate::{
            condition::HeaderSource as _,
            context::{EffectiveHeaders, PendingHeaderResult, TrustedHeaderState},
        };

        let mutated = !matches!(ctx.pending_header_value(header), Ok(PendingHeaderResult::Absent))
            || !matches!(ctx.resolve_trusted_header_state(header), Ok(TrustedHeaderState::Absent));
        if !mutated && !Self::single_text_line(&ctx.request.headers, header) {
            return None;
        }
        match EffectiveHeaders(ctx).header(header) {
            Ok(Some(value)) if !value.is_empty() => Some(value.into_owned()),
            Ok(_) => None,
            Err(_err) => {
                tracing::warn!(
                    target: "policy.filter",
                    header = header.as_str(),
                    "session_id_header has conflicting values; ignoring it for the session"
                );
                None
            },
        }
    }

    /// Whether `headers` carries `name` on at most one line of text. Several
    /// lines, or bytes that are not text, could let policy and the upstream
    /// read different values, so the session header is ignored then.
    fn single_text_line(headers: &http::HeaderMap, name: &http::HeaderName) -> bool {
        let mut lines = headers.get_all(name).iter();
        let single = match (lines.next(), lines.next()) {
            (Some(line), None) => line.to_str().is_ok(),
            (None, _) => true,
            (Some(_), Some(_)) => false,
        };
        if !single {
            tracing::warn!(
                target: "policy.filter",
                header = name.as_str(),
                "session_id_header arrived on several lines or as non-text bytes; ignoring it for the session"
            );
        }
        single
    }

    /// The facts this instance captured, if any.
    fn stored_request_facts(ctx: &HttpFilterContext<'_>) -> Option<Arc<RequestFacts>> {
        state(ctx).and_then(|state| state.facts.clone())
    }

    /// Invoke `hook`, threading this instance's context table through it.
    ///
    /// # Errors
    ///
    /// Fails when an earlier dispatch lost the table.
    async fn invoke<H: HookTypeDef>(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        hook: &'static str,
        payload: H::Payload,
        extensions: Extensions,
    ) -> Result<PipelineResult, FilterError> {
        let table = state_mut(ctx).take_table()?;
        // The engine owns these tasks; awaiting their handles would delay the request.
        let (mut result, _background) = Box::pin(self.mgr.invoke_named::<H>(hook, payload, extensions, table)).await;
        state_mut(ctx).restore_table(std::mem::take(&mut result.context_table));
        Ok(result)
    }

    /// What a hook invocation sees of the request: the captured facts, the
    /// trusted header overlays, and the secret provenance of applied
    /// assertions. Without a capture, the facts are captured per call.
    fn request_view(
        ctx: &HttpFilterContext<'_>,
        context_headers: &std::collections::HashMap<super::config::ContextField, String>,
        trusted_proxies: &[CidrRange],
    ) -> RequestView {
        let facts =
            Self::stored_request_facts(ctx).unwrap_or_else(|| Arc::new(RequestFacts::capture(ctx, trusted_proxies)));
        let mut headers = facts.headers_with_reserved(&ctx.request.headers);
        Self::overlay_effective_context_headers(ctx, &mut headers, context_headers);
        let secret_headers = ctx
            .extensions
            .get::<AssertedSecretHeaders>()
            .map(|asserted| asserted.0.clone())
            .unwrap_or_default();
        let asserted_session = state(ctx).and_then(|state| state.asserted_session.get().cloned().flatten());
        RequestView::new(facts, headers, secret_headers).with_asserted_session(asserted_session)
    }

    /// Overlay effective header values for `context_headers` targets onto
    /// a pre-built snapshot. [`snapshot_headers`] reads only the original
    /// request; a filter ahead of `policy` that sets a reserved-prefix
    /// header in `on_request` (or promotes one during pre-read) writes to
    /// the pending-mutation queues, not to `ctx.request.headers`. This
    /// method reads those pending writes through [`EffectiveHeaders`] for
    /// the specific header names referenced by `context_headers`, so the
    /// body-phase `extensions_from_identity` sees them.
    ///
    /// [`snapshot_headers`]: Self::snapshot_headers
    /// [`EffectiveHeaders`]: crate::context::EffectiveHeaders
    fn overlay_effective_context_headers(
        ctx: &HttpFilterContext<'_>,
        snapshot: &mut std::collections::HashMap<String, String>,
        context_headers: &std::collections::HashMap<super::config::ContextField, String>,
    ) {
        use crate::{condition::HeaderSource as _, context::EffectiveHeaders};

        if context_headers.is_empty() {
            return;
        }
        let effective = EffectiveHeaders(ctx);
        for header_name in context_headers.values() {
            let lower = header_name.to_ascii_lowercase();
            let Ok(hname) = http::header::HeaderName::from_bytes(lower.as_bytes()) else {
                continue;
            };
            if let Ok(Some(v)) = effective.header(&hname) {
                snapshot.insert(lower, v.into_owned());
            }
        }
    }

    /// Build a fresh `IdentityPayload` from the view's headers and client
    /// address. `raw_token` is left empty: each registered identity plugin
    /// reads its own configured header from `headers` instead. The client
    /// host is the `http.client_address` value, so a plugin's per-client
    /// state (the `identity/basic` failure limit) keys on the same address.
    fn identity_payload(view: &RequestView) -> IdentityPayload {
        let payload = IdentityPayload::new(String::new(), TokenSource::Bearer).with_headers(view.headers().clone());
        match view.client_address() {
            Some(address) => payload.with_client_host(address),
            None => payload,
        }
    }

    /// Build identity extensions with route coordinates and request attributes.
    ///
    /// Both are required to select route-scoped authentication; omitting the
    /// request line could silently fall back to the global authenticator.
    fn identity_extensions(
        view: &RequestView,
        entity_type: &str,
        entity_name: &str,
        cfg: &PolicyFilterConfig,
    ) -> Extensions {
        Extensions {
            meta: Some(Arc::new(MetaExtension {
                entity_type: Some(entity_type.to_owned()),
                entity_name: Some(entity_name.to_owned()),
                scope: cfg.context_meta.scope.clone(),
                ..Default::default()
            })),
            http: Some(Arc::new(view.http_extension())),
            request: view.get_request_context_with_environment(cfg.environment.as_deref()),
            ..Default::default()
        }
    }

    /// Run `ratelimit.pre_identity` once per request, on the HTTP coordinates
    /// and the request as first captured, before any identity resolution.
    ///
    /// # Errors
    ///
    /// Fails when an earlier dispatch lost the context table.
    async fn pre_identity_limit(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        view: &RequestView,
    ) -> Result<Option<Rejection>, FilterError> {
        if !self.limit_pre || state(ctx).is_some_and(|state| state.limits.pre_identity) {
            return Ok(None);
        }
        state_mut(ctx).limits.pre_identity = true;
        let ext = Self::identity_extensions(view, ENTITY_HTTP, ENTITY_NAME_GLOBAL, &self.cfg);
        let result = self
            .invoke::<HttpHook>(ctx, HOOK_RATELIMIT_PRE_IDENTITY, HttpPayload, ext)
            .await?;
        if result.continue_processing {
            return Ok(None);
        }
        tracing::debug!(target: "policy.filter", "rate limit deny (pre-identity)");
        Ok(Some(rate_limit_rejection(result.violation.as_ref())))
    }

    /// Whether `ratelimit.post_identity` still has to run for this request.
    fn post_identity_limit_pending(&self, ctx: &HttpFilterContext<'_>) -> bool {
        self.limit_post && !state(ctx).is_some_and(|state| state.limits.post_identity)
    }

    /// Run `ratelimit.post_identity` once per request, after the final
    /// identity resolution and before authorization, on `extensions`: the
    /// final route coordinates and the resolved identity.
    ///
    /// # Errors
    ///
    /// Fails when an earlier dispatch lost the context table.
    async fn post_identity_limit(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        extensions: &Extensions,
    ) -> Result<Option<LimitDenied>, FilterError> {
        if !self.post_identity_limit_pending(ctx) {
            return Ok(None);
        }
        state_mut(ctx).limits.post_identity = true;
        let result = self
            .invoke::<HttpHook>(ctx, HOOK_RATELIMIT_POST_IDENTITY, HttpPayload, extensions.clone())
            .await?;
        if result.continue_processing {
            return Ok(None);
        }
        tracing::debug!(target: "policy.filter", "rate limit deny (post-identity)");
        Ok(Some(LimitDenied(result.violation)))
    }

    /// Run `ratelimit.llm_input` once per LLM request, after `cmf.llm_input`
    /// returns allow and before the upstream call, on the full LLM extensions.
    ///
    /// # Errors
    ///
    /// Fails when an earlier dispatch lost the context table.
    async fn llm_input_limit(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        payload: MessagePayload,
        extensions: &Extensions,
    ) -> Result<Option<LimitDenied>, FilterError> {
        if state(ctx).is_some_and(|s| s.limits.llm_input) {
            return Ok(None);
        }
        state_mut(ctx).limits.llm_input = true;
        let result = self
            .invoke::<CmfHook>(ctx, HOOK_RATELIMIT_LLM_INPUT, payload, extensions.clone())
            .await?;
        if result.continue_processing {
            state_mut(ctx).limits.llm_input_admitted = true;
            return Ok(None);
        }
        tracing::debug!(target: "policy.filter", "rate limit deny (llm-input)");
        Ok(Some(LimitDenied(result.violation)))
    }

    /// [`Self::post_identity_limit`] on the entity-less HTTP coordinates, for
    /// admissions that end at identity.
    ///
    /// # Errors
    ///
    /// Fails when an earlier dispatch lost the context table.
    ///
    /// [`Self::post_identity_limit`]: Self::post_identity_limit
    async fn post_identity_limit_http(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        view: &RequestView,
        identity: &IdentityPayload,
    ) -> Result<Option<Rejection>, FilterError> {
        if !self.post_identity_limit_pending(ctx) {
            return Ok(None);
        }
        let ext = Self::extensions_from_identity(view, identity, ENTITY_HTTP, ENTITY_NAME_GLOBAL, &self.cfg);
        Ok(self.post_identity_limit(ctx, &ext).await?.map(|denied| denied.http()))
    }

    /// Resolve identity by invoking the identity hook chain. Returns the
    /// resolved [`IdentityPayload`] (subject / client / workload / raw
    /// credentials / delegation) or a rejection when no identity
    /// continues.
    #[expect(clippy::large_stack_frames, reason = "async handler over large CMF/pipeline types")]
    async fn resolve_identity(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        view: &RequestView,
        entity_type: &str,
        entity_name: &str,
    ) -> Result<Result<IdentityPayload, Rejection>, FilterError> {
        if let Some(rejection) = self.pre_identity_limit(ctx, view).await? {
            return Ok(Err(rejection));
        }
        if self.mode == PolicyMode::Authorize {
            return Ok(Self::preauthenticated_identity(ctx));
        }
        let route_ext = Self::identity_extensions(view, entity_type, entity_name, &self.cfg);
        let payload = Self::identity_payload(view);
        let id_result = self
            .invoke::<IdentityHook>(ctx, HOOK_IDENTITY_RESOLVE, payload, route_ext)
            .await?;
        Ok(identity_from_result(&id_result))
    }

    /// Build the CMF `Extensions` from an already-resolved identity,
    /// stamping `MetaExtension.entity_type` / `entity_name` for route
    /// resolution and threading the `session_id_header`, when configured,
    /// into `agent.asserted_session_id`.
    ///
    /// Pure field-mapping — no token validation, no network — so it is
    /// safe to call in the response phase against the identity resolved
    /// in the request phase. That is exactly why the response phase
    /// reuses the request-phase identity instead of re-running the
    /// identity hook: a token that expires between the request and the
    /// (already-served) response must not turn into a false deny.
    fn extensions_from_identity(
        view: &RequestView,
        identity: &IdentityPayload,
        entity_type: &str,
        entity_name: &str,
        cfg: &PolicyFilterConfig,
    ) -> Extensions {
        let mut ext = identity.apply_to_extensions(Extensions {
            http: Some(Arc::new(view.http_extension())),
            request: view.get_request_context_with_environment(cfg.environment.as_deref()),
            ..Default::default()
        });

        // -- operator-supplied context + entity coordinates in a single meta clone --
        Self::stamp_operator_context(&mut ext, view, cfg, Some((entity_type, entity_name)));

        ext
    }

    /// Stamp operator-supplied context onto extensions: `context_meta`
    /// (scope, tags, properties) and `context_headers` (header → extension field
    /// mapping). When `entity` is `Some`, the entity coordinates are
    /// assigned in the same metadata clone. Called from both
    /// `extensions_from_identity` (normal path, with entity) and the
    /// entity-less fallback in `response_extensions` (with `None`) so
    /// response-phase rules see the same operator context regardless
    /// of whether a request-phase identity was stashed.
    fn stamp_operator_context(
        ext: &mut Extensions,
        view: &RequestView,
        cfg: &PolicyFilterConfig,
        entity: Option<(&str, &str)>,
    ) {
        // -- meta: entity identity + context_meta (scope, tags, properties) --
        let mut meta = ext.meta.as_ref().map(|arc| (**arc).clone()).unwrap_or_default();
        if let Some((entity_type, entity_name)) = entity {
            meta.entity_type = Some(entity_type.to_owned());
            meta.entity_name = Some(entity_name.to_owned());
        }
        if let Some(scope) = &cfg.context_meta.scope {
            meta.scope = Some(scope.clone());
        }
        if !cfg.context_meta.tags.is_empty() {
            meta.tags.extend(cfg.context_meta.tags.iter().cloned());
        }
        if !cfg.context_meta.properties.is_empty() {
            meta.properties
                .extend(cfg.context_meta.properties.iter().map(|(k, v)| (k.clone(), v.clone())));
        }
        ext.meta = Some(Arc::new(meta));

        // -- agent.asserted_session_id: only from the opted-in header --
        if let Some(session_id) = view.asserted_session().map(str::to_owned) {
            let mut agent = ext.agent.as_ref().map(|arc| (**arc).clone()).unwrap_or_default();
            agent.asserted_session_id = Some(session_id);
            ext.agent = Some(Arc::new(agent));
        }

        // -- context_headers: map reserved-prefix headers → extension fields --
        if !cfg.context_headers.is_empty() {
            Self::apply_context_headers(view.headers(), &cfg.context_headers, ext);
        }
    }

    /// Read headers named in `context_headers` and write their values
    /// into the corresponding `agent.*` / `framework.*` extension fields.
    #[expect(
        clippy::too_many_lines,
        reason = "single match over ContextField variants; splitting obscures the mapping"
    )]
    pub(super) fn apply_context_headers(
        headers: &std::collections::HashMap<String, String>,
        context_headers: &std::collections::HashMap<super::config::ContextField, String>,
        ext: &mut Extensions,
    ) {
        use super::config::ContextField;
        macro_rules! set {
            ($f:expr, $d:expr, $v:expr) => {{
                $f = Some($v.to_owned());
                $d = true;
            }};
        }

        let mut agent = ext.agent.as_ref().map(|arc| (**arc).clone()).unwrap_or_default();
        let mut fw = ext.framework.as_ref().map(|arc| (**arc).clone()).unwrap_or_default();
        let (mut ad, mut fd) = (false, false);

        for (field, hdr) in context_headers {
            let lc = hdr.to_ascii_lowercase();
            let Some(value) = headers.get(&lc).filter(|v| !v.is_empty()) else {
                continue;
            };
            match field {
                ContextField::AgentConversationId => set!(agent.conversation_id, ad, value),
                ContextField::AgentAgentId => set!(agent.agent_id, ad, value),
                ContextField::AgentParentAgentId => set!(agent.parent_agent_id, ad, value),
                ContextField::AgentInput => set!(agent.input, ad, value),
                ContextField::AgentTurn => {
                    if let Ok(n) = value.parse::<u32>() {
                        agent.turn = Some(n);
                        ad = true;
                    } else {
                        tracing::trace!(target: "policy.filter", header = %hdr, value_len = value.len(),
                        "context_headers: skipping agent.turn — not a valid u32");
                    }
                },
                ContextField::FrameworkFramework => set!(fw.framework, fd, value),
                ContextField::FrameworkFrameworkVersion => set!(fw.framework_version, fd, value),
                ContextField::FrameworkNodeId => set!(fw.node_id, fd, value),
                ContextField::FrameworkGraphId => set!(fw.graph_id, fd, value),
            }
        }
        if ad {
            ext.agent = Some(Arc::new(agent));
        }
        if fd {
            ext.framework = Some(Arc::new(fw));
        }
    }

    /// Publish the raw-credential-free subject projection for downstream filters.
    ///
    /// The [Praxis Policy Engine (PPE)](https://github.com/praxis-proxy/policy)
    /// may authenticate a client or workload without resolving a user subject. In that case no `AuthenticatedIdentity`
    /// is published; a consumer that requires a user principal must fail closed when the
    /// extension is absent.
    ///
    /// A policy that resolves no identity leaves the one an earlier policy
    /// published, such as the parent of an `iterative_request_router` step.
    fn publish_authenticated_identity(&self, ctx: &mut HttpFilterContext<'_>, identity: &IdentityPayload) {
        if !self.authenticates {
            return;
        }
        Self::publish_identity_projection(ctx, Self::authenticated_identity(identity));
    }

    /// [`Self::publish_authenticated_identity`], plus the typed snapshot a
    /// paired `mode: authorize` instance consumes, gated on
    /// `publishes_identity_handoff` (`false` unless pipeline construction
    /// confirmed a reachable `mode: authorize` consumer actually pairs with
    /// this instance). [`Self::publish_authenticated_identity`] still runs
    /// unconditionally for this path's other consumers; only the extra clone
    /// of the subject/client/workload claims is conditional.
    fn publish_authenticated_identity_for_pairing(&self, ctx: &mut HttpFilterContext<'_>, identity: &IdentityPayload) {
        Self::publish_authenticated_identity(ctx, identity);
        if self.publishes_identity_handoff {
            Self::publish_identity_snapshot(ctx, identity);
        }
    }

    /// Publish the typed identity slots a later `mode: authorize` policy
    /// instance consumes to rebuild CEL identity facts with their original
    /// JSON claim types, instead of the flattened string projection in
    /// [`AuthenticatedIdentity`]. Crate-private and policy-private: produced
    /// and read only by this filter, and never carries a raw token or
    /// delegation chain across the instance boundary.
    fn publish_identity_snapshot(ctx: &mut HttpFilterContext<'_>, identity: &IdentityPayload) {
        if identity.subject.is_none() && identity.client.is_none() && identity.caller_workload.is_none() {
            // Do not let a snapshot from an earlier attempt on this request
            // remain authoritative when the current identity resolved none
            // of these slots.
            ctx.extensions.remove::<PolicyIdentitySnapshot>();
            return;
        }
        ctx.extensions.insert(PolicyIdentitySnapshot {
            subject: identity.subject.clone(),
            client: identity.client.clone(),
            caller_workload: identity.caller_workload.clone(),
        });
    }

    /// Build a synthetic `IdentityPayload` from the typed identity a prior
    /// `standard` policy instance published, so `mode: authorize` can reuse
    /// the same `extensions_from_identity` / CMF plumbing a resolved
    /// credential would use. Carries no raw token or delegation chain: only
    /// the already-verified subject / client / workload slots.
    ///
    /// Fails closed when no compatible predecessor ran for this request.
    /// Pipeline validation requires one unconditionally reachable, but a
    /// request that reaches here without it must not be authorized as
    /// anonymous — a conditional branch, a `failure_mode: open` predecessor,
    /// or a dynamic reload race could all produce this at runtime even though
    /// the static graph looked sound.
    fn preauthenticated_identity(ctx: &HttpFilterContext<'_>) -> Result<IdentityPayload, Rejection> {
        let Some(snapshot) = ctx.extensions.get::<PolicyIdentitySnapshot>() else {
            return Err(authorize_mode_missing_identity_rejection());
        };
        let mut identity = IdentityPayload::new(String::new(), TokenSource::Custom("policy.authorize".to_owned()));
        identity.subject.clone_from(&snapshot.subject);
        identity.client.clone_from(&snapshot.client);
        identity.caller_workload.clone_from(&snapshot.caller_workload);
        Ok(identity)
    }

    /// Register the compiled builtin factories and the policy visitor on `mgr`.
    ///
    /// An engine-only build evaluates rules but refuses policies naming builtin
    /// plugin kinds.
    #[expect(
        clippy::too_many_lines,
        reason = "the feature-gated factory list mirrors Cargo's independently selectable Policy builtins"
    )]
    fn install_plugins(mgr: &Arc<PolicyEngine>, session_store: Arc<dyn ppe::SessionStore>) {
        #[cfg(any(
            feature = "policy-builtins",
            feature = "policy-api-key",
            feature = "policy-jwt",
            feature = "policy-jwt-openssl-fips",
            feature = "policy-oauth",
            feature = "policy-metadata-http",
            feature = "policy-delegator-vault",
            feature = "policy-elicitation-ciba",
            feature = "policy-cedar",
            feature = "policy-cel",
            feature = "policy-opa",
            feature = "policy-valkey",
            feature = "policy-experimental-ratelimit",
        ))]
        {
            ppe::register_builtin_plugins(mgr);
            ppe::register_apl(
                mgr,
                ppe::AplOptions {
                    dispatch_cache: Arc::new(ppe::DispatchCache::new()),
                    session_store,
                    pdps: Vec::new(),
                    pdp_factories: ppe::builtin_pdp_factories(),
                    session_store_factories: ppe::builtin_session_store_factories(),
                    base_capabilities: None,
                },
            );
        }
        #[cfg(not(any(
            feature = "policy-builtins",
            feature = "policy-api-key",
            feature = "policy-jwt",
            feature = "policy-jwt-openssl-fips",
            feature = "policy-oauth",
            feature = "policy-metadata-http",
            feature = "policy-delegator-vault",
            feature = "policy-elicitation-ciba",
            feature = "policy-cedar",
            feature = "policy-cel",
            feature = "policy-opa",
            feature = "policy-valkey",
            feature = "policy-experimental-ratelimit",
        )))]
        {
            let mut options = ppe::AplOptions::in_process();
            options.session_store = session_store;
            let _visitor = ppe::register_apl(mgr, options);
        }
    }

    /// Build the proxy-backed transport with the configured destination policy.
    fn http_transport(
        subrequest_connector: Option<SubRequestConnector>,
        allow_private: bool,
        trusted_private_endpoints: &[String],
    ) -> Arc<PolicyHttpTransport> {
        if allow_private {
            tracing::info!(
                target: "policy.filter",
                "policy: allowing the engine to reach private and loopback IdP addresses"
            );
        }
        let allowlist: Arc<std::collections::HashSet<String>> = Arc::new(
            trusted_private_endpoints
                .iter()
                .map(|host| host.trim_end_matches('.').to_ascii_lowercase())
                .collect(),
        );
        if !allowlist.is_empty() {
            tracing::info!(
                target: "policy.filter",
                count = allowlist.len(),
                "policy: permitting private addresses for pinned policy endpoints"
            );
        }
        Arc::new(PolicyHttpTransport::with_connector(
            subrequest_connector,
            allow_private,
            allowlist,
        ))
    }

    /// Build the public string-valued identity projection from a validated payload.
    fn authenticated_identity(identity: &IdentityPayload) -> Option<AuthenticatedIdentity> {
        identity.subject.as_ref().and_then(|subject| {
            AuthenticatedIdentity::new(
                subject.id.clone()?,
                subject.roles.iter().cloned(),
                subject.teams.iter().cloned(),
                subject
                    .claims
                    .iter()
                    .map(|(name, value)| (name.clone(), flatten_claim(value))),
            )
        })
    }

    /// Insert a sanitized projection, or clear a projection left by an earlier
    /// identity attempt when validation produced no subject.
    fn publish_identity_projection(ctx: &mut HttpFilterContext<'_>, authenticated: Option<AuthenticatedIdentity>) {
        if let Some(authenticated) = authenticated {
            ctx.extensions.insert(authenticated);
        } else {
            // Do not let a value from an earlier authentication attempt remain
            // authoritative when the current resolved identity has no subject.
            ctx.extensions.remove::<AuthenticatedIdentity>();
        }
    }

    /// Whether this policy instance already completed admission in an earlier
    /// lifecycle phase.
    fn admission_complete(ctx: &HttpFilterContext<'_>) -> bool {
        state(ctx).is_some_and(RequestState::is_admitted)
    }

    /// Record that this instance admitted the request.
    fn mark_admission_complete(ctx: &mut HttpFilterContext<'_>) {
        state_mut(ctx).admit();
    }

    /// Keep the full identity this instance admitted, for its later hooks.
    fn store_identity(ctx: &mut HttpFilterContext<'_>, identity: IdentityPayload) {
        let state = state_mut(ctx);
        drop(state.take_held_identity());
        state.identity = Some(identity);
    }

    /// Whether the policy requires response inspection for this MCP method.
    fn inspects_mcp_response(&self, method: &str) -> bool {
        match method {
            "tools/call" => self.mcp_post_tool,
            "prompts/get" => self.mcp_post_prompt,
            "resources/read" => self.mcp_post_resource,
            _ => false,
        }
    }

    /// The full identity this instance admitted, if any.
    fn admitted_identity<'c>(ctx: &'c HttpFilterContext<'_>) -> Option<&'c IdentityPayload> {
        state(ctx).and_then(|state| state.identity.as_ref())
    }

    /// Resolve the global identity gate without publishing route-scoped state.
    ///
    /// Reserved entity-less coordinates select global authentication; absent
    /// coordinates would be rejected as an unidentified request.
    #[expect(clippy::large_stack_frames, reason = "async PPE identity payload")]
    async fn resolve_gated_identity(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        view: &RequestView,
    ) -> Result<Result<IdentityPayload, Rejection>, FilterError> {
        if let Some(rejection) = self.pre_identity_limit(ctx, view).await? {
            return Ok(Err(rejection));
        }
        if self.mode == PolicyMode::Authorize {
            return Ok(Self::preauthenticated_identity(ctx));
        }
        let gate_ext = Self::identity_extensions(view, ENTITY_HTTP, ENTITY_NAME_GLOBAL, &self.cfg);
        let payload = Self::identity_payload(view);
        let result = self
            .invoke::<IdentityHook>(ctx, HOOK_IDENTITY_RESOLVE, payload, gate_ext)
            .await?;
        Ok(identity_from_result(&result))
    }

    /// The identity the early gate resolved, or a fresh gate resolution when
    /// the body phase runs first.
    ///
    /// # Errors
    ///
    /// Fails when an earlier dispatch lost the context table.
    async fn gated_identity(
        &self,
        ctx: &mut HttpFilterContext<'_>,
    ) -> Result<Result<IdentityPayload, Rejection>, FilterError> {
        if let Some(identity) = state_mut(ctx).take_held_identity() {
            return Ok(Ok(identity));
        }
        let view = Self::request_view(ctx, &self.cfg.context_headers, &self.trusted_proxies);
        self.resolve_gated_identity(ctx, &view).await
    }

    /// Finish an identity-only admission after classification establishes that
    /// no entity-specific resolver can apply. No hook renders assertions here,
    /// so every asserted and stripped request header is removed.
    #[expect(
        clippy::large_stack_frames,
        reason = "PPE identity resolution carries large async payloads"
    )]
    async fn complete_gated_admission(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        let identity = match self.gated_identity(ctx).await? {
            Ok(identity) => identity,
            Err(rejection) => return Ok(FilterAction::Reject(rejection)),
        };
        let view = Self::request_view(ctx, &self.cfg.context_headers, &self.trusted_proxies);
        if let Some(rejection) = self.post_identity_limit_http(ctx, &view, &identity).await? {
            return Ok(FilterAction::Reject(rejection));
        }
        self.publish_authenticated_identity_for_pairing(ctx, &identity);
        Self::store_identity(ctx, identity);
        let removed = remove_governed_request_headers(ctx, &self.request_assertions);
        if removed > 0 {
            tracing::debug!(target: "policy.filter", removed, "removed governed request headers (identity only)");
        }
        Self::mark_admission_complete(ctx);
        Ok(FilterAction::BodyDone)
    }

    /// Run any HTTP policy and finish authorization for a resolved request
    /// when no entity routes are configured. Wait for the same body boundary
    /// as the entity path so the resolver has already published its target.
    async fn on_request_body_authorize_no_routes(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        end_of_stream: bool,
    ) -> Result<FilterAction, FilterError> {
        if !end_of_stream {
            return Ok(FilterAction::Continue);
        }
        if !Self::admission_complete(ctx) {
            let action = if self.http_request_policy {
                Box::pin(self.on_request_http_authz(ctx)).await?
            } else {
                self.complete_gated_admission(ctx).await?
            };
            if !matches!(action, FilterAction::Continue | FilterAction::BodyDone) {
                return Ok(action);
            }
            Self::mark_admission_complete(ctx);
        }
        Self::complete_mcp_tool_authorization(ctx);
        Ok(FilterAction::BodyDone)
    }

    /// Mark a `tools/call` whose target a broker lookup stage already
    /// resolved as authorized, once authorization has completed without a
    /// denial for this request — including a vacuous pass when no `tool:`
    /// route applies, per "no applicable rule adds no restriction".
    ///
    /// A missing [`PreparedMcpTool`] (not a tool call, or a broker stage that
    /// never ran) leaves nothing to authorize; a later dispatch stage that
    /// still requires one fails closed on its own terms.
    fn complete_mcp_tool_authorization(ctx: &mut HttpFilterContext<'_>) {
        if ctx.filter_metadata.get("mcp.method") != Some("tools/call") {
            return;
        }
        if let Some(prepared) = ctx.extensions.get::<PreparedMcpTool>().cloned() {
            ctx.extensions.insert(AuthorizedMcpTool::new(prepared));
        }
    }

    /// Project trusted MCP invocation facts into the CMF extensions passed to
    /// a `tool:` route's predicate: the parsed method (distinct from
    /// `http.method`) and, for a `tools/call` whose target a broker lookup
    /// stage already resolved, the original backend tool name and its
    /// configured server.
    fn project_mcp_tool_facts(extensions: &mut Extensions, method: &str, prepared: Option<PreparedMcpTool>) {
        let custom = Arc::make_mut(
            extensions
                .custom
                .get_or_insert_with(|| Arc::new(std::collections::HashMap::new())),
        );
        custom.insert("mcp.method".to_owned(), serde_json::Value::String(method.to_owned()));

        if method == "tools/call"
            && let Some(prepared) = prepared
        {
            let mcp = Arc::make_mut(extensions.mcp.get_or_insert_with(|| Arc::new(MCPExtension::default())));
            mcp.tool = Some(ToolMetadata {
                name: prepared.name,
                server_id: Some(prepared.server_id),
                ..Default::default()
            });
        }
    }

    /// Enforce baseline identity unless admission already ran or requires a route.
    #[expect(
        clippy::large_stack_frames,
        reason = "PPE identity resolution carries large async payloads"
    )]
    async fn identity_gate(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        view: &RequestView,
    ) -> Result<FilterAction, FilterError> {
        // An earlier phase ran the gate, or admitted and possibly stripped the
        // credentials it read; resolving again would judge stripped headers. A
        // route-judged policy never runs it: the global resolver may reject a
        // credential only the route accepts.
        if self.route_judges_identity
            || Self::admitted_identity(ctx).is_some()
            || state(ctx).is_some_and(RequestState::gate_done)
        {
            tracing::trace!(target: "policy.filter", "identity gate already ran");
            return Ok(FilterAction::Continue);
        }

        let identity = match self.resolve_gated_identity(ctx, view).await? {
            Ok(identity) => identity,
            Err(rejection) => {
                tracing::debug!(target: "policy.filter", "identity deny (gate)");
                return Ok(FilterAction::Reject(rejection));
            },
        };
        // Publishing this unscoped result could expose a principal from the
        // wrong route resolver, so a later authorization consumes it instead.
        if self.holds_gate_identity() {
            state_mut(ctx).hold_identity(identity);
        } else {
            if let Some(rejection) = self.post_identity_limit_http(ctx, view, &identity).await? {
                return Ok(FilterAction::Reject(rejection));
            }
            self.publish_authenticated_identity_for_pairing(ctx, &identity);
            Self::store_identity(ctx, identity);
        }
        tracing::trace!(target: "policy.filter", "identity allow (gate)");
        Ok(FilterAction::Continue)
    }

    /// Whether the gate identity requires later authorization.
    fn holds_gate_identity(&self) -> bool {
        self.entity_routes || self.http_request_policy
    }

    /// Request view including trusted header mutations from earlier head filters.
    fn head_view(&self, ctx: &mut HttpFilterContext<'_>) -> RequestView {
        let request = super::request_context::get_request_context(ctx);
        state_mut(ctx).head_request.get_or_init(|| request);
        let facts = RequestFacts::capture_head(ctx, &self.trusted_proxies);
        let headers = facts.headers();
        RequestView::new(Arc::new(facts), headers, SecretHeaderProvenance::default())
    }

    /// Authorize an inference request through `cmf.llm_input`.
    #[expect(
        clippy::large_stack_frames,
        clippy::too_many_lines,
        reason = "async handler over large CMF types; linear resolve/authz/delegate flow"
    )]
    async fn dispatch_llm_request(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        parsed: ParsedLlmRequest,
        model: String,
    ) -> Result<FilterAction, FilterError> {
        let (entity_type, hook_name) = (ENTITY_LLM, HOOK_CMF_LLM_INPUT);
        Self::expect_reply(ctx, ReplyFormat::Inference);

        // Reject before identity because an unmatched model has no policy to run.
        if self.cfg.llm.require_route && !self.llm_route_selects(&model) {
            tracing::debug!(
                target: "policy.filter",
                model = %model,
                "no `llm:` route selects this model; denying (fail-closed). Add a route for it, \
                 a catch-all `llm: \"*\"`, or set `llm.require_route: false` to admit it \
                 unevaluated.",
            );
            return Ok(FilterAction::Reject(llm_deny_rejection(Some(&no_route_violation()))));
        }

        let view = Self::request_view(ctx, &self.cfg.context_headers, &self.trusted_proxies);
        let identity = match self.resolve_identity(ctx, &view, entity_type, &model).await? {
            Ok(id) => id,
            Err(rej) => return Ok(FilterAction::Reject(rej)),
        };
        self.publish_authenticated_identity(ctx, &identity);

        // Read what the handler needs before the document moves into the extensions.
        let payload = MessagePayload {
            message: request_message(&parsed),
        };
        let streaming = parsed.is_streaming();

        let mut extensions = Self::extensions_from_identity(&view, &identity, entity_type, &model, &self.cfg);
        // Attach before the limit so a limiter can bind the model.
        self.attach_llm_attributes(&mut extensions, parsed, &model);
        if let Some(denied) = self.post_identity_limit(ctx, &extensions).await? {
            return Ok(FilterAction::Reject(denied.http()));
        }
        Self::store_identity(ctx, identity);
        state_mut(ctx).inference_model = Some(model.clone());
        if self.reads_inference_response() && ctx.extensions.get::<InferenceResponseHead>().is_none() {
            ctx.extensions.insert(InferenceResponseHead::default());
        }

        // Moved into CmfHook below; keep them only when a limiter will reuse them.
        let llm_input = self.limit_llm_input.then(|| (payload.clone(), extensions.clone()));
        let mut cmf_result = self.invoke::<CmfHook>(ctx, hook_name, payload, extensions).await?;

        if !cmf_result.continue_processing {
            tracing::debug!(target: "policy.filter", model = %model, "inference deny");
            return Ok(FilterAction::Reject(llm_deny_rejection(cmf_result.violation.as_ref())));
        }

        if let Some((payload, extensions)) = llm_input
            && let Some(denied) = self.llm_input_limit(ctx, payload, &extensions).await?
        {
            return Ok(FilterAction::Reject(denied.http()));
        }

        let attached = match attach_delegated_tokens(ctx, cmf_result.modified_extensions.as_ref()) {
            Ok(attached) => attached,
            Err(rejection) => return Ok(FilterAction::Reject(rejection)),
        };
        if attached > 0 {
            tracing::debug!(
                target: "policy.filter",
                count = attached,
                "attached delegated tokens to upstream request (inference)",
            );
        }
        // Apply assertions after delegation so strip rules govern delegated headers.
        let (set, removed) = apply_request_assertions(
            ctx,
            cmf_result.modified_extensions.as_ref(),
            &self.request_assertions,
            self.binding(&cmf_result),
        );
        if set > 0 || removed > 0 {
            tracing::debug!(
                target: "policy.filter",
                set, removed,
                "applied request assertions to upstream request (inference)",
            );
        }

        // CMF cannot losslessly rebuild multi-part inference bodies, so keep
        // the original instead of applying a partial mutation.
        if matches!(self.cfg.body_access, BodyAccessMode::ReadWrite)
            && cmf_result.payload_modified
            && !self.llm_request_mutator_warned.swap(true, Ordering::Relaxed)
        {
            tracing::warn!(
                target: "policy.filter",
                model = %model,
                "policy mutated the inference request payload, but request-body rewriting is not \
                 supported on the inference path; the upstream receives the original body. \
                 Reported once per filter instance.",
            );
        }

        // Response policy and the token report read the JSON body. Without the
        // header any coding is acceptable (RFC 9110 §12.5.3), so ask for identity.
        if self.reads_inference_response() {
            ctx.request_headers_to_set.push((
                http::header::ACCEPT_ENCODING,
                http::header::HeaderValue::from_static("identity"),
            ));
        }

        tracing::trace!(target: "policy.filter", model = %model, "inference allow");

        // Metadata exposes the model downstream without trusting a client header.
        ctx.filter_metadata
            .insert("llm.model", model)
            .unwrap_or_else(FilterMetadata::log_loss);
        if streaming {
            ctx.filter_metadata
                .insert("llm.stream", "true")
                .unwrap_or_else(FilterMetadata::log_loss);
        }
        Self::hold_plan(ctx, &mut cmf_result);
        Self::mark_admission_complete(ctx);
        Ok(FilterAction::BodyDone)
    }

    /// Whether the policy's route resolver selects `model`.
    fn llm_route_selects(&self, model: &str) -> bool {
        let Some(config) = self.llm_route_table.as_ref() else {
            return false;
        };
        let scope = self.cfg.context_meta.scope.as_deref();
        ppe::praxis_policy_core::config::resolve_route(
            config,
            ppe::praxis_policy_core::config::RouteQuery::named(ENTITY_LLM, model).with_scope(scope),
        )
        .is_some()
    }

    /// Add inference attributes used by policy rules and the parsed body for PDPs.
    fn attach_llm_attributes(&self, ext: &mut Extensions, parsed: ParsedLlmRequest, model: &str) {
        ext.llm = Some(Arc::new(LLMExtension {
            model_id: Some(model.to_owned()),
            provider: self.cfg.llm.provider.clone(),
            capabilities: Vec::new(),
        }));

        let promoted = parsed.promoted_params(&self.cfg.llm.promote_params);
        let parts = parsed.parts();
        let document = LlmRequestDocument::new(parsed.into_value());
        ext.llm_request = Some(match parts {
            Some(parts) => document.with_parts(parts),
            None => document,
        });
        if promoted.is_empty() {
            return;
        }
        let mut custom = ext.custom.as_ref().map(|arc| (**arc).clone()).unwrap_or_default();
        custom.insert("llm".to_owned(), serde_json::Value::Object(promoted));
        ext.custom = Some(Arc::new(custom));
    }

    /// Publish host metadata output, then withhold the body when asked.
    async fn dispatch_host_context_then_withhold(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        body: &mut Option<Bytes>,
        withhold: bool,
    ) -> Result<FilterAction, FilterError> {
        let action = Box::pin(self.dispatch_llm_response_context(ctx)).await?;
        if !withhold {
            return Ok(action);
        }
        withhold_unreadable_completion(body);
        Ok(FilterAction::Continue)
    }

    /// Evaluate `cmf.llm_output` over a buffered inference response.
    /// A denial can replace only the response body at this phase.
    #[expect(
        clippy::too_many_lines,
        reason = "linear response-phase flow (skip checks, rebuild identity, dispatch, deny); splitting obscures it"
    )]
    async fn dispatch_llm_response(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        body: &mut Option<Bytes>,
        parsed: Option<ParsedLlmResponse>,
    ) -> Result<FilterAction, FilterError> {
        let Some(model) = Self::llm_response_model(ctx) else {
            return Ok(FilterAction::Continue);
        };

        let body_bytes = body.as_ref().cloned().unwrap_or_else(Bytes::new);

        let parsed = parsed.unwrap_or_else(|| ParsedLlmResponse::parse(&body_bytes));
        if !parsed.is_object() {
            let unreadable = !body_bytes.is_empty()
                && state(ctx).is_some_and(|state| state.inference_response_kind.needs_completion());
            if ctx.extensions.get::<PolicyResponseContext>().is_some() {
                // Host metadata policy cannot stand in for checks that read the completion.
                let withhold = unreadable && self.stream_requires_completion(ctx);
                return Box::pin(self.dispatch_host_context_then_withhold(ctx, body, withhold)).await;
            }
            if unreadable {
                withhold_unreadable_completion(body);
                return Ok(FilterAction::Continue);
            }
            tracing::debug!(
                target: "policy.filter",
                model = %model,
                "inference response body is not a JSON object; skipping the response-phase policy",
            );
            return Ok(FilterAction::Continue);
        }

        let (entity_type, hook_name) = (ENTITY_LLM, HOOK_CMF_LLM_OUTPUT);
        let view = Self::request_view(ctx, &self.cfg.context_headers, &self.trusted_proxies);
        let Some(identity) = Self::admitted_identity(ctx) else {
            // Missing request identity would otherwise skip response policy.
            tracing::error!(
                target: "policy.filter",
                model = %model,
                "no request-phase identity stashed; failing closed \
                 (replacing inference response body with deny envelope)",
            );
            let violation = post_phase_identity_unavailable_violation();
            *body = Some(llm_deny_body(
                Some(&violation),
                body_bytes.len(),
                "post-phase identity failure",
            ));
            return Ok(FilterAction::Continue);
        };

        let mut extensions = Self::extensions_from_identity(&view, identity, entity_type, &model, &self.cfg);
        extensions.llm = Some(Arc::new(LLMExtension {
            model_id: Some(model.clone()),
            provider: self.cfg.llm.provider.clone(),
            capabilities: Vec::new(),
        }));
        extensions.completion = Some(Arc::new(parsed.completion()));
        let response_context = ctx
            .extensions
            .get::<PolicyResponseContext>()
            .map(PolicyResponseContext::custom);
        if let Some(custom) = response_context.as_ref() {
            extensions.custom = Some(Arc::clone(custom));
        }

        let payload = MessagePayload {
            message: response_message(&parsed),
        };
        let cmf_result = match Box::pin(self.dispatch_response_cmf(ctx, hook_name, payload, extensions)).await {
            Ok(result) => result,
            Err(error) if response_context.is_some() => {
                let violation = PluginViolation::new("llm.response_context_unavailable", error.to_string());
                if let Some(host_custom) = response_context.clone() {
                    Self::publish_response_output(
                        ctx,
                        host_custom.as_ref(),
                        ResponseCustomState::Unmodified,
                        Some(violation),
                    );
                }
                tracing::warn!(target: "policy.filter", %error, "response policy dispatch failed; applying failure_mode");
                return Err(error);
            },
            Err(error) => return Err(error),
        };
        if let Some(host_custom) = response_context {
            let custom_state =
                cmf_result
                    .modified_extensions
                    .as_ref()
                    .map_or(ResponseCustomState::Unmodified, |modified| {
                        modified
                            .custom
                            .clone()
                            .map_or(ResponseCustomState::Removed, ResponseCustomState::Replaced)
                    });
            Self::publish_response_output(ctx, host_custom.as_ref(), custom_state, cmf_result.violation.clone());
        }

        if !cmf_result.continue_processing {
            tracing::warn!(
                target: "policy.filter",
                model = %model,
                violation = ?cmf_result.violation,
                "inference post-phase deny — replacing response body with the provider error envelope",
            );
            *body = Some(llm_deny_body(
                cmf_result.violation.as_ref(),
                body_bytes.len(),
                "inference post-phase deny",
            ));
            return Ok(FilterAction::Continue);
        }

        // Keep the original because CMF cannot rebuild multi-choice responses.
        if cmf_result.payload_modified && !self.llm_response_mutator_warned.swap(true, Ordering::Relaxed) {
            tracing::warn!(
                target: "policy.filter",
                model = %model,
                "policy mutated the inference response payload, but response-body rewriting is not \
                 supported on the inference path; the client receives the upstream body. \
                 Reported once per filter instance.",
            );
        }
        Ok(FilterAction::Continue)
    }

    /// Evaluate response policy over host-provided context without response content.
    #[expect(
        clippy::too_many_lines,
        reason = "linear trusted-context construction, dispatch, and output publication"
    )]
    async fn dispatch_llm_response_context(
        &self,
        ctx: &mut HttpFilterContext<'_>,
    ) -> Result<FilterAction, FilterError> {
        let Some(host_custom) = ctx
            .extensions
            .get::<PolicyResponseContext>()
            .map(PolicyResponseContext::custom)
        else {
            return Ok(FilterAction::Continue);
        };
        if state(ctx)
            .is_some_and(|state| matches!(state.metadata_response_dispatch, MetadataResponseDispatch::Complete))
        {
            return Ok(FilterAction::Continue);
        }
        state_mut(ctx).metadata_response_dispatch = MetadataResponseDispatch::Complete;
        if self.response_context_mgr.is_none() {
            Self::publish_response_output(ctx, host_custom.as_ref(), ResponseCustomState::Unmodified, None);
            return Ok(FilterAction::Continue);
        }
        let Some(model) = state(ctx).and_then(|state| state.inference_model.clone()) else {
            Self::publish_response_output(ctx, host_custom.as_ref(), ResponseCustomState::Unmodified, None);
            return Ok(FilterAction::Continue);
        };
        let Some(identity) = state(ctx).and_then(|state| state.identity.clone()) else {
            let violation = PluginViolation::new(
                "llm.response_context_unavailable",
                "request identity unavailable for metadata-only response policy",
            );
            Self::publish_response_output(
                ctx,
                host_custom.as_ref(),
                ResponseCustomState::Unmodified,
                Some(violation),
            );
            return Ok(FilterAction::Continue);
        };
        let view = Self::request_view(ctx, &self.cfg.context_headers, &self.trusted_proxies);
        let mut extensions = Self::extensions_from_identity(&view, &identity, ENTITY_LLM, &model, &self.cfg);
        Self::overlay_response_facts(ctx, &mut extensions);
        extensions.llm = Some(Arc::new(LLMExtension {
            model_id: Some(model),
            provider: self.cfg.llm.provider.clone(),
            capabilities: Vec::new(),
        }));
        extensions.custom = Some(Arc::clone(&host_custom));
        let payload = MessagePayload {
            message: Message::with_content(Role::Assistant, Vec::new()),
        };
        let result = match Box::pin(self.dispatch_metadata_response_cmf(ctx, payload, extensions)).await {
            Ok(result) => result,
            Err(error) => {
                let violation = PluginViolation::new("llm.response_context_unavailable", error.to_string());
                Self::publish_response_output(
                    ctx,
                    host_custom.as_ref(),
                    ResponseCustomState::Unmodified,
                    Some(violation),
                );
                tracing::warn!(target: "policy.filter", %error, "metadata-only response policy dispatch failed; continuing");
                return Ok(FilterAction::Continue);
            },
        };
        let custom_state = result
            .modified_extensions
            .as_ref()
            .map_or(ResponseCustomState::Unmodified, |modified| {
                modified
                    .custom
                    .clone()
                    .map_or(ResponseCustomState::Removed, ResponseCustomState::Replaced)
            });
        let violation = ctx
            .extensions
            .get::<PolicyResponseOutput>()
            .and_then(|output| output.violation().cloned())
            .or_else(|| result.violation.clone());
        Self::publish_response_output(ctx, host_custom.as_ref(), custom_state, violation.clone());
        if !result.continue_processing {
            tracing::warn!(
                target: "policy.filter",
                violation = ?violation,
                "metadata-only inference response policy denied after response content was released; host receives the denial in PolicyResponseOutput",
            );
            return Ok(FilterAction::Continue);
        }
        Ok(FilterAction::Continue)
    }

    /// Put the response status and headers captured at the final head onto
    /// the HTTP extension, which until then describes only the request.
    fn overlay_response_facts(ctx: &HttpFilterContext<'_>, extensions: &mut Extensions) {
        let (Some(http), Some(state)) = (extensions.http.as_ref(), state(ctx)) else {
            return;
        };
        let mut http = (**http).clone();
        http.response_headers.clone_from(&state.response_headers);
        http.status = state.response_status;
        extensions.http = Some(Arc::new(http));
    }

    /// Decide at the final response head whether a `ratelimit.llm_output`
    /// report is owed. Everything after only reads that decision.
    ///
    /// The report is owed when `llm_input` admitted the request, the upstream
    /// answered, and the answer is a 2xx that is not an event stream. A 2xx
    /// without a body counts. An informational head is not final, so it never
    /// arms.
    fn arm_llm_output_report(&self, ctx: &mut HttpFilterContext<'_>, event_stream: bool) {
        let owed = self.limit_llm_output
            && ctx.upstream_reached
            && ctx
                .response_header
                .as_ref()
                .is_some_and(|response| response.status.is_success())
            && !event_stream
            && state(ctx).is_some_and(|state| state.limits.llm_input_admitted);
        if owed {
            state_mut(ctx).limits.llm_output.arm();
        }
    }

    /// Extensions for the `ratelimit.llm_output` report: the model's entity
    /// coordinates and the identity `llm_input` saw, the response status and
    /// headers, and `completion` when the body reported usage.
    ///
    /// `None` when the request-phase model or identity is gone.
    fn output_report_extensions(
        &self,
        ctx: &HttpFilterContext<'_>,
        completion: Option<CompletionExtension>,
    ) -> Option<Extensions> {
        let model = state(ctx)?.inference_model.clone()?;
        let identity = Self::admitted_identity(ctx)?;
        let view = Self::request_view(ctx, &self.cfg.context_headers, &self.trusted_proxies);
        let mut extensions = Self::extensions_from_identity(&view, identity, ENTITY_LLM, &model, &self.cfg);
        Self::overlay_response_facts(ctx, &mut extensions);
        extensions.llm = Some(Arc::new(LLMExtension {
            model_id: Some(model),
            provider: self.cfg.llm.provider.clone(),
            capabilities: Vec::new(),
        }));
        extensions.completion = completion.map(Arc::new);
        Some(extensions)
    }

    /// Send the `ratelimit.llm_output` report, once, when one is owed.
    ///
    /// A report tells the limiter what the model already spent, so it never
    /// changes the response: a timeout, error, or deny is logged and
    /// dropped, and `failure_mode` does not apply. The table is cloned first
    /// so a failed report leaves later hooks, `cmf.llm_output` among them,
    /// their context.
    async fn report_llm_output(&self, ctx: &mut HttpFilterContext<'_>, completion: Option<CompletionExtension>) {
        if !state_mut(ctx).limits.llm_output.claim() {
            return;
        }
        let Some(extensions) = self.output_report_extensions(ctx, completion) else {
            tracing::warn!(
                target: "policy.filter",
                "ratelimit.llm_output not reported: the request's model or identity is unavailable; usage is uncharged",
            );
            return;
        };
        let backup = match state(ctx).map(RequestState::clone_table) {
            Some(Ok(table)) => table,
            Some(Err(error)) => {
                tracing::warn!(target: "policy.filter", %error, "ratelimit.llm_output not reported; usage is uncharged");
                return;
            },
            None => return,
        };
        self.send_llm_output_report(ctx, extensions, backup).await;
    }

    /// Dispatch the report and log how it went. `backup` is the table to put
    /// back when the dispatch fails and loses the one it took.
    async fn send_llm_output_report(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        extensions: Extensions,
        backup: Option<PluginContextTable>,
    ) {
        let payload = MessagePayload {
            message: Message::with_content(Role::Assistant, Vec::new()),
        };
        match Box::pin(self.dispatch_response_cmf(ctx, HOOK_RATELIMIT_LLM_OUTPUT, payload, extensions)).await {
            Ok(result) if result.continue_processing && result.errors.is_empty() => {},
            Ok(result) => tracing::warn!(
                target: "policy.filter",
                violation = ?result.violation,
                errors = result.errors.len(),
                "ratelimit.llm_output report was denied or errored; not enforced",
            ),
            Err(error) => {
                if let Some(table) = backup {
                    state_mut(ctx).restore_table(table);
                }
                tracing::warn!(target: "policy.filter", %error, "ratelimit.llm_output report failed; not enforced");
            },
        }
    }

    /// Send the `ratelimit.llm_output` report at end of stream, with the usage
    /// the buffered body carries. Does nothing unless a report is owed.
    ///
    /// Only a body still in `StreamBuffer` mode is the whole response. Once any
    /// filter released the buffer, the body is just the last chunk and its usage
    /// would be a guess, so the report goes without tokens and nothing is parsed.
    /// Returns the parse so response policy reads the same one.
    ///
    /// Boxed here so `on_response_body`, already near the stack-frame limit,
    /// holds a pointer instead of the report's future.
    fn report_llm_output_at_end_of_stream<'a>(
        &'a self,
        ctx: &'a mut HttpFilterContext<'_>,
        body: Option<&'a Bytes>,
    ) -> std::pin::Pin<Box<dyn Future<Output = Option<ParsedLlmResponse>> + Send + 'a>> {
        Box::pin(async move {
            if !state(ctx).is_some_and(|state| state.limits.llm_output.is_due()) {
                return None;
            }
            let parsed = matches!(ctx.response_body_mode, BodyMode::StreamBuffer { .. })
                .then(|| ParsedLlmResponse::parse(&body.cloned().unwrap_or_default()));
            self.report_llm_output(ctx, parsed.as_ref().map(ParsedLlmResponse::completion))
                .await;
            parsed
        })
    }

    /// Report without completion data, for a response that is replaced or
    /// ends at its head, before any body reaches this filter.
    ///
    /// Does nothing unless a report is owed, so a policy without the hook
    /// pays nothing on these paths.
    async fn report_llm_output_at_head(&self, ctx: &mut HttpFilterContext<'_>) {
        if !state(ctx).is_some_and(|state| state.limits.llm_output.is_due()) {
            return;
        }
        Self::snapshot_response_context(ctx);
        self.report_llm_output(ctx, None).await;
    }

    /// Publish host-visible response output without erasing an earlier denial.
    pub(super) fn publish_response_output(
        ctx: &mut HttpFilterContext<'_>,
        host_custom: &std::collections::HashMap<String, serde_json::Value>,
        custom_state: ResponseCustomState,
        violation: Option<PluginViolation>,
    ) {
        let earlier_output = ctx.extensions.get::<PolicyResponseOutput>();
        let mut custom =
            earlier_output.map_or_else(std::collections::HashMap::new, |output| (*output.custom()).clone());
        let custom_modified = !matches!(custom_state, ResponseCustomState::Unmodified);
        let current = match custom_state {
            ResponseCustomState::Unmodified if earlier_output.is_none() => host_custom.clone(),
            ResponseCustomState::Replaced(values) => (*values).clone(),
            ResponseCustomState::Unmodified | ResponseCustomState::Removed => std::collections::HashMap::new(),
        };
        // A modified namespace is authoritative for host keys: an omitted host
        // key was intentionally removed. Preserve keys produced by earlier
        // policy instances, then let the later instance win on conflicts.
        if custom_modified {
            for key in host_custom.keys().filter(|key| !current.contains_key(*key)) {
                custom.remove(key);
            }
        }
        custom.extend(current);
        let earlier = earlier_output.and_then(|output| output.violation().cloned());
        ctx.extensions
            .insert(PolicyResponseOutput::new(Arc::new(custom), earlier.or(violation)));
    }

    /// Return the request model for a non-streaming inference response.
    fn llm_response_model(ctx: &HttpFilterContext<'_>) -> Option<String> {
        let model = state(ctx)?.inference_model.as_ref()?;
        if state(ctx).is_some_and(|state| state.inference_response_kind == InferenceResponseKind::Streamed) {
            tracing::debug!(
                target: "policy.filter",
                model = %model,
                "streamed inference response; skipping the response-phase policy",
            );
            return None;
        }
        Some(model.clone())
    }

    /// Whether inference response evaluation will skip this stream.
    fn inference_response_is_streamed(&self, ctx: &HttpFilterContext<'_>) -> bool {
        self.reads_inference_response()
            && state(ctx).is_some_and(|state| state.inference_model.is_some())
            && state(ctx).is_some_and(|state| state.inference_response_kind == InferenceResponseKind::Streamed)
    }

    /// Whether response policy or the token report reads inference responses.
    ///
    /// Either one forces a buffered response body, so both release event streams.
    fn reads_inference_response(&self) -> bool {
        self.llm_post || self.limit_llm_output
    }

    /// Whether every Content-Encoding field names only identity codings.
    fn response_encoding_is_readable(ctx: &HttpFilterContext<'_>) -> bool {
        ctx.response_header
            .as_ref()
            .is_none_or(|response| codings_are_identity(&response.headers))
    }

    /// Reject an inference request over its configured body limit.
    fn reject_oversized_inference_body(&self, body: Option<&Bytes>) -> Option<Rejection> {
        let len = body.map_or(0, Bytes::len);
        if len <= self.cfg.llm.max_request_bytes {
            return None;
        }
        tracing::warn!(
            target: "policy.filter",
            len,
            ceiling = self.cfg.llm.max_request_bytes,
            "inference request body exceeds `llm.max_request_bytes`; denying. Another filter in the chain buffered more than this filter asked for.",
        );
        Some(oversized_body_rejection())
    }

    /// One response header as a string, when the response carries it.
    fn response_header_value<'h>(ctx: &'h HttpFilterContext<'_>, name: &http::header::HeaderName) -> Option<&'h str> {
        ctx.response_header
            .as_ref()
            .and_then(|response| response.headers.get(name))
            .and_then(|value| value.to_str().ok())
    }

    /// Generic-HTTP (L7) authorization: resolve identity, populate the
    /// HTTP request line + headers into the attribute bag, and evaluate the
    /// `global` policy via the `http.request` hook. A deny maps to a
    /// plain HTTP response ([`super::error::http_authz_rejection`]); an
    /// identity failure is the usual 401. Both request-phase and pre-read
    /// admission use this body-independent policy boundary.
    #[expect(clippy::large_stack_frames, reason = "async handler over large CMF/pipeline types")]
    async fn on_request_http_authz(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        let view = Self::request_view(ctx, &self.cfg.context_headers, &self.trusted_proxies);
        // The head gate resolved on these same coordinates.
        let held = state_mut(ctx).take_held_identity();
        let identity = match held {
            Some(identity) => identity,
            None => match self
                .resolve_identity(ctx, &view, ENTITY_HTTP, ENTITY_NAME_GLOBAL)
                .await?
            {
                Ok(id) => id,
                Err(rej) => return Ok(FilterAction::Reject(rej)),
            },
        };
        Box::pin(self.authorize_http(ctx, &view, identity, ReplyFormat::Http)).await
    }

    /// Authorize a resolved identity at `http.request`, then attach delegated
    /// tokens and apply request assertions. `Continue` means allowed; the
    /// caller marks admission. A later credential refusal is rendered as `reply`.
    ///
    /// # Errors
    ///
    /// Fails when an earlier dispatch lost the context table.
    async fn authorize_http(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        view: &RequestView,
        identity: IdentityPayload,
        reply: ReplyFormat,
    ) -> Result<FilterAction, FilterError> {
        Self::expect_reply(ctx, reply);
        self.publish_authenticated_identity_for_pairing(ctx, &identity);
        let extensions = Self::extensions_from_identity(view, &identity, ENTITY_HTTP, ENTITY_NAME_GLOBAL, &self.cfg);
        if let Some(denied) = self.post_identity_limit(ctx, &extensions).await? {
            return Ok(FilterAction::Reject(denied.http()));
        }
        let mut result = self
            .invoke::<HttpHook>(ctx, HOOK_HTTP_REQUEST, HttpPayload, extensions)
            .await?;
        if !result.continue_processing {
            tracing::debug!(target: "policy.filter", "http authz deny");
            return Ok(FilterAction::Reject(super::error::http_authz_rejection(
                result.violation.as_ref(),
            )));
        }
        // Reuse the admitted identity so mid-exchange token expiry cannot cause a late deny.
        // Stored first: an unmet delegation strips the credentials it recorded.
        Self::store_identity(ctx, identity);
        if let Some(rejection) = self.apply_http_grants(ctx, &result) {
            return Ok(FilterAction::Reject(rejection));
        }
        Self::hold_plan(ctx, &mut result);
        tracing::trace!(target: "policy.filter", "http authz allow");
        Ok(FilterAction::Continue)
    }

    /// Attach delegated tokens, then apply request assertions, so strip rules
    /// govern delegated headers.
    fn apply_http_grants(&self, ctx: &mut HttpFilterContext<'_>, result: &PipelineResult) -> Option<Rejection> {
        let extensions = result.modified_extensions.as_ref();
        let attached = match attach_delegated_tokens(ctx, extensions) {
            Ok(attached) => attached,
            Err(rejection) => return Some(rejection),
        };
        if attached > 0 {
            tracing::debug!(target: "policy.filter", count = attached, "attached delegated tokens (http authz)");
        }
        let (set, removed) = apply_request_assertions(ctx, extensions, &self.request_assertions, self.binding(result));
        if set > 0 || removed > 0 {
            tracing::debug!(target: "policy.filter", set, removed, "applied request assertions (http authz)");
        }
        None
    }

    /// Admit a request no entity route judges, such as a bodyless request or an
    /// inference body without a model: the gate's identity, then HTTP
    /// authorization, delegation and assertions when the policy installs any;
    /// identity alone otherwise. A later credential refusal is rendered as `reply`.
    ///
    /// # Errors
    ///
    /// Fails when an earlier dispatch lost the context table.
    #[expect(clippy::large_stack_frames, reason = "async handler over large CMF/pipeline types")]
    async fn admit_http_fallback(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        reply: ReplyFormat,
    ) -> Result<FilterAction, FilterError> {
        if Self::admission_complete(ctx) {
            return Ok(FilterAction::BodyDone);
        }
        if !self.http_request_policy {
            return self.complete_gated_admission(ctx).await;
        }
        let identity = match self.gated_identity(ctx).await? {
            Ok(identity) => identity,
            Err(rejection) => return Ok(FilterAction::Reject(rejection)),
        };
        let view = Self::request_view(ctx, &self.cfg.context_headers, &self.trusted_proxies);
        let action = Box::pin(self.authorize_http(ctx, &view, identity, reply)).await?;
        if !matches!(action, FilterAction::Continue) {
            return Ok(action);
        }
        Self::mark_admission_complete(ctx);
        Ok(FilterAction::BodyDone)
    }

    /// Admit the request in the header phase, unless the body phase already did.
    async fn admit_on_request(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        self.capture_request_facts(ctx);
        // Entity routes decide at the end of the body, so they read the
        // session header there, after earlier body filters' writes.
        if !self.entity_routes {
            self.capture_asserted_session(ctx);
        }
        // A StreamBuffer filter can force the body phase to run before this
        // header phase. In that case admission already ran in on_request_body,
        // and re-running it could fail after credential-stripping mutations.
        if Self::admission_complete(ctx) {
            tracing::trace!(target: "policy.filter", "admission already completed in body phase; skipping header phase");
            return Ok(FilterAction::Continue);
        }
        // Only the route judges a deferred identity, and its buffered body
        // hook runs first. Getting here unadmitted means that hook was skipped
        // or failed open, so nothing has authenticated the request.
        if self.route_judges_identity {
            tracing::warn!(target: "policy.filter", "deferred identity was never judged by the route; rejecting");
            return Ok(FilterAction::Reject(undecided_identity_rejection()));
        }

        // Pure L7 policy (`global` HTTP rules or assertions, no entity routes): authorize
        // here over `http.*` + identity. Authorization is an admission check
        // with no body, and no classifier is involved, so this is the
        // efficient path for Praxis as an L7 HTTP proxy.
        if self.http_request_policy && !self.entity_routes && self.mode != PolicyMode::Authorize {
            // Box the (large CMF-typed) future so it lives on the heap
            // rather than inflating this method's stack frame.
            let action = Box::pin(self.on_request_http_authz(ctx)).await?;
            if matches!(action, FilterAction::Continue) {
                Self::mark_admission_complete(ctx);
            }
            return Ok(action);
        }

        // Otherwise (entity-aware policy, or identity-only) the early gate, a
        // no-op when the head phase already ran it. Boxing keeps the identity
        // payload out of this method's stack frame.
        let view = Self::request_view(ctx, &self.cfg.context_headers, &self.trusted_proxies);
        let action = Box::pin(self.identity_gate(ctx, &view)).await?;
        if !self.entity_routes
            && self.mode != PolicyMode::Authorize
            && matches!(action, FilterAction::Continue)
        {
            Self::mark_admission_complete(ctx);
        }
        Ok(action)
    }

    /// Whether an entity's decision must be made before `on_request` runs.
    fn binds_after_body(&self) -> bool {
        self.entity_routes && self.credential.as_ref().is_some_and(CredentialContract::opted_in)
    }

    /// Record how a denial raised after evaluation must be rendered.
    fn expect_reply(ctx: &mut HttpFilterContext<'_>, reply: ReplyFormat) {
        state_mut(ctx).credential.reply = reply;
    }

    /// The credential contract of an allow that still has a credential to bind.
    fn binding(&self, result: &PipelineResult) -> Option<&CredentialContract> {
        self.credential.as_ref().filter(|_| result.credential_plan.is_some())
    }

    /// Keep the plan of an allow until the router has chosen an upstream.
    fn hold_plan(ctx: &mut HttpFilterContext<'_>, result: &mut PipelineResult) {
        state_mut(ctx).credential.plan = result.credential_plan.take();
    }

    /// Set the credential of the provider the router chose, or return the
    /// rejection of a request that may not have it.
    async fn bind_credential(&self, ctx: &mut HttpFilterContext<'_>) -> Option<Rejection> {
        let contract = self.credential.as_ref()?;
        let state = state_mut(ctx);
        let plan = state.credential.plan.take();
        let reply = std::mem::take(&mut state.credential.reply);
        let bound = match plan {
            Some(plan) => {
                routed_credential::remove_deferred(ctx);
                contract.strip_sources(ctx);
                Box::pin(self.bind_plan(ctx, plan)).await
            },
            None if routed_credential::requires_credential(ctx.route_decision()) => {
                contract.strip(ctx);
                Err(routed_credential::route_not_enabled())
            },
            None => Ok(()),
        };
        bound.err().map(|violation| reply.reject(&violation))
    }

    /// Bind `plan` to the router's choice and write the result to the request.
    async fn bind_plan(&self, ctx: &mut HttpFilterContext<'_>, plan: CredentialPlan) -> Result<(), Refusal> {
        routed_credential::check_cluster(ctx)?;
        let selector = routed_credential::selector(ctx.route_decision())?;
        Self::strip_caller_tokens(ctx)?;
        let table = state_mut(ctx)
            .take_table()
            .map_err(|error| routed_credential::bind_unavailable(&error.to_string()))?;
        let result = Box::pin(self.mgr.bind_credential(plan, selector, table)).await;
        state_mut(ctx).restore_table(result.context_table);
        routed_credential::log_audit(ctx.route_decision(), &result.audit);
        match result.outcome {
            Ok(binding) => {
                let bound = routed_credential::apply(ctx, &binding)?;
                state_mut(ctx).credential.bound = bound;
                Ok(())
            },
            Err(violation) => Err(Box::new(violation)),
        }
    }

    /// Remove the header or cookie each recorded caller token arrived in,
    /// refusing a request whose credential cannot be removed.
    fn strip_caller_tokens(ctx: &mut HttpFilterContext<'_>) -> Result<(), Refusal> {
        let names: Option<Vec<http::header::HeaderName>> = Self::admitted_identity(ctx)
            .and_then(|identity| identity.raw_credentials.as_ref())
            .into_iter()
            .flat_map(|raw| raw.inbound_tokens.values())
            .map(|inbound| inbound_source_header(&inbound.source)?.parse().ok())
            .collect();
        let Some(names) = names else {
            return Err(routed_credential::bind_unavailable(
                "a caller credential cannot be removed from the upstream request",
            ));
        };
        for name in names {
            request_headers::remove(ctx, name);
        }
        Ok(())
    }

    /// The extensions a response-phase invocation carries: the identity admitted
    /// on the way in, the request line, and the upstream's headers and status.
    ///
    /// Reuses the admitted identity rather than resolving again, so a token that
    /// expired mid-exchange cannot deny an already-authorized response.
    pub(super) fn response_extensions(
        ctx: &HttpFilterContext<'_>,
        response_headers: std::collections::HashMap<String, String>,
        status: u16,
        cfg: &PolicyFilterConfig,
        trusted_proxies: &[CidrRange],
    ) -> Extensions {
        let view = Self::request_view(ctx, &cfg.context_headers, trusted_proxies);
        let mut extensions = if let Some(identity) = Self::admitted_identity(ctx) {
            Self::extensions_from_identity(&view, identity, ENTITY_HTTP, ENTITY_NAME_GLOBAL, cfg)
        } else {
            tracing::debug!(
                target: "policy.filter",
                "no request-phase identity stashed for the response half; \
                 an entry sourced from it renders nothing",
            );
            let mut ext = Self::entity_less_extensions();
            Self::stamp_operator_context(&mut ext, &view, cfg, None);
            ext.request = view.get_request_context_with_environment(cfg.environment.as_deref());
            ext
        };
        // Keep the request line, so a response contract resolves the same route
        // the request half did.
        let mut http = view.http_extension();
        http.response_headers = response_headers;
        http.status = Some(status);
        extensions.http = Some(Arc::new(http));
        extensions
    }

    /// The reserved entity-less coordinates and nothing else.
    fn entity_less_extensions() -> Extensions {
        Extensions {
            meta: Some(Arc::new(MetaExtension {
                entity_type: Some(ENTITY_HTTP.to_owned()),
                entity_name: Some(ENTITY_NAME_GLOBAL.to_owned()),
                ..Default::default()
            })),
            ..Default::default()
        }
    }

    /// Dispatch a CMF hook from the response-body phase, waiting for at most
    /// the filter's response dispatch bound.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] when the hook times out, so the response fails
    /// under the filter's `failure_mode`. The context table moved into the
    /// hook is then lost, and later hooks refuse to run.
    ///
    /// [`FilterError`]: FilterError
    async fn dispatch_response_cmf(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        hook: &'static str,
        payload: MessagePayload,
        extensions: Extensions,
    ) -> Result<PipelineResult, FilterError> {
        let table = state_mut(ctx).take_table()?;
        let mgr = Arc::clone(&self.mgr);
        let invoke = async move {
            let (result, _background) = Box::pin(mgr.invoke_named::<CmfHook>(hook, payload, extensions, table)).await;
            result
        };
        let mut result = tokio::time::timeout(self.response_dispatch_timeout, invoke)
            .await
            .map_err(|_elapsed| -> FilterError {
                format!(
                    "policy: {hook} dispatch failed: hook did not finish within {:?}",
                    self.response_dispatch_timeout
                )
                .into()
            })?;
        state_mut(ctx).restore_table(std::mem::take(&mut result.context_table));
        Ok(result)
    }

    /// Dispatch against the independent metadata-only policy engine.
    async fn dispatch_metadata_response_cmf(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        payload: MessagePayload,
        extensions: Extensions,
    ) -> Result<PipelineResult, FilterError> {
        let manager = self
            .response_context_mgr
            .as_ref()
            .ok_or_else(|| -> FilterError { "policy: metadata-only response engine unavailable".into() })?;
        let mut table = state_mut(ctx).take_table()?;
        if let Some(table) = table.as_mut() {
            Self::remap_plugin_local_states(&self.mgr, manager, table);
        }
        let response_manager = Arc::clone(manager);
        let invoke = async move {
            let (result, _background) =
                Box::pin(response_manager.invoke_named::<CmfHook>(HOOK_CMF_LLM_OUTPUT, payload, extensions, table))
                    .await;
            result
        };
        let mut result = tokio::time::timeout(self.response_dispatch_timeout, invoke)
            .await
            .map_err(|_elapsed| -> FilterError {
                format!(
                    "policy: metadata-only response dispatch failed: hook did not finish within {:?}",
                    self.response_dispatch_timeout
                )
                .into()
            })?;
        Self::remap_plugin_local_states(manager, &self.mgr, &mut result.context_table);
        state_mut(ctx).restore_table(std::mem::take(&mut result.context_table));
        Ok(result)
    }

    /// Apply an MCP response hook's verdict to the still-unchanged upstream
    /// `body`: a deny or an unwritable rewrite becomes a JSON-RPC error
    /// envelope, an accepted rewrite replaces the body. Every replacement fits
    /// the original length, which is the committed Content-Length.
    #[expect(
        clippy::too_many_lines,
        reason = "linear deny/rewrite flow with its overflow and unmappable fail-closed arms"
    )]
    fn apply_mcp_response_verdict(
        cmf_result: &PipelineResult,
        parsed: ParsedEnvelope,
        method: &str,
        entity_name: &str,
        body: &mut Option<Bytes>,
    ) {
        let original_len = body.as_ref().map_or(0, Bytes::len);
        // Post-phase deny — the upstream's response carries something
        // the operator wants suppressed (output PII, late policy
        // violation, etc.). We can't change the HTTP status or
        // headers from `on_response_body`, but we CAN replace the
        // body bytes with a JSON-RPC error envelope so the client
        // sees a structured deny instead of the upstream's payload.
        // Fits within the original Content-Length via the same
        // pad-with-trailing-spaces trick used for ReadWrite rewrites
        // (the envelope is almost always shorter than a real
        // response body, so padding is the common case).
        if !cmf_result.continue_processing {
            tracing::warn!(
                target: "policy.filter",
                method = %method,
                entity = %entity_name,
                violation = ?cmf_result.violation,
                "post-phase deny — replacing response body with JSON-RPC error envelope",
            );
            let request_id = parsed.id_value();
            let envelope = json_rpc_error_envelope_bytes(cmf_result.violation.as_ref(), &request_id);
            *body = Some(fit_to_original_length(
                envelope,
                original_len,
                method,
                "post-phase deny",
            ));
            return;
        }

        // PPE carries the original payload in every allowed result. Only an
        // accepted plugin mutation warrants replacing the JSON-RPC body.
        if cmf_result.payload_modified
            && let Some(mp) = cmf_result.modified_payload.as_ref()
            && let Some(updated) = mp.as_any().downcast_ref::<MessagePayload>()
        {
            // Capture the id before the rewrite consumes the parsed DOM
            // (handing the DOM over avoids a second O(body) parse); only
            // the overflow and unmappable arms below still need it.
            let request_id = parsed.id_value();
            if let Some(new_bytes) = reserialize_json_rpc_response_body(parsed.into_value(), method, &updated.message) {
                let final_bytes = if new_bytes.len() > original_len {
                    // The rewrite grew the body past the committed
                    // response Content-Length. We can't enlarge the
                    // response, and truncating the redacted payload would
                    // ship corrupt JSON. Fail closed: replace it with a
                    // structured deny envelope fitted to length, so the
                    // client gets a clean error rather than a mangled
                    // (and potentially under-redacted) body.
                    tracing::warn!(
                        target: "policy.filter",
                        method = %method,
                        new_len = new_bytes.len(),
                        original_len,
                        "response rewrite exceeds committed Content-Length; \
                         failing closed with deny envelope",
                    );
                    let violation = PluginViolation::new(
                        "gateway.response_rewrite_overflow",
                        "response rewrite exceeded the committed response length",
                    );
                    let envelope = json_rpc_error_envelope_bytes(Some(&violation), &request_id);
                    fit_to_original_length(envelope, original_len, method, "response rewrite overflow")
                } else {
                    fit_to_original_length(new_bytes, original_len, method, "response-side rewrite")
                };
                tracing::debug!(
                    target: "policy.filter",
                    method = %method,
                    new_len = final_bytes.len(),
                    original_len,
                    "rewriting downstream response body from mutated MessagePayload",
                );
                *body = Some(final_bytes);
            } else {
                // Policy changed the payload, but the change cannot be
                // written back (a part was removed, added or no longer maps
                // to its entry). Sending the original body would undo the
                // policy's decision, so fail closed with a deny envelope.
                tracing::warn!(
                    target: "policy.filter",
                    method = %method,
                    "vetted response cannot be written back; failing closed with deny envelope",
                );
                let violation = PluginViolation::new(
                    "gateway.response_rewrite_unmappable",
                    "the vetted response could not be written back",
                );
                let envelope = json_rpc_error_envelope_bytes(Some(&violation), &request_id);
                *body = Some(fit_to_original_length(
                    envelope,
                    original_len,
                    method,
                    "response rewrite unmappable",
                ));
            }
        }
    }

    /// Re-key private state for same-named plugin instances in two engines.
    fn remap_plugin_local_states(source: &PolicyEngine, destination: &PolicyEngine, table: &mut PluginContextTable) {
        for name in destination.plugin_names() {
            let Some((source_id, destination_id)) = source
                .get_plugin(&name)
                .zip(destination.get_plugin(&name))
                .map(|(source, destination)| (source.id(), destination.id()))
            else {
                continue;
            };
            if source_id != destination_id
                && let Some(local_state) = table.local_states.remove(&source_id)
            {
                table.local_states.insert(destination_id, local_state);
            }
        }
    }

    /// Capture the final response facts visible at this filter's header phase.
    fn snapshot_response_context(ctx: &mut HttpFilterContext<'_>) {
        let Some(response) = ctx.response_header.as_ref() else {
            return;
        };
        let headers = snapshot_response_headers(&response.headers);
        let status = response.status.as_u16();
        let state = state_mut(ctx);
        state.response_headers = headers;
        state.response_status = Some(status);
    }

    /// Run the configured generic HTTP response hook, when present.
    async fn dispatch_http_response_hook(
        &self,
        ctx: &mut HttpFilterContext<'_>,
    ) -> Result<Option<FilterAction>, FilterError> {
        let Some(hook) = self.response_hook else {
            return Ok(None);
        };
        let Some(response) = ctx.response_header.as_ref() else {
            return Ok(None);
        };
        let extensions = Self::response_extensions(
            ctx,
            snapshot_response_headers(&response.headers),
            response.status.as_u16(),
            &self.cfg,
            &self.trusted_proxies,
        );
        let result = self.invoke::<HttpHook>(ctx, hook, HttpPayload, extensions).await?;
        if !result.continue_processing {
            tracing::warn!(
                target: "policy.filter",
                violation = ?result.violation,
                "http response deny; replacing the upstream response",
            );
            return Ok(Some(FilterAction::Reject(super::error::http_authz_rejection(
                result.violation.as_ref(),
            ))));
        }
        self.write_response_assertions(ctx, result.modified_extensions.as_ref());
        Ok(None)
    }

    /// Enforce stream admission before a generic HTTP response hook can fail open.
    fn admit_response_head(&self, ctx: &mut HttpFilterContext<'_>) -> Result<bool, Rejection> {
        credential_echo::strip_echoes(ctx);
        let event_stream = InferenceResponseHead::is_event_stream(ctx);
        if event_stream && let Some(rejection) = self.record_final_inference_response(ctx, true) {
            return Err(rejection);
        }
        Ok(event_stream)
    }

    /// Classify only the final response head visible to this filter.
    fn record_final_inference_response(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        event_stream: bool,
    ) -> Option<Rejection> {
        let response = ctx.response_header.as_ref()?;
        if response.status.is_informational() {
            return None;
        }
        let kind = self.classify_inference_response(ctx, event_stream);
        state_mut(ctx).inference_response_kind = kind;
        if kind == InferenceResponseKind::Streamed
            && !InferenceResponseHead::ends_at_headers(ctx)
            && self.stream_requires_completion(ctx)
        {
            let violation = PluginViolation::new(
                "llm.streaming_response_unsupported",
                "the inference response policy cannot be enforced on server-sent events",
            );
            return Some(llm_deny_rejection(Some(&violation)));
        }
        if kind.needs_completion() && !Self::response_encoding_is_readable(ctx) {
            let violation = PluginViolation::new(
                "llm.response_unreadable",
                "inference response is content-encoded and cannot be evaluated",
            );
            return Some(llm_deny_rejection(Some(&violation)));
        }
        None
    }

    /// Whether PPE would dispatch an output rule that cannot run on an event stream.
    fn stream_requires_completion(&self, ctx: &HttpFilterContext<'_>) -> bool {
        let Some(model) = state(ctx).and_then(|state| state.inference_model.as_deref()) else {
            return false;
        };
        if !self.stream_response_policy.hooks.is_empty() {
            let Some(identity) = Self::admitted_identity(ctx) else {
                return true;
            };
            let view = Self::request_view(ctx, &self.cfg.context_headers, &self.trusted_proxies);
            let extensions = Self::extensions_from_identity(&view, identity, ENTITY_LLM, model, &self.cfg);
            return self
                .stream_response_policy
                .hooks
                .iter()
                .any(|plugin| plugin.trusted_config().passes_conditions(&extensions));
        }
        let authenticated = Self::admitted_identity(ctx)
            .and_then(|identity| identity.subject.as_ref()?.id.as_ref())
            .is_some();
        self.llm_route_table.as_ref().is_some_and(|config| {
            self.stream_response_policy.requires_completion(
                config,
                model,
                self.cfg.context_meta.scope.as_deref(),
                authenticated,
            )
        })
    }

    /// Select the response representation that controls body-phase policy.
    fn classify_inference_response(&self, ctx: &HttpFilterContext<'_>, event_stream: bool) -> InferenceResponseKind {
        let model = state(ctx).is_some_and(|state| state.inference_model.is_some());
        if model && self.reads_inference_response() && event_stream {
            return InferenceResponseKind::Streamed;
        }
        let inspected = model
            && self.llm_post
            && matches!(self.cfg.body_access, BodyAccessMode::ReadWrite)
            && ctx
                .response_header
                .as_ref()
                .is_some_and(|response| response.status.is_success())
            && !InferenceResponseHead::ends_at_headers(ctx);
        if !inspected {
            InferenceResponseKind::Other
        } else if Self::response_is_json(ctx) {
            InferenceResponseKind::DeclaredJson
        } else if !InferenceResponseHead::is_opaque_media(ctx) && self.stream_requires_completion(ctx) {
            InferenceResponseKind::UndeclaredCompletion
        } else {
            InferenceResponseKind::Other
        }
    }

    /// Whether the final response advertises a JSON representation.
    fn response_is_json(ctx: &HttpFilterContext<'_>) -> bool {
        Self::response_header_value(ctx, &http::header::CONTENT_TYPE).is_some_and(|value| {
            value.split(';').next().map(str::trim).is_some_and(|media_type| {
                media_type.eq_ignore_ascii_case("application/json")
                    || media_type.split_once('/').is_some_and(|(type_name, subtype)| {
                        type_name.eq_ignore_ascii_case("application") && subtype.to_ascii_lowercase().ends_with("+json")
                    })
            })
        })
    }

    /// Put the rendered response contract on the response the client receives.
    fn write_response_assertions(&self, ctx: &mut HttpFilterContext<'_>, extensions: Option<&Extensions>) {
        let Some(response) = ctx.response_header.as_mut() else {
            return;
        };
        let (set, removed) = apply_response_assertions(&mut response.headers, extensions, &self.response_assertions);
        if set > 0 || removed > 0 {
            ctx.response_headers_modified = true;
            tracing::debug!(
                target: "policy.filter",
                set, removed,
                "applied response assertions to the downstream response",
            );
        }
    }
}

/// Drive `initialize()` to completion under `init_timeout` on a fresh runtime.
fn run_initialize(
    manager: &PolicyEngine,
    config_path: &str,
    init_timeout: std::time::Duration,
) -> Result<(), FilterError> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("policy: failed to build init runtime: {e}"))?;
    rt.block_on(async {
        match tokio::time::timeout(init_timeout, manager.initialize()).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(engine_error("PolicyEngine::initialize", config_path, &e)),
            Err(_) => Err(format!(
                "policy: PolicyEngine::initialize timed out after {}s \
                 (init_timeout_secs); an identity, secret or other init endpoint is likely \
                 unreachable",
                init_timeout.as_secs(),
            )
            .into()),
        }
    })
}

/// Describe a panic caught on the init thread.
fn init_panic_error(panic: &(dyn std::any::Any + Send)) -> FilterError {
    let msg = panic
        .downcast_ref::<&str>()
        .map(|s| (*s).to_owned())
        .or_else(|| panic.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "<no panic message>".to_owned());
    format!("policy: PolicyEngine::initialize panicked in init thread: {msg}").into()
}

/// The document the engine accepted, as this filter read it.
fn share_config(
    parsed: Result<PolicyConfig, Box<PluginError>>,
    config_path: &str,
) -> Result<Arc<PolicyConfig>, FilterError> {
    parsed.map(Arc::new).map_err(|error| {
        format!(
            "policy: the engine accepted {config_path} but praxis could not re-read it for the \
             assertions contract: {error}"
        )
        .into()
    })
}

/// Whether a route selects a tool, prompt or resource.
fn selects_mcp_entity(route: &RouteEntry) -> bool {
    route.tool.is_some() || route.prompt.is_some() || route.resource.is_some()
}

/// Whether an entity route stacks `authentication:` beyond `global:`: its own
/// block, its entity default's, or a joined group's.
fn route_authenticates(policy: &PolicyConfig, route: &RouteEntry) -> bool {
    let Some((entity_type, _)) = route_entity_identity(route) else {
        return false;
    };
    let declares = |group: Option<&PolicyGroup>| group.is_some_and(|group| group.authentication.is_some());
    // Parsing moves top-level `groups:` into `global.bundles`; read both.
    route.authentication.is_some()
        || declares(policy.global.defaults.get(entity_type))
        || route_bundle_names(route)
            .iter()
            .any(|name| declares(policy.global.bundles.get(name)) || declares(policy.groups.get(name)))
}

/// Whether an inference selector is the bare `*` catch-all.
fn selector_matches_any_model(selector: &ppe::praxis_policy_core::config::StringOrList) -> bool {
    matches!(
        selector,
        ppe::praxis_policy_core::config::StringOrList::Single(pattern) if pattern.as_str() == "*"
    )
}

/// Whether an inference selector is a list containing the literal `"*"`.
fn selector_lists_any_model_literal(selector: &ppe::praxis_policy_core::config::StringOrList) -> bool {
    matches!(
        selector,
        ppe::praxis_policy_core::config::StringOrList::List(patterns)
            if patterns.iter().any(|pattern| pattern.as_str() == "*")
    )
}

/// A limiter denial, mapped to the wire by the path that hit it.
struct LimitDenied(Option<PluginViolation>);

impl LimitDenied {
    /// The plain HTTP rejection.
    fn http(&self) -> Rejection {
        rate_limit_rejection(self.0.as_ref())
    }

    /// The JSON-RPC rejection keeping `request_id`.
    fn json_rpc(&self, request_id: &serde_json::Value) -> Rejection {
        rate_limit_json_rpc_rejection(self.0.as_ref(), request_id)
    }
}

/// The identity a resolution produced, or the rejection it ended in.
fn identity_from_result(result: &PipelineResult) -> Result<IdentityPayload, Rejection> {
    if !result.continue_processing {
        return Err(auth_rejection(result.violation.as_ref()));
    }
    IdentityPayload::from_pipeline_result(result).ok_or_else(|| {
        Rejection::status(500).with_body(Bytes::from_static(b"policy: identity result missing modified payload"))
    })
}

/// Render a validated claim into the identity projection's string format.
///
/// Strings remain unquoted; other values use compact JSON.
fn flatten_claim(value: &serde_json::Value) -> String {
    value.as_str().map_or_else(|| value.to_string(), str::to_owned)
}

/// Engine provenance for secret assertion headers applied to the request.
///
/// Applied headers reach the request snapshot that later phases read, so
/// every `HttpExtension` built from that snapshot must carry these markers.
/// Without them, plugins and PDPs on those phases receive the credential
/// instead of its redaction marker.
pub(super) struct AssertedSecretHeaders(pub(super) SecretHeaderProvenance);

/// Replace a nonempty body that output checks cannot read as a completion.
fn withhold_unreadable_completion(body: &mut Option<Bytes>) {
    let original_len = body.as_ref().map_or(0, Bytes::len);
    let violation = PluginViolation::new(
        "llm.response_unreadable",
        "inference response is not a JSON completion and cannot be evaluated",
    );
    *body = Some(llm_deny_body(
        Some(&violation),
        original_len,
        "invalid JSON inference response",
    ));
}

/// Build an inference denial body that fits the committed response size.
fn llm_deny_body(violation: Option<&PluginViolation>, original_len: usize, reason: &str) -> Bytes {
    let chosen = deny_with_body(violation)
        .filter(|body| body.len() <= original_len)
        .unwrap_or_else(|| llm_error_envelope_bytes_within(violation, original_len));
    fit_to_original_length(chosen, original_len, "llm", reason)
}

/// Whether both the method and received bytes indicate a bodyless request.
fn carries_no_body(ctx: &HttpFilterContext<'_>, body: Option<&Bytes>) -> bool {
    let bodyless_method = matches!(
        ctx.request.method,
        http::Method::GET | http::Method::HEAD | http::Method::OPTIONS | http::Method::TRACE | http::Method::CONNECT
    );
    bodyless_method && body.is_none_or(Bytes::is_empty)
}

/// Whether the request is an MCP session message that names no method: a
/// `GET` or `DELETE` that carried no body bytes (`body_seen`), or a `POST` of
/// one JSON-RPC response.
fn is_session_message(ctx: &HttpFilterContext<'_>, body: Option<&Bytes>, body_seen: bool) -> bool {
    match (&ctx.request.method, body.filter(|body| !body.is_empty())) {
        (&http::Method::GET | &http::Method::DELETE, None) => !body_seen,
        (&http::Method::POST, Some(body)) => {
            ParsedLlmRequest::parse(body).is_ok_and(|message| message.is_json_rpc_response())
        },
        _ => false,
    }
}

/// Whether every Content-Encoding field of `headers` names only identity
/// codings. No field at all is identity.
fn codings_are_identity(headers: &http::HeaderMap) -> bool {
    headers.get_all(http::header::CONTENT_ENCODING).iter().all(|value| {
        value.to_str().ok().is_some_and(|value| {
            value
                .split(',')
                .all(|token| token.trim().eq_ignore_ascii_case("identity"))
        })
    })
}

/// HTTP 415 rejection for an entity request body in a content coding policy
/// does not decode, so its content would be hidden from policy.
fn encoded_body_rejection() -> Rejection {
    Rejection::status(415)
        .with_header("Content-Type", "text/plain")
        .with_header("Accept-Encoding", "identity")
        .with_header(VIOLATION_HEADER, "policy.unsupported_content_encoding")
        .with_body(Bytes::from_static(
            b"policy: the request body must not carry a Content-Encoding",
        ))
}

/// Build a missing inference model violation.
fn missing_model_violation() -> PluginViolation {
    PluginViolation::new("llm.model_missing", "request body carries no usable top-level `model`")
}

/// Build an HTTP 413 rejection for an oversized inference request.
fn oversized_body_rejection() -> Rejection {
    let violation = PluginViolation::new(
        "llm.body_too_large",
        "inference request body exceeds the configured ceiling",
    );
    Rejection::status(413)
        .with_header(VIOLATION_HEADER, violation.code.clone())
        .with_header("Content-Type", "application/json")
        .with_body(llm_error_envelope_bytes_within(Some(&violation), usize::MAX))
}

/// Build an HTTP 400 rejection for a request body that repeats a JSON
/// object key. The body names neither the key nor any value.
fn duplicate_key_rejection() -> Rejection {
    let violation = PluginViolation::new("llm.duplicate_key", "request body repeats a JSON object key");
    Rejection::status(400)
        .with_header(VIOLATION_HEADER, violation.code.clone())
        .with_header("Content-Type", "application/json")
        .with_body(llm_error_envelope_bytes_within(Some(&violation), usize::MAX))
}

/// Build an HTTP 400 JSON-RPC Invalid Request rejection for a classified MCP
/// body that repeats a JSON object key. The `id` is `null`, since the body's
/// own `id` may be the repeated key; nothing names the key or any value.
fn json_rpc_duplicate_key_rejection() -> Rejection {
    let violation = PluginViolation::new("mcp.duplicate_key", "request body repeats a JSON object key")
        .with_proto_error_code(JSON_RPC_INVALID_REQUEST);
    Rejection::status(400)
        .with_header(VIOLATION_HEADER, violation.code.clone())
        .with_header("Content-Type", "application/json")
        .with_body(json_rpc_error_envelope_bytes(
            Some(&violation),
            &serde_json::Value::Null,
        ))
}

/// Build an unmatched inference route violation.
fn no_route_violation() -> PluginViolation {
    PluginViolation::new("llm.no_route", "no policy route permits this model")
}

/// Build a violation for conflicting inference and JSON-RPC coordinates.
fn ambiguous_entity_violation() -> PluginViolation {
    PluginViolation::new(
        "llm.ambiguous_entity",
        "request carries both a JSON-RPC envelope and a top-level `model`",
    )
}

/// The violation reported when the response phase cannot find the
/// identity the request phase stashed. Shared by the MCP and inference
/// post paths, which both fail closed on it.
fn post_phase_identity_unavailable_violation() -> PluginViolation {
    PluginViolation::new(
        "identity.post_phase_unavailable",
        "no request-phase identity available for response processing",
    )
}

#[async_trait]
impl HttpFilter for PolicyFilter {
    fn referenced_files(&self) -> Vec<std::path::PathBuf> {
        // The policy document. Declaring it is what lets an operator edit policy
        // and have it take effect without a restart.
        vec![std::path::PathBuf::from(&self.cfg.config_path)]
    }

    fn name(&self) -> &'static str {
        "policy"
    }

    fn request_policy_stage(&self) -> Option<crate::RequestPolicyStage> {
        match self.mode {
            // Entity routes (MCP/LLM) and a route-judged gate resolve identity
            // per tool, prompt, resource, or model — `route_judges_identity`
            // only arises when `entity_routes` does — rather than uniformly
            // for the endpoint, so neither is a compatible `Authenticate`
            // predecessor for a later `mode: authorize` instance. Pure
            // identity-only and global `http:` policy (both resolve identity
            // on the same entity-less HTTP coordinates) qualify.
            PolicyMode::Standard if !self.entity_routes => Some(crate::RequestPolicyStage::Authenticate),
            PolicyMode::Standard => None,
            PolicyMode::Authorize => Some(crate::RequestPolicyStage::Authorize),
        }
    }

    fn enable_request_policy_identity_handoff(&mut self) {
        self.publishes_identity_handoff = true;
    }

    fn request_body_access(&self) -> BodyAccess {
        // `ReadOnly` is the minimum that gets us into `on_request_body`
        // (we need the body phase to fire so we can dispatch CMF after
        // the protocol classifier filter populates its metadata). Operators opt into
        // `ReadWrite` via `body_access: read_write` when they want APL
        // field mutators (`redact()` / `assign()` on `args.<field>`) to
        // rewrite the upstream body. Chain-level scoping keeps non-policy
        // traffic out of this filter so the buffering cost is bounded
        // either way.
        match self.cfg.body_access {
            BodyAccessMode::ReadOnly => BodyAccess::ReadOnly(crate::BodyRequirement::Required),
            BodyAccessMode::ReadWrite => BodyAccess::ReadWrite(crate::BodyRequirement::Required),
        }
    }

    fn request_body_mode(&self) -> BodyMode {
        // In `ReadWrite` mode we MUST buffer the whole body before the
        // filter runs — otherwise praxis would stream chunks upstream
        // as they arrive, and a body rewrite at end-of-stream would
        // race against an already-finished upstream write.
        // `StreamBuffer` accumulates chunks, calls our filter exactly
        // once at EOS with the full body, and forwards whatever we put
        // back into `body`.
        //
        // An entity decision runs at end of stream, so under `ReadOnly` the
        // filter holds the body itself: a classifier may be absent or skip
        // the request, and no chunk may reach the upstream before the allow.
        // Inference keeps its own ceiling. A pure L7 policy keeps streaming.
        match self.cfg.body_access {
            BodyAccessMode::ReadOnly if self.llm_routes => BodyMode::StreamBuffer {
                max_bytes: Some(self.cfg.llm.max_request_bytes),
            },
            BodyAccessMode::ReadOnly if self.entity_routes => BodyMode::StreamBuffer {
                max_bytes: Some(self.cfg.max_buffer_bytes),
            },
            BodyAccessMode::ReadOnly => BodyMode::Stream,
            // Both halves apply, so take whichever ceiling is lower.
            BodyAccessMode::ReadWrite if self.llm_routes => BodyMode::StreamBuffer {
                max_bytes: Some(self.cfg.max_buffer_bytes.min(self.cfg.llm.max_request_bytes)),
            },
            BodyAccessMode::ReadWrite => BodyMode::StreamBuffer {
                max_bytes: Some(self.cfg.max_buffer_bytes),
            },
        }
    }

    fn response_body_access(&self) -> BodyAccess {
        match self.cfg.body_access {
            BodyAccessMode::ReadOnly => BodyAccess::ReadOnly(crate::BodyRequirement::Required),
            BodyAccessMode::ReadWrite => BodyAccess::ReadWrite(crate::BodyRequirement::Required),
        }
    }

    fn response_body_mode(&self) -> BodyMode {
        match self.cfg.body_access {
            BodyAccessMode::ReadOnly => BodyMode::Stream,
            BodyAccessMode::ReadWrite => BodyMode::StreamBuffer {
                max_bytes: Some(self.cfg.max_buffer_bytes),
            },
        }
    }

    fn runs_request_head(&self) -> bool {
        self.head != HeadAdmission::Off
    }

    fn admits_at_request_head(&self) -> bool {
        true
    }

    fn binds_route_credential(&self) -> bool {
        self.credential.is_some()
    }

    fn route_credential_headers(&self) -> Vec<String> {
        self.credential
            .as_ref()
            .map(|contract| contract.caller_headers().iter().cloned().collect())
            .unwrap_or_default()
    }

    fn may_write_request_header(&self, name: &str) -> bool {
        self.delegates
            || self.request_assertions.governs(name)
            || self.credential.as_ref().is_some_and(|contract| contract.strips(name))
    }

    /// Every head mode's work is guarded by request state that `on_request`
    /// and the body phase check, so they run it when no head phase did.
    fn repeats_request_head(&self) -> bool {
        true
    }

    async fn on_request_head(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        // No facts are captured here: the head phase applies earlier head
        // filters' mutations only after it ends, and later phases must see them.
        let view = self.head_view(ctx);
        match self.head {
            HeadAdmission::Off => Ok(FilterAction::Continue),
            HeadAdmission::Defer => {
                if let Some(rejection) = self.pre_identity_limit(ctx, &view).await? {
                    return Ok(FilterAction::Reject(rejection));
                }
                state_mut(ctx).defer_identity();
                Ok(FilterAction::Continue)
            },
            HeadAdmission::Gate => {
                let action = Box::pin(self.identity_gate(ctx, &view)).await?;
                // `mode: authorize` with no declared entity routes still needs
                // the body phase to read the classifier's `mcp.method` and
                // complete a `tools/call`'s authorization (or vacuously pass
                // with no applicable rule); do not let an early identity pass
                // short-circuit the body phase before that can happen.
                if !self.holds_gate_identity()
                    && self.mode != PolicyMode::Authorize
                    && matches!(action, FilterAction::Continue)
                {
                    Self::mark_admission_complete(ctx);
                }
                Ok(action)
            },
        }
    }

    async fn on_request(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        let action = Box::pin(self.admit_on_request(ctx)).await?;
        if !matches!(action, FilterAction::Continue) {
            return Ok(action);
        }
        // Last, so the credential follows every header policy wrote.
        Ok(Box::pin(self.bind_credential(ctx))
            .await
            .map_or(FilterAction::Continue, FilterAction::Reject))
    }

    #[expect(
        clippy::large_stack_frames,
        clippy::too_many_lines,
        reason = "async handler with multiple await points over large CMF types; linear phase flow"
    )]
    async fn on_request_body(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
    ) -> Result<FilterAction, FilterError> {
        self.capture_request_facts(ctx);
        // A downstream StreamBuffer filter makes this body hook run before
        // on_request. Pure-L7 and identity-only admission needs no body, so run
        // it on the first chunk before any later body filter can act. In the
        // normal header-first lifecycle, the completion marker makes this a
        // no-op and prevents duplicate validation.
        if !self.entity_routes {
            if self.mode == PolicyMode::Authorize {
                return self.on_request_body_authorize_no_routes(ctx, end_of_stream).await;
            }
            if Self::admission_complete(ctx) {
                return Ok(FilterAction::BodyDone);
            }
            self.capture_asserted_session(ctx);
            let action = if self.http_request_policy {
                Box::pin(self.on_request_http_authz(ctx)).await?
            } else {
                let view = Self::request_view(ctx, &self.cfg.context_headers, &self.trusted_proxies);
                self.identity_gate(ctx, &view).await?
            };
            if matches!(action, FilterAction::Continue) {
                Self::mark_admission_complete(ctx);
                return Ok(FilterAction::BodyDone);
            }
            return Ok(action);
        }

        // Policy reads the body as sent, so a coded body would hide its
        // content from policy while the upstream decodes and acts on it.
        if !codings_are_identity(&ctx.request.headers) {
            tracing::debug!(
                target: "policy.filter",
                "entity request body carries a Content-Encoding; refusing (fail-closed)",
            );
            return Ok(FilterAction::Reject(encoded_body_rejection()));
        }

        // A streamed body arrives in chunks, so remember whether any carried bytes.
        if body.as_ref().is_some_and(|chunk| !chunk.is_empty()) {
            state_mut(ctx).request_body_seen = true;
        }

        // Entity CMF dispatch waits for the full body so the protocol
        // classifier has finished writing route metadata.
        if !end_of_stream {
            return Ok(FilterAction::Continue);
        }
        // Read where the route decides, after earlier filters' writes up to
        // the end of the body.
        self.capture_asserted_session(ctx);

        // MCP routes use classifier metadata; inference routes use the body model.
        let Some(method) = ctx.filter_metadata.get("mcp.method").map(str::to_owned) else {
            // An MCP `GET` stream, a session `DELETE` and a client's response
            // to a server request name no method, so none can call a tool.
            // Beside inference routes, a bodyless request keeps their model
            // requirement, so only a response is admitted here.
            // A streamed body may have arrived in earlier chunks.
            let has_body = state(ctx).is_some_and(|request| request.request_body_seen);
            if self.mcp_routes && (has_body || !self.llm_routes) && is_session_message(ctx, body.as_ref(), has_body) {
                tracing::trace!(
                    target: "policy.filter",
                    "MCP session message without a method; no CMF dispatch",
                );
                return Box::pin(self.admit_http_fallback(ctx, ReplyFormat::Http)).await;
            }
            if self.llm_routes
                && let Some(rejection) = self.reject_oversized_inference_body(body.as_ref())
            {
                return Ok(FilterAction::Reject(rejection));
            }
            if self.llm_routes && carries_no_body(ctx, body.as_ref()) {
                tracing::trace!(
                    target: "policy.filter",
                    "request carries no body; no inference dispatch",
                );
                return Box::pin(self.admit_http_fallback(ctx, ReplyFormat::Http)).await;
            }

            // A repeated key makes the body mean different things to
            // different parsers, so no policy can judge it.
            let Ok(parsed) = self
                .llm_routes
                .then(|| ParsedLlmRequest::parse(body.as_ref().unwrap_or(&EMPTY_BODY)))
                .transpose()
            else {
                tracing::debug!(
                    target: "policy.filter",
                    "request body repeats a JSON object key; denying (fail-closed)",
                );
                return Ok(FilterAction::Reject(duplicate_key_rejection()));
            };

            // A JSON-RPC envelope belongs to the classifier, not inference.
            let carries_envelope = parsed.as_ref().is_some_and(ParsedLlmRequest::carries_json_rpc_envelope);

            if let Some(parsed) = parsed {
                match (carries_envelope, parsed.model().map(str::to_owned)) {
                    (true, Some(_)) => {
                        tracing::warn!(
                            target: "policy.filter",
                            "request carries both a JSON-RPC envelope and a top-level `model` and no \
                             classifier claimed it; denying (fail-closed) rather than choosing \
                             between the MCP and inference entity",
                        );
                        return Ok(FilterAction::Reject(llm_deny_rejection(Some(
                            &ambiguous_entity_violation(),
                        ))));
                    },
                    (false, Some(model)) => {
                        return Box::pin(self.dispatch_llm_request(ctx, parsed, model)).await;
                    },
                    // Preserve the classifier error for an unclaimed envelope.
                    (_, None) => {},
                }
            }

            // Report missing classification before a missing inference model.
            if self.mcp_routes && (!self.llm_routes || carries_envelope) && self.cfg.require_protocol_metadata {
                // No body bytes means nothing a classifier could have read.
                if !state(ctx).is_some_and(|request| request.request_body_seen) {
                    tracing::trace!(target: "policy.filter", "request carries no body; no entity dispatch");
                    return Box::pin(self.admit_http_fallback(ctx, ReplyFormat::Http)).await;
                }
                tracing::error!(
                    target: "policy.filter",
                    "policy declares entity routes (tool/prompt/resource) which require a protocol \
                     classifier filter ordered before `policy` in the chain, but no `mcp.method` \
                     metadata was found — the classifier is missing or misordered. Denying (fail-closed). \
                     Set `require_protocol_metadata: false` only to run this policy for identity-only enforcement.",
                );
                return Ok(FilterAction::Reject(missing_protocol_metadata_rejection()));
            }
            if self.llm_routes && self.cfg.llm.require_model {
                tracing::debug!(
                    target: "policy.filter",
                    "policy declares `llm:` routes but the request body carries no usable top-level \
                     `model`; denying (fail-closed). Set `llm.require_model: false` to admit such a \
                     request on this policy's other paths.",
                );
                return Ok(FilterAction::Reject(llm_deny_rejection(Some(
                    &missing_model_violation(),
                ))));
            }
            tracing::trace!(target: "policy.filter", "request carries no entity coordinates; no CMF dispatch");
            if self.llm_routes {
                return Box::pin(self.admit_http_fallback(ctx, ReplyFormat::Http)).await;
            }
            return self.complete_gated_admission(ctx).await;
        };

        // A repeated or case-variant key lets the classifier, policy and a
        // case-folding or first-wins upstream read different values.
        let Ok(envelope) = ParsedEnvelope::parse_unique(body.as_ref().unwrap_or(&EMPTY_BODY)) else {
            tracing::debug!(
                target: "policy.filter",
                protocol_method = %method,
                "JSON-RPC body repeats a JSON object key; denying (fail-closed)",
            );
            return Ok(FilterAction::Reject(json_rpc_duplicate_key_rejection()));
        };

        if self.credential.is_some() {
            Self::expect_reply(ctx, ReplyFormat::JsonRpc(envelope.id_value()));
        }

        // Refuse conflicting coordinates rather than choose the wrong policy.
        if self.llm_routes
            && ParsedLlmRequest::parse_last_wins(body.as_ref().unwrap_or(&EMPTY_BODY))
                .model()
                .is_some()
        {
            tracing::warn!(
                target: "policy.filter",
                protocol_method = %method,
                "request carries both a JSON-RPC envelope and a top-level `model`; denying \
                 (fail-closed) rather than choosing between the MCP and inference entity",
            );
            return Ok(FilterAction::Reject(llm_deny_rejection(Some(
                &ambiguous_entity_violation(),
            ))));
        }
        let Some((entity_type, hook_name)) = entity_for_protocol_method(&method) else {
            tracing::trace!(
                target: "policy.filter",
                protocol_method = %method,
                "JSON-RPC method has no entity binding; no CMF dispatch",
            );
            // Session methods such as `initialize` and `tools/list` name no
            // entity, so an `http:` route judges them and allows their credential.
            if self.binds_after_body() {
                return Box::pin(self.admit_http_fallback(ctx, ReplyFormat::JsonRpc(envelope.id_value()))).await;
            }
            return self.complete_gated_admission(ctx).await;
        };
        let Some(entity_name) = ctx.filter_metadata.get("mcp.name").map(str::to_owned) else {
            tracing::error!(
                target: "policy.filter",
                protocol_method = %method,
                "entity-bound JSON-RPC method is missing mcp.name metadata; denying fail-closed",
            );
            return Ok(FilterAction::Reject(missing_protocol_metadata_rejection()));
        };

        let view = Self::request_view(ctx, &self.cfg.context_headers, &self.trusted_proxies);

        // Resolve identity once here, then stash it so the response phase
        // can rebuild `Extensions` without re-validating the token.
        let identity = match self.resolve_identity(ctx, &view, entity_type, &entity_name).await? {
            Ok(id) => id,
            Err(rej) => return Ok(FilterAction::Reject(rej)),
        };
        self.publish_authenticated_identity(ctx, &identity);
        // The engine grants entity route handlers `read_headers` and
        // `read_query`, so one policy can combine `args.*` with `http.*`.
        let mut extensions = Self::extensions_from_identity(&view, &identity, entity_type, &entity_name, &self.cfg);
        // Parse the body for the typed CMF content, message ID and denial reply.
        if self.mode == PolicyMode::Authorize {
            let prepared = ctx.extensions.get::<PreparedMcpTool>().cloned();
            Self::project_mcp_tool_facts(&mut extensions, &method, prepared);
        }
        let body_bytes = body.as_ref().cloned().unwrap_or_else(Bytes::new);
        let parsed = envelope;
        if let Some(denied) = self.post_identity_limit(ctx, &extensions).await? {
            return Ok(FilterAction::Reject(denied.json_rpc(&parsed.id_value())));
        }
        Self::store_identity(ctx, identity);

        let id = parsed.id_string();
        let content = build_content_for_method(&method, &entity_name, &id, &parsed);
        extensions.mcp = mcp_entity_extension(entity_type, &entity_name);
        // JSON-RPC defines neither a parent message nor a trusted source.
        if parsed.has_message_id() {
            extensions.provenance = Some(Arc::new(ProvenanceExtension {
                message_id: Some(id),
                ..Default::default()
            }));
        }

        // Dispatch the CMF hook. The route annotation (installed by
        // the APL visitor at config-load time) drives policy
        // evaluation; if no APL route matches, the hook is a no-op.
        //
        // Awaited on the worker runtime on purpose. The engine runs every
        // handler in a task it spawns onto the current runtime, so the
        // evaluation lands on the workers however it is invoked; a
        // blocking-pool hop would only park a pool thread on the join handle
        // and, under load, queue requests behind the pool's thread cap.
        let payload = MessagePayload {
            message: Message::with_content(Role::User, content),
        };
        let mut cmf_result = self.invoke::<CmfHook>(ctx, hook_name, payload, extensions).await?;

        if !cmf_result.continue_processing {
            let request_id = parsed.id_value();
            tracing::debug!(
                target: "policy.filter",
                hook = %hook_name,
                entity = %entity_name,
                "CMF deny",
            );
            return Ok(FilterAction::Reject(json_rpc_error_rejection(
                cmf_result.violation.as_ref(),
                &request_id,
            )));
        }

        // Allow path. If APL `delegate(...)` steps minted any outbound
        // tokens, the delegators wrote them into
        // `modified_extensions.raw_credentials.delegated_tokens`.
        // Attach each one to the upstream request as the configured
        // header.
        let attached = match attach_delegated_tokens(ctx, cmf_result.modified_extensions.as_ref()) {
            Ok(attached) => attached,
            Err(rejection) => return Ok(FilterAction::Reject(rejection)),
        };
        if attached > 0 {
            tracing::debug!(
                target: "policy.filter",
                count = attached,
                "attached delegated tokens to upstream request",
            );
        }
        // Apply assertions after delegation so strip rules govern delegated headers.
        let (set, removed) = apply_request_assertions(
            ctx,
            cmf_result.modified_extensions.as_ref(),
            &self.request_assertions,
            self.binding(&cmf_result),
        );
        if set > 0 || removed > 0 {
            tracing::debug!(
                target: "policy.filter",
                set, removed,
                "applied request assertions to upstream request",
            );
        }

        // If body_access is ReadWrite AND APL mutated the payload
        // (a `redact()` / `assign()` step fired), re-serialize the
        // mutated `MessagePayload` back into the JSON-RPC body so the
        // upstream service receives the rewritten args.
        if matches!(self.cfg.body_access, BodyAccessMode::ReadWrite)
            && cmf_result.payload_modified
            && let Some(mp) = cmf_result.modified_payload.as_ref()
            && let Some(updated) = mp.as_any().downcast_ref::<MessagePayload>()
        {
            // The rewrite mutates the DOM this phase already parsed;
            // handing it over avoids a second O(body) parse.
            if let Some(new_bytes) = reserialize_json_rpc_body(parsed.into_value(), &method, &updated.message) {
                // Praxis recomputes upstream `Content-Length` from the
                // rewritten body via `mutated_request_body_len` →
                // `apply_mutated_content_length`, so we ship the bytes
                // as-is (no pad). Padding here would corrupt byte-exact
                // bodies that the upstream verifies via signature /
                // hash, and the response-path pad-on-shrink (where
                // `Content-Length` IS frozen) is unaffected.
                tracing::debug!(
                    target: "policy.filter",
                    method = %method,
                    new_len = new_bytes.len(),
                    original_len = body_bytes.len(),
                    "rewriting upstream body from mutated MessagePayload",
                );
                *body = Some(new_bytes);
            }
        }

        tracing::trace!(
            target: "policy.filter",
            hook = %hook_name,
            entity = %entity_name,
            "CMF allow",
        );
        Self::hold_plan(ctx, &mut cmf_result);
        if self.mode == PolicyMode::Authorize {
            Self::complete_mcp_tool_authorization(ctx);
        }
        Self::mark_admission_complete(ctx);
        Ok(FilterAction::BodyDone)
    }

    async fn on_response(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        if ctx.response_header.is_none() {
            return Ok(FilterAction::Continue);
        }
        let event_stream = match self.admit_response_head(ctx) {
            Ok(event_stream) => event_stream,
            Err(rejection) => return Ok(FilterAction::Reject(rejection)),
        };
        self.arm_llm_output_report(ctx, event_stream);
        // The model ran whatever happens to the response, so a replaced or
        // failed response still reports before it is returned.
        let hook = self.dispatch_http_response_hook(ctx).await;
        if !matches!(hook, Ok(None)) {
            self.report_llm_output_at_head(ctx).await;
        }
        if let Some(action) = hook? {
            return Ok(action);
        }
        if !event_stream && let Some(rejection) = self.record_final_inference_response(ctx, false) {
            self.report_llm_output_at_head(ctx).await;
            return Ok(FilterAction::Reject(rejection));
        }
        Self::snapshot_response_context(ctx);
        if InferenceResponseHead::ends_at_headers(ctx) {
            self.report_llm_output(ctx, None).await;
            if self.entity_routes && self.llm_post {
                return Box::pin(self.dispatch_llm_response_context(ctx)).await;
            }
        }
        Ok(FilterAction::Continue)
    }

    #[expect(
        clippy::too_many_lines,
        clippy::large_stack_frames,
        reason = "linear response-phase flow (rebuild identity, dispatch, deny/rewrite); splitting obscures it, \
                  and it awaits several large dispatch futures"
    )]
    async fn on_response_body(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
    ) -> Result<FilterAction, FilterError> {
        // The final header phase rejected streams that require a complete response.
        // Release admitted SSE chunks while keeping the clean-EOF metadata callback.
        if !end_of_stream
            && matches!(self.cfg.body_access, BodyAccessMode::ReadWrite)
            && self.inference_response_is_streamed(ctx)
        {
            return Ok(FilterAction::Release);
        }
        if !end_of_stream {
            return Ok(FilterAction::Continue);
        }
        // Before any response policy, so a deny there cannot lose the report.
        let parsed = self.report_llm_output_at_end_of_stream(ctx, body.as_ref()).await;
        // Response-phase entity work only applies to entity-aware policies;
        // a pure L7 (or identity-only) policy has no per-entity post hook.
        if !self.entity_routes {
            return Ok(FilterAction::Continue);
        }
        if self.llm_post
            && ctx.extensions.get::<PolicyResponseContext>().is_some()
            && (matches!(self.cfg.body_access, BodyAccessMode::ReadOnly) || self.inference_response_is_streamed(ctx))
        {
            return Box::pin(self.dispatch_llm_response_context(ctx)).await;
        }
        // Response hooks require the buffering enabled by `read_write`.
        if !matches!(self.cfg.body_access, BodyAccessMode::ReadWrite) {
            return Ok(FilterAction::Continue);
        }

        if self.llm_post && state(ctx).is_some_and(|state| state.inference_model.is_some()) {
            return Box::pin(self.dispatch_llm_response(ctx, body, parsed)).await;
        }

        // The protocol classifier filter stashes method/name during the request
        // phase and praxis preserves `filter_metadata` across phases,
        // so we can route the post-phase hook without re-parsing the
        // body.
        let Some(method) = ctx.filter_metadata.get("mcp.method").map(str::to_owned) else {
            return Ok(FilterAction::Continue);
        };
        let Some((entity_type, hook_name)) = entity_for_protocol_method_post(&method) else {
            return Ok(FilterAction::Continue);
        };
        let Some(entity_name) = ctx.filter_metadata.get("mcp.name").map(str::to_owned) else {
            return Ok(FilterAction::Continue);
        };

        let body_bytes = body.as_ref().cloned().unwrap_or_else(Bytes::new);
        // Parse once for this phase; the id string, the deny-path id
        // echoes, and the typed content all read the same DOM.
        let parsed = if self.inspects_mcp_response(&method) && !body_bytes.is_empty() {
            ParsedEnvelope::try_parse(&body_bytes)
                .map_err(|_error| -> FilterError { "policy: malformed JSON-RPC response cannot be inspected".into() })?
        } else {
            ParsedEnvelope::parse(&body_bytes)
        };
        let id_str = parsed.id_string();

        // Rebuild `Extensions` from the identity resolved in the request
        // phase (stashed in `ctx.extensions`), rather than re-running the
        // identity hook here. This is a pure, synchronous field-mapping —
        // no token re-validation — so a token that expired between the
        // request and this (already-served) response can't produce a
        // false deny on a request that was authorized.
        let Some(identity) = Self::admitted_identity(ctx) else {
            // Fail closed: a response we can no longer attribute to a
            // request-phase identity must be denied rather than passed
            // through, which would skip configured response-side
            // redaction and leak the upstream payload. We can't change
            // the already-sent status/headers, but we can replace the
            // body with a deny envelope fitted to the committed length.
            tracing::error!(
                target: "policy.filter",
                method = %method,
                entity = %entity_name,
                "no request-phase identity stashed; failing closed \
                 (replacing response body with deny envelope)",
            );
            let request_id = parsed.id_value();
            let violation = post_phase_identity_unavailable_violation();
            let envelope = json_rpc_error_envelope_bytes(Some(&violation), &request_id);
            *body = Some(fit_to_original_length(
                envelope,
                body_bytes.len(),
                method.as_str(),
                "post-phase identity failure",
            ));
            return Ok(FilterAction::Continue);
        };
        let view = Self::request_view(ctx, &self.cfg.context_headers, &self.trusted_proxies);
        let extensions = Self::extensions_from_identity(&view, identity, entity_type, &entity_name, &self.cfg);

        let content = build_response_content_for_method(&method, &entity_name, &id_str, &parsed);
        // A valid JSON-RPC error has no result to inspect. Unknown shapes are
        // not equivalent: treating them as errors would skip an active
        // response policy without checking the upstream data, and send it on
        // unchanged. So an uninspectable tool, prompt or resource response
        // fails closed when that entity has a response hook.
        if content.is_empty() {
            if self.inspects_mcp_response(&method) && !body_bytes.is_empty() && !parsed.is_json_rpc_error() {
                let reason = uninspectable_reason(&method, &parsed);
                return Err(format!(
                    "policy: JSON-RPC {entity_type} response has no inspectable result or valid error: {reason}"
                )
                .into());
            }
            // A tool error has nothing for a tool hook to read. Prompt and
            // resource hooks still run, with an empty payload, so their
            // attribute-only rules (identity, subject/meta) apply to errors.
            if method == "tools/call" {
                return Ok(FilterAction::Continue);
            }
        }
        let payload = MessagePayload {
            message: Message::with_content(Role::Assistant, content),
        };
        let cmf_result = Box::pin(self.dispatch_response_cmf(ctx, hook_name, payload, extensions)).await?;
        Self::apply_mcp_response_verdict(&cmf_result, parsed, &method, &entity_name, body);
        Ok(FilterAction::Continue)
    }
}

/// Fit a freshly-built body to the original `Content-Length`, always
/// returning **exactly** `original_len` bytes: pad with trailing ASCII
/// spaces on shrink (JSON parsers ignore them); truncate on grow.
///
/// The downstream response `Content-Length` is committed by the time
/// `on_response_body` runs — praxis has no response-side equivalent of
/// `apply_mutated_content_length` (that path is request-only). Emitting
/// more bytes than `original_len` is therefore an HTTP/1.1 framing
/// desync: the trailing bytes would be parsed as the start of the next
/// response (a response-smuggling primitive). Truncating to
/// `original_len` corrupts the JSON the client parses but cannot smuggle
/// — it is the safe failure mode. Callers that can do better (the
/// response-rewrite path) substitute a length-fitting deny envelope
/// before reaching the grow case, so truncation is a last-resort
/// backstop, not the common path.
///
/// Used only on the response side. The request side is unaffected:
/// praxis repairs request framing via `mutated_request_body_len` →
/// `apply_mutated_content_length` (`stream_buffer.rs` → `with_body.rs`),
/// so padding there would only corrupt byte-exact bodies the upstream
/// might verify via signature / hash.
pub(super) fn fit_to_original_length(new_bytes: Bytes, original_len: usize, method: &str, reason: &str) -> Bytes {
    match new_bytes.len().cmp(&original_len) {
        std::cmp::Ordering::Less => {
            let mut padded = Vec::with_capacity(original_len);
            padded.extend_from_slice(&new_bytes);
            padded.resize(original_len, b' ');
            Bytes::from(padded)
        },
        std::cmp::Ordering::Equal => new_bytes,
        std::cmp::Ordering::Greater => {
            tracing::warn!(
                target: "policy.filter",
                method = %method,
                new_len = new_bytes.len(),
                original_len,
                "{reason}: rewritten body larger than original Content-Length; \
                 truncating to preserve HTTP/1.1 framing (response Content-Length \
                 is already committed and cannot grow)",
            );
            new_bytes.slice(0..original_len)
        },
    }
}

/// Rejection emitted by `mode: authorize` when no compatible `standard`
/// policy instance published a verified identity for this request. Pipeline
/// validation requires one unconditionally reachable predecessor, so reaching
/// this at runtime means it was skipped on this request's actual path: a
/// conditional branch, a `failure_mode: open` predecessor, or a dynamic
/// reload race. HTTP 500 because the misconfiguration (or transient reload)
/// is server-side; fail closed rather than authorize an unauthenticated
/// caller.
fn authorize_mode_missing_identity_rejection() -> Rejection {
    Rejection::status(500)
        .with_header("Content-Type", "text/plain")
        .with_header(VIOLATION_HEADER, "config.authorize_mode_missing_identity")
        .with_body(Bytes::from_static(
            b"policy: mode: authorize requires a verified identity published by a prior \
              `standard` policy instance in this chain, but none ran for this request.",
        ))
}

/// HTTP 500 rejection when deferred identity resolution never completed.
fn undecided_identity_rejection() -> Rejection {
    Rejection::status(500)
        .with_header("Content-Type", "text/plain")
        .with_header(VIOLATION_HEADER, "config.identity_not_judged")
        .with_body(Bytes::from_static(
            b"policy: the route never judged this request's identity because the \
              policy's body hook did not run. A request condition that changes \
              after the body is read, or `failure_mode: open`, skips it.",
        ))
}

/// Rejection emitted when `require_protocol_metadata` is on (default) and
/// no `mcp.method` metadata was set by an upstream filter. HTTP 500
/// because the misconfiguration is server-side, not client-side.
fn missing_protocol_metadata_rejection() -> Rejection {
    Rejection::status(500)
        .with_header("Content-Type", "text/plain")
        .with_header(VIOLATION_HEADER, "config.missing_protocol_metadata")
        .with_body(Bytes::from_static(
            b"policy: no mcp.method in filter metadata. A protocol classifier filter \
              (from the praxis-ai package) must be present in the chain \
              and ordered before `policy`. Set the filter's \
              `require_protocol_metadata: false` to disable this guard \
              for non-classified traffic.",
        ))
}

// -----------------------------------------------------------------------------
// attach_delegated_tokens
// -----------------------------------------------------------------------------

/// Push the minted delegated tokens on the resolved `Extensions` as upstream
/// request headers and strip the inbound credentials they replace. Returns
/// the count attached (0 when no delegation ran). Each token's
/// `outbound_header` decides where it goes; the value is its
/// `outbound_prefix` followed by the token. Delegated headers replace existing
/// values. The request state keeps the credentials, so the response phase can
/// remove their echoes.
///
/// A `delegate` step that minted nothing (denied, failed, or stepped over by
/// `on_error: continue`) leaves the request allowed but undelegated. The
/// inbound credentials are then stripped as on success, so the upstream
/// never receives the caller's credential in the delegated one's place.
///
/// # Errors
///
/// Returns a rejection, attaching nothing, when a token would be forwarded
/// while an inbound credential sits where it cannot be stripped (a query
/// parameter, or a location this build does not know): the upstream would
/// receive the caller's credential beside the delegated one. The same holds
/// for an unmet delegation. Also rejects when delegation ran but no token
/// forms a valid header, so the inbound credential is never forwarded in the
/// delegated one's place.
pub(super) fn attach_delegated_tokens(
    ctx: &mut HttpFilterContext<'_>,
    extensions: Option<&Extensions>,
) -> Result<usize, Rejection> {
    let Some(raw) = extensions.and_then(|ext| ext.raw_credentials.as_ref()) else {
        return Ok(0);
    };
    let outbound = delegated_headers(raw);
    if outbound.is_empty() {
        if raw.delegated_tokens.is_empty() {
            if raw.delegation_unmet {
                strip_undelegated_inbound(ctx, raw)?;
            }
            return Ok(0);
        }
        tracing::warn!(
            target: "policy.filter",
            "refusing to forward the request: no delegated token forms a valid upstream header, \
             so the inbound credential would travel in its place",
        );
        return Err(delegation_failed_rejection());
    }
    refuse_unstrippable_inbound(raw)?;
    state_mut(ctx).delegated = Some(Arc::clone(raw));
    let attached: std::collections::HashSet<http::header::HeaderName> =
        outbound.iter().map(|(name, _)| name.clone()).collect();
    let count = outbound.len();
    for (name, value) in outbound {
        request_headers::set(ctx, name, value);
    }
    for inbound in raw.inbound_tokens.values() {
        strip_inbound_header(ctx, &inbound.source, &attached);
    }
    Ok(count)
}

/// Strip the inbound credentials a `delegate` step meant to replace but
/// minted nothing for: those in `raw` and those the admitted identity
/// recorded, since the engine's extensions may not carry them. Logs the
/// count only.
///
/// # Errors
///
/// Returns [`unstrippable_credential_rejection`] when one cannot be
/// stripped.
///
/// [`unstrippable_credential_rejection`]: unstrippable_credential_rejection
fn strip_undelegated_inbound(
    ctx: &mut HttpFilterContext<'_>,
    raw: &ppe::praxis_policy_core::extensions::raw_credentials::RawCredentialsExtension,
) -> Result<(), Rejection> {
    let sources = undelegated_sources(ctx, raw);
    if let Some(source) = sources.iter().find(|source| inbound_source_header(source).is_none()) {
        tracing::warn!(
            target: "policy.filter",
            source = %source,
            "refusing to forward the request: delegation minted no token and the inbound \
             credential cannot be stripped from the upstream request",
        );
        return Err(unstrippable_credential_rejection());
    }
    let none = std::collections::HashSet::new();
    for source in &sources {
        strip_inbound_header(ctx, source, &none);
    }
    if !sources.is_empty() {
        tracing::debug!(
            target: "policy.filter",
            count = sources.len(),
            "delegation minted no token; stripped the inbound credential it would replace",
        );
    }
    Ok(())
}

/// The distinct locations of the inbound credentials in `raw` and in the
/// admitted identity.
fn undelegated_sources(
    ctx: &HttpFilterContext<'_>,
    raw: &ppe::praxis_policy_core::extensions::raw_credentials::RawCredentialsExtension,
) -> Vec<Credential> {
    let admitted = state(ctx)
        .and_then(|state| state.identity.as_ref())
        .and_then(|identity| identity.raw_credentials.as_ref());
    let mut sources: Vec<Credential> = Vec::new();
    for inbound in raw
        .inbound_tokens
        .values()
        .chain(admitted.into_iter().flat_map(|raw| raw.inbound_tokens.values()))
    {
        if !sources.contains(&inbound.source) {
            sources.push(inbound.source.clone());
        }
    }
    sources
}

/// Refuse delegation while an inbound credential in `raw` sits where it
/// cannot be stripped.
///
/// # Errors
///
/// Returns [`unstrippable_credential_rejection`] for such a credential.
///
/// [`unstrippable_credential_rejection`]: unstrippable_credential_rejection
fn refuse_unstrippable_inbound(
    raw: &ppe::praxis_policy_core::extensions::raw_credentials::RawCredentialsExtension,
) -> Result<(), Rejection> {
    let Some(inbound) = raw
        .inbound_tokens
        .values()
        .find(|inbound| inbound_source_header(&inbound.source).is_none())
    else {
        return Ok(());
    };
    tracing::warn!(
        target: "policy.filter",
        source = %inbound.source,
        "refusing to forward a delegated token: the inbound credential cannot be stripped \
         from the upstream request",
    );
    Err(unstrippable_credential_rejection())
}

/// The `(header, value)` pairs for the delegated tokens in `raw`.
///
/// Returns one token per header, choosing the first valid token by audience
/// in ascending order when delegators target the same header.
fn delegated_headers(
    raw: &ppe::praxis_policy_core::extensions::raw_credentials::RawCredentialsExtension,
) -> Vec<(http::header::HeaderName, http::header::HeaderValue)> {
    let mut sorted: Vec<&_> = raw.delegated_tokens.values().collect();
    sorted.sort_by(|a, b| {
        a.outbound_header
            .to_ascii_lowercase()
            .cmp(&b.outbound_header.to_ascii_lowercase())
            .then_with(|| a.audience.cmp(&b.audience))
    });
    let mut out: Vec<(http::header::HeaderName, http::header::HeaderValue)> = Vec::new();
    for tok in sorted {
        let Some((name, value)) = delegated_header(tok) else {
            continue;
        };
        if out.iter().any(|(attached, _)| *attached == name) {
            tracing::warn!(
                target: "policy.filter",
                outbound_header = %tok.outbound_header,
                audience = %tok.audience,
                "skipping delegated token: another token already targets this outbound header \
                 (first-writer-wins by audience asc); fix overlapping delegators in policy",
            );
            continue;
        }
        out.push((name, value));
    }
    out
}

/// The upstream header for one delegated token, or `None` (logged) when its
/// name or value is not valid HTTP.
fn delegated_header(
    tok: &ppe::praxis_policy_core::extensions::raw_credentials::RawDelegatedToken,
) -> Option<(http::header::HeaderName, http::header::HeaderValue)> {
    let Ok(name) = http::header::HeaderName::try_from(tok.outbound_header.as_str()) else {
        tracing::warn!(
            target: "policy.filter",
            header = %tok.outbound_header,
            "delegated token outbound_header is not a valid HTTP header name; skipping",
        );
        return None;
    };
    // Zeroized so the prefixed plaintext is wiped once the value copies it.
    let credential = zeroize::Zeroizing::new(format!("{}{}", tok.outbound_prefix, tok.token.as_str()));
    let Ok(value) = http::header::HeaderValue::try_from(credential.as_str()) else {
        tracing::warn!(
            target: "policy.filter",
            audience = %tok.audience,
            "minted token bytes are not a valid HTTP header value; skipping",
        );
        return None;
    };
    Some((name, value))
}

/// Remove the header carrying an inbound credential, unless a delegated token
/// overwrites it.
fn strip_inbound_header(
    ctx: &mut HttpFilterContext<'_>,
    source: &Credential,
    attached: &std::collections::HashSet<http::header::HeaderName>,
) {
    let Some(source_header) = inbound_source_header(source) else {
        return;
    };
    match http::header::HeaderName::try_from(source_header) {
        Ok(name) if attached.contains(&name) => {},
        Ok(name) => request_headers::remove(ctx, name),
        Err(_) => tracing::warn!(
            target: "policy.filter",
            header = source_header,
            "inbound credential source is not a valid HTTP header name; cannot strip",
        ),
    }
}

/// Rejection for a delegated token that would travel beside an inbound
/// credential the filter cannot strip. HTTP 500: the policy is
/// misconfigured, and the body names no credential.
fn unstrippable_credential_rejection() -> Rejection {
    Rejection::status(500)
        .with_header("Content-Type", "text/plain")
        .with_header(VIOLATION_HEADER, "policy.unstrippable_credential")
        .with_body(Bytes::from_static(
            b"policy: a delegated token cannot be forwarded while the inbound credential \
              sits in a location the filter cannot strip from the upstream request",
        ))
}

/// Rejection for a delegation whose every token failed to form an upstream
/// header. HTTP 500: the body names no credential.
fn delegation_failed_rejection() -> Rejection {
    Rejection::status(500)
        .with_header("Content-Type", "text/plain")
        .with_header(VIOLATION_HEADER, "policy.delegation_failed")
        .with_body(Bytes::from_static(
            b"policy: no delegated token could be attached to the upstream request",
        ))
}

/// Startup warnings for fallbacks that admit on identity alone, skipping the
/// policy's HTTP rules and rendering no request assertion.
pub(super) fn identity_only_fallback_warnings(
    cfg: &PolicyFilterConfig,
    mcp_routes: bool,
    llm_routes: bool,
) -> Vec<&'static str> {
    let unclassified = (mcp_routes && !llm_routes && !cfg.require_protocol_metadata).then_some(
        "policy declares HTTP rules or request assertions alongside `require_protocol_metadata: \
         false`: an unclassified request is admitted on identity alone, without HTTP \
         authorization or delegation; asserted and stripped request headers are removed, \
         not set",
    );
    unclassified.into_iter().collect()
}

/// Warn when the loaded policy declares `rate_limits:`, which runs the
/// request limiter. Runs on every construction, so on every reload too.
fn warn_on_rate_limits(policy_config: &PolicyConfig, config_path: &str) {
    if declares_rate_limits(policy_config) {
        tracing::warn!(
            target: "policy.filter",
            config_path,
            "policy declares `rate_limits:`; Policy rate limiting is experimental and outside its \
             semver guarantees, and should not be relied on in production",
        );
    }
}

/// Whether any layer of `policy_config` declares a `rate_limits:` block.
pub(super) fn declares_rate_limits(policy_config: &PolicyConfig) -> bool {
    let global = &policy_config.global;
    // Parsing moves top-level `groups:` into `global.bundles`; read both.
    global.rate_limits.is_some()
        || global.bundles.values().any(|group| group.rate_limits.is_some())
        || global.defaults.values().any(|group| group.rate_limits.is_some())
        || policy_config.groups.values().any(|group| group.rate_limits.is_some())
        || policy_config.routes.iter().any(|route| route.rate_limits.is_some())
}

/// Map a Policy credential location to the HTTP header that can be stripped.
fn inbound_source_header(source: &Credential) -> Option<&str> {
    match source {
        Credential::Header { name } => Some(name),
        Credential::Cookie { .. } => Some(http::header::COOKIE.as_str()),
        Credential::QueryParam { .. } => None,
        other => {
            tracing::warn!(
                target: "policy.filter",
                source = %other,
                "unsupported inbound credential location; cannot strip",
            );
            None
        },
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::unwrap_used, reason = "tests")]
mod tests {
    use std::sync::Mutex;

    use super::{InitCounts, InitTicket, PolicyFilter, await_init, init_key, response_dispatch_timeout};

    #[test]
    fn the_bound_covers_two_handler_budgets() {
        assert_eq!(
            response_dispatch_timeout(30),
            std::time::Duration::from_secs(60),
            "a dispatch must outlast two engine handler budgets"
        );
        assert_eq!(
            response_dispatch_timeout(0),
            std::time::Duration::from_secs(1),
            "a zero plugin timeout must still leave the engine time to answer"
        );
        assert_eq!(
            response_dispatch_timeout(u64::MAX),
            std::time::Duration::MAX,
            "an extreme plugin timeout must saturate, not overflow"
        );
    }

    #[test]
    fn each_engine_is_keyed_on_the_policy_as_written() {
        let (path, before) = ("/etc/praxis/policy.yaml", "# a\npolicy: {}\n");
        let edited = "# b\npolicy: {}\n";
        assert_ne!(
            init_key(path, before, "response"),
            init_key(path, edited, "response"),
            "a comment-only edit gives the derived engine a fresh count too"
        );
        assert_ne!(
            init_key(path, before, "main"),
            init_key(path, before, "response"),
            "each engine of one policy keeps its own count"
        );
    }

    #[test]
    fn only_detached_initializations_count_against_the_cap() {
        static DETACHED: Mutex<InitCounts> = Mutex::new(InitCounts::new());
        let healthy: Vec<_> = std::iter::repeat_with(|| InitTicket::admit(&DETACHED, 0, 1, usize::MAX).unwrap())
            .take(4)
            .collect();
        assert!(
            InitTicket::admit(&DETACHED, 0, 1, usize::MAX).is_some(),
            "threads still within their deadline do not hold the cap"
        );

        let stuck = InitTicket::admit(&DETACHED, 0, 1, usize::MAX).unwrap();
        let stuck_exit = stuck.exit_guard();
        stuck.detach();
        assert!(
            InitTicket::admit(&DETACHED, 0, 1, usize::MAX).is_none(),
            "a detached thread that has not exited holds the cap"
        );

        let finished = healthy.first().unwrap();
        drop(finished.exit_guard());
        finished.detach();
        assert!(
            InitTicket::admit(&DETACHED, 0, 1, usize::MAX).is_none(),
            "detaching a thread that already exited does not count twice or free the cap"
        );

        drop(stuck_exit);
        assert!(
            InitTicket::admit(&DETACHED, 0, 1, usize::MAX).is_some(),
            "the detached thread exiting frees the cap"
        );
    }

    #[test]
    fn a_changed_policy_loads_while_another_one_is_stuck() {
        static DETACHED: Mutex<InitCounts> = Mutex::new(InitCounts::new());
        let (stalled, corrected) = (1, 2);
        let stuck = InitTicket::admit(&DETACHED, stalled, 1, 2).unwrap();
        let stuck_exit = stuck.exit_guard();
        stuck.detach();
        assert!(
            InitTicket::admit(&DETACHED, stalled, 1, 2).is_none(),
            "the same policy stops spawning threads while its cap is held"
        );
        assert!(
            InitTicket::admit(&DETACHED, corrected, 1, 2).is_some(),
            "a changed policy counts separately and can load"
        );

        let other = InitTicket::admit(&DETACHED, corrected, 1, 2).unwrap();
        let other_exit = other.exit_guard();
        other.detach();
        assert!(
            InitTicket::admit(&DETACHED, 3, 1, 2).is_none(),
            "the total ceiling bounds threads across policies"
        );

        drop(stuck_exit);
        drop(other_exit);
        assert!(
            InitTicket::admit(&DETACHED, stalled, 1, 2).is_some(),
            "exited threads free both counts"
        );
    }

    #[test]
    fn a_thread_exiting_as_its_caller_detaches_is_counted_once_at_most() {
        static DETACHED: Mutex<InitCounts> = Mutex::new(InitCounts::new());
        for _ in 0..200 {
            let ticket = InitTicket::admit(&DETACHED, 0, 1, usize::MAX).unwrap();
            let exit = ticket.exit_guard();
            let thread = std::thread::spawn(move || drop(exit));
            ticket.detach();
            thread.join().unwrap();
            assert_eq!(
                DETACHED.lock().unwrap().total,
                0,
                "an exited thread leaves no detached count behind"
            );
        }
    }

    #[test]
    fn a_successful_handoff_is_not_counted_while_the_thread_exits() -> Result<(), crate::FilterError> {
        static DETACHED: Mutex<InitCounts> = Mutex::new(InitCounts::new());
        let ticket = InitTicket::admit(&DETACHED, 0, 1, usize::MAX).unwrap();
        // Held here, as a worker that sent its result but has not exited.
        let exit = ticket.exit_guard();
        let (done, outcome) = std::sync::mpsc::sync_channel(1);
        done.send(Ok(())).unwrap();

        await_init(&outcome, &ticket, std::time::Duration::from_secs(10))?;

        assert_eq!(
            DETACHED.lock().unwrap().total,
            0,
            "an accepted handoff is not counted against the cap"
        );
        drop(exit);
        Ok(())
    }

    #[test]
    fn a_failed_initialization_is_counted_until_the_thread_exits() {
        static DETACHED: Mutex<InitCounts> = Mutex::new(InitCounts::new());
        let ticket = InitTicket::admit(&DETACHED, 0, 1, usize::MAX).unwrap();
        // Held here, as a worker that reported an error but has not exited.
        let exit = ticket.exit_guard();
        let (done, outcome) = std::sync::mpsc::sync_channel(1);
        done.send(Err("init failed".into())).unwrap();

        let error = await_init(&outcome, &ticket, std::time::Duration::from_secs(10))
            .err()
            .map(|error| error.to_string());
        assert_eq!(
            error.as_deref(),
            Some("init failed"),
            "the caller gets the worker's own error"
        );
        assert!(
            InitTicket::admit(&DETACHED, 0, 1, usize::MAX).is_none(),
            "a failed thread that has not exited holds the cap"
        );
        drop(exit);
        assert!(
            InitTicket::admit(&DETACHED, 0, 1, usize::MAX).is_some(),
            "the thread exiting frees the cap"
        );
    }

    #[test]
    fn snapshot_headers_comma_joins_duplicate_field_lines() {
        let mut req = crate::test_utils::make_request(http::Method::GET, "/");
        req.headers
            .append(http::header::HeaderName::from_static("x-role"), "user".parse().unwrap());
        req.headers.append(
            http::header::HeaderName::from_static("x-role"),
            "admin".parse().unwrap(),
        );
        let ctx = crate::test_utils::make_filter_context(&req);

        let snapshot = PolicyFilter::snapshot_headers(&ctx);
        assert_eq!(
            snapshot.get("x-role").map(String::as_str),
            Some("user, admin"),
            "duplicate header field-lines must be comma-joined, not collapsed to the last value"
        );
    }
}
