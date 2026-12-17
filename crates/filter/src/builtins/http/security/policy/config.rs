// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Deserialized YAML configuration for the policy security filter.

use std::collections::HashMap;

use serde::Deserialize;

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Shortest secret refresh period, and shortest gap between refreshes from any
/// trigger, so a refresh cannot hammer a backend.
pub(super) const MIN_REFRESH_SECS: u64 = 5; // 5 s

/// Longest secret refresh period, in seconds.
const MAX_REFRESH_SECS: u64 = 86_400; // 1 day

// -----------------------------------------------------------------------------
// PolicyFilterConfig
// -----------------------------------------------------------------------------

/// Configuration block for the `policy` filter, which embeds the Praxis
/// Policy Engine in-process (gated behind the `policy-engine` feature;
/// the default feature set also includes all supported builtins).
///
/// Praxis filter configs are flat: the filter's typed fields sit
/// directly under the `- filter:` entry alongside the structural keys
/// (`name`, `conditions`), not nested under a `config:` wrapper. See
/// `examples/configs/security/policy.yaml` for a runnable example.
///
/// ```yaml
/// filters:
///   - filter: policy
///     config_path: /etc/praxis/policy.yaml
///     body_access: read_write   # optional; default read_only
///     require_protocol_metadata: true
/// ```
///
/// The referenced YAML is the policy document — plugins, routes,
/// and identity-source declarations. The filter loads it once at
/// construction and rejects misconfigured policy at server startup
/// (fail-fast rather than at first request).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PolicyFilterConfig {
    /// Body-access tier. `ReadOnly` (default) lets policy inspect request
    /// bodies for routing and policy decisions but discards mutations.
    /// Ordinary response-content hooks require `ReadWrite`; a trusted host
    /// may still supply metadata-only inference response context.
    /// `ReadWrite` enables the CMF → JSON-RPC re-serialization round-trip
    /// so policy field mutators
    /// (e.g. `args.ssn: redact(!perm.view_ssn)`) rewrite the upstream
    /// body and response. Pay the round-trip cost only when needed.
    #[serde(default)]
    pub body_access: BodyAccessMode,

    /// Filesystem path to the policy document.
    pub config_path: String,

    /// Operator-supplied deployment label exposed as `request.environment`.
    /// Available even when no `trace_context` filter matches the request.
    #[serde(default)]
    pub environment: Option<String>,

    /// Maximum time, in seconds, to wait for `PolicyEngine::initialize`
    /// at filter construction. Identity plugins fetch JWKS over HTTPS
    /// during init; a reachable-but-unresponsive identity provider
    /// would otherwise hang startup or hot-reload indefinitely. On
    /// expiry, filter construction returns an error and the server
    /// fails fast. Declared `secrets:` are read during init too, so an
    /// unreachable Vault also fails construction.
    ///
    /// 30s is generous for legitimate cold-cache JWKS fetches over the
    /// public internet, while short enough that misbehavior is noticed
    /// during the deploy.
    #[serde(default = "default_init_timeout_secs")]
    pub init_timeout_secs: u64,

    /// Maximum request or response body size in `ReadWrite` mode.
    /// Also used as the default inference request limit.
    ///
    /// Also sets the request buffer limit for a `ReadOnly` policy with
    /// `tool:`, `prompt:` or `resource:` routes, which holds the request body
    /// until admission; inference policies use `llm.max_request_bytes`.
    /// Other filters can raise the limit within `body_limits.max_buffer_bytes`
    /// and `body_limits.max_request_bytes`. Larger bodies receive HTTP 413.
    #[serde(default = "default_max_buffer_bytes")]
    pub max_buffer_bytes: usize,

    /// Permit every policy endpoint a private or loopback address.
    ///
    /// By default, private DNS answers are skipped and calls with no public
    /// answer are rejected, so a private destination needs one of two opt-ins:
    /// `trusted_private_endpoints` to relax a specific host to the RFC 1918 and
    /// unique-local ranges, or this flag to relax every callout globally. Proxy
    /// upstreams use cluster `trusted_private_endpoints` or `allow_private_upstreams`.
    #[serde(default)]
    pub allow_private_idp: bool,

    /// Hosts the policy engine may reach at a private address.
    ///
    /// Narrower than `allow_private_idp`. Only a callout whose host matches an
    /// entry reaches a non-public address, and only the RFC 1918 and
    /// unique-local (`fc00::/7`) ranges an in-cluster endpoint resolves to. A
    /// listed host still cannot reach loopback, link-local (including cloud
    /// metadata), the unspecified address, or any other reserved range. Every
    /// unlisted callout stays public-only. Matched on the URL host,
    /// case-insensitive, port excluded. An IPv6 address is a bracketed literal
    /// such as `[fc00::1]`.
    ///
    /// Shared address space (`100.64.0.0/10`) is deliberately not relaxable, so
    /// a pinned endpoint on a cluster that assigns pod addresses there, such as
    /// EKS with the VPC CNI secondary-CIDR pattern, is not reachable by a pin.
    /// Relaxing that range would need a separate per-host opt-in, off by
    /// default.
    #[serde(default)]
    pub trusted_private_endpoints: Vec<String>,

    /// CIDR ranges of proxies trusted to report the client in
    /// `X-Forwarded-For`.
    ///
    /// Empty by default, so `http.client_address` is the TCP peer. When the
    /// peer is in a listed range, the field lines are joined and walked right
    /// to left, and the first hop outside every range is the client; when
    /// every hop is trusted, the leftmost is. Hops left of the client are
    /// ignored; a malformed hop reached before it leaves the request with no
    /// client address. Ports are dropped. RFC 7239 `Forwarded` is not read. This
    /// changes only what the policy engine sees; IP ACLs and upstream
    /// headers still use the TCP peer.
    ///
    /// ```yaml
    /// trusted_proxies: ["10.0.0.0/8", "fd00::/8"]
    /// ```
    #[serde(default)]
    pub trusted_proxies: Vec<String>,

    /// Fail-closed policy gate for misconfigured chains. When `true`
    /// (default), `on_request_body` rejects any request with a body
    /// that reaches it without `mcp.method` filter-metadata. The metadata is set
    /// by the protocol classifier filter (available in the `praxis-ai` package), so
    /// its absence means either (a) the protocol classifier filter is missing from
    /// the chain, or (b) it is ordered AFTER `policy` instead of
    /// before. Either is a misconfiguration that would silently
    /// bypass CMF policy. The classifier must publish the metadata in its body
    /// hook, before policy evaluates the body.
    ///
    /// Set to `false` only when intentionally fronting non-classified
    /// traffic through the `policy` filter for identity-only
    /// enforcement (legacy behavior).
    ///
    /// Only applies to policies with MCP entity routes. Inference routes
    /// use their own gates instead.
    ///
    /// JSON-RPC methods that legitimately carry no entity (e.g.
    /// `tools/list`, `initialize`, `prompts/list`) still pass;
    /// `require_protocol_metadata` only rejects when the metadata is
    /// missing entirely.
    ///
    /// A request whose body is zero bytes, whatever its method (such as
    /// a `GET` or `DELETE` to the same endpoint), carries nothing to
    /// classify, so the gate does not apply to it. On a policy without
    /// inference routes it skips entity routing and runs HTTP admission:
    /// identity, then the `global` HTTP rules, delegation and request
    /// assertions when the policy declares any. Inference routes keep their
    /// own model requirement (`llm.require_model`).
    /// A body of any length, even `{}`, still needs the metadata, except one
    /// JSON-RPC response that a client posts back: it names no method, so it
    /// cannot call a tool.
    #[serde(default = "default_true")]
    pub require_protocol_metadata: bool,

    /// Inference authorization options.
    #[serde(default)]
    pub llm: LlmOptions,

    /// How often values the policy document declares under `secrets:` are
    /// re-read. Ignored when the document declares no secret values.
    #[serde(default)]
    pub secrets: SecretRefreshConfig,

    /// Maps extension field names to HTTP header names for populating
    /// host-supplied `agent.*` and `framework.*` context slots. The accepted
    /// keys are `agent.conversation_id`, `agent.turn`, `agent.agent_id`,
    /// `agent.parent_agent_id`, `agent.input`, `framework.framework`,
    /// `framework.framework_version`, `framework.node_id`, and `framework.graph_id`.
    ///
    /// Header names must use a reserved prefix (`x-praxis-*`, `x-ext-agent-*`,
    /// or `x-ext-protocol-*`), or the filter fails to load. Set them in a
    /// trusted gateway filter. Praxis rejects incoming client requests
    /// carrying these reserved headers with HTTP 400.
    ///
    /// An absent or empty header leaves the extension field unset.
    /// A slot with no populated fields is left `None` on `Extensions`.
    ///
    /// ```yaml
    /// context_headers:
    ///   agent.conversation_id: x-ext-agent-conversation-id
    ///   agent.turn: x-ext-agent-turn
    ///   agent.agent_id: x-ext-agent-id
    ///   agent.parent_agent_id: x-ext-agent-parent-id
    ///   framework.framework: x-ext-agent-framework
    ///   framework.framework_version: x-ext-agent-framework-version
    ///   framework.node_id: x-ext-agent-framework-node
    ///   framework.graph_id: x-ext-agent-framework-graph
    /// ```
    #[serde(default)]
    pub context_headers: HashMap<ContextField, String>,

    /// Where JWT identity plugins record accepted `DPoP` proofs, so a replayed
    /// proof is refused. `memory` (default) keeps one store per issuer in this
    /// process, so each Praxis replica accepts a proof once: behind a load
    /// balancer, a captured proof can be replayed once per replica while it is
    /// fresh. `valkey` records proofs in the Valkey server of the policy
    /// document's `global.session_store` (`kind: valkey`), under the
    /// `praxis:dpop-replay:v1` key prefix, so replicas sharing that server
    /// accept a proof once between them. Set it when several replicas serve
    /// `DPoP` traffic.
    ///
    /// With `valkey`, the filter fails to load if the build lacks the
    /// `policy-valkey` feature or JWT support, the document declares no Valkey
    /// session store, or a host registration replaces the `identity/jwt`
    /// plugin. The connection opens on first use, and a proof Valkey cannot
    /// record is denied with `auth.dpop_replay_unavailable`.
    ///
    /// ```yaml
    /// dpop_replay_store: valkey
    /// ```
    #[serde(default)]
    pub dpop_replay_store: DpopReplayStore,
    /// Request header whose value becomes `agent.asserted_session_id`, a session id
    /// the request names and nothing verifies. Unset by default, so no header selects
    /// the session and the engine scopes taint to the verified `session_id` token
    /// claim, else to the caller's identity.
    ///
    /// PPE uses the header's session only when neither a host session nor a verified
    /// `session_id` claim is present, so it can split an identity-derived session but
    /// never a verified login. The session is keyed by the resolved subject, the
    /// calling workload and this gateway, as the identity session is, so the same
    /// value under another subject or agent is a different session, and audit records
    /// its source as `asserted`. A policy can refuse such sessions on the routes
    /// where taint matters with `require(session.source != "asserted")`. Asserted
    /// sessions fill a per-subject budget of their own, so set
    /// `global.session_store.ttl_seconds` in the policy; the filter warns at load
    /// when it is missing. The header still reaches the upstream unchanged.
    ///
    /// A caller that can set the header picks its own session and can shed taint by
    /// sending a fresh value, or by leaving it out, since falling back to the
    /// identity session is also a session switch. Use it only when a gateway in front
    /// of Praxis always sets the header or strips the client's copy; Praxis uses the
    /// value as it arrives, and the filter warns at load. Filters inside Praxis
    /// cannot reliably control it: a policy with entity or LLM routes or
    /// `body_access: read_write` reads it before any filter's `on_request` runs, so a
    /// `headers` filter's writes and removals do not count. A reserved name such as
    /// `x-praxis-session-id` keeps client copies out, but only a write made before
    /// that point counts, such as a `json_body_field` promotion, whose value comes
    /// from the client.
    ///
    /// The value is read once, where this filter decides: at admission, or for entity
    /// routes at the end of the request body. Conflicting values, or a client header
    /// that arrived on several lines or as non-text bytes and that no filter rewrote,
    /// leave no asserted session. Setting this turns head admission off, as
    /// `context_headers` does. A credential header (`authorization`,
    /// `proxy-authorization`, `cookie`, `set-cookie`, or one an identity resolver
    /// reads) fails the load.
    ///
    /// It suits deployments that scoped sessions by `X-Session-Id`, and callers whose
    /// credentials cannot carry a `session_id` claim, such as one workload identity
    /// serving many conversations behind a trusted orchestrator, or API key and
    /// service account callers. A value that is not a valid header name fails
    /// the load.
    ///
    /// ```yaml
    /// session_id_header: x-session-id
    /// ```
    #[serde(default)]
    pub session_id_header: Option<String>,

    /// Static operator-supplied metadata for the `meta` extension slot.
    ///
    /// These values are per-deployment (not per-request) and populate
    /// `meta.tags`, `meta.scope`, and `meta.properties` on every
    /// request processed by this filter instance.
    ///
    /// **Important:** [PPE](https://github.com/praxis-proxy/policy) uses
    /// `meta.scope` for route resolution.
    /// Setting it here can change which policy route a request
    /// resolves to, not just what the audit record says.
    ///
    /// ```yaml
    /// context_meta:
    ///   scope: production
    ///   tags:
    ///     - regulated
    ///     - tier-1
    ///   properties:
    ///     team: compliance
    ///     region: eu-west-1
    /// ```
    #[serde(default)]
    pub context_meta: ContextMetaConfig,

    /// Require this instance to authenticate at the request head, ahead of
    /// an earlier chain filter (such as an MCP broker) that resolves a
    /// body-dependent target and could otherwise end the request first.
    ///
    /// Off (default) is today's behavior unchanged: identity resolution runs
    /// wherever this instance's own shape places it (request head when the
    /// policy can gate identity without the body, the body phase otherwise),
    /// in chain order relative to other filters.
    ///
    /// `required` opts this instance into Core's existing request-head phase
    /// (`HttpFilter::on_request_head`), which runs every participating
    /// filter's head hook, in pipeline order among participants only,
    /// before the main request phase — so this instance's identity gate runs
    /// before an earlier filter's `on_request` or `on_request_body` can end
    /// the request for its own reasons, including before that filter makes
    /// any body-dependent callout (e.g. MCP tool discovery). Construction
    /// rejects `required` when this instance cannot resolve identity purely
    /// from request headers (a `context_headers` policy, or one whose
    /// `authentication:` sits on a route, group, or default that is not
    /// reachable before the body): a policy that cannot establish identity
    /// without the body must not claim this guarantee.
    ///
    /// `required` also changes which rejection wins when both this instance
    /// and an earlier filter would otherwise reject a request: identity
    /// failures surface first, before the earlier filter's own checks run.
    ///
    /// When the referenced policy declares `global.authorization.pre_invocation`
    /// but no `tool:`/`prompt:`/`resource:` route, `required` also adds an
    /// internal `tool: "*"` route (skipped when the document already
    /// matches every tool name itself) so that global rule evaluates with
    /// real CMF arguments and the trusted facts a resolver stage published
    /// (`mcp.tool.name`, `mcp.tool.server_id`, `custom.mcp.method`) for a
    /// `tools/call`, instead of only the entity-less `http.request` hook
    /// Policy's `global:` block installs on its own. An explicit `tool:`
    /// route (including the operator's own wildcard) always keeps its
    /// standard precedence over the internal one.
    ///
    /// ```yaml
    /// filters:
    ///   - filter: mcp
    ///   - filter: policy
    ///     authenticate_at_head: required
    ///     config_path: /etc/praxis/mcp_authz.yaml
    ///   - filter: load_balancer
    /// ```
    #[serde(default)]
    pub authenticate_at_head: AuthenticateAtHead,
}

/// [`PolicyFilterConfig::authenticate_at_head`] discriminant.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AuthenticateAtHead {
    /// Identity resolution runs wherever this instance's own shape places it
    /// in the request lifecycle, as today.
    #[default]
    Off,
    /// Authenticate at the request head, ahead of an earlier filter that
    /// could otherwise end the request first. See the field doc for the
    /// construction-time requirements and the synthesized `tool: "*"` route.
    Required,
}

// -----------------------------------------------------------------------------
// ContextMetaConfig
// -----------------------------------------------------------------------------

/// Static operator-supplied metadata merged into `MetaExtension`.
///
/// Deserialized from the `context_meta:` block in the policy filter
/// YAML. All fields are optional — an absent block means no static
/// metadata.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ContextMetaConfig {
    /// Operational tags; the only source of `meta.tags` in rules. A route's own
    /// `meta.tags` are not merged in, and these do not join `groups:` bundles.
    #[serde(default)]
    pub tags: Vec<String>,

    /// Host-defined grouping (virtual server ID, namespace, etc.).
    ///
    /// **Caution:** [PPE](https://github.com/praxis-proxy/policy) scores route
    /// resolution on `meta.scope`, so
    /// setting it here changes which policy route a request resolves
    /// to, not just what the audit record says.
    #[serde(default)]
    pub scope: Option<String>,

    /// Arbitrary key-value metadata, available as
    /// `meta.properties.<key>` in policy predicates.
    #[serde(default)]
    pub properties: HashMap<String, String>,
}

// -----------------------------------------------------------------------------
// ContextField — typed key for context_headers
// -----------------------------------------------------------------------------

/// Extension field that a `context_headers` entry can target.
///
/// The enum enforces the supported target set during deserialization.
/// That set excludes `agent.session_id`, which PPE reserves for a
/// pre-resolved session.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq)]
pub(crate) enum ContextField {
    // -- agent.* --------------------------------------------------------
    /// Maps to `AgentExtension::conversation_id`.
    #[serde(rename = "agent.conversation_id")]
    AgentConversationId,
    /// Maps to `AgentExtension::turn` (parsed as `u32`).
    #[serde(rename = "agent.turn")]
    AgentTurn,
    /// Maps to `AgentExtension::agent_id`.
    #[serde(rename = "agent.agent_id")]
    AgentAgentId,
    /// Maps to `AgentExtension::parent_agent_id`.
    #[serde(rename = "agent.parent_agent_id")]
    AgentParentAgentId,
    /// Maps to `AgentExtension::input`.
    #[serde(rename = "agent.input")]
    AgentInput,

    // -- framework.* ----------------------------------------------------
    /// Maps to `FrameworkExtension::framework`.
    #[serde(rename = "framework.framework")]
    FrameworkFramework,
    /// Maps to `FrameworkExtension::framework_version`.
    #[serde(rename = "framework.framework_version")]
    FrameworkFrameworkVersion,
    /// Maps to `FrameworkExtension::node_id`.
    #[serde(rename = "framework.node_id")]
    FrameworkNodeId,
    /// Maps to `FrameworkExtension::graph_id`.
    #[serde(rename = "framework.graph_id")]
    FrameworkGraphId,
}

impl PolicyFilterConfig {
    /// Validate `context_headers` at config load time.
    ///
    /// The target field is already validated by `ContextField`
    /// deserialization (unknown fields and `agent.session_id` are
    /// rejected by serde). This method checks the remaining
    /// constraint: header names must use a reserved prefix.
    ///
    /// Called from `PolicyFilter::new` so misconfiguration is caught at
    /// startup, not at first request.
    pub(crate) fn validate_context_headers(&self) -> Result<(), String> {
        let mut headers: Vec<_> = self.context_headers.values().collect();
        headers.sort();
        for header in &headers {
            let header_lower = header.to_ascii_lowercase();
            if !praxis_core::reserved_headers::is_reserved(&header_lower) {
                return Err(format!(
                    "context_headers: header `{header}` does not use a reserved prefix \
                     (x-praxis-*, x-ext-agent-*, x-ext-protocol-*); only headers that \
                     the gateway itself sets are trusted — see reserved_headers.rs"
                ));
            }
        }
        Ok(())
    }

    /// Validate `session_id_header` and return it in lowercase, the form
    /// request headers are looked up in.
    pub(crate) fn normalized_session_id_header(&self) -> Result<Option<String>, String> {
        self.session_id_header
            .as_deref()
            .map(|name| {
                http::HeaderName::from_bytes(name.as_bytes())
                    .map(|header| header.as_str().to_owned())
                    .map_err(|_err| format!("session_id_header: `{name}` is not a valid HTTP header name"))
            })
            .transpose()
    }
}

/// Serde default for `require_protocol_metadata`: `true`.
fn default_true() -> bool {
    true
}

// -----------------------------------------------------------------------------
// LlmOptions
// -----------------------------------------------------------------------------

/// Inference authorization options for `llm:` routes.
///
/// ```yaml
/// llm:
///   require_model: true
///   provider: openai
///   # Replaces the default list; name every field a rule reads.
///   promote_params: [stream, max_tokens]
/// ```
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LlmOptions {
    /// Maximum buffered inference request size, in bytes.
    /// Requests over this limit receive HTTP 413.
    #[serde(default = "default_llm_max_request_bytes")]
    pub max_request_bytes: usize,

    /// Top-level scalar fields promoted to `custom.llm.<name>`.
    /// A configured list replaces the defaults.
    #[serde(default = "default_promote_params")]
    pub promote_params: Vec<String>,

    /// Operator-supplied provider recorded on `llm.provider`.
    #[serde(default)]
    pub provider: Option<String>,

    /// Deny a request whose body carries no usable top-level `model`.
    ///
    /// Enabled by default. When disabled, an accepted unclassified request
    /// without a model runs HTTP authorization, delegation and assertions.
    /// Parsing and MCP classification checks still apply.
    #[serde(default = "default_true")]
    pub require_model: bool,

    /// Deny a model no `llm:` route selects.
    ///
    /// Enabled by default. Disable only to admit unlisted models.
    #[serde(default = "default_true")]
    pub require_route: bool,
}

impl Default for LlmOptions {
    fn default() -> Self {
        Self {
            max_request_bytes: default_llm_max_request_bytes(),
            promote_params: default_promote_params(),
            provider: None,
            require_model: true,
            require_route: true,
        }
    }
}

/// Return the default inference request limit.
fn default_llm_max_request_bytes() -> usize {
    default_max_buffer_bytes()
}

/// Return the default promoted inference parameters.
fn default_promote_params() -> Vec<String> {
    [
        "stream",
        "max_tokens",
        "max_completion_tokens",
        "temperature",
        "top_p",
        "n",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect()
}

/// Default upper bound on `PolicyEngine::initialize` (seconds).
fn default_init_timeout_secs() -> u64 {
    30
}

/// Default `ReadWrite` body buffer ceiling. 10 MiB comfortably covers
/// JSON-RPC tool-call payloads while bounding per-request memory.
fn default_max_buffer_bytes() -> usize {
    10_485_760 // 10 MiB
}

/// What policy field-pipeline mutators on `args.<field>` and
/// `result.<field>` are allowed to do to the upstream body and
/// downstream response.
///
/// Mirrors `praxis_filter::BodyAccess` but lifts the decision to
/// operator configuration: the choice changes pipeline behavior (and
/// cost), so a per-filter knob is the right granularity.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum BodyAccessMode {
    /// Body is buffered for inspection / routing; mutations are
    /// discarded. Policy `require()` predicates over body content
    /// (`args.amount > 1000`) work; `redact()` / `assign()` are
    /// silently dropped at the executor's write boundary.
    #[default]
    ReadOnly,

    /// Body is buffered + policy mutations to `args.*` and `result.*` are
    /// re-serialized back into the JSON-RPC body so the upstream and
    /// the downstream client see them. Costs one JSON parse +
    /// serialize per mutated request or response.
    ReadWrite,
}

/// Where JWT identity plugins record accepted `DPoP` proofs.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DpopReplayStore {
    /// One in-memory store per issuer, in this process.
    #[default]
    Memory,

    /// The Valkey server of the policy document's `global.session_store`.
    Valkey,
}

// -----------------------------------------------------------------------------
// SecretRefreshConfig
// -----------------------------------------------------------------------------

/// When the filter re-reads the policy document's declared secret values.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct SecretRefreshConfig {
    /// Seconds between refreshes, 60 by default, 5 to 86400. `0` turns
    /// refresh off and needs `watch_files: false`.
    #[serde(default)]
    pub refresh_interval_secs: RefreshInterval,

    /// Also refresh soon after a change in a `file` provider's `base_dir` or
    /// in one of its secrets' directories, which includes a Kubernetes secret
    /// volume update. Other layouts, such as a symlink elsewhere in the path
    /// changing, are picked up by the timer. On by default.
    #[serde(default = "default_true")]
    pub watch_files: bool,
}

impl SecretRefreshConfig {
    /// Refuse watching without the timer, since a missed event would leave
    /// a value stale until the next reload.
    pub(crate) fn validate(&self) -> Result<(), String> {
        if self.watch_files && self.refresh_interval_secs.period().is_none() {
            return Err(
                "secrets.watch_files: true needs secrets.refresh_interval_secs above 0: watching \
                        is a best-effort fast path and the timer is its backstop; set an interval, or \
                        watch_files: false to turn refresh off"
                    .to_owned(),
            );
        }
        Ok(())
    }
}

impl Default for SecretRefreshConfig {
    fn default() -> Self {
        Self {
            refresh_interval_secs: RefreshInterval::default(),
            watch_files: true,
        }
    }
}

// -----------------------------------------------------------------------------
// RefreshInterval
// -----------------------------------------------------------------------------

/// A refresh period in seconds: `0` (off) or 5 to 86400.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(try_from = "u64")]
pub(crate) struct RefreshInterval(u64);

impl RefreshInterval {
    /// The timer period, or `None` when the timer is off.
    pub(crate) fn period(self) -> Option<std::time::Duration> {
        (self.0 > 0).then(|| std::time::Duration::from_secs(self.0))
    }
}

impl Default for RefreshInterval {
    fn default() -> Self {
        Self(60) // 1 min
    }
}

impl TryFrom<u64> for RefreshInterval {
    type Error = String;

    fn try_from(secs: u64) -> Result<Self, Self::Error> {
        if secs == 0 || (MIN_REFRESH_SECS..=MAX_REFRESH_SECS).contains(&secs) {
            return Ok(Self(secs));
        }
        Err(format!(
            "secrets.refresh_interval_secs must be 0 (off) or between {MIN_REFRESH_SECS} and \
             {MAX_REFRESH_SECS}, got {secs}"
        ))
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{DpopReplayStore, PolicyFilterConfig, RefreshInterval, SecretRefreshConfig};

    #[test]
    fn an_absent_secrets_block_refreshes_every_minute_and_watches_files() -> Result<(), serde_yaml::Error> {
        let cfg: PolicyFilterConfig = serde_yaml::from_str("config_path: /etc/praxis/policy.yaml")?;

        assert_eq!(
            cfg.secrets.refresh_interval_secs.period(),
            Some(Duration::from_secs(60)),
            "the timer defaults to 60 seconds"
        );
        assert!(cfg.secrets.watch_files, "file watching defaults on");
        Ok(())
    }

    #[test]
    fn the_dpop_replay_store_defaults_to_memory() -> Result<(), serde_yaml::Error> {
        let cfg: PolicyFilterConfig = serde_yaml::from_str("config_path: /etc/praxis/policy.yaml")?;
        assert_eq!(
            cfg.dpop_replay_store,
            DpopReplayStore::Memory,
            "proofs stay in process by default"
        );

        let cfg: PolicyFilterConfig =
            serde_yaml::from_str("config_path: /etc/praxis/policy.yaml\ndpop_replay_store: valkey")?;
        assert_eq!(cfg.dpop_replay_store, DpopReplayStore::Valkey);
        Ok(())
    }

    #[test]
    fn an_empty_secrets_block_takes_the_defaults() -> Result<(), serde_yaml::Error> {
        let cfg: SecretRefreshConfig = serde_yaml::from_str("{}")?;

        assert_eq!(cfg, SecretRefreshConfig::default(), "omitted keys take their defaults");
        Ok(())
    }

    #[test]
    fn a_zero_interval_turns_the_timer_off() -> Result<(), serde_yaml::Error> {
        let cfg: SecretRefreshConfig = serde_yaml::from_str("refresh_interval_secs: 0\nwatch_files: false")?;

        assert_eq!(cfg.refresh_interval_secs.period(), None, "0 turns refresh off");
        assert!(!cfg.watch_files, "watching can be turned off");
        Ok(())
    }

    #[test]
    fn watching_with_the_timer_off_is_refused() -> Result<(), serde_yaml::Error> {
        let cfg: SecretRefreshConfig = serde_yaml::from_str("refresh_interval_secs: 0")?;
        let refused = cfg.validate().err().unwrap_or_default();

        assert!(
            refused.contains("secrets.watch_files") && refused.contains("secrets.refresh_interval_secs"),
            "the refusal names both settings"
        );
        assert!(
            refused.contains("best-effort") && refused.contains("backstop"),
            "the refusal says why the timer is needed"
        );
        Ok(())
    }

    #[test]
    fn refresh_off_and_watching_with_a_timer_are_accepted() -> Result<(), serde_yaml::Error> {
        for yaml in [
            "refresh_interval_secs: 0\nwatch_files: false",
            "{}",
            "refresh_interval_secs: 3600",
        ] {
            let cfg: SecretRefreshConfig = serde_yaml::from_str(yaml)?;
            assert_eq!(cfg.validate(), Ok(()), "a valid refresh setting is accepted");
        }
        Ok(())
    }

    #[test]
    fn the_interval_bounds_are_accepted() {
        for secs in [5, 86_400] {
            assert_eq!(
                RefreshInterval::try_from(secs).map(RefreshInterval::period),
                Ok(Some(Duration::from_secs(secs))),
                "{secs} is inside the accepted range"
            );
        }
    }

    #[test]
    fn intervals_outside_the_range_are_refused() {
        for secs in [1, 4, 86_401, u64::MAX] {
            let refused = serde_yaml::from_str::<SecretRefreshConfig>(&format!("refresh_interval_secs: {secs}"))
                .err()
                .map(|error| error.to_string())
                .unwrap_or_default();

            assert!(
                refused.contains("must be 0 (off) or between 5 and 86400"),
                "{secs} must be refused with the accepted range, got: {refused}"
            );
        }
    }

    #[test]
    fn unknown_secrets_keys_are_refused() {
        let refused = serde_yaml::from_str::<SecretRefreshConfig>("refresh_every: 30")
            .err()
            .map(|error| error.to_string())
            .unwrap_or_default();

        assert!(
            refused.contains("unknown field `refresh_every`"),
            "a typo must fail at parse time, got: {refused}"
        );
    }
}
