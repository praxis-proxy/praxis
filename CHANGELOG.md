# Changelog

<!-- markdownlint-disable MD013 -->

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

> **Types of changes:**
>
> - **Added**: for new features.
> - **Changed**: for changes in existing functionality.
> - **Deprecated**: for soon-to-be removed features.
> - **Removed**: for now removed features.
> - **Fixed**: for any bug fixes.
> - **Security**: in case of vulnerabilities.

## [Unreleased]

### Added

- Experimental `candidate-constraints` lets the `policy` filter retain PPE's
  candidate constraint. A `load_balancer` with
  `cluster_source: policy_candidates` publishes the logical HTTP clusters
  whose `http.labels` satisfy that constraint for a later AI routing filter.
  It returns 403 for `on_empty: deny` and restores the original candidates for
  `on_empty: fallback`.
  ([#1271](https://github.com/praxis-proxy/praxis/issues/1271))

- Experimental `path-normalization` feature: HTTP listeners take
  `path_normalization: none | canonical` (default `none`) and
  `escaped_slashes: reject | keep` (default `reject`), refused on TCP and UDP
  listeners. A `canonical` listener refuses, at load and on reload, a router,
  `head_classifier` or `when`/`unless` rule path that is not already
  canonical, and the error gives the spelling to use. Request paths are not
  rewritten yet, and listeners that leave `path_normalization` unset are not
  checked, so existing configs load unchanged. Startup and reload warn for
  each `none` listener with path rules, since encoded and dot-segment
  spellings can bypass them, and list the noncanonical router rules a
  `canonical` listener skips behind a rewrite.

- `praxis_core::path::canonicalize_path` and `is_canonical_path` give the
  canonical form of a request path: `/` runs merged, `.` segments dropped,
  escapes of unreserved characters decoded, other escapes in uppercase hex,
  and non-ASCII percent-encoded. A backslash, a malformed escape, a `..`
  segment, or an escaped slash under `EscapedSlashes::Reject` has no
  canonical form. Opted-in listeners check rule paths at load and on reload.
  Request handling is unchanged.

- MCP entity request policies can match the classified tool name, prompt name,
  or resource URI and the JSON-RPC request ID (#1273).
- `policy-metadata-http` selects Policy's `metadata/http` builtin in a granular
  build, so a policy can `fetch` metadata without the whole `policy-builtins`
  bundle.
- Match an exact logical cluster with `bound_upstream.cluster`, including clusters without application tags (#1830).
  **Rust API migration:** Callers constructing `ConditionMatch::bound_upstream`
  must use `BoundUpstreamMatch` in place of `ApplicationMatch`. Set `cluster: None`
  to keep matching only the application protocol or provider. Implementations of
  `HttpFilter::nested_bound_upstream_matchers` must return `Vec<(String, BoundUpstreamMatch)>`.
- Experimental `cluster-grpc` library support lets external filters construct
  a single-RPC Tower service from a named cluster for tonic clients. It reuses
  cluster admission, endpoint selection, checked DNS, TLS/mTLS and the existing
  HTTP/2 pool, with incremental bidirectional bodies and no RPC replay.
  HTTP callouts and RPCs share runtime admission and peer circuits. Only a
  request that carries `END_STREAM` in its initial headers can reuse its
  exclusive connection; every initially open upload closes because Hyper cannot
  prove the final socket write has drained. HTTP/2 reset reasons remain visible
  to tonic for its standard gRPC status mapping. See
  [the supported policies and limitations](docs/developing/cluster-grpc.md).
- `praxis_upstream_attempts_total` counts initial and retry attempts.
  `praxis_http_retried_requests_total` counts each retried HTTP request once
  by the status class sent to the client, or `unknown` if no status was sent
  (#1765).
- Routers in any crate can publish a typed `RouteDecision` (cluster, candidate
  and required credential) through a `RouteDecisionPublisher`, and later
  filters read it with `HttpFilterContext::route_decision`. One publication
  also sets the logical upstream binding in pipelines that read it. Pipelines
  with a filter that binds a routed credential are checked at load: they need
  exactly one publisher ahead of it, and nothing after it may change the
  cluster or write a header the binder sets or removes, such as a `headers`
  filter setting `authorization`, a `json_body`, `json_body_field` or
  `json_rpc` filter promoting into it, an `endpoint_selector` stripping it as
  its source header, or a second `policy` asserting it.
  `HttpFilter` adds `route_decision_publisher`, `binds_route_credential`,
  `injects_upstream_credential`, `route_credential_headers` and
  `may_write_request_header`. A callout staged at a URL fails when its
  outbound chain binds the credential a decision requires, since the URL is
  not the decided cluster. No built-in router publishes a decision yet.

- The `policy` filter binds routed provider credentials. After a router
  publishes its decision, the filter removes the caller's credentials and sets
  the chosen provider's key, or refuses the request with a `credential.*` code.
  A policy with a `request.credential` block needs a filter ahead of it that
  publishes a route decision, and cannot share a pipeline with
  `credential_injection`. MCP messages that name no tool, prompt or resource,
  such as `initialize`, `tools/list`, the server's `GET` stream, a session
  `DELETE` and a client's response, use the policy's `http:` routes, so an
  `http:` route on the MCP path opts them in. See
  `policy-routed-credential.yaml` and `policy-mcp-routed-credential.yaml`.

- The `policy` filter can run in an `iterative_request_router` step. Steps
  after the first carry no caller headers, so authenticate the caller ahead of
  the router. A fallback step may route to a cluster other than the one the
  request is bound to, and `policy` binds that cluster's credential.

- Contributors can run `cargo xtask repomap` to explore modules, test suites
  and static estimates in an interactive SVG.
- Embedded servers can validate and dump effective configuration through
  `ServerComposition`. The opt-in `composition-config` feature lets a
  distribution bundle fallback YAML. An explicit config file or local
  `praxis.yaml` takes precedence. A broken local symlink now reports a
  configuration error instead of loading the fallback (#1086).
- Wire `ratelimit.llm_input` into the policy filter: a limiter now runs after
  `cmf.llm_input` allows an inference request and before the upstream call,
  keyed on the resolved model and identity. Denial is HTTP 429 with
  `Retry-After`; a request the content policy denies is not counted by this
  stage (`ratelimit.post_identity` may still count it earlier).
- Wire `ratelimit.llm_output` into the policy filter: a token limiter now
  settles its budget on the tokens the model reports, so `llm_input` returns
  429 once the budget is used up. The report runs before `cmf.llm_output`, on
  2xx responses that are not event streams, and never changes the response.
  It needs `body_access: read_write`; a token limiter under `read_only` fails
  to load. Uncharged, for now: event streams, a request that ends before its
  response body does (such as a client disconnect), a response over
  `max_buffer_bytes`, and extra hedge or retry attempts.
- Filters can submit background work through `HttpFilterContext.job_handle`
  on listeners with `job_queue` (#807). Use `submit` for fire-and-forget work
  or `submit_tracked` for a receipt with the job ID and a single result.
  It reports success, failure, timeout, cancellation or a worker panic in
  builds that unwind (#1815). The fixed worker pool discards queued jobs at
  shutdown and gives running jobs until the cleanup deadline. Changes to
  `jobs:` require a restart. See #1816 for the queued-byte limit.
- A `policy` filter rate-limit 429 forwards the engine's draft-03
  `X-RateLimit-Limit`, `X-RateLimit-Remaining` and `X-RateLimit-Reset`
  headers, with Reset in seconds and only when the engine supplies it
  (#1758). Header names outside these three and invalid values are dropped.

- The `policy` filter warns at load when an authentication resolver reads
  a credential from a header outside `global.assertions.request` (#1384).

- A `policy` filter's `authentication:` list can choose its resolvers per
  request (praxis-proxy/policy#379). A `when:`/`do:` step runs its resolvers
  only when an APL or CEL condition on the request holds, and a
  `first_applicable:` group runs the first branch whose condition holds;
  with `exclusive: true` a request matching more than one branch's condition
  is refused. Conditions read only request headers, the `Authorization`
  scheme and credentials, the path, the method and the host. The filter's
  checks of resolver `config:` overrides, such as the `DPoP` base URL, the
  JWKS sources, the forwarded query credential refusal and the caller
  credential headers removed before a routed credential is bound, cover
  resolvers inside these steps and branches. See
  `examples/configs/security/policy-conditional-auth.yaml`.

- Praxis builds with `otel` report failed OTLP span batches in the process
  log at runtime, with a rate limit and without collector error details.

- Experimental `udp-proxy` builds support unicast UDP listeners, bounded
  per-session or per-packet load balancing, and UDP access logs. Existing Rust
  `Listener` literals still compile when core UDP is off. If any dependency
  enables `praxis-core/udp-proxy`, Cargo includes the `Listener.udp` field
  throughout that dependency graph. Migrate exhaustive literals to
  `Listener::new(name, address)` with struct update syntax for overrides, such
  as `Listener { protocol, ..Listener::new(name, address) }`. Enabling UDP on
  the protocol crate also adds UDP fields to `StatsMetricsSnapshot`. Use
  `..Default::default()` in snapshot literals shared across feature sets.

- `policy` filter option `session_id_header` names a request header whose
  value PPE can use as the policy session, as `X-Session-Id` was before. It is
  optional and off by default. The value becomes `agent.asserted_session_id`,
  which PPE uses only when neither a host session nor a verified `session_id`
  claim is present, keys by the authenticated subject, the calling workload
  and this gateway, and records in audit with the source `asserted`. A caller
  that can set the header can leave a tainted session by sending a new value
  or none, so use it only when a gateway in front of Praxis always sets the
  header or strips the client's copy; the filter warns at load. Filters inside
  Praxis cannot reliably control it: a policy with entity or LLM routes or
  `body_access: read_write` reads it before any filter's `on_request` runs, so
  `headers` writes and removals do not count. It covers deployments that
  scoped sessions by `X-Session-Id` (`session_id_header: x-session-id`),
  though the header now ranks below a verified `session_id` claim and labels
  stored under the old `agent` session keys are not carried over, and callers
  whose credentials cannot carry a `session_id` claim, such as one workload
  identity serving many conversations behind a trusted orchestrator, or API
  key and service account callers. Set `global.session_store.ttl_seconds` in
  the policy, since asserted sessions fill a per-subject budget of their own
  until they expire; the filter warns at load when it is missing. A policy can
  keep routes where taint matters on verified sessions with
  `require(session.source != "asserted")`. A Limitador binding that read
  `agent.session_id` from the header reads `agent.asserted_session_id`
  instead. The value is read once where `policy` decides, and a client header
  that arrived on several lines or as non-text bytes is ignored. Setting the
  option turns head admission off, as `context_headers` does. A value that is
  not a valid header name, or that names a credential header such as
  `authorization` or `cookie`, fails the load.

### Changed

- Comparison benchmarks now default to Envoy 1.40 and use Fortio 1.77.0
  on Linux. Use the same tool versions when comparing benchmark runs.

- Update the policy engine from PPE 0.8.0 to 0.9.0, including Limitador
  0.16.0. Praxis builds it from crates.io again instead of a
  praxis-proxy/policy commit, and `deny.toml` no longer allows a git source.
  See the [PPE 0.9.0 changelog](https://github.com/praxis-proxy/policy/blob/v0.9.0/CHANGELOG.md#090---2026-12-17).

- Update the policy engine from PPE 0.9.0 to 0.10.0. Every policy session key
  changes, so session taint a Valkey store kept before the upgrade starts clean
  after it, and many PPE security fixes deny what 0.9.0 allowed. See the
  [PPE 0.10.0 changelog](https://github.com/praxis-proxy/policy/blob/v0.10.0/CHANGELOG.md#0100---2026-12-22).

- **Breaking:** the `policy` filter no longer fills `agent.session_id` from
  `X-Session-Id`. To keep separate policy sessions, issue verified JWTs with
  distinct mapped `session_id` claims, or set the optional, off-by-default
  `session_id_header` described under Added. Otherwise PPE uses the
  authenticated identity to derive the session. Calls that resolve to the same policy
  session share its labels. Praxis does not migrate labels from earlier
  session keys. During an upgrade or rollback, keep each active session
  on one version until it ends. Even with a shared store, versions that
  derive different keys cannot see each other's labels.
  Replace direct Limitador bindings to `agent.session_id` with
  `claim.session_id` after identity resolution, or with
  `agent.asserted_session_id` when `session_id_header` is set. Grant the plugin
  `read_claims` and provide the string claim on every matching request
  to avoid HTTP 400.

- **Breaking:** a `policy` filter config fails to load when an
  `identity/jwt` resolver runs in a mode other than `sequential` or
  `disabled`, when an `oauth/introspection` resolver sets neither
  `audiences` nor `skip_audience_validation: true`, or when an APL rule names
  a header in mixed case, such as `http.request_headers.Authorization`. Such
  a rule never matched, because header names are lowercase. Set
  `mode: sequential` (or omit `mode`), list the audiences the service
  accepts, and write header names in lowercase.

- **Breaking:** some `policy` rules behave differently. A CEL rule reads a
  header whose name contains a dot as one key,
  `http.request_headers['foo.bar']`. A `role: user` `identity/jwt` or
  `oauth/introspection` resolver reads the RFC 8693 `act` claim, and a
  malformed `act` denies with 401 (`auth.mapping_failed`). A
  `ratelimit/limitador` condition that reads a missing map key is false, so
  the limit does not apply to that request; check that conditions name keys
  every request carries.

- The router skips shorter routes after matching a nonempty request path, reducing lookup time for early matches in large route tables.

- The `json_body_field` filter spends less CPU time extracting fields from
  requests with long strings, including chat prompts. It still waits for
  the complete body and uses the last occurrence of each field.

- The `policy` filter rejects an upstream server-sent event response before
  sending any event when inference output checks require a complete response.
  Responses that end at the headers are exempt. Models without those
  checks can still stream (#1528). Under `read_write`, a model with those
  checks also withholds any other nonempty successful body that is not a
  JSON object, such as multi-line NDJSON, a Bedrock event stream or SSE
  labeled `text/plain`, with `llm.response_unreadable`. The replacement
  keeps the upstream status and fits the original body length, so a very
  short body gets a shorter envelope or `{}`. Binary audio, image and video
  media types pass through, except subtypes with a `+xml` or `+json`
  suffix, such as `image/svg+xml`. Text formats such as transcriptions
  returned as `text/plain` or `text/vtt` are withheld too, so scope output
  checks away from those models.

- The `policy` filter awaits its response-body hooks on the worker instead
  of blocking the worker thread on a separate `praxis-policy-dispatch`
  runtime. Other connections and HTTP/2 streams on that worker, including
  with `runtime.work_stealing: false`, no longer wait while a hook awaits
  I/O. The bound is unchanged (twice `engine_settings.plugin_timeout`, at
  least 1 s). A policy evaluator that computes synchronously past it on the
  waiting worker's thread holds the check until it returns, and its verdict
  applies. On another thread the bound still fires, and the response fails
  under the filter's `failure_mode` (#1781).

- A response body hook that is waiting (`on_response_body`, including the
  end-of-stream call before trailers or for a response that ended at its
  head, and the body filters of a terminal response) is cancelled as soon
  as the client resets the HTTP/2 stream or closes the connection. Before,
  it ran until it returned. Its pending download allowance is refunded and
  the request is recorded as ended by the client, and the upstream is not
  retried. On HTTP/1.x, Pingora notices a close only once the request body
  has been read in full, and the hyper backend only when a write fails. A
  client that only closes its write side still gets a terminal response.
  (#1780)

- Custom filters can await I/O directly in `on_response_body`. Replace a
  `tokio::task::block_in_place` plus `Handle::block_on` bridge with an
  `.await` wrapped in `tokio::time::timeout`, one filter at a time: the proxy
  path puts no timeout on the hook, and a bridge panics on the Pingora
  backend under `runtime.work_stealing: false` (hyper ignores that setting)
  and blocks its worker thread otherwise. See
  `docs/architecture/payload-processing.md` (#1782).

- On the Pingora backend, rejected HTTP/1 uploads release capacity sooner.
  After sending the response, the proxy checks for a full listener or runtime
  `max_connections` limit every 250 ms during cleanup and closes the
  connection if either limit is full. (#1495)

- On the Pingora backend, connecting to an HTTP upstream (TCP connect plus
  TLS handshake) is bounded by the connect budget:
  `total_connection_timeout_ms`, else `connection_timeout_ms` or 10 s,
  whichever is longer, scaled down under overload. Before, an upstream with
  neither timeout set waited for the operating system's TCP connect timeout
  (often over a minute), and one with only `connection_timeout_ms` set had
  no limit on the TLS handshake. The hyper backend already applied this
  budget. (#1599)

### Fixed

- The `policy` filter refuses a JSON-RPC batch on a policy with `tool:`,
  `prompt:` or `resource:` routes. Beside `llm:` routes with
  `llm.require_model: false`, an unclassified batch was sent on without running
  those rules. A batch classified as one call now gets HTTP 400 with
  `mcp.batch_unsupported`, since policy judged only that call, and a classified
  body that policy cannot parse gets HTTP 400 with `mcp.unreadable_body`.
  Without a classifier, three more kinds of body are now handled as JSON-RPC,
  as one object with a string `method` already was: an array with such an
  object, one whose `jsonrpc` or `method` is in another case, and one that
  policy cannot parse but that starts as JSON and holds either name in quotes,
  such as request logs sent as NDJSON.

- The `policy` filter refuses an event stream for a model no route names when
  `global` or `global.defaults.llm` has an output rule that needs the complete
  response. Only models with a route were held to it, and one with both a
  scoped and an unscoped route could be checked against the wrong one. Under
  `read_write` the other responses the filter cannot inspect, such as encoded
  ones, are now withheld for these models too.

- A policy with `rate_limits:` loads when it also has a `cmf.llm_output` rule
  that needs no response body. It failed with "references unknown plugin".

- A nonempty request body that declares a `charset` other than UTF-8 is refused
  with HTTP 415 and `policy.unsupported_charset` on a policy with entity or
  `llm:` routes, since policy reads bodies as UTF-8. A client that declares
  another one, such as `iso-8859-1` or `us-ascii`, must send and declare UTF-8.

- A policy with `revocation:` loads when it also has a `cmf.llm_output` rule
  that needs no response body, and its checkers run before that rule's output
  reaches the host. It failed with "references unknown plugin".

- `assertions.response` in the `policy` filter now removes a governed response
  header whose value is not ASCII, and one whose asserted value cannot be
  sent. The upstream's own value reached the client in both cases. Response
  rules now see a header whose value is not ASCII, as request rules do.

- Session labels that `cmf.llm_output` rules save through a host's
  `PolicyResponseContext` now go to the policy's `global.session_store`. They
  went to a separate in-memory store, so later requests missed them.

- `trace_context` reuses an inbound `x-request-id` only when the `request_id`
  filter would accept it (at most 128 bytes of ASCII alphanumerics, `-`, `_`,
  `.` and `:`), and generates a fresh one otherwise. Without a trace context,
  access logs omit invalid inbound IDs and show `-` for the request ID.

- Request spans record at most 2,048 bytes each of the HTTP method, `url.path`,
  `server.address` and `user_agent.original`, so an oversized client value is
  not repeated on every log event of the request.

- `--dump` and `/api/pipelines` redact header values whose names contain
  `pass`, `jwt` or `session`, such as `X-Passwd`, `X-JWT` and `X-Session`.

- The `policy` filter finds an `oauth/introspection` resolver's credential
  under `identity.credential`. A query parameter credential there is refused
  beside delegation or routed credentials, and a header credential there is
  removed before a routed credential is bound.

- The metadata-only response view leaves out a rule that reads response
  content through a quoted subscript, such as `llm['output'].tokens.total`,
  as it already did for the dotted form.

- Inference input policy now sees Anthropic document titles, context, and
  inline text, plus search result titles and sources. This includes blocks
  inside tool results (#1513).

- A `policy` with MCP routes no longer refuses the MCP messages that carry no
  method: the bodyless `GET` that opens a server's stream, the bodyless
  `DELETE` that ends a session, and a client's response to a server request.
  They pass identity and the policy's HTTP rules. A message with a body and no
  method is still refused, so a tool call cannot skip its route.

- Filtered sub-requests now discard late hook results when a buffered step
  or recovery from an early transport failure exceeds its deadline (#1807).

- For sampled requests handled by `iterative_request_router`, the `access_log`
  fields `trace_id` and `span_id` now match the exported HTTP server span
  (#1798).

- A `policy` with entity routes (tool, prompt, resource) and no inference
  routes no longer rejects a request with a zero-byte body, of any method, as
  `config.missing_protocol_metadata` (#1752). Such a request skips entity
  routing and runs HTTP admission: identity, then the `global` HTTP rules,
  delegation and request assertions when the policy declares any. A request
  with a body and no classification is still rejected, so a `GET` or
  `DELETE` to the same endpoint no longer needs
  `require_protocol_metadata: false`.

- Staged cluster callouts reject cloud metadata addresses in configured endpoints
  and DNS results, even when private upstreams are allowed.

- On mixed listeners, forward-proxy `CONNECT` requests no longer count
  toward the reverse-proxy cluster's metrics or name it in spans, access
  logs or CloudEvents. A required `context.cluster` mapping suppresses the
  entire event. Tunnels no longer create or move sticky sessions
  or set a session cookie (#1581).

- HTTP upstreams fall back across the addresses their name resolves to. When
  a TCP connect is refused, has no route, or times out, the next checked
  address is dialed within the attempt's connect budget
  (`total_connection_timeout_ms`, else `connection_timeout_ms` or 10 s,
  whichever is longer), for up to four addresses, without resolving the name
  again. Before, only the first IPv4 address was dialed, so a name whose
  IPv4 address refused (a backend listening on `::1` only, say) failed even
  when another address answered, and retries dialed the same address. This
  applies to configured endpoints and to forward-proxy destinations. A
  fallback is not a retry: it works with `max_retries: 0`, takes no retry
  budget, and is allowed for non-idempotent methods, since nothing reached
  the upstream. No fallback starts after the retry policy's
  `request_timeout_ms` or the gRPC deadline, and a fallback dial ends by
  them. A fallback never dials an answer the private-address check
  would refuse. A TLS handshake that fails or stalls does not fall back. Host
  and SNI are unchanged. Not yet on the hyper backend. (#1599)

- Response-body hooks in streaming filtered sub-requests now stop at the step
  deadline, for mid-stream chunks and the end-of-stream pass. A hook that
  blocks its thread past the deadline and then returns counts as timed out
  too. A mid-stream timeout ends the step like an upstream read deadline, so
  the recovery pass still runs, and the upstream stream is recorded as
  `deadline_exceeded` rather than `cancel`. An end-of-stream timeout ends the
  stream with `DeadlineExceeded`. Completion after an earlier upstream or
  filter failure, or for a suppressed body, keeps the step's remaining budget
  even once it is spent; only recovery from the deadline itself is unbounded,
  and a recovery that runs out of budget also ends the stream with
  `DeadlineExceeded`. Output and download charges held by a timed-out pass are
  discarded, and so are those of a pass whose pull is dropped mid-hook; the
  next pull then cancels the body instead of resuming.

### Security

- A `policy` with entity routes refuses a classified MCP request whose body
  repeats a JSON object key at any depth, including keys that differ only in
  case, with HTTP 400, violation `mcp.duplicate_key` and a JSON-RPC `-32600`
  error. A classifier or a case-folding or first-wins upstream could
  otherwise act on a method, tool name or argument that policy never judged.
  The check runs whether or not the policy has `llm:` routes.
- `policy` tool response rules, scanners and `post_invocation` steps now read
  embedded `resource` text in `tools/call` results as result data, and the
  resource URI and MIME type and `resource_link` fields as message text. They
  read only `text` blocks before, so data in an embedded resource shipped
  unchecked. When a tool response hook exists, a result with an `image`,
  `audio` or embedded `blob` block, an unknown block type, or a `content`
  that is not a list is uninspectable and fails under `failure_mode`, as
  uninspectable prompt and resource responses already do. Tools that return
  media under a tool response rule need `failure_mode: open` or no response
  rule.
- A `policy` with `tool:`, `prompt:` or `resource:` routes under
  `body_access: read_only` now holds the request body until admission
  completes. It streamed chunks to the upstream while the entity decision
  waited for the end of the body, relying on the protocol classifier to
  buffer, so with no classifier on the request (such as
  `require_protocol_metadata: false`, or a classifier scoped by `conditions`)
  part of a denied request had already been sent. The hold is bounded by
  `max_buffer_bytes`, or `llm.max_request_bytes` when the policy has `llm:`
  routes; a larger body gets HTTP 413. The policy now decides in
  the body pre-read, before any request-phase hook, so a custom classifier
  must tag the request in its body phase, ahead of `policy`, as the bundled
  ones do. Policies with only `global:` and `http:` rules still stream.
- The `policy` filter read a request body as raw bytes whatever its
  `Content-Encoding`, so with `llm.require_model: false` or
  `require_protocol_metadata: false` a compressed body hid its model or tool
  from policy while the upstream could decode it. On a policy with entity or
  `llm:` routes, a request whose `Content-Encoding` is not `identity` now
  receives HTTP 415 (`policy.unsupported_content_encoding`). Request header
  values with bytes that are not visible ASCII were dropped from what policy
  saw but still forwarded. They are now read as UTF-8, invalid bytes
  replaced by U+FFFD, so every header line stays visible to rules.
- A `policy` request admitted on identity alone, such as an MCP `tools/list`,
  `initialize` or notification beside entity routes, or an unclassified
  request under `require_protocol_metadata: false`, now removes every request
  header that an `assertions.request` entry targets or `strip:` matches. A
  client could otherwise send a value under an asserted name, such as a forged
  user header, or a credential listed under `strip:`, and the upstream
  received it. These requests still set no asserted header and keep their
  identity-only authorization.
- A `policy` `tool:`, `prompt:`, `resource:` or `llm:` route whose only
  declaration is `authentication:`, its own or one inherited from
  `global.defaults.<entity>` or a group, now runs that authentication. Such a
  policy installed no entity hook, so the request was admitted on the global
  resolvers alone, and a route with `replace_inherited: true` accepted the
  credential it replaced. These policies now buffer and classify the request
  body, so they need the protocol classifier for MCP routes, and they refuse
  `authorization:` on an `http:` route at load, as other entity policies do.
- Inbound admission now removes the fields an HTTP/1 client's `Connection`
  header nominates, and drops those nominations, before any filter runs
  (RFC 9110 Section 7.6.1). Before, the nominations were applied only on the
  upstream hop, after filters, so `Connection: authorization` or
  `Connection: x-auth-user-id` removed a header that `policy`,
  `credential_injection` or `headers` had set for the upstream. `close` and
  the standard hop-by-hop names stay in `Connection`; `Host`,
  `Content-Length`, `Forwarded` and `x-forwarded-*` are still never removed.
  Filters no longer see a nominated field, so a credential sent in one is
  not available to authentication.
- A `policy` denial no longer sends the client the engine's reason for an
  internal failure. Dependency, transport and configuration failures
  (`delegation.*`, `elicitation.*` other than the pending and approved retry
  signals, `metadata.*`, `session.*`, `gateway.*`, `config.*`, `plugin:*`,
  `pdp:*`, the `auth.*` codes for an unavailable or misconfigured resolver,
  and store, crypto and evaluation failures) could carry IdP, JWKS, Vault or
  approval endpoint URLs, peer addresses and transport errors in the 401
  body, the JSON-RPC `message` and `data`, the HTTP deny body and the
  inference error envelope. These now show fixed text, drop `details` unless
  they carry a `proto_error_code`, and log the full reason at warn. The
  violation code, policy-authored reasons and `denyWith` are unchanged.
- The `policy` filter removed only the routed credential's own header from
  the response, so an upstream that echoed it under another name, or echoed
  a delegated token or the caller's token, sent it to the client. The
  response head now loses the header each delegated token was sent in, and
  every header value that contains the routed secret, a delegated token or a
  caller token an identity plugin recorded, such as a JWT. Other values
  under the same name stay. Response bodies are not scanned.
- A `policy` with entity routes now applies `global` and
  `global.defaults.<entity>` to a tool, prompt, resource or model that no
  route names. Before, adding one `tool:` route let every other tool, prompt
  and resource past `global` authorization unchecked. The request now runs
  those rules, and under `body_access: read_write` so does the response: an
  unrouted name's response rules run, an uninspectable response fails closed
  as on a route, and a model's response is judged where before it passed
  unread. A policy that left a name unrouted to keep it open now applies
  `global` to it. A `global.defaults.<entity>` authorization policy now
  turns on entity evaluation for its protocol, so `global.defaults.tool`
  with no `tool:`, `prompt:` or `resource:` route, or beside only `llm:`
  routes, governs every tool call, and `global.defaults.llm` beside only
  MCP routes governs every model. A policy with only `global:` and `http:`
  rules keeps authorizing at the HTTP layer. This needs a praxis-policy with
  `PolicyEngine::has_entity_catchall_for`, whose `has_hooks_for` counts an
  entity default's catch-all.
- When a `policy` `delegate(...)` step minted no token and the request still
  proceeded (`on_error: continue`, or a lenient delegator), the filter
  forwarded the caller's own credential upstream where a delegated token was
  expected. The filter now removes the inbound credential the token would
  have replaced, so the upstream receives neither; one it cannot remove (a
  query parameter) gets HTTP 500 (`policy.unstrippable_credential`). Routes
  without a `delegate(...)` step are unchanged. This needs a praxis-policy
  with `RawCredentialsExtension::delegation_unmet`.
- The `policy` filter's new `dpop_replay_store: valkey` option records accepted
  `DPoP` proofs in the Valkey server of the policy's `global.session_store`, so
  replicas sharing it accept each proof once. The default, `memory`, keeps
  Policy's per-process store: with several replicas, a captured proof could be
  replayed once per replica while fresh. The option fails to load without the
  `policy-valkey` feature and JWT support, without a `kind: valkey` session
  store, or when a host factory replaces `identity/jwt`. A proof Valkey cannot
  record is denied with `auth.dpop_replay_unavailable`.

## [0.9.0-beta] - 2026-12-14

This beta is for testing ahead of 0.9.0. In a same-host benchmark, a request
pipeline that routes and adds one header took about 360 ns, up from about
260 ns in 0.8.0. The cause is still under investigation.

### Added

- The `policy` filter accepts trusted metadata-only inference response context
  from host filters and dispatches it through `cmf.llm_output` at end of stream.
  With `body_access: read_only`, or for SSE responses, response content is not
  buffered. Non-SSE responses under `body_access: read_write` stay buffered and
  are evaluated as content. Plugin-written custom values reach downstream
  response filters. Host filters can merge their `custom.*` values with
  `PolicyResponseContext::extend`; a repeated key takes the new value.
- `praxis_cluster_overload_rejects_total{cluster}` counts requests shed by a
  cluster's `max_connections` ceiling. Kept separate from
  `praxis_overload_rejects_total`, which covers only the pre-filter
  protections and carries no cluster label.
- `praxis_core::retry::ClusterRetryState` gains `try_enter`,
  `with_max_concurrent` and a `max_concurrent` field, exposing the per-cluster
  admission counter the ceiling is built on.
- `praxis_core::retry::AdmissionLease` owns one request's claim on that
  counter: `claim` takes a slot or reports the cluster full, `release` returns
  it idempotently, and dropping the lease returns it too. It replaces the
  `cluster_retry_state` and `cluster_retry_state_released` fields on
  `HttpFilterContext` and `PingoraRequestCtx` with a single
  `cluster_admission` field holding the lease. Rust consumers that read or
  wrote either field must move to the lease.
- `tcp_load_balancer` rejects a cluster that sets `max_connections` at startup
  rather than ignoring it: a TCP connection has no status code to shed with.
  Cap TCP concurrency on the listener instead.

- `ClusterRef::resolve` is public, so code outside a pipeline build, such as a
  background task, can stage a callout at a top-level cluster. Each call returns
  an independent handle; chain-binding factories keep using
  `ChainBindingContext::cluster`.

- Chain-binding filters can read a resolved cluster's fixed HTTP authority,
  normalized base path, and TLS status from `ClusterRef` during pipeline builds.

- Callers can bind a deferred header credential to the resolved cluster
  staged for a filtered subrequest. The executor delivers it after outbound
  filters finish, including on retries within that cluster.

- Filtered callouts expose dial accounting through
  `FilteredSubrequestExecutor::run_classified_detailed` → `ClassifiedCallout`
  (`outcome`, optional `transport_failure`, `dial_attempts`) and the same
  fields on `OutboundHttpOutcome`. `dial_attempts` increments when
  `RequestProgress` marks dial start (after circuit/admission), so open-circuit
  and admission timeouts stay at zero and cancellation after dial start still
  keeps the count. Upload pacing timeouts surface `DeadlineExceeded`; a genuine
  upstream 504 leaves `transport_failure` unset (#1753).

- Experimental managed WebSocket applications can stream filtered HTTP
  callouts through the claiming filter's configured outbound chain.

- `HttpFilterContext::request_header_change` reports what earlier filters
  did to a request header (`Value`, `Removed`, or `Absent` for unchanged),
  including changes made on earlier body pre-read passes, which
  `pending_header_value` does not see. A filter that copies request headers
  onto its own outbound calls reads it to forward what the upstream will
  receive (praxis-proxy/ai#2385).

- Buffered sub-responses expose terminal HTTP/2 trailers as
  `SubResponse.trailers: Option<Box<HeaderMap>>` (#1740). `None` means no
  trailer block (or an adapter that cannot surface one); `Some` is the
  received block, kept separate from initial headers. Building `SubResponse`
  by hand needs the new field.
- Experimental Pingora managed WebSocket filters can reserve GET on an exact
  path. A missing handshake or unclaimed reservation receives a local error.
  Ordinary POST requests on that path continue through the HTTP pipeline.

- The `policy` filter registers Policy's Vault secret provider, so a
  `secrets:` block can use `kind: vault` in builds with `policy-builtins` or
  `policy-secrets-vault` (#1409). Vault calls use the engine's HTTP client
  and its private-address rules.

- The `policy` filter re-reads the secret values its policy declares in the
  background, so requests after a successful refresh use a rotated credential
  without a restart (#1597). `secrets.refresh_interval_secs` sets the period (60 by
  default; `0` turns refresh off and needs `secrets.watch_files: false`).
  With `secrets.watch_files`, the refresher watches each `file` provider's
  `base_dir` and each value's directory and refreshes soon after a change
  there, which includes Kubernetes secret volume updates (the `..data` swap).
  Other layouts, such as a symlink elsewhere in the path changing, are picked
  up by the timer, so watching without it fails to load. A failed read, including a
  deleted secret, keeps the last good value until a later read succeeds.
  Replacing a secret changes what Praxis sends after a successful read but
  does not revoke the old credential. The metrics confirm a successful
  reread, not which value was read, and cover only filters that refresh: a
  listener using the same policy with refresh turned off needs a rebuild.
  Confirm the replacement is in use, for example with a controlled request,
  before revoking the old credential at the issuer or upstream. A refresh
  never waits for a `runtime.subrequest_max_connections` slot: with every
  slot busy its read fails and is retried on the next refresh. While it runs
  it holds a slot, so a request-time call can wait for one. Failures are
  logged by error class, never with backend error text. Failures show in `praxis_policy_secrets_healthy`,
  `praxis_policy_secrets_refresh_failures_total` and
  `praxis_policy_secrets_last_success_timestamp_seconds`, labeled by provider
  and `config_path`; alert on the age of the last success, since a `file`
  read blocked on a stalled mount stops the series without reporting `0`,
  and on a missing series before the first refresh finishes.
  Each assertion reads the current value, so one request can see the old
  value in one assertion and the new in another when a refresh lands between
  them (praxis-proxy/policy#425).

- The `policy` filter registers Policy's `file` secret provider (#1409). It
  requires `base_dir`: a reference is opened beneath that directory in one
  step, so a symlink leaving it is refused even when swapped in mid-read. A
  `file` provider without `base_dir` fails to load; `base_dir: /` allows any
  path explicitly. A host factory registered as `file` is exempt. This
  needs `praxis-policy` 0.8.0, which Praxis now uses.

- Embedders can add `secrets:` provider kinds to the `policy` filter with
  `register_secret_provider_factory` (#1409). A host kind replaces a bundled
  one of the same name, and registrations persist across config reloads.
  A registered host kind blocks FIPS mode, as host plugin factories do.

- HTTP filters can read the downstream connection's client port and local
  address from `HttpFilterContext::client_socket_addr` and
  `local_socket_addr`, including in outbound chains and on `CONNECT`.
  `SubrequestRuntime::from_context` carries them into a filtered
  sub-request.

- `StagedResponseMode` lets a `FilteredSubrequestExecutor` caller choose
  buffered or streaming delivery for one callout without a mode-selecting chain
  filter (#1731). Chain filters cannot override it, and staging streaming on a
  chain that buffers response bodies fails the callout.

- With `chain-binding`, participating HTTP filters can bind a named or
  inline `outbound_chain` per instance. CloudEvents delivery supports the
  common binding and reads streamed delivery responses to completion. Changes
  to policy files referenced by an outbound chain at startup trigger reloads.

- Filters in outbound HTTP chains can observe request completion. The hook
  runs once per callout, including when the caller drops a streaming response.

- Experimental Pingora builds with `managed-websocket` can dispatch a local
  WebSocket upgrade to a filter-provided application. Applications exchange
  text and binary messages through `ManagedWebSocketIo`.

- Library callers can reuse the proxy's retry rules through
  `praxis_core::retry::should_retry` and record a passive health observation
  with `ClusterHealthEntry::observe_passive`.

- An opt-in `status_code` label on `praxis_http_requests_total`, enabled
  with `metrics.labels.status_code: true`. It separates an auth
  rejection from a rate limit, which `status_class` reports as one `4xx`
  series. Codes outside the allowlist the proxy's own filters return
  collapse to their class, so the dimension stays at about seventeen
  values, and `status_class` is unchanged. Off by default, so no existing
  series move.

- HTTP clusters can declare `input_modalities` for the selected-upstream filters
  that need to check whether a deployment accepts text or images.

- The core server runtimes can supervise process-lifetime services and gate
  proxy startup on their readiness.

- Embedders can validate configuration with their own `ServerComposition`
  using `validate_config_with_composition`. Startup, reload, validation, and
  configuration dump share the same pipeline candidate builder. Validation and
  dump compile built-in policy configuration without initializing plugins and
  check access-log configuration without opening sinks.
- Embedders can register required process-lifetime services with
  `ServerComposition::add_runtime_service` behind the experimental
  `runtime-services` Cargo feature. HTTP and TCP listeners wait for these services
  on Pingora and Hyper. The metrics listener reports initialization and returns
  `503` if a required service later exits.

- Config loading warns when a deprecated filter or field is configured, naming
  its location, affected listener, and replacement when one is available.
  This includes `basic_auth` and explicitly supplied
  `credential_injection.clusters[].strip_client_credential` settings. The scan
  warns if its work or warning limits prevent it from reporting every setting.
- Add the `jobs:` config section behind the off-by-default `jobs-config`
  feature: bounded queue capacity, worker count, per-job timeout, and a
  queued-payload byte ceiling for the coming background job runtime, each
  validated at config load with a message naming the field and its accepted
  range. The settings are not read yet; a build with the feature enabled
  warns at startup when the section is configured, and without the feature
  the section is an unknown key. Listeners gain an optional `job_queue`
  naming the queue they may submit to, so listeners sharing a filter chain
  opt into job submission independently. The reference is validated at config
  load: it must name a configured queue (today the built-in `default`) and
  requires the `jobs` section to be present.

- Validate HTTP/1.1 WebSocket offers before request filters and upstream
  dispatch. Malformed handshakes receive 400, selected required body processing
  receives 403, and filter-mutated offers receive 502. Other upgrade protocols
  continue as ordinary HTTP with their hop-by-hop headers stripped.

- Core policy-enforcement guide with PPE use cases, integration conditions,
  and links from onboarding, architecture, and security documentation.
- Experimental `bandwidth` support paces HTTP/1 downloads on Pingora with `http1_only: true`,
  HTTP uploads and downloads on Hyper, and both TCP payload directions. It also covers
  local responses and the prefix inspected for SNI routing. Proxied downloads
  spend allowance only when the response matches the filter. Requests answered
  locally preserve the upload burst for the next upstream request. Pingora rejects
  HTTP upload limits (#1598) and downloads on HTTP/2-capable listeners (#1764)
  at configuration time.
  Hyper and TCP keep the opposite direction moving during bandwidth admission.

- Experimental `bandwidth` filter-library support for independent upload
  and download budgets, per downstream connection or source IP, with burst
  allowances, bounded tracking, and cancellable prefix reservations. Optional
  `ipv6_prefix_len` groups IPv6 clients by a configured network prefix.

- Expose compact JSON sizing and capped serialization utilities in
  `praxis_filter::json_size` for built-in and external filters.
- Add cluster-staged callouts behind the experimental `chain-binding` feature
  (#1557). A chain-binding filter resolves a top-level cluster at config load
  with `ChainBindingContext::cluster` and stages it per call with
  `StagedCluster`; the executor picks the endpoint with the cluster's
  strategy, health, and slow start, pins `ctx.cluster` and `ctx.upstream`,
  honours the cluster's `retry_policy`, and reports each attempt to passive
  health. `credential_injection` now applies inside such callouts' outbound
  chains.
- Pin a cluster-staged callout to one endpoint behind the experimental
  `chain-binding` feature (#1645). `StagedCluster::with_endpoint` dials the
  named endpoint instead of the cluster's strategy, even when unhealthy, and
  retries on it; the callout fails when the endpoint left the cluster.
  `DialedEndpoint` reports which endpoint a callout dialed.

- Policy request metadata now carries the exported root HTTP request span's
  trace ID when the `otel` feature is compiled in and an exporter is
  configured, so PPE audit records join the trace a collector exports. The
  `trace_context` filter's trace ID remains the source when no exporter is
  active, and still supplies the request ID either way.

- Add `shutdown_drain_delay_secs` for readiness-first SIGTERM handoff. The
  process becomes unready, waits for the configured delay, then begins
  graceful connection shutdown; HTTP/1 responses during the drain advertise
  `Connection: close`. The orchestrator's termination timeout must cover
  `shutdown_timeout_secs` (which already includes this delay), any `preStop`
  hook, and final cleanup.

- Add configurable `/ready` policy: `admin.readiness: serving` (the default)
  keeps a serving replica ready during upstream degradation, while
  `admin.readiness: upstreams` preserves upstream-dependent readiness.
  `/ready` also reports the `initializing`, `draining`, and `stopped`
  lifecycle phases with `503` instead of claiming readiness.

- Experimental CloudEvents `on: request_complete` publishes one best-effort
  event when a request ends, including aborted responses and early failures.
- Add a Kubernetes rollout acceptance harness covering pod loss,
  rollouts, config reloads, TLS rotation, node drain, and upstream failure
  under continuous HTTP/1.1, HTTP/2, and HTTPS traffic.
- Policy rules and hooks receive request and trace IDs and a stable request
  timestamp when trace context is available. The optional policy `environment`
  field supplies `request.environment`, including without tracing; blank labels
  are rejected at startup. Unrepresentable clock values leave the timestamp unset.

- The `policy` filter now inspects `resources/read` and `prompts/get` JSON-RPC
  responses, so response rules can redact or deny resource text and prompt
  text before it reaches the client. Inspection needs `body_access: read_write`,
  and applies to `prompts/get` when the policy has a `prompt:` response rule
  and to `resources/read` when it has a `resource:` response rule. In that
  case a response the filter cannot inspect, such as one with more than one
  resource entry or more than one prompt message, a malformed entry, or a
  prompt message whose content is not a single text block, is rejected under
  `failure_mode: closed` (the default) instead of being passed through;
  `failure_mode: open` passes it through unfiltered. This covers every prompt
  or resource of that method, including ones no route names. The multi-entry
  limit lifts once PPE inspects every entry. A binary (`blob`) entry is denied
  when a `result.content` rule needs or produces text for it, because binary
  data cannot be inspected.

- Fuzz testing (`tests/fuzz`, `make fuzz`/`fuzz-build`): a differential
  fuzz target checks the SIMD-accelerated JSON string-delimiter scanner
  (`json_ops::simd_scan`, the workspace's only `unsafe` code) against its
  scalar fallback on arbitrary input. Runs nightly on a bounded schedule
  (`.github/workflows/fuzz.yaml`).

- Experimental `runtime.overload_actions` (requires
  `runtime.overload_gauges` and the `overload-actions` Cargo feature)
  requests allocator purging under memory pressure when a callback is registered,
  disables HTTP/1
  keep-alive above 50% pressure with recovery at 40%, and fails
  `/ready` after sustained saturation. It now includes validated per-resource
  bands, server-scoped transport admission, connect/header timeout scaling,
  and idle pool aging, with
  `praxis_overload_action` exposing the applied policy.
  The Unix binary registers its jemalloc callback automatically; embedded hosts
  must register an allocator callback themselves.
  `runtime.overload_purge: false` disables explicit allocator purging while
  retaining the other overload actions; changing it requires a restart.

- Add a [production-readiness checklist](docs/operating/production-readiness.md)
  linked from the documentation index, covering build and version,
  configuration, network exposure, TLS, access control, traffic lifecycle,
  observability, and capacity.

- `praxis_filter_active{filter}` reports running or awaiting HTTP and TCP filter
  hooks, including branch request hooks. `praxis_body_buffer_bytes` reports
  retained body payload through buffer freezing and shared body ownership.
  Both metrics are independent of overload protection.

- The HTTP CONNECT runtime for the experimental `forward_proxy` listener
  block (the `forward-proxy` cargo feature, off by default), which turns
  the block from inert config into an egress gateway: `CONNECT host:port`
  requests pass the same inbound admission as other requests (reserved
  `x-praxis-*` headers are refused with 400), run the request-head and
  request filter phases (`head_classifier`, `ip_acl`, `policy`,
  conditions), give the body filters the end of the CONNECT's empty body
  as on any bodyless request (an entity-aware `policy` authorizes there),
  then the destination rules and the private-IP guard decide
  the dial. The response filters then run on the tunnel's 200 before it is
  sent: a rejection, a closed-failure filter error, or a non-2xx status
  answers the CONNECT instead, and their header edits reach the 200. A
  filter error under `failure_mode: open` is logged and the tunnel opens.
  The tunnel relays raw bytes in both directions at once with the
  configured idle timeout and optional max duration, both enforced even
  while a peer has stopped reading, and passes each peer's half-close on to
  the other, so a client's upload keeps flowing after the destination
  finishes its answer, even while a TLS listener's `close_notify` waits on
  a client that is not reading. How each tunnel closed (`completed`,
  `idle_timeout`, `max_duration`, `client_error`, `destination_error`) is
  the filter metadata `tunnel.close_reason`, which an access record reads
  as `metadata.tunnel.close_reason` and a CloudEvent through
  `metadata_fields`.
  A tunnel a peer breaks off after its 200 counts as a failed request, as
  a response cut off midway does: `praxis_errors_total` counts a
  destination failure as `upstream_protocol`, which also marks the request
  span as an error, and a client failure as `downstream`, and the tunnel's
  access record is written whatever the sampling. The destination host is
  read in one canonical form that filters (through the URI and `Host`,
  which is supplied when an HTTP/1.0 CONNECT omits it), the destination
  rules, and the dialer all share: a name lowercased
  without a trailing dot, an IP literal in its standard text form
  (`[2001:DB8:0::1]` reads as `2001:db8::1`, and IPv4-mapped
  `[::ffff:93.184.216.34]` as
  `93.184.216.34`); a target whose host is not an IP literal or DNS name,
  such as `[blocked.example]:443`, is answered with 400. Destination names
  resolve under the bounded per-call DNS limits, so slow DNS fails a
  CONNECT with 502 instead of pinning a thread per request. A target
  without a port is answered with 400. A CONNECT the proxy refuses itself
  is answered in plain HTTP, never in `grpc_status`'s 200-based gRPC
  shape, and a 2xx refusal from any filter phase is sent as 502, since a
  2xx would claim a tunnel that was never opened. HTTP/2 CONNECT is answered
  with 501. Absolute-form plain requests (`GET http://host/path`, what
  `HTTP_PROXY` clients send for `http://` URLs) run the same pipeline and
  pass the same destination rules, with private and reserved
  destinations, literal or resolved, refused unless
  `insecure_options.allow_private_upstreams` is set or the target is an IP
  literal the destination rules list on that port; a name that resolves to
  a listed address does not get this exception. The filters see such a
  request with the canonical `Host` its target names, whatever `Host`
  the client sent or omitted (RFC 9112 Section 3.2.2), and an origin
  receives that `Host`: an HTTP/1.0 request without `Host` still meets a
  `Host` condition or `policy` rule, and a padded, empty, or default port
  (`:08080`, `:`, `:80`) reaches them spelled one way (`:8080`, or no
  port). A request the pipeline routes to a cluster (a `router` and
  `load_balancer` on the listener) takes that route under the cluster's
  TLS and connection settings. Any other is forwarded to the origin its
  target names, and only then do these apply: TLS is originated with SNI
  for `https`; the name resolves under the same bounded per-call DNS
  limits as a CONNECT's and never enters the shared DNS cache; the
  connect is bounded to 10 s and each read and write by
  `idle_timeout_ms`; and every such destination shares the
  `endpoint="forward_proxy"` metrics label. The destination rules decide
  before any upstream is contacted, a hedged route's included, and an
  absolute-form target the proxy cannot forward to (port 0 or out of
  range, a scheme other than `http`/`https`, a host in a non-canonical
  spelling) is answered with 400 rather than taking a route. A
  server-wide `OPTIONS http://host` is forwarded as `OPTIONS *` (RFC 9112
  Section 3.2.4). Origin-form requests keep using the reverse-proxy
  pipeline when it selects an upstream, and are answered with 400 when it
  does not. Tunneled payloads are opaque to
  body-inspecting filters. On a listener that also reverse-proxies, a
  CONNECT that matches a route leaves that cluster's `circuit_breaker`
  alone: it neither takes the half-open probe nor counts as a success or
  failure.
  Example configs: `security/forward-proxy.yaml` (destination allowlist)
  and `security/forward-proxy-ip-acl.yaml` (client ACL).
- Forward-proxy `allow_destinations` entries can list an IP address with a
  port (`host: 127.0.0.1`, `port: 11434`), matching only that address on
  that port, so a forward proxy can reach one service on its own host, such
  as a local Ollama server. A listed address skips the runtime
  private-address guard; a loopback, link-local, or cloud-metadata entry
  needs `insecure_options.allow_private_endpoints` instead, the config-time
  flag cluster endpoints use, so `allow_private_upstreams` can stay off for
  the destinations clients choose. A library caller that loads the
  listener itself passes the flag with
  `HttpHandlerOptions::with_allow_private_endpoints`; the default options
  refuse such an entry. An IP entry without a port, or in a NAT64 prefix
  (`64:ff9b::/96`, `64:ff9b:1::/48`), is rejected.
  Example config: `security/forward-proxy-local-service.yaml`.
- `praxis_filter::ClusterNotContacted`, a request extension an HTTP
  adapter publishes for a request that will not reach the cluster a
  router selects for it, such as a forward-proxy CONNECT;
  `circuit_breaker` takes no token for such a request.
- `praxis_protocol::http::load_http_handler_with_options` and
  `HttpHandlerOptions`, for library callers that load HTTP listeners
  themselves and need settings from outside the listener, such as
  `insecure_options.allow_private_upstreams` and
  `insecure_options.allow_private_endpoints` for a forward-proxy
  listener. `load_http_handler` keeps its signature and uses the
  defaults.

### Changed

- **Breaking**: the `rate_limit` filter now requires `scope`, whose only
  supported value is `local`. Counters are process-local, so each replica
  enforces its own `rate` and `burst`. Add `scope: local` to existing
  configs. See `docs/filters/http/traffic_management/rate_limit.md`.

- **Breaking:** `HttpFilter::on_response_body` is now `async fn`, like
  `on_request_body` (#1778). Custom filters change `fn on_response_body` to
  `async fn on_response_body`. Custom adapters must await
  `FilterPipeline::execute_http_response_body` and
  `FilterPipeline::execute_http_response_body_with_response_header`.

- **Breaking:** `HttpFilterContext` now carries `client_socket_addr` and
  `local_socket_addr`; custom constructors must initialize them, to `None`
  when the connection's addresses are unknown.

- **Breaking:** Custom `HttpFilterContext` constructors must initialize
  `endpoint_lease` and `response_delivery_complete`. Use `None` for an
  unreserved endpoint or when the adapter cannot report delivery completion.

- **Breaking:** Custom implementations of `praxis_core::egress::Session`
  must implement `read_response_trailers`. Return `Ok(None)` when the
  adapter cannot surface trailers.

- **Breaking:** with PPE 0.8.0, a `policy` filter config fails to load
  when an assertion targets `Authorization`, `Proxy-Authorization`, `Cookie`
  or `Set-Cookie` without `allow_credential_target: true` on that assertion,
  or when a JWT issuer has an empty HMAC secret (#1409). Add the field to
  assertions that set credentials on purpose, and give each HMAC issuer a
  non-empty secret.

- Existing configurations with method/path conditions on request-body filters
  now stream nonmatching requests when no other filter requires buffering.
  Matching requests keep complete-body inspection. Custom adapters must use
  `FilterPipeline::request_body_mode_for`; static capabilities retain legacy
  behavior. Configured body limits and deferred conditions remain authoritative.

- **Breaking:** `metrics.labels` takes one `true`/`false` setting per
  dimension instead of the `disabled` list. The list could only remove a
  dimension, so the new off-by-default `status_code` would have needed a
  second, opposite list; one setting per dimension adds it without adding
  a config surface. Omitted dimensions keep their defaults. A config using
  `disabled` is rejected at startup with a message naming its replacement;
  configs that never set `metrics.labels` are unaffected. Migrate
  `disabled: [route, endpoint]` to `route: false` and `endpoint: false`.
  A dimension set more than once is rejected rather than resolved to the
  last value, matching how every other config struct treats a repeated
  field.

- Document proposed application protocol identifiers for routed Embeddings,
  Decisions, and System One APIs, using a shared vLLM upstream address.

- Update the policy engine from PPE 0.6.0 to 0.7.0, including Limitador
  0.14.1. This removes `heapless` and its nine temporary RustSec advisory
  exceptions from the audit and deny configurations.

- Update the policy engine from PPE 0.7.0 to 0.8.0 (#1409). With
  `policy-builtins`, a policy can authenticate opaque tokens through OAuth
  introspection or a Kubernetes TokenReview, discover JWT keys through OIDC
  Discovery, check token revocation under `revocation:`, authorize through a
  Kubernetes SubjectAccessReview, fetch facts with `metadata/http`, and
  verify usernames and passwords with `identity/basic`. Its failure limit
  counts per user and `http.client_address`, and its denial carries a Basic
  challenge. A plugin declaring `ratelimit.llm_input`, which the filter does
  not dispatch, is refused at load; see
  `docs/filters/http/security/policy.md`.

- The `policy` filter admits at the request head: it runs
  `ratelimit.pre_identity` and the baseline identity check before any filter
  reads the body, even one listed before it, so over-limit and
  unauthenticated requests are rejected without a body read. Entity routes
  still authorize once the request is classified; `http.request` rules still
  run in the request phase, on the head identity. Head denials now come
  before the declared-body-size 413 and inference model and body denials,
  and inference and pre-read MCP requests resolve the global identity once
  more. Behind an earlier filter that can answer or reject the request
  (`cors`, `ip_acl`, `static_response`, `redirect`, ...), the policy admits
  in the request phase as before, so that filter still runs first. With a
  pre-read, the pipeline holds the policy's body-phase denial until the
  request phase reaches it, so the earlier filter answers or rejects first
  here too, where it used to lose to the policy.
  `HttpFilter::admits_at_request_head` declares a head hook that may reject,
  and `HttpFilter::may_end_request` (default true) whether a filter's request
  phase can reject or answer; built-ins that only continue, such as
  `forwarded_headers`, `credential_injection` and `headers`, declare false;
  `cloud_events` with `on: request` keeps true, so its event is still
  published when the policy would deny the request.
  When an entity default, group or route sets `replace_inherited`, or
  `global.defaults.http`, an `http:` route or a group one joins adds
  authentication, the policy
  never runs the global gate: the route judges the credential, the head runs
  the limiter only, the body is buffered until the route decides, and a
  startup warning names the section. The buffer holds at least
  `max_buffer_bytes` (inference policies keep `llm.max_request_bytes`),
  more if another filter asks for more, within the global
  `body_limits.max_buffer_bytes` and `body_limits.max_request_bytes`; a
  larger body now gets 413, where a
  `read_only` policy used to stream it. If the route never judges such a
  request because the policy's body hook was skipped (a request condition
  that changes after the body is read, or `failure_mode: open`), the request
  phase rejects it with 500 instead of forwarding it. Policies with
  `context_headers` or request conditions keep the previous timing, but in
  the cases above the route still judges identity alone.
  Pipeline construction warns when an earlier filter or request conditions
  move admission out of the head.
- Routes with `replace_inherited` are now judged by their own
  authentication steps only, in every pipeline. Pipelines that streamed the
  body used to also require the global credential, so such a route (or one
  with `steps: []`) now accepts requests the global steps would have
  rejected.
- `grpc_status` arms gRPC error responses at the request head, so a later
  head denial such as `policy` admission reaches gRPC clients as a
  `grpc-status`. `HttpFilter::repeats_request_head` declares a head hook whose
  work `on_request` repeats; such a filter may sit in an
  `iterative_request_router` step.
- The FIPS compliance checks (`report`, `verify-image`, `signature-store`,
  `host-check`) moved out of `cargo xtask fips` into the shared
  [`cargo fips-check`](https://github.com/praxis-proxy/cargo-fips-check) tool,
  configured by `fips-check.toml`. The Makefile's FIPS targets install it at a
  pinned commit and are otherwise unchanged; `cargo xtask fips` keeps only
  `runtime-probe`. A full report now fails, instead of warning, when the
  binary is missing, unreadable, not ELF, or cannot be inspected with `ldd`.
- Temporarily disable KIND rollout acceptance in CI and local commands
  because the cluster exhausts the shared inotify instance budget, pending
  migration to [gateway-controller](https://github.com/praxis-proxy/gateway-controller).
- CloudEvents `on: response_complete` publishes only after a final bodyless
  response or response-body end-of-stream; use `request_complete` to observe
  terminal failures and aborted streams.
- **Breaking:** FilterPipeline::emit_deferred_records is replaced by emit_deferred_access_record, which dispatches only eligible access_log instances.
- **Breaking:** HttpFilterContext now carries request_header_mutations for ordered header operations; custom constructors must initialize the field.
- **Breaking:** BodyReadError includes TimedOut; exhaustive matches in custom management request implementations must handle it.
- **Breaking:** SessionStoreRegistry replaces cluster-only get/insert access with explicit candidate generation binding and publication.
- Reuse owned bytes for nonfinal gRPC-Web response chunks.
- **Breaking:** Pingora helpers `apply_cached_tls`, `ca_from_cached`,
  `client_cert_from_cached`, and `http_peer` now return `Result`; embedding
  callers must handle invalid material.
- **Breaking:** `TcpFilterContext` now carries `lb_selection`; custom
  constructors must initialize it to `None`. Built-in TCP load balancing
  retains each acquired endpoint claim through timeout and cancellation
  cleanup.
- Praxis uses the published 0.11.4 crates for its Pingora fork. Consumers
  can resolve these dependencies directly from crates.io.
- **Breaking:** `HttpFilterContext::filter_metadata` is now a
  `FilterMetadata` instead of a `HashMap<String, String>`. Its `insert`
  enforces the key, value and entry limits and returns
  `Result<Option<String>, MetadataRejected>`, so writes through the field can
  no longer bypass them. A rejection names the `MetadataLimit` it exceeded
  and hands back the key and value (`MetadataRejected::into_entry`).
  `get` returns `Option<&str>`, and there is no `entry`, `get_mut` or
  `iter_mut`. Custom Rust filters that hold large or growing state in
  `filter_metadata` should move it to `insert_filter_state`.
- **Breaking:** `HttpFilterContext::get_metadata` and `set_metadata` are
  removed. Read with `ctx.filter_metadata.get(key)`. Write with
  `ctx.filter_metadata.insert(key, value)`, adding
  `.unwrap_or_else(FilterMetadata::log_loss)` to keep `set_metadata`'s
  behavior of dropping a rejected write with a warning.
- **Breaking:** `BodyAccess::ReadOnly` and `BodyAccess::ReadWrite` now require
  an explicit `BodyRequirement::Optional` or `BodyRequirement::Required`.
  Custom Rust filters must choose whether their body processing may be skipped
  when admitting a transport that bypasses HTTP body hooks. `BodyAccess::None`
  remains the default. Pipeline introspection exposes this declaration as
  `requirement: "optional"` or `"required"`, omitted when there is no body access.
- **Breaking:** Rust API: `ServerRuntime` implementations must implement
  `lifecycle()`, explicit `Config` struct literals must set
  `shutdown_drain_delay_secs`, and `UnavailableRuntime` is no longer a unit
  value or `Copy`; use `UnavailableRuntime::default()` or `from_config`, and
  `clone()` where a copy was relied on.
- **Behavior change:** `/ready` defaults to `admin.readiness: serving`, so a
  serving replica stays ready when a checked cluster has no healthy endpoints.
  Set `admin.readiness: upstreams` to preserve upstream-dependent readiness.

- Treat HTTP QUERY as eligible for automatic retries on both network backends
  and for configured hedged requests. Existing attempt, body replay, and
  transport safety limits still apply. Existing retry configurations now apply
  to QUERY automatically, as do existing Pingora hedge configurations. Origins
  must honor QUERY's safe, idempotent semantics. Add forwarding, replay, and
  resource discovery coverage and an HTTP QUERY example with explicit
  CORS/CSRF settings.

### Fixed

- The `policy` filter builds on Rust 1.92 and on the RHEL 9 FIPS host
  toolchain. Its secret-provider error handling previously required a newer
  compiler (#1742).

- After Pingora has read the request body, a downstream disconnect cancels
  pending request filters and hedged requests. Least-connections and
  power-of-two-choices reservations return once across cancellation and retries.

- HTTP/2 egress clients can distinguish a refused stream
  (`EgressError::Refused`) from a stream the peer may have processed
  (`EgressError::Aborted`).

- Cluster admission and selected endpoint counters now return at final response
  headers even when `response_conditions` skip the load balancer's response
  hook. Long-lived SSE responses no longer keep a cluster at its
  `max_connections` ceiling after final headers. Repeated response and fallback
  cleanup releases each counter only once. Retry reselection clears upstream
  copies restored by body filters, so final-header cleanup returns the current
  endpoint and cancellation during backoff cannot release the old endpoint twice.
- Cluster `max_connections` is now enforced. It was parsed, validated and
  documented as shedding excess requests with 503, but nothing read it, so a
  cluster accepted unlimited concurrent requests. The load balancer now claims
  an in-flight slot before selecting an endpoint and sheds a request that would
  exceed the ceiling with `503` and `Retry-After: 1`, matching the listener
  cap. Operators who set `max_connections` expecting it to be inert will start
  seeing 503s once a cluster saturates; raise or remove the value to restore
  the previous behaviour. A request pinned by session affinity bypasses
  endpoint selection and so is neither shed nor counted.
- A sub-request running a nested pipeline (an `iterative_request_router` step
  or a callout chain) now returns its cluster admission slot on every exit
  path. Previously a filter ordered after the step's `load_balancer` that
  rejected, errored or timed out ended the sub-request before its response
  phase, leaking the slot permanently; after `max_connections` such
  sub-requests the cluster answered 503 to everything until the config was
  reloaded (CWE-772). The nested context now releases the slot, and the
  endpoint's in-flight count with it, when it is dropped.
- A terminal response produced after the load balancer ran no longer releases
  the cluster's in-flight slot twice. The response pipeline runs against a
  cloned context whose release flag was not carried back, so the `logging`
  hook released a second time and took another request's slot, letting the
  ceiling drift loose.
- An upstream `103 Early Hints`, or any other non-final `1xx`, no longer
  releases the cluster's in-flight slot. The response pipeline runs once per
  response head the upstream sends, so an interim head handed the slot back
  while the request was still being served and the final head released it a
  second time, taking another request's slot. One `103`-emitting backend was
  enough to let `max_connections` be exceeded.
- A request whose client goes away mid-pipeline no longer leaks its cluster
  in-flight slot. Each phase ran against a cloned context whose state reached
  the request only at the end of the phase, so a phase cancelled before that
  point stranded the slot with nothing left holding it, and a cancelled
  response phase lost the release flag and released a second time, taking
  another request's slot. After `max_connections` cancellations a cluster
  answered 503 to everything until the config was reloaded (CWE-772). The
  slot is now an `AdmissionLease` shared by every phase, which returns it
  exactly once whether the request finishes or is dropped.
- A request whose endpoint a preceding filter preset now counts against its
  cluster's `max_connections` ceiling. The load balancer skips selection when
  an upstream is already set, and the admission claim sat inside the selection
  path, so an `endpoint_selector` -> `router` -> `load_balancer` pipeline sent
  preset requests to a saturated cluster uncounted and unshed. A preset
  request now takes a slot whenever a router placed it in one of the load
  balancer's clusters, is shed with `503` and `Retry-After: 1` when that
  cluster is full, and hands the slot back at the final response without
  touching the endpoint counter it never took. Session affinity keeps its
  documented exception.

- Preserve UTF-8 bytes when promoting JSON body fields to request headers.
- Send HTTP/1.1 `100 Continue` before Pingora body pre-reading so clients waiting for
  permission to upload do not deadlock with body-inspecting filters. Declared
  lengths above `max_request_bytes` are rejected before inviting the upload.
  A tighter `max_buffer_bytes` cap in hedge capture can still return 413 during
  upload, after the interim response. Unsupported HTTP/1.1 expectations receive
  417 before either local body reader waits for content.
  Locally satisfied `Expect` headers are removed before forwarding upstream.
  Sending the interim response preserves the existing HTTP/1.1 keep-alive policy,
  allowing another request on the same connection after a successful upload.
  Repeated `100-continue` list members and header fields are supported; HTTP/1.0
  expectations do not trigger a local interim response.

- Response-body and response-trailer filters keep request state (#1777).
  On the Pingora backend, `structured_metadata`, filter results, pre-read
  header mutations and the rewritten path were dropped after each
  response-body call. The trailer hook, on both backends, also dropped the
  selected cluster and upstream and the filter results the final body hook
  wrote. That state now returns to the request when each call ends, even if
  a hook unwinds, and the trailers-pending marker is cleared then too. A
  filtered sub-request's response-body hooks return their state to its
  continuation the same way, so the continuation's completion still sees it.

- Subrequest collectors on the Pingora HTTP/2 backend drain terminal
  trailers before treating the stream as complete, so a body followed by
  trailers (the usual unary gRPC shape) no longer fails with
  `upstream closed without clean EOF` (#1740). Streaming drains trailers for
  clean completion too; a public streaming trailer accessor is deferred.
  `iterative_request_router` still returns a gateway 502 when a final
  buffered response carries `grpc-status` in trailers it cannot relay.

- On the Pingora backend, response body filters now get their end-of-stream
  call when the upstream ends the response at its head, as an HTTP/2 HEADERS
  frame with `END_STREAM` or an HTTP/1.1 `Content-Length: 0` response does
  (#1743). Filters that finish work at end of stream, such as access logging
  and completion reporting, missed these responses; the hyper backend already
  made the call. Bytes a filter adds in that call are dropped, because the
  client already has the end of the stream.

- A streaming filtered subrequest now honors bounded buffering selected from
  upstream response headers. A filter can replace a complete response body
  without sending the original bytes before its replacement (#1751).

- Managed WebSocket upgrades strip response hop-by-hop fields. Managed
  applications observe peer closure, and server-initiated closure waits
  for the peer within a bounded deadline.

- Replies staged with `DialedEndpoint::follow_up()` can complete when an
  open cluster stream holds the last `max_connections` slot (#1747).

- Streaming callouts release their admission slot within the stream deadline
  even when returning the connection to the pool stalls after EOF.

- Deprecation warnings describe settings in the candidate configuration without
  implying that the configuration is already active.
- Validate the final WebSocket handshake after response filters and reject
  invalid or synthesized HTTP 101 responses before opening a tunnel.
- Correct PPE documentation links in the security guides, policy filter
  reference, and rustdoc to follow the reorganized pages. Preserve the
  claim-mapping, use-case, and Vault recipe anchors.

- Apply explicit listener `upgrade_policy` settings at startup and reload.

- Send a server-wide `OPTIONS *` unchanged on a hedged route whose cluster
  sets `http.base_path`, as a single attempt does, instead of prefixing it
  into a resource request (`OPTIONS /api*`).
- Return gRPC `DEADLINE_EXCEEDED` when Pingora's rounded upstream timeout fires just before the call's exact deadline, while preserving earlier transport timeouts.
- Strip reserved and hop-by-hop headers from preformatted gRPC rejections while retaining safe gRPC fields, and frame empty HTTP/1 responses with one correct zero length even when filters supply stale or conflicting lengths.
- Preserve final body-filter bytes with forwarded trailers on Hyper; abort Pingora delivery when both outputs cannot be represented or EOF filtering fails, while retaining ordinary trailers and deliberate conversion.

- Record Hyper subrequest forwarding at dispatch rather than header staging,
  while preserving Pingora's header-write evidence during upload admission.

- Scale bounded zero-burst callout prefixes with the byte rate to amortize
  timer resolution, and preserve available upstream rejections after paced upload failures.
- Upgrade `url` to 2.5.9 to prevent stack overflow when deriving origins from
  nested `blob:` URLs (RUSTSEC-2026-0592).
- Check every logical subrequest output against its size limit before pacing,
  including output following empty emissions or consuming callbacks.

- Bound buffered IRR emissions retained across steps by the overall request
  deadline rather than the timeout of their completed producing step.

- Pace chunks emitted by buffered IRR steps using their originating download
  budgets, including selected abnormal terminal output.

- Preserve bandwidth accounting for successful body-consuming transforms,
  reject ordinary IRR output above its ceiling before pacing, and allow
  independent writers to use burst allowance not held by pending writes.

- Keep transformed bandwidth charges as unreserved plans until each bounded
  portion is admitted, preventing oversized shared debt when another writer
  reserves concurrently.

- Pace strongly shrinking bodies without oversized admission stalls, isolate
  nested-body bandwidth attachments, and check completion output limits before
  pacing. Completion output within an available burst survives a step timeout.
- Preserve bandwidth charges across body transformations and release streaming
  completion output in refundable, bounded prefixes. HTTP `per_connection`
  library hosts must supply a stable identity and a live `ConnectionAlive` watch.
- Keep requests streaming when any repeated Accept field contains text/event-stream.
- Correct the multi-listener body example description to match its field extraction and routing behavior.
- Clarify request ID handling, rewrite scope, and routing order in the logging and transformation examples.
- Record the final response after informational headers, including a fallback access record when a later stream aborts.
- Preserve every headers.request_add field value in upstream requests, including duplicates and opaque existing values.
- Clarify that the MaxBodyGuard extension example checks declared Content-Length and point to cumulative request body limits.
- Describe the retry-policy example as capped connection/reset retries with backoff, without an unconfigured token-bucket budget.
- Keep Hyper upstream response read deadlines active while a streaming request upload makes progress.
- Honor final filtered response status in Hyper body delivery and framing, including safe conversion of bodyless 304 responses to 200.
- Classify failed Hyper terminal EOF sends as downstream disconnects while preserving request state through cancellation and completion.
- Preserve sticky-session bindings across reloads and conflicting listener bounds while retiring stores no longer used by serving pipelines.
- Create header affinity only for the selected endpoint with forwarding evidence, including nested and hedged requests; failed dials and local responses cannot establish a binding.
- Settle nested circuit-breaker tokens on filtered subrequest timeout or cancellation without changing neutral half-open recovery policy.
- Correct guardrails example commands and documentation to describe request
  inspection and 403 responses.
- Configure required client-certificate TLS in the peer identity trust example
  and verify certificate digest and organization matching end to end.
- Propagate verified mTLS client identity through Hyper, enabling certificate
  digest, organization, and serial matching on HTTP/1.1 and HTTP/2.
- Reject inline Basic Auth usernames containing a colon during configuration
  loading.
- Apply CORS requested-header policy to every preflight field line, including
  undecodable values.
- Configure active health checks in zone-aware and priority load-balancing
  examples and verify fallback and recovery.
- Describe unmatched SNI routing as connection closure without promising a
  TLS alert.
- Document session-affinity remapping when endpoint membership changes.
- Clarify endpoint weight behavior and P2C selection costs in load-balancing
  guidance.
- Use reserved metadata in the body-based tenant routing example so client
  tenant headers cannot override missing or extracted body fields.
- Correct payload documentation for transfer limits, buffering limits, and
  reserved metadata headers.
- Pass through non-native gRPC response media types in the gRPC-Web filter.
- Prevent JSON body add operations from duplicating an existing member when
  source metadata is extracted later in the same object.
- `/api/pipelines` keeps still-bound HTTP listeners visible after their removal
  from a reloaded config and reports bound transport settings with the applied
  chains.
- Reloaded hedged HTTPS requests retain the global upstream CA loaded at
  startup while applying new response body limits.
- Returning server calls stop their config watcher, health checks, and
  housekeeping after shutdown or startup failure.
- Failed cross-protocol listener registration stops certificate watchers
  started by earlier successful registrations; returning servers explicitly
  stop certificate watchers.
- Reject configured upstream CA bundles with no usable trust anchor during
  configuration, while retaining valid roots in mixed bundles.
- Reject malformed upstream mTLS client certificate chains and invalid raw
  keys before Pingora peer construction can abort the proxy.
- Expose divergent routed endpoint declarations alongside the endpoint-health
  view in `/api/stats`.
- Validate complete initial HTTP/2 SETTINGS frames before reporting a healthy
  upstream.
- Apply TCP maximum durations across setup and forwarding, including Hyper
  TLS setup. Pingora's initial TLS handshake retains its separate timeout.
- Stop certificate watchers started by earlier listeners when HTTP or TCP
  listener registration fails.
- Preserve unmodified MCP request and response bodies, and emit inference
  mutation warnings only when policy reports a payload change.
- `cargo xtask fips verify-image --pinned-in` binds the verified image reference
  to the Containerfile's supported base stage and named digest argument.
- `cargo xtask sync-example-readme --fix` rejects an unreadable README or
  missing `## Configs` marker before writing.
- `cargo xtask benchmark flamegraph` stops and reaps owned child processes on
  profiling failure or cancellation.
- Show possible request-head and response hooks in pipeline introspection.
- Nightly images now require lint and functional-test success before publication.
- Concurrent new-key KV writes and compiled-regex cache admissions now stay
  within their capacity limits.
- Unreadable `grpc-timeout` headers now follow the malformed-header policy;
  `on_invalid: ignore` still uses the configured fallback.
- **Breaking:** Reject branch `on_result.key` values over 64 bytes, matching
  the limit enforced when filters insert results.
- The `policy` filter's entity-less response fallback now stamps configured
  `context_meta` and `context_headers`, so response-phase rules see the same
  operator context as the request path when no request-phase identity was
  stashed.
- **Breaking:** Reject invalid header names for `consistent_hash`, `maglev`,
  and `ring_hash` instead of silently hashing by request path.
- **Breaking:** Reject HTTP-only downstream read and keepalive timeouts on TCP
  listeners instead of silently ignoring them.
- Config watcher shutdown releases the live overload controller even when a
  downstream reload validator or file-permission check stalls; completed late
  builds cannot publish.
  Reloads now warn when changing the restart-only `runtime.overload_purge` flag.

- **Breaking:** statically buffered request pipelines now reject a finite
  `body_limits.max_request_bytes` above `body_limits.max_buffer_bytes` at
  startup, config validation, and reload, naming both fields and byte values.
  Lower the request limit or raise the buffer cap to correct the configuration.
  Streaming requests can still use transfer limits above the buffering cap.

- Poll TLS certificate, key, CA, and CRL files alongside filesystem
  notifications, including when a projected Kubernetes Secret update
  produces no usable notification. Polling applies to single-certificate
  listeners with TLS hot-reload enabled in builds that include the
  `config-reload` feature. A changed or unreadable file triggers a reload
  of the server certificate and configured client verifier. A stable,
  successful notification reload updates the polling baseline.

### Security

- With the `spiffe` feature, a certificate is rejected when its subject
  alternative name holds a name the parser cannot read, such as a URI that is
  not UTF-8. Such a name went uncounted, so a certificate with a valid SPIFFE
  URI and a second, unreadable URI passed the one-URI rule of the X509-SVID
  standard.
- With the `spiffe` feature, an intermediate whose `keyUsage` is present
  without `keyCertSign` no longer issues peer certificates on a
  `require_named` listener or a pinned upstream. rustls-webpki ignores
  `keyUsage` when it validates a path.
- Keep incomplete-request access logging scoped to one eligible access-log instance and prevent CloudEvents fallback publication outside its configured conditions.
- Bound total request-body read time for enabled Hyper admin PUT routes and return 408 without applying partial KV or log-level updates.
- Count pending TCP TLS handshakes against global and listener-group connection
  limits.
- Policy content scanners now receive secondary MCP tool text alongside
  structured results.
- Inference output policy now inspects recognized Responses text and Chat and
  Responses function-call arguments.
- Inference output policy now withholds nonempty malformed declared JSON
  completions instead of forwarding uninspected content.
- Inference output policy rejects unsupported encoded declared JSON completions
  before committing upstream response headers.
- Early Hints can no longer release a later JSON completion before policy
  inspection.
- Reject Terminal branches that can select an upstream endpoint while
  bypassing later security filters.
- Keep pre-request results bound to their filter instance so a later
  classifier cannot suppress an earlier instance's branch-gated security
  checks.

## [0.8.0] - 2026-11-06

### Added

- Policy rate limiting (experimental): the policy filter runs a policy's
  `rate_limits:` before identity resolution, keyed on the client address,
  and after it, keyed on the resolved identity, each once per request. A
  denial returns 429 with `Retry-After` (or 400, 401 or 503), fixed text and
  only the limit counters, never the limiter's own message, and does not
  reach the upstream. Counters are per replica and reset on reload. See the
  example `security/policy-rate-limit.yaml`.
- Query-parameter credentials for the policy filter
  (`credential: { kind: query_param, name: ... }` with `read_query`), with
  the example `security/policy-query-credential.yaml`. A repeated or
  percent-encoded repeated parameter is denied as ambiguous. Query strings
  can appear in access logs outside Policy; prefer a header where the client
  can send one.

- Implicit cluster references: an inline load-balancer cluster that shares
  its name with a top-level cluster may omit its endpoints, which are
  filled in from the declaration at validation time, keeping the routed
  and health-checked addresses together. A divergent endpoint list now
  warns at startup and on reload, and an inline `health_check` is
  rejected: probes are configured only at top level. Filling is capped at
  16 MiB of copied endpoint data in validation and again in each pipeline
  build, so many references to one large declaration cannot expand a small
  config into an out-of-memory reload.
- A [support diagnostics reference](docs/operating/diagnostics.md) covering
  config checks, live state, logging, reloads and draining before shutdown.
- `SUPPORT.md` with guidance on where to ask questions, report bugs,
  report security vulnerabilities, and propose enhancements.
- `runtime.overload_gauges` publishes `praxis_overload_pressure`
  for cgroup memory, anonymous resident memory, CPU stall time,
  connections, and file descriptors. The gauges do not shed load.
- A `forward_proxy` block on `protocol: http` listeners, behind the
  experimental `forward-proxy` cargo feature (off by default; config
  surface for CONNECT-based forward proxying): destination allowlisting with
  wildcard host patterns and optional ports, tunnel idle timeout and
  optional max duration. Validation rejects the block on TCP listeners
  and requires egress control (a non-empty `allow_destinations` list or
  an `ip_acl`/`policy` filter without `conditions` in the listener's
  chains); the check is structural — that the configured control actually
  restricts egress remains the operator's responsibility. Destination
  patterns ending in a numeric label (`*.0.1`) are rejected so no pattern
  can match an IP literal. A reload that changes a bound listener's
  `forward_proxy` block, removes a listener that has one, or changes
  `insecure_options.allow_private_upstreams` while a bound listener has
  an enabled block, is rejected. The CONNECT runtime is a follow-up
  change; the block is inert until it lands.
- An experimental network backend behind the `hyper` feature, off by
  default: the proxy data path, TCP forwarder, admin surface and sub-request
  client on hyper 1.x. See `docs/architecture/hyper-backend.md`.
- Experimental `tls-health-check` feature for TLS handshake probes and HTTPS
  health endpoints using cluster certificates and startup runtime trust.
  Handshake probes detect client-certificate rejection alerts after sending
  `close_notify`, allowing the greater of 100 ms and the connection and
  handshake duration, capped by the remaining probe timeout. Completed
  handshakes remain healthy when that deadline expires without a response.
  Rust consumers matching `HealthCheckType` exhaustively must handle the new
  `Tls` variant even when the feature is disabled.
- Granular Policy Engine Cargo features. `policy-builtins` (on by default)
  is the complete bundle; a `--no-default-features` build names
  `policy-engine` or individual builtins (`policy-api-key`, `policy-jwt`,
  `policy-oauth`, `policy-cedar`, ...) plus exactly one shared crypto backend,
  `policy-crypto-default` or `policy-crypto-fips`. A policy naming a plugin
  kind the build did not compile in fails to load. `praxis --version` lists
  the compiled Policy features. See `docs/operating/build-features.md`.
- The default build includes Policy's experimental rate limiter
  (`ratelimit/limitador`, feature `policy-experimental-ratelimit`). It counts
  nothing unless a policy declares the plugin and lists it under
  `rate_limits:`, and loading such a policy logs a warning at startup and on
  every reload. Because the default build now carries an experimental
  feature, it logs the experimental-features warning at startup, which now
  names each experimental feature compiled in.
- Opt-in Policy FIPS profiles: `FIPS_POLICY_PROFILE=engine|api-key|jwt|both`
  selects Policy on its OpenSSL FIPS backend for every FIPS Make target,
  including `container-fips` (a separately tagged image) and
  `fips-runtime-probe`, which then sends API-key, JWT and DPoP traffic
  through the image. `make test-fips-provider` runs a profile's suites on
  Red Hat's FIPS module on any host. The default FIPS build and image stay
  policy-free. New example: `security/policy-jwt-fips.yaml`.
- `make fips-deps` also checks the FIPS unit-test graph: test edges may not
  unify crypto features into `jsonwebtoken`, Policy, rustls or openssl, never
  bring in `aws-lc-rs`, and bring in another denied crate only with a
  recorded reason.
- The policy filter registers the `env` secret provider, so a policy
  document's `secrets:` block using `env` now loads instead of failing at
  startup. Any other provider kind, including `file` and `vault`, is still
  refused. Values are read when the filter is built, so a changed value
  takes effect on the next restart.

### Changed

- Clarify that the default Pingora shutdown grace period is capped at five
  seconds, including for streaming responses, regardless of a larger
  `shutdown_timeout_secs` value.
- Bodyless requests on LLM policies, such as `GET /v1/models`, now run HTTP
  authorization, delegation and request assertions before they reach the
  upstream: a matching `http:` route, or the `global` rules otherwise.
  Before, a valid identity alone admitted them. Migration: a global rule
  that requires `llm.request` now denies discovery; move inference-only
  rules into `llm:` routes or `global.defaults.llm`. A startup warning
  names the `llm.require_model: false` and `require_protocol_metadata:
  false` fallbacks, which still admit on identity alone.
- The policy filter refuses to build when a JWT trusted issuer enables DPoP
  (`dpop.mode: optional` or `required`) without `dpop.external_base_url`,
  so the proof's `htu` never depends on the client-sent `Host` header. The
  error names the plugin and the issuer. Set the URL clients address, such
  as `https://api.example.com`. A reload with such a document is rejected
  and the previous pipeline keeps serving.
- A Policy crypto backend failure (no SHA-256 provider, non-FIPS OpenSSL
  defaults under FIPS JWT, or another `jsonwebtoken` provider installed
  first) now fails policy filter construction with a `policy.crypto_failed`
  error naming the remedy, at startup and on reload, instead of surfacing
  as request-time denials.
- `PRAXIS_REQUIRE_FIPS` judges a registered `policy` filter by Policy's
  compiled crypto capability report instead of refusing it outright. It
  still refuses the default build, any host policy plugin factory, and the
  unvalidated combination of `policy-experimental-ratelimit` with
  `policy-crypto-fips`. The default FIPS build stays policy-free.
- Default accumulated bodies and buffered subrequest responses to a 64 MiB
  cap, configurable through `body_limits.max_buffer_bytes`. The cap covers
  explicit filter limits, runtime-selected buffering, nested pipelines, and
  iterative-router state, including after reload. Request and response transfer
  limits retain their 10 MiB defaults and remain independent for streams.
  Larger JSON, policy, gRPC-Web, and iterative-router buffer settings are
  accepted subject to the configured cap.
- Keep Pingora uploads open while runtime-selected buffering withholds
  non-final chunks, instead of sending a premature upstream end marker.

- The policy engine is updated to PPE 0.6.0. Its OAuth `delegate(...)`
  validation is stricter by default: a token-exchange response must name
  an access-token or JWT `issued_token_type`, unrequested scopes outside
  `allowed_extra_scopes` are refused, and a minted JWT's `aud` and `sub`
  must match. `strict_response_validation: false` turns these checks off.
  JWTs with an unsupported `crit` header are rejected, an `env` secret
  provider with unused settings fails to load, and CEL `size()` and
  `exists()` change in ways that can allow requests that were denied. See
  `docs/filters/http/security/policy.md`.
- `KvStoreRegistry::register` adds a caller-supplied `KvBackend` under a
  name, rejecting duplicates with `KvRegistryError::AlreadyRegistered`.
- `KvStoreRegistry::get_or_create_memory` deliberately creates an
  in-memory store.
- **Breaking:** every `sticky_sessions` cluster now requires a `storage`
  field, and startup fails with `missing field 'storage'` when it is
  omitted. The only value is `local`, which keeps session bindings in the
  proxy process: they are not shared between replicas and do not survive a
  restart, so stickiness behind a load balancer is per-process. That was
  already the behaviour; it is now a stated choice rather than a silent
  default. Add `storage: local` to each cluster to keep the current
  behaviour. See `docs/filters/http/traffic_management/sticky_sessions.md`.
- `FilterPipeline::build_with_chains` takes a new required
  `top_level_clusters: &[Cluster]` argument. Rust callers pass the
  config's top-level `clusters:` list, or `&[]` when none exists.

### Removed

- `KvStoreRegistry::get_or_create`, which silently created an in-memory
  store for any unknown name. Use `get` to look up a configured store, or
  `get_or_create_memory` to choose memory explicitly.

### Fixed

- Pingora sub-request connections now respect the cluster
  `idle_timeout_ms` when returned to the pool, avoiding reuse of idle
  connections silently dropped by NAT or firewall state.
- The policy filter resolves `http.client_address` through
  `trusted_proxies` on every request path.
- On inference requests a `ratelimit.post_identity` limiter can bind
  `llm.model_id`, `llm.provider` and `custom.llm.*`; such a limiter used to
  deny every request.
- Remove forbidden `Content-Length` and `Transfer-Encoding` headers from
  204 responses after response filters run, preserving valid downstream
  framing for the following response.

- Preserve valid `Content-Length` metadata on Hyper HTTP/1 304 responses
  while keeping them bodyless, including responses with huge hypothetical
  lengths.

- Count an original request-body prefix once across Pingora retries while
  continuing to count newly received tail bytes. Stale-connection retries also
  respect the 64 KiB original and final transformed body retention ceiling.
  Requests whose streaming writer output was not retained now return the
  upstream error instead of retrying with an unsafe reconstruction.

- Decode `grpc-web-text` request bodies during pre-read inspection before
  forwarding them to HTTP/2 backends. Invalid base64 now follows the filter
  rejection policy even before request-phase state is initialized.

- Flush small HTTP/1.1 server-sent events promptly when the upstream supplies
  `Content-Length`. Body-bearing event streams use chunked downstream framing;
  the upstream length still detects truncated responses.

- A delegated credential is sent with its own prefix rather than always
  `Bearer `, so a Vault credential with no `scheme_prefix` goes out bare
  and a custom prefix such as `token ` is kept.
- A request header asserted from `secret.<name>` stays redacted in the
  views that request-body and response policy hooks receive, rather than
  reaching those plugins and PDPs in plaintext.

- Request-body limit rejections log structured warnings and return JSON 413
  responses across buffering and streaming paths. Body-phase rejections
  for requests armed by `grpc_status` return gRPC Trailers-Only responses
  instead. Oversized declared Content-Length values, including validated
  matching comma-separated lengths, are rejected before reading the body
  or sending 100 Continue. Local body-limit rejections are not retried upstream,
  even when 413 is configured as retriable. HEAD rejection responses retain
  representation headers without sending payload bytes, including over HTTP/2.
  Streaming rejections also cancel HTTP/2 upstream streams promptly instead of
  waiting for an upstream response or allowing it to replace the rejection.
- Early HTTP/1 responses with unread uploads use Pingora's write-side
  shutdown and bounded cleanup before closing, including authentication
  and rate-limit rejections and successful terminal responses. Cleanup has
  a 30-second deadline and a 128 MiB discard budget checked between body
  reads. Streaming rejections release the upstream before responding;
  access logs and request duration metrics are recorded before downstream
  cleanup. Expected client-error filter rejections no longer produce a
  duplicate Pingora error log.
- The FIPS runtime probe selects the Pingora backend when compiling its
  listener tests with default features disabled.
- The Hyper backend rejects reserved client trailer names before forwarding
  or retaining them for replay, including streamed and pre-read uploads.
- The Hyper backend applies the retry policy to failures on pooled
  connections, preventing POST replays without opt-in and enforcing the
  configured retry limit.
- The Hyper backend stops the runtime if a required listener exits during
  startup or serving, including a failed socket in a TCP listener group.
- The Hyper backend preserves request trailers through pre-read and retries
  to HTTP/2 upstreams, and rejects unsupported HTTP/1 uploads with trailers.
- The Hyper backend rejects strict HTTP/2 TLS upstreams that do not negotiate
  `h2` through ALPN. Automatic HTTP version selection still allows HTTP/1.1.

### Security

- LLM policies now apply HTTP authorization, delegation and request assertions
  to accepted unclassified requests without a model when
  `llm.require_model: false`. Adding a body to a discovery request no longer
  skips the HTTP policy. Move inference-only global rules into `llm:` routes
  or `global.defaults.llm`; MCP-only and classified non-entity MCP admission
  retain their existing behavior.
- Policy credential stripping, delegation and asserted headers now survive
  preceding ordered body-filter mutations, including stripped headers
  introduced during earlier pre-read passes.
- `trusted_proxies` in the policy and `forwarded_headers` filters matches a
  proxy range only within its address family. `0.0.0.0/0` no longer trusts
  IPv6 peers (nor `::/0` IPv4 ones), so on a dual-stack listener a direct
  client of the other family cannot set `X-Forwarded-For` to choose its
  client address.
- Updated `ctutils` to address `RUSTSEC-2026-0385`.
- The policy filter no longer forwards a delegated token while the caller's
  credential sits where it cannot be stripped from the upstream request,
  such as a query parameter. That request now receives HTTP 500
  (`policy.unstrippable_credential`) instead of reaching the upstream with
  both credentials. A policy that reads a query credential and also
  delegates fails to load.
- Every policy hook now sees the request as the client sent it: the raw
  query, the effective client address as `http.client_address` (the TCP
  peer, or with `trusted_proxies` the rightmost untrusted `X-Forwarded-For`
  hop; absent when a trusted chain cannot be resolved because of a malformed
  hop, which denies address-keyed rate limits), the validated bare host as
  `http.host` (lowercased, no port), and a scheme taken from the downstream
  TLS state, never from `X-Forwarded-Proto`. Before, response and body-phase hooks rebuilt
  this from a request that earlier phases could already have changed, and
  the scheme was usually missing. Place `policy` before `path_rewrite`,
  `url_rewrite` and header-rewriting filters.
- A policy with request assertions but no `http.request` rules and no
  entity routes now applies its header set and strip rules instead of
  admitting the request on identity alone.
- A delegation where no minted token forms a valid upstream header now
  receives HTTP 500 (`policy.delegation_failed`) instead of forwarding the
  inbound credential.
- With `PRAXIS_REQUIRE_FIPS` set, building the policy filter refuses a build
  that is not FIPS-capable (such as a host plugin factory registered after
  startup), so that reload fails and the previous pipeline stays in place.

- Apply the policy filter's configured failure mode when a classified tool
  response is malformed JSON or lacks both a result and a valid JSON-RPC error.
  Policies with tool response hooks no longer silently skip those inputs;
  fail-closed pipelines stop delivery before the buffered payload escapes.
- Validate the complete input's UTF-8 before `json_body` rewrites or
  `json_body_field` header promotion. Invalid bytes in ignored JSON values
  can no longer produce trusted metadata or bypass the configured invalid-input
  behavior.
- Disable TLS session resumption on listeners with client authentication
  and TLS hot-reload. A handshake authenticated before a CA/CRL reload
  could finish afterward and cache stale authentication, allowing new
  connections to bypass the updated trust. New connections now perform
  full certificate verification; static mTLS and non-mTLS listeners
  retain resumption.

## [0.7.5] - 2026-10-21

### Added

- `policy` filter accepts `context_headers` and `context_meta` configuration.
  `context_headers` maps reserved-prefix HTTP headers to typed `agent.*` /
  `framework.*` extension fields (via a closed `ContextField` enum) so APL
  rules can reference host-injected values. `context_meta` stamps operator-
  defined `scope`, `tags`, and `properties` onto every policy evaluation;
  `scope` feeds the PPE's scoped route resolver for both authentication and
  authorization. ([#1388](https://github.com/praxis-proxy/praxis/pull/1388))
- A network backend contract, so an alternative to Pingora can be dropped
  in behind a Cargo feature: `praxis_core::server::ServerRuntime`,
  `praxis_core::egress::{PeerSpec, Connector, Session}`,
  `praxis_protocol::http::health::AdminRequest`, and the `backend` modules
  in `praxis-proxy-core` and `praxis-proxy-protocol` that resolve to the
  selected backend. `docs/developing/adding-backends.md` describes what a
  backend implements. ([#1407](https://github.com/praxis-proxy/praxis/pull/1407))
- With the `hedged-requests` feature, an eligible idempotent request is raced
  across healthy endpoints and the first 2xx, 3xx, or 4xx response is
  returned. The feature is off by default; when it is off, a configured
  `hedge_policy` is still parsed and every request stays on one upstream.
  ([#1372](https://github.com/praxis-proxy/praxis/pull/1372))
- Clusters accept an optional `slow_start` (`window_ms`, `aggression`) when
  built with the `slow-start` feature. Round robin, random, least-connections,
  and power-of-two-choices apply the ramp, including inside subset, priority,
  and zone-aware selection. Hash strategies keep the configured weight.
  ([#1364](https://github.com/praxis-proxy/praxis/pull/1364),
  [#1406](https://github.com/praxis-proxy/praxis/pull/1406),
  [#110](https://github.com/praxis-proxy/praxis/issues/110))
- FIPS crypto-readiness settings that let an operator require and verify
  FIPS-mode cryptography, with tests covering the readiness checks.
  ([#1365](https://github.com/praxis-proxy/praxis/pull/1365))
- A request-head filter lifecycle phase and a `head_classifier` filter that
  run on the request head before the body phase.
  ([#1380](https://github.com/praxis-proxy/praxis/pull/1380))

### Changed

- **Breaking:** the Pingora backend is now the `pingora` Cargo feature of
  `praxis-proxy`, `praxis-proxy-protocol` and `praxis-proxy-core`, on by
  default. A `--no-default-features` build (the FIPS build included) names
  it: `--features pingora,config-reload,admin-api`. A build with no backend
  feature refuses to compile the binary.
  ([#1407](https://github.com/praxis-proxy/praxis/pull/1407))
- **Breaking:** sub-request peers are `praxis_core::egress::PeerSpec` instead
  of Pingora's `HttpPeer`: `SubRequestClient::execute`, `send_streaming`,
  `HttpFilterContext::execute_subrequest`, `send_streaming_subrequest` and
  `PreparedSubrequest::{peers, peer_at}` take or return it, and
  `SubRequestClient::with_upstream_ca` takes the cached CA certificates
  rather than Pingora's parsed form. `praxis-proxy-filter` no longer depends
  on Pingora. ([#1407](https://github.com/praxis-proxy/praxis/pull/1407))
- **Breaking:** `Protocol::register` takes `&mut praxis_core::backend::Runtime`
  (the same type as before under the default feature). The admin, health and
  metrics listeners are registered through `praxis_protocol::backend::admin`;
  the `*_to_pingora_server` functions remain for callers holding a raw
  Pingora `Server`. The Praxis-owned health, metrics and KV modules are
  reachable as `praxis_protocol::http::{health, metrics, kv}`.
  ([#1407](https://github.com/praxis-proxy/praxis/pull/1407))
- **Breaking:** Rust API: `SubResponse` has a new public `version` field, so
  struct literals need `version`.
  ([#1372](https://github.com/praxis-proxy/praxis/pull/1372))

### Fixed

- `praxis-proxy-filter` exposes the streaming body mode after a buffered body
  is released. ([#1382](https://github.com/praxis-proxy/praxis/pull/1382))
- A stalled per-call DNS lookup is bounded so it no longer holds its admission
  slot indefinitely. ([#1383](https://github.com/praxis-proxy/praxis/pull/1383))
- The `policy` filter dispatches prompt and resource post hooks on the
  response. ([#1356](https://github.com/praxis-proxy/praxis/pull/1356))

### Security

- Updated `rustls-webpki` to 0.103.16 to reject certificate paths containing
  distrusted emSign intermediate public keys (`RUSTSEC-2026-0382`).
- `rustls` is 0.23.46, which fixes buffered application data sent after ECH
  rejection, Brotli certificate decompression allocating before
  authentication, an unauthenticated ServerHello downgrading later
  connections, and `Debug` impls exposing TLS secrets
  (`RUSTSEC-2026-0347`, `RUSTSEC-2026-0348`, `RUSTSEC-2026-0349`,
  `RUSTSEC-2026-0346`).
- URL-mode sub-requests no longer include their path in debug connection
  events. Paths supplied by clients can contain bearer tokens or signed
  download identifiers; the actual outbound request target is unchanged.
  ([#1419](https://github.com/praxis-proxy/praxis/pull/1419))

## [0.7.4] - 2026-10-12

### Added

- Named filter chains take a `conditions:` list that every filter in the chain
  inherits, ANDed with the filter's own conditions, wherever the chain is used
  (listeners, branch chains, outbound bindings).
  ([#1286](https://github.com/praxis-proxy/praxis/pull/1286))
- `access_log` takes an optional `template` that renders each record as one
  text line from `{field}` placeholders, such as
  `'{method} {path} {status} {duration_ms}ms'`. It can't be combined with
  `fields`. ([#1323](https://github.com/praxis-proxy/praxis/pull/1323))
- `access_log` takes an optional `sink` that writes records to stdout or to a
  file opened for append, as NDJSON (or the `template` line, if one is set),
  bypassing the tracing subscriber. Delivery is best effort: if the writer
  falls behind, records are dropped rather than blocking requests.
  ([#1324](https://github.com/praxis-proxy/praxis/pull/1324))
- `url_rewrite` has a `preserve_query_params_only` operation that keeps only
  the listed query parameters and drops the rest.
  ([#1339](https://github.com/praxis-proxy/praxis/pull/1339))
- With the `otel` feature and an OTLP exporter, Praxis continues a valid
  inbound W3C `traceparent` and exports a client span for each upstream
  attempt, so traces link across Praxis hops. The forwarded `traceparent` now
  names that client span instead of a synthetic hop ID.
  ([#1347](https://github.com/praxis-proxy/praxis/pull/1347))
- Filter conditions take `headers_present`, a list of header names that must
  all be present (any value), in both request and response conditions.
  ([#1348](https://github.com/praxis-proxy/praxis/pull/1348))
- Rust API: `praxis-proxy-filter` adds the `ClientResponseHeadersCommitted` and
  `StreamBodySuppressed` request extension markers, a typed
  `CalloutResponseTooLarge` error, and
  `FilteredSubrequestExecutor::for_callout_with_limits` for separate buffered
  and streaming callout limits.
  ([#1349](https://github.com/praxis-proxy/praxis/pull/1349))
- `router` routes accept an optional `hedge_policy` (`initial_requests`,
  `max_attempts`, `per_try_timeout_ms`, `budget_percent`), validated at load.
  The policy is parsed but, without the `hedged-requests` feature, every
  request still stays on one upstream.
  ([#1361](https://github.com/praxis-proxy/praxis/pull/1361))

### Changed

- **Breaking:** `/healthy`, `/ready` and `/metrics` moved off `admin.address`
  to their own listener, `admin.metrics_address`, which may bind a non-loopback
  address without `insecure_options.allow_public_admin`. Set it and move probes
  and scrapes there. The container image now exposes and health-checks port
  9902 instead of 9901.
  ([#1342](https://github.com/praxis-proxy/praxis/pull/1342))
- Config validation rejects an `admin.address` or `admin.metrics_address` that
  overlaps the other or a proxy listener.
  ([#1342](https://github.com/praxis-proxy/praxis/pull/1342))
- **Breaking:** Rust API: `ConditionMatch` and `ResponseConditionMatch` have a
  new public `headers_present` field, so struct literals need
  `headers_present: None`.
  ([#1348](https://github.com/praxis-proxy/praxis/pull/1348))

### Removed

- **Breaking:** Rust API: `praxis-proxy-protocol` drops
  `add_admin_endpoints_to_pingora_server` and
  `add_admin_endpoints_to_pingora_server_with_recorder`. Use
  `add_admin_api_to_pingora_server`,
  `add_health_endpoint_to_pingora_server_with_pipelines` and
  `add_prometheus_upkeep_to_pingora_server`.
  ([#1342](https://github.com/praxis-proxy/praxis/pull/1342))
- **Breaking:** Rust API: `praxis-proxy-filter` drops
  `set_policy_subrequest_connector` and
  `registered_policy_subrequest_connector`. Call
  `FilterRegistry::set_policy_connector` on the registry you build pipelines
  from. ([#1344](https://github.com/praxis-proxy/praxis/pull/1344))

### Fixed

- HTTP/1.1 responses with a body go out chunked when a response filter removes
  the upstream `Content-Length`. Before, they were delimited by closing the
  connection, so clients couldn't reuse it.
  ([#1284](https://github.com/praxis-proxy/praxis/pull/1284))
- A retry that moves to another endpoint keeps the SNI the first attempt took
  from the cluster authority or the client `Host`, instead of using the new
  endpoint's address (or no SNI at all for an IP endpoint).
  ([#1343](https://github.com/praxis-proxy/praxis/pull/1343))
- Policy filters built for two runtimes in one process no longer end up on
  each other's sub-request pool, admission limit and circuit breaker.
  ([#1344](https://github.com/praxis-proxy/praxis/pull/1344))
- A TLS cluster that reaches an IP endpoint without `tls.sni` now verifies it
  against the certificate's IP SAN; before, every request failed with a 502,
  verify on or off. `authority: { from: endpoint }` with IP endpoints no
  longer needs `allow_tls_without_sni`.
  ([#1345](https://github.com/praxis-proxy/praxis/pull/1345))
- Rust API: `Config::from_yaml` and `Config::validate` reject a bad
  `runtime.log_overrides` entry. Before, such a config loaded fine and failed
  later unless the caller ran the logging validators itself.
  ([#1346](https://github.com/praxis-proxy/praxis/pull/1346))
- Bodies buffered in `StreamBuffer` mode now hold memory in proportion to the
  payload. Before, lots of tiny chunks (small HTTP/2 DATA frames, say) could
  keep far more memory alive than the body limit allowed.
  ([#1351](https://github.com/praxis-proxy/praxis/pull/1351))

### Security

- `--dump` and the admin `/api/pipelines` view now redact credential-looking
  header matcher values (`authorization`, `x-session-id` and the like) in
  filter and chain conditions, and `--dump` redacts `credential_injection`
  values nested in `iterative_request_router` steps. Both used to print them
  as configured. ([#1286](https://github.com/praxis-proxy/praxis/pull/1286))

Releases 0.1.0 through 0.7.3 came out before this file existed; their notes
are on [GitHub Releases](https://github.com/praxis-proxy/praxis/releases).

[Unreleased]: https://github.com/praxis-proxy/praxis/compare/v0.9.0-beta...HEAD
[0.9.0-beta]: https://github.com/praxis-proxy/praxis/compare/v0.8.0...v0.9.0-beta
[0.8.0]: https://github.com/praxis-proxy/praxis/compare/v0.7.5...v0.8.0
[0.7.5]: https://github.com/praxis-proxy/praxis/compare/v0.7.4...v0.7.5
[0.7.4]: https://github.com/praxis-proxy/praxis/compare/v0.7.3...v0.7.4
