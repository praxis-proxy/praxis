# Pipeline Concepts

How YAML configuration becomes a running filter pipeline, and how filters
pass results to branch conditions. For design principles and protocol
adapters, see the [Architecture Overview](overview.md).

Compare the public and internal listeners in [`composed-chains.yaml`][composed]
to see how they share chains. For named rejoin targets, follow along with
[`branch-chains.yaml`][branches].

[composed]: ../../examples/configs/pipeline/composed-chains.yaml
[branches]: ../../examples/configs/pipeline/branch-chains.yaml

## Terminology

| Term | Definition |
|------|-----------|
| **Filter** | A set of hooks implementing `HttpFilter` or `TcpFilter`. |
| **Chain** | A named, reusable group of filters defined in YAML under `filter_chains`. Chains are a config-only concept. |
| **Pipeline** | The runtime execution list: a flat `Vec<PipelineFilter>` built by concatenating one or more chains. |
| **Branch** | A conditional diversion within a pipeline, triggered by a filter's result output. |

## The Two Meanings of "Name"

Branch conditions identify the filter that produced a result by type.
A named `rejoin` identifies one filter entry in the pipeline.

| Concept | Source | Example | Used by |
|---------|--------|---------|---------|
| Type name | `HttpFilter::name()` return value | `"guardrails"` | `on_result.filter` in branch conditions |
| Entry name | `name:` field on a filter entry | `name: routing` | `rejoin` targets in branch chains |

In `branch-chains.yaml`, the `router` filter has `name: routing`. The
`shortcut_to_routing` branch uses `rejoin: routing` to target that entry.

## How Chains Become a Pipeline

At startup, Praxis concatenates each listener's chains in the order listed.
In `branch-chains.yaml`, the `web` listener runs the filters in `preprocessing`
before those in `main`.

```text
filter_chains: [preprocessing, main]
        |
        |  resolve_pipelines()   (crates/server/src/pipelines.rs)
        v
FilterPipeline.filters = [
    cors, forwarded_headers, headers,                                    # preprocessing
    request_id, headers, headers, headers, headers, router, load_balancer # main
]
```

The `shortcut_to_routing` branch in `preprocessing` targets `routing` in
`main` because both chains share one pipeline. The jump requires the host
filter to emit the result `status: fast_path`. The example's `headers`
filter only adds `X-Preprocess`, so the branch stays inactive.

Each named rejoin target must be unique across all chains the listener
references. A second entry named `routing` would fail the build with
`rejoin target 'routing' is ambiguous`.

The construction sequence in `crates/server/src/pipelines.rs`:

1. Build a chain lookup table from `filter_chains`
2. For each listener, concatenate its chains into a
   flat `Vec<FilterEntry>`
3. Instantiate filters and resolve branch chains
   (`FilterPipeline::build_with_chains`)
4. Apply body limits, health registry, KV stores
5. Validate ordering (router before load balancer,
   cluster alignment, security filter placement)

## Filter Execution Order

Request filters run forward, from index 0 to N. Response filters run in
reverse, from N to 0. Only filters that ran in the request phase can run in
the response phase.

```text
Request:   [F0] -> [F1] -> [F2] -> [F3] -> upstream
Response:  [F0] <- [F1] <- [F2] <- [F3] <- upstream
```

An HTTP body can arrive in several chunks. For each chunk, the pipeline
calls eligible `on_request_body` hooks in forward order or `on_response_body`
hooks in reverse order. A hook can return `BodyDone` when it needs no more
data. The pipeline skips that filter for the remaining chunks of the attempt.
On retry, Pingora clears the request body completion marks before replaying
chunks. See [Body Buffering](body-buffering.md) for delivery modes.

[Life of a Request](life-of-a-request.md) walks through every step.

## Outbound HTTP chains

An HTTP filter that returns `Some` from `outbound_http_requirements` accepts
`outbound_chain`. [Outbound Chains](../operating/configuration.md#outbound-chains)
covers the config key and its load-time checks. The pipeline builder resolves
the chain once per filter instance.

During a filter hook, `ctx.outbound_http()` returns an owned handle to that
instance's chain, or `None` when the key is omitted. The handle runs the chain
once per logical callout, retries included, and takes an explicit set of
request extensions. A validated URL or staged cluster stays pinned. A custom
filter that answers callouts locally through `FilterAction::Reject` declares
`answers_outbound_requests`, as `static_response` does.

A filter that sets `requires_streaming` gets upstream responses incrementally
by default and can choose buffered or streaming delivery for each exchange.
The client reports response-size overflow separately from an upstream HTTP
error.

The [CloudEvents outbound chain example](../../examples/configs/observability/cloud-events-outbound-chain.yaml)
sets a header on delivery requests from one publisher instance and observes
the delivery status from inside that outbound chain.

## Outbound callout completion

Filters in a bound outbound callout chain can observe request completion.
Iterative request router steps are continuations of the listener request and
reject completion observers. The callout executor
dispatches completion once for the logical callout, after all retry attempts.
For a streaming response, the body owns the child context until the caller
reaches EOF, receives a terminal error, cancels, or drops the body.

Completion reports the status the caller received, including a synthesized
gateway response. A failure after headers keeps that status. An error or
cancellation that returns no HTTP response reports zero. Response conditions
use the outbound chain's own response evidence and the same dispatcher as
listener requests. Nested calls each have their own completion scope.

## Filter Results

Filters report outcomes without knowing about branches: a filter writes
key-value pairs to a `FilterResultSet`, and branch conditions read them.

**Lifecycle:**

1. A filter creates a `FilterResultSet`, sets
   key-value pairs, and inserts it into
   `ctx.filter_results` under its type name
2. After the filter runs, branch conditions check
   these results
3. Results are **cleared** after branch evaluation;
   they do not persist to later filters

Results are keyed by the filter's type name (from `HttpFilter::name()`), so
two instances of the same filter type in a pipeline share one key. Keys are
1-64 bytes (alphanumeric, `_`, `-`); values are 0-256 bytes (no control
characters except tab). The guardrails filter writes its result like this:

```rust
let mut rs = FilterResultSet::new();
rs.set("status", "blocked")?;
ctx.filter_results.insert("guardrails", rs);
```

For how branch conditions use these results, see
[Branch Chains](../filters/branch-chains.md).

## Conditions

Three condition systems gate filter execution at
different phases:

| System | Phase | Config field | Matches against |
|--------|-------|-------------|----------------|
| `conditions` (`when`/`unless`) | Request | `conditions:` on filter entry | Path, method, headers |
| `response_conditions` | Response | `response_conditions:` on filter entry | Response status, headers |
| `on_result` | After filter, before next | `on_result:` on branch chain | Filter result key-value pairs |

A filter can have both request and response conditions; they are
independent. A named chain can also declare `conditions:` that every filter
in it inherits; see
[Inherited Chain Conditions](../filters/README.md#inherited-chain-conditions).
Condition syntax is in
[Conditional Execution](../filters/README.md#conditional-execution).

### Body-phase conditions in StreamBuffer mode

When the planner selects `BodyMode::StreamBuffer`, body hooks run in
pre-read, before the request phase. There, a body filter's
`conditions.headers` are evaluated against the *effective* request headers:
the original request overlaid with headers that earlier pre-read filters
promoted from the body (in prior passes and earlier in the same pass).

So `json_body_field` can promote a body field to a header and a later body
filter can be gated on it with `conditions.headers`. The promoter must come
first in the chain. If two pre-read filters promote different values to one
conditioned header, evaluation fails closed with a 500.

For the body-phase and request-phase decisions to agree, the gate header must
be absent from the original request. Use a reserved `x-praxis-*` name:
clients cannot supply reserved headers (they are rejected at ingress), so the
gate reflects the promoted body value and cannot be spoofed. Gating a
security filter deliberately bypasses it for non-matching requests, so it
needs `insecure_options.skip_pipeline_checks.conditional_security`. See
[`examples/configs/security/guardrails-per-model.yaml`](../../examples/configs/security/guardrails-per-model.yaml).

## Dynamic Reload

A changed config file rebuilds every pipeline and swaps it in atomically;
in-flight requests finish on the old one. The mechanism is in
[Overview](overview.md#dynamic-configuration-reload), and what reloads or
needs a restart is in
[Dynamic Configuration Reload](../operating/configuration.md#dynamic-configuration-reload).

## Related

- [Life of a Request](life-of-a-request.md):
  step-by-step request walkthrough
- [Branch Chains](../filters/branch-chains.md):
  conditional branching in pipelines
- [Upstream Binding](upstream-binding.md):
  pinning a logical cluster across a request
- [Connection Lifecycle](connection-lifecycle.md):
  Pingora-level HTTP and TCP flow
- [Filter System](../filters/README.md):
  traits, context, body access
- [Crate Layout](crate-layout.md):
  workspace structure and module tree
