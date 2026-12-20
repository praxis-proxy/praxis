# Life of a Request

How one HTTP request moves through Praxis, from accept to response.

## Overview

1. Pingora accepts the TCP connection and Praxis
   resolves TLS certificates via SNI.
2. The listener's protocol type determines the
   handler (HTTP or TCP).
3. The handler loads a pipeline snapshot from
   `ArcSwap`, pinned for this request's lifetime.
4. The handler selects a body mode for this request and runs request-head
   hooks. If the initial mode is `StreamBuffer`, it pre-reads the body
   before `on_request`.
5. The pipeline checks conditions, runs `on_request` and evaluates branches
   in forward order. During this step, `router` sets `ctx.cluster` and
   `load_balancer` sets `ctx.upstream`.
6. Pingora connects to the upstream. Praxis strips hop-by-hop headers and
   adds proxy headers before forwarding the request.
7. The handler forwards the pre-read body or runs eligible request body
   hooks in forward order as chunks arrive.
8. Response filters execute in reverse (index N to
   0), processing only filters that ran during the
   request phase.
9. Response body chunks pass through body filters
   in reverse order.
10. Pingora sends the response to the client and
    returns the upstream connection to the pool.

Operators can stop here. The sections below are for contributors and filter
authors. [Pingora Handler Lifecycle](pingora-handler-lifecycle.md) has the
hook-by-hook detail.

## Accept, Protocol, and Pipeline Snapshot

If the listener has TLS, Praxis picks the certificate by SNI with
`ReloadableCertResolver`, which hot-reloads through `ArcSwap`
(`crates/tls/src/sni.rs`, `crates/tls/src/reload.rs`).

The listener's `protocol` field (default: `http`) selects the adapter. Each
adapter implements the `Protocol` trait (`crates/protocol/src/lib.rs`) and
turns Pingora callbacks into pipeline calls. HTTP listeners go to the
Pingora HTTP handler (`crates/protocol/src/http/pingora/handler/`) and TCP
listeners to the Pingora TCP handler. An HTTP listener supports both HTTP and
TCP filters; a TCP listener supports only TCP filters.

The adapter loads the current pipeline from `Arc<ArcSwap<FilterPipeline>>`
through `ListenerPipelines::get()` (`crates/protocol/src/pipelines.rs`). The
`load()` call returns an `Arc` guard pinned for the request's lifetime, so a
reload (`crates/server/src/reload.rs`) never changes the pipeline under a
running request. See
[Dynamic Configuration Reload](overview.md#dynamic-configuration-reload).

## Request Filter Execution

The pipeline executor (`crates/filter/src/pipeline/http.rs`)
runs a while-loop over the flat filter list:

```text
idx = 0
while idx < filters.len():
    check conditions → skip if unmet
    run on_request
    evaluate branches → adjust idx
```

For each filter:

1. **Condition check**: `when` and `unless` conditions are evaluated against
   the request (path, method, headers). If they are unmet, the filter is
   skipped.
2. **`on_request`**: the filter may set `ctx.cluster` (router), set
   `ctx.upstream` (load balancer), write filter results, inject headers, or
   reject the request.
3. **Branch evaluation** checks `branch_chains` in order. Each branch can
   match the filter's results with `on_result` or omit it to run
   unconditionally. After a matching `rejoin: next` branch completes, the
   pipeline checks the remaining branches on that filter.

The YAML [rejoin point](../filters/branch-chains.md#rejoin-points) determines
the internal `BranchOutcome` when a branch finishes normally.

| YAML `rejoin` | Rust outcome | Effect on the request loop |
|---------------|--------------|----------------------------|
| `next` (default) | `Continue` | Advance after checking all branches |
| Later entry name | `SkipTo(target)` | Jump to that filter |
| Current or earlier entry name | `ReEnter(target)` | Loop back to that filter |
| `terminal` or `client` | `Terminal` | Stop the parent pipeline |

If no branch matches, the outcome is also `Continue`. A loop requires
`max_iterations`. Once the limit is reached, the pipeline skips that branch.
For `Terminal`, the top-level pipeline forwards the request if evaluating
branches on that host filter produced a new upstream selection. An earlier
matching `rejoin: next` branch on the same host can supply that selection.
Without a new selection, the pipeline returns 500.

A branch filter can reject the request (`Reject`) or answer it directly
(`TerminalResponse` or `StreamingTerminalResponse`) before the rejoin point.
The pipeline clears filter results before moving to another filter.

## Request Body Processing

Before reading the body, the handler selects a delivery mode for each
request. `request_body_mode_for(&request)` excludes filters whose conditions
rule them out based on the original method or path. The pipeline's static
`BodyCapabilities` supply the initial response mode. Filters can raise either
mode at runtime. See
[Request-specific planning][planning].

[planning]: body-buffering.md#request-specific-planning

When the planner selects `StreamBuffer`, request body hooks run in forward
order during the pre-read. A later `SkipTo` cannot undo those calls. The
handler forwards the buffered body without repeating those hooks. If
`on_request` raises the mode to `StreamBuffer`, the handler buffers the
body during upload instead. For streaming requests, body hooks run as
chunks arrive after `on_request`.

Returning `BodyDone` marks the filter complete for the current attempt.
Pingora clears that mark on retry, so the hook can run again on replayed
chunks. `SizeLimit` enforces a byte ceiling even when no filter needs body
access.

## Upstream Selection and Request

The `router` filter matches path, host, and headers against its routes and
sets `ctx.cluster`. The `load_balancer` filter picks an endpoint from that
cluster (round-robin, least connections, P2C, consistent hash) and sets
`ctx.upstream`. The adapter builds an `HttpPeer` from `ctx.upstream`.

Pingora connects to the upstream or reuses a pooled connection. Before
sending:

1. Hop-by-hop headers are stripped (with conditional
   preservation for upgrade requests like WebSocket)
2. `Host` header is validated
3. `X-Forwarded-For`, `X-Forwarded-Proto`, and
   `X-Forwarded-Host` are injected (if the
   `forwarded_headers` filter ran)
4. Reserved internal headers (`x-praxis-*`) are
   stripped

Retries of idempotent failures follow the cluster's retry configuration.
See `crates/protocol/src/http/pingora/handler/upstream_peer.rs`.

## Response Processing

Response filters run in **reverse order**, and only those that ran in the
request phase. A filter skipped by a condition or by `SkipTo` is also
skipped in the response phase and in both body phases. The exception is a
`StreamBuffer` pre-read: it runs the request-body hooks before the request
phase, so a filter that `SkipTo` later skips may already have read or rejected
the body. Each `on_response`
gets the upstream response headers and can change them or reject the
response. `response_conditions` on the filter entry can gate it further on
response status or headers (`crates/filter/src/pipeline/http.rs`).

Response body filters also run in reverse, with the same `BodyMode` logic
as the request body and the same `BodyDone` skipping. Response body hooks
can await; [Response Body Hooks](payload-processing.md#response-body-hooks)
covers their timeouts, cancellation, and what they can change once the
response head is sent.

Pingora then sends the response, returns the upstream connection to the
pool, and the request's `Arc` guard on the pipeline snapshot is released.

## What Can Go Wrong

| Scenario | What happens |
|----------|-------------|
| Filter returns `Reject` | Pipeline stops; error response sent to client |
| Filter returns an error | Behavior depends on `failure_mode`: `closed` aborts, `open` logs and continues |
| No cluster set | 502 Bad Gateway (no router matched) |
| Upstream unreachable | Retry if idempotent, else 502 |
| Body exceeds size limit | 413 Payload Too Large |
| Pipeline validation fails at startup | Server refuses to start (unless `skip_pipeline_validation` is set) |

For production hardening, see
[Security Hardening](../operating/security-hardening.md).

## Related

- [Pipeline Concepts](pipeline-concepts.md):
  mental model for chains, pipelines, naming
- [Connection Lifecycle](connection-lifecycle.md):
  Pingora-level sequence diagrams
- [Payload Processing](payload-processing.md):
  body access, StreamBuffer, conditions
- [Filter System](../filters/README.md):
  HttpFilter/TcpFilter traits, context fields
- [Branch Chains](../filters/branch-chains.md):
  conditional branching in pipelines
