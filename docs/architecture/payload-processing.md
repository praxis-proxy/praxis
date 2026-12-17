# Payload Processing

Filters declare body needs at construction time through
`request_body_access()`, `response_body_access()`, and the matching
`*_body_mode()` methods. The pipeline computes the aggregate
`BodyCapabilities` at build time so the protocol layer knows whether to buffer
or stream.

```mermaid
flowchart TD
    FA["Filter A: BodyAccess::None"] --> Caps
    FB["Filter B: ReadOnly + Stream"] --> Caps
    FC["Filter C: ReadOnly + StreamBuffer"] --> Caps

    Caps["BodyCapabilities\nneeds_request_body: true\nrequest_body_mode: StreamBuffer"]

    Caps --> |"accumulate + deliver each chunk"| Proto["Protocol Layer"]
    Proto --> |"on Release or EOS: forward buffer"| Upstream
```

Two delivery modes matter to filters:

- **Stream**: chunks flow through filters as they arrive. Low latency, low
  memory.
- **StreamBuffer**: chunks reach filters as they arrive but are held in a
  buffer, not forwarded, until a filter returns `FilterAction::Release` or
  end-of-stream; later chunks then stream. A request body is instead pre-read
  to end-of-stream during the request phase, before upstream selection, so
  body filters can influence routing; `Release` doesn't end that buffering,
  and the pre-read body is forwarded once the upstream connection is
  established. This supports protocol parsing, body-based
  routing, content scanning, and payload inspection, and
  [praxis-ai][ai-overview] builds its AI request classification on it.

[ai-overview]: https://github.com/praxis-proxy/ai/blob/main/docs/overview.md

Precedence is `StreamBuffer` > `SizeLimit` > `Stream`: one filter requesting
`StreamBuffer` makes the pipeline buffer. Global
`body_limits.max_request_bytes` / `body_limits.max_response_bytes` (10 MiB by
default) cap transfers, and buffered bodies also obey
`body_limits.max_buffer_bytes` (64 MiB by default) and the filters' merged
`max_bytes`, which is the largest value any filter declares. An oversized
request returns 413; an oversized response is aborted if headers were already
sent. Removing the transfer limit requires
`insecure_options.allow_unbounded_body`, and buffering stays clamped to the
cap. When no filter requests body access, the pipeline counts bytes in
`SizeLimit` mode; an explicitly declared `Stream` mode stays streaming.

Mode merging, `BodyBuffer`, and how the limits layer are in
[Body Buffering and StreamBuffer](body-buffering.md).

## Response Body Hooks

`on_response_body` is an `async fn`, like `on_request_body`;
`on_response_trailers` is a plain `fn`. When the upstream sends trailers and a
filter reads them, the end-of-stream `on_response_body` call runs first, with
`ResponseTrailersPending` in `ctx.extensions`, so a filter such as `grpc_web`
can leave its final output to the trailer hook. The marker is removed when
that call returns, unwinds, or is cancelled. Both backends follow the rules
below.

**Commit point.** The response head is written once the hooks for chunks
already at hand have run: on Pingora, chunks queued behind the head; on
hyper, a first chunk that arrives within 10 ms of the head. Those hooks, and
the end-of-stream call of a response that ended at its head, can still
replace the response: `Reject` or an error becomes an error response. A slow
hook on such a chunk delays the head for as long as it runs; Praxis does not
wait for later chunks or a body verdict. After the head is written, the
status and headers are fixed. A hook can still hold back chunks, and can
change their length or append bytes at end of stream (an SSE error event,
say) when a filter removed `Content-Length` in `on_response`; Praxis then
frames an HTTP/1.1 response as chunked. `Reject` or an error that
`failure_mode` does not absorb aborts the response.

**Timeouts.** The proxy path puts no timeout on a response body hook, so a
filter that awaits I/O bounds the wait itself; `policy` allows twice
`engine_settings.plugin_timeout`
([Configuration Notes](../filters/http/security/policy.md#configuration-notes)).
In an `iterative_request_router` step or a callout, the step deadline bounds
each body pass. A pass that times out or returns after the deadline has its
output and download charges discarded. In a streamed step, a mid-stream
timeout ends the step like an upstream read deadline and is recorded as
`deadline_exceeded`. The recovery pass that follows has no bound only when
the step deadline itself ended the stream.

**Client close.** A waiting hook is cancelled when the client resets the
HTTP/2 stream or closes the connection: its future is dropped at the pending
`.await`, its pending download allowance is refunded, the request is recorded
as ended by the client, and the upstream is not retried. HTTP/2 resets are
seen at once, even during a full-duplex upload. On HTTP/1.x, Pingora sees a
close only once the request body has been read in full, and hyper only when a
write fails. Hooks that hyper runs before the head is written are not
cancelled. A client that only closes its write side still gets a terminal
response. Pipelines without response body hooks, and upgraded connections,
skip the check.

**Backpressure.** While a hook waits, the proxy reads no more of the upstream
body, so TCP flow control slows the upstream instead of Praxis buffering.
On Pingora the same loop forwards the request body, so a full-duplex upload
pauses too.

## Filter Condition System

Each `FilterEntry` carries optional `conditions` (request phase) and
`response_conditions` (response phase). A `when` runs the filter only if its
predicate matches; an `unless` skips it if the predicate matches.

Request conditions gate `on_request` and the body hooks; response conditions
gate only `on_response` and the response body hooks. The predicates and how
they combine are in
[Conditional Execution](../filters/README.md#conditional-execution).

## Related

- [Architecture Overview](overview.md)
- [Connection Lifecycle](connection-lifecycle.md)
- [Filter System](../filters/README.md)
