# HTTP Correctness

A proxy has to enforce HTTP invariants that upstream servers and downstream
clients may not. Praxis prefers [Cloudflare]'s protocol implementations where
feasible, though its modular design allows swapping in others:

- For TCP, we rely on [Pingora]
- For HTTP/1 + HTTP/2, we rely on [Pingora]
- For QUIC + HTTP/3, we rely on [Quiche]

[Cloudflare]: https://cloudflare.com
[Pingora]: https://github.com/cloudflare/pingora
[Quiche]: https://github.com/cloudflare/quiche

## What Pingora Handles

The pinned renamed Pingora 0.11.4 fork handles these at the framework level:

- **Request smuggling**: Content-Length vs
  Transfer-Encoding validation per
  [RFC 9112](https://datatracker.ietf.org/doc/html/rfc9112).
  Invalid Content-Length headers are rejected. Request
  body draining before connection reuse.
- **Backpressure**: H2 flow control and bounded H1
  channels between upstream reader and downstream writer.
- **Connection pool safety**: connections are only pooled
  when requests complete cleanly. Unconsumed response
  bodies cause the connection to be discarded.

## What Praxis Handles

- **Hop-by-hop headers**: Pingora does not strip
  hop-by-hop headers on the H1-to-H1 path. Praxis
  strips `Connection`, `Keep-Alive`,
  `Transfer-Encoding`, `TE`, `Trailer`, `Upgrade`,
  and `Proxy-Authenticate`, plus any custom headers
  declared in the `Connection` header value.
  `Proxy-Authorization` is stripped on the request
  path only (it is request-specific per RFC 9110).
  Stripping is applied on both request
  (`upstream_request_filter`) and response
  (`response_filter`) paths per
  [RFC 9110 Section 7.6.1]. On the request path,
  inbound admission removes the fields the client
  nominates before any filter runs, so a client
  cannot use `Connection` to strip a header a filter
  injects, such as `Authorization`.
- **Host header validation**: The pinned Pingora parser
  rejects multiple `Host` fields on H1 and H2 ingress
  (400), even when their values match. Praxis also
  validates an already constructed header map and
  canonicalizes identical duplicates as a defensive
  fallback. Missing `Host` on HTTP/1.1 is rejected per
  [RFC 9112](https://datatracker.ietf.org/doc/html/rfc9112).
- **Request path normalization**: neither backend
  normalizes request paths. With the experimental
  `path-normalization` feature, a
  `path_normalization: canonical` listener rewrites
  each path to one canonical form before the filters
  run, and refuses with 400 a path it cannot give one
  (see [Request Path Normalization]). Other listeners
  forward the path as received.
- **Proxy headers**: Pingora adds no `X-Forwarded-For`,
  `X-Forwarded-Proto`, or similar headers. Praxis
  injects these with configurable trust boundaries
  via the `forwarded_headers` filter.
- **Reserved internal headers**: Praxis uses
  `x-praxis-*` and AI extension prefixes (`x-ext-protocol-*`,
  `x-ext-agent-*`, reserved for the `praxis-ai` package)
  for proxy-internal routing metadata (e.g.
  body-derived fields promoted to headers). These are
  rejected from client requests (400), stripped before
  forwarding to backends, and stripped from backend
  responses before reaching clients.
- **Retry safety**: GET, HEAD, OPTIONS, and QUERY are eligible for automatic
  retries under the configured policy. Other methods require
  `allow_non_idempotent`. Pingora can also retry transport errors it has
  already approved, such as an upstream HTTP/2 `REFUSED_STREAM`, even with
  policy retries disabled, if the replay guards pass and another attempt is
  available. Its separate `ReusedOnly` path requires a reused connection and
  an intact replay buffer, regardless of method. A fresh-connection EOF on
  that path is not retried. A truncated replay buffer is never retried.

[RFC 9110 Section 7.6.1]:https://datatracker.ietf.org/doc/html/rfc9110#section-7.6.1

## HTTP QUERY

Both network backends forward [RFC 10008] QUERY requests, body included, over
HTTP/1.1 and HTTP/2. QUERY takes the normal body path, so body filters and
configured hedging can request buffering as usual.

QUERY is safe and idempotent, so it gets automatic replay like GET, HEAD, and
OPTIONS, under the usual retry conditions, attempt and budget limits,
deadlines, and body replay limits. Replaying a consumed request body is
limited to 64 KiB; larger requests are still forwarded. Configured hedging on
Pingora also admits QUERY under its attempt and body limits.

The origin implements the query operation and validates its media type and
content. Praxis forwards the origin's `Accept-Query`, `Allow`, and redirect
responses, and adds no response cache for QUERY.

For browser use, add QUERY to the CORS `allow_methods` list and allow the
request's `Content-Type` header. The CSRF filter requires a trusted origin for
QUERY unless it is listed in `safe_methods`. See the
[HTTP QUERY example](../../examples/configs/traffic-management/http-query.yaml).

[RFC 10008]: https://datatracker.ietf.org/doc/html/rfc10008

## Related

- [Architecture Overview](overview.md)
- [Connection Lifecycle](connection-lifecycle.md)
- [RFC Conformance conventions](../developing/conventions.md#rfc-conformance)

[Request Path Normalization]: ../operating/configuration.md#request-path-normalization
