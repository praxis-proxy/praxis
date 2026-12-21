# WebSocket Handling

Praxis can pass through an HTTP/1.1 WebSocket handshake on the Pingora
backend. After a valid `101 Switching Protocols` response, Pingora forwards
WebSocket bytes as an opaque bidirectional tunnel, and HTTP body hooks do not
see WebSocket frames. The [WebSocket example](../../examples/configs/protocols/websocket.yaml)
is a complete Pingora configuration with a functional bidirectional test.

## Listener admission policy

With `upgrade_policy` omitted, Pingora's existing behavior applies to a valid
WebSocket handshake, and offers of only other protocols continue as ordinary
HTTP requests with the upgrade headers stripped. To make the choice explicit,
configure a listener policy:

```yaml
listeners:
  - name: public
    address: "0.0.0.0:8080"
    protocol: http
    upgrade_policy:
      default: deny
      protocols:
        websocket: passthrough
    filter_chains: [main]
```

An explicit policy defaults to `deny`, and a protocol rule overrides that
fallback. `passthrough` is supported only for `websocket` on Pingora; a
passthrough rule for another protocol is a configuration error. Protocol
names are case-insensitive, and duplicates after normalization are rejected.
HTTP upgrade policy is not valid on a TCP listener.

The Hyper backend does not support upgrades. It rejects WebSocket handshake
requests, and startup fails if its listener policy permits WebSocket
passthrough. An explicit deny policy is valid on Hyper.

## Required HTTP body processing

A Rust `HttpFilter` declares body access and whether that processing is
required:

```rust
fn request_body_access(&self) -> BodyAccess {
    BodyAccess::ReadOnly(BodyRequirement::Required)
}
```

Use `Required` when the filter's configured job cannot be skipped, and
`Optional` for best-effort body observation. The declaration applies to the
filter's selected request path, including the body phases it declares; an
inactive condition or branch does not block an upgrade. An unconditional
required body declaration on the selected path gives an otherwise permitted
WebSocket request a local `403` before Praxis contacts the upstream, and
listener permission cannot override it. Required response-body work with a
response condition is evaluated against the filtered response: a matching
condition on a final 101 fails the handshake with 502.

Audit request conditions as well as body requirements. A WebSocket handshake
is a `GET`, so a filter conditioned on `methods: [POST]` is not selected for
it, and its `Required` declaration does not block the upgrade. To deny
upgrades on a listener, use its `upgrade_policy`. For a body filter's
required processing to cover WebSocket handshakes, its conditions must select
`GET` requests.

This protects processing of the HTTP handshake request only. After an
accepted `101`, body hooks stay out of the lifecycle because WebSocket frames
are not HTTP bodies. Message-aware policy, accounting, or transformation
needs a managed WebSocket implementation.

Custom filters must add an explicit `BodyRequirement::Optional` or
`BodyRequirement::Required` to every `BodyAccess::ReadOnly` and
`BodyAccess::ReadWrite` declaration; `BodyAccess::None` remains the default.
See the [CHANGELOG](../../CHANGELOG.md) for this breaking change.

## Handshake validation and limits

Praxis accepts one valid HTTP/1.1 `websocket` offer using WebSocket version
13. Before committing the upgrade it validates the client key, the upstream
`Sec-WebSocket-Accept` response, the selected subprotocol, and the selected
extension names. Endpoints negotiate extension parameters, and filters must
preserve the negotiated subprotocol and extensions.

| Failure | Status |
| ------- | ------ |
| Malformed handshake | `400` |
| Denied WebSocket offer, or mixed WebSocket protocol offer | `403` |
| Unsolicited or invalid upstream `101` | `502` |

General `CONNECT`, HTTP/2 extended CONNECT, multiple Upgrade protocols, and
non-WebSocket upgrade passthrough are not supported. Ordinary HTTP/1.1 and
HTTP/2 requests go through the normal filter pipeline.

## Reserving a path in an embedded Pingora application

With the protocol crate's experimental `managed-websocket` feature, a
claim-capable top-level HTTP filter may return a configured exact path from
`HttpFilter::managed_websocket_path`. For example, reserving `/v1/responses`
makes Praxis check the GET handshake before request filters run. A malformed
handshake receives a local error before authentication or rate-limit filters see
it. A valid handshake runs through request policy before Praxis offers it to
the owner. The query string does not affect the match. POST on the same path
follows the ordinary HTTP pipeline. A terminal HTTP filter response keeps its original status. If the
pipeline continues, Praxis returns 403 when filters rewrite the target, skip
the owner, or the owner declines. Exclude the reserved GET from path rewrites.
Pipeline construction rejects duplicate paths, branch-local reservations,
and owners configured with `failure_mode: open`.

### Managed session limits

`upgrade_policy.managed_websocket` sets the time limits for managed sessions
on a listener:

```yaml
upgrade_policy:
  protocols:
    websocket: passthrough
  managed_websocket:
    session_timeout_secs: 1800
    operation_timeout_secs: 60
```

| Key | Default | Range |
| --- | ------- | ----- |
| `session_timeout_secs` | `3600` | 1 to 3600 |
| `operation_timeout_secs` | `300` | 1 to 300 |

The session limit covers the whole session, starting when Praxis offers the
handshake to the filter. The operation limit covers one application operation,
including delivery to the client.

Without the `managed-websocket` feature, the limits have no effect. With it,
a filter must decide within the session limit even on an unreserved path.
If the decision expires, Praxis returns `503` before trying another filter
or forwarding the upgrade. Once an upgrade passes through to an upstream,
these limits no longer apply. A reload changes limits for new sessions only.

An application calls `ManagedWebSocketContext::operation_deadline` once when
an operation starts and uses that deadline for dispatch, streaming, and
delivery. Pass it to `io.send_until(message, deadline)`. The relay discards
expired queued messages and closes the transport if a frame times out during
a write. Session expiry caps the deadline. `session_deadline` returns the expiry itself.
When racing an operation against `closed`, check `closed` first: both can
become ready at expiry.

If the session expires before the handshake write starts, Praxis returns
`503`. If the write itself stalls until expiry, Praxis closes the connection.
A partial `101` response cannot be replaced.

At session expiry or gateway shutdown, Praxis sends the client a Close frame
with code 1001, stops message I/O, and resolves
`ManagedWebSocketContext::closed`. The application then has 5 seconds to cancel
its upstream work and return before Praxis drops it. The same interval applies
when the client disconnects or the connection fails. At shutdown it starts on
SIGTERM, and the process [grace period](configuration.md#graceful-shutdown) can
end it sooner.

### Filtered HTTP callouts

With chain binding enabled, a managed WebSocket application can use
`ManagedWebSocketContext::send_http` to dispatch an operation through the
claiming filter's configured outbound HTTP chain. Declare streaming support
on that filter and configure the chain to select the destination. Supply
finite body budgets and the operation's deadline. `send_http` caps a later
deadline at the listener's limits.

Consume the filtered response incrementally. Race body reads and WebSocket
sends against both the operation deadline and
`ManagedWebSocketContext::closed`. Dropping an in-flight call or the response
body ends its ownership of the upstream exchange.
