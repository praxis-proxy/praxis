# UDP proxy

The experimental `udp-proxy` feature forwards unicast datagrams through
either network backend. Cloudflare's `datagram-socket` crate provides UDP
I/O over Tokio. A DNS message, telemetry record or empty datagram traverses
the same opaque path. Backends see the proxy's address and ephemeral port.

## Flow and association lifetime

A client flow belongs to a listener and is identified by the client and
local socket addresses. On Linux wildcard listeners, the receiving interface
is also part of the flow, so packets arriving on different interfaces use
separate associations. The listener uses packet information to return each
reply from the IP the client contacted. A concrete bind gets its local
address from the socket.

In `per_session` mode the first packet selects a backend. The flow keeps
its connected upstream socket until idle expiry. The default cluster
strategy is weighted round robin. Use `consistent_hash: {}` to select by
canonical client IP across flows. Two client ports can hash to the same
backend and still have separate return sockets.

In `per_packet` mode every incoming packet selects against the current
pipeline. Each live flow keeps an association for each selected endpoint
until that association expires. Selecting the same endpoint after reload
reuses its socket. While the association is live, late or reordered replies
from different backends return to the same client. UDP provides best-effort
delivery. The proxy forwards complete datagrams and drops a message that
exceeds a size or resource limit.

## Operations

Successful forwarding in either direction refreshes the idle deadline. A
sender can use a collector that never responds. The listener caps flow count,
upstream sockets and queued bytes. Sustained server overload refuses new
associations with drop reason `overload`. Datagrams for established
associations can still flow. New flows see reloaded endpoints. Existing
per-session flows keep their selected peer, while per-packet flows select
from the new pool.
When a new endpoint needs another socket at capacity, its datagrams drop
until an existing association expires.
Restarting releases all flow state.

If a bound UDP socket cannot start on its I/O runtime, the server marks
itself unready and logs the listener name. On Windows with the Pingora
backend, stop the process before restarting it. That backend waits for
a console stop signal.

Add `udp_access_log` to a UDP chain for a structured summary at association
close. Inspect `praxis_udp_active_sessions`, `praxis_udp_active_associations`,
`praxis_udp_datagrams_total`, `praxis_udp_bytes_total` and
`praxis_udp_dropped_datagrams_total` to distinguish traffic, idle occupancy
and local drops. An upstream socket error can close an association without
discarding a datagram. Apply network ingress policy for private services. The
source-IP hash provides affinity and conveys no authenticated identity.

The [listener settings] give the defaults and limits. For a DNS resolver
that also needs TCP, configure a TCP listener on the same port as the
[UDP DNS example].

[listener settings]: ../operating/configuration.md#udp-listeners
[UDP DNS example]: ../../examples/configs/protocols/udp-dns.yaml
