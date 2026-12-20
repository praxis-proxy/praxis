# Cluster-backed gRPC clients

For filter authors calling a configured gRPC service. Enable the experimental
`cluster-grpc` feature on `praxis-filter`. This library API works alongside
either proxy backend; it does not register a new built-in filter.

Resolve a cluster in the chain-binding factory, and keep one `GrpcCluster`
per filter instance. At request time, prepare one service per RPC:

```rust,ignore
let rpc = GrpcCluster::new(binding.cluster("processor")?)?;

// In the filter's request hook:
let service = rpc.prepare(ctx)?;
let mut client = ExternalProcessorClient::new(service);
let response = client.process(messages).await?;
```

Use the generated client's `new`, not a `tonic::transport::Channel` builder.
Tonic accepts this Tower service and retains its own message codecs, limits,
compression and status handling. Keep both sending and receiving incremental.
Enforce a local deadline around the entire RPC, including response consumption;
setting only `grpc-timeout` metadata asks the server to enforce a deadline and
does not install a local timer in this transport.

## Supported cluster policy

- Set `http.version: h2`. Plaintext uses prior-knowledge HTTP/2; TLS requires
  ALPN `h2` and cannot fall back to HTTP/1.1 or plaintext.
- Use the existing `tls.ca`, `tls.sni` and `tls.client_cert` fields for private
  trust and mTLS. Verification is required when TLS is configured. Without
  `tls.ca`, this connector uses the runtime `upstream_ca_file` captured from
  the filter context; a cluster CA takes precedence. It uses system roots only
  when neither is configured. Cluster TLS files are cached when the cluster is
  resolved; rebuild the pipeline to rotate a cluster CA or client identity.
  `runtime.upstream_ca_file` is startup-only, so changing its path or contents
  requires a process restart.
- Authority comes from `http.authority` or the selected endpoint. TLS identity
  comes from explicit `tls.sni`, configured authority, or the endpoint. The
  triggering request's `Host` and URI cannot choose either identity.
- DNS addresses pass Core's existing upstream checks on every RPC, before
  pool lookup. `trusted_private_endpoints` permits listed service hostnames to
  reach RFC1918/ULA addresses, but not loopback, link-local or cloud metadata.
  Explicit IP endpoints retain Core's operator-configured-address behavior;
  metadata literals are rejected at cluster resolution.
- `connection_timeout_ms` bounds TCP setup. `total_connection_timeout_ms`
  bounds setup, including DNS and the wait for runtime admission.
  `idle_timeout_ms` governs idle pooled connections, not a live RPC.
- Selection uses the shared `ClusterRef` strategy, health, slow start and
  admission. Existing all-unhealthy panic mode still applies. An RPC never
  changes endpoint mid-stream. Both stream halves hold the selection until
  completion or cancellation, including `max_connections` admission.
- In a filter context with a subrequest client, each dispatched RPC also
  holds one `runtime.subrequest_max_connections` slot until both halves
  finish. HTTP callouts and RPCs share that ceiling.
- When `runtime.subrequest_circuit_breaker` is configured, HTTP callouts
  and RPCs share the circuit for the same resolved address and TLS server
  name. An open circuit refuses either call before dialing. Valid response
  headers close a recovering circuit even while the RPC streams. Cancelling a
  probe before headers leaves the circuit half-open until the probe timeout,
  without recording a transport failure.

Unsupported settings fail construction: `http.base_path`, read/write timeouts,
`tls.verify: false`, and explicit retry policies other than `max_retries: 0`.
No RPC is replayed, including a refused stream or failed connection. Start a
new RPC to select again.

For a reset before response headers, the transport preserves Hyper's error
source. With its default features, Tonic 0.14.9 maps `REFUSED_STREAM` to
`Unavailable`, `CANCEL` to `Cancelled`, and `INTERNAL_ERROR` to `Internal`.
Tonic requires its `server` feature for this mapping even on clients. With
only `channel` and `codegen` enabled, all three resets return `Unknown`.

Each active RPC reserves one HTTP/2 connection. A cleanly completed connection
is pooled only when the request carried `END_STREAM` in its initial headers;
the exclusive pool may retain more than one such idle connection for a peer.
Every initially open upload, including one that later ends without DATA, closes
its connection: Hyper does not expose proof that h2's last socket write drained,
so reuse could let cancellation abort an earlier upload. Concurrent RPCs never
multiplex. Multiplexed duplex cancellation and write-drain observation require
transport support beyond the current Hyper API.

Transport errors count toward passive health when the endpoint was contacted;
clean response completion, including trailers-only status in the initial
headers, counts as transport success. gRPC application status codes are not
endpoint-health signals. DNS/policy refusal and caller
cancellation do not penalize endpoint health. Active probes remain separate:
this API does not add TLS support to the existing gRPC health probe.

## Security boundary

This API opens a gRPC transport; it does **not** execute an outbound HTTP
filter chain, inject HTTP credentials, or inherit a downstream request's
headers. A consuming filter must reject an incompatible outbound-chain setting
instead of silently bypassing it. Generic HTTP callouts continue to use
`FilteredSubrequestExecutor`. A service that needs gRPC metadata credentials
needs a separate, explicit policy integration.

See the executable [embedded-filter example][example]. Its test registers the
example filter; the stock proxy cannot run that filter without the embedder.
For Praxis AI EPP, worker selection and ext-proc message processing remain in
AI; replace its transport client separately after the Core API is accepted.

[example]: ../../examples/configs/protocols/cluster-grpc-callout.yaml
