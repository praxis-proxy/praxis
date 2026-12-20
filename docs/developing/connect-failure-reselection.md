# Replace a destination after a connection failure

An embedded router can install a `ConnectFailureHandlerHandle` in
`HttpFilterContext::extensions` while selecting a direct upstream. Enable
`connect-failure-reselection` on `praxis-proxy` or `praxis-proxy-protocol`.
The feature is experimental, off by default, and implemented by the Pingora
adapter. It does not rerun the request pipeline.

The adapter calls `ConnectFailureHandler::reselect` after a connection fails
and the existing retry policy admits another attempt. DNS-address fallback
within that endpoint happens first. The callback receives the selected request,
failed cluster and transport, and admitted retry number. Return:

- `Ok(Some(target))` to replace the application destination.
- `Ok(None)` to keep the normal transport retry.
- `Err(error)` to abort the request.

The handle is consumed on its first invocation. A failed backup can use the
remaining transport retries, but cannot trigger another application selection.
Configured connection and HTTP-status retries retain that backup transport.
The original retry count, policy, admission budget and request deadline persist;
reselection does not create a fresh retry budget. The originating cluster's
admission lease remains held until request completion. Passive health records
the failed dial against the registered primary endpoint before the handoff.
When the cluster changes, its circuit breaker records that failure too.
The backup response cannot change those results.

A backup that has a load balancer with `max_connections` in the pinned
pipeline must also have an available slot. The adapter reserves it through
request completion or cancellation. It refuses the handoff when the backup
is full or several load balancers declare separate limits for that name.
The callback must still check admission for external destinations and
circuit breakers, which the adapter does not run again.

`ConnectFailureTarget` supplies the replacement cluster and full `Upstream`,
including TLS, authority, connection settings and base path. Call
`target.set_application(&cluster.http)` when the backup declares application
metadata. Otherwise the handoff clears the previous protocol, provider and
input modalities before response filters run. Old endpoint
selection and SNI state are discarded. Its header removals run before its
replacement headers; both the replay source and the response-phase request
snapshot receive the change. A supplied `rewritten_path` replaces the earlier
path rewrite; omitting it preserves earlier query-credential sanitization.
Request bodies are replayed unchanged and framing header changes are rejected.

The installing router must check the backup's authorization, admission and
application compatibility. It must decline a request whose stored state exists
only at the original destination.

The callback proposes a destination. Validation or a competing claim on the
last slot can still prevent installation. A distinct replacement cluster name
in `on_response` confirms installation, even if the dial failed. Commit affinity,
stored-state IDs and response attribution only when the replacement also
returns an upstream response. Discard provisional changes on cancellation,
failure or an absent `ctx.response_header`. If both destinations share a cluster
name, use a transport observation to identify the dial. The adapter sends no
separate commit or rollback notification.

For an endpoint in the pinned pipeline's health registry, passive feedback follows
the replacement once its own upstream attempt starts. A managed endpoint with
the same cluster and address also counts the retry in `least_connections` and
`p2c` selection until request cleanup, even without a cluster connection limit.

The hook never runs for HTTP responses or read/write failures, or after an
upstream forwarding marker exists. Bound application routing, selected-upstream
adapted bodies and hedged requests cannot change destinations through this API.
POST requires the existing `allow_non_idempotent` retry opt-in, even when the
connection failure proves the upstream received no HTTP request.

## Run the example

The [embedded example] registers a custom direct router. Its [configuration]
selects port 8081 first and port 8082 as a compatible backup. Start an HTTP backend
on port 8082 and leave port 8081 closed, then run:

```console
cargo run -p praxis-proxy --no-default-features --features pingora,connect-failure-reselection --example connect_failure
curl -i --data 'hello' http://127.0.0.1:8080/
```

The response carries `x-example-cluster: backup`. The example removes the
primary's Authorization header and adds a destination header before forwarding.
Its loopback plaintext addresses are for local testing; an embedding distribution
must build each destination's trust configuration explicitly.

[embedded example]: ../../crates/server/examples/connect_failure.rs
[configuration]: ../../examples/configs/traffic-management/connect-failure-reselection.yaml
