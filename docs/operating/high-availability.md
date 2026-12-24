# High availability on Kubernetes

Run at least two Praxis pods behind a Service. Spread them across nodes and,
where possible, zones. Keep enough [capacity](capacity-planning.md) to serve
traffic while one pod is down.

For a Deployment you manage with two replicas, use a rolling update with
`maxUnavailable: 0` and `maxSurge: 1`. Leave room to schedule the extra pod.
Set `maxUnavailable: 1` on a matching PodDisruptionBudget to limit voluntary
evictions during node drains.

The [Praxis operator walkthrough][gateway] creates a Gateway with one proxy
replica by default. To run two, add this annotation to the Gateway. The
operator sets the rolling update strategy and creates a PodDisruptionBudget
with `minAvailable: 1`. Avoid adding a second budget for the same pods.
Check the probes and termination grace period on the generated Deployment.

```yaml
metadata:
  annotations:
    praxis.sh/replicas: "2"
```

[gateway]:
  https://github.com/praxis-proxy/operator/blob/main/docs/getting-started.md

## Probe and drain each pod

With [`admin-api`](build-features.md#feature-summary) enabled (the default),
set `admin.metrics_address` to an address reachable on each pod. This IPv4
example listens on all interfaces. Restrict port 9902 to kubelet probes and
monitoring, and expose only proxy ports on the public Service. Both
[admin listeners](configuration.md#admin) are unauthenticated.

```yaml
admin:
  metrics_address: "0.0.0.0:9902"
  readiness: serving
shutdown_drain_delay_secs: 3
```

For a Deployment you manage, move the liveness probe and any HTTP startup
probe (`/healthy`), the readiness probe (`/ready`) and the Prometheus scrape
(`/metrics`) from `admin.address` to port 9902 on each pod. Keep
`admin.address` on loopback or omit it to disable the management API.

Both [readiness modes](health-checking.md#ready-readiness) return 503
during initialization. The default `serving` mode keeps healthy routes
available during an upstream outage. Alert on
`praxis_upstream_healthy_endpoints` per cluster. With `upstreams`, one
checked cluster with no healthy endpoints makes `/ready` return 503.
A shared outage can then remove every replica from the Service.

On SIGTERM, `/ready` returns 503 in both modes. During the drain delay,
`/healthy` still returns 200 and Praxis accepts new connections. Set
`shutdown_drain_delay_secs` (default zero) to cover the time it takes
traffic to move away. When the delay ends, listeners stop accepting and
in-flight requests have a limited time to finish.

Use the [shutdown budget](configuration.md#graceful-shutdown) for your
backend to size `terminationGracePeriodSeconds`. Include any `preStop` hook
and final cleanup. Check the request drain window for your backend and
`shutdown_timeout_secs` setting. [Drain long streams][streams] before
SIGTERM if they need more time.

[streams]: diagnostics.md#draining-before-shutdown

## Distribute and verify a config change

For a Deployment you manage, mount the ConfigMap read-only as a directory,
such as `/etc/praxis`, with Praxis reading `/etc/praxis/config.yaml`.
A file mounted with `subPath` misses updates.
[Validate changes](configuration.md#validating-configuration) with the
deployed image.

- With `config-reload`, edit the ConfigMap in place for changes to filters,
  routes, endpoints and health checks. Pods receive the file at different
  times. The watcher's 500 ms delay starts when it sees a file change.
  Keep old and new routes compatible until every pod has switched.
- For listener address or protocol changes, TLS toggles, admin settings,
  shutdown timing or worker counts, roll out a new pod template referencing
  a versioned ConfigMap. Do this for every change without `config-reload`.
  [Reload rules](configuration.md#dynamic-configuration-reload) distinguish
  restart warnings from changes that reject the whole reload.

A pod can stay Ready on the old config after a rejected reload. Check each
pod directly after an in-place edit. Repeated requests through the Service
can reach the same pod.

1. Look for `config reload complete` in each pod's [logs][reload] since
   the edit. Alert on increases in
   `praxis_config_reload_total{result="failure"}`. Investigate missing
   reloads and restart warnings too.
2. If the management API is enabled, inspect `GET /api/pipelines` on each
   pod's loopback interface. Send a request that exercises the changed route
   to each pod and confirm the expected result.
3. If a pod still serves the old route, check its mounted file and logs.
   Correct the candidate or restore the previous ConfigMap and verify again.

The operator changes the `praxis.sh/config-hash` annotation to trigger a
rollout. It cannot confirm what each process loaded. A [config hash and
convergence alert][hash] for the running proxy are still proposed.

[reload]: diagnostics.md#startup-and-reload-failures
[hash]: https://github.com/praxis-proxy/praxis/issues/1296

## Plan for per-replica state

Replacing a pod discards its in-memory state. The following rules apply to
successful config reloads within one process.

- [`rate_limit`][limits] has one bucket per filter instance in `global`
  mode. With `scope: local`, both `rate` and `burst` multiply by the number
  of replicas. Three replicas at `rate: 100` can sustain 300 requests per
  second in total, yet a pod receiving 150 can return 429 while others
  have spare tokens. Divide the target rate and burst across replicas for
  an approximation. Include surge pods. For a strict total, enforce the
  limit in a shared service. A reload starts with full buckets.
- In `per_ip` mode the same multiplication applies per peer IP or IPv6
  prefix. The limiter uses the socket peer, ignoring `X-Forwarded-For`.
  For direct external traffic through a LoadBalancer or NodePort Service,
  consider `externalTrafficPolicy: Local` to preserve the source IP. This
  sends traffic only to local endpoints and can skew the load. Check the
  peer Praxis sees. Clients behind a reverse proxy can share one bucket.
- [`circuit_breaker`][breakers] opens and recovers independently on each
  replica. Monitor `praxis_circuit_breaker_open` per pod and cluster.
  A reload starts the new breaker closed.
- [`sticky_sessions`][sessions] stores bindings locally. Another pod cannot
  recover the binding from the cookie alone. Use ingress affinity to keep
  clients on one replica, or [hash a stable client header][hashing] with
  `consistent_hash` or `maglev` across identical endpoint lists and weights.
  A missing header falls back to the URI path. Bindings survive
  reload for the same cluster, `max_entries`, `ttl_secs` and `eviction`.
- [In-memory key-value stores](configuration.md#key-value-stores) survive
  reload. If your build creates a store, write and verify overrides on
  every pod, including replacements. The standard proxy creates no stores.
  The [experimental `state.kv` proposal](configuration.md#shared-state)
  would add shared storage through Valkey.
- Each replica [probes](health-checking.md#active-health-checks) every
  endpoint in each checked cluster. Budget for one probe per replica per
  endpoint per interval. Probe results and passive failures can differ
  across pods, so even hash-based routing can diverge. With unchanged
  `health_check`, the same cluster and address retain the unhealthy flag
  across reload. Failure counts reset.

[limits]: ../filters/http/traffic_management/rate_limit.md
[breakers]: ../filters/http/traffic_management/circuit_breaker.md
[sessions]: ../filters/http/traffic_management/sticky_sessions.md
[hashing]: load-balancing.md#hash-key-selection

## Route to in-cluster HTTP upstreams

List pod IPs as individual endpoints when Praxis must choose, probe or pin
a specific backend pod. Refresh the list as pods turn over. A ClusterIP
Service name gives Praxis one endpoint. Kubernetes selects the backend pod,
so affinity to that endpoint alone cannot pin a particular pod. Configure
[active probes](configuration.md#health-checks) on the top-level cluster.
Keep its name and endpoint list aligned with the inline cluster.

For a Service, put its fully qualified name with a trailing dot in the
inline `load_balancer` cluster, as in the [Service example][service]. List
the hostname without a port in that cluster's `trusted_private_endpoints`.
If a top-level cluster also declares that Service for health checks, list
the host in both clusters. Praxis validates them separately.

For proxied requests, this permits private DNS answers in RFC 1918 and
IPv6 unique-local ranges for that host. Leave
`insecure_options.allow_private_upstreams` off and follow the
[private upstream safeguards][private].

[service]:
  ../../examples/configs/traffic-management/trusted-private-endpoints.yaml
[private]: security-hardening.md#private-upstream-endpoints
