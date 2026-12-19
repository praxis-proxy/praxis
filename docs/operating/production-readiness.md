# Production-Readiness Checklist

Run this list before a Praxis deployment takes production traffic. Each item
links to the page that owns the detail. The checklist covers the parts of a
launch that are easy to miss, not every option in the configuration.

## Build and version

- [ ] Deploy a supported release tag, not a development build. The
  [release process](../developing/release.md#versioning) explains the
  versioning scheme. [SECURITY.md](../../SECURITY.md#supported-versions) lists
  `0.x` as unsupported, so a `0.x` tag carries no supported-version guarantee.
- [ ] Record the binary and container image version with `praxis --version`,
  and keep the two in step.
  [Diagnostics](diagnostics.md#version-and-configuration)
- [ ] Read the [changelog](../../CHANGELOG.md) for breaking changes and
  migration notes between the deployed version and the target version.
- [ ] Select build features deliberately.
  [Build features](build-features.md#feature-summary)
- [ ] If FIPS is required, deploy the FIPS build and complete its verification.
  [Verifying a FIPS deployment](fips.md#verifying-a-deployment)

## Configuration and change control

- [ ] Validate each candidate in CI with
  `praxis --validate --config "$candidate"` before it can reach an environment.
  [Validating configuration](configuration.md#validating-configuration)
- [ ] Review its applied defaults and resolved listener chains with
  `praxis --dump --config "$candidate"`.
  [Dumping config](configuration.md#dumping-effective-configuration)
- [ ] Rehearse a reload on a running instance. [Rehearse a reload](reload.md)
- [ ] If the build omits the `config-reload` feature, rehearse a rolling
  restart with the validated config instead of a reload: replace instances one
  at a time, wait for `/ready`, then send a real request through the listener
  before continuing. The default `readiness: serving` returns `200` even when
  a cluster has no healthy endpoints; set `admin.readiness: upstreams` or
  check application traffic yourself.
  [Build features](build-features.md#feature-summary),
  [Rehearse a reload](reload.md), [/ready](health-checking.md#ready-readiness)
- [ ] Know which settings need a restart and which changes a reload rejects.
  [Dynamic configuration reload](configuration.md#dynamic-configuration-reload)

## Network exposure

- [ ] Bind public listeners to the intended interface and port.
  [Network binding](configuration.md#network-binding)
- [ ] Bind `admin.address` to loopback, or to a private interface with
  `insecure_options.allow_public_admin: true` when remote administration is
  required. Do not expose the admin API publicly.
  [Admin](configuration.md#admin)
- [ ] Keep the metrics and health endpoints off the public listener.
  [Admin and metrics endpoints](observability.md#admin-and-metrics-endpoints)
- [ ] Review private upstream access and the SSRF defaults.
  [Private upstream endpoints](security-hardening.md#private-upstream-endpoints)

## TLS

- [ ] Configure listener TLS, including the minimum version and cipher policy
  you need. [Listener TLS](tls.md#listener-tls)
- [ ] If upstream TLS is used, trust only the CAs you intend.
  [Cluster TLS](tls.md#cluster-tls), [CA trust](tls.md#ca-trust)
- [ ] Rehearse certificate rotation. Verify new connections receive the renewed
  certificate after hot-reload or, for static certificates, after a restart.
  [Certificate hot-reload](tls.md#certificate-hot-reload)
- [ ] Protect the key files and set their permissions.
  [Certificate and key security](tls.md#certificate-and-key-security)

## Access control and hardening

- [ ] Apply the security hardening guide, including its resource-limit and
  container guidance. [Security hardening](security-hardening.md)
- [ ] If the policy filter is deployed, review identities, authorization,
  delegation, and redaction.
  [Policy enforcement](../security/policy-enforcement.md)
- [ ] Remove or explicitly accept every active `insecure_options` setting.
  [Insecure options](security-hardening.md#insecure-configuration-options)

## Traffic and lifecycle

- [ ] On Kubernetes, replace one replica under traffic and verify that the
  remaining pods can serve requests within their local limits.
  [High availability on Kubernetes](high-availability.md)
- [ ] Configure active or passive health checks for every cluster that needs
  them. [Health checking](health-checking.md)
- [ ] Wire `/healthy` and `/ready` into the orchestrator, and confirm readiness
  fails before shutdown.
  [Admin health endpoints](health-checking.md#admin-health-endpoints),
  [/ready](health-checking.md#ready-readiness)
- [ ] Set `shutdown_timeout_secs` to fit the orchestrator's grace period, then
  size `terminationGracePeriodSeconds` as that budget (which already includes
  `shutdown_drain_delay_secs`) plus any `preStop` hook plus a cleanup margin
  for log and span flushing.
  [Graceful shutdown](configuration.md#graceful-shutdown)
- [ ] Drain traffic before SIGTERM when requests or streams need longer than
  the post-SIGTERM window. After `shutdown_drain_delay_secs` ends, in-flight
  requests get at most five seconds with the default Pingora backend, however
  high `shutdown_timeout_secs` is.
  [Draining before shutdown](diagnostics.md#draining-before-shutdown)
- [ ] Choose load-balancing and health settings for each cluster.
  [Load balancing](load-balancing.md)

## Observability

- [ ] Scrape `/metrics` and keep the scrape interval short enough for the
  alerts you rely on.
  [Scrape configuration](observability.md#prometheus-scrape-configuration)
- [ ] Set the log format and the sink your platform expects.
  [Log format](observability.md#log-format),
  [Output sinks](observability.md#output-sinks)
- [ ] Export traces if you need cross-service latency.
  [Distributed tracing](tracing.md)
- [ ] Alert on error rate, latency, saturation, overload rejects, and health
  changes. [PromQL queries](observability.md#promql-queries),
  [Overload and process metrics](observability.md#overload-and-process-metrics)

## Capacity and failure

- [ ] Size the file descriptor budget for clients, upstreams, sub-requests, and
  DNS lookups. [Capacity planning](capacity-planning.md)
- [ ] Set `runtime.max_connections` and `runtime.max_memory_bytes` to limits you
  have tested. [Runtime](configuration.md#runtime),
  [Capacity settings](capacity-planning.md#settings)
- [ ] Review overload behavior and confirm shedding starts before the process is
  exhausted.
  [Limits of load shedding](capacity-planning.md#limits-of-load-shedding)
- [ ] Load-test at expected peak and with the failure mode you care about, such
  as one backend or one zone down. [Benchmarks](../benchmarks.md)
- [ ] Have a rollback path and a rehearsed plan for the next upgrade. The
  [release process](../developing/release.md) covers versioning and release
  branches.
