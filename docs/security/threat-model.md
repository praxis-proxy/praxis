# Praxis Core Threat Model

Praxis sits between clients and configured upstreams. This model covers the
default Pingora backend and the controls Praxis Core uses to protect
request and response integrity, proxy-owned routing and identity metadata,
credentials and operator state, and the availability of the shared proxy
process.

Clients can control the traffic they send. Upstreams and services called by
filters can send malformed or misleading responses, stall, or change where
their names resolve. Praxis trusts the proxy host, the operator who can write
its configuration, and the filter code compiled into the binary. Operators
decide which external systems may supply identity or authorization decisions
and which network paths must cross the proxy.

## Trust boundaries

```mermaid
flowchart LR
    Client[Clients]
    Backend[Upstream services]
    Services[Filter callout services]
    Operator[Operator]
    Monitor[Monitoring systems]
    Config[Operator-owned config and policy files]
    subgraph Core[Praxis Core process]
        Ingress[Pingora transport and Core ingress checks]
        Pipeline[Filter pipeline and upstream selection]
        Egress[Upstream transport]
        PPE[Embedded policy engine]
        Outbound[Sub-request connector]
        Admin[Admin listener]
        Metrics[Metrics listener]
    end
    Client <-->|Client traffic| Ingress
    Ingress <--> Pipeline
    Pipeline <--> Egress
    Egress <-->|Proxied traffic| Backend
    Pipeline <--> PPE
    Pipeline --> Outbound
    PPE --> Outbound
    Outbound <-->|Outbound exchanges| Services
    Operator <-->|Management| Admin
    Admin -->|KV updates| Pipeline
    Monitor <-->|Health and metrics| Metrics
    Operator --> Config
    Config -->|Startup and reload| Pipeline
```

## Controls and their owners

The evidence column points to existing tests for specific controls. Each
operator responsibility remains part of the deployment's trust boundary.

| Boundary | What Praxis enforces | Assumptions and operator responsibilities | Regression evidence |
| --- | --- | --- | --- |
| Client traffic | On the Pingora backend, Pingora owns HTTP framing checks, HTTP/2 backpressure, and transport connection reuse. Core validates request authority and removes hop-by-hop headers at forwarding boundaries, with protocol-specific handling for upgrades. | Clients are untrusted. Configure TLS and access controls where needed. For client addresses carried in forwarding headers, configure which intermediary proxies the `forwarded_headers` filter trusts. Application-level authorization belongs to the configured policy and upstream. | [Framing](../../tests/security/tests/suite/request_smuggling.rs), [hop-by-hop headers](../../tests/security/tests/suite/hop_by_hop.rs), [forwarding headers](../../tests/security/tests/suite/forwarded_headers.rs) |
| Reserved HTTP headers | Core rejects client requests bearing the `x-praxis-*`, `x-ext-protocol-*`, or `x-ext-agent-*` prefixes and strips reserved headers before forwarding to an upstream and before passing its response to a client. | A reserved header identifies metadata set inside the proxy. If a filter derives a value from client content, apply the validation or identity checks required for that value before making a security decision. | [Ingress rejection and egress stripping](../../tests/integration/tests/suite/security.rs) |
| Upstream access | Core routes to configured destinations and checks resolved endpoint addresses at connection time on the HTTP and TCP data planes. Health probes use separate target validation. Upstream TLS verifies certificates by default when TLS is configured. | Keep verification enabled. Operators own destination and DNS trust, any exception for private destinations, and network egress controls. A permitted backend still owns the semantics and side effects of requests it receives. | [Runtime destination checks](../../tests/security/tests/suite/ssrf_runtime.rs), [health probe validation](../../crates/core/src/config/validate/cluster/health_check.rs), [upstream certificate handling](../../tests/resilience/tests/suite/upstream_tls_failure.rs) |
| Admin and metrics | Core requires the admin listener to bind to loopback by default. When either listener binds to loopback, Core checks the request authority for loopback names and addresses to protect against DNS rebinding. The admin API can modify live state, including KV values. | Treat the admin API as privileged. Restrict network access to both listeners, especially metrics on a non-loopback address or admin with the public-bind override. The listeners rely on deployment controls to restrict who can reach them. | [Admin bind validation](../../crates/core/src/config/validate/rules.rs), [admin and metrics authority checks](../../tests/security/tests/suite/admin_host.rs) |
| Configuration and reload | Core validates configuration and builds replacement pipelines before applying a reload. A rejected reload preserves the active configuration. In-flight HTTP requests keep their original pipeline, and separate listeners can switch at different times. | Treat permission to edit configuration or referenced policy and secret files as operator authority. Review which chains and policy rules a valid configuration enables and what any security override allows. Listener and other startup settings may require a restart. | [Reload rejection and in-flight behavior](../../tests/integration/tests/suite/hot_reload.rs) |
| Filter callouts | Core's shared sub-request client enforces a buffered response ceiling and supports configured admission limits and deadlines. The built-in policy transport also checks resolved addresses and verifies TLS peers for HTTPS. | Treat external responses as untrusted data except where an operator designates a service as an authority. Configure allowed destinations, egress controls and resource limits. Failure handling and the authority granted to a service depend on the filter and its configuration. | [Sub-request limits](../../crates/core/src/subrequest/tests.rs), [policy transport destination checks](../../crates/filter/src/builtins/http/security/policy/transport/tests.rs) |
| Policy enforcement | Core runs the configured `policy` filter on mediated HTTP traffic and applies PPE's decisions. PPE evaluates identity, authorization and any configured delegation or approval rules. | Enable the filter on every path being protected, configure trusted providers and required rules, and restrict direct backend access where it relies on proxy assertions. Any traffic outside those paths is outside PPE's enforcement in this deployment. | [HTTP policy allow and deny](../../tests/integration/tests/suite/examples/policy_http.rs), [identity assertions](../../tests/integration/tests/suite/examples/policy_assertions.rs) |

For the division of HTTP responsibilities, deployment settings, reload
limits, and detailed policy assumptions, see
[HTTP Correctness](../architecture/http-correctness.md),
[Security Hardening](../operating/security-hardening.md),
[Dynamic Configuration Reload](../operating/configuration.md#dynamic-configuration-reload),
and the [PPE threat model][ppe-threat-model].

## Scope limits

Process or host compromise, third-party filter code, and guarantees for
experimental protocols and backends are outside this model. The transport
guarantees above apply to the Pingora backend. Use connection, timeout, and
buffer limits appropriate to the deployment. Availability remains bounded by
the process and network capacity. See [Capacity Planning](../operating/capacity-planning.md).

Praxis AI owns the Responses agentic workflow, including discovery, tool
dispatch, approval and stored conversation state. Its control and acceptance
work tracks [tool authorization][ai-authorization],
[operator approval policy][ai-approval], [metadata admission and read-only enforcement][ai-admission],
[capacity characterization][ai-capacity], and
[execution isolation][ai-isolation]. Core supplies the proxy and policy
integration described above.

[ppe-threat-model]: https://github.com/praxis-proxy/policy/blob/main/docs/content/concepts/threat-model.md
[ai-authorization]: https://github.com/praxis-proxy/ai/issues/1128
[ai-approval]: https://github.com/praxis-proxy/ai/issues/1723
[ai-admission]: https://github.com/praxis-proxy/ai/issues/1724
[ai-capacity]: https://github.com/praxis-proxy/ai/issues/863
[ai-isolation]: https://github.com/praxis-proxy/ai/issues/1627
