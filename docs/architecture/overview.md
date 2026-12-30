# Architecture Overview

## Design Principles

- **Fast** and **secure by default**: both are primary design goals.
- **Composable**: cluster routing, load balancing, rate limiting and
  body-based routing are all filters, using the same traits and assembled
  into pipelines through named chains.
- **Extensible**: your filters implement the same [`HttpFilter`] and
  [`TcpFilter`] traits as the built-in ones and register with one macro.
- **Adaptive**: Praxis is a framework for building proxies. Use a provided
  build, or compose your own proxy server from the same primitives.

[`HttpFilter`]:../filters/README.md
[`TcpFilter`]:../filters/README.md

## Primary Use-Cases

- **Ingress**: API gateway, edge proxy, traffic ingestion
- **Egress**: Workloads call Praxis; Praxis reaches configured
  upstreams
- **East/West**: Sidecar or colocated proxy next to a workload
- **Security gateway**: Guardrails, network policy,
  [identity, delegation, and authorization](../security/policy-enforcement.md)
- **AI inference and agents**: [AI Gateway][ai-overview] on
  `praxis-ai` (not the core `praxis` binary)

[ai-overview]: https://github.com/praxis-proxy/ai/blob/main/docs/overview.md

## System Architecture

### Protocol Adapters

Adapters translate upstream library callbacks into pipeline invocations.
Where it can, Praxis leaves protocol logic to the upstream library.

```text
HTTP  --> praxis-protocol/http  --> Pingora
TCP   --> praxis-protocol/tcp   --> Pingora
UDP   --> praxis-protocol/udp   --> Tokio + Cloudflare datagram-socket (experimental)
QUIC  --> praxis-protocol/http3 --> Quiche  (planned, not yet implemented)
```

A new protocol is a new adapter, and one protocol can have several
implementations, swapped by build feature or runtime configuration.

### Filter-First Design

```mermaid
sequenceDiagram
    participant C  as Client
    participant F1 as RequestIdFilter
    participant F2 as RouterFilter
    participant F3 as HeaderFilter
    participant F4 as LoadBalancerFilter
    participant U  as Upstream

    C  ->>  F1: request
    F1 ->>  F2: on_request
    F2 ->>  F3: on_request  (sets ctx.cluster)
    F3 ->>  F4: on_request
    F4 ->>  U:  on_request  (sets ctx.upstream)

    U  -->> F4: response
    F4 -->> F3: on_response
    F3 -->> F2: on_response
    F2 -->> F1: on_response
    F1 -->> C:  response
```

Request filters run in declared order, response filters in reverse. Any
filter can short-circuit, and filters can read request and response bodies
to filter, route, cache or load-balance on them. See the
[filter system documentation] and, to write your own, the
[extensions guide].

[filter system documentation]:../filters/README.md
[extensions guide]:../developing/extensions.md

### Listeners

```mermaid
flowchart LR
    Client -->|TCP| L1["Listener (named)"]
    L1 -->|rustls| TLS
    TLS --> Resolve["Chain Resolution"]
    Resolve --> Pipeline["Filter Pipeline"]
    Pipeline --> Pool["Upstream Pool"]
    Pool --> Backend

    Config["Config (YAML)"] -. startup .-> Chains
    Chains["filter_chains:"] -. per listener .-> Resolve
```

Each listener has a `name` and a list of `filter_chains`. Filter chains
are named groups of filters defined at the top level of the config. At
startup, a listener's chains are concatenated in order into one pipeline
(**pipelining**). This differs from **routing**, where the `router` filter
picks an upstream cluster at request time from path, host, and headers.

### Filters

Listeners can share chains. A "security" chain can run on public listeners
while internal listeners skip it:

```mermaid
flowchart LR
    subgraph "Listener: public"
        direction LR
        S["security chain"] --> O["observability chain"]
        O --> R["traffic chain"]
    end

    subgraph "Listener: internal"
        direction LR
        O2["observability chain"] --> R2["traffic chain"]
    end
```

#### Protocol-Aware Filters

`AnyFilter` wraps the filter traits for each protocol. HTTP filters handle
requests, responses, and bodies. TCP filters receive `on_connect` and
`on_disconnect`. Experimental UDP filters select upstreams in `on_select`
and observe association closure in `on_close`. `ProtocolKind::supports()`
checks which filters each listener can run.

```mermaid
flowchart TD
    AnyFilter --> HttpFilter
    AnyFilter --> TcpFilter
    AnyFilter --> UdpFilter

    HttpListener["HTTP Listener"] -->|supports| HttpFilter
    HttpListener -->|supports| TcpFilter
    TcpListener["TCP Listener"] -->|supports| TcpFilter
    UdpListener["UDP Listener"] -->|supports| UdpFilter
```

### What Stays Outside Filters

See [What Stays Outside Filters](../filters/README.md#what-stays-outside-filters).

## Dynamic Configuration Reload

Praxis swaps filter pipelines at runtime without a restart. Each handler
holds an `Arc<ArcSwap<FilterPipeline>>` and calls `pipeline.load()` once per
request, pinning that snapshot for the request's lifetime. A reload stores a
new pipeline into the `ArcSwap`: the next request gets it, while in-flight
requests drain on the old one.

A file watcher (`notify` crate, 500ms debounce) monitors the config file. On
change it validates the new config, rebuilds all pipelines, and swaps them.
If validation fails, nothing changes. Each successful reload starts probes
with a fresh health registry. Only the current registry publishes health
metrics. Pipelines swap one listener at a time. A bound HTTP listener
omitted from the new config keeps its pipeline and probes until it rejoins
the config or the server stops.

Changes that cannot apply live (listener topology, compression module, TLS
toggle) are found by diffing the old and new configs and logged as
warnings. Some changes reject the whole reload, such as a protocol change on
a bound listener or a change to a bound TCP listener's upstream. The full
lists are in [Dynamic Configuration Reload](../operating/configuration.md#dynamic-configuration-reload).

## Related

- [Pipeline Concepts](pipeline-concepts.md)
- [Life of a Request](life-of-a-request.md)
- [Connection Lifecycle](connection-lifecycle.md)
- [UDP Proxy](udp-proxy.md)
- [Payload Processing](payload-processing.md)
- [Crate Layout](crate-layout.md)
- [HTTP Correctness](http-correctness.md)
