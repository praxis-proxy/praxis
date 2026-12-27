// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Upstream cluster definitions: endpoints, load-balancing strategies, and timeouts.

mod endpoint;
mod health_check;
mod load_balancer_strategy;
mod retry_policy;
mod slow_start;
mod upstream_authority;

#[cfg(feature = "candidate-constraints")]
use std::collections::BTreeMap;
use std::{fmt, sync::Arc};

pub use endpoint::Endpoint;
pub use health_check::{HealthCheckConfig, HealthCheckType};
pub use load_balancer_strategy::{
    ConsistentHashOpts, HashFunction, LoadBalancerStrategy, MaglevOpts, ParameterisedStrategy, PriorityOpts,
    RingHashOpts, SimpleStrategy, SubsetFallbackPolicy, SubsetOpts, ZoneAwareOpts,
};
pub use retry_policy::{
    BackoffConfig, BudgetPercent, DEFAULT_MAX_RETRIES, DEFAULT_RETRY_BODY_LIMIT_BYTES, HttpStatusCode,
    MAX_EFFECTIVE_RETRIES, MAX_RETRY_BODY_LIMIT_BYTES, RetriableCondition, RetryBodyLimit, RetryBudgetConfig,
    RetryPolicy,
};
use serde::{Deserialize, Serialize};
pub use slow_start::SlowStartConfig;
pub use upstream_authority::{AuthoritySource, UpstreamAuthority};

use crate::errors::ProxyError;

// -----------------------------------------------------------------------------
// Cluster
// -----------------------------------------------------------------------------

/// The HTTP version Praxis speaks to a cluster's endpoints.
///
/// Praxis proxies to upstreams over HTTP/1.1 unless a cluster opts
/// out. HTTP/2 is required for gRPC upstreams: response trailers —
/// which carry `grpc-status` — exist only on an HTTP/2 leg.
///
/// ```
/// use praxis_core::config::UpstreamHttpVersion;
///
/// let v: UpstreamHttpVersion = serde_yaml::from_str("h2").unwrap();
/// assert_eq!(v, UpstreamHttpVersion::H2);
/// assert_eq!(UpstreamHttpVersion::default(), UpstreamHttpVersion::H1);
///
/// let bad: Result<UpstreamHttpVersion, _> = serde_yaml::from_str("http3");
/// assert!(bad.is_err());
/// ```
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum UpstreamHttpVersion {
    /// HTTP/1.1 only (the default, and Praxis's historical behaviour).
    #[default]
    H1,

    /// HTTP/2 only: ALPN `h2` over TLS, prior-knowledge h2c over
    /// plaintext. A plaintext endpoint that does not speak h2c fails
    /// to connect — there is no negotiation to fall back on.
    H2,

    /// Prefer HTTP/2, fall back to HTTP/1.1.
    ///
    /// Over TLS this advertises `h2,http/1.1` and honours the server's
    /// choice. Over plaintext there is no negotiation mechanism, so
    /// Pingora connects over HTTP/1.1.
    Auto,
}

impl fmt::Display for UpstreamHttpVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::H1 => f.write_str("h1"),
            Self::H2 => f.write_str("h2"),
            Self::Auto => f.write_str("auto"),
        }
    }
}

/// A kind of request content declared for the routed HTTP cluster.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum InputModality {
    /// Text supplied as input.
    Text,
    /// An image supplied as input.
    Image,
}

/// HTTP-specific options for a cluster.
///
/// These apply only when the cluster serves HTTP listeners; TCP load
/// balancers do not process HTTP headers and ignore this block.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterHttpOptions {
    /// Override the upstream HTTP `Host` header.
    ///
    /// When set, the proxy rewrites the `Host` header sent to the
    /// upstream instead of forwarding the downstream value. The
    /// downstream HTTP/2 `:authority` pseudo-header is never forwarded
    /// upstream; on an HTTP/2 upstream leg Pingora rebuilds
    /// `:authority` from this `Host` value.
    ///
    /// A plain string is a fixed authority sent on every request. It
    /// must be a valid HTTP authority: a hostname with an optional
    /// port, or a bracketed IPv6 address with an optional port. URI
    /// schemes, paths, userinfo, and fragments are rejected. When
    /// `tls.sni` is unset, the upstream TLS SNI defaults to this host
    /// (port stripped) rather than the client `Host` header.
    ///
    /// `{ from: endpoint }` sends the address of the endpoint selected
    /// for each attempt instead, so one cluster can front endpoints
    /// with different hostnames. The port is left out when it is the
    /// scheme default (80, or 443 with `tls`), and a retry to another
    /// endpoint sends that endpoint's address. Without `tls.sni`, the
    /// TLS SNI follows the endpoint too rather than copying the
    /// downstream `Host`; an IP endpoint is verified against its
    /// certificate's IP SAN.
    ///
    /// ```
    /// # use praxis_core::config::Cluster;
    /// let yaml = r#"
    /// name: "mixed"
    /// endpoints: ["api-a.example.com:443", "api-b.example.com:443"]
    /// http:
    ///   authority: { from: endpoint }
    /// tls: {}
    /// "#;
    /// let cluster: Cluster = serde_yaml::from_str(yaml).unwrap();
    /// assert!(cluster.http.authority.unwrap().follows_endpoint());
    /// ```
    #[serde(default)]
    pub authority: Option<UpstreamAuthority>,

    /// Opaque application protocol the upstream cluster expects.
    ///
    /// Declares the wire representation of the request body (for
    /// example `openai_chat_completions` or `openai_responses`). The
    /// value stays opaque to Praxis core — consuming filters interpret
    /// it; Praxis defines no enum of known protocols. Validated as a
    /// bounded, canonical identifier: 1–64 bytes of lowercase ASCII
    /// letters, digits, `.`, `_`, or `-`, starting and ending with a
    /// letter or digit.
    ///
    /// The open string type is deliberate: the protocol set is
    /// open-ended and owned by consuming filters, so keep this a string
    /// — do not convert it to an enum.
    #[serde(default)]
    pub application_protocol: Option<Arc<str>>,

    /// Opaque application provider refining `application_protocol`.
    ///
    /// Distinguishes provider-specific semantics (for example `openai`
    /// or `vllm`) independent of the deployed cluster, whose identity
    /// is already the cluster name. Stays opaque to Praxis core and
    /// follows the same identifier rules — and the same enum-free
    /// rationale — as `application_protocol`.
    #[serde(default)]
    pub application_provider: Option<Arc<str>>,

    /// Accepted input content declared for the routed cluster.
    /// Omission and an empty list declare no modalities. TCP load balancers ignore this HTTP field.
    #[serde(default, skip_serializing_if = "std::collections::BTreeSet::is_empty")]
    pub input_modalities: std::collections::BTreeSet<InputModality>,

    /// Operator-defined labels describing this logical HTTP cluster.
    ///
    /// Labels identify the whole cluster, rather than individual endpoints.
    /// For example, a cluster can declare `model`, `region`, `site`, and
    /// `cost_tier` for policy candidate filtering. Endpoints with different
    /// values for one of those attributes belong in separate clusters.
    ///
    /// Praxis keeps the vocabulary open: policy constraints may use the
    /// well-known keys or arbitrary custom keys. The map is ordered so its
    /// serialized form is deterministic. Available with the experimental
    /// `candidate-constraints` feature.
    #[cfg(feature = "candidate-constraints")]
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,

    /// HTTP version used for upstream connections to this cluster.
    ///
    /// Defaults to [`H1`]. Set `h2` for gRPC upstreams: response
    /// trailers, and therefore `grpc-status`, only exist on an
    /// HTTP/2 leg.
    ///
    /// ```
    /// # use praxis_core::config::{Cluster, UpstreamHttpVersion};
    /// let yaml = r#"
    /// name: "grpc"
    /// endpoints: ["10.0.0.1:50051"]
    /// http:
    ///   version: h2
    /// "#;
    /// let cluster: Cluster = serde_yaml::from_str(yaml).unwrap();
    /// assert_eq!(cluster.http.version, UpstreamHttpVersion::H2);
    /// ```
    ///
    /// [`H1`]: UpstreamHttpVersion::H1
    #[serde(default)]
    pub version: UpstreamHttpVersion,

    /// Base path prepended to the request path on the upstream leg.
    ///
    /// Set when one gateway fronts several upstreams that each serve the
    /// same API under their own prefix: which prefix a request needs
    /// follows from the cluster the load balancer selected, so nothing
    /// before selection can know it. Applies to the upstream leg only,
    /// so route matching, access logs and anything else reading the
    /// request path still see what the client sent.
    ///
    /// An absolute path of at most 1024 bytes, visible ASCII only, with
    /// no empty, `.` or `..` segment, no query, fragment or
    /// percent-encoding. A trailing slash is stripped and a bare `/` is
    /// treated as unset.
    ///
    /// A routing convenience, not an isolation boundary: do not rely on
    /// it to confine a request to a subtree, because the proxy forwards
    /// a percent-encoded separator verbatim and an upstream that decodes
    /// it before resolving dot segments can leave the prefix.
    ///
    /// Prefixes a target that names a path: origin-form, absolute-form,
    /// and a query-only target, which is anchored at the root first. An
    /// asterisk-form or CONNECT target names no resource and is sent
    /// unchanged.
    ///
    /// Applies to HTTP clusters. A TCP load balancer does not process
    /// HTTP targets and ignores it.
    ///
    /// Not applied to a health check probe, which builds its own
    /// request, so `health_check.path` is always the full upstream path.
    /// Not applied on the response, so an upstream `Location` or `Link`
    /// header still carries the prefix.
    ///
    /// ```
    /// # use praxis_core::config::Cluster;
    /// let yaml = r#"
    /// name: "model-a"
    /// endpoints: ["10.0.0.1:443"]
    /// http:
    ///   base_path: "/grid-models/model-a"
    /// "#;
    /// let cluster: Cluster = serde_yaml::from_str(yaml).unwrap();
    /// assert_eq!(
    ///     cluster.http.base_path.as_deref(),
    ///     Some("/grid-models/model-a")
    /// );
    /// ```
    #[serde(default)]
    pub base_path: Option<Arc<str>>,
}

/// A named group of upstream endpoints.
///
/// ```
/// # use praxis_core::config::Cluster;
/// let yaml = r#"
/// name: "backend"
/// endpoints: ["10.0.0.1:8080"]
/// connection_timeout_ms: 5000
/// idle_timeout_ms: 30000
/// "#;
/// let cluster: Cluster = serde_yaml::from_str(yaml).unwrap();
/// assert_eq!(cluster.connection_timeout_ms, Some(5000));
/// assert_eq!(cluster.idle_timeout_ms, Some(30000));
/// assert!(cluster.read_timeout_ms.is_none());
/// assert!(cluster.tls.is_none());
/// ```
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Cluster {
    /// Unique name for the cluster.
    pub name: Arc<str>,

    /// HTTP-specific cluster options.
    ///
    /// Grouped under `http:` so the shared cluster/upstream transport
    /// types stay protocol-agnostic; TCP load balancers ignore this
    /// block entirely.
    ///
    /// ```
    /// # use praxis_core::config::{Cluster, UpstreamAuthority};
    /// let yaml = r#"
    /// name: "api"
    /// endpoints: ["10.0.0.1:443"]
    /// http:
    ///   authority: "api.example.com"
    /// tls:
    ///   sni: "api.example.com"
    /// "#;
    /// let cluster: Cluster = serde_yaml::from_str(yaml).unwrap();
    /// assert_eq!(
    ///     cluster.http.authority,
    ///     Some(UpstreamAuthority::from("api.example.com"))
    /// );
    /// ```
    #[serde(default)]
    pub http: ClusterHttpOptions,

    /// TCP connection timeout in milliseconds.
    ///
    /// Applies to the TCP handshake only (before TLS). When
    /// exceeded, the connection attempt fails and the load
    /// balancer may retry on the next endpoint. For HTTP, `None`
    /// (the default) leaves it to the connect budget, and on the
    /// Pingora backend the next address of the endpoint's name is
    /// dialed first while [`total_connection_timeout_ms`] leaves time.
    ///
    /// [`total_connection_timeout_ms`]: Cluster::total_connection_timeout_ms
    #[serde(default)]
    pub connection_timeout_ms: Option<u64>,

    /// List of endpoints for the cluster. Each entry is either a plain
    /// `"host:port"` string or a `{ address, weight }` object.
    ///
    /// May be omitted only on an inline load-balancer cluster that shares
    /// its name with a top-level cluster: the endpoints are then filled in
    /// from that declaration during validation. Anywhere else an empty list
    /// is rejected.
    #[serde(default)]
    pub endpoints: Vec<Endpoint>,

    /// Active health check configuration for this cluster.
    #[serde(default)]
    pub health_check: Option<HealthCheckConfig>,

    /// Idle connection timeout in milliseconds.
    ///
    /// Closes pooled upstream connections that have been idle
    /// longer than this duration. `None` uses Pingora's default.
    #[serde(default)]
    pub idle_timeout_ms: Option<u64>,

    /// Load-balancing algorithm for this cluster. Defaults to `round_robin`.
    #[serde(default)]
    pub load_balancer_strategy: LoadBalancerStrategy,

    /// Maximum concurrent in-flight requests to this cluster.
    ///
    /// When set, rejects requests exceeding the ceiling with `503` and
    /// `Retry-After: 1`, counted under `praxis_cluster_overload_rejects_total`.
    /// A slot is held from endpoint selection until the response headers
    /// arrive, and released before the body streams, so a long streaming
    /// body stops occupying one at its headers. Retries within one request
    /// share the slot that request admitted. A request whose endpoint a
    /// preceding filter preset (`endpoint_selector`) takes a slot too, as
    /// long as a router placed it in this cluster.
    /// Session-affinity requests bypass this limit; use `max_connections`
    /// with a listener or runtime cap for a hard bound.
    /// HTTP clusters only. TCP clusters reject this field at startup; cap
    /// TCP concurrency on the listener instead.
    ///
    /// ```
    /// # use praxis_core::config::Cluster;
    /// let yaml = r#"
    /// name: backend
    /// endpoints: ["10.0.0.1:80"]
    /// max_connections: 100
    /// "#;
    /// let cluster: Cluster = serde_yaml::from_str(yaml).unwrap();
    /// assert_eq!(cluster.max_connections, Some(100));
    /// ```
    #[serde(default)]
    pub max_connections: Option<u32>,

    /// Per-read timeout in milliseconds.
    ///
    /// Applies to each individual read operation on an
    /// established upstream connection. For HTTP, a timeout
    /// before the response starts gets the client a 504; once
    /// the response is streaming, the client connection is
    /// closed with the body cut short.
    #[serde(default)]
    pub read_timeout_ms: Option<u64>,

    /// TLS settings for upstream connections.
    ///
    /// Presence implies TLS is enabled. Omit for plaintext HTTP.
    #[serde(default)]
    pub tls: Option<praxis_tls::ClusterTls>,

    /// Total connection timeout in milliseconds (TCP + TLS).
    ///
    /// Bounds the combined TCP handshake and TLS negotiation.
    /// When exceeded, the connection attempt fails; for HTTP, the
    /// client gets a 504 once any retries are used up. Prefer
    /// this over [`connection_timeout_ms`] for TLS-enabled
    /// clusters where the handshake dominates latency.
    ///
    /// For HTTP it is also the attempt's connect budget, which bounds
    /// the TCP and TLS handshakes even when unset: then it is
    /// [`connection_timeout_ms`] or 10 s, whichever is longer. On the
    /// Pingora backend, an address of the endpoint's name that
    /// refuses or stalls falls back to the next while the budget
    /// lasts, so a shorter [`connection_timeout_ms`] lets a stalled
    /// address fall through.
    ///
    /// [`connection_timeout_ms`]: Cluster::connection_timeout_ms
    #[serde(default)]
    pub total_connection_timeout_ms: Option<u64>,

    /// Endpoint hostnames allowed to resolve to RFC 1918 or IPv6 unique-local
    /// addresses. Loopback, link-local, and cloud metadata stay refused.
    /// Hostnames only, HTTP clusters only.
    #[serde(default)]
    pub trusted_private_endpoints: Vec<String>,

    /// Per-write timeout in milliseconds.
    ///
    /// Applies to each individual write operation on an
    /// established upstream connection. For HTTP, a timed-out
    /// request body write stops the upload; the proxy then waits
    /// for whatever response the upstream sends and answers 504
    /// if none arrives. Pair it with [`read_timeout_ms`] so that
    /// wait is bounded.
    ///
    /// [`read_timeout_ms`]: Cluster::read_timeout_ms
    #[serde(default)]
    pub write_timeout_ms: Option<u64>,

    /// Optional retry policy for this cluster.
    ///
    /// When unset, the proxy retains the legacy connect-failure
    /// retry behavior (3 attempts, idempotent methods, 64 `KiB` body).
    #[serde(default)]
    pub retry_policy: Option<RetryPolicy>,

    /// Ramp newly added and newly recovered endpoints up to their configured weight.
    ///
    /// Requires the `slow-start` Cargo feature, which is off by default.
    /// Weighted strategies apply the ramp while choosing an endpoint. Hash
    /// strategies keep the configured weight. Omit it to give every eligible
    /// endpoint its configured weight immediately. See [`SlowStartConfig`].
    #[cfg(feature = "slow-start")]
    #[serde(default)]
    pub slow_start: Option<SlowStartConfig>,
}

impl ClusterHttpOptions {
    /// The effective upstream base path, or `None` when there is
    /// nothing to prepend.
    ///
    /// Strips a trailing slash so the join with a request path that
    /// always carries a leading slash cannot double it, and treats a
    /// bare `/` as unset.
    ///
    /// ```
    /// # use praxis_core::config::ClusterHttpOptions;
    /// let base = |v: &str| ClusterHttpOptions {
    ///     base_path: Some(v.into()),
    ///     ..ClusterHttpOptions::default()
    /// };
    /// assert_eq!(base("/models/a").normalized_base_path(), Some("/models/a"));
    /// assert_eq!(base("/models/a/").normalized_base_path(), Some("/models/a"));
    /// assert_eq!(base("/").normalized_base_path(), None);
    /// assert_eq!(ClusterHttpOptions::default().normalized_base_path(), None);
    /// ```
    #[must_use]
    pub fn normalized_base_path(&self) -> Option<&str> {
        let raw = self.base_path.as_deref()?;
        let trimmed = raw.strip_suffix('/').unwrap_or(raw);
        (!trimmed.is_empty()).then_some(trimmed)
    }
}

impl Cluster {
    /// Validate the optional upstream HTTP authority override.
    ///
    /// Only a fixed authority is checked here; `{ from: endpoint }`
    /// sends endpoint addresses, which endpoint validation covers.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError::Config`] when a fixed authority is not a
    /// supported hostname with an optional port or a bracketed IPv6
    /// address with an optional port.
    pub fn validate_authority(&self) -> Result<(), ProxyError> {
        match &self.http.authority {
            Some(UpstreamAuthority::Literal(authority)) => {
                super::validate::cluster::authority::validate_authority(authority, &self.name)
            },
            Some(UpstreamAuthority::Derived { .. }) | None => Ok(()),
        }
    }

    /// Build a cluster with only a name and endpoints; all other
    /// fields use their defaults (no timeouts, no TLS, no health
    /// check, `round_robin` strategy).
    ///
    /// ```
    /// use praxis_core::config::Cluster;
    /// use praxis_tls::ClusterTls;
    ///
    /// let c = Cluster {
    ///     tls: Some(ClusterTls::default()),
    ///     ..Cluster::with_defaults("backend", vec!["10.0.0.1:443".into()])
    /// };
    /// assert_eq!(&*c.name, "backend");
    /// assert!(c.tls.is_some());
    /// assert!(c.tls.as_ref().unwrap().verify);
    /// ```
    pub fn with_defaults(name: &str, endpoints: Vec<Endpoint>) -> Self {
        Self {
            name: Arc::from(name),
            http: ClusterHttpOptions::default(),
            connection_timeout_ms: None,
            endpoints,
            health_check: None,
            idle_timeout_ms: None,
            load_balancer_strategy: LoadBalancerStrategy::default(),
            max_connections: None,
            read_timeout_ms: None,
            tls: None,
            total_connection_timeout_ms: None,
            trusted_private_endpoints: Vec::new(),
            write_timeout_ms: None,
            retry_policy: None,
            #[cfg(feature = "slow-start")]
            slow_start: None,
        }
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::needless_raw_strings,
    clippy::needless_raw_string_hashes,
    reason = "tests use unwrap/expect/indexing/raw strings for brevity"
)]
mod tests {
    use super::*;

    /// Declarations are optional, set-valued, and reject unknown modalities.
    #[test]
    fn input_modalities_schema() {
        use super::{ClusterHttpOptions, InputModality};

        for yaml in ["{}", "input_modalities: []"] {
            let options: ClusterHttpOptions = serde_yaml::from_str(yaml).unwrap();
            assert!(options.input_modalities.is_empty());
        }
        let options: ClusterHttpOptions = serde_yaml::from_str("input_modalities: [text, image, image]").unwrap();
        assert_eq!(
            options.input_modalities,
            [InputModality::Text, InputModality::Image].into()
        );
        let error = serde_yaml::from_str::<ClusterHttpOptions>("input_modalities: [imgae]").unwrap_err();
        assert!(error.to_string().contains("unknown variant `imgae`"));
    }

    #[test]
    fn parse_cluster_minimal() {
        let yaml = r#"
name: "backend"
endpoints: ["10.0.0.1:8080"]
"#;
        let cluster: Cluster = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(&*cluster.name, "backend", "cluster name mismatch");
        assert_eq!(
            cluster.endpoints[0].address(),
            "10.0.0.1:8080",
            "endpoint address mismatch"
        );
        assert_eq!(cluster.endpoints[0].weight(), 1, "default weight should be 1");
        assert_eq!(
            cluster.load_balancer_strategy,
            LoadBalancerStrategy::default(),
            "strategy should default"
        );
        assert!(
            cluster.connection_timeout_ms.is_none(),
            "connection_timeout should default to None"
        );
    }

    #[cfg(feature = "candidate-constraints")]
    #[test]
    fn parses_logical_cluster_labels_with_logical_metadata_feature() {
        let cluster: Cluster = serde_yaml::from_str(
            r#"
name: "backend"
endpoints: ["10.0.0.1:8080"]
http:
  labels:
    region: eu
"#,
        )
        .expect("labels should parse when a logical-cluster metadata feature is enabled");

        assert_eq!(
            cluster.http.labels.get("region").map(String::as_str),
            Some("eu"),
            "the logical cluster label should be retained in configuration"
        );
    }

    #[cfg(feature = "candidate-constraints")]
    #[test]
    fn omits_empty_logical_cluster_labels_when_serializing() {
        let cluster: Cluster = serde_yaml::from_str(
            r#"
name: "backend"
endpoints: ["10.0.0.1:8080"]
"#,
        )
        .expect("minimal cluster should parse");

        let yaml = serde_yaml::to_string(&cluster).expect("cluster should serialize");

        assert!(
            !yaml.contains("labels:"),
            "an empty feature-gated map must not appear in dumped configuration: {yaml}"
        );
    }

    #[cfg(not(feature = "candidate-constraints"))]
    #[test]
    fn rejects_logical_cluster_labels_without_logical_metadata_feature() {
        let err = serde_yaml::from_str::<Cluster>(
            r#"
name: "backend"
endpoints: ["10.0.0.1:8080"]
http:
  labels:
    region: eu
"#,
        )
        .expect_err("labels require a logical-cluster metadata feature");

        assert!(
            err.to_string().contains("labels"),
            "the disabled feature should reject the unsupported labels key: {err}"
        );
    }

    #[test]
    fn parse_cluster_with_weights() {
        let yaml = r#"
name: "backend"
endpoints:
  - "10.0.0.1:8080"
  - address: "10.0.0.2:8080"
    weight: 3
"#;
        let cluster: Cluster = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(cluster.endpoints.len(), 2, "should parse two endpoints");
        assert_eq!(cluster.endpoints[0].weight(), 1, "simple endpoint weight should be 1");
        assert_eq!(cluster.endpoints[1].weight(), 3, "weighted endpoint weight should be 3");
    }

    #[test]
    fn parse_cluster_with_timeouts() {
        let yaml = r#"
name: "backend"
endpoints: ["10.0.0.1:8080"]
connection_timeout_ms: 5000
idle_timeout_ms: 30000
read_timeout_ms: 10000
write_timeout_ms: 10000
"#;
        let cluster: Cluster = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(
            cluster.connection_timeout_ms,
            Some(5000),
            "connection_timeout_ms mismatch"
        );
        assert_eq!(cluster.idle_timeout_ms, Some(30000), "idle_timeout_ms mismatch");
        assert_eq!(cluster.read_timeout_ms, Some(10000), "read_timeout_ms mismatch");
        assert_eq!(cluster.write_timeout_ms, Some(10000), "write_timeout_ms mismatch");
    }

    #[test]
    fn cluster_roundtrips_via_serde() {
        let cluster = Cluster {
            connection_timeout_ms: Some(1000),
            ..Cluster::with_defaults("web", vec!["10.0.0.1:80".into()])
        };
        let value = serde_yaml::to_value(&cluster).unwrap();
        let back: Cluster = serde_yaml::from_value(value).unwrap();
        assert_eq!(back.name, cluster.name, "name should roundtrip");
        assert_eq!(back.endpoints, cluster.endpoints, "endpoints should roundtrip");
        assert_eq!(
            back.connection_timeout_ms, cluster.connection_timeout_ms,
            "timeout should roundtrip"
        );
    }

    #[test]
    fn endpoint_authority_roundtrips_via_serde() {
        let cluster = Cluster {
            http: ClusterHttpOptions {
                authority: Some(UpstreamAuthority::Derived {
                    from: AuthoritySource::Endpoint,
                }),
                ..ClusterHttpOptions::default()
            },
            ..Cluster::with_defaults("web", vec!["api.example.com:443".into()])
        };
        let value = serde_yaml::to_value(&cluster).unwrap();
        let back: Cluster = serde_yaml::from_value(value).unwrap();
        assert_eq!(back.http, cluster.http, "endpoint-derived authority should roundtrip");
    }

    #[test]
    fn validate_authority_skips_endpoint_authority() {
        let cluster: Cluster = serde_yaml::from_str(
            r#"
name: "web"
endpoints: ["api.example.com:443"]
http:
  authority: { from: endpoint }
"#,
        )
        .unwrap();
        cluster
            .validate_authority()
            .expect("an endpoint-derived authority has no fixed value to validate");
    }

    #[test]
    fn validate_authority_still_checks_a_fixed_authority() {
        let cluster = Cluster {
            http: ClusterHttpOptions {
                authority: Some("api.example.com/v1".into()),
                ..ClusterHttpOptions::default()
            },
            ..Cluster::with_defaults("web", vec!["10.0.0.1:80".into()])
        };
        let err = cluster.validate_authority().unwrap_err();
        assert!(
            err.to_string().contains("not a valid HTTP authority"),
            "a fixed authority must still be validated: {err}"
        );
    }

    #[test]
    fn tls_and_sni_parse_correctly() {
        let yaml = r#"
name: "backend"
endpoints: ["10.0.0.1:443"]
tls:
  sni: "api.example.com"
"#;
        let cluster: Cluster = serde_yaml::from_str(yaml).unwrap();
        assert!(cluster.tls.is_some(), "tls should be present");
        assert_eq!(
            cluster.tls.as_ref().unwrap().sni.as_deref(),
            Some("api.example.com"),
            "sni mismatch"
        );
    }

    #[test]
    fn tls_verify_defaults_to_true() {
        let yaml = r#"
name: "backend"
endpoints: ["10.0.0.1:443"]
tls: {}
"#;
        let cluster: Cluster = serde_yaml::from_str(yaml).unwrap();
        assert!(cluster.tls.as_ref().unwrap().verify, "verify should default to true");
    }

    #[test]
    fn tls_verify_can_be_disabled() {
        let yaml = r#"
name: "backend"
endpoints: ["10.0.0.1:443"]
tls:
  verify: false
"#;
        let cluster: Cluster = serde_yaml::from_str(yaml).unwrap();
        assert!(
            !cluster.tls.as_ref().unwrap().verify,
            "verify should be false when explicitly set"
        );
    }

    #[test]
    fn no_tls_by_default() {
        let cluster = Cluster::with_defaults("web", vec!["10.0.0.1:80".into()]);
        assert!(cluster.tls.is_none(), "tls should be None by default");
    }

    #[test]
    fn parse_cluster_application_metadata() {
        let yaml = r#"
name: "backend"
endpoints: ["10.0.0.1:8080"]
http:
  application_protocol: openai_chat_completions
  application_provider: vllm
"#;
        let cluster: Cluster = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(
            cluster.http.application_protocol.as_deref(),
            Some("openai_chat_completions"),
            "application_protocol mismatch"
        );
        assert_eq!(
            cluster.http.application_provider.as_deref(),
            Some("vllm"),
            "application_provider mismatch"
        );
    }

    #[test]
    fn application_metadata_defaults_to_none() {
        let cluster = Cluster::with_defaults("web", vec!["10.0.0.1:80".into()]);
        assert!(
            cluster.http.application_protocol.is_none(),
            "application_protocol should default to None"
        );
        assert!(
            cluster.http.application_provider.is_none(),
            "application_provider should default to None"
        );
    }
}
