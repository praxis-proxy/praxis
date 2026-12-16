// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Network listener configuration: bind address, protocol, TLS, and
//! filter chains.
//!
//! Each [`Listener`] maps to one bound socket. It declares the
//! protocol ([`ProtocolKind`]), optional TLS settings, filter chain
//! references, timeout overrides, and connection limits. The server
//! creates one Pingora service per listener at startup; filter
//! chains are resolved into a pipeline by the build step.

use std::{collections::BTreeMap, fmt};

pub use praxis_tls::ListenerTls;
use serde::{
    Deserialize,
    de::{MapAccess, Visitor},
};

use super::forward_proxy::ForwardProxyConfig;

// -----------------------------------------------------------------------------
// Listener
// -----------------------------------------------------------------------------

/// A network listener (address + protocol + optional TLS).
///
/// ```
/// use praxis_core::config::Listener;
///
/// let listener: Listener = serde_yaml::from_str(
///     r#"
/// name: web
/// address: "0.0.0.0:8080"
/// "#,
/// )
/// .unwrap();
/// assert_eq!(listener.name, "web");
/// assert_eq!(listener.address, "0.0.0.0:8080");
/// assert!(listener.tls.is_none());
/// ```
#[derive(Clone, Debug, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Listener {
    /// Unique name for this listener.
    pub name: String,

    /// Address to bind to (e.g. "0.0.0.0:8080").
    pub address: String,

    /// Cluster name for TCP or UDP load balancing.
    ///
    /// When set, the TCP listener routes connections via a load
    /// balancer strategy across the named cluster's endpoints.
    /// Mutually exclusive with `upstream`. Rejected on HTTP listeners.
    #[serde(default)]
    pub cluster: Option<String>,

    /// How long an idle HTTP/1.x keep-alive client connection may wait
    /// for its next request, in milliseconds, before it is closed.
    ///
    /// Only applies to `protocol: http` listeners. Without it, idle
    /// keep-alive connections stay open until the client closes them,
    /// each holding a file descriptor. Applied in whole seconds, rounded
    /// up. HTTP/2 connections are not affected.
    ///
    /// ```
    /// use praxis_core::config::Listener;
    ///
    /// let listener: Listener = serde_yaml::from_str(
    ///     r#"
    /// name: web
    /// address: "0.0.0.0:8080"
    /// downstream_keepalive_timeout_ms: 30000
    /// "#,
    /// )
    /// .unwrap();
    /// assert_eq!(listener.downstream_keepalive_timeout_ms, Some(30_000));
    /// ```
    #[serde(default)]
    pub downstream_keepalive_timeout_ms: Option<u64>,

    /// Downstream read timeout in milliseconds for HTTP listeners.
    ///
    /// Only applies to `protocol: http` listeners.
    #[serde(default)]
    pub downstream_read_timeout_ms: Option<u64>,

    /// What this listener does with escaped path separators (`%2F`, `%5C`):
    /// `reject` (the default) refuses the request with 400, `keep` forwards
    /// them with uppercase hex while the rest of the canonical form still
    /// applies. `keep` has no effect under `path_normalization: none`.
    ///
    /// Use `keep` only for upstreams that carry an escaped slash inside one
    /// path segment, such as GitLab's API, npm registries and `RabbitMQ`
    /// management. Only applies to `protocol: http` listeners; rejected on
    /// TCP and UDP listeners. Read the resolved value with
    /// [`Listener::escaped_slashes`]; startup logs a warning for a listener
    /// set to `keep`.
    ///
    /// Not enforced on requests yet: in this release the setting drives
    /// config validation (rule paths are checked against it) and startup
    /// and reload warnings only. Request admission starts applying it in a
    /// follow-up release.
    ///
    /// ```
    /// use praxis_core::config::{EscapedSlashes, Listener};
    ///
    /// let listener: Listener = serde_yaml::from_str(
    ///     r#"
    /// name: gitlab
    /// address: "0.0.0.0:8080"
    /// escaped_slashes: keep
    /// "#,
    /// )
    /// .unwrap();
    /// assert_eq!(listener.escaped_slashes(), EscapedSlashes::Keep);
    /// ```
    #[serde(default)]
    pub escaped_slashes: Option<EscapedSlashes>,

    /// Accept only HTTP/1.x on this listener, including over TLS. Changing this requires a restart.
    #[serde(default)]
    pub http1_only: bool,

    /// Named filter chains to apply to this listener.
    #[serde(default)]
    pub filter_chains: Vec<String>,

    /// Forward-proxy (HTTP CONNECT) settings.
    ///
    /// When enabled, the listener accepts `CONNECT host:port` requests,
    /// runs the filter pipeline and destination rules on them, and
    /// tunnels bytes to the approved destination. Only applies to
    /// `protocol: http` listeners; rejected on TCP listeners. A reload
    /// that changes the block on a bound listener is rejected (the setting
    /// is captured at service creation; restart to apply it).
    ///
    /// Requires the `forward-proxy` Cargo feature, which is off by default;
    /// without it the key is rejected as unknown and the field stays `None`.
    ///
    /// ```
    /// use praxis_core::config::Listener;
    ///
    /// let parsed = serde_yaml::from_str::<Listener>(
    ///     r#"
    /// name: egress
    /// address: "127.0.0.1:32123"
    /// forward_proxy:
    ///   enabled: true
    ///   allow_destinations:
    ///     - host: api.example.com
    ///       port: 443
    /// "#,
    /// );
    /// if cfg!(feature = "forward-proxy") {
    ///     assert!(parsed.unwrap().forward_proxy.is_some_and(|fp| fp.enabled));
    /// } else {
    ///     assert!(parsed.is_err(), "the key is unknown without the feature");
    /// }
    /// ```
    #[cfg_attr(not(feature = "forward-proxy"), serde(skip))]
    #[serde(default)]
    pub forward_proxy: Option<ForwardProxyConfig>,

    /// Name of the background job queue this listener may submit to.
    ///
    /// Job submission is opt-in per listener: two listeners sharing one
    /// filter chain can differ in whether they may enqueue work, and a
    /// listener without this field cannot submit jobs at all. The name
    /// leaves room to isolate listeners onto separate queues later without
    /// changing existing configs; the built-in queue is `default`.
    ///
    /// Requires the `jobs-config` Cargo feature, which is off by default:
    /// without it the key is unknown. The reference is validated at config
    /// load — it must name a configured queue, today the built-in `default`,
    /// and the `jobs` section must be present.
    ///
    /// ```
    /// use praxis_core::config::Listener;
    ///
    /// let parsed = serde_yaml::from_str::<Listener>(
    ///     r#"
    /// name: internal
    /// address: "127.0.0.1:8081"
    /// filter_chains: [main]
    /// job_queue: default
    /// "#,
    /// );
    /// if cfg!(feature = "jobs-config") {
    ///     assert_eq!(parsed.unwrap().job_queue.as_deref(), Some("default"));
    /// } else {
    ///     assert!(parsed.is_err(), "the key is unknown without the feature");
    /// }
    /// ```
    #[cfg_attr(not(feature = "jobs-config"), serde(skip))]
    #[serde(default)]
    pub job_queue: Option<String>,

    /// Maximum concurrent connections for this listener.
    ///
    /// When set, new connections beyond this limit are
    /// rejected: HTTP returns 503, TCP closes the socket.
    /// `None` means unlimited.
    ///
    /// ```
    /// use praxis_core::config::Listener;
    ///
    /// let listener: Listener = serde_yaml::from_str(
    ///     r#"
    /// name: web
    /// address: "0.0.0.0:8080"
    /// max_connections: 10000
    /// "#,
    /// )
    /// .unwrap();
    /// assert_eq!(listener.max_connections, Some(10000));
    /// ```
    #[serde(default)]
    pub max_connections: Option<u32>,

    /// Whether this listener rewrites each request path into one canonical
    /// form before routing: `canonical` (the default) or `none`, which
    /// forwards the path as received and refuses only `..`.
    ///
    /// Under `none`, a route, filter condition or policy rule written for
    /// one spelling of a path can be bypassed with another, such as
    /// `//admin` or `/%61dmin`. Only applies to `protocol: http` listeners;
    /// rejected on TCP and UDP listeners. Read the resolved value with
    /// [`Listener::path_normalization`]; startup logs a warning for a
    /// listener set to `none`.
    ///
    /// Not enforced on requests yet: in this release the setting drives
    /// config validation (rule paths are checked against it) and startup
    /// and reload warnings only. Request admission starts applying it in a
    /// follow-up release.
    ///
    /// ```
    /// use praxis_core::config::{Listener, PathNormalization};
    ///
    /// let listener: Listener = serde_yaml::from_str(
    ///     r#"
    /// name: legacy
    /// address: "0.0.0.0:8080"
    /// path_normalization: none
    /// "#,
    /// )
    /// .unwrap();
    /// assert_eq!(listener.path_normalization(), PathNormalization::None);
    /// ```
    #[serde(default)]
    pub path_normalization: Option<PathNormalization>,

    /// Protocol this listener handles. Default: `http`.
    #[serde(default)]
    pub protocol: ProtocolKind,

    /// Allowed HTTP/1.1 protocol upgrades.
    ///
    /// When omitted, Pingora preserves its existing WebSocket passthrough
    /// behavior. An explicit policy defaults to denying upgrades.
    #[serde(default)]
    pub upgrade_policy: Option<UpgradePolicy>,

    /// Session timeout in milliseconds for TCP forwarding sessions.
    ///
    /// When set, the session is bounded by a hard deadline: active
    /// connections are terminated after this duration regardless of
    /// whether data is in flight. Only applies to `protocol: tcp`
    /// listeners; rejected on HTTP listeners. Defaults to 300,000 ms
    /// (5 minutes) for TCP listeners when not set.
    #[serde(default)]
    pub tcp_session_timeout_ms: Option<u64>,

    /// Maximum total session duration in seconds for TCP listeners.
    ///
    /// When set, the entire TCP session is capped at this duration
    /// regardless of activity. Only applies to `protocol: tcp` listeners;
    /// rejected on HTTP listeners.
    #[serde(default)]
    pub tcp_max_duration_secs: Option<u64>,

    /// TLS configuration for the listener.
    #[serde(default)]
    pub tls: Option<ListenerTls>,

    /// Datagram flow, payload and idle limits for a UDP listener.
    #[cfg(feature = "udp-proxy")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp: Option<super::UdpConfig>,

    /// Fixed upstream address for TCP or UDP listeners (e.g. "10.0.0.1:5432").
    ///
    /// Required for `protocol: tcp` unless `cluster` is set or filter
    /// chains provide routing. Rejected on HTTP listeners. Mutually
    /// exclusive with `cluster`.
    #[serde(default)]
    pub upstream: Option<String>,
}

impl Listener {
    /// The path normalization this listener is configured with, `canonical`
    /// when unset. Config validation reads it; request admission does not
    /// apply it yet.
    pub fn path_normalization(&self) -> PathNormalization {
        self.path_normalization.unwrap_or_default()
    }

    /// What this listener is configured to do with escaped slashes, `reject`
    /// when unset. Config validation reads it; request admission does not
    /// apply it yet.
    pub fn escaped_slashes(&self) -> EscapedSlashes {
        self.escaped_slashes.unwrap_or_default()
    }

    /// Build an HTTP listener with the same settings as a YAML entry containing only its name and address.
    #[must_use]
    pub fn new<Name, Address>(name: Name, address: Address) -> Self
    where
        Name: Into<String>,
        Address: Into<String>,
    {
        Self {
            name: name.into(),
            address: address.into(),
            cluster: None,
            downstream_keepalive_timeout_ms: None,
            downstream_read_timeout_ms: None,
            escaped_slashes: None,
            filter_chains: Vec::new(),
            forward_proxy: None,
            http1_only: false,
            job_queue: None,
            max_connections: None,
            path_normalization: None,
            protocol: ProtocolKind::default(),
            tcp_max_duration_secs: None,
            tcp_session_timeout_ms: None,
            tls: None,
            #[cfg(feature = "udp-proxy")]
            udp: None,
            upgrade_policy: None,
            upstream: None,
        }
    }
}

/// Per-listener policy for HTTP `Upgrade` requests.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct UpgradePolicy {
    /// Action for protocols without an explicit rule. Defaults to `deny`.
    #[serde(default)]
    pub default: UpgradeAction,

    /// Protocol-specific actions. Protocol names are case-insensitive.
    #[serde(default, deserialize_with = "deserialize_upgrade_protocols")]
    pub protocols: BTreeMap<String, UpgradeAction>,
}

/// Deserialize protocol rules without silently overwriting duplicate YAML keys.
fn deserialize_upgrade_protocols<'de, D>(deserializer: D) -> Result<BTreeMap<String, UpgradeAction>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    deserializer.deserialize_map(UpgradeProtocolsVisitor)
}

/// Map visitor that rejects duplicate protocol identifiers before normalization.
struct UpgradeProtocolsVisitor;

impl<'de> Visitor<'de> for UpgradeProtocolsVisitor {
    type Value = BTreeMap<String, UpgradeAction>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a map of upgrade protocol names to actions")
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut protocols = BTreeMap::new();
        while let Some((protocol, action)) = map.next_entry::<String, UpgradeAction>()? {
            if protocols.insert(protocol.clone(), action).is_some() {
                return Err(serde::de::Error::custom(format!(
                    "duplicate upgrade protocol rule '{protocol}'"
                )));
            }
        }
        Ok(protocols)
    }
}

impl UpgradePolicy {
    /// Return the configured action for `protocol`, applying the default.
    pub fn action_for(&self, protocol: &str) -> UpgradeAction {
        self.protocols
            .iter()
            .find(|(configured, _)| upgrade_protocols_equal(configured, protocol))
            .map_or(self.default, |(_, action)| *action)
    }

    /// Whether this policy can permit WebSocket passthrough.
    pub fn permits_websocket(&self) -> bool {
        self.action_for("websocket") == UpgradeAction::Passthrough
    }

    /// Normalize protocol identifiers and reject invalid or unsupported rules.
    ///
    /// # Errors
    ///
    /// Returns an error when a protocol identifier is invalid, a passthrough
    /// action is configured for an unsupported protocol, or normalized rules
    /// contain duplicate identifiers.
    pub fn validate(&mut self) -> Result<(), String> {
        let mut normalized = BTreeMap::new();
        for (protocol, &action) in &self.protocols {
            let Some(protocol) = normalize_upgrade_protocol(protocol) else {
                return Err(format!("invalid upgrade protocol identifier '{protocol}'"));
            };
            if action == UpgradeAction::Passthrough && protocol != "websocket" {
                return Err(format!(
                    "passthrough is not supported for upgrade protocol '{protocol}'"
                ));
            }
            if normalized.insert(protocol.clone(), action).is_some() {
                return Err(format!(
                    "duplicate upgrade protocol rule '{protocol}' after normalization"
                ));
            }
        }
        self.protocols = normalized;
        Ok(())
    }
}

/// Action the listener applies to a protocol upgrade.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum UpgradeAction {
    /// Refuse the protocol upgrade.
    #[default]
    Deny,

    /// Allow the adapter to transparently forward the upgraded connection.
    Passthrough,
}

/// Whether a listener rewrites request paths into one canonical form.
///
/// Request admission does not apply this yet; in this release it drives
/// config validation and startup and reload warnings only.
///
/// ```
/// use praxis_core::config::PathNormalization;
///
/// let mode: PathNormalization = serde_yaml::from_str("none").unwrap();
/// assert_eq!(mode, PathNormalization::None);
/// assert_eq!(PathNormalization::default(), PathNormalization::Canonical);
/// ```
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PathNormalization {
    /// Rewrite each path into its canonical form before routing and refuse
    /// spellings that have no safe canonical form. Risk: an upstream that
    /// treats `//a` or `/%61` differently from `/a` receives only the
    /// canonical spelling.
    #[default]
    Canonical,

    /// Forward the path as received, refusing only `..`. Risk: a route,
    /// condition or policy rule written for `/admin` can be bypassed with a
    /// second spelling such as `//admin` or `/%61dmin`.
    None,
}

/// What a listener does with escaped path separators (`%2F`, `%5C`).
///
/// Request admission does not apply this yet; in this release it drives
/// config validation and startup and reload warnings only.
///
/// ```
/// use praxis_core::config::EscapedSlashes;
///
/// let mode: EscapedSlashes = serde_yaml::from_str("keep").unwrap();
/// assert_eq!(mode, EscapedSlashes::Keep);
/// assert_eq!(EscapedSlashes::default(), EscapedSlashes::Reject);
/// ```
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum EscapedSlashes {
    /// Refuse a path containing `%2F` or `%5C`. Risk: upstreams that carry
    /// an escaped slash inside one segment (such as project names in an API
    /// path) cannot be reached.
    #[default]
    Reject,

    /// Forward `%2F` and `%5C` with uppercase hex, refusing a path in which
    /// any piece between separators is `.` or `..`. Risk: an upstream that
    /// decodes `%2F` into `/` sees more segments than the rules judged, so a
    /// rule on `/a/b` does not cover `/a%2Fb`.
    Keep,
}

/// Normalize an HTTP Upgrade protocol identifier as an RFC token or token/version.
fn normalize_upgrade_protocol(protocol: &str) -> Option<String> {
    let mut parts = protocol.split('/');
    let name = parts.next()?;
    let version = parts.next();
    if parts.next().is_some()
        || !is_upgrade_token(name)
        || version.is_some_and(|version_part| !is_upgrade_token(version_part))
    {
        return None;
    }
    Some(version.map_or_else(
        || name.to_ascii_lowercase(),
        |version_part| format!("{name_lower}/{version_part}", name_lower = name.to_ascii_lowercase()),
    ))
}

/// Match protocol names without folding an optional version identifier.
fn upgrade_protocols_equal(left: &str, right: &str) -> bool {
    normalize_upgrade_protocol(left)
        .zip(normalize_upgrade_protocol(right))
        .is_some_and(|(left, right)| left == right)
}

/// Whether a string contains only HTTP token characters.
fn is_upgrade_token(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

// -----------------------------------------------------------------------------
// ProtocolKind
// -----------------------------------------------------------------------------

/// The protocol a listener accepts.
///
/// ```
/// use praxis_core::config::ProtocolKind;
///
/// let kind: ProtocolKind = serde_yaml::from_str("http").unwrap();
/// assert_eq!(kind, ProtocolKind::Http);
/// ```
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ProtocolKind {
    /// HTTP (default).
    #[default]
    Http,

    /// Raw TCP / L4 forwarding. Requires an `upstream` address
    /// unless filter chains provide routing (e.g. via `sni_router`).
    Tcp,

    /// Unicast UDP datagram forwarding.
    #[cfg(feature = "udp-proxy")]
    Udp,
}

impl ProtocolKind {
    /// Whether the listener occupies the UDP socket address space.
    #[must_use]
    pub fn is_udp(self) -> bool {
        match self {
            Self::Http | Self::Tcp => false,
            #[cfg(feature = "udp-proxy")]
            Self::Udp => true,
        }
    }

    /// Returns the protocol stack for this protocol kind.
    ///
    /// Higher-level protocols include lower levels.
    /// HTTP includes TCP. A filter for level X is compatible
    /// with any listener whose stack includes X.
    ///
    /// ```
    /// use praxis_core::config::ProtocolKind;
    ///
    /// assert_eq!(ProtocolKind::Tcp.stack().len(), 1);
    /// assert_eq!(ProtocolKind::Http.stack().len(), 2);
    /// ```
    pub fn stack(self) -> &'static [ProtocolKind] {
        match self {
            Self::Tcp => &[ProtocolKind::Tcp],
            #[cfg(feature = "udp-proxy")]
            Self::Udp => &[ProtocolKind::Udp],
            Self::Http => &[ProtocolKind::Tcp, ProtocolKind::Http],
        }
    }

    /// Whether this protocol supports a filter at the given protocol level.
    ///
    /// ```
    /// use praxis_core::config::ProtocolKind;
    ///
    /// assert!(ProtocolKind::Http.supports(ProtocolKind::Tcp));
    /// assert!(!ProtocolKind::Tcp.supports(ProtocolKind::Http));
    /// ```
    pub fn supports(self, filter_level: ProtocolKind) -> bool {
        self.stack().contains(&filter_level)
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

    #[test]
    fn new_listener_matches_yaml_defaults() -> Result<(), serde_yaml::Error> {
        let parsed = serde_yaml::from_str::<Listener>("name: web\naddress: 127.0.0.1:8080")?;
        let listener = Listener::new("web", "127.0.0.1:8080");

        assert_eq!(
            serde_yaml::to_value(listener)?,
            serde_yaml::to_value(parsed)?,
            "Rust and YAML listeners must start with the same settings"
        );
        Ok(())
    }

    #[test]
    fn parse_listener_without_tls() {
        let yaml = "name: test\naddress: \"0.0.0.0:8080\"";
        let listener: Listener = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(listener.address, "0.0.0.0:8080", "address should be parsed");
        assert!(listener.tls.is_none(), "tls should default to None");
    }

    #[test]
    fn parse_listener_with_tls() {
        let yaml = r#"
name: secure
address: "0.0.0.0:443"
tls:
  certificates:
    - cert_path: "/certs/server.crt"
      key_path: "/certs/server.key"
"#;
        let listener: Listener = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(listener.address, "0.0.0.0:443", "address mismatch");
        let tls = listener.tls.unwrap();
        let (cert, key) = tls.primary_cert_paths();
        assert_eq!(cert, "/certs/server.crt", "cert_path mismatch");
        assert_eq!(key, "/certs/server.key", "key_path mismatch");
    }

    #[test]
    fn parse_listener_defaults_to_http() {
        let yaml = "name: test\naddress: \"0.0.0.0:8080\"";
        let listener: Listener = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(listener.protocol, ProtocolKind::Http, "default protocol should be Http");
        assert!(listener.upstream.is_none(), "upstream should default to None for HTTP");
    }

    #[test]
    fn parse_tcp_listener() {
        let yaml = r#"
name: db
address: "0.0.0.0:5432"
protocol: tcp
upstream: "10.0.0.1:5432"
"#;
        let listener: Listener = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(listener.protocol, ProtocolKind::Tcp, "protocol should be Tcp");
        assert_eq!(
            listener.upstream.as_deref(),
            Some("10.0.0.1:5432"),
            "upstream address mismatch"
        );
    }

    #[test]
    fn protocol_stack_tcp() {
        let stack = ProtocolKind::Tcp.stack();
        assert_eq!(stack, &[ProtocolKind::Tcp], "TCP stack should contain only Tcp");
    }

    #[test]
    fn protocol_stack_http_includes_tcp() {
        let stack = ProtocolKind::Http.stack();
        assert_eq!(
            stack,
            &[ProtocolKind::Tcp, ProtocolKind::Http],
            "HTTP stack should include both"
        );
    }

    #[test]
    fn http_supports_tcp_filters() {
        assert!(
            ProtocolKind::Http.supports(ProtocolKind::Tcp),
            "HTTP should support TCP filters"
        );
    }

    #[test]
    fn tcp_does_not_support_http_filters() {
        assert!(
            !ProtocolKind::Tcp.supports(ProtocolKind::Http),
            "TCP should not support HTTP filters"
        );
    }

    #[test]
    fn tcp_supports_tcp_filters() {
        assert!(
            ProtocolKind::Tcp.supports(ProtocolKind::Tcp),
            "TCP should support TCP filters"
        );
    }

    #[test]
    fn http_supports_http_filters() {
        assert!(
            ProtocolKind::Http.supports(ProtocolKind::Http),
            "HTTP should support HTTP filters"
        );
    }

    #[test]
    fn parse_listener_with_max_connections() {
        let yaml = r#"
name: web
address: "0.0.0.0:8080"
max_connections: 10000
"#;
        let listener: Listener = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(listener.max_connections, Some(10000), "max_connections should be 10000");
    }

    #[test]
    fn max_connections_defaults_to_none() {
        let yaml = "name: test\naddress: \"0.0.0.0:8080\"";
        let listener: Listener = serde_yaml::from_str(yaml).unwrap();
        assert!(
            listener.max_connections.is_none(),
            "max_connections should default to None"
        );
    }

    #[test]
    fn parse_tcp_listener_with_session_timeout() {
        let yaml = r#"
name: db
address: "0.0.0.0:5432"
protocol: tcp
upstream: "10.0.0.1:5432"
tcp_session_timeout_ms: 30000
"#;
        let listener: Listener = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(
            listener.tcp_session_timeout_ms,
            Some(30000),
            "session timeout should be 30000"
        );
    }

    #[test]
    fn tcp_session_timeout_accepts_legacy_name() {
        let yaml = r#"
name: db
address: "0.0.0.0:5432"
protocol: tcp
upstream: "10.0.0.1:5432"
tcp_session_timeout_ms: 30000
"#;
        let listener: Listener = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(
            listener.tcp_session_timeout_ms,
            Some(30000),
            "legacy tcp_session_timeout_ms alias should work"
        );
    }

    #[test]
    fn tcp_session_timeout_defaults_to_none() {
        let yaml = r#"
name: db
address: "0.0.0.0:5432"
protocol: tcp
upstream: "10.0.0.1:5432"
"#;
        let listener: Listener = serde_yaml::from_str(yaml).unwrap();
        assert!(
            listener.tcp_session_timeout_ms.is_none(),
            "session timeout should default to None"
        );
    }

    #[test]
    fn parse_listener_with_downstream_read_timeout() {
        let yaml = r#"
name: web
address: "0.0.0.0:8080"
downstream_read_timeout_ms: 5000
"#;
        let listener: Listener = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(
            listener.downstream_read_timeout_ms,
            Some(5000),
            "downstream read timeout should be 5000"
        );
    }

    #[test]
    fn downstream_keepalive_timeout_defaults_to_none() {
        let yaml = "name: test\naddress: \"0.0.0.0:8080\"";
        let listener: Listener = serde_yaml::from_str(yaml).unwrap();
        assert!(
            listener.downstream_keepalive_timeout_ms.is_none(),
            "idle keep-alive connections are left open unless configured"
        );
    }

    #[test]
    fn downstream_read_timeout_defaults_to_none() {
        let yaml = "name: test\naddress: \"0.0.0.0:8080\"";
        let listener: Listener = serde_yaml::from_str(yaml).unwrap();
        assert!(
            listener.downstream_read_timeout_ms.is_none(),
            "downstream read timeout should default to None"
        );
    }

    #[test]
    fn parse_tcp_listener_with_cluster() {
        let yaml = r#"
name: db
address: "0.0.0.0:5432"
protocol: tcp
cluster: db_pool
"#;
        let listener: Listener = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(listener.protocol, ProtocolKind::Tcp, "protocol should be Tcp");
        assert_eq!(listener.cluster.as_deref(), Some("db_pool"), "cluster name mismatch");
        assert!(
            listener.upstream.is_none(),
            "upstream should be None when cluster is set"
        );
    }

    #[test]
    fn path_settings_default_to_canonical_and_reject() {
        let listener: Listener = serde_yaml::from_str("name: test\naddress: \"0.0.0.0:8080\"").unwrap();
        assert_eq!(listener.path_normalization(), PathNormalization::Canonical);
        assert_eq!(listener.escaped_slashes(), EscapedSlashes::Reject);
    }

    #[test]
    fn path_settings_parse_the_weaker_values() {
        let yaml = "name: test\naddress: \"0.0.0.0:8080\"\npath_normalization: none\nescaped_slashes: keep\n";
        let listener: Listener = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(listener.path_normalization(), PathNormalization::None);
        assert_eq!(listener.escaped_slashes(), EscapedSlashes::Keep);
    }

    #[test]
    fn path_settings_reject_unknown_values_naming_the_accepted_ones() {
        for (field, accepted) in [
            ("path_normalization", ["`canonical`", "`none`"]),
            ("escaped_slashes", ["`reject`", "`keep`"]),
        ] {
            for value in ["Canonical", "strict", "true"] {
                let yaml = format!("name: test\naddress: \"0.0.0.0:8080\"\n{field}: {value}\n");
                let error = serde_yaml::from_str::<Listener>(&yaml).unwrap_err().to_string();
                assert!(
                    accepted.iter().all(|name| error.contains(name)),
                    "{field}: {value} should fail naming {accepted:?}: {error}"
                );
            }
        }
    }

    #[test]
    fn cluster_defaults_to_none() {
        let yaml = "name: test\naddress: \"0.0.0.0:8080\"";
        let listener: Listener = serde_yaml::from_str(yaml).unwrap();
        assert!(listener.cluster.is_none(), "cluster should default to None");
    }
}
