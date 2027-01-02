// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Supervised unicast UDP forwarding with one connected socket per return association.

use std::{sync::Arc, time::Duration};

use praxis_core::{
    ProxyError,
    backend::Runtime,
    config::{Config, Listener, ProtocolKind, UdpConfig},
    server::{LifecycleHandle, ServerRuntime as _},
};
use tokio::sync::watch;

use crate::{ListenerPipelineHandle, ListenerPipelines, Protocol};

mod association;
#[cfg(target_os = "linux")]
mod pktinfo;
mod relay;
mod socket;

// -----------------------------------------------------------------------------
// UDP Protocol
// -----------------------------------------------------------------------------

/// Raw datagram listener adapter for either network backend.
pub struct Udp;

impl Protocol for Udp {
    fn register(
        self: Box<Self>,
        server: &mut Runtime,
        config: &Config,
        pipelines: &ListenerPipelines,
    ) -> Result<Vec<watch::Sender<bool>>, ProxyError> {
        let mut services = Vec::new();

        for listener in config
            .listeners
            .iter()
            .filter(|listener| listener.protocol == ProtocolKind::Udp)
        {
            services.push(Service::bind(listener, config, pipelines, server.lifecycle())?);
        }

        for service in services {
            service.register(server);
        }

        Ok(Vec::new())
    }
}

// -----------------------------------------------------------------------------
// Listener Service
// -----------------------------------------------------------------------------

/// Bound socket held until the backend gate starts this listener.
struct Service {
    /// Shared immutable listener settings.
    settings: Arc<Settings>,
    /// Nonblocking OS socket bound synchronously during registration.
    socket: Option<std::net::UdpSocket>,
}

impl Service {
    /// Bind this socket during startup, before any listener is registered.
    fn bind(
        listener: &Listener,
        config: &Config,
        pipelines: &ListenerPipelines,
        lifecycle: LifecycleHandle,
    ) -> Result<Self, ProxyError> {
        let pipeline = validated_pipeline(listener, pipelines)?;

        let socket = socket::bind(&listener.address).map_err(|error| {
            ProxyError::Config(format!(
                "UDP listener {} at {}: {error}",
                listener.name, listener.address
            ))
        })?;

        Ok(Self {
            settings: Arc::new(Settings {
                name: Arc::from(listener.name.as_str()),
                cluster: listener.cluster.as_deref().map(Arc::from),
                drain: Duration::from_secs(config.shutdown_drain_delay_secs.min(config.shutdown_timeout_secs)),
                fallback: listener.upstream.as_deref().map(Arc::from),
                lifecycle,
                limits: listener.udp.unwrap_or_default(),
                overload: pipelines.overload(),
                pipeline,
                private: config.insecure_options.allow_private_upstreams,
                restrict_endpoints: listener.cluster.is_some() && !config.insecure_options.allow_private_endpoints,
                traffic: std::sync::OnceLock::new(),
            }),
            socket: Some(socket),
        })
    }

    /// Register behind the backend's required-service readiness gate.
    fn register(self, runtime: &mut Runtime) {
        #[cfg(feature = "pingora")]
        runtime.add_required_proxy_service(self);
        #[cfg(feature = "hyper")]
        runtime.add_proxy_service(&Arc::clone(&self.settings.name), move |shutdown, ready| async move {
            let mut service = self;
            service.serve(shutdown, move || ready.ready()).await;
        });
    }

    /// Transfer the prebound socket onto its owning reactor before signalling readiness.
    async fn serve<Ready>(&mut self, mut shutdown: watch::Receiver<bool>, ready: Ready)
    where
        Ready: FnOnce() + Send,
    {
        let socket = self
            .socket
            .take()
            .ok_or_else(|| std::io::Error::other("UDP socket already taken"));

        match socket.and_then(tokio::net::UdpSocket::from_std) {
            Ok(socket) => {
                ready();
                relay::run(socket, Arc::clone(&self.settings), shutdown).await;
            },
            Err(error) => {
                tracing::error!(%error, listener = %self.settings.name, "failed to activate UDP socket");
                self.settings
                    .lifecycle
                    .listener_startup_failed(Arc::clone(&self.settings.name));
                // Hold the notifier until shutdown: Pingora signals ready on drop, and
                // Hyper can now return this named startup failure through the server API.
                drop(shutdown.wait_for(|requested| *requested).await);
                drop(ready);
            },
        }
    }
}

#[cfg(feature = "pingora")]
#[async_trait::async_trait]
impl pingora_core::services::ServiceWithDependents for Service {
    fn name(&self) -> &str {
        &self.settings.name
    }

    fn is_listening(&self) -> bool {
        true
    }

    fn listen_addresses(&self) -> Option<Vec<String>> {
        Some(Vec::new())
    }

    async fn start_service(
        &mut self,
        #[cfg(unix)] _fds: Option<pingora_core::server::ListenFds>,
        shutdown: pingora_core::server::ShutdownWatch,
        _listeners_per_fd: usize,
        ready_notifier: pingora_core::services::ServiceReadyNotifier,
    ) {
        self.serve(shutdown, move || ready_notifier.notify_ready()).await;
    }
}

// -----------------------------------------------------------------------------
// Listener Settings
// -----------------------------------------------------------------------------

/// Immutable settings shared by the listener and its workers.
struct Settings {
    /// Configured listener metric and event label.
    name: Arc<str>,
    /// Optional named upstream pool.
    cluster: Option<Arc<str>>,
    /// Maximum time for late replies after drain.
    drain: Duration,
    /// Numeric fixed target.
    fallback: Option<Arc<str>>,
    /// Process drain begins before delayed backend shutdown notifications.
    lifecycle: LifecycleHandle,
    /// Operator limits and selection mode.
    limits: UdpConfig,
    /// Server-scoped admission gate for new upstream associations.
    overload: Arc<praxis_core::overload::Signal>,
    /// Current selector generation.
    pipeline: ListenerPipelineHandle,
    /// Allow private and reserved destinations.
    private: bool,
    /// Apply the configured cluster endpoint address policy to the full DNS answer.
    restrict_endpoints: bool,
    /// Successful packet and byte counters for each direction, registered on first use.
    traffic: std::sync::OnceLock<[(metrics::Counter, metrics::Counter); 2]>,
}

impl Settings {
    /// Obtain a counter using the process-wide listener label policy.
    fn counter(&self, name: &'static str, key: &'static str, value: &'static str) -> metrics::Counter {
        if crate::http::pingora::metrics::metric_labels().is_enabled(praxis_core::config::MetricLabel::Listener) {
            metrics::counter!(name, "listener" => Arc::clone(&self.name), key => value)
        } else {
            metrics::counter!(name, key => value)
        }
    }

    /// Count a locally discarded packet by bounded reason label.
    fn discard(&self, reason: &'static str) {
        self.counter("praxis_udp_dropped_datagrams_total", "reason", reason)
            .increment(1);
    }

    /// Reuse metric handles across all associations and packets on this listener.
    fn forwarded(&self, upstream: bool, size: u64) {
        let [up, down] = self.traffic.get_or_init(|| {
            ["upstream", "downstream"].map(|direction| {
                (
                    self.counter("praxis_udp_datagrams_total", "direction", direction),
                    self.counter("praxis_udp_bytes_total", "direction", direction),
                )
            })
        });

        let (packets, bytes) = if upstream { up } else { down };
        packets.increment(1);
        bytes.increment(size);
    }
}

// -----------------------------------------------------------------------------
// Utilities
// -----------------------------------------------------------------------------

/// Check the configured socket and pipeline before the runtime binds or registers a listener.
fn validated_pipeline(
    listener: &Listener,
    pipelines: &ListenerPipelines,
) -> Result<ListenerPipelineHandle, ProxyError> {
    listener.validate_udp_options()?;

    let pipeline = pipelines
        .get(&listener.name)
        .ok_or_else(|| ProxyError::Config(format!("missing pipeline for UDP listener {}", listener.name)))?;

    let current = pipeline.load();
    let unsupported = current.filters_unsupported_by(ProtocolKind::Udp);
    if !unsupported.is_empty() {
        return Err(ProxyError::Config(format!(
            "UDP listener '{}': unsupported filters: {}",
            listener.name,
            unsupported.join(", ")
        )));
    }

    current.validate_udp_target(listener)?;
    Ok(Arc::unwrap_or_clone(Arc::clone(pipeline)))
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// Test utilities shared by the UDP listener and association suites.
#[cfg(test)]
mod test_utilities {
    use praxis_filter::FilterPipeline;

    use super::{Arc, Duration, LifecycleHandle, ListenerPipelineHandle, Settings, UdpConfig};

    /// Construct local-only settings for isolated association and relay tests.
    pub(super) fn settings() -> std::io::Result<Settings> {
        let pipeline = FilterPipeline::build(&mut [], &praxis_filter::FilterRegistry::with_builtins())
            .map_err(std::io::Error::other)?;

        Ok(Settings {
            name: "test".into(),
            cluster: None,
            drain: Duration::ZERO,
            fallback: None,
            lifecycle: LifecycleHandle::new(),
            limits: UdpConfig::default(),
            overload: Arc::default(),
            pipeline: ListenerPipelineHandle::from_pointee(pipeline),
            private: true,
            restrict_endpoints: false,
            traffic: std::sync::OnceLock::new(),
        })
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod activation_tests;
#[cfg(test)]
mod tests;
