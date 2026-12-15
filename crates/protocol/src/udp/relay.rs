// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Single receive owner and bounded admission for a listener.

use std::{
    collections::HashMap,
    io,
    sync::{Arc, Mutex},
};

use praxis_core::{config::UdpRoutingMode, server::LifecyclePhase};
use praxis_filter::FilterPipeline;
use tokio::{
    net::UdpSocket,
    sync::{Semaphore, mpsc, watch},
    task::{Id, JoinSet},
};

use super::{
    Settings,
    association::{Packet, Worker},
    socket::{self, Flow},
};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Queue space reserved for flows that already hold an admission slot.
const ESTABLISHED_QUEUE_BYTES: usize = 262_144; // 256 KiB

/// Byte budget shared by all pending sends on one listener.
const QUEUE_BYTES: usize = 1_048_576; // 1 MiB

// -----------------------------------------------------------------------------
// Datagram Relay
// -----------------------------------------------------------------------------

/// Serve one gated UDP listener until shutdown, then drain reply readers.
pub(super) async fn run(socket: UdpSocket, settings: Arc<Settings>, mut shutdown: watch::Receiver<bool>) {
    let Ok(local) = socket.local_addr() else { return };

    // Winsock returns WSAEMSGSIZE when its buffer is shorter than a datagram.
    #[cfg(windows)]
    let size = 65_535;
    #[cfg(not(windows))]
    let size = settings.limits.max_datagram_bytes.get().saturating_add(1);
    let mut lifecycle = settings.lifecycle.subscribe();
    let mut downstream = Arc::new(socket);
    let mut relay = Relay::new(Arc::clone(&downstream), settings, size);
    let mut buffer = vec![0; size];

    loop {
        tokio::select! {
            biased;
            () = async {
                drop(lifecycle
                    .wait_for(|phase| matches!(phase, LifecyclePhase::Draining | LifecyclePhase::Stopped))
                    .await);
            } => break,
            () = backend_stop(&mut shutdown) => break,
            Some(done) = relay.tasks.join_next_with_id(), if !relay.tasks.is_empty() => {
                relay.remove(done.map_or_else(|err| err.id(), |(id, ())| id));
            }
            result = socket::receive(&mut downstream, local, &mut buffer) => relay.received(result, &buffer).await,
        }
    }

    relay.drain(&mut shutdown).await;

    drop(relay);

    // Required services must remain alive until the backend starts stopping.
    backend_stop(&mut shutdown).await;
}

// -----------------------------------------------------------------------------
// Listener State
// -----------------------------------------------------------------------------

/// Each flow keeps one connected return socket per selected target.
type Routes = HashMap<Flow, HashMap<Arc<str>, mpsc::Sender<Packet>>>;

/// Listener state owned by a single dispatch task.
struct Relay {
    /// Current live and pending upstream sockets.
    associations_gauge: metrics::Gauge,
    /// Inclusive budget for worker mailbox allocations.
    budget: Arc<Semaphore>,
    /// Bound UDP listener.
    downstream: Arc<UdpSocket>,
    /// Queue space reserved for flows that already occupy an admission slot.
    established_budget: Arc<Semaphore>,
    /// Live and pending upstream routes.
    routes: Routes,
    /// One shared reply buffer for this listener.
    scratch: Arc<Mutex<Vec<u8>>>,
    /// Current live flows, summed across listeners when the label is disabled.
    sessions_gauge: metrics::Gauge,
    /// Limits and current pipeline generation.
    settings: Arc<Settings>,
    /// All spawned work is joined during shutdown.
    tasks: JoinSet<()>,
    /// Backward index for completion and panic cleanup.
    workers: HashMap<Id, (Flow, Arc<str>)>,
}

impl Relay {
    /// Allocate listener-level buffers and admission budgets once.
    fn new(downstream: Arc<UdpSocket>, settings: Arc<Settings>, size: usize) -> Self {
        Self {
            associations_gauge: active_gauge("praxis_udp_active_associations", &settings.name),
            budget: Arc::new(Semaphore::new(QUEUE_BYTES)),
            downstream,
            established_budget: Arc::new(Semaphore::new(ESTABLISHED_QUEUE_BYTES)),
            routes: HashMap::new(),
            scratch: Arc::new(Mutex::new(vec![0; size])),
            sessions_gauge: active_gauge("praxis_udp_active_sessions", &settings.name),
            settings,
            tasks: JoinSet::new(),
            workers: HashMap::new(),
        }
    }

    /// Apply listener and server admission limits before reserving a descriptor.
    fn check_admission(&self) -> Result<(), &'static str> {
        if self.tasks.len() >= self.settings.limits.max_upstream_associations.get() {
            return Err("association_limit");
        }

        if self.settings.overload.is_saturated() {
            return Err("overload");
        }

        if praxis_core::memory::is_exceeded() {
            return Err("memory");
        }

        Ok(())
    }

    /// Reserve process resources and record the pending association before DNS.
    fn create(
        &mut self,
        flow: Flow,
        target: Arc<str>,
        pipeline: Arc<FilterPipeline>,
    ) -> Result<mpsc::Sender<Packet>, &'static str> {
        self.check_admission()?;

        let admission = praxis_core::fd::try_admit().ok_or("file_descriptors")?;
        let (full, global) = crate::connections::try_acquire_global();

        if full {
            return Err("global_connections");
        }

        let worker = Worker {
            admission,
            downstream: Arc::clone(&self.downstream),
            flow,
            global,
            pipeline,
            scratch: Arc::clone(&self.scratch),
            settings: Arc::clone(&self.settings),
        };

        let (send, recv) = mpsc::channel(8);
        let task = self.tasks.spawn(worker.run(Arc::clone(&target), recv));
        self.workers.insert(task.id(), (flow, Arc::clone(&target)));
        self.associations_gauge.increment(1.0);

        let peers = self.routes.entry(flow).or_default();

        if peers.is_empty() {
            self.sessions_gauge.increment(1.0);
        }

        peers.insert(target, send.clone());

        Ok(send)
    }

    /// Reject non-unicast routes and forward one complete message.
    fn dispatch(&mut self, flow: Flow, bytes: Option<&[u8]>) {
        let Some(bytes) = bytes.filter(|data| data.len() <= self.settings.limits.max_datagram_bytes.get()) else {
            self.settings.discard("oversize_upstream");
            return;
        };

        if !praxis_core::connectivity::udp_unicast_ip(flow.local.ip())
            || !praxis_core::connectivity::udp_unicast_ip(flow.remote.ip())
        {
            self.settings.discard("destination");
            return;
        }

        if let Err(reason) = self.enqueue(flow, bytes) {
            self.settings.discard(reason);
        }
    }

    /// Stop admission and allow late replies within the configured grace interval.
    async fn drain(&mut self, shutdown: &mut watch::Receiver<bool>) {
        let deadline = tokio::time::sleep(self.settings.drain);
        tokio::pin!(deadline);

        while !self.tasks.is_empty() {
            tokio::select! {
                () = &mut deadline => break,
                () = backend_stop(shutdown) => break,
                Some(done) = self.tasks.join_next_with_id() => {
                    self.remove(done.map_or_else(|err| err.id(), |(id, ())| id));
                }
            }
        }

        self.tasks.shutdown().await;
    }

    /// Reserve slots and bytes before copying a payload into the worker mailbox.
    fn enqueue(&mut self, flow: Flow, bytes: &[u8]) -> Result<(), &'static str> {
        let size = u32::try_from(bytes.len()).map_err(|_error| "queue_bytes")?;
        let permit = Arc::clone(&self.budget)
            .try_acquire_many_owned(size)
            .or_else(|err| {
                if self.routes.contains_key(&flow) {
                    Arc::clone(&self.established_budget).try_acquire_many_owned(size)
                } else {
                    Err(err)
                }
            })
            .map_err(|_error| "queue_bytes")?;

        let queue = self.mailbox(flow)?;
        queue
            .try_reserve()
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(()) => "queue_full",
                mpsc::error::TrySendError::Closed(()) => "association_closed",
            })?
            .send(Packet(bytes.to_vec(), permit));

        Ok(())
    }

    /// Reuse a pinned flow or select its current generation and upstream.
    fn mailbox(&mut self, flow: Flow) -> Result<mpsc::Sender<Packet>, &'static str> {
        let existing = self.routes.get(&flow);

        if self.settings.limits.routing_mode == UdpRoutingMode::PerSession
            && let Some(queue) = existing.and_then(|peers| peers.values().next())
        {
            return Ok(queue.clone());
        }

        if existing.is_none() && self.routes.len() >= self.settings.limits.max_sessions.get() {
            return Err("session_limit");
        }

        let pipeline = self.settings.pipeline.load_full();
        let target = pipeline
            .select_udp(
                (flow.remote, flow.local),
                self.settings.cluster.as_deref(),
                self.settings.limits.routing_mode,
                self.settings.fallback.clone(),
            )
            .map_err(|_error| "selection")?;

        if let Some(queue) = existing.and_then(|peers| peers.get(&target)) {
            return Ok(queue.clone());
        }

        self.create(flow, target, pipeline)
    }

    /// Dispatch received bytes or back off briefly after a listener I/O error.
    async fn received(&mut self, result: io::Result<(usize, Flow)>, buffer: &[u8]) {
        match result {
            Ok((size, flow)) => self.dispatch(flow, buffer.get(..size)),
            Err(error) if error.kind() == io::ErrorKind::InvalidData => self.settings.discard("destination"),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {},
            Err(error) => {
                tracing::warn!(%error,listener=%self.settings.name,"UDP receive failed");
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            },
        }
    }

    /// Release the exact association removed by this task's completion.
    fn remove(&mut self, id: Id) {
        if let Some((flow, key)) = self.workers.remove(&id)
            && let Some(peers) = self.routes.get_mut(&flow)
        {
            peers.remove(&key);
            self.associations_gauge.decrement(1.0);

            if peers.is_empty() {
                self.routes.remove(&flow);
                self.sessions_gauge.decrement(1.0);
            }
        }
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.sessions_gauge
            .decrement(f64::from(u32::try_from(self.routes.len()).unwrap_or(u32::MAX)));
        self.associations_gauge
            .decrement(f64::from(u32::try_from(self.workers.len()).unwrap_or(u32::MAX)));
    }
}

// -----------------------------------------------------------------------------
// Utilities
// -----------------------------------------------------------------------------

/// Use additive gauges so dropping a listener never resets another listener's counts.
fn active_gauge(name: &'static str, listener: &Arc<str>) -> metrics::Gauge {
    if crate::http::pingora::metrics::metric_labels().is_enabled(praxis_core::config::MetricLabel::Listener) {
        metrics::gauge!(name, "listener" => Arc::clone(listener))
    } else {
        metrics::gauge!(name)
    }
}

/// Wait for the backend shutdown signal without retaining a borrowed watch value.
async fn backend_stop(shutdown: &mut watch::Receiver<bool>) {
    drop(shutdown.wait_for(|stop| *stop).await);
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::{io, sync::Arc};

    use praxis_core::config::UdpRoutingMode;
    use tokio::net::UdpSocket;

    use super::{Flow, QUEUE_BYTES, Relay};
    use crate::udp::test_utilities;

    #[tokio::test]
    async fn udp_saturation_only_refuses_new_upstream_associations() -> io::Result<()> {
        for mode in [UdpRoutingMode::PerSession, UdpRoutingMode::PerPacket] {
            let (mut relay, first) = static_target_relay(mode).await?;
            let overload = Arc::clone(&relay.settings.overload);
            let other = Flow {
                remote: "127.0.0.2:53".parse().map_err(io::Error::other)?,
                ..first
            };
            let original = relay.mailbox(first).map_err(io::Error::other)?;

            overload.update(
                praxis_core::overload::EngagedActions {
                    fail_readiness: true,
                    ..Default::default()
                },
                1.0,
            );

            assert!(
                original.same_channel(&relay.mailbox(first).map_err(io::Error::other)?),
                "{mode:?} must reuse its live association"
            );
            assert_eq!(relay.mailbox(other).err(), Some("overload"));
            assert_eq!(relay.tasks.len(), 1, "refusal must not allocate an upstream worker");

            overload.clear();
            let recovered = relay.mailbox(other).map_err(io::Error::other)?;
            assert!(
                !original.same_channel(&recovered),
                "admission must resume after recovery"
            );
            drop((original, recovered));
        }

        Ok(())
    }

    #[tokio::test]
    async fn udp_enqueue_distinguishes_full_and_closed_associations() -> io::Result<()> {
        let (mut relay, flow) = static_target_relay(UdpRoutingMode::PerSession).await?;
        let mailbox = relay.mailbox(flow).map_err(io::Error::other)?;
        let full = mailbox
            .try_reserve_many(mailbox.max_capacity())
            .map_err(io::Error::other)?;

        assert_eq!(relay.enqueue(flow, b"full"), Err("queue_full"));

        drop(full);
        relay.tasks.shutdown().await;

        assert_eq!(relay.enqueue(flow, b"closed"), Err("association_closed"));
        assert_eq!(relay.budget.available_permits(), QUEUE_BYTES);

        drop(relay);

        Ok(())
    }

    // -----------------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------------

    /// Bind a local relay with a fixed target for exercising mailbox admission.
    async fn static_target_relay(mode: UdpRoutingMode) -> io::Result<(Relay, Flow)> {
        let mut settings = test_utilities::settings()?;
        settings.fallback = Some("127.0.0.1:9".into());
        settings.limits.routing_mode = mode;
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        let flow = Flow {
            interface: 0,
            local: socket.local_addr()?,
            remote: socket.local_addr()?,
        };
        Ok((Relay::new(Arc::new(socket), Arc::new(settings), 32), flow))
    }
}
