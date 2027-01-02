// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! The runtime service instances are spawned onto.
//!
//! [`ServiceRuntime`] is either shared with the host ([`RuntimeMode::Shared`])
//! or a dedicated multi-thread runtime owned by an OS thread of its own
//! ([`RuntimeMode::Owned`]). The dedicated thread parks on a shutdown signal
//! and drops the runtime itself, where blocking is allowed, so dropping a
//! [`ServiceRuntime`] from inside an async context never panics with a
//! nested-runtime or blocking-shutdown error.

use tokio::{
    runtime::Handle,
    sync::oneshot,
    task::{JoinError, JoinHandle},
};

/// Which runtime drives a service instance's tasks.
///
/// Hosts that already run a Tokio runtime share it; hosts that do not give
/// the service registry its own.
#[derive(Clone, Debug)]
pub enum RuntimeMode {
    /// Drive services on the caller's runtime handle.
    Shared(Handle),
    /// Build a dedicated multi-thread runtime with this many worker threads.
    Owned {
        /// Worker thread count; at least one.
        threads: usize,
    },
}

/// The executor service instances are spawned onto.
///
/// Wraps either the host's runtime handle or a dedicated runtime owned by an
/// OS thread of its own, so dropping is clean from any context: the
/// dedicated thread parks on a shutdown signal and drops the runtime where
/// blocking is allowed, never on the dropping thread.
pub struct ServiceRuntime {
    /// Handle every service task is spawned through.
    handle: Handle,
    /// Shutdown sender for the dedicated thread; `None` when shared.
    owned_shutdown: Option<oneshot::Sender<()>>,
}

impl ServiceRuntime {
    /// Build the runtime for `mode`.
    ///
    /// # Errors
    ///
    /// Returns the io error of building the dedicated runtime or spawning
    /// its OS thread when `mode` is [`RuntimeMode::Owned`].
    pub fn new(mode: RuntimeMode) -> std::io::Result<Self> {
        match mode {
            RuntimeMode::Shared(handle) => Ok(Self {
                handle,
                owned_shutdown: None,
            }),
            RuntimeMode::Owned { threads } => Self::spawn_owned(threads),
        }
    }

    /// Construct a dedicated multi-thread runtime inside its parking OS thread
    /// so a failed thread spawn never drops a `Runtime` on an async caller.
    fn spawn_owned(threads: usize) -> std::io::Result<Self> {
        let (init_tx, init_rx) = std::sync::mpsc::sync_channel::<std::io::Result<Handle>>(1);
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let worker_threads = threads.max(1);
        let _park_thread = std::thread::Builder::new()
            .name("praxis-service-runtime".to_owned())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(worker_threads)
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(err) => {
                        let _sent = init_tx.send(Err(err));
                        return;
                    },
                };
                if init_tx.send(Ok(runtime.handle().clone())).is_ok() {
                    runtime.block_on(async {
                        drop(shutdown_rx.await);
                    });
                }
            })?;
        let handle = init_rx.recv().map_err(std::io::Error::other)??;
        Ok(Self {
            handle,
            owned_shutdown: Some(shutdown_tx),
        })
    }

    /// The handle every service task is spawned through.
    #[must_use]
    pub fn handle(&self) -> &Handle {
        &self.handle
    }

    /// Spawn a future onto the runtime.
    pub fn spawn<F>(&self, f: F) -> JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        self.handle.spawn(f)
    }

    /// Spawn a future onto the runtime and await its completion.
    ///
    /// # Errors
    ///
    /// Returns the [`JoinError`] when the spawned future panics.
    pub async fn run<F>(&self, f: F) -> Result<F::Output, JoinError>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        self.spawn(f).await
    }
}

impl Drop for ServiceRuntime {
    fn drop(&mut self) {
        // Dropping the sender completes the parking future on the dedicated
        // thread, which then drops the runtime where blocking is allowed.
        // Nothing here blocks or panics in the dropping context.
        drop(self.owned_shutdown.take());
    }
}

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "tests"
)]
mod tests {
    use tokio::runtime::Handle;

    use super::{RuntimeMode, ServiceRuntime};

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn service_runtime_owned_and_shared_execute_from_async_and_sync_callers() {
        // Shared mode runs on the host handle from inside the async test.
        let shared = ServiceRuntime::new(RuntimeMode::Shared(Handle::current()))
            .expect("the shared runtime wraps the current handle");
        let shared_value = shared
            .run(async { 7 })
            .await
            .expect("the shared runtime runs async work");
        assert_eq!(shared_value, 7, "the shared runtime executes async work");

        // Owned mode runs its own multi-thread runtime the same way.
        let owned = ServiceRuntime::new(RuntimeMode::Owned { threads: 2 })
            .expect("the owned runtime builds its dedicated thread");
        let owned_value = owned.run(async { 9 }).await.expect("the owned runtime runs async work");
        assert_eq!(owned_value, 9, "the owned runtime executes async work");

        // Sync callers drive both runtimes through their handles.
        let shared_handle = shared.handle().clone();
        let shared_sync = std::thread::spawn(move || shared_handle.block_on(async { 11 }));
        let owned_handle = owned.handle().clone();
        let owned_sync = std::thread::spawn(move || owned_handle.block_on(async { 13 }));
        assert_eq!(
            shared_sync.join().expect("the shared sync caller must not panic"),
            11,
            "the shared runtime executes from a sync caller"
        );
        assert_eq!(
            owned_sync.join().expect("the owned sync caller must not panic"),
            13,
            "the owned runtime executes from a sync caller"
        );

        // Dropping inside an async context must not panic.
        drop(shared);
        drop(owned);
    }
}
