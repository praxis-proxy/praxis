// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Run OTLP transport futures on the exporter runtime through shutdown.

use std::{fmt, sync::Arc};

use opentelemetry::context::FutureExt as _;
use opentelemetry_sdk::{
    Resource,
    error::{OTelSdkError, OTelSdkResult},
    trace::{SpanData, SpanExporter},
};
use tokio::runtime::Handle;

/// The SDK polls batches on a dedicated thread outside Tokio. The async HTTP
/// client needs a runtime there even when it was constructed inside one.
pub(super) struct RuntimeExporter {
    /// Transport shared with the current export task.
    pub(super) inner: Arc<opentelemetry_otlp::SpanExporter>,
    /// Handle to the runtime kept alive by the tracing guard through shutdown.
    pub(super) runtime: Handle,
}

impl fmt::Debug for RuntimeExporter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuntimeExporter").finish_non_exhaustive()
    }
}

impl SpanExporter for RuntimeExporter {
    fn export(&self, batch: Vec<SpanData>) -> impl Future<Output = OTelSdkResult> + Send {
        let inner = Arc::clone(&self.inner);
        on_exporter_runtime(&self.runtime, async move { inner.export(batch).await })
    }

    fn set_resource(&mut self, resource: &Resource) {
        // The SDK serializes resource updates with exports. Each export waits
        // for its task to finish, so only this reference remains here.
        if let Some(inner) = Arc::get_mut(&mut self.inner) {
            inner.set_resource(resource);
        }
    }
}

/// The SDK can stop waiting for the final batch before a retry timer fires.
/// Tokio must own that timer's task so shutdown cancels it before stopping
/// the timer driver. Carry the batch thread's telemetry suppression with it.
async fn on_exporter_runtime(
    runtime: &Handle,
    export: impl Future<Output = OTelSdkResult> + Send + 'static,
) -> OTelSdkResult {
    runtime.spawn(export.with_current_context()).await.map_err(|error| {
        if error.is_cancelled() {
            OTelSdkError::AlreadyShutdown
        } else {
            OTelSdkError::InternalFailure("OTLP export task failed".to_owned())
        }
    })?
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::{
        pin::pin,
        sync::mpsc,
        task::{Context, Poll, Waker},
        time::Duration,
    };

    use super::*;

    #[test]
    fn export_preserves_telemetry_suppression_and_transport_errors() -> Result<(), crate::ProxyError> {
        let runtime = super::super::build_exporter_runtime()?;
        let expected = runtime.handle().id();
        let timeout = Duration::from_secs(7);
        let _guard = opentelemetry::Context::enter_telemetry_suppressed_scope();
        let result = runtime.block_on(on_exporter_runtime(runtime.handle(), async move {
            tokio::task::yield_now().await;
            assert_eq!(Handle::current().id(), expected);
            assert!(opentelemetry::Context::is_current_telemetry_suppressed());
            Err(OTelSdkError::Timeout(timeout))
        }));
        assert!(matches!(result, Err(OTelSdkError::Timeout(duration)) if duration == timeout));
        Ok(())
    }

    #[test]
    fn runtime_shutdown_cancels_a_pending_export() -> Result<(), Box<dyn std::error::Error>> {
        let runtime = super::super::build_exporter_runtime()?;
        let handle = runtime.handle().clone();
        let (started, ready) = mpsc::channel();
        let mut export = pin!(on_exporter_runtime(&handle, async move {
            let retry = tokio::time::sleep(Duration::from_secs(60));
            let _sent = started.send(());
            retry.await;
            Ok(())
        }));
        let mut context = Context::from_waker(Waker::noop());
        assert!(export.as_mut().poll(&mut context).is_pending());
        ready.recv_timeout(Duration::from_secs(5))?;
        drop(runtime);
        assert!(matches!(
            export.as_mut().poll(&mut context),
            Poll::Ready(Err(OTelSdkError::AlreadyShutdown))
        ));
        Ok(())
    }
}
