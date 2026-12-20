// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Give the SDK's batch thread access to the OTLP transport's timers and I/O.

use std::{fmt, future::poll_fn, pin::pin};

use opentelemetry_sdk::{
    Resource,
    error::OTelSdkResult,
    trace::{SpanData, SpanExporter},
};
use tokio::runtime::Handle;

/// The SDK polls batches on a dedicated thread outside Tokio. The async HTTP
/// client needs a runtime there even when it was constructed inside one.
pub(super) struct RuntimeExporter {
    /// Transport selected by the operator.
    pub(super) inner: opentelemetry_otlp::SpanExporter,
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
        on_exporter_runtime(&self.runtime, self.inner.export(batch))
    }

    fn set_resource(&mut self, resource: &Resource) {
        self.inner.set_resource(resource);
    }
}

/// Enter the runtime for each poll so no thread-local guard survives a yield.
async fn on_exporter_runtime<F: Future + Send>(runtime: &Handle, export: F) -> F::Output {
    let mut export = pin!(export);
    poll_fn(|cx| {
        let _guard = runtime.enter();
        export.as_mut().poll(cx)
    })
    .await
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::task::{Context, Poll, Waker};

    use super::*;

    #[test]
    fn exporter_enters_runtime_only_during_each_poll() -> Result<(), crate::ProxyError> {
        let current = || Handle::try_current().ok().map(|handle| handle.id());
        let previous = current();
        let runtime = super::super::build_exporter_runtime()?;
        let expected = runtime.handle().id();
        let mut export = pin!(on_exporter_runtime(runtime.handle(), async {
            let first = Handle::current().id();
            tokio::task::yield_now().await;
            (first, Handle::current().id())
        }));
        let mut context = Context::from_waker(Waker::noop());
        assert_eq!(export.as_mut().poll(&mut context), Poll::Pending);
        assert_eq!(current(), previous, "pending export leaked its runtime");
        assert_eq!(export.as_mut().poll(&mut context), Poll::Ready((expected, expected)));
        assert_eq!(current(), previous, "completed export leaked its runtime");
        Ok(())
    }
}
