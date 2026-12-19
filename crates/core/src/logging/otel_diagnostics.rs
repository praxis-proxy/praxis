// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Bounds export diagnostics and keeps collector error details out of the logs.

use std::{
    fmt,
    sync::Mutex,
    time::{Duration, Instant},
};

use opentelemetry_sdk::{
    Resource,
    error::{OTelSdkError, OTelSdkResult},
    trace::{SpanData, SpanExporter},
};
use tracing::{Event, Metadata, Subscriber};
use tracing_subscriber::layer::{Context, Filter};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Tracing target used by the SDK's internal log macros.
const SDK_TARGET: &str = "opentelemetry_sdk";

/// Tracing target used by the OTLP exporter's internal log macros.
const EXPORTER_TARGET: &str = "opentelemetry-otlp";

/// SDK callsite for a failed batch export.
const EXPORT_ERROR: &str = "BatchSpanProcessor.ExportError";

/// Minimum interval between export error log entries.
const ERROR_LOG_INTERVAL: Duration = Duration::from_secs(60);

/// Keep export diagnostics out of spans, including when emitted inside a span.
pub(super) fn can_export(metadata: &Metadata<'_>) -> bool {
    !matches!(metadata.target(), "opentelemetry" | SDK_TARGET | EXPORTER_TARGET)
}

/// Limit repeated export errors without affecting the SDK's export result.
#[derive(Default)]
pub(super) struct ExportLogs {
    /// Timestamp of the last reported export failure.
    last_error: Mutex<Option<Instant>>,
}

impl ExportLogs {
    /// Admit the first failure and then one per interval using monotonic time.
    fn allow_error(&self, now: Instant) -> bool {
        self.last_error.lock().is_ok_and(|mut last_error| {
            if last_error.is_some_and(|last| now.saturating_duration_since(last) < ERROR_LOG_INTERVAL) {
                return false;
            }
            *last_error = Some(now);
            true
        })
    }
}

impl<S: Subscriber> Filter<S> for ExportLogs {
    fn enabled(&self, meta: &Metadata<'_>, _ctx: &Context<'_, S>) -> bool {
        // Feature unification can enable transport diagnostics in embedding
        // binaries. The exporter may log collector responses verbatim.
        meta.target() != EXPORTER_TARGET
    }

    fn event_enabled(&self, event: &Event<'_>, _ctx: &Context<'_, S>) -> bool {
        let metadata = event.metadata();
        metadata.target() != SDK_TARGET || metadata.name() != EXPORT_ERROR || self.allow_error(Instant::now())
    }
}

/// Preserve failed export results while removing potentially sensitive payloads.
pub(super) struct RedactedExporter(
    /// The configured OTLP transport.
    pub(super) opentelemetry_otlp::SpanExporter,
);

impl fmt::Debug for RedactedExporter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedactedExporter").finish_non_exhaustive()
    }
}

impl SpanExporter for RedactedExporter {
    async fn export(&self, batch: Vec<SpanData>) -> OTelSdkResult {
        self.0.export(batch).await.map_err(redact_export_error)
    }

    fn set_resource(&mut self, resource: &Resource) {
        self.0.set_resource(resource);
    }
}

// ---------------------------------------------------------------------------
// Export Error Redaction
// ---------------------------------------------------------------------------

/// Replace the exporter-supplied string, which can include collector responses
/// with echoed credentials. The SDK also uses this result for shutdown errors.
fn redact_export_error(error: OTelSdkError) -> OTelSdkError {
    match error {
        OTelSdkError::InternalFailure(_) => OTelSdkError::InternalFailure("OTLP span export failed".to_owned()),
        OTelSdkError::AlreadyShutdown | OTelSdkError::Timeout(_) => error,
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_error_log_interval_starts_at_the_last_reported_failure() -> Result<(), &'static str> {
        let logs = ExportLogs::default();
        let start = Instant::now();
        assert!(logs.allow_error(start));
        assert!(
            !logs.allow_error(
                start
                    .checked_add(Duration::from_secs(59))
                    .ok_or("fixture time overflowed")?
            )
        );
        let next = start.checked_add(ERROR_LOG_INTERVAL).ok_or("fixture time overflowed")?;
        assert!(logs.allow_error(next));
        assert!(!logs.allow_error(next));
        Ok(())
    }

    #[test]
    fn export_error_discards_collector_text_and_preserves_timeout() {
        let error = redact_export_error(OTelSdkError::InternalFailure(
            "collector echoed a fixture value".to_owned(),
        ));
        assert_eq!(error.to_string(), "Operation failed: OTLP span export failed");
        let duration = Duration::from_secs(3);
        let timeout = redact_export_error(OTelSdkError::Timeout(duration));
        assert!(matches!(timeout, OTelSdkError::Timeout(value) if value == duration));
    }
}
