// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Runtime export-failure logs from an isolated, OTLP-enabled Praxis process.

#![forbid(unsafe_code)]
#![cfg(feature = "otel")]

#[cfg(test)]
mod tests {
    use std::{error::Error, io, process::Command, sync::mpsc, time::Duration};

    use opentelemetry_proto::tonic::collector::trace::v1::{
        ExportTraceServiceRequest, ExportTraceServiceResponse,
        trace_service_server::{TraceService, TraceServiceServer},
    };
    use praxis_core::config::Config;
    use praxis_test_utils::{bind_unique_port, free_port, http_send, parse_status, start_proxy};

    // ---------------------------------------------------------------------------
    // Constants
    // ---------------------------------------------------------------------------

    /// Child marker for the test binary with the same feature set as the parent.
    const CHILD: &str = "PRAXIS_OTEL_LOGGING_CHILD";

    /// Printed before the tracing guard flushes and shuts down the SDK.
    const RUNTIME_END: &str = "export logging fixture finished sending requests";

    /// Synthetic credential checked by the collector and echoed in its rejection.
    const COLLECTOR_TOKEN: &str = "fixture-collector-token";

    /// Observable SDK event name when an export fails.
    const EXPORT_ERROR: &str = "BatchSpanProcessor.ExportError";

    // ---------------------------------------------------------------------------
    // Tests
    // ---------------------------------------------------------------------------

    #[test]
    fn failed_span_exports_are_logged_during_runtime_without_credentials() -> Result<(), Box<dyn Error>> {
        if std::env::var_os(CHILD).is_some() {
            return exercise_failed_exports();
        }
        let output = run_child("tests::failed_span_exports_are_logged_during_runtime_without_credentials")?;
        let (logs, _) = output
            .split_once(RUNTIME_END)
            .ok_or("child did not finish its requests")?;
        assert_eq!(
            logs.matches(EXPORT_ERROR).count(),
            1,
            "the first two completed exports should produce one error before shutdown"
        );
        assert!(
            logs.contains("OTLP span export failed"),
            "log should describe the failed export"
        );
        Ok(())
    }

    #[test]
    fn sdk_diagnostics_stay_out_of_exported_request_spans() -> Result<(), Box<dyn Error>> {
        if std::env::var_os(CHILD).is_none() {
            let logs = run_child("tests::sdk_diagnostics_stay_out_of_exported_request_spans")?;
            assert!(
                logs.contains("SDK queue is full"),
                "process log must retain SDK diagnostics"
            );
            return Ok(());
        }

        let (exports, _runtime, collector_port) = start_collector()?;
        let config = Config::from_yaml(&proxy_config(free_port(), collector_port))?;
        let _tracing = praxis_core::logging::init_tracing(&config)?;
        tracing::info_span!("http_request").in_scope(|| {
            tracing::warn!(target: "opentelemetry_sdk", "SDK queue is full");
            tracing::info!("request accepted");
        });

        let batch = exports.recv_timeout(Duration::from_secs(15))?;
        let request = batch
            .resource_spans
            .iter()
            .flat_map(|resource| &resource.scope_spans)
            .flat_map(|scope| &scope.spans)
            .find(|span| span.name == "http_request")
            .ok_or("request span missing")?;
        let events: Vec<_> = request.events.iter().map(|event| event.name.as_str()).collect();
        assert_eq!(events, ["request accepted"]);
        Ok(())
    }

    // ---------------------------------------------------------------------------
    // Test Utilities
    // ---------------------------------------------------------------------------

    /// Authenticated export attempts received by the local collector.
    type Exports = mpsc::Receiver<ExportTraceServiceRequest>;

    /// Collector that rejects every span export and reports attempts with the credential.
    struct RejectingCollector(mpsc::Sender<ExportTraceServiceRequest>);

    #[tonic::async_trait]
    impl TraceService for RejectingCollector {
        async fn export(
            &self,
            request: tonic::Request<ExportTraceServiceRequest>,
        ) -> Result<tonic::Response<ExportTraceServiceResponse>, tonic::Status> {
            if let Some(token) = request.metadata().get("x-collector-token")
                && token == COLLECTOR_TOKEN
            {
                let _notified = self.0.send(request.into_inner());
                return Err(tonic::Status::unauthenticated(format!(
                    "collector rejected {COLLECTOR_TOKEN}"
                )));
            }
            Err(tonic::Status::unauthenticated("collector credential missing"))
        }
    }

    /// Serve a collector on a port that stays bound from reservation to shutdown.
    fn start_collector() -> io::Result<(Exports, tokio::runtime::Runtime, u16)> {
        let (notifications, rejected) = mpsc::channel();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()?;
        let (listener, port) = bind_unique_port();
        listener.set_nonblocking(true)?;
        let listener = {
            let _runtime = runtime.enter();
            tokio::net::TcpListener::from_std(listener)?
        };
        let service = TraceServiceServer::new(RejectingCollector(notifications));
        runtime.spawn(async move {
            tonic::transport::Server::builder()
                .add_service(service)
                .serve_with_incoming(tonic::transport::server::TcpIncoming::from(listener))
                .await
        });
        Ok((rejected, runtime, port))
    }

    /// Install production tracing in a fresh copy of this feature-enabled test binary.
    fn run_child(test: &str) -> Result<String, Box<dyn Error>> {
        let mut command = Command::new(std::env::current_exe()?);
        for variable in [
            "OTEL_EXPORTER_OTLP_ENDPOINT",
            "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
            "OTEL_EXPORTER_OTLP_TRACES_PROTOCOL",
            "OTEL_EXPORTER_OTLP_HEADERS",
            "OTEL_EXPORTER_OTLP_TRACES_HEADERS",
            "OTEL_EXPORTER_OTLP_INSECURE",
            "OTEL_EXPORTER_OTLP_TRACES_INSECURE",
            "OTEL_RESOURCE_ATTRIBUTES",
        ] {
            command.env_remove(variable);
        }
        let output = command
            .args(["--exact", test, "--nocapture"])
            .env(CHILD, "1")
            .env("RUST_LOG", "info")
            .env("PRAXIS_LOG_FORMAT", "json")
            .env("OTEL_EXPORTER_OTLP_PROTOCOL", "grpc")
            .output()?;
        let logs = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!logs.contains(COLLECTOR_TOKEN), "logs contain an exporter credential");
        assert!(output.status.success(), "isolated OTLP test failed: {logs}");
        Ok(logs)
    }

    /// Exercise live request spans and log the boundary before shutdown.
    fn exercise_failed_exports() -> Result<(), Box<dyn Error>> {
        let (rejected, _runtime, collector_port) = start_collector()?;
        let config = Config::from_yaml(&proxy_config(free_port(), collector_port))?;
        let _tracing = praxis_core::logging::init_tracing(&config)?;
        let proxy = start_proxy(&config);
        for _ in 0..3 {
            let response = http_send(
                proxy.addr(),
                "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            );
            assert_eq!(parse_status(&response), 200);
        }

        for _ in 0..3 {
            let _batch = rejected.recv_timeout(Duration::from_secs(15))?;
        }
        tracing::info!("{RUNTIME_END}");
        Ok(())
    }

    /// Configure synchronous logging and one span per batch for deterministic export.
    fn proxy_config(proxy_port: u16, collector_port: u16) -> String {
        format!(
            r#"
runtime:
  logging:
    non_blocking: false
telemetry:
  otlp_endpoint: "http://127.0.0.1:{collector_port}"
  otlp_headers:
    x-collector-token: "{COLLECTOR_TOKEN}"
  service_name: "praxis-export-logging-test"
  sampling_rate: 1.0
  batch_size: 1
listeners:
  - name: web
    address: "127.0.0.1:{proxy_port}"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
        body: ok
"#
        )
    }
}
