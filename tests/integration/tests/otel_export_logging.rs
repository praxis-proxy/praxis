// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Runtime export-failure logs from the Praxis process.

#![forbid(unsafe_code)]
#![cfg(feature = "otel")]

#[cfg(test)]
mod tests {
    use std::{error::Error, io, sync::mpsc, time::Duration};

    use opentelemetry_proto::tonic::collector::trace::v1::{
        ExportTraceServiceRequest, ExportTraceServiceResponse,
        trace_service_server::{TraceService, TraceServiceServer},
    };
    use praxis_test_utils::{PraxisProcess, bind_unique_port, free_port, http_send, parse_status};

    // ---------------------------------------------------------------------------
    // Constants
    // ---------------------------------------------------------------------------

    /// Synthetic credential checked by the collector and echoed in its rejection.
    const COLLECTOR_TOKEN: &str = "fixture-collector-token";

    /// Observable SDK event name when an export fails.
    const EXPORT_ERROR: &str = "BatchSpanProcessor.ExportError";

    // ---------------------------------------------------------------------------
    // Tests
    // ---------------------------------------------------------------------------

    #[test]
    fn failed_span_exports_are_logged_during_runtime_without_credentials() -> Result<(), Box<dyn Error>> {
        let (rejected, _runtime, collector_port) = start_collector()?;
        let (proxy, address) = start_proxy(collector_port);
        for _ in 0..3 {
            let response = http_send(
                &address,
                "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            );
            assert_eq!(parse_status(&response), 200);
        }

        for _ in 0..3 {
            rejected.recv_timeout(Duration::from_secs(15))?;
        }
        let logs = proxy.logs();
        assert_eq!(
            logs.matches(EXPORT_ERROR).count(),
            1,
            "the first two completed exports should produce one error before shutdown"
        );
        assert!(
            logs.contains("OTLP span export failed"),
            "log should describe the failed export"
        );
        assert!(!logs.contains(COLLECTOR_TOKEN), "logs contain an exporter credential");
        Ok(())
    }

    // ---------------------------------------------------------------------------
    // Test Utilities
    // ---------------------------------------------------------------------------

    /// Collector that rejects every span export and reports attempts with the credential.
    struct RejectingCollector(mpsc::Sender<()>);

    #[tonic::async_trait]
    impl TraceService for RejectingCollector {
        async fn export(
            &self,
            request: tonic::Request<ExportTraceServiceRequest>,
        ) -> Result<tonic::Response<ExportTraceServiceResponse>, tonic::Status> {
            if let Some(token) = request.metadata().get("x-collector-token")
                && token == COLLECTOR_TOKEN
            {
                let _notified = self.0.send(());
                return Err(tonic::Status::unauthenticated(format!(
                    "collector rejected {COLLECTOR_TOKEN}"
                )));
            }
            Err(tonic::Status::unauthenticated("collector credential missing"))
        }
    }

    /// Serve a collector on a port that stays bound from reservation to shutdown.
    fn start_collector() -> io::Result<(mpsc::Receiver<()>, tokio::runtime::Runtime, u16)> {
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

    /// Start a proxy that writes JSON logs at the default info level.
    fn start_proxy(collector_port: u16) -> (PraxisProcess, String) {
        let proxy_port = free_port();
        let address = format!("127.0.0.1:{proxy_port}");
        let proxy = PraxisProcess::spawn_with_env(
            &proxy_config(proxy_port, collector_port),
            &address,
            &[
                ("RUST_LOG", "info"),
                ("PRAXIS_LOG_FORMAT", "json"),
                ("OTEL_EXPORTER_OTLP_PROTOCOL", "grpc"),
                ("OTEL_EXPORTER_OTLP_TRACES_HEADERS", ""),
                ("OTEL_RESOURCE_ATTRIBUTES", ""),
            ],
        );
        (proxy, address)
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
