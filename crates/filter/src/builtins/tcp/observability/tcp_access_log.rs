// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! TCP connection access log filter.

use async_trait::async_trait;
use tracing::info;

use crate::{
    EmptyFilterConfig,
    actions::FilterAction,
    filter::FilterError,
    parse_filter_config,
    tcp_filter::{TcpFilter, TcpFilterContext},
};

// -----------------------------------------------------------------------------
// TcpAccessLogFilter
// -----------------------------------------------------------------------------

/// Logs TCP connection events.
///
/// Both records include `fallback_from`: the routed cluster when
/// `tcp_load_balancer` failed the connection over to its `fallback_cluster`,
/// `-` otherwise. The accepted record sees it only when this filter runs after
/// the load balancer, as with `upstream`.
///
/// # YAML configuration
///
/// ```yaml
/// filter: tcp_access_log
/// # no configurable parameters
/// ```
///
/// # Example
///
/// ```ignore
/// use praxis_filter::TcpAccessLogFilter;
///
/// let yaml = serde_yaml::Value::Null;
/// let filter = TcpAccessLogFilter::from_config(&yaml).unwrap();
/// assert_eq!(filter.name(), "tcp_access_log");
/// ```
pub struct TcpAccessLogFilter;

impl TcpAccessLogFilter {
    /// Create from YAML config.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if the YAML config is invalid.
    ///
    /// [`FilterError`]: crate::FilterError
    pub fn from_config(config: &serde_yaml::Value) -> Result<Box<dyn TcpFilter>, FilterError> {
        let _: EmptyFilterConfig = parse_filter_config("tcp_access_log", config)?;
        Ok(Box::new(Self))
    }
}

#[async_trait]
impl TcpFilter for TcpAccessLogFilter {
    fn name(&self) -> &'static str {
        "tcp_access_log"
    }

    async fn on_connect(&self, ctx: &mut TcpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        info!(
            remote = ctx.remote_addr,
            local = ctx.local_addr,
            upstream = ctx.upstream_addr.as_deref().unwrap_or("-"),
            sni = ctx.sni.unwrap_or("-"),
            fallback_from = ctx.fallback_from.as_deref().unwrap_or("-"),
            "TCP connection accepted"
        );
        Ok(FilterAction::Continue)
    }

    async fn on_disconnect(&self, ctx: &mut TcpFilterContext<'_>) -> Result<(), FilterError> {
        let duration_ms = u64::try_from(ctx.connect_time.elapsed().as_millis()).unwrap_or(u64::MAX);
        info!(
            remote = ctx.remote_addr,
            upstream = ctx.upstream_addr.as_deref().unwrap_or("-"),
            sni = ctx.sni.unwrap_or("-"),
            duration_ms,
            bytes_in = ctx.bytes_in,
            bytes_out = ctx.bytes_out,
            fallback_from = ctx.fallback_from.as_deref().unwrap_or("-"),
            "TCP connection closed"
        );
        Ok(())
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
    clippy::panic,
    reason = "tests"
)]
mod tests {
    use std::time::Instant;

    use super::*;

    #[test]
    fn from_config_succeeds() {
        let filter = TcpAccessLogFilter::from_config(&serde_yaml::Value::Null).unwrap();
        assert_eq!(filter.name(), "tcp_access_log", "filter name should be tcp_access_log");
    }

    #[test]
    fn from_config_rejects_unknown_fields() {
        let yaml: serde_yaml::Value = serde_yaml::from_str("bogus: true").unwrap();
        let result = TcpAccessLogFilter::from_config(&yaml);
        assert!(result.is_err(), "unknown fields should be rejected");
    }

    #[tokio::test]
    async fn on_connect_returns_ok() {
        let filter = TcpAccessLogFilter;
        let mut ctx = TcpFilterContext {
            remote_addr: "127.0.0.1:12345",
            local_addr: "0.0.0.0:9000",
            sni: None,
            upstream_addr: Some(std::borrow::Cow::Borrowed("10.0.0.1:80")),
            lb_selection: None,
            cluster: None,
            fallback_from: None,
            health_registry: None,
            kv_stores: None,
            connect_time: Instant::now(),
            bytes_in: 0,
            bytes_out: 0,
        };
        let action = filter.on_connect(&mut ctx).await.unwrap();
        assert!(matches!(action, FilterAction::Continue), "on_connect should continue");
    }

    #[tokio::test]
    async fn on_disconnect_returns_ok() {
        let filter = TcpAccessLogFilter;
        let mut ctx = TcpFilterContext {
            remote_addr: "127.0.0.1:12345",
            local_addr: "0.0.0.0:9000",
            sni: None,
            upstream_addr: Some(std::borrow::Cow::Borrowed("10.0.0.1:80")),
            lb_selection: None,
            cluster: None,
            fallback_from: None,
            health_registry: None,
            kv_stores: None,
            connect_time: Instant::now(),
            bytes_in: 1024,
            bytes_out: 2048,
        };
        filter.on_disconnect(&mut ctx).await.unwrap();
    }

    #[test]
    fn records_log_fallback_from() {
        let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
        for (fallback_from, expected) in [
            (None, r#"fallback_from="-""#),
            (Some("tcp-a"), r#"fallback_from="tcp-a""#),
        ] {
            let mut ctx = TcpFilterContext {
                remote_addr: "127.0.0.1:12345",
                local_addr: "0.0.0.0:9000",
                sni: None,
                upstream_addr: Some(std::borrow::Cow::Borrowed("10.0.0.2:80")),
                lb_selection: None,
                cluster: Some("tcp-b".into()),
                fallback_from: fallback_from.map(Into::into),
                health_registry: None,
                kv_stores: None,
                connect_time: Instant::now(),
                bytes_in: 0,
                bytes_out: 0,
            };
            let logs = crate::test_utils::capture_logs(|| {
                runtime.block_on(async {
                    drop(TcpAccessLogFilter.on_connect(&mut ctx).await.unwrap());
                    TcpAccessLogFilter.on_disconnect(&mut ctx).await.unwrap();
                });
            });
            for record in ["TCP connection accepted", "TCP connection closed"] {
                let line = logs.lines().find(|line| line.contains(record)).unwrap();
                assert!(line.contains(expected), "{record:?} should log {expected}: {line}");
            }
        }
    }
}
