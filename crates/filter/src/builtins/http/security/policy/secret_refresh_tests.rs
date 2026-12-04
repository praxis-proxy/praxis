// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Secret refresh through a built `policy` filter: rotation, failure
//! reporting, and the refresh thread's lifecycle.

use std::{
    path::{Path, PathBuf},
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use http::Method;
use metrics_exporter_prometheus::PrometheusRecorder;
use ppe::praxis_policy_core::{
    engine::PolicyEngine,
    secrets::{SecretError, SecretProvider, SecretProviderConfig, SecretProviderFactory, SecretsConfig},
};
use tempfile::TempDir;
use zeroize::Zeroizing;

use super::{
    PolicyFilter,
    config::{BodyAccessMode, ContextMetaConfig, LlmOptions, PolicyFilterConfig, RefreshInterval, SecretRefreshConfig},
    register_secret_provider_factory,
    secret_refresh::Refresh,
};
use crate::{
    FilterAction,
    filter::HttpFilter as _,
    test_utils::{make_filter_context, make_request},
};

#[tokio::test(flavor = "multi_thread")]
async fn the_timer_adopts_a_rotated_value_without_a_rebuild() {
    let fixture = Fixture::new("test-refresh-rotation", "");
    fixture.write_value("first");
    let filter = fixture.filter(5);
    assert_eq!(asserted_key(&filter).await.as_deref(), Some("first"));

    fixture.write_value("second");
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut seen = asserted_key(&filter).await;
    while seen.as_deref() != Some("second") && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(250)).await;
        seen = asserted_key(&filter).await;
    }

    assert_eq!(
        seen.as_deref(),
        Some("second"),
        "the next request after a timer refresh carries the rotated value"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_refresh_keeps_the_last_good_value_and_reports_it() {
    let fixture = Fixture::new("test-refresh-failure", "");
    fixture.write_value("good");
    let filter = fixture.filter(0);
    let pass = fixture.pass(&filter, Duration::from_secs(10));
    let recorder = recorder();

    std::fs::remove_file(&fixture.value_path).expect("remove the secret file");
    let rendered = run(&recorder, &pass);

    assert!(
        rendered.contains(&fixture.series("praxis_policy_secrets_healthy", "0")),
        "a failing provider reads unhealthy: {rendered}"
    );
    assert!(
        rendered.contains(&fixture.series("praxis_policy_secrets_refresh_failures_total", "1")),
        "the failure is counted: {rendered}"
    );
    assert_eq!(
        asserted_key(&filter).await.as_deref(),
        Some("good"),
        "the last good value stays in use"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_recovered_provider_reports_healthy_and_serves_the_new_value() {
    let fixture = Fixture::new("test-refresh-recovery", "");
    fixture.write_value("good");
    let filter = fixture.filter(0);
    let pass = fixture.pass(&filter, Duration::from_secs(10));
    let recorder = recorder();
    std::fs::remove_file(&fixture.value_path).expect("remove the secret file");
    run(&recorder, &pass);

    fixture.write_value("recovered");
    let rendered = run(&recorder, &pass);

    assert!(
        rendered.contains(&fixture.series("praxis_policy_secrets_healthy", "1")),
        "a recovered provider reads healthy: {rendered}"
    );
    assert!(
        rendered.contains(&fixture.series("praxis_policy_secrets_last_success_timestamp_seconds", "")),
        "the last success time is published: {rendered}"
    );
    assert_eq!(asserted_key(&filter).await.as_deref(), Some("recovered"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refresh_that_times_out_reads_unhealthy_and_keeps_the_value() {
    let fixture = Fixture::new("test-refresh-timeout", "");
    fixture.write_value("good");
    let filter = fixture.filter(0);
    let pass = fixture.pass(&filter, Duration::from_millis(50));
    let recorder = recorder();

    fixture.hang.store(true, Ordering::SeqCst);
    let rendered = run(&recorder, &pass);
    fixture.hang.store(false, Ordering::SeqCst);

    assert!(
        rendered.contains(&fixture.series("praxis_policy_secrets_healthy", "0")),
        "a provider the pass never finished reads unhealthy: {rendered}"
    );
    assert!(
        rendered.contains(&fixture.series("praxis_policy_secrets_refresh_failures_total", "1")),
        "the timeout is counted: {rendered}"
    );
    assert_eq!(
        asserted_key(&filter).await.as_deref(),
        Some("good"),
        "the last good value stays in use"
    );
}

#[test]
fn a_pass_reports_the_engines_gone_once_the_filter_is_dropped() {
    let fixture = Fixture::new("test-refresh-gone", "");
    fixture.write_value("value");
    let filter = fixture.filter(0);
    let pass = fixture.pass(&filter, Duration::from_secs(10));

    drop(filter);

    assert!(
        !pass.run(&AtomicBool::new(false)),
        "a pass over dropped engines ends the refresh"
    );
}

#[test]
fn a_stopped_pass_publishes_nothing() {
    let fixture = Fixture::new("test-refresh-stopped", "");
    fixture.write_value("value");
    let filter = fixture.filter(0);
    let pass = fixture.pass(&filter, Duration::from_secs(10));
    let recorder = recorder();

    let rendered = metrics::with_local_recorder(&recorder, || {
        assert!(pass.run(&AtomicBool::new(true)), "the engines are alive");
        recorder.handle().render()
    });

    assert!(
        !rendered.contains("praxis_policy_secrets_healthy"),
        "a stopped refresh leaves the series to its replacement: {rendered}"
    );
}

#[test]
fn a_replaced_pass_neither_publishes_nor_clears_the_new_series() {
    let fixture = Fixture::new("test-refresh-replaced", "");
    fixture.write_value("value");
    let filter = fixture.filter(0);
    let recorder = recorder();
    let old = fixture.pass(&filter, Duration::from_secs(10));
    let new = fixture.pass(&filter, Duration::from_secs(10));
    run(&recorder, &new);

    std::fs::remove_file(&fixture.value_path).expect("remove the secret file");
    let rendered = metrics::with_local_recorder(&recorder, || {
        assert!(old.run(&AtomicBool::new(false)), "the engines are alive");
        drop(old);
        recorder.handle().render()
    });

    assert!(
        rendered.contains(&fixture.series("praxis_policy_secrets_healthy", "1")),
        "only the newest pass for a config_path publishes or clears it: {rendered}"
    );
}

#[test]
fn a_replacement_zeroes_only_the_providers_it_dropped() {
    let fixture = Fixture::new("test-refresh-retired", "");
    fixture.write_value("value");
    let filter = fixture.filter(0);
    let recorder = recorder();
    let old = fixture.pass(&filter, Duration::from_secs(10));
    run(&recorder, &old);
    let claim = |providers: &str| {
        let secrets: SecretsConfig = serde_yaml::from_str(&format!(
            "providers:\n  rotating: {{ kind: env }}\n  added: {{ kind: env }}\nvalues:\n{providers}"
        ))
        .expect("valid secrets block");
        metrics::with_local_recorder(&recorder, || {
            let pass = Refresh::new(&fixture.label(), &secrets, weak(&filter), Duration::from_secs(10));
            (pass, recorder.handle().render())
        })
    };

    let (_kept, rendered) = claim("  a: { provider: rotating, ref: HOME }\n  b: { provider: added, ref: HOME }");
    assert!(
        rendered.contains(&fixture.series("praxis_policy_secrets_healthy", "1")),
        "a provider the replacement still uses keeps its series: {rendered}"
    );

    let (_moved, rendered) = claim("  b: { provider: added, ref: HOME }");
    assert!(
        rendered.contains(&fixture.series("praxis_policy_secrets_healthy", "0"))
            && rendered.contains(&fixture.series("praxis_policy_secrets_last_success_timestamp_seconds", "0")),
        "a provider the replacement dropped is zeroed: {rendered}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unchanged_value_stays_in_use_after_a_reread() {
    let fixture = Fixture::new("test-refresh-unchanged", "");
    fixture.write_value("same");
    let filter = fixture.filter(0);
    let pass = fixture.pass(&filter, Duration::from_secs(10));

    let rendered = run(&recorder(), &pass);

    assert!(
        rendered.contains(&fixture.series("praxis_policy_secrets_healthy", "1")),
        "an unchanged reread is healthy: {rendered}"
    );
    assert_eq!(asserted_key(&filter).await.as_deref(), Some("same"));
}

#[test]
fn dropping_the_last_pass_zeroes_its_gauges() {
    let fixture = Fixture::new("test-refresh-cleared", "");
    fixture.write_value("value");
    let filter = fixture.filter(0);
    let recorder = recorder();
    let pass = fixture.pass(&filter, Duration::from_secs(10));
    run(&recorder, &pass);

    let rendered = metrics::with_local_recorder(&recorder, || {
        drop(pass);
        recorder.handle().render()
    });

    assert!(
        rendered.contains(&fixture.series("praxis_policy_secrets_healthy", "0"))
            && rendered.contains(&fixture.series("praxis_policy_secrets_last_success_timestamp_seconds", "0")),
        "a removed filter's gauges are cleared: {rendered}"
    );
}

#[test]
fn providers_backing_no_value_are_not_reported() {
    let fixture = Fixture::new("test-refresh-unused-provider", "");
    fixture.write_value("value");
    let filter = fixture.filter(0);
    let secrets: SecretsConfig = serde_yaml::from_str(
        "providers:\n  rotating: { kind: env }\n  idle: { kind: env }\nvalues:\n  \
         upstream_key: { provider: rotating, ref: HOME }",
    )
    .expect("valid secrets block");
    let pass = Refresh::new(&fixture.label(), &secrets, weak(&filter), Duration::from_secs(10));
    let recorder = recorder();

    let rendered = run(&recorder, &pass);

    assert!(
        rendered.contains("provider=\"rotating\"") && !rendered.contains("provider=\"idle\""),
        "only providers backing a declared value are reported: {rendered}"
    );
}

#[test]
fn a_policy_without_secrets_starts_no_refresher() {
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("policy.yaml");
    std::fs::write(&path, LLM_POST_ROUTE).expect("write policy");
    let filter = PolicyFilter::new(config(path.to_str().expect("utf8 path").to_owned(), 60), None)
        .expect("filter should construct");

    assert!(
        !filter.refreshes_secrets(),
        "no declared secret means no refresh thread"
    );
}

#[test]
fn a_refresher_starts_only_when_something_can_trigger_it() {
    let fixture = Fixture::new("test-refresh-triggers", "");
    fixture.write_value("value");

    assert!(
        fixture.filter(60).refreshes_secrets(),
        "the timer refreshes declared values"
    );
    assert!(
        !fixture.filter(0).refreshes_secrets(),
        "with the timer off and no `file` value to watch, nothing would trigger a refresh"
    );
}

#[test]
fn rebuilt_filters_leave_no_refresh_thread_behind() {
    let fixture = Fixture::new("test-refresh-rebuilds", "");
    fixture.write_value("value");

    for build in 0..5 {
        let filter = fixture.filter(60);
        assert!(filter.refreshes_secrets(), "build {build}: a refresh thread runs");
        let engines = filter.engines();
        let held: Vec<usize> = engines.iter().map(Arc::weak_count).collect();

        drop(filter);

        let released: Vec<usize> = engines
            .iter()
            .map(|engine| Arc::weak_count(engine).saturating_add(1))
            .collect();
        assert_eq!(
            released, held,
            "build {build}: dropping the filter joins its thread, which releases its engine reference"
        );
    }
}

#[test]
fn an_inference_post_hook_policy_refreshes_both_engines() {
    let fixture = Fixture::new("test-refresh-two-engines", LLM_POST_ROUTE);
    fixture.write_value("value");
    let filter = fixture.filter(60);
    let engines = filter.engines();
    assert_eq!(engines.len(), 2, "the response-context engine is built");

    let before = fixture.reads.load(Ordering::SeqCst);
    let pass = fixture.pass(&filter, Duration::from_secs(10));
    assert!(pass.run(&AtomicBool::new(false)), "the engines are alive");
    assert_eq!(
        fixture.reads.load(Ordering::SeqCst).saturating_sub(before),
        2,
        "one pass re-reads the value once per engine"
    );

    drop(pass);
    let held: Vec<usize> = engines.iter().map(Arc::weak_count).collect();
    drop(filter);
    let released: Vec<usize> = engines
        .iter()
        .map(|engine| Arc::weak_count(engine).saturating_add(1))
        .collect();
    assert_eq!(released, held, "the refresh thread held both engines");
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// An L7 policy asserting one secret as `x-api-key`. `{kind}`, `{path}` and
/// `{routes}` are filled per test.
const ASSERTION_POLICY: &str = r#"secrets:
  providers:
    rotating: { kind: "{kind}" }
  values:
    upstream_key: { provider: rotating, ref: "{path}" }
global:
  assertions:
    request:
      headers:
        - name: x-api-key
          from: secret.upstream_key
{routes}"#;

/// An inference route with a metadata-only post rule, which gives the filter
/// a second engine.
const LLM_POST_ROUTE: &str = r#"routes:
  - llm: "*"
    authorization:
      post_invocation:
        - "require(http.status != 500)"
"#;

/// A policy reading one secret from a file through a test provider kind.
struct Fixture {
    /// Holds the policy and the secret file.
    _dir: TempDir,
    /// While set, the provider's reads never complete.
    hang: Arc<AtomicBool>,
    /// The policy document.
    policy_path: PathBuf,
    /// Reads made by the provider, across every engine.
    reads: Arc<AtomicUsize>,
    /// The file the secret is read from.
    value_path: PathBuf,
}

impl Fixture {
    /// Register `kind` and write a policy using it, with `routes` appended.
    fn new(kind: &'static str, routes: &str) -> Self {
        let reads = Arc::new(AtomicUsize::new(0));
        let hang = Arc::new(AtomicBool::new(false));
        let (counter, hung) = (Arc::clone(&reads), Arc::clone(&hang));
        register_secret_provider_factory(
            kind,
            Arc::new(move || {
                Box::new(ReadFileFactory {
                    hang: Arc::clone(&hung),
                    kind,
                    reads: Arc::clone(&counter),
                })
            }),
        );
        let dir = TempDir::new().expect("tempdir");
        let value_path = dir.path().join("api-key");
        let policy_path = dir.path().join("policy.yaml");
        let policy = ASSERTION_POLICY
            .replace("{kind}", kind)
            .replace("{path}", value_path.to_str().expect("utf8 path"))
            .replace("{routes}", routes);
        std::fs::write(&policy_path, policy).expect("write policy");
        Self {
            _dir: dir,
            hang,
            policy_path,
            reads,
            value_path,
        }
    }

    /// Build the filter with a refresh interval of `interval_secs`.
    fn filter(&self, interval_secs: u64) -> PolicyFilter {
        let path = self.policy_path.to_str().expect("utf8 path").to_owned();
        PolicyFilter::new(config(path, interval_secs), None).expect("filter should construct")
    }

    /// The `config_path` the filter's series carry.
    fn label(&self) -> String {
        self.policy_path.to_str().expect("utf8 path").to_owned()
    }

    /// A refresh pass over `filter`'s engines, as the thread runs, with each
    /// engine bounded by `limit`.
    fn pass(&self, filter: &PolicyFilter, limit: Duration) -> Refresh {
        let policy = std::fs::read_to_string(&self.policy_path).expect("read policy");
        let secrets = serde_yaml::from_str::<serde_yaml::Value>(&policy)
            .ok()
            .and_then(|doc| doc.get("secrets").cloned())
            .and_then(|block| serde_yaml::from_value::<SecretsConfig>(block).ok())
            .expect("the policy declares secrets");
        Refresh::new(&self.label(), &secrets, weak(filter), limit)
    }

    /// The rendered series `name` for the fixture's provider, with `value`
    /// when it is not empty.
    fn series(&self, name: &str, value: &str) -> String {
        let labels = format!("{name}{{config_path=\"{}\",provider=\"rotating\"}}", self.label());
        if value.is_empty() {
            labels
        } else {
            format!("{labels} {value}")
        }
    }

    /// Replace the secret file's contents.
    fn write_value(&self, value: &str) {
        std::fs::write(&self.value_path, value).expect("write secret");
    }
}

/// A recorder to render the metrics a test publishes.
fn recorder() -> PrometheusRecorder {
    metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder()
}

/// Run `pass` with `recorder` installed and render what it holds.
fn run(recorder: &PrometheusRecorder, pass: &Refresh) -> String {
    metrics::with_local_recorder(recorder, || {
        assert!(pass.run(&AtomicBool::new(false)), "the engines are alive");
        recorder.handle().render()
    })
}

/// Weak references to every engine `filter` owns.
fn weak(filter: &PolicyFilter) -> Vec<Weak<PolicyEngine>> {
    filter.engines().iter().map(Arc::downgrade).collect()
}

/// Filter config with the given refresh interval and file watching off.
fn config(config_path: String, interval_secs: u64) -> PolicyFilterConfig {
    PolicyFilterConfig {
        environment: None,
        config_path,
        allow_private_idp: false,
        trusted_private_endpoints: vec![],
        trusted_proxies: vec![],
        body_access: BodyAccessMode::ReadOnly,
        require_protocol_metadata: true,
        init_timeout_secs: 30,
        max_buffer_bytes: 10_485_760,
        llm: LlmOptions::default(),
        context_headers: std::collections::HashMap::default(),
        context_meta: ContextMetaConfig::default(),
        secrets: SecretRefreshConfig {
            refresh_interval_secs: RefreshInterval::try_from(interval_secs).expect("valid interval"),
            watch_files: false,
        },
    }
}

/// The `x-api-key` value one request receives.
async fn asserted_key(filter: &PolicyFilter) -> Option<String> {
    let req = make_request(Method::GET, "/");
    let mut ctx = make_filter_context(&req);
    let action = filter.on_request(&mut ctx).await.expect("header phase ran");
    assert!(matches!(action, FilterAction::Continue), "got {action:?}");
    ctx.request_headers_to_set
        .iter()
        .find(|(name, _)| name.as_str() == "x-api-key")
        .and_then(|(_, value)| value.to_str().ok())
        .map(str::to_owned)
}

/// Reads the file named by the reference; a missing file is not found.
struct ReadFile {
    /// While set, reads never complete.
    hang: Arc<AtomicBool>,
    /// Reads made, shared with the fixture.
    reads: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl SecretProvider for ReadFile {
    async fn get_secret(&self, reference: &str) -> Result<Zeroizing<String>, SecretError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        if self.hang.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        std::fs::read_to_string(Path::new(reference))
            .map(Zeroizing::new)
            .map_err(|_unreadable| SecretError::NotFound {
                reference: reference.to_owned(),
            })
    }
}

/// Builds [`ReadFile`] under a test kind.
struct ReadFileFactory {
    /// Shared with each provider it builds.
    hang: Arc<AtomicBool>,
    /// The kind it registers under.
    kind: &'static str,
    /// Reads made, shared with the fixture.
    reads: Arc<AtomicUsize>,
}

impl SecretProviderFactory for ReadFileFactory {
    fn kind(&self) -> &str {
        self.kind
    }

    fn build(&self, _config: &SecretProviderConfig) -> Result<Arc<dyn SecretProvider>, SecretError> {
        Ok(Arc::new(ReadFile {
            hang: Arc::clone(&self.hang),
            reads: Arc::clone(&self.reads),
        }))
    }
}
