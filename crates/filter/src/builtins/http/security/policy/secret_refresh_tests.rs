// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Secret refresh through a built `policy` filter: rotation, failure
//! reporting, and the refresh thread's lifecycle.

use std::{
    path::{Path, PathBuf},
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    },
    time::{Duration, Instant, SystemTime},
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
    config::{
        AuthenticateAtHead, BodyAccessMode, ContextMetaConfig, LlmOptions, PolicyFilterConfig, RefreshInterval,
        SecretRefreshConfig,
    },
    register_secret_provider_factory,
    secret_refresh::{Claim, Refresh},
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
        has_sample(&rendered, &fixture.sample("praxis_policy_secrets_healthy", "0")),
        "a failing provider reads unhealthy: {rendered}"
    );
    assert!(
        has_sample(
            &rendered,
            &fixture.sample("praxis_policy_secrets_refresh_failures_total", "1")
        ),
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
        has_sample(&rendered, &fixture.sample("praxis_policy_secrets_healthy", "1")),
        "a recovered provider reads healthy: {rendered}"
    );
    assert!(
        rendered.contains(&fixture.series("praxis_policy_secrets_last_success_timestamp_seconds")),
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
        has_sample(&rendered, &fixture.sample("praxis_policy_secrets_healthy", "0")),
        "a provider the pass never finished reads unhealthy: {rendered}"
    );
    assert!(
        has_sample(
            &rendered,
            &fixture.sample("praxis_policy_secrets_refresh_failures_total", "1")
        ),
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
        !pass_once(&recorder(), &pass.0, false).0,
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

    let (alive, rendered) = pass_once(&recorder, &pass.0, true);
    assert!(alive, "the engines are alive");

    assert!(
        !rendered.contains("praxis_policy_secrets_healthy"),
        "a stopped refresh leaves the series to its replacement: {rendered}"
    );
}

#[test]
fn filters_sharing_a_policy_read_unhealthy_while_one_fails() {
    let fixture = Fixture::new("test-refresh-shared", "");
    fixture.write_value("value");
    let (first, second) = (fixture.filter(0), fixture.filter(0));
    let recorder = recorder();
    let healthy = fixture.pass(&first, Duration::from_secs(10));
    let failing = fixture.pass(&second, Duration::from_secs(10));
    run(&recorder, &healthy);

    std::fs::remove_file(&fixture.value_path).expect("remove the secret file");
    run(&recorder, &failing);
    fixture.write_value("value");
    let rendered = run(&recorder, &healthy);

    assert!(
        has_sample(&rendered, &fixture.sample("praxis_policy_secrets_healthy", "0")),
        "a healthy filter does not hide another one's failure: {rendered}"
    );
    assert!(
        has_sample(
            &rendered,
            &fixture.sample("praxis_policy_secrets_refresh_failures_total", "1")
        ),
        "the failure is counted: {rendered}"
    );

    let rendered = run(&recorder, &failing);
    assert!(
        has_sample(&rendered, &fixture.sample("praxis_policy_secrets_healthy", "1")),
        "the series recovers once every filter reads every value: {rendered}"
    );
}

#[test]
fn a_dropped_candidate_leaves_the_live_filter_publishing() {
    let fixture = Fixture::new("test-refresh-candidate", "");
    fixture.write_value("value");
    let filter = fixture.filter(0);
    let recorder = recorder();
    let live = fixture.pass(&filter, Duration::from_secs(10));
    run(&recorder, &live);

    let candidate = fixture.pass(&filter, Duration::from_secs(10));
    let rendered = metrics::with_local_recorder(&recorder, || {
        drop(candidate);
        recorder.handle().render()
    });
    assert!(
        has_sample(&rendered, &fixture.sample("praxis_policy_secrets_healthy", "1")),
        "a candidate dropped by a failed reload leaves the series alone: {rendered}"
    );

    std::fs::remove_file(&fixture.value_path).expect("remove the secret file");
    let rendered = run(&recorder, &live);
    assert!(
        has_sample(&rendered, &fixture.sample("praxis_policy_secrets_healthy", "0"))
            && has_sample(
                &rendered,
                &fixture.sample("praxis_policy_secrets_refresh_failures_total", "1")
            ),
        "the live filter still publishes: {rendered}"
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one scenario: a pass paused mid-read while its claim retires"
)]
fn a_claim_retired_while_its_pass_reads_publishes_nothing() {
    let fixture = Fixture::new("test-refresh-late", "");
    fixture.write_value("value");
    let filter = fixture.filter(0);
    let recorder = recorder();
    let survivor = fixture.pass(&filter, Duration::from_secs(10));
    let before = run(&recorder, &survivor);
    let (late, claim) = fixture.pass(&filter, Duration::from_secs(10));
    std::fs::remove_file(&fixture.value_path).expect("remove the secret file");
    let (entered, release) = fixture.pause_next_read();

    let (alive, rendered) = std::thread::scope(|scope| {
        // Owned here, so a failed wait closes it before the scope joins the pass.
        let release = release;
        let pass = scope.spawn(|| pass_once(&recorder, &late, false));
        entered
            .recv_timeout(Duration::from_secs(5))
            .expect("the pass is reading");
        metrics::with_local_recorder(&recorder, || drop(claim));
        release.send(()).expect("the read is still paused");
        pass.join().expect("the pass does not panic")
    });

    assert!(alive, "the engines are alive");
    for name in [
        "praxis_policy_secrets_healthy",
        "praxis_policy_secrets_last_success_timestamp_seconds",
    ] {
        assert_eq!(
            fixture.value(&rendered, name),
            fixture.value(&before, name),
            "a pass retired mid-read leaves {name} alone"
        );
    }
    assert!(
        !rendered.contains("praxis_policy_secrets_refresh_failures_total"),
        "and counts no failure: {rendered}"
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one scenario: a live pass beside a first refresh paused mid-read"
)]
fn a_stalled_first_refresh_ages_the_last_success_but_not_health() {
    let fixture = Fixture::new("test-refresh-stalled-first", "");
    fixture.write_value("value");
    let (live_filter, stuck_filter) = (fixture.filter(0), fixture.filter(0));
    let recorder = recorder();
    let live = fixture.pass(&live_filter, Duration::from_secs(10));
    let registering = unix_now();
    let stuck = fixture.pass(&stuck_filter, Duration::from_secs(10));
    let registered = unix_now();
    let (entered, release) = fixture.pause_next_read();

    std::thread::scope(|scope| {
        // Owned here, so a failed wait closes it before the scope joins the pass.
        let release = release;
        let first_refresh = scope.spawn(|| pass_once(&recorder, &stuck.0, false));
        entered
            .recv_timeout(Duration::from_secs(5))
            .expect("the first refresh is stuck reading");

        let first = run(&recorder, &live);
        let second = run(&recorder, &live);
        release.send(()).expect("the read is still paused");
        first_refresh.join().expect("the pass does not panic");

        assert!(
            has_sample(&second, &fixture.sample("praxis_policy_secrets_healthy", "1")),
            "a pending claimant neither fails nor vouches: {second}"
        );
        let stamp = fixture.value(&first, "praxis_policy_secrets_last_success_timestamp_seconds");
        assert!(
            stamp.is_some_and(|at| at >= registering && at <= registered),
            "the oldest success is the stuck claimant's registration: {first}"
        );
        assert_eq!(
            fixture.value(&second, "praxis_policy_secrets_last_success_timestamp_seconds"),
            stamp,
            "a later healthy pass does not refresh it, so the series ages"
        );
    });
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one scenario: a registered claim before and during a stalled first refresh"
)]
fn a_registered_claim_publishes_its_last_success_before_its_first_refresh() {
    let fixture = Fixture::new("test-refresh-baseline", "");
    fixture.write_value("value");
    let filter = fixture.filter(0);
    let recorder = recorder();
    let registering = unix_now();
    let (pass, rendered) = metrics::with_local_recorder(&recorder, || {
        let pass = fixture.pass(&filter, Duration::from_secs(10));
        (pass, recorder.handle().render())
    });
    let registered = unix_now();
    let (entered, release) = fixture.pause_next_read();

    std::thread::scope(|scope| {
        // Owned here, so a failed wait closes it before the scope joins the pass.
        let release = release;
        let first_refresh = scope.spawn(|| pass_once(&recorder, &pass.0, false));
        entered
            .recv_timeout(Duration::from_secs(5))
            .expect("the first refresh is stuck reading");
        let blocked = recorder.handle().render();
        release.send(()).expect("the read is still paused");
        first_refresh.join().expect("the pass does not panic");

        for rendered in [&rendered, &blocked] {
            let stamp = fixture.value(rendered, "praxis_policy_secrets_last_success_timestamp_seconds");
            assert!(
                stamp.is_some_and(|at| at >= registering && at <= registered),
                "the last success starts at registration"
            );
            assert!(
                fixture.value(rendered, "praxis_policy_secrets_healthy").is_none(),
                "health waits for a finished refresh"
            );
        }
    });
}

#[test]
fn a_claim_after_a_retired_one_replaces_the_zeroed_last_success() {
    let fixture = Fixture::new("test-refresh-reclaimed", "");
    fixture.write_value("value");
    let filter = fixture.filter(0);
    let recorder = recorder();
    let retired = fixture.pass(&filter, Duration::from_secs(10));
    run(&recorder, &retired);
    let rendered = metrics::with_local_recorder(&recorder, || (drop(retired), recorder.handle().render()).1);
    assert_eq!(
        fixture.value(&rendered, "praxis_policy_secrets_last_success_timestamp_seconds"),
        Some(0.0),
        "the retired claim zeroes the series"
    );

    let registering = unix_now();
    let (_next, rendered) = metrics::with_local_recorder(&recorder, || {
        let pass = fixture.pass(&filter, Duration::from_secs(10));
        (pass, recorder.handle().render())
    });
    assert!(
        fixture
            .value(&rendered, "praxis_policy_secrets_last_success_timestamp_seconds")
            .is_some_and(|at| at >= registering),
        "the new claim's registration replaces the zero"
    );
}

/// The current Unix time in seconds.
fn unix_now() -> f64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .expect("the clock is past the epoch")
        .as_secs_f64()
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
        Refresh::new(&fixture.label(), &secrets, weak(&filter), Duration::from_secs(10))
    };
    let retire = |pass: Pass| metrics::with_local_recorder(&recorder, || (drop(pass), recorder.handle().render()).1);

    let kept = claim("  a: { provider: rotating, ref: HOME }\n  b: { provider: added, ref: HOME }");
    let rendered = retire(old);
    assert!(
        has_sample(&rendered, &fixture.sample("praxis_policy_secrets_healthy", "1")),
        "a provider the replacement still uses keeps its series: {rendered}"
    );

    let _moved = claim("  b: { provider: added, ref: HOME }");
    let rendered = retire(kept);
    assert!(
        has_sample(&rendered, &fixture.sample("praxis_policy_secrets_healthy", "0"))
            && has_sample(
                &rendered,
                &fixture.sample("praxis_policy_secrets_last_success_timestamp_seconds", "0")
            ),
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
        has_sample(&rendered, &fixture.sample("praxis_policy_secrets_healthy", "1")),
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
    let other = fixture.pass(&filter, Duration::from_secs(10));
    run(&recorder, &pass);
    run(&recorder, &other);

    let rendered = metrics::with_local_recorder(&recorder, || {
        drop(other);
        recorder.handle().render()
    });
    assert!(
        has_sample(&rendered, &fixture.sample("praxis_policy_secrets_healthy", "1")),
        "a remaining filter keeps the series: {rendered}"
    );

    let rendered = metrics::with_local_recorder(&recorder, || {
        drop(pass);
        recorder.handle().render()
    });

    assert!(
        has_sample(&rendered, &fixture.sample("praxis_policy_secrets_healthy", "0"))
            && has_sample(
                &rendered,
                &fixture.sample("praxis_policy_secrets_last_success_timestamp_seconds", "0")
            ),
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
        "with the timer and watching off, nothing would trigger a refresh"
    );
}

#[test]
fn watching_with_the_timer_off_fails_construction() {
    let fixture = Fixture::new("test-refresh-watch-without-timer", "");
    fixture.write_value("value");
    let mut cfg = config(fixture.policy_path.to_str().expect("utf8 path").to_owned(), 0);
    cfg.secrets.watch_files = true;

    let refused = PolicyFilter::new(cfg, None)
        .err()
        .map(|error| error.to_string())
        .unwrap_or_default();
    assert!(
        refused.contains("secrets.watch_files") && refused.contains("secrets.refresh_interval_secs"),
        "watching needs the timer as its backstop"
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
        let exited = filter.secret_refresh_exited().expect("a refresh thread runs");

        drop(filter);

        assert!(exited.wait(EXIT_WAIT), "build {build}: the stopped thread exits");
        let released: Vec<usize> = engines
            .iter()
            .map(|engine| Arc::weak_count(engine).saturating_add(1))
            .collect();
        assert_eq!(
            released, held,
            "build {build}: the exited thread released its engine reference"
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
    assert!(pass_once(&recorder(), &pass.0, false).0, "the engines are alive");
    assert_eq!(
        fixture.reads.load(Ordering::SeqCst).saturating_sub(before),
        2,
        "one pass re-reads the value once per engine"
    );

    drop(pass);
    let held: Vec<usize> = engines.iter().map(Arc::weak_count).collect();
    let exited = filter.secret_refresh_exited().expect("a refresh thread runs");
    drop(filter);
    assert!(exited.wait(EXIT_WAIT), "the stopped thread exits");
    let released: Vec<usize> = engines
        .iter()
        .map(|engine| Arc::weak_count(engine).saturating_add(1))
        .collect();
    assert_eq!(released, held, "the refresh thread held both engines");
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// How long a test waits for a stopped refresh thread to exit.
const EXIT_WAIT: Duration = Duration::from_secs(20);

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
    /// The next read to pause, if any.
    pause: Pause,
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
        let (hang, pause) = (Arc::new(AtomicBool::new(false)), Pause::default());
        let (counter, hung, paused) = (Arc::clone(&reads), Arc::clone(&hang), Arc::clone(&pause));
        register_secret_provider_factory(
            kind,
            Arc::new(move || {
                Box::new(ReadFileFactory {
                    hang: Arc::clone(&hung),
                    kind,
                    pause: Arc::clone(&paused),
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
            pause,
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
    fn pass(&self, filter: &PolicyFilter, limit: Duration) -> Pass {
        let policy = std::fs::read_to_string(&self.policy_path).expect("read policy");
        let secrets = serde_yaml::from_str::<serde_yaml::Value>(&policy)
            .ok()
            .and_then(|doc| doc.get("secrets").cloned())
            .and_then(|block| serde_yaml::from_value::<SecretsConfig>(block).ok())
            .expect("the policy declares secrets");
        Refresh::new(&self.label(), &secrets, weak(filter), limit)
    }

    /// Series `name` for the fixture's provider, to check it was published.
    fn series(&self, name: &str) -> String {
        format!("{name}{{config_path=\"{}\",provider=\"rotating\"}}", self.label())
    }

    /// The complete rendered sample of series `name` with `value`.
    fn sample(&self, name: &str, value: &str) -> String {
        format!("{} {value}", self.series(name))
    }

    /// The value of series `name` in `rendered`, if published.
    fn value(&self, rendered: &str, name: &str) -> Option<f64> {
        let series = self.series(name);
        rendered
            .lines()
            .find_map(|line| line.strip_prefix(series.as_str())?.strip_prefix(' ')?.parse().ok())
    }

    /// Make the provider's next read block until the returned sender
    /// releases it, after reporting on the returned receiver that it began.
    fn pause_next_read(&self) -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
        let (entered_tx, entered) = mpsc::channel();
        let (release, release_rx) = mpsc::channel();
        *self.pause.lock() = Some(Gate {
            entered: entered_tx,
            release: release_rx,
        });
        (entered, release)
    }

    /// Replace the secret file's contents.
    fn write_value(&self, value: &str) {
        std::fs::write(&self.value_path, value).expect("write secret");
    }
}

/// A refresh pass and the claim that lets it publish.
type Pass = (Refresh, Claim);

/// Whether `rendered` holds `sample` as a complete line, so `1` does not
/// match `10`.
fn has_sample(rendered: &str, sample: &str) -> bool {
    rendered.lines().any(|line| line == sample)
}

/// Holds one provider read until released.
struct Gate {
    /// Told when the read begins.
    entered: mpsc::Sender<()>,
    /// Releases the read.
    release: mpsc::Receiver<()>,
}

/// The next read to pause, shared by the fixture and its providers.
type Pause = Arc<parking_lot::Mutex<Option<Gate>>>;

/// A recorder to render the metrics a test publishes.
fn recorder() -> PrometheusRecorder {
    metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder()
}

/// Run `pass` with `recorder` installed and render what it holds.
fn run(recorder: &PrometheusRecorder, pass: &Pass) -> String {
    let (alive, rendered) = pass_once(recorder, &pass.0, false);
    assert!(alive, "the engines are alive");
    rendered
}

/// Run one refresh pass with `stop`, returning engine liveness and rendered metrics.
fn pass_once(recorder: &PrometheusRecorder, pass: &Refresh, stop: bool) -> (bool, String) {
    // Use a separate thread so an async test's runtime is not entered recursively.
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("runtime builds");
                metrics::with_local_recorder(recorder, || {
                    (pass.run(&AtomicBool::new(stop), &runtime), recorder.handle().render())
                })
            })
            .join()
            .expect("the pass does not panic")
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
        dpop_replay_store: super::config::DpopReplayStore::Memory,
        session_id_header: None,
        context_meta: ContextMetaConfig::default(),
        secrets: SecretRefreshConfig {
            refresh_interval_secs: RefreshInterval::try_from(interval_secs).expect("valid interval"),
            watch_files: false,
        },
        authenticate_at_head: AuthenticateAtHead::default(),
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
    /// The next read to pause, shared with the fixture.
    pause: Pause,
    /// Reads made, shared with the fixture.
    reads: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl SecretProvider for ReadFile {
    async fn get_secret(&self, reference: &str) -> Result<Zeroizing<String>, SecretError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        let gate = self.pause.lock().take();
        if let Some(gate) = gate {
            // Blocks only the pass's own thread, as a stalled read would.
            if gate.entered.send(()).is_ok() {
                let _released = gate.release.recv();
            }
        }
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
///
/// [`ReadFile`]: ReadFile
struct ReadFileFactory {
    /// Shared with each provider it builds.
    hang: Arc<AtomicBool>,
    /// The kind it registers under.
    kind: &'static str,
    /// Shared with each provider it builds.
    pause: Pause,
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
            pause: Arc::clone(&self.pause),
            reads: Arc::clone(&self.reads),
        }))
    }
}
