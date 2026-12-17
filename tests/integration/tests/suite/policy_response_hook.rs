// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! A `policy` response hook that waits leaves its worker free. With one
//! runtime thread and work stealing off, a second HTTP/2 stream on the same
//! connection gets its whole response while the first stream's hook is still
//! parked.

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use bytes::Bytes;
use ppe::prelude::{
    AnyHookHandler, CmfHook, Extensions, HookHandler, MessagePayload, Plugin, PluginConfig, PluginContext, PluginError,
    PluginFactory, PluginInstance, PluginResult, TypedHandlerAdapter,
};
use praxis_core::config::Config;
use praxis_test_utils::{ProxyGuard, free_port, start_backend_with_shutdown, start_proxy};
use tokio::sync::Notify;

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Bound on each wait for something the proxy should do promptly.
const PROMPT: Duration = Duration::from_secs(5);

/// The model whose response hook parks.
const PARKED_MODEL: &str = "parked-model";

/// The completion the upstream returns for every request.
const COMPLETION: &str = r#"{"model":"gpt-4o","usage":{"prompt_tokens":5,"completion_tokens":5,"total_tokens":10},"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"hi"}}]}"#;

/// Test-only HS256 secret the policy's JWT identity plugin accepts.
const SECRET: &str = "praxis-policy-response-hook-test-secret";

/// Issuer and audience the policy's JWT identity plugin accepts.
const ISSUER: &str = "https://idp.test.local";

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn a_parked_response_hook_does_not_stall_a_sibling_http2_stream() {
    let parking = Parking::default();
    let shared = parking.clone();
    praxis_filter::register_policy_plugin_factory(
        "test/h2-parking",
        Arc::new(move || Box::new(ParkingFactory(shared.clone()))),
    );
    let dir = tempfile::TempDir::new().expect("create tempdir");
    let policy = dir.path().join("policy.yaml");
    std::fs::write(&policy, policy_yaml()).expect("write policy");
    let backend = start_backend_with_shutdown(COMPLETION);
    let proxy = start_test_proxy(&proxy_config(
        free_port(),
        backend.port(),
        policy.to_str().expect("utf8 path"),
    ));

    let socket = tokio::net::TcpStream::connect(proxy.addr()).await.expect("connect");
    let (client, connection) = h2::client::handshake(socket).await.expect("h2 handshake");
    let driver = tokio::spawn(connection);
    let parked = tokio::spawn(exchange(client.clone(), PARKED_MODEL));
    wait_for_parked_hooks(&parking, 1).await;

    let sibling = tokio::time::timeout(PROMPT, exchange(client, "gpt-4o")).await;
    assert_eq!(
        sibling.expect("the sibling stream must finish while the first hook is parked"),
        (200, Bytes::from_static(COMPLETION.as_bytes())),
        "the sibling stream's whole response reaches the client"
    );
    assert_eq!(
        parking.parked.load(Ordering::SeqCst),
        1,
        "the first stream's hook is still parked"
    );
    assert!(!parked.is_finished(), "the first stream is still waiting on its hook");

    parking.release.notify_one();
    let first = tokio::time::timeout(PROMPT, parked).await;
    assert_eq!(
        first
            .expect("the first stream finishes once released")
            .expect("exchange task"),
        (200, Bytes::from_static(COMPLETION.as_bytes())),
        "the first stream's response reaches the client after its hook is released"
    );
    driver.abort();
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// Shared state of every [`ParkingPlugin`] one factory builds.
#[derive(Clone, Default)]
struct Parking {
    /// Hooks waiting now; a hook leaves the count when it ends or is dropped.
    parked: Arc<AtomicUsize>,

    /// Wakes one waiting hook.
    release: Arc<Notify>,
}

/// Takes its hook out of [`Parking::parked`] when dropped.
struct ParkedGuard(Arc<AtomicUsize>);

impl Drop for ParkedGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// `cmf.llm_output` plugin that waits for a release on [`PARKED_MODEL`]
/// responses and allows every other one at once.
struct ParkingPlugin {
    /// The plugin's configuration.
    cfg: PluginConfig,

    /// Where the hook reports and waits.
    parking: Parking,
}

impl Plugin for ParkingPlugin {
    fn config(&self) -> &PluginConfig {
        &self.cfg
    }
}

impl HookHandler<CmfHook> for ParkingPlugin {
    async fn handle(
        &self,
        _payload: &MessagePayload,
        extensions: &Extensions,
        _ctx: &mut PluginContext,
    ) -> PluginResult<MessagePayload> {
        if extensions.llm.as_ref().and_then(|llm| llm.model_id.as_deref()) == Some(PARKED_MODEL) {
            self.parking.parked.fetch_add(1, Ordering::SeqCst);
            let _guard = ParkedGuard(Arc::clone(&self.parking.parked));
            self.parking.release.notified().await;
        }
        PluginResult::allow()
    }
}

/// Factory serving [`ParkingPlugin`] on `cmf.llm_output`.
struct ParkingFactory(Parking);

impl PluginFactory for ParkingFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<PluginError>> {
        let plugin = Arc::new(ParkingPlugin {
            cfg: config.clone(),
            parking: self.0.clone(),
        });
        let adapter: Arc<dyn AnyHookHandler> = Arc::new(TypedHandlerAdapter::<CmfHook, _>::new(Arc::clone(&plugin)));
        Ok(PluginInstance {
            plugin,
            handlers: vec![("cmf.llm_output", adapter)],
        })
    }
}

/// A policy that authenticates a JWT and runs the parking hook on every
/// inference response.
fn policy_yaml() -> String {
    format!(
        r#"plugins:
  - name: jwt-user
    kind: identity/jwt
    hooks: [identity.resolve]
    on_error: fail
    config:
      header: Authorization
      trusted_issuers:
        - issuer: "{ISSUER}"
          audiences: ["test-api"]
          algorithms: ["HS256"]
          decoding_key:
            kind: secret
            secret: "{SECRET}"
      claim_mapper: standard
  - name: park
    kind: test/h2-parking
    hooks: [cmf.llm_output]
global:
  authentication: [jwt-user]
routes:
  - llm: "*"
    authorization:
      pre_invocation:
        - "require(authenticated)"
      post_invocation:
        - "run(park)"
"#
    )
}

/// Start a proxy for `config` that runs until the test process exits.
///
/// Pingora's no-steal runtime records each worker's runtime handles in a
/// process-wide thread-local that outlives the thread. After a stopped
/// proxy's workers exit, threads that reuse their IDs, such as other tests'
/// proxy workers, are handed the dead runtime and drop their connections.
#[cfg(feature = "pingora")]
fn start_test_proxy(config: &Config) -> &'static ProxyGuard {
    Box::leak(Box::new(start_proxy(config)))
}

/// Start a proxy for `config` that stops when the guard drops.
#[cfg(not(feature = "pingora"))]
fn start_test_proxy(config: &Config) -> ProxyGuard {
    start_proxy(config)
}

/// A proxy with one runtime thread and work stealing off, running the
/// `policy` filter at `policy` in front of one backend.
fn proxy_config(proxy_port: u16, backend_port: u16, policy: &str) -> Config {
    let yaml = format!(
        r#"listeners:
  - name: default
    address: "127.0.0.1:{proxy_port}"
    filter_chains: [main]
runtime:
  threads: 1
  work_stealing: false
filter_chains:
  - name: main
    filters:
      - filter: policy
        config_path: {policy}
        body_access: read_write
      - filter: router
        routes:
          - path_prefix: /
            cluster: backend
      - filter: load_balancer
        clusters:
          - name: backend
            endpoints: ["127.0.0.1:{backend_port}"]
insecure_options:
  allow_private_endpoints: true
"#
    );
    Config::from_yaml(&yaml).expect("proxy config")
}

/// A bearer token the policy's JWT identity plugin accepts.
fn bearer() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after epoch")
        .as_secs();
    let claims = serde_json::json!({"iss": ISSUER, "aud": "test-api", "sub": "alice", "iat": now, "exp": now + 300});
    format!(
        "Bearer {}",
        crate::examples::jwt::hs256(&claims, None, SECRET.as_bytes())
    )
}

/// Send a chat completion for `model` on a new stream of `client` and return
/// the response status and whole body.
async fn exchange(client: h2::client::SendRequest<Bytes>, model: &str) -> (u16, Bytes) {
    let request = http::Request::post("http://localhost/v1/chat/completions")
        .header("authorization", bearer())
        .header("content-type", "application/json")
        .body(())
        .expect("build request");
    let mut client = client.ready().await.expect("stream capacity");
    let (response, mut upload) = client.send_request(request, false).expect("send request");
    let body = format!(r#"{{"model":"{model}","messages":[{{"role":"user","content":"hi"}}]}}"#);
    upload.send_data(Bytes::from(body), true).expect("send body");
    let (head, mut download) = response.await.expect("response head").into_parts();
    let mut received = Vec::new();
    while let Some(chunk) = download.data().await {
        let chunk = chunk.expect("response chunk");
        drop(download.flow_control().release_capacity(chunk.len()));
        received.extend_from_slice(&chunk);
    }
    (head.status.as_u16(), Bytes::from(received))
}

/// Wait until exactly `count` parking hooks are waiting.
async fn wait_for_parked_hooks(parking: &Parking, count: usize) {
    let settled = tokio::time::timeout(PROMPT, async {
        while parking.parked.load(Ordering::SeqCst) != count {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(
        settled.is_ok(),
        "expected {count} parked response hooks, found {}",
        parking.parked.load(Ordering::SeqCst)
    );
}
