// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Status propagation from a typed inference hook denial to the HTTP response.

use std::sync::{Arc, atomic::Ordering};

use ppe::{
    praxis_policy_core::{cmf::constants::HOOK_CMF_LLM_INPUT, error::PluginViolation},
    prelude::{
        AnyHookHandler, CmfHook, Extensions, HookHandler, MessagePayload, Plugin, PluginConfig, PluginContext,
        PluginError, PluginFactory, PluginInstance, PluginResult, TypedHandlerAdapter,
    },
};
use praxis_core::config::Config;
use praxis_test_utils::{
    free_port, http_send, json_post, parse_body, parse_header, parse_status, start_proxy,
    start_request_counting_backend,
};

#[test]
fn a_typed_quota_denial_on_inference_input_returns_http_429() {
    praxis_filter::register_policy_plugin_factory("test/inference-quota-denial", Arc::new(|| Box::new(QuotaFactory)));
    let dir = tempfile::TempDir::new().expect("create tempdir");
    let policy = dir.path().join("policy.yaml");
    std::fs::write(&policy, POLICY).expect("write policy");
    let (backend, hits) = start_request_counting_backend("ok");
    let proxy = start_proxy(&proxy_config(
        free_port(),
        backend.port(),
        policy.to_str().expect("UTF-8 path"),
    ));

    let startup_hits = hits.load(Ordering::SeqCst);

    let request = json_post(
        "/v1/chat/completions",
        r#"{"model":"example-model","messages":[{"role":"user","content":"hello"}]}"#,
    );
    let response = http_send(proxy.addr(), &request);

    assert_eq!(parse_status(&response), 429);
    assert_eq!(
        parse_header(&response, "X-Policy-Violation").as_deref(),
        Some("quota.exhausted")
    );
    assert_eq!(
        parse_header(&response, "Content-Type").as_deref(),
        Some("application/json")
    );
    let body: serde_json::Value = serde_json::from_str(&parse_body(&response)).expect("inference error envelope");
    assert_eq!(body["error"]["code"], "quota.exhausted");
    assert_eq!(body["error"]["type"], "policy_violation");
    assert_eq!(
        hits.load(Ordering::SeqCst),
        startup_hits,
        "the denied request reached the backend"
    );
}

/// Hook dispatch delivers the typed violation directly to Praxis. APL plugin
/// steps still depend on PPE issue #289 to preserve the same violation.
const POLICY: &str = "engine_settings:
  dispatch: hooks
plugins:
  - name: quota
    kind: test/inference-quota-denial
    hooks: [cmf.llm_input]
";

/// Allow the direct inference hook to run without an APL model route.
fn proxy_config(proxy_port: u16, backend_port: u16, policy: &str) -> Config {
    let yaml = format!(
        "listeners:
  - name: default
    address: 127.0.0.1:{proxy_port}
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: policy
        config_path: {policy}
        llm:
          require_route: false
      - filter: router
        routes:
          - path_prefix: /
            cluster: backend
      - filter: load_balancer
        clusters:
          - name: backend
            endpoints: [\"127.0.0.1:{backend_port}\"]
insecure_options:
  allow_private_endpoints: true
"
    );
    Config::from_yaml(&yaml).expect("proxy config")
}

/// A host plugin returning the same typed denial as PPE's quota plugin.
struct QuotaDenial(PluginConfig);

impl Plugin for QuotaDenial {
    fn config(&self) -> &PluginConfig {
        &self.0
    }
}

impl HookHandler<CmfHook> for QuotaDenial {
    async fn handle(
        &self,
        _payload: &MessagePayload,
        _extensions: &Extensions,
        _ctx: &mut PluginContext,
    ) -> PluginResult<MessagePayload> {
        PluginResult::deny(PluginViolation::new("quota.exhausted", "token budget exhausted").with_proto_error_code(429))
    }
}

/// Build the quota denial plugin on the inference input hook.
struct QuotaFactory;

impl PluginFactory for QuotaFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<PluginError>> {
        let plugin = Arc::new(QuotaDenial(config.clone()));
        let adapter: Arc<dyn AnyHookHandler> = Arc::new(TypedHandlerAdapter::<CmfHook, _>::new(Arc::clone(&plugin)));
        Ok(PluginInstance {
            plugin,
            handlers: vec![(HOOK_CMF_LLM_INPUT, adapter)],
        })
    }
}
