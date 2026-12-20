// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Limiter denial headers on the wire. A host limiter denies with the shape
//! PPE's `ratelimit/limitador` uses, `X-RateLimit-*` in
//! `details["http.headers"]`, so the client-visible 429 can be checked at
//! both stages without a PPE release that emits them.

use std::{
    collections::HashMap,
    io::{BufReader, Write as _},
    net::TcpStream,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

use ppe::{
    praxis_policy_core::{
        error::PluginViolation,
        http_hook::{HttpHook, HttpPayload},
        ratelimit_hook::{HOOK_RATELIMIT_POST_IDENTITY, HOOK_RATELIMIT_PRE_IDENTITY},
    },
    prelude::{
        AnyHookHandler, Extensions, HookHandler, Plugin, PluginConfig, PluginContext, PluginError, PluginFactory,
        PluginInstance, PluginResult, TypedHandlerAdapter,
    },
};
use praxis_core::config::Config;
use praxis_test_utils::{H1Response, free_port, read_h1_response, start_proxy, start_request_counting_backend};

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn a_pre_identity_429_carries_the_limiter_headers() {
    assert_limiter_headers_on_the_wire(
        "test/limit-headers-pre",
        HOOK_RATELIMIT_PRE_IDENTITY,
        LIMIT,
        Some(LIMIT),
    );
}

#[test]
fn a_post_identity_429_carries_the_limiter_headers() {
    assert_limiter_headers_on_the_wire(
        "test/limit-headers-post",
        HOOK_RATELIMIT_POST_IDENTITY,
        LIMIT,
        Some(LIMIT),
    );
}

#[test]
fn a_padded_limit_is_dropped_from_the_429() {
    assert_limiter_headers_on_the_wire(
        "test/limit-headers-padded",
        HOOK_RATELIMIT_PRE_IDENTITY,
        " 2, 2;w=60 ",
        None,
    );
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// The multi-counter `X-RateLimit-Limit` the limiter sends by default.
const LIMIT: &str = "2, 2;w=60, 5;w=1";

/// Deny every request at `hook` with `X-RateLimit-Limit: limit` and check
/// the 429 the client receives carries `expected_limit`.
fn assert_limiter_headers_on_the_wire(
    kind: &'static str,
    hook: &str,
    limit: &'static str,
    expected_limit: Option<&str>,
) {
    praxis_filter::register_policy_plugin_factory(kind, Arc::new(move || Box::new(DenyAllFactory(limit))));
    let dir = tempfile::TempDir::new().expect("create tempdir");
    let policy = dir.path().join("policy.yaml");
    std::fs::write(
        &policy,
        format!(
            "plugins:\n  - name: limiter\n    kind: {kind}\n    hooks: [{hook}]\n    capabilities: [read_headers]\nglobal:\n  rate_limits: [limiter]\n"
        ),
    )
    .expect("write policy");
    let (backend, hits) = start_request_counting_backend("ok");
    let proxy = start_proxy(&proxy_config(
        free_port(),
        backend.port(),
        policy.to_str().expect("utf8 path"),
    ));

    let (response, body) = get(proxy.addr());
    assert_eq!(response.status, Some(429), "{hook}: {response:?}");
    assert_eq!(
        header(&response, "X-RateLimit-Limit"),
        expected_limit,
        "{hook}: X-RateLimit-Limit: {response:?}"
    );
    for (name, value) in [
        ("X-RateLimit-Remaining", "0"),
        ("X-RateLimit-Reset", "42"),
        ("Retry-After", "7"),
        ("X-Policy-Violation", "ratelimit.exceeded"),
    ] {
        assert_eq!(header(&response, name), Some(value), "{hook}: {name}: {response:?}");
    }
    assert_eq!(
        header(&response, "Set-Cookie"),
        None,
        "{hook}: an unlisted header leaked"
    );
    let json: serde_json::Value = serde_json::from_slice(&body).expect("JSON body");
    let mut keys: Vec<&str> = json.as_object().expect("object").keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "code",
            "limit",
            "message",
            "remaining",
            "retry_after_seconds",
            "window_seconds"
        ],
        "{hook}: {json}"
    );
    assert!(
        !format!("{response:?}").contains("SENTINEL") && !json.to_string().contains("SENTINEL"),
        "{hook}: plugin text leaked"
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "{hook}: the denied request reached the backend"
    );
}

/// A proxy running the `policy` filter at `policy` in front of one backend.
fn proxy_config(proxy_port: u16, backend_port: u16, policy: &str) -> Config {
    let yaml = format!(
        "listeners:\n  - name: default\n    address: 127.0.0.1:{proxy_port}\n    filter_chains: [main]\nfilter_chains:\n  - name: main\n    filters:\n      - filter: policy\n        config_path: {policy}\n      - filter: router\n        routes:\n          - path_prefix: /\n            cluster: backend\n      - filter: load_balancer\n        clusters:\n          - name: backend\n            endpoints: [\"127.0.0.1:{backend_port}\"]\ninsecure_options:\n  allow_private_endpoints: true\n"
    );
    Config::from_yaml(&yaml).expect("proxy config")
}

/// Send `GET /widgets` and collect the complete response.
fn get(addr: &str) -> (H1Response, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).expect("proxy connection");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("read timeout");
    write!(
        stream,
        "GET /widgets HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )
    .expect("send request");
    let mut body = Vec::new();
    let response = read_h1_response(&mut BufReader::new(stream), false, 65_536, |part| {
        body.extend_from_slice(part);
        Ok(())
    });
    (response, body)
}

/// The value of response header `name`, if present.
fn header<'r>(response: &'r H1Response, name: &str) -> Option<&'r str> {
    response
        .headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

/// A limiter that denies every request the way `ratelimit/limitador` does,
/// plus an unlisted header and plugin text that must not reach the client.
/// The second field is the `X-RateLimit-Limit` value it sends.
struct DenyAll(PluginConfig, &'static str);

impl Plugin for DenyAll {
    fn config(&self) -> &PluginConfig {
        &self.0
    }
}

impl HookHandler<HttpHook> for DenyAll {
    async fn handle(
        &self,
        _payload: &HttpPayload,
        _extensions: &Extensions,
        _ctx: &mut PluginContext,
    ) -> PluginResult<HttpPayload> {
        let details: HashMap<String, serde_json::Value> = serde_json::from_value(serde_json::json!({
            "http.status": 429,
            "limit": 2,
            "remaining": 0,
            "window_seconds": 60,
            "retry_after_seconds": 7,
            "namespace": "SENTINEL-NS",
            "http.headers": {
                "X-RateLimit-Limit": self.1,
                "X-RateLimit-Remaining": "0",
                "X-RateLimit-Reset": "42",
                "Set-Cookie": "SENTINEL=1"
            }
        }))
        .expect("details map");
        PluginResult::deny(
            PluginViolation::new("ratelimit.exceeded", "SENTINEL-REASON")
                .with_proto_error_code(429)
                .with_details(details),
        )
    }
}

/// Builds [`DenyAll`], sending the given `X-RateLimit-Limit`, for whichever
/// limiter stages the config declares.
///
/// [`DenyAll`]: DenyAll
struct DenyAllFactory(&'static str);

impl PluginFactory for DenyAllFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<PluginError>> {
        let plugin = Arc::new(DenyAll(config.clone(), self.0));
        let http: Arc<dyn AnyHookHandler> = Arc::new(TypedHandlerAdapter::<HttpHook, _>::new(Arc::clone(&plugin)));
        let handlers = [HOOK_RATELIMIT_PRE_IDENTITY, HOOK_RATELIMIT_POST_IDENTITY]
            .into_iter()
            .filter(|hook| config.hooks.iter().any(|declared| declared == hook))
            .map(|hook| (hook, Arc::clone(&http)))
            .collect();
        Ok(PluginInstance { plugin, handlers })
    }
}
