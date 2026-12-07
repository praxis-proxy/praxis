// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Distinguish pre-read enrichment from selected-upstream output limits.

use std::sync::Arc;

use serde_json::{Value, json};

use super::{
    BodyAccess, BodyMode, Bytes, Config, FilterAction, FilterError, FilterFactory, FilterRegistry, HttpFilter,
    HttpFilterContext, http_post, start_echo_backend, start_proxy_with_registry,
};

/// The stage at which the probe accesses the request body.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Add context during pre-read.
    PreRead,
    /// Observe the selected-upstream body without changing it.
    Observe,
    /// Add context after selecting an upstream.
    Selected,
}

/// A bounded JSON filter whose enrichment adds exactly 100 bytes.
struct AddContext(Phase);

#[async_trait::async_trait]
impl HttpFilter for AddContext {
    fn name(&self) -> &'static str {
        "body_growth_probe"
    }

    async fn on_request(&self, _: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        Ok(FilterAction::Continue)
    }

    fn request_body_access(&self) -> BodyAccess {
        if self.0 == Phase::PreRead {
            BodyAccess::ReadWrite(praxis_filter::BodyRequirement::Required)
        } else {
            BodyAccess::None
        }
    }

    fn selected_upstream_request_body_access(&self) -> BodyAccess {
        match self.0 {
            Phase::PreRead => BodyAccess::None,
            Phase::Observe => BodyAccess::ReadOnly(praxis_filter::BodyRequirement::Optional),
            Phase::Selected => BodyAccess::ReadWrite(praxis_filter::BodyRequirement::Optional),
        }
    }

    fn request_body_mode(&self) -> BodyMode {
        BodyMode::StreamBuffer { max_bytes: Some(1024) }
    }

    async fn on_request_body(
        &self,
        _: &mut HttpFilterContext<'_>,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
    ) -> Result<FilterAction, FilterError> {
        if end_of_stream {
            add_context(body)?;
        }
        Ok(FilterAction::Continue)
    }

    async fn on_selected_upstream_request_body(
        &self,
        _: &mut HttpFilterContext<'_>,
        body: &mut Option<Bytes>,
    ) -> Result<praxis_filter::SelectedUpstreamBodyOutcome, FilterError> {
        if self.0 == Phase::Selected {
            add_context(body)?;
        }
        Ok(praxis_filter::SelectedUpstreamBodyOutcome::Continue)
    }
}

/// Enrich the body using the same JSON operation in either processing phase.
fn add_context(body: &mut Option<Bytes>) -> Result<(), FilterError> {
    let mut value: Value = serde_json::from_slice(body.as_deref().ok_or("missing body")?)?;
    let _previous = value
        .as_object_mut()
        .ok_or("expected JSON object")?
        .insert("context".into(), Value::String("b".repeat(87)));
    *body = Some(Bytes::from(serde_json::to_vec(&value)?));
    Ok(())
}

/// Register probes without adding any production filter API.
fn registry() -> Result<FilterRegistry, FilterError> {
    let mut registry = FilterRegistry::with_builtins();
    for (name, phase) in [
        ("enrich_pre_read", Phase::PreRead),
        ("observe_selected", Phase::Observe),
        ("enrich_selected", Phase::Selected),
    ] {
        registry.register(
            name,
            FilterFactory::Http(Arc::new(move |_| Ok(Box::new(AddContext(phase))))),
        )?;
    }
    Ok(registry)
}

/// Route enriched bytes to a real HTTP receiver, including Content-Length repair.
fn check_growth(
    filters: &str,
    input_len: usize,
    expected_status: u16,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let backend = start_echo_backend();
    let filters = filters
        .lines()
        .map(|line| format!("      {line}\n"))
        .collect::<String>();
    let config = Config::from_yaml(&format!(
        "listeners:\n  - name: test\n    address: 127.0.0.1:{}\n    filter_chains: [test]\nfilter_chains:\n  - name: test\n    filters:\n{filters}      - filter: router\n        routes:\n          - path_prefix: /\n            cluster: backend\n      - filter: load_balancer\n        clusters:\n          - name: backend\n            endpoints: ['127.0.0.1:{}']\ninsecure_options:\n  allow_private_endpoints: true\n",
        praxis_test_utils::free_port(),
        backend.port()
    ))?;
    let proxy = start_proxy_with_registry(&config, &registry()?);
    let prompt = "a".repeat(input_len.checked_sub(13).ok_or("invalid input size")?);
    let body = json!({"prompt": prompt}).to_string();
    assert_eq!(body.len(), input_len, "the input must exercise the declared boundary");
    let (status, response) = http_post(proxy.addr(), "/enrich", &body);
    assert_eq!(status, expected_status, "unexpected response for {filters}: {response}");
    if status == 200 {
        assert_eq!(
            response.len(),
            input_len + 100,
            "upstream must receive the complete enriched body"
        );
        assert_eq!(
            serde_json::from_str::<Value>(&response)?,
            json!({"prompt": prompt, "context": "b".repeat(87)}),
            "upstream must receive the original prompt and added context"
        );
    }
    Ok(())
}

#[test]
fn pre_read_growth_is_not_a_selected_upstream_limit_violation() -> Result<(), Box<dyn std::error::Error + Send + Sync>>
{
    for tail in [
        "",
        "- filter: observe_selected\n",
        "- filter: enrich_selected\n  conditions:\n    - when: {path: /other}\n",
    ] {
        check_growth(&format!("- filter: enrich_pre_read\n{tail}"), 1000, 200)?;
    }
    Ok(())
}

#[test]
fn selected_upstream_growth_still_enforces_its_output_boundary() -> Result<(), Box<dyn std::error::Error + Send + Sync>>
{
    for (input_len, expected_status) in [(924, 200), (925, 413)] {
        check_growth("- filter: enrich_selected\n", input_len, expected_status)?;
    }
    Ok(())
}

#[test]
fn pre_read_growth_still_enforces_the_input_boundary() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    check_growth("- filter: enrich_pre_read\n", 1025, 413)
}
