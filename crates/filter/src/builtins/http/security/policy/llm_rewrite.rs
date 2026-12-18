// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Refuse declarative inference writes that cannot be projected back onto the wire.

use ppe::{
    praxis_policy_apl_core::{
        parser::compile_policy_block_value,
        pipeline::{ScanKind, Stage},
        rules::{CompiledRoute, Effect},
    },
    praxis_policy_core::{
        config::{PolicyConfig, route_bundle_names},
        error::PluginViolation,
    },
};
use serde_yaml::Value;

use crate::FilterError;

/// Build a violation for a CMF payload change the proxy cannot apply.
pub(super) fn unsupported_inference_rewrite() -> PluginViolation {
    PluginViolation::new(
        "llm.payload_rewrite_unsupported",
        "policy requires an inference payload change that the proxy cannot apply",
    )
}

/// Reject an effective APL rewrite on an inference route before starting the engine.
pub(super) fn refuse_inference_rewrites(yaml: &str, policy: &PolicyConfig, source: &str) -> Result<(), FilterError> {
    if !policy.routes.iter().any(|route| route.llm.is_some()) {
        return Ok(());
    }
    let root: Value = serde_yaml::from_str(yaml)
        .map_err(|error| format!("policy: {source}: cannot read inference rules: {error}"))?;
    let inherited = inherited_layers(&root)?;
    let groups = root.get("groups");
    let routes = root
        .get("routes")
        .and_then(Value::as_sequence)
        .ok_or_else(|| format!("policy: {source}: missing inference routes"))?;
    for (index, (route, block)) in policy.routes.iter().zip(routes).enumerate() {
        if route.llm.is_none() {
            continue;
        }
        let location = format!("routes[{index}]");
        let mut effective = inherited.clone();
        for group in route_bundle_names(route) {
            let group_block = groups.and_then(|groups| groups.get(&group));
            effective.apply_layer(compile_layer(&format!("groups.{group}"), group_block)?);
        }
        effective.apply_layer(compile_layer(&location, Some(block))?);
        if let Some(field) = rewritten_field(&effective) {
            return Err(format!(
                "policy: {source}: {location} (llm) requires an inference payload rewrite for `{field}`, which praxis cannot apply"
            )
            .into());
        }
    }
    Ok(())
}

/// Compile the policy layers inherited by every inference route.
fn inherited_layers(root: &Value) -> Result<CompiledRoute, FilterError> {
    let global = root.get("global");
    let defaults = global
        .and_then(|global| global.get("defaults"))
        .and_then(|defaults| defaults.get("llm"));
    let mut inherited = compile_layer("global", global)?;
    inherited.apply_layer(compile_layer("global.defaults.llm", defaults)?);
    Ok(inherited)
}

/// Compile the policy terms that can declare field transforms.
fn compile_layer(source: &str, block: Option<&Value>) -> Result<CompiledRoute, FilterError> {
    let mut fields = serde_yaml::Mapping::new();
    if let Some(block) = block {
        for name in ["args", "result", "authorization"] {
            if let Some(value) = block.get(name) {
                fields.insert(Value::String(name.to_owned()), value.clone());
            }
        }
    }
    compile_policy_block_value(source, &Value::Mapping(fields))
        .map_err(|error| format!("policy: cannot inspect inference rewrites at {source}: {error}").into())
}

/// Find a field the effective policy can change, including invocation effects.
fn rewritten_field(route: &CompiledRoute) -> Option<&str> {
    route
        .args
        .iter()
        .chain(&route.result)
        .find(|field| field.pipeline.stages.iter().any(stage_rewrites))
        .map(|field| field.field.as_str())
        .or_else(|| invocation_rewrite(&route.pre_invocation, "args."))
        .or_else(|| invocation_rewrite(&route.post_invocation, "result."))
}

/// Find a field transform within the invocation phase that can apply it.
fn invocation_rewrite<'a>(effects: &'a [Effect], field_prefix: &str) -> Option<&'a str> {
    effects.iter().find_map(|effect| match effect {
        Effect::FieldOp { path, stages } => {
            (path.starts_with(field_prefix) && stages.iter().any(stage_rewrites)).then_some(path.as_str())
        },
        Effect::When { body, .. }
        | Effect::WhenPdp { body, .. }
        | Effect::Sequential(body)
        | Effect::Parallel(body) => invocation_rewrite(body, field_prefix),
        Effect::Pdp { on_allow, on_deny, .. } => {
            invocation_rewrite(on_allow, field_prefix).or_else(|| invocation_rewrite(on_deny, field_prefix))
        },
        Effect::Allow
        | Effect::Deny { .. }
        | Effect::Plugin { .. }
        | Effect::Fetch(_)
        | Effect::Delegate(_)
        | Effect::Elicit(_)
        | Effect::Taint { .. }
        | Effect::Restrict { .. } => None,
    })
}

/// Identify explicit transforms. Host plugin writes are checked after dispatch.
fn stage_rewrites(stage: &Stage) -> bool {
    match stage {
        Stage::Mask { .. }
        | Stage::Redact { .. }
        | Stage::Omit
        | Stage::Hash
        | Stage::Scan {
            kind: ScanKind::PiiRedact,
        } => true,
        Stage::Type(_)
        | Stage::Regex { .. }
        | Stage::Validate { .. }
        | Stage::Length { .. }
        | Stage::Range { .. }
        | Stage::Enum { .. }
        | Stage::Taint { .. }
        | Stage::Plugin { .. }
        | Stage::Scan {
            kind: ScanKind::PiiDetect | ScanKind::InjectionScan,
        } => false,
    }
}
