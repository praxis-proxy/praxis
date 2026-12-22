// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! JSON-RPC method → CMF (Common Message Format) entity-coords mapping.
//!
//! The protocol classifier filter (available in the `praxis-ai` package) parses
//! JSON-RPC bodies and stashes `mcp.method` / `mcp.name` in
//! `ctx.filter_metadata`. This module consumes that metadata and
//! resolves the matching CMF hook name + entity-type discriminator so
//! policy routes annotated to `tools/<x>`, `prompts/<x>`, or
//! `resources/<x>` get evaluated against the right pre/post hook.
//!
//! # Scope of CMF dispatch
//!
//! CMF dispatch is intentionally narrow. Only the three JSON-RPC
//! methods that carry a routable entity participate:
//!
//! | Method            | Entity type | Pre-hook                   | Post-hook                   |
//! |-------------------|-------------|----------------------------|-----------------------------|
//! | `tools/call`      | tool        | `cmf.tool.pre_invoke`      | `cmf.tool.post_invoke`      |
//! | `prompts/get`     | prompt      | `cmf.prompt.pre_invoke`    | `cmf.prompt.post_invoke`    |
//! | `resources/read`  | resource    | `cmf.resource.pre_fetch`   | `cmf.resource.post_fetch`   |
//!
//! Every other method (`initialize`, `tools/list`, `prompts/list`,
//! `resources/list`, `resources/subscribe`, `ping`, `notifications/*`,
//! `roots/*`, `sampling/*`) is **identity-only by design**: the
//! identity gate still applies, with no CMF dispatch. The premise is that
//! route policy applies to entity invocations, not to
//! discovery / control-plane traffic. Operators who need policy on a
//! list operation can still gate it via praxis filter `conditions:`
//! on path / method.
//!
//! Adding a new entity-bearing method here is a deliberate choice
//! (route annotations, hook constants, and identity-stripping
//! semantics all need to line up). The two `entity_for_protocol_method*`
//! functions are the closed switch — anything not listed falls
//! through to the identity-only path.
use std::sync::Arc;

use ppe::praxis_policy_core::{
    cmf::constants::{
        ENTITY_PROMPT, ENTITY_RESOURCE, ENTITY_TOOL, HOOK_CMF_PROMPT_POST_INVOKE, HOOK_CMF_PROMPT_PRE_INVOKE,
        HOOK_CMF_RESOURCE_POST_FETCH, HOOK_CMF_RESOURCE_PRE_FETCH, HOOK_CMF_TOOL_POST_INVOKE, HOOK_CMF_TOOL_PRE_INVOKE,
    },
    extensions::{MCPExtension, PromptMetadata, ResourceMetadata, ToolMetadata},
};

// -----------------------------------------------------------------------------
// Pre-phase
// -----------------------------------------------------------------------------

/// Map a JSON-RPC method to `(entity_type, pre_hook_name)` for the
/// request-phase CMF dispatch. Returns `None` for methods that don't
/// carry an entity (`tools/list`, `initialize`, `prompts/list`, etc.)
/// — in those cases identity still runs but CMF dispatch is skipped.
pub(super) fn entity_for_protocol_method(method: &str) -> Option<(&'static str, &'static str)> {
    match method {
        "tools/call" => Some((ENTITY_TOOL, HOOK_CMF_TOOL_PRE_INVOKE)),
        "prompts/get" => Some((ENTITY_PROMPT, HOOK_CMF_PROMPT_PRE_INVOKE)),
        "resources/read" => Some((ENTITY_RESOURCE, HOOK_CMF_RESOURCE_PRE_FETCH)),
        _ => None,
    }
}

/// Project the classifier's route coordinates into the matching MCP slot.
/// Catalog fields require discovery data associated with the upstream server.
pub(super) fn mcp_entity_extension(entity_type: &str, entity_name: &str) -> Option<Arc<MCPExtension>> {
    let mut mcp = MCPExtension::default();
    match entity_type {
        ENTITY_TOOL => {
            mcp.tool = Some(ToolMetadata {
                name: entity_name.to_owned(),
                ..Default::default()
            });
        },
        ENTITY_PROMPT => {
            mcp.prompt = Some(PromptMetadata {
                name: entity_name.to_owned(),
                ..Default::default()
            });
        },
        ENTITY_RESOURCE => {
            mcp.resource = Some(ResourceMetadata {
                uri: entity_name.to_owned(),
                ..Default::default()
            });
        },
        _ => return None,
    }
    Some(Arc::new(mcp))
}

// -----------------------------------------------------------------------------
// Post-phase
// -----------------------------------------------------------------------------

/// Post-phase mirror of [`entity_for_protocol_method`]. Maps the same
/// methods to the CMF `*_post_invoke` / `*_post_fetch` hook names so
/// `on_response_body` can dispatch policy `result:` pipelines.
///
/// The method is read from `ctx.filter_metadata` — the protocol
/// classifier filter (from `praxis-ai`) stashes it during the
/// request phase and it persists across the request/response
/// lifecycle in the same context object.
pub(super) fn entity_for_protocol_method_post(method: &str) -> Option<(&'static str, &'static str)> {
    match method {
        "tools/call" => Some((ENTITY_TOOL, HOOK_CMF_TOOL_POST_INVOKE)),
        "prompts/get" => Some((ENTITY_PROMPT, HOOK_CMF_PROMPT_POST_INVOKE)),
        "resources/read" => Some((ENTITY_RESOURCE, HOOK_CMF_RESOURCE_POST_FETCH)),
        _ => None,
    }
}
