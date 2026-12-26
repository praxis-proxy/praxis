// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! JSON-RPC body parsing + typed CMF content-part builders.
//!
//! The upstream protocol classifier filter (from `praxis-ai`) parses JSON-RPC bodies
//! and stashes `mcp.method` / `mcp.name` in `filter_metadata`, but
//! it doesn't materialize `params.arguments` (or `result.content`)
//! into a typed form that policy `args.*` / `result.*` predicates can
//! evaluate. This module does that second parse, builds the matching
//! `ContentPart`, and re-serializes mutated payloads back into
//! JSON-RPC envelopes when `body_access: read_write` is on.

use bytes::Bytes;
use ppe::praxis_policy_core::cmf::{
    ContentPart, Message, PromptRequest, PromptResult, Resource, ResourceReference, ResourceType, Role, ToolCall,
    ToolResult,
};

use super::llm::{DuplicateKey, parse_unique_keys};

// -----------------------------------------------------------------------------
// JSON-RPC id extraction
// -----------------------------------------------------------------------------

/// A JSON-RPC body parsed once per filter phase.
///
/// A missing or malformed body parses to `Null`.
pub(super) struct ParsedEnvelope(serde_json::Value);

impl ParsedEnvelope {
    /// Parse one complete JSON value, retaining malformed-input errors.
    pub(super) fn try_parse(body: &Bytes) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(body).map(Self)
    }

    /// Parse `body`; malformed or empty input yields a `Null` envelope.
    pub(super) fn parse(body: &Bytes) -> Self {
        Self::try_parse(body).unwrap_or(Self(serde_json::Value::Null))
    }

    /// Parse `body` with [`parse_unique_keys`], refusing a key repeated at any
    /// depth, case variants included; malformed or empty input yields `Null`.
    pub(super) fn parse_unique(body: &Bytes) -> Result<Self, DuplicateKey> {
        parse_unique_keys(body).map(Self)
    }

    /// Whether the body was empty, not valid JSON or JSON `null`.
    pub(super) fn is_null(&self) -> bool {
        self.0.is_null()
    }

    /// Whether the body is a JSON array, the shape of a JSON-RPC batch.
    pub(super) fn is_batch(&self) -> bool {
        self.0.is_array()
    }

    /// The raw `id` value (`Null` when absent), preserving the original
    /// shape so error envelopes echo exactly what the client sent.
    pub(super) fn id_value(&self) -> serde_json::Value {
        self.0.get("id").cloned().unwrap_or(serde_json::Value::Null)
    }

    /// Whether this envelope supplies a string or numeric message ID.
    pub(super) fn has_message_id(&self) -> bool {
        self.field("id").is_some_and(|id| id.is_string() || id.is_number())
    }

    /// The `id` rendered for correlation strings.
    pub(super) fn id_string(&self) -> String {
        match self.id_value() {
            serde_json::Value::String(s) => s,
            serde_json::Value::Null => String::new(),
            other => other.to_string(),
        }
    }

    /// A top-level field of the envelope, if the body parsed to an
    /// object carrying it.
    fn field(&self, name: &str) -> Option<&serde_json::Value> {
        self.0.get(name)
    }

    /// Return whether the envelope is a valid JSON-RPC error with no `result`.
    pub(super) fn is_json_rpc_error(&self) -> bool {
        let Some(object) = self.0.as_object() else {
            return false;
        };
        let version = object.get("jsonrpc").and_then(serde_json::Value::as_str) == Some("2.0");
        let id = object
            .get("id")
            .is_some_and(|id| id.is_null() || id.is_string() || id.is_number());
        let no_result = !object.contains_key("result");
        let error = object.get("error").and_then(serde_json::Value::as_object);
        let code = error
            .and_then(|error| error.get("code"))
            .and_then(serde_json::Value::as_number);
        let message = error
            .and_then(|error| error.get("message"))
            .is_some_and(serde_json::Value::is_string);
        version && id && no_result && code.is_some_and(|code| code.is_i64() || code.is_u64()) && message
    }

    /// Consume the envelope, yielding the parsed DOM for rewriting.
    ///
    /// A malformed body is `Null` here, short-circuiting the rewrite.
    pub(super) fn into_value(self) -> serde_json::Value {
        self.0
    }
}

// -----------------------------------------------------------------------------
// Request-side: body → typed ContentPart list
// -----------------------------------------------------------------------------

/// Build the typed CMF `ContentPart` list for a JSON-RPC method.
/// Parses `params` out of the body so policy `args.*` /
/// `prompt.args.*` / `resource.*` predicates have something to
/// evaluate against. On
/// malformed or absent body, falls back to an empty content list — the
/// caller can still dispatch CMF (entity coords drive routing), just
/// without typed args available to predicates.
#[expect(
    clippy::too_many_lines,
    reason = "per-method envelope orchestration; splitting per-method obscures the JSON-RPC shape"
)]
pub(super) fn build_content_for_method(
    method: &str,
    entity_name: &str,
    correlation_id: &str,
    envelope: &ParsedEnvelope,
) -> Vec<ContentPart> {
    // Borrow `params` in place: only `arguments` / `uri` are read out
    // of it, and cloning the whole subtree — most of the body for
    // typical payloads — per request served nothing.
    let params = envelope.field("params");

    match method {
        "tools/call" => {
            let arguments = params
                .and_then(|p| p.get("arguments"))
                .and_then(|v| v.as_object())
                .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
                .unwrap_or_default();
            vec![ContentPart::ToolCall {
                content: ToolCall {
                    tool_call_id: correlation_id.to_owned(),
                    name: entity_name.to_owned(),
                    arguments,
                    namespace: None,
                },
            }]
        },
        "prompts/get" => {
            let arguments = params
                .and_then(|p| p.get("arguments"))
                .and_then(|v| v.as_object())
                .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
                .unwrap_or_default();
            vec![ContentPart::PromptRequest {
                content: PromptRequest {
                    prompt_request_id: correlation_id.to_owned(),
                    name: entity_name.to_owned(),
                    arguments,
                    server_id: None,
                },
            }]
        },
        "resources/read" => {
            // For `resources/read`, `params.uri` is the resource
            // identifier; `mcp.name` is set to the same URI by the
            // protocol classifier filter (it treats `uri` as the "selector"). Carry
            // it through as the `ResourceReference`.
            let uri = params
                .and_then(|p| p.get("uri"))
                .and_then(|v| v.as_str())
                .unwrap_or(entity_name)
                .to_owned();
            vec![ContentPart::ResourceRef {
                content: ResourceReference {
                    resource_request_id: correlation_id.to_owned(),
                    uri,
                    name: None,
                    resource_type: ResourceType::Uri,
                    range_start: None,
                    range_end: None,
                    selector: None,
                },
            }]
        },
        _ => Vec::new(),
    }
}

// -----------------------------------------------------------------------------
// Request-side: re-serialize mutated payload back into the body
// -----------------------------------------------------------------------------

/// Re-serialize a JSON-RPC request body, replacing only the fields
/// mutated by policy in the typed `MessagePayload`. Returns `Some(new_bytes)`
/// when the body changed, `None` when nothing needed rewriting
/// (no matching content part, malformed original, etc.).
///
/// Touched fields by JSON-RPC method:
///   * `tools/call`     → `params.arguments` (from the first `ContentPart::ToolCall.arguments`)
///   * `prompts/get`    → `params.arguments` (from the first `ContentPart::PromptRequest.arguments`)
///   * `resources/read` → `params.uri` (from `ContentPart::ResourceRef.uri`)
///
/// All other JSON-RPC envelope fields (`jsonrpc`, `id`, `method`,
/// `params.name`) pass through unchanged. This minimizes the
/// blast radius of the rewrite — operators relying on a byte-stable
/// envelope (signature validation, content-hash matching) only see
/// changes only when policy modifies the payload.
#[expect(
    clippy::too_many_lines,
    reason = "per-method envelope orchestration; splitting per-method obscures the JSON-RPC shape"
)]
pub(super) fn reserialize_json_rpc_body(envelope: serde_json::Value, method: &str, message: &Message) -> Option<Bytes> {
    let mut envelope = envelope;
    let params = envelope.get_mut("params")?;
    let params_obj = params.as_object_mut()?;

    match method {
        "tools/call" | "prompts/get" => {
            for part in &message.content {
                let new_args = match part {
                    ContentPart::ToolCall { content } if method == "tools/call" => Some(&content.arguments),
                    ContentPart::PromptRequest { content } if method == "prompts/get" => Some(&content.arguments),
                    _ => None,
                };
                if let Some(args) = new_args {
                    let new_args_value: serde_json::Value = args
                        .iter()
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect::<serde_json::Map<_, _>>()
                        .into();
                    params_obj.insert("arguments".to_owned(), new_args_value);
                    return Some(Bytes::from(serde_json::to_vec(&envelope).ok()?));
                }
            }
            None
        },
        "resources/read" => {
            for part in &message.content {
                if let ContentPart::ResourceRef { content } = part {
                    params_obj.insert("uri".to_owned(), serde_json::Value::String(content.uri.clone()));
                    return Some(Bytes::from(serde_json::to_vec(&envelope).ok()?));
                }
            }
            None
        },
        _ => None,
    }
}

// -----------------------------------------------------------------------------
// Response-side: body → typed ContentPart list (post-phase)
// -----------------------------------------------------------------------------

/// Build CMF content for `tools/call`, `resources/read`, or `prompts/get` responses.
///
/// A tool result's data text is each text block and each embedded resource's
/// `text`. The result exposes `structuredContent` when present, plus each data
/// text as a `Text` part for whole-message scanners. Otherwise, a single JSON
/// data text becomes the result value; raw or multiple data texts become
/// `{ "text": "<raw>" }`, joined by newlines. Embedded resource URIs and MIME
/// types and resource link fields are added as `Text` parts.
///
/// Supported resource and prompt results yield one typed part, including
/// empty results. Missing results, unsupported methods, and uninspectable
/// results, including a tool block with no text form, yield no parts. See
/// [`PolicyFilter`] for supported response shapes.
///
/// [`PolicyFilter`]: super::PolicyFilter
#[expect(
    clippy::too_many_lines,
    reason = "per-method envelope orchestration; splitting per-method obscures the JSON-RPC shape"
)]
pub(super) fn build_response_content_for_method(
    method: &str,
    entity_name: &str,
    correlation_id: &str,
    envelope: &ParsedEnvelope,
) -> Vec<ContentPart> {
    let Some(result) = envelope.field("result") else {
        return Vec::new();
    };
    match method {
        "tools/call" => {},
        "resources/read" => return build_resource_result(result, entity_name, correlation_id),
        "prompts/get" => return build_prompt_result(result, entity_name, correlation_id),
        _ => return Vec::new(),
    }
    let is_error = result
        .get("isError")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);

    let Some(ToolResultText { data: texts, context }) = tool_result_text(result) else {
        return Vec::new();
    };
    let structured = result.get("structuredContent");
    let content_value = if let Some(structured) = structured {
        structured.clone()
    } else {
        match texts.as_slice() {
            [] => serde_json::Value::Null,
            [single] => serde_json::from_str::<serde_json::Value>(single)
                .unwrap_or_else(|_| serde_json::json!({ "text": single })),
            // Multiple text blocks can't be merged into one JSON object
            // unambiguously; expose their concatenation under `text` so
            // every block is in APL's view (and gets collapsed into a
            // single vetted block on re-serialization).
            many => serde_json::json!({ "text": many.join("\n") }),
        }
    };

    let mut parts = vec![ContentPart::ToolResult {
        content: ToolResult {
            tool_call_id: correlation_id.to_owned(),
            tool_name: entity_name.to_owned(),
            content: content_value,
            is_error,
        },
    }];
    let scanned_texts = if structured.is_some() { texts } else { Vec::new() };
    parts.extend(
        scanned_texts
            .into_iter()
            .chain(context)
            .map(|text| ContentPart::Text { text: text.to_owned() }),
    );
    parts
}

/// The text of a tool result's `content` blocks.
#[derive(Default)]
struct ToolResultText<'a> {
    /// Text blocks and embedded resource text.
    data: Vec<&'a str>,
    /// Embedded resource URIs and MIME types, and resource link fields.
    context: Vec<&'a str>,
}

/// Fields of a `resource_link` block that policy reads as text.
const RESOURCE_LINK_TEXT_FIELDS: [&str; 5] = ["uri", "name", "title", "description", "mimeType"];

impl<'a> ToolResultText<'a> {
    /// Add an embedded `resource` block with text; `None` for any other shape.
    fn push_resource(&mut self, block: &'a serde_json::Value) -> Option<()> {
        let resource = block
            .get("resource")
            .filter(|entry| is_inspectable_resource_entry(entry))?;
        self.data.push(string_field(resource, "text")?);
        self.context.extend(
            ["uri", "mimeType"]
                .into_iter()
                .filter_map(|key| string_field(resource, key)),
        );
        Some(())
    }

    /// Add a `resource_link` block with a string `uri` and string text fields;
    /// `None` for any other shape.
    fn push_link(&mut self, block: &'a serde_json::Value) -> Option<()> {
        let strings = RESOURCE_LINK_TEXT_FIELDS
            .iter()
            .all(|key| block.get(*key).is_none_or(serde_json::Value::is_string));
        string_field(block, "uri").filter(|_| strings)?;
        self.context.extend(
            RESOURCE_LINK_TEXT_FIELDS
                .into_iter()
                .filter_map(|key| string_field(block, key)),
        );
        Some(())
    }
}

/// Collect the text of a tool result's `content` blocks.
///
/// Return `None` when `content` is not a list, or a block is not a `text`
/// block with a string `text`, an embedded `resource` with text (see
/// [`is_inspectable_resource_entry`]), or a `resource_link` with a string
/// `uri`. Image, audio and `blob` data cannot be inspected as text.
fn tool_result_text(result: &serde_json::Value) -> Option<ToolResultText<'_>> {
    let mut text = ToolResultText::default();
    let Some(content) = result.get("content") else {
        return Some(text);
    };
    for block in content.as_array()? {
        match string_field(block, "type")? {
            "text" => text.data.push(string_field(block, "text")?),
            "resource" => text.push_resource(block)?,
            "resource_link" => text.push_link(block)?,
            _ => return None,
        }
    }
    Some(text)
}

/// Build one `ContentPart::Resource` from a `resources/read` result.
///
/// An empty `contents` list or a blob-only entry yields a part with no
/// `content`. Missing `contents`, multiple entries, or an entry that fails
/// [`is_inspectable_resource_entry`] yield no parts.
///
/// [`is_inspectable_resource_entry`]: is_inspectable_resource_entry
fn build_resource_result(result: &serde_json::Value, entity_name: &str, correlation_id: &str) -> Vec<ContentPart> {
    let Some(entries) = result.get("contents").and_then(serde_json::Value::as_array) else {
        return Vec::new();
    };
    if entries.len() > 1 || !entries.iter().all(is_inspectable_resource_entry) {
        return Vec::new();
    }
    // A valid read with no entries still yields a part, with empty text, so it
    // is not mistaken for an uninspectable response and failed closed.
    if entries.is_empty() {
        return vec![ContentPart::Resource {
            content: Resource {
                resource_request_id: correlation_id.to_owned(),
                uri: entity_name.to_owned(),
                content: Some(String::new()),
                resource_type: ResourceType::Uri,
                ..Resource::default()
            },
        }];
    }
    entries
        .iter()
        .map(|entry| ContentPart::Resource {
            content: Resource {
                resource_request_id: correlation_id.to_owned(),
                uri: string_field(entry, "uri").unwrap_or(entity_name).to_owned(),
                mime_type: string_field(entry, "mimeType").map(str::to_owned),
                // A `blob` entry has no text, so a rule that needs text fails it closed.
                content: string_field(entry, "text").map(str::to_owned),
                resource_type: ResourceType::Uri,
                ..Resource::default()
            },
        })
        .collect()
}

/// Why a response yielded no content parts, for the fail-closed error.
pub(super) fn uninspectable_reason(method: &str, envelope: &ParsedEnvelope) -> &'static str {
    let Some(result) = envelope.field("result") else {
        return "no result";
    };
    let (items, many) = match method {
        "tools/call" => return "a `content` block it cannot inspect as text",
        "resources/read" => (result.get("contents"), "more than one `contents` entry"),
        "prompts/get" => (result.get("messages"), "more than one message"),
        _ => return "no recognized result",
    };
    match items.and_then(serde_json::Value::as_array) {
        None => "no `contents` or `messages` list",
        Some(items) if items.len() > 1 => many,
        Some(_) => "an entry, message or description it cannot inspect",
    }
}

/// Whether a `resources/read` entry has a shape policy can inspect: an object
/// with a string `uri`, exactly one of a string `text` or `blob`, and a string
/// `mimeType` when present.
fn is_inspectable_resource_entry(entry: &serde_json::Value) -> bool {
    let Some(object) = entry.as_object() else {
        return false;
    };
    let one_body = match (object.get("text"), object.get("blob")) {
        (Some(body), None) | (None, Some(body)) => body.is_string(),
        (Some(_), Some(_)) | (None, None) => false,
    };
    let uri = object.get("uri").is_some_and(serde_json::Value::is_string);
    let mime_type = object.get("mimeType").is_none_or(serde_json::Value::is_string);
    uri && one_body && mime_type
}

/// Build one `ContentPart::PromptResult` from a `prompts/get` result.
///
/// `content` holds the message's text, or is absent for an empty `messages`
/// list. Missing `messages`, multiple messages, a non-string `description`,
/// or a message that fails [`is_inspectable_prompt_message`] yield no parts.
///
/// [`is_inspectable_prompt_message`]: is_inspectable_prompt_message
fn build_prompt_result(result: &serde_json::Value, entity_name: &str, correlation_id: &str) -> Vec<ContentPart> {
    // A valid prompt with no messages still yields a part (no `content`), so
    // it is not mistaken for an uninspectable response and failed closed.
    let Some(messages) = result.get("messages").and_then(serde_json::Value::as_array) else {
        return Vec::new();
    };
    let description = result.get("description").is_none_or(serde_json::Value::is_string);
    if messages.len() > 1 || !description || !messages.iter().all(is_inspectable_prompt_message) {
        return Vec::new();
    }

    vec![ContentPart::PromptResult {
        content: PromptResult {
            prompt_request_id: correlation_id.to_owned(),
            prompt_name: entity_name.to_owned(),
            description: string_field(result, "description").map(str::to_owned),
            messages: messages.iter().map(prompt_message).collect(),
            content: Some(messages.first().and_then(message_text).unwrap_or_default().to_owned()),
            is_error: false,
            error_message: None,
        },
    }]
}

/// Whether a `prompts/get` message has a shape policy can inspect: an object
/// with role `user` or `assistant` and one `text` content block with a string
/// `text`.
fn is_inspectable_prompt_message(message: &serde_json::Value) -> bool {
    let role = matches!(string_field(message, "role"), Some("user" | "assistant"));
    let text = message.get("content").is_some_and(|content| {
        string_field(content, "type") == Some("text") && string_field(content, "text").is_some()
    });
    message.is_object() && role && text
}

/// A JSON object's string field, if present.
fn string_field<'a>(value: &'a serde_json::Value, key: &str) -> Option<&'a str> {
    value.get(key).and_then(serde_json::Value::as_str)
}

/// One MCP prompt message as a CMF message: its role, and its text as a
/// `Text` part when it has one.
fn prompt_message(message: &serde_json::Value) -> Message {
    let role = match string_field(message, "role") {
        Some("assistant") => Role::Assistant,
        Some(_) | None => Role::User,
    };
    let content = message_text(message)
        .map(|text| vec![ContentPart::Text { text: text.to_owned() }])
        .unwrap_or_default();
    Message::with_content(role, content)
}

/// The text of an MCP prompt message's `content` block, when that block is
/// `text`.
fn message_text(message: &serde_json::Value) -> Option<&str> {
    message
        .get("content")
        .filter(|content| string_field(content, "type") == Some("text"))
        .and_then(|content| string_field(content, "text"))
}

// -----------------------------------------------------------------------------
// Response-side: re-serialize mutated payload back into the body
// -----------------------------------------------------------------------------

/// Rewrite a JSON-RPC response body from the vetted CMF message.
///
/// A tool's `result.content` array becomes one text block containing the
/// JSON-serialized `ToolResult.content`. Its `structuredContent` follows the
/// same value when the original result had that field.
///
/// Resource and prompt results follow [`rewrite_resource_result`] and
/// [`rewrite_prompt_result`]. Unsupported methods or unmappable edits return
/// `None`.
///
/// [`rewrite_resource_result`]: rewrite_resource_result
/// [`rewrite_prompt_result`]: rewrite_prompt_result
pub(super) fn reserialize_json_rpc_response_body(
    envelope: serde_json::Value,
    method: &str,
    message: &Message,
) -> Option<Bytes> {
    let mut envelope = envelope;
    let result_obj = envelope.get_mut("result")?.as_object_mut()?;
    match method {
        "tools/call" => rewrite_tool_result(result_obj, message)?,
        "resources/read" => rewrite_resource_result(result_obj, message)?,
        "prompts/get" => rewrite_prompt_result(result_obj, message)?,
        _ => return None,
    }
    Some(Bytes::from(serde_json::to_vec(&envelope).ok()?))
}

/// Rewrite a `tools/call` result from the vetted `ToolResult`.
fn rewrite_tool_result(result_obj: &mut serde_json::Map<String, serde_json::Value>, message: &Message) -> Option<()> {
    let new_content = message.content.iter().find_map(|part| match part {
        ContentPart::ToolResult { content } => Some(content.content.clone()),
        _ => None,
    })?;

    if result_obj.contains_key("content") {
        let text = serde_json::to_string(&new_content).ok()?;
        result_obj.insert(
            "content".to_owned(),
            serde_json::json!([{ "type": "text", "text": text }]),
        );
    }

    // Only mirror to structuredContent when the original had it.
    if result_obj.contains_key("structuredContent") {
        result_obj.insert("structuredContent".to_owned(), new_content);
    }
    Some(())
}

/// Rewrite a `resources/read` result from the vetted `Resource` parts.
///
/// Only `text` and `mimeType` change; `uri`, `blob`, and entry order are
/// preserved. Removed text becomes empty text; a removed MIME type is omitted.
///
/// Return `None` unless there is one resource part per entry and each part
/// matches its entry's URI when present.
fn rewrite_resource_result(
    result_obj: &mut serde_json::Map<String, serde_json::Value>,
    message: &Message,
) -> Option<()> {
    let resources: Vec<&Resource> = message
        .content
        .iter()
        .filter_map(|part| match part {
            ContentPart::Resource { content } => Some(content),
            _ => None,
        })
        .collect();
    let entries = result_obj.get_mut("contents")?.as_array_mut()?;
    // An empty read carries no data, so there is nothing to rewrite or leak.
    if entries.is_empty() {
        return (resources.len() <= 1).then_some(());
    }
    if resources.len() != entries.len() {
        return None;
    }
    for (entry, resource) in entries.iter_mut().zip(resources) {
        // The builder refuses non-object entries before policy runs; skipping
        // one here keeps rewrites already applied to earlier entries.
        if let Some(entry) = entry.as_object_mut() {
            rewrite_resource_entry(entry, resource)?;
        }
    }
    Some(())
}

/// Write one vetted `Resource` back into its `resources/read` entry.
fn rewrite_resource_entry(entry: &mut serde_json::Map<String, serde_json::Value>, resource: &Resource) -> Option<()> {
    let uri = entry.get("uri").and_then(serde_json::Value::as_str);
    if uri.is_some_and(|uri| uri != resource.uri) {
        return None;
    }
    // Policy removing the MIME type removes the field, never keeps the original.
    match &resource.mime_type {
        Some(mime_type) => entry.insert("mimeType".to_owned(), mime_type.clone().into()),
        None => entry.remove("mimeType"),
    };
    // Policy removing the text sends empty text, never the original. A `blob`
    // entry cannot carry vetted text, so policy text for it fails closed rather
    // than sending the binary data unchanged.
    let text = resource.content.clone().unwrap_or_default();
    if entry.contains_key("text") {
        entry.insert("text".to_owned(), text.into());
    } else if !text.is_empty() {
        return None;
    }
    Some(())
}

/// Rewrite a `prompts/get` result from the vetted `PromptResult`.
///
/// `PromptResult.content` supplies the message's text; removed text becomes
/// empty text. The role is preserved, and `description` follows the vetted
/// value.
///
/// Return `None` for a missing prompt part, more than one original message,
/// or an edit to `PromptResult.messages[0]` that differs from both the original
/// text and the vetted `content`.
fn rewrite_prompt_result(result_obj: &mut serde_json::Map<String, serde_json::Value>, message: &Message) -> Option<()> {
    let prompt = message.content.iter().find_map(|part| match part {
        ContentPart::PromptResult { content } => Some(content),
        _ => None,
    })?;

    let messages = result_obj.get_mut("messages")?.as_array_mut()?;
    if messages.len() > 1 {
        return None;
    }
    if let Some(first) = messages.first_mut() {
        let content = prompt.content.as_deref().unwrap_or_default();
        let nested = prompt.messages.first().and_then(first_text_part).unwrap_or_default();
        if nested != message_text(first).unwrap_or_default() && nested != content {
            return None;
        }
        set_message_text(first, content);
    }
    match &prompt.description {
        Some(description) => result_obj.insert("description".to_owned(), description.clone().into()),
        None => result_obj.remove("description"),
    };
    Some(())
}

/// The first `Text` part of a CMF message.
fn first_text_part(message: &Message) -> Option<&str> {
    message.content.iter().find_map(|part| match part {
        ContentPart::Text { text } => Some(text.as_str()),
        _ => None,
    })
}

/// Set an MCP prompt message's text, leaving messages without a text block unchanged.
fn set_message_text(message: &mut serde_json::Value, text: &str) {
    let block = message
        .get_mut("content")
        .filter(|content| string_field(content, "type") == Some("text"));
    if let Some(serde_json::Value::Object(block)) = block {
        block.insert("text".to_owned(), text.to_owned().into());
    }
}
