// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Local response sources reuse terminal response representations.

use std::time::Duration;

use crate::{
    FilterError, HttpFilterContext, Rejection, RequestExtensions, Response, StreamingTerminalResponse,
    TerminalResponse, extensions::AccessRecordEmitted,
};

/// Maximum time to await source cleanup before continuing the exchange.
const RESPONSE_SOURCE_CLEANUP_TIMEOUT: Duration = Duration::from_secs(1);

/// Local response before downstream commitment.
#[derive(Debug)]
pub enum LocalResponse {
    /// Small buffered response, still bounded by the route's response limit.
    Buffered(TerminalResponse),
    /// Backpressured response source, consumed only after handler execution.
    Streamed(StreamingTerminalResponse),
}

impl LocalResponse {
    /// Convert a policy denial, retaining its headers and body.
    ///
    /// # Errors
    /// Invalid statuses and header names/values are contract violations.
    pub fn rejection(rejection: Rejection) -> Result<Self, FilterError> {
        if !(200..=599).contains(&rejection.status) {
            return Err("invalid local response status".into());
        }
        let mut headers = rejection.header_map.map(|headers| *headers).unwrap_or_default();
        for (name, value) in rejection.headers {
            headers.append(
                http::header::HeaderName::try_from(name)?,
                http::HeaderValue::try_from(value)?,
            );
        }
        Ok(Self::Buffered(TerminalResponse {
            status: rejection.status,
            headers,
            body: rejection.body,
        }))
    }

    /// Local internal error with no service details exposed.
    pub fn internal_error() -> Self {
        Self::Buffered(TerminalResponse::new(500))
    }

    /// Precommit delivery error retaining only already-applied header policies.
    pub fn internal_error_with_policies(ctx: &HttpFilterContext<'_>) -> Self {
        let mut response = TerminalResponse::new(500);
        if let Some(edits) = ctx.extensions.get::<super::headers::HeaderEdits>() {
            edits.apply(&mut response.headers);
        }
        Self::Buffered(response)
    }

    /// Whether the pending status cannot be sent as a final local response.
    pub fn has_invalid_status(&self) -> bool {
        let status = match self {
            Self::Buffered(response) => response.status,
            Self::Streamed(response) => response.status,
        };
        !(200..=599).contains(&status)
    }

    /// Recover source state for the remaining policies and managed completion.
    pub(crate) async fn replace_with_extensions(&mut self, replacement: Self, extensions: &mut RequestExtensions) {
        self.cancel().await;
        self.swap_extensions(extensions);
        *self = replacement;
    }

    /// Attempt to abort the streaming source for up to one second.
    pub async fn cancel(&mut self) {
        if let Self::Streamed(response) = self {
            let _cleanup = tokio::time::timeout(RESPONSE_SOURCE_CLEANUP_TIMEOUT, response.body.cancel()).await;
        }
    }

    /// Return source-owned request extensions after delivery or discard and drop the response.
    pub fn recover_extensions(mut self, extensions: &mut RequestExtensions) {
        self.swap_extensions(extensions);
    }

    /// Exchange source-owned policy state while retaining local lifecycle state.
    fn swap_extensions(&mut self, extensions: &mut RequestExtensions) {
        if let Self::Streamed(response) = self {
            let active = extensions.remove::<super::LocalHttpActive>();
            let edits = extensions.remove::<super::headers::HeaderEdits>();
            let emitted = extensions.remove::<AccessRecordEmitted>();
            response.body.swap_extensions(extensions);
            if let Some(active) = active {
                extensions.insert(active);
            }
            if let Some(edits) = edits {
                extensions.insert(edits);
            }
            if let Some(emitted) = emitted {
                extensions.insert(emitted);
            }
        }
    }

    /// Return policy updates to the source even if an async hook is interrupted.
    pub(crate) fn exchange<'response, 'context, 'request>(
        &'response mut self,
        ctx: &'context mut HttpFilterContext<'request>,
    ) -> ExtensionExchange<'response, 'context, 'request> {
        self.swap_extensions(&mut ctx.extensions);
        ExtensionExchange { response: self, ctx }
    }

    /// Return a terminal response head for policy filtering and delivery.
    pub fn head(&self) -> Response {
        let (status, headers) = match self {
            Self::Buffered(response) => (response.status, &response.headers),
            Self::Streamed(response) => (response.status, &response.headers),
        };
        Response {
            status: http::StatusCode::from_u16(status)
                .ok()
                .filter(|_| (200..=599).contains(&status))
                .unwrap_or(http::StatusCode::INTERNAL_SERVER_ERROR),
            headers: headers.clone(),
        }
    }

    /// Persist policy modifications before delivery or chunk filtering.
    pub(crate) fn set_head(&mut self, head: &Response) {
        match self {
            Self::Buffered(response) => {
                response.status = head.status.as_u16();
                response.headers = head.headers.clone();
            },
            Self::Streamed(response) => {
                response.status = head.status.as_u16();
                response.headers = head.headers.clone();
            },
        }
    }
}

/// A response hook temporarily borrows the source's extensions.
pub(crate) struct ExtensionExchange<'response, 'context, 'request> {
    /// Source to receive hook updates on every exit.
    pub(crate) response: &'response mut LocalResponse,
    /// Context retaining the local claim and completion state.
    pub(crate) ctx: &'context mut HttpFilterContext<'request>,
}

impl Drop for ExtensionExchange<'_, '_, '_> {
    fn drop(&mut self) {
        self.response.swap_extensions(&mut self.ctx.extensions);
    }
}
