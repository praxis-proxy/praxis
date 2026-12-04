// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Borrow the HTTP/1.1 downstream for a locally admitted WebSocket session.

use bytes::Bytes;
use http::{StatusCode, Version, header};
use pingora_core::{Error, ErrorType, Result};
use pingora_http::ResponseHeader;
use pingora_proxy::Session;

use crate::http::upgrade::{self, WebSocketOffer};

/// Preserve the WebSocket switch while removing other hop-by-hop fields.
const SWITCH_HEADER_POLICY: praxis_core::next_hop_headers::StripHopByHopOptions<'static> =
    praxis_core::next_hop_headers::StripHopByHopOptions {
        static_headers: praxis_core::reserved_headers::RESPONSE_HOP_BY_HOP_HEADERS,
        upgrade: praxis_core::next_hop_headers::UpgradePreserve::If101 { is_101: true },
        restore_chunked_framing: false,
        suppress_chunked_restore_on_websocket: true,
    };

/// The client offer and request target captured before request filters run.
pub struct PreparedLocalWebSocket {
    /// Validated negotiation fields and computed acceptance.
    offer: WebSocketOffer,
    /// Request target used when selecting the managed route.
    target: http::Uri,
    /// Original wire target when Pingora stores it separately from the URI path.
    raw_target: Option<Bytes>,
    /// Virtual host used for routing origin-form requests.
    host: http::HeaderValue,
}

impl PreparedLocalWebSocket {
    /// Capture the offer before filters run. The caller selects and authorizes
    /// the managed route before committing the captured offer. Only the URI, wire target,
    /// Host and WebSocket offer are pinned. The caller owns any other route predicates.
    ///
    /// # Errors
    /// Returns an error if the session or WebSocket offer is invalid.
    pub fn prepare(session: &Session) -> Result<Self> {
        check_upgrade_state(session)?;
        let request = session.req_header();
        let offer = upgrade::classify_request(&request.headers, &request.method, request.version, true)
            .map_err(refusal_error)?
            .ok_or_else(missing_offer)?;
        Ok(Self {
            offer,
            target: request.uri.clone(),
            raw_target: (Some(request.raw_path()) != request.uri.path_and_query().map(|path| path.as_str().as_bytes()))
                .then(|| Bytes::copy_from_slice(request.raw_path())),
            host: single_host(&request.headers).cloned().ok_or_else(|| {
                Error::explain(
                    ErrorType::InvalidHTTPHeader,
                    "expected one nonempty Host for a managed WebSocket",
                )
            })?,
        })
    }

    /// Commit after authorization, provided the request target and offer match.
    ///
    /// # Errors
    /// Returns an error if the request changed or if the response cannot be written.
    /// If a write fails or is cancelled, terminate the connection without retry.
    pub async fn commit(self, session: &mut Session) -> Result<LocalWebSocket<'_>> {
        self.validate(session)?;
        LocalWebSocket::write_switch(session, self.offer.into_accept()).await
    }

    /// Build the protocol-owned handshake headers for response filters.
    pub(super) fn response_headers(&self) -> Result<http::HeaderMap> {
        Ok(LocalWebSocket::switch_head(self.offer.expected_accept())?
            .headers
            .clone())
    }

    /// Commit the filtered handshake after checking the protocol invariants.
    pub(super) async fn commit_filtered(
        self,
        session: &mut Session,
        mut response: praxis_filter::Response,
    ) -> Result<LocalWebSocket<'_>> {
        self.validate(session)?;
        upgrade::validate_response(&self.offer, &response.headers)
            .map_err(|reason| Error::explain(ErrorType::InternalError, reason))?;
        if response.status != StatusCode::SWITCHING_PROTOCOLS
            || [
                header::CONTENT_LENGTH,
                header::TRANSFER_ENCODING,
                header::SEC_WEBSOCKET_PROTOCOL,
                header::SEC_WEBSOCKET_EXTENSIONS,
            ]
            .iter()
            .any(|name| response.headers.contains_key(name))
        {
            return Error::e_explain(ErrorType::InternalError, "invalid filtered local WebSocket handshake");
        }
        praxis_core::next_hop_headers::strip_hop_by_hop(&mut response.headers, SWITCH_HEADER_POLICY);
        response
            .headers
            .insert(header::CONNECTION, http::HeaderValue::from_static("Upgrade"));
        let mut head = ResponseHeader::build(response.status, Some(response.headers.len()))?;
        head.set_version(Version::HTTP_11);
        for (name, value) in &response.headers {
            head.append_header(name.clone(), value.clone())?;
        }
        LocalWebSocket::write_head(session, head).await
    }

    /// Confirm the request still matches the captured offer before committing the upgrade.
    pub(super) fn validate(&self, session: &Session) -> Result<()> {
        check_upgrade_state(session)?;
        let request = session.req_header();
        let raw_target = self
            .raw_target
            .as_deref()
            .or_else(|| self.target.path_and_query().map(|path| path.as_str().as_bytes()));
        if request.uri != self.target
            || Some(request.raw_path()) != raw_target
            || single_host(&request.headers) != Some(&self.host)
        {
            return Error::e_explain(ErrorType::InternalError, "managed WebSocket request target changed");
        }
        upgrade::validate_forwarded_request(&self.offer, &request.method, &request.headers, request.version)
            .map_err(|reason| Error::explain(ErrorType::InternalError, reason))
    }
}

/// Require an unambiguous HTTP/1.1 Host for the prepared route.
fn single_host(headers: &http::HeaderMap) -> Option<&http::HeaderValue> {
    let mut hosts = headers.get_all(header::HOST).iter();
    hosts.next().filter(|host| !host.is_empty() && hosts.next().is_none())
}

/// Check connection state and reject body framing before an upgrade.
fn check_upgrade_state(session: &Session) -> Result<()> {
    let request = session.req_header();
    if session.as_http1().is_none()
        || session.response_written().is_some()
        || request.headers.contains_key(header::CONTENT_LENGTH)
        || request.headers.contains_key(header::TRANSFER_ENCODING)
    {
        return Error::e_explain(ErrorType::InvalidHTTPHeader, "invalid local WebSocket upgrade state");
    }
    Ok(())
}

/// Preserve the HTTP status selected by the shared offer validator.
fn refusal_error(refusal: upgrade::UpgradeRefusal) -> Box<Error> {
    Error::explain(ErrorType::HTTPStatus(refusal.status), refusal.message)
}

/// Reject requests that contain no WebSocket offer.
fn missing_offer() -> Box<Error> {
    Error::explain(ErrorType::InvalidHTTPHeader, "expected a WebSocket upgrade offer")
}

/// Wire I/O after the local handshake. Pingora retains its parser's unread prefix.
pub struct LocalWebSocket<'a> {
    /// Downstream owned by the active request hook.
    session: &'a mut Session,
}

impl<'a> LocalWebSocket<'a> {
    /// Validate and commit a bodyless offer after the caller authorizes the upgrade.
    /// The acceptance header is derived from the current request. This transport negotiates no extensions or
    /// subprotocol. Call before reading a body or sending a response. A failed or
    /// cancelled commit/write must terminate the connection, without retry.
    ///
    /// # Errors
    /// Returns an error for an incompatible session or if the response cannot be written.
    pub async fn commit(session: &'a mut Session) -> Result<Self> {
        check_upgrade_state(session)?;
        let request = session.req_header();
        let accept = upgrade::local_accept(&request.headers, &request.method, request.version)
            .map_err(refusal_error)?
            .ok_or_else(missing_offer)?;
        Self::write_switch(session, accept).await
    }

    /// Emit the already validated acceptance on the downstream connection.
    async fn write_switch(session: &'a mut Session, accept: String) -> Result<Self> {
        Self::write_head(session, Self::switch_head(&accept)?).await
    }

    /// Build the unfiltered handshake head.
    fn switch_head(accept: &str) -> Result<ResponseHeader> {
        let mut head = ResponseHeader::build(StatusCode::SWITCHING_PROTOCOLS, None)?;
        head.set_version(Version::HTTP_11);
        head.insert_header(header::CONNECTION, "Upgrade")?;
        head.insert_header(header::UPGRADE, "websocket")?;
        head.insert_header(header::SEC_WEBSOCKET_ACCEPT, accept)?;
        Ok(head)
    }

    /// Write the validated handshake head.
    async fn write_head(session: &'a mut Session, head: ResponseHeader) -> Result<Self> {
        session
            .as_downstream_mut()
            .write_response_header(Box::new(head))
            .await?;
        Ok(Self { session })
    }

    /// Shut down the HTTP/1 transport after exchanging Close frames.
    pub(super) async fn shutdown(&mut self) {
        self.session.as_downstream_mut().shutdown().await;
    }

    /// Read a transport chunk, including bytes prefetched with the request head.
    ///
    /// # Errors
    /// Returns a transport error if the downstream read fails.
    pub async fn read(&mut self) -> Result<Option<Bytes>> {
        self.session.as_downstream_mut().read_request_body().await
    }

    /// Write wire bytes supplied by the session codec.
    ///
    /// # Errors
    /// Returns a transport error if the downstream write fails.
    pub async fn write(&mut self, bytes: Bytes) -> Result<()> {
        self.session.as_downstream_mut().write_response_body(bytes, false).await
    }
}
