// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Request-target canonicalization for `path_normalization: canonical`
//! listeners, shared by both backends.
//!
//! Runs after inbound admission and before the filter pipeline, so routing,
//! conditions, filters and the upstream all see one spelling of each path.
//! The query is kept as received. A forward-proxied request never reaches
//! here: its target belongs to the destination.

use std::borrow::Cow;

use http::{Uri, uri::PathAndQuery};
#[cfg(feature = "pingora")]
use pingora_proxy::Session;
use praxis_core::path::CanonicalPaths;
use praxis_filter::Rejection;
use tracing::debug;

/// Canonicalize the target of `session`'s request on a canonical listener,
/// or return the `400` that refuses it. A target that is not valid UTF-8
/// has no single spelling, so it is refused too.
#[cfg(feature = "pingora")]
pub(in crate::http) fn canonicalize_session(
    session: &mut Session,
    ctx: &crate::http::pingora::context::PingoraRequestCtx,
) -> Option<Rejection> {
    let paths = ctx.canonical_paths?;
    let header = session.req_header();
    if !header.raw_path_is_utf8() {
        debug!("rejecting request target that is not valid UTF-8");
        return Some(Rejection::status(400));
    }
    match canonical_target(&header.uri, paths) {
        Ok(Some(uri)) => return set_canonical_uri(session.req_header_mut(), uri).err(),
        Ok(None) => {},
        Err(rejection) => return Some(rejection),
    }
    None
}

/// Pingora obtains an absolute-form authority from the raw target when
/// there is no Host header. Preserve that authority across a path rewrite.
#[cfg(feature = "pingora")]
fn set_canonical_uri(header: &mut pingora_http::RequestHeader, uri: Uri) -> Result<(), Rejection> {
    use pingora_http::authority::{RawTargetAuthority, raw_target_authority};

    if let RawTargetAuthority::Absolute { scheme, authority, .. } = raw_target_authority(header.raw_path()) {
        let path = uri.path_and_query().ok_or_else(|| Rejection::status(400))?;
        let target = [scheme, b"://", authority, path.as_str().as_bytes()].concat();
        return header.set_raw_path(&target).map_err(|_err| Rejection::status(400));
    }
    header.set_uri(uri);
    Ok(())
}

/// The canonical form of `uri` under `paths`: `Ok(None)` when its path is
/// already canonical, or is not a path at all (the `*` of `OPTIONS *`, or a
/// `CONNECT` authority), and a `400` rejection when the listener refuses the
/// path.
pub(in crate::http) fn canonical_target(uri: &Uri, paths: CanonicalPaths) -> Result<Option<Uri>, Rejection> {
    let path = uri.path();
    if !path.starts_with('/') {
        return Ok(None);
    }
    match paths.canonicalize(path) {
        Ok(Cow::Borrowed(_)) => Ok(None),
        Ok(Cow::Owned(canonical)) => {
            debug!("rewriting request path to its canonical form");
            with_path(uri, &canonical).map(Some)
        },
        Err(err) => {
            debug!(%err, "rejecting request path the listener refuses");
            Err(Rejection::status(400))
        },
    }
}

/// `uri` with its path replaced by `path`, keeping scheme, authority and
/// query.
fn with_path(uri: &Uri, path: &str) -> Result<Uri, Rejection> {
    let target = uri
        .query()
        .map_or_else(|| path.to_owned(), |query| format!("{path}?{query}"));
    let mut parts = uri.clone().into_parts();
    parts.path_and_query = Some(PathAndQuery::try_from(target).map_err(|_err| Rejection::status(400))?);
    Uri::from_parts(parts).map_err(|_err| Rejection::status(400))
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "tests")]
mod tests {
    use praxis_core::path::{EscapedSlashes, PathParameters};

    use super::*;

    #[test]
    fn canonical_target_is_left_alone() {
        assert_eq!(canonical(EscapedSlashes::Reject, "/api/v1?q=%61"), None);
    }

    #[test]
    fn non_canonical_path_is_rewritten_and_query_kept_as_received() {
        assert_eq!(
            canonical(EscapedSlashes::Reject, "/%61pi//v1/./users?q=%61&b=/./"),
            Some("/api/v1/users?q=%61&b=/./".to_owned())
        );
    }

    #[test]
    fn absolute_form_keeps_scheme_and_authority() {
        assert_eq!(
            canonical(EscapedSlashes::Reject, "http://example.com/a//b"),
            Some("http://example.com/a/b".to_owned())
        );
    }

    #[test]
    fn refused_spellings_are_400() {
        for path in ["/a%2Fb", "/a/../b", "/a%zz", "/a%5Cb"] {
            let uri: Uri = path.parse().unwrap();
            let status = canonical_target(&uri, CanonicalPaths::default()).unwrap_err().status;
            assert_eq!(status, 400, "{path} is refused");
        }
    }

    #[test]
    fn kept_escaped_slash_passes_in_uppercase_hex() {
        assert_eq!(
            canonical(EscapedSlashes::Keep, "/groups/team%2fproject"),
            Some("/groups/team%2Fproject".to_owned())
        );
        assert_eq!(canonical(EscapedSlashes::Keep, "/groups/team%2Fproject"), None);
    }

    #[test]
    fn path_parameter_is_400_under_reject_and_kept_under_keep() {
        let kept = CanonicalPaths {
            path_parameters: PathParameters::Keep,
            ..CanonicalPaths::default()
        };
        for target in ["/admin;x/users", "http://example.com/admin;x/users"] {
            let uri: Uri = target.parse().unwrap();
            let status = canonical_target(&uri, CanonicalPaths::default()).unwrap_err().status;
            assert_eq!(status, 400, "{target} is refused under reject");
            assert_eq!(
                canonical_target(&uri, kept).unwrap(),
                None,
                "{target} passes under keep"
            );
        }
    }

    #[test]
    fn escaped_or_query_semicolon_is_not_a_path_parameter() {
        assert_eq!(canonical(EscapedSlashes::Reject, "/admin%3Bx/users?a=1;b=2"), None);
        assert_eq!(
            canonical(EscapedSlashes::Reject, "/admin%3bx//users?a=1;b=2"),
            Some("/admin%3Bx/users?a=1;b=2".to_owned())
        );
    }

    #[test]
    fn asterisk_and_authority_targets_are_not_paths() {
        assert_eq!(canonical(EscapedSlashes::Reject, "*"), None);
        assert_eq!(canonical(EscapedSlashes::Reject, "example.com:443"), None);
    }

    #[cfg(feature = "pingora")]
    #[tokio::test]
    async fn session_target_is_rewritten_for_the_upstream() {
        let mut session = session_for("GET /%61pi//v1?q=%61 HTTP/1.1\r\nHost: a.example\r\n\r\n").await;

        assert!(canonicalize_session(&mut session, &ctx(Some(EscapedSlashes::Reject))).is_none());
        assert_eq!(session.req_header().uri, "/api/v1?q=%61");
        assert_eq!(
            session.req_header().raw_path(),
            b"/api/v1?q=%61",
            "the upstream gets the canonical target"
        );
    }

    #[cfg(feature = "pingora")]
    #[tokio::test]
    async fn absolute_form_without_host_keeps_its_upstream_authority() {
        let mut session = session_for("GET http://a.example:8080/a//b?q=%61 HTTP/1.0\r\n\r\n").await;
        assert!(canonicalize_session(&mut session, &ctx(Some(EscapedSlashes::Reject))).is_none());
        let head = session.req_header();
        assert!(!head.headers.contains_key(http::header::HOST));
        assert_eq!(head.uri.path(), "/a/b");
        assert_eq!(head.raw_path(), b"http://a.example:8080/a/b?q=%61");
        assert_eq!(
            pingora_http::authority::raw_target_authority(head.raw_path()).authority(),
            Some(b"a.example:8080".as_slice())
        );
    }

    #[cfg(feature = "pingora")]
    #[tokio::test]
    async fn session_without_the_setting_keeps_its_target() {
        let mut session = session_for("GET /a%2Fb//c HTTP/1.1\r\nHost: a.example\r\n\r\n").await;

        assert!(canonicalize_session(&mut session, &ctx(None)).is_none());
        assert_eq!(session.req_header().raw_path(), b"/a%2Fb//c");
    }

    #[cfg(feature = "pingora")]
    #[tokio::test]
    async fn session_refuses_an_escaped_slash() {
        let mut session = session_for("GET /a%2Fb HTTP/1.1\r\nHost: a.example\r\n\r\n").await;

        let refused = canonicalize_session(&mut session, &ctx(Some(EscapedSlashes::Reject)));
        assert_eq!(refused.map(|rejection| rejection.status), Some(400));
    }

    #[cfg(feature = "pingora")]
    #[tokio::test]
    async fn session_refuses_a_target_that_is_not_utf8_and_others_keep_it() {
        let mut refused = non_utf8_session().await;
        let mut kept = non_utf8_session().await;

        assert_eq!(
            canonicalize_session(&mut refused, &ctx(Some(EscapedSlashes::Reject))).map(|rejection| rejection.status),
            Some(400),
            "a target with no single spelling is refused"
        );
        assert!(canonicalize_session(&mut kept, &ctx(None)).is_none());
        assert_eq!(
            kept.req_header().raw_path(),
            b"/caf\xE9",
            "a listener without the setting forwards the target as received"
        );
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    /// A request context canonicalizing under `slashes`.
    #[cfg(feature = "pingora")]
    fn ctx(slashes: Option<EscapedSlashes>) -> crate::http::pingora::context::PingoraRequestCtx {
        crate::http::pingora::context::PingoraRequestCtx {
            canonical_paths: slashes.map(paths),
            ..Default::default()
        }
    }

    /// A Pingora session that has read the request head `raw`.
    #[cfg(feature = "pingora")]
    async fn session_for(raw: &str) -> Session {
        use tokio::io::AsyncWriteExt as _;

        let (mut client, server) = tokio::io::duplex(65_536); // 64 KiB
        client.write_all(raw.as_bytes()).await.unwrap();
        let mut session = Session::new_h1(Box::new(server));
        assert!(session.read_request().await.unwrap(), "the session parses the head");
        session
    }

    /// A Pingora session whose target is `/caf\xE9`, which is not UTF-8.
    /// The HTTP/1 parser refuses such a byte on the wire, so the target is
    /// set after parsing.
    #[cfg(feature = "pingora")]
    async fn non_utf8_session() -> Session {
        let mut session = session_for("GET /cafe HTTP/1.1\r\nHost: a.example\r\n\r\n").await;
        session.req_header_mut().set_raw_path(b"/caf\xE9").unwrap();
        assert!(!session.req_header().raw_path_is_utf8(), "the target is not UTF-8");
        session
    }

    /// The rewritten target of `target` under `slashes`, `None` when unchanged.
    fn canonical(slashes: EscapedSlashes, target: &str) -> Option<String> {
        let uri: Uri = target.parse().unwrap();
        canonical_target(&uri, paths(slashes))
            .unwrap()
            .map(|uri| uri.to_string())
    }

    /// Path handling under `slashes`, refusing `;` parameters.
    fn paths(slashes: EscapedSlashes) -> CanonicalPaths {
        CanonicalPaths {
            escaped_slashes: slashes,
            ..CanonicalPaths::default()
        }
    }
}
