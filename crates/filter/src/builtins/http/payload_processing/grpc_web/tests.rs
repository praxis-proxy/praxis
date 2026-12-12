// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Tests for the gRPC-Web translation filter.

use base64::Engine as _;
use bytes::Bytes;

use super::{GrpcWebFilter, frame::encode_trailer_frame};
use crate::{
    FilterAction, ResponseTrailersPending,
    filter::{HttpFilter, HttpFilterContext},
    test_utils::{make_filter_context, make_request},
};

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn from_config_accepts_an_empty_config() {
    let f = GrpcWebFilter::from_config(&serde_yaml::Value::Null).unwrap();
    assert_eq!(f.name(), "grpc_web", "filter name should be grpc_web");
}

#[test]
fn from_config_rejects_unknown_fields() {
    let value: serde_yaml::Value = serde_yaml::from_str("bogus: true").unwrap();
    assert!(
        GrpcWebFilter::from_config(&value).is_err(),
        "unknown fields should be rejected"
    );
}

#[test]
fn from_config_rejects_disabling_every_encoding() {
    let value: serde_yaml::Value = serde_yaml::from_str("encodings:\n  binary: false\n  text: false").unwrap();
    assert!(
        GrpcWebFilter::from_config(&value).is_err(),
        "a filter that accepts nothing would silently do nothing"
    );
}

#[test]
fn from_config_rejects_a_zero_buffer() {
    let value: serde_yaml::Value = serde_yaml::from_str("max_buffer_bytes: 0").unwrap();
    assert!(
        GrpcWebFilter::from_config(&value).is_err(),
        "a zero buffer would reject every text request"
    );
}

#[test]
fn from_config_accepts_addressable_buffer_overrides() {
    let hard = praxis_core::config::MAX_BUFFER_BYTES;
    for size in [67_108_865, hard - 1, hard, hard + 1, usize::MAX] {
        let value = serde_yaml::from_str(&format!("max_buffer_bytes: {size}")).unwrap();
        match GrpcWebFilter::from_config(&value) {
            Ok(filter) => assert_eq!(
                filter.request_body_mode(),
                crate::BodyMode::StreamBuffer {
                    max_bytes: Some(size.min(hard)),
                }
            ),
            Err(error) => {
                assert!(size > hard, "valid buffer limit rejected: {error}");
                assert!(error.to_string().contains("addressable buffer maximum"));
                continue;
            },
        }
        assert!(size <= hard, "an oversized buffer configuration was accepted");
    }
}

#[tokio::test]
async fn a_grpc_web_request_is_rewritten_to_native_grpc() {
    let req = grpc_web_request("application/grpc-web+proto");
    let mut ctx = pipeline_context(&req);
    let action = filter("").on_request(&mut ctx).await.unwrap();

    assert!(matches!(action, FilterAction::Continue), "should continue");
    assert_eq!(
        header_to_set(&ctx, "content-type").as_deref(),
        Some("application/grpc+proto"),
        "the upstream should be told this is native gRPC"
    );
    assert_eq!(
        header_to_set(&ctx, "te").as_deref(),
        Some("trailers"),
        "gRPC requires te: trailers, and Praxis is the upstream hop's client"
    );
    assert_eq!(
        ctx.filter_metadata.get("grpc_web.encoding"),
        Some("grpc-web+proto"),
        "the variant should be promoted to metadata"
    );
}

#[tokio::test]
async fn a_non_grpc_web_request_is_untouched() {
    let req = grpc_web_request("application/json");
    let mut ctx = pipeline_context(&req);
    let _action = filter("").on_request(&mut ctx).await.unwrap();

    assert!(
        ctx.request_headers_to_set.is_empty(),
        "a JSON request should not be rewritten"
    );
    assert!(
        ctx.filter_metadata.get("grpc_web.encoding").is_none(),
        "and should leave no metadata behind"
    );
}

#[tokio::test]
async fn native_grpc_is_left_alone() {
    let req = grpc_web_request("application/grpc+proto");
    let mut ctx = pipeline_context(&req);
    let _action = filter("").on_request(&mut ctx).await.unwrap();

    assert!(
        ctx.request_headers_to_set.is_empty(),
        "a native gRPC request needs no translation"
    );
}

#[tokio::test]
async fn a_disabled_encoding_is_not_translated() {
    let req = grpc_web_request("application/grpc-web-text");
    let mut ctx = pipeline_context(&req);
    let _action = filter("encodings:\n  binary: true\n  text: false")
        .on_request(&mut ctx)
        .await
        .unwrap();

    assert!(
        ctx.request_headers_to_set.is_empty(),
        "text was disabled, so this request is not ours to translate"
    );
}

#[tokio::test]
async fn a_text_request_body_is_base64_decoded() {
    let req = grpc_web_request("application/grpc-web-text");
    let mut ctx = pipeline_context(&req);
    let f = filter("");
    let _action = f.on_request(&mut ctx).await.unwrap();

    let raw = b"\x00\x00\x00\x00\x02hi".as_slice();
    let encoded = base64::engine::general_purpose::STANDARD.encode(raw);
    let mut body = Some(Bytes::from(encoded));
    let _action = f.on_request_body(&mut ctx, &mut body, true).await.unwrap();

    assert_eq!(
        body.as_deref(),
        Some(raw),
        "the upstream must receive raw gRPC frames, not base64"
    );
}

#[tokio::test]
async fn preread_decodes_before_request_phase_creates_filter_state() {
    let req = grpc_web_request("application/grpc-web-text");
    let mut ctx = pipeline_context(&req);
    let filter = filter("");
    let mut body = Some(Bytes::from_static(b"AAABAgM="));
    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();
    assert!(matches!(action, FilterAction::Release));
    assert_eq!(body.as_deref(), Some(b"\0\0\x01\x02\x03".as_slice()));
    let mut invalid = Some(Bytes::from_static(b"AAABAgM"));
    let action = filter.on_request_body(&mut ctx, &mut invalid, true).await.unwrap();
    assert!(matches!(action, FilterAction::Reject(rejection) if rejection.status == 400));
}

#[tokio::test]
async fn preread_leaves_disabled_or_unrelated_encodings_untouched() {
    let req = grpc_web_request("application/grpc-web-text");
    let mut ctx = pipeline_context(&req);
    let binary_only = filter("encodings:\n  binary: true\n  text: false");
    let mut body = Some(Bytes::from_static(b"not-base64!"));
    assert!(matches!(
        binary_only.on_request_body(&mut ctx, &mut body, true).await.unwrap(),
        FilterAction::Continue
    ));
    assert_eq!(body.as_deref(), Some(b"not-base64!".as_slice()));

    let req = grpc_web_request("application/json");
    let mut ctx = pipeline_context(&req);
    let filter = filter("");
    assert!(matches!(
        filter.on_request_body(&mut ctx, &mut body, true).await.unwrap(),
        FilterAction::Continue
    ));
    assert_eq!(body.as_deref(), Some(b"not-base64!".as_slice()));
}

#[tokio::test]
async fn an_undecodable_text_body_is_rejected() {
    let req = grpc_web_request("application/grpc-web-text");
    let mut ctx = pipeline_context(&req);
    let f = filter("");
    let _action = f.on_request(&mut ctx).await.unwrap();

    let mut body = Some(Bytes::from_static(b"not base64!!"));
    let action = f.on_request_body(&mut ctx, &mut body, true).await.unwrap();

    let FilterAction::Reject(rejection) = action else {
        panic!("a body the proxy cannot decode should be rejected, got {action:?}");
    };
    assert_eq!(rejection.status, 400, "an undecodable body is a client error");
}

#[tokio::test]
async fn a_binary_request_body_passes_through_untouched() {
    let req = grpc_web_request("application/grpc-web");
    let mut ctx = pipeline_context(&req);
    let f = filter("");
    let _action = f.on_request(&mut ctx).await.unwrap();

    let raw = Bytes::from_static(b"\x00\x00\x00\x00\x02hi");
    let mut body = Some(raw.clone());
    let _action = f.on_request_body(&mut ctx, &mut body, true).await.unwrap();

    assert_eq!(
        body.as_ref(),
        Some(&raw),
        "binary gRPC-Web framing is byte-identical to gRPC"
    );
}

#[tokio::test]
async fn trailers_become_a_frame_appended_to_the_body() {
    let req = grpc_web_request("application/grpc-web+proto");
    let mut ctx = pipeline_context(&req);
    let f = filter("");
    let _action = f.on_request(&mut ctx).await.unwrap();

    let mut trailers = http::HeaderMap::new();
    let _prev = trailers.insert("grpc-status", http::HeaderValue::from_static("5"));
    let produced = f.on_response_trailers(&mut ctx, &mut trailers).unwrap();

    let frame = produced.expect("trailers should be converted, not forwarded");
    assert_eq!(frame[0], 0x80, "the frame should carry the trailer flag");
    assert!(
        String::from_utf8_lossy(&frame).contains("grpc-status: 5"),
        "the status should survive into the frame: {frame:?}"
    );
}

#[tokio::test]
async fn status_less_trailers_get_a_synthesized_status() {
    let req = grpc_web_request("application/grpc-web+proto");
    let mut ctx = pipeline_context(&req);
    let f = filter("");
    let _action = f.on_request(&mut ctx).await.unwrap();

    let mut trailers = http::HeaderMap::new();
    let _prev = trailers.insert("grpc-message", http::HeaderValue::from_static("bye"));
    let produced = f.on_response_trailers(&mut ctx, &mut trailers).unwrap();

    let frame = produced.expect("trailers should be converted, not forwarded");
    assert!(
        String::from_utf8_lossy(&frame).contains("grpc-status: 2"),
        "a trailer block without a status must be reported UNKNOWN: {frame:?}"
    );
}

#[tokio::test]
async fn passthrough_forwards_status_less_trailers_untouched() {
    let req = grpc_web_request("application/grpc-web+proto");
    let mut ctx = pipeline_context(&req);
    let f = filter("on_missing_trailers: passthrough");
    let _action = f.on_request(&mut ctx).await.unwrap();

    let mut trailers = http::HeaderMap::new();
    let _prev = trailers.insert("grpc-message", http::HeaderValue::from_static("bye"));
    let produced = f.on_response_trailers(&mut ctx, &mut trailers).unwrap();

    let frame = produced.expect("trailers should be converted");
    assert!(
        !String::from_utf8_lossy(&frame).contains("grpc-status"),
        "passthrough must not invent a status the upstream did not send: {frame:?}"
    );
}

#[tokio::test]
async fn text_trailers_are_base64_encoded() {
    let req = grpc_web_request("application/grpc-web-text");
    let mut ctx = pipeline_context(&req);
    let f = filter("");
    let _action = f.on_request(&mut ctx).await.unwrap();

    let mut trailers = http::HeaderMap::new();
    let _prev = trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
    let produced = f.on_response_trailers(&mut ctx, &mut trailers).unwrap();

    let encoded = produced.expect("trailers should be converted");
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(&encoded)
        .expect("the -text variant must emit valid base64");
    assert_eq!(
        decoded,
        encode_trailer_frame(&trailers).to_vec(),
        "decoding should recover the frame"
    );
}

#[tokio::test]
async fn text_stream_carries_partial_groups_into_the_final_trailer_frame() {
    let req = grpc_web_request("application/grpc-web-text");
    let mut ctx = pipeline_context(&req);
    let filter = filter("");
    drop(filter.on_request(&mut ctx).await.unwrap());
    let input: Vec<u8> = (0..1_048_579_usize)
        .map(|offset| u8::try_from(offset % 251).unwrap())
        .collect();
    let mut wire = Vec::new();
    for chunk in input.chunks(4093) {
        let mut body = Some(Bytes::copy_from_slice(chunk));
        drop(filter.on_response_body(&mut ctx, &mut body, false).await.unwrap());
        wire.extend_from_slice(body.as_deref().unwrap_or_default());
    }
    let mut trailers = http::HeaderMap::new();
    let _previous = trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
    let frame = encode_trailer_frame(&trailers);
    wire.extend_from_slice(&filter.on_response_trailers(&mut ctx, &mut trailers).unwrap().unwrap());
    let decoded = base64::engine::general_purpose::STANDARD.decode(&wire).unwrap();
    assert_eq!(&decoded[..input.len()], input);
    assert_eq!(&decoded[input.len()..], frame.as_ref());
    assert_eq!(wire.len(), decoded.len().div_ceil(3) * 4);
}

#[tokio::test]
async fn a_stream_without_trailers_gets_a_synthesized_status() {
    let req = grpc_web_request("application/grpc-web+proto");
    let mut ctx = pipeline_context(&req);
    let f = filter("");
    let _action = f.on_request(&mut ctx).await.unwrap();

    let mut body = Some(Bytes::from_static(b"\x00\x00\x00\x00\x02hi"));
    let _action = f.on_response_body(&mut ctx, &mut body, true).await.unwrap();

    let out = body.expect("the body should still be delivered");
    assert!(
        String::from_utf8_lossy(&out).contains("grpc-status: 2"),
        "a stream that ends with no status should be reported UNKNOWN: {out:?}"
    );
}

#[tokio::test]
async fn passthrough_leaves_a_status_less_stream_alone() {
    let req = grpc_web_request("application/grpc-web+proto");
    let mut ctx = pipeline_context(&req);
    let f = filter("on_missing_trailers: passthrough");
    let _action = f.on_request(&mut ctx).await.unwrap();

    let raw = Bytes::from_static(b"\x00\x00\x00\x00\x02hi");
    let mut body = Some(raw.clone());
    let _action = f.on_response_body(&mut ctx, &mut body, true).await.unwrap();

    assert_eq!(
        body.as_ref(),
        Some(&raw),
        "passthrough should forward the body exactly as it arrived"
    );
}

#[tokio::test]
async fn a_text_response_body_is_base64_encoded() {
    let req = grpc_web_request("application/grpc-web-text");
    let mut ctx = pipeline_context(&req);
    let f = filter("on_missing_trailers: passthrough");
    let _action = f.on_request(&mut ctx).await.unwrap();

    let mut first = Some(Bytes::from_static(b"\x00\x00\x00\x00\x02hi"));
    let _action = f.on_response_body(&mut ctx, &mut first, false).await.unwrap();
    let mut last = Some(Bytes::from_static(b"!"));
    let _action = f.on_response_body(&mut ctx, &mut last, true).await.unwrap();

    let mut encoded = first.unwrap_or_default().to_vec();
    encoded.extend_from_slice(&last.unwrap_or_default());
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(&encoded)
        .expect("chunked base64 must decode as one stream");
    assert_eq!(
        decoded, b"\x00\x00\x00\x00\x02hi!",
        "the decoded stream should be the original bytes"
    );
}

#[tokio::test]
async fn a_grpc_response_drops_upstream_content_length() -> Result<(), Box<dyn std::error::Error>> {
    let req = grpc_web_request("application/grpc-web+proto");
    let mut ctx = pipeline_context(&req);
    let f = GrpcWebFilter::from_config(&serde_yaml::from_str("{}")?).map_err(|e| e.to_string())?;
    drop(f.on_request(&mut ctx).await.map_err(|e| e.to_string())?);
    let mut resp = crate::test_utils::make_response();
    let _ct = resp
        .headers
        .insert(http::header::CONTENT_TYPE, "application/grpc".parse()?);
    let _cl = resp.headers.insert(http::header::CONTENT_LENGTH, "7".parse()?);
    ctx.response_header = Some(&mut resp);
    drop(f.on_response(&mut ctx).await.map_err(|e| e.to_string())?);
    drop(ctx);
    assert!(
        !resp.headers.contains_key(http::header::CONTENT_LENGTH),
        "translated response must not keep the upstream Content-Length"
    );
    assert_eq!(
        resp.headers
            .get(http::header::CONTENT_TYPE)
            .map(http::HeaderValue::as_bytes),
        Some(b"application/grpc-web+proto".as_slice()),
        "content type should be the gRPC-Web one"
    );
    Ok(())
}

#[tokio::test]
async fn a_non_grpc_response_is_not_translated() -> Result<(), Box<dyn std::error::Error>> {
    let req = grpc_web_request("application/grpc-web+proto");
    let mut ctx = pipeline_context(&req);
    let f = GrpcWebFilter::from_config(&serde_yaml::from_str("{}")?).map_err(|e| e.to_string())?;
    drop(f.on_request(&mut ctx).await.map_err(|e| e.to_string())?);
    let mut resp = crate::test_utils::make_response();
    let _ct = resp.headers.insert(http::header::CONTENT_TYPE, "text/html".parse()?);
    ctx.response_header = Some(&mut resp);
    drop(f.on_response(&mut ctx).await.map_err(|e| e.to_string())?);
    ctx.response_header = None;
    let mut body = Some(Bytes::from_static(b"<h1>502</h1>"));
    drop(
        f.on_response_body(&mut ctx, &mut body, true)
            .await
            .map_err(|e| e.to_string())?,
    );
    assert_eq!(
        body.as_deref(),
        Some(b"<h1>502</h1>".as_slice()),
        "non-gRPC body should pass through without a trailer frame"
    );
    drop(ctx);
    assert_eq!(
        resp.headers
            .get(http::header::CONTENT_TYPE)
            .map(http::HeaderValue::as_bytes),
        Some(b"text/html".as_slice()),
        "non-gRPC content type should be unchanged"
    );
    Ok(())
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "media-type matrix includes native and trailers-only controls"
)]
async fn grpc_web_non_native_grpc_prefix_responses_pass_through() {
    for request_type in ["application/grpc-web", "application/grpc-web-text"] {
        let translated_type = if request_type.ends_with("-text") {
            "application/grpc-web-text+proto"
        } else {
            "application/grpc-web+proto"
        };
        for upstream_type in ["application/grpc-web", "application/grpc-web-text", "application/grpcx"] {
            let req = grpc_web_request(request_type);
            let mut ctx = pipeline_context(&req);
            let filter = filter("");
            drop(filter.on_request(&mut ctx).await.unwrap());
            let mut response = crate::test_utils::make_response();
            let _previous = response
                .headers
                .insert(http::header::CONTENT_TYPE, upstream_type.parse().unwrap());
            let _previous = response
                .headers
                .insert(http::header::CONTENT_LENGTH, http::HeaderValue::from_static("3"));
            ctx.response_header = Some(&mut response);
            drop(filter.on_response(&mut ctx).await.unwrap());
            ctx.response_header = None;
            let mut body = Some(Bytes::from_static(b"raw"));
            drop(filter.on_response_body(&mut ctx, &mut body, true).await.unwrap());
            assert_eq!(
                body.as_deref(),
                Some(b"raw".as_slice()),
                "{request_type} / {upstream_type}"
            );
            drop(ctx);
            assert_eq!(response.headers.get(http::header::CONTENT_TYPE).unwrap(), upstream_type);
            assert_eq!(response.headers.get(http::header::CONTENT_LENGTH).unwrap(), "3");
        }

        for upstream_type in [
            "application/grpc",
            "application/grpc+proto; charset=utf-8",
            "ApPlIcAtIoN/GrPc",
        ] {
            let req = grpc_web_request(request_type);
            let mut ctx = pipeline_context(&req);
            let filter = filter("");
            drop(filter.on_request(&mut ctx).await.unwrap());
            let mut response = crate::test_utils::make_response();
            let _previous = response
                .headers
                .insert(http::header::CONTENT_TYPE, upstream_type.parse().unwrap());
            let _previous = response
                .headers
                .insert(http::header::CONTENT_LENGTH, http::HeaderValue::from_static("5"));
            ctx.response_header = Some(&mut response);
            drop(filter.on_response(&mut ctx).await.unwrap());
            ctx.response_header = None;
            let mut body = Some(Bytes::from_static(b"\0\0\0\0\0"));
            drop(filter.on_response_body(&mut ctx, &mut body, true).await.unwrap());
            let wire = body.unwrap();
            let decoded = if request_type.ends_with("-text") {
                base64::engine::general_purpose::STANDARD.decode(wire).unwrap()
            } else {
                wire.to_vec()
            };
            assert!(decoded.starts_with(b"\0\0\0\0\0"), "{request_type} / {upstream_type}");
            assert!(String::from_utf8_lossy(&decoded).contains("grpc-status: 2"));
            drop(ctx);
            assert_eq!(
                response.headers.get(http::header::CONTENT_TYPE).unwrap(),
                translated_type
            );
            assert!(!response.headers.contains_key(http::header::CONTENT_LENGTH));
        }
    }

    let req = grpc_web_request("application/grpc-web-text");
    let mut ctx = pipeline_context(&req);
    let filter = filter("");
    drop(filter.on_request(&mut ctx).await.unwrap());
    let mut response = crate::test_utils::make_response();
    let _previous = response.headers.insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/grpcx"),
    );
    let _previous = response
        .headers
        .insert("grpc-status", http::HeaderValue::from_static("0"));
    ctx.response_header = Some(&mut response);
    drop(filter.on_response(&mut ctx).await.unwrap());
    ctx.response_header = None;
    let mut body = Some(Bytes::from_static(b"abc"));
    drop(filter.on_response_body(&mut ctx, &mut body, true).await.unwrap());
    assert_eq!(body.as_deref(), Some(b"YWJj".as_slice()));
    drop(ctx);
    assert_eq!(
        response.headers.get(http::header::CONTENT_TYPE).unwrap(),
        "application/grpc-web-text+proto"
    );
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "chunk boundary matrix checks both finalization paths"
)]
async fn grpc_web_nonfinal_body_preserves_encoding_and_finalization() {
    for request_type in ["application/grpc-web", "application/grpc-web-text"] {
        for chunk_len in 0..=5 {
            for real_trailers in [false, true] {
                let req = grpc_web_request(request_type);
                let mut ctx = pipeline_context(&req);
                let filter = filter("");
                drop(filter.on_request(&mut ctx).await.unwrap());
                if real_trailers {
                    ctx.extensions.insert(ResponseTrailersPending);
                }
                let chunk = b"hello".get(..chunk_len).unwrap();
                let mut body = Some(Bytes::copy_from_slice(chunk));
                drop(filter.on_response_body(&mut ctx, &mut body, false).await.unwrap());
                if chunk_len == 0 || request_type.ends_with("-text") && chunk_len < 3 {
                    assert!(body.is_none(), "empty nonfinal output should be None");
                }
                let mut wire = body.unwrap_or_default().to_vec();
                let mut final_body = None;
                drop(filter.on_response_body(&mut ctx, &mut final_body, true).await.unwrap());
                wire.extend_from_slice(final_body.as_deref().unwrap_or_default());
                let mut trailers = http::HeaderMap::new();
                if real_trailers {
                    let _previous = trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
                    wire.extend_from_slice(&filter.on_response_trailers(&mut ctx, &mut trailers).unwrap().unwrap());
                }
                let decoded = if request_type.ends_with("-text") {
                    base64::engine::general_purpose::STANDARD.decode(&wire).unwrap()
                } else {
                    wire
                };
                let expected_frame = if real_trailers {
                    encode_trailer_frame(&trailers)
                } else {
                    encode_trailer_frame(&super::synthesized_trailers())
                };
                let mut expected = chunk.to_vec();
                expected.extend_from_slice(&expected_frame);
                assert_eq!(decoded, expected, "{request_type}, {chunk_len}, real={real_trailers}");
            }
        }
    }
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// Build a filter from YAML, panicking on a config error.
fn filter(yaml: &str) -> Box<dyn HttpFilter> {
    let value: serde_yaml::Value = serde_yaml::from_str(yaml).unwrap();
    GrpcWebFilter::from_config(&value).unwrap()
}

/// Build a context that looks like one mid-pipeline.
///
/// The filter's per-request state is keyed by the executing filter's id,
/// so without one `insert_filter_state` is a silent no-op and every
/// response hook would see an untranslated request.
fn pipeline_context(req: &crate::Request) -> HttpFilterContext<'_> {
    let mut ctx = make_filter_context(req);
    ctx.current_filter_id = Some(0);
    ctx
}

/// Build a request carrying the given content type.
fn grpc_web_request(content_type: &str) -> crate::Request {
    let mut req = make_request(http::Method::POST, "/pkg.Svc/Method");
    let _prev = req
        .headers
        .insert(http::header::CONTENT_TYPE, content_type.parse().unwrap());
    req
}

/// The value the filter queued for an upstream request header.
fn header_to_set(ctx: &HttpFilterContext<'_>, name: &str) -> Option<String> {
    ctx.request_headers_to_set
        .iter()
        .find(|(header, _value)| header.as_str() == name)
        .and_then(|(_header, value)| value.to_str().ok().map(str::to_owned))
}
