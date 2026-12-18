// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Body mode clamping and stream buffer utilities.
use bytes::Bytes;
use praxis_core::config::DEFAULT_MAX_BUFFER_BYTES;
use praxis_filter::{BodyBuffer, BodyMode};

/// Clamp a runtime-selected body mode to the byte ceiling implied by `baseline`.
///
/// `baseline` is the mode established before request/response-phase filter hooks
/// run (typically from pipeline capabilities + global body limits). Runtime
/// `set_*_body_mode` calls may widen limits; this utility preserves the original
/// ceiling while still allowing upgrades between body mode variants.
/// Buffering also obeys the configured cap, including runtime upgrades.
///
/// `Stream` mode passes through unconditionally: it delivers chunks as they
/// arrive, with no buffer to cap. A runtime downgrade from `StreamBuffer` to
/// `Stream` opts out of buffering entirely. The pipeline-level body size
/// limit (enforced separately via `SizeLimit`) remains the backstop for
/// oversized payloads.
pub(super) fn clamp_body_mode_to_ceiling(mode: BodyMode, baseline: BodyMode, buffer_cap: usize) -> BodyMode {
    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "BodyMode is non_exhaustive; every other mode imposes no ceiling"
    )]
    let ceiling = match baseline {
        BodyMode::StreamBuffer { max_bytes: Some(v) } | BodyMode::SizeLimit { max_bytes: v } => Some(v),
        _ => None,
    };

    match (mode, ceiling) {
        (BodyMode::StreamBuffer { max_bytes }, limit) => BodyMode::StreamBuffer {
            max_bytes: Some(
                max_bytes
                    .unwrap_or(buffer_cap)
                    .min(limit.unwrap_or(buffer_cap))
                    .min(buffer_cap),
            ),
        },
        (BodyMode::SizeLimit { max_bytes }, Some(limit)) => BodyMode::SizeLimit {
            max_bytes: max_bytes.min(limit),
        },
        // Non-buffering modes keep their independent cumulative byte policy.
        (m, None | Some(_)) => m,
    }
}

/// Accumulate `chunk.len()` into `accumulated_bytes` and return `true` when
/// the total exceeds `max_bytes`. Returns `false` when the body is `None`.
pub(super) fn check_body_size_limit(body: Option<&Bytes>, accumulated_bytes: &mut u64, max_bytes: usize) -> bool {
    if let Some(chunk) = body {
        let chunk_len = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
        let Some(total) = accumulated_bytes.checked_add(chunk_len) else {
            *accumulated_bytes = u64::MAX;
            return true;
        };
        *accumulated_bytes = total;
        return total > u64::try_from(max_bytes).unwrap_or(u64::MAX);
    }
    false
}

/// Whether `chunk` would take a body already `counted` bytes long past the
/// global `ceiling`. Does not update the count.
pub(super) fn exceeds_body_ceiling(ceiling: Option<usize>, counted: u64, chunk: Option<&Bytes>) -> bool {
    let chunk_len = u64::try_from(chunk.map_or(0, Bytes::len)).unwrap_or(u64::MAX);
    ceiling.is_some_and(|max| {
        counted
            .checked_add(chunk_len)
            .is_none_or(|total| total > u64::try_from(max).unwrap_or(u64::MAX))
    })
}

/// Push `chunk` into the stream buffer, creating it if absent. At end-of-stream
/// the buffer is frozen into `body`. Returns `true` when the push overflows.
pub(super) fn accumulate_stream_buffer(
    body: &mut Option<Bytes>,
    body_buffer: &mut Option<BodyBuffer>,
    end_of_stream: bool,
    max_bytes: Option<usize>,
) -> bool {
    if let Some(chunk) = &*body {
        let limit = max_bytes.unwrap_or(DEFAULT_MAX_BUFFER_BYTES);
        let buf = body_buffer.get_or_insert_with(|| BodyBuffer::new(limit));

        if buf.push(chunk.clone()).is_err() {
            return true;
        }
    }

    if end_of_stream {
        tracing::trace!("stream buffer: freezing accumulated body before pipeline at EOS");
        *body = body_buffer.take().map(BodyBuffer::freeze);
    } else {
        tracing::trace!("stream buffer: filters see the original chunk");
    }
    false
}

/// Suppress the body chunk while the stream buffer is still accumulating
/// (i.e. `Continue`/`BodyDone` before release).
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "mirrors the caller's existing condition flags"
)]
pub(super) fn suppress_stream_buffer_chunk(
    body: &mut Option<Bytes>,
    is_stream_buffer: bool,
    released: bool,
    end_of_stream: bool,
) {
    if is_stream_buffer && !released && !end_of_stream {
        *body = None;
    }
}

/// Release the accumulated stream buffer on `FilterAction::Release`.
/// Subsequent body hooks observe [`BodyMode::Stream`] after buffering ends.
pub(super) fn release_stream_buffer(
    body: &mut Option<Bytes>,
    mode: &mut BodyMode,
    released: &mut bool,
    body_buffer: &mut Option<BodyBuffer>,
    end_of_stream: bool,
) {
    if matches!(*mode, BodyMode::StreamBuffer { .. }) && !*released {
        *released = true;
        *mode = BodyMode::Stream;
        if !end_of_stream {
            *body = body_buffer.take().map(BodyBuffer::freeze);
        }
    }
}
