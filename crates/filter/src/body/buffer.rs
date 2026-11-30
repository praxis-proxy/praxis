// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Body chunk accumulation and overflow handling.

use bytes::Bytes;
use praxis_core::config::MAX_BUFFER_BYTES;

// -----------------------------------------------------------------------------
// BodyBuffer
// -----------------------------------------------------------------------------

/// Accumulates body chunks for buffer mode delivery.
///
/// ```
/// use bytes::Bytes;
/// use praxis_filter::BodyBuffer;
///
/// let mut buf = BodyBuffer::new(1024);
/// assert!(buf.push(Bytes::from_static(b"hello ")).is_ok());
/// assert!(buf.push(Bytes::from_static(b"world")).is_ok());
/// assert_eq!(buf.total_bytes(), 11);
///
/// let frozen = buf.freeze();
/// assert_eq!(frozen, Bytes::from_static(b"hello world"));
/// ```
pub struct BodyBuffer {
    /// Accumulated body bytes.
    bytes: Vec<u8>,

    /// Recorder handle retained across buffer ownership transfers.
    accounting: metrics::Gauge,

    /// Maximum allowed bytes.
    max_bytes: usize,
}

impl BodyBuffer {
    /// Create a buffer with an explicit limit and no eager allocation.
    /// Callers supply a limit already clamped to the configured buffering cap.
    #[must_use]
    pub fn new(max_bytes: usize) -> Self {
        Self {
            bytes: Vec::new(),
            accounting: metrics::gauge!("praxis_body_buffer_bytes"),
            max_bytes: max_bytes.min(MAX_BUFFER_BYTES),
        }
    }

    /// Append a chunk to the buffer.
    ///
    /// # Errors
    ///
    /// Returns [`BodyBufferOverflow`] if adding this chunk would exceed `max_bytes`.
    pub fn push(&mut self, chunk: Bytes) -> Result<(), BodyBufferOverflow> {
        let attempted = self.bytes.len().saturating_add(chunk.len());

        if chunk.len() > self.max_bytes.saturating_sub(self.bytes.len()) {
            return Err(BodyBufferOverflow {
                limit: self.max_bytes,
                attempted,
            });
        }

        if attempted > self.bytes.capacity() {
            // Grow geometrically for tiny chunks, but never request capacity
            // beyond the body limit. No incoming backing allocation survives.
            let capacity = self
                .bytes
                .capacity()
                .saturating_mul(2)
                .max(attempted)
                .min(self.max_bytes);
            self.bytes.reserve_exact(capacity.saturating_sub(self.bytes.len()));
        }
        self.accounting.increment(metric_bytes(chunk.len()));
        self.bytes.extend_from_slice(&chunk);
        drop(chunk);

        Ok(())
    }

    /// Total bytes accumulated so far.
    pub fn total_bytes(&self) -> usize {
        self.bytes.len()
    }

    /// Consume the buffer and return the complete body.
    pub fn freeze(mut self) -> Bytes {
        if self.bytes.is_empty() {
            return Bytes::new();
        }
        Bytes::from_owner(BufferedBody {
            bytes: std::mem::take(&mut self.bytes).into_boxed_slice(),
            accounting: self.accounting.clone(),
        })
    }
}

/// Memory sizes in a proxy process remain far below f64's exact integer range.
#[expect(clippy::cast_precision_loss, reason = "in-memory byte counts are far below 2^53")]
fn metric_bytes(bytes: usize) -> f64 {
    bytes as f64
}

impl Drop for BodyBuffer {
    fn drop(&mut self) {
        self.accounting.decrement(metric_bytes(self.bytes.len()));
    }
}

/// Frozen body owner; the gauge remains live until the final Bytes clone drops.
/// `Bytes::from_owner` adds one owner allocation per nonempty frozen body.
/// Converting these bytes to `BytesMut` copies the payload instead of reclaiming it.
struct BufferedBody {
    /// Payload storage retained by the zero-copy Bytes owner.
    bytes: Box<[u8]>,

    /// The same recorder handle used while accumulating the payload.
    accounting: metrics::Gauge,
}

impl AsRef<[u8]> for BufferedBody {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl Drop for BufferedBody {
    fn drop(&mut self) {
        self.accounting.decrement(metric_bytes(self.bytes.len()));
    }
}

// -----------------------------------------------------------------------------
// BodyBufferOverflow
// -----------------------------------------------------------------------------

/// Error returned when a body buffer exceeds its size limit.
///
/// ```
/// use bytes::Bytes;
/// use praxis_filter::BodyBuffer;
///
/// let mut buf = BodyBuffer::new(5);
/// let err = buf.push(Bytes::from_static(b"too long")).unwrap_err();
/// assert_eq!(err.limit, 5);
/// assert_eq!(err.attempted, 8);
/// ```
#[derive(Debug, thiserror::Error)]
#[error("body exceeds maximum size: {attempted} bytes attempted, {limit} byte limit")]
pub struct BodyBufferOverflow {
    /// The size that was attempted.
    pub attempted: usize,

    /// The configured maximum.
    pub limit: usize,
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "tests"
)]
mod tests {
    use std::sync::Arc;

    use super::*;

    // -----------------------------------------------------------------------------
    // Constants
    // -----------------------------------------------------------------------------

    /// Buffer limit for fragmentation coverage.
    const BUFFER_LIMIT_BYTES: usize = 1_048_576; // 1 MiB

    /// Payload size for fragmentation coverage.
    const PAYLOAD_BYTES: usize = 65_536; // 64 KiB

    #[test]
    fn explicit_buffer_limits_allow_overrides_without_eager_allocation() {
        for requested in [0, 1, 67_108_864, 67_108_865, MAX_BUFFER_BYTES, usize::MAX] {
            let buffer = BodyBuffer::new(requested);
            assert_eq!(buffer.max_bytes, requested.min(MAX_BUFFER_BYTES));
            assert_eq!(
                buffer.bytes.capacity(),
                0,
                "constructing a large limit must not allocate it"
            );
        }
    }

    #[test]
    fn buffer_accounting_survives_freeze_and_clones_and_releases_on_drop() {
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        metrics::with_local_recorder(&recorder, || {
            let mut buffer = BodyBuffer::new(16);
            buffer.push(Bytes::from_static(b"hello")).unwrap();
            assert_eq!(body_bytes(&handle), 5, "push must account for five bytes");
            let frozen = buffer.freeze();
            assert_eq!(body_bytes(&handle), 5, "freeze must retain five bytes");
            let clone = frozen.clone();
            assert_eq!(body_bytes(&handle), 5, "cloning must not double-count shared bytes");
            drop(frozen);
            assert_eq!(body_bytes(&handle), 5, "the clone must retain five bytes");
            drop(clone);
            assert_eq!(body_bytes(&handle), 0, "the final drop must release the bytes");
            let mut aborted = BodyBuffer::new(16);
            aborted.push(Bytes::from_static(b"discard")).unwrap();
            assert_eq!(
                body_bytes(&handle),
                7,
                "the unfinished buffer must account for its bytes"
            );
            drop(aborted);
            assert_eq!(body_bytes(&handle), 0, "the aborted buffer must release the bytes");
        });
    }

    #[test]
    fn buffer_empty_freeze_returns_empty_bytes() {
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        metrics::with_local_recorder(&recorder, || {
            let buf = BodyBuffer::new(1024);
            assert_eq!(buf.total_bytes(), 0, "empty buffer should have zero bytes");
            let frozen = buf.freeze();
            assert!(frozen.is_empty(), "freezing empty buffer should yield empty Bytes");
            assert_eq!(body_bytes(&handle), 0, "empty freeze must retain no bytes");
        });
    }

    #[test]
    fn buffer_single_chunk_freeze_returns_exact_bytes() {
        let mut buf = BodyBuffer::new(1024);
        buf.push(Bytes::from_static(b"hello")).unwrap();

        assert_eq!(buf.total_bytes(), 5, "single chunk should report correct byte count");

        let frozen = buf.freeze();

        assert_eq!(
            frozen,
            Bytes::from_static(b"hello"),
            "single chunk freeze should return exact bytes"
        );
    }

    #[test]
    fn buffer_multiple_chunks_concatenate() {
        let mut buf = BodyBuffer::new(1024);
        buf.push(Bytes::from_static(b"hello ")).unwrap();
        buf.push(Bytes::from_static(b"world")).unwrap();

        assert_eq!(buf.total_bytes(), 11, "multiple chunks should sum byte counts");

        let frozen = buf.freeze();

        assert_eq!(
            frozen,
            Bytes::from_static(b"hello world"),
            "multiple chunks should concatenate on freeze"
        );
    }

    #[test]
    fn buffer_rejects_overflow() {
        let mut buf = BodyBuffer::new(10);
        buf.push(Bytes::from_static(b"12345")).unwrap();
        let capacity = buf.bytes.capacity();

        let err = buf.push(Bytes::from_static(b"123456")).unwrap_err();

        assert_eq!(err.limit, 10, "overflow error should report configured limit");
        assert_eq!(err.attempted, 11, "overflow error should report attempted size");
        assert_eq!(
            buf.bytes.capacity(),
            capacity,
            "rejected chunk should not reserve storage"
        );
        assert_eq!(
            buf.freeze(),
            Bytes::from_static(b"12345"),
            "rejected chunk should not change body"
        );
    }

    #[test]
    fn fixed_payload_storage_is_bounded_across_chunk_counts() {
        for size in [1, 31, 1023, PAYLOAD_BYTES - 1, PAYLOAD_BYTES] {
            let payload: Vec<u8> = (0..size).map(|index| u8::try_from(index % 251).unwrap()).collect();
            for chunk_bytes in [PAYLOAD_BYTES, 1024, 67, 1] {
                let mut buf = BodyBuffer::new(BUFFER_LIMIT_BYTES);
                for chunk in payload.chunks(chunk_bytes) {
                    buf.push(Bytes::new()).unwrap();
                    buf.push(Bytes::copy_from_slice(chunk)).unwrap();
                }
                assert_eq!(buf.total_bytes(), size);
                assert!(
                    buf.bytes.capacity() <= size.saturating_mul(2),
                    "{size} bytes in {chunk_bytes}-byte chunks must stay proportional"
                );
                assert_eq!(buf.freeze(), Bytes::copy_from_slice(&payload));
            }
        }
    }

    #[test]
    fn sliced_chunk_does_not_retain_oversized_owner() {
        let backing: Arc<[u8]> = vec![b'x'; 16_384].into();
        let owner = Bytes::from_owner(Arc::clone(&backing));
        let slice = owner.slice(0..1);
        drop(owner);
        assert_eq!(Arc::strong_count(&backing), 2, "slice should retain its source owner");

        let mut buf = BodyBuffer::new(1);
        buf.push(slice).unwrap();

        assert_eq!(
            Arc::strong_count(&backing),
            1,
            "source backing must be released after push"
        );
        assert_eq!(buf.freeze(), Bytes::from_static(b"x"));
    }

    #[test]
    fn accepted_and_rejected_slices_release_every_owner() {
        let first: Arc<[u8]> = vec![b'a'; 16_384].into();
        let second: Arc<[u8]> = vec![b'b'; 16_384].into();
        let rejected: Arc<[u8]> = vec![b'c'; 16_384].into();
        let mut buffer = BodyBuffer::new(2);
        for owner in [&first, &second] {
            let bytes = Bytes::from_owner(Arc::clone(owner));
            buffer.push(bytes.slice(0..1)).unwrap();
            drop(bytes);
            assert_eq!(Arc::strong_count(owner), 1, "accepted input is copied");
        }
        let bytes = Bytes::from_owner(Arc::clone(&rejected));
        let overflow = buffer.push(bytes.slice(0..1)).unwrap_err();
        drop(bytes);
        assert_eq!((overflow.attempted, overflow.limit), (3, 2));
        assert_eq!(Arc::strong_count(&rejected), 1, "rejected input is dropped");
        let frozen = buffer.freeze();
        assert_eq!(frozen, Bytes::from_static(b"ab"));
        assert_eq!(Arc::strong_count(&first), 1);
        assert_eq!(Arc::strong_count(&second), 1);
        drop(frozen);
        assert_eq!(Arc::strong_count(&first), 1);
    }

    #[test]
    fn buffer_exact_limit_succeeds() {
        let mut buf = BodyBuffer::new(10);
        buf.push(Bytes::from_static(b"12345")).unwrap();
        buf.push(Bytes::from_static(b"12345")).unwrap();

        assert_eq!(buf.total_bytes(), 10, "exact-limit push should report correct bytes");

        let frozen = buf.freeze();

        assert_eq!(
            frozen.len(),
            10,
            "frozen buffer at exact limit should have correct length"
        );
    }

    #[test]
    fn zero_size_buffer_rejects_nonempty_push() {
        let mut buf = BodyBuffer::new(0);

        let err = buf.push(Bytes::from_static(b"x")).unwrap_err();
        assert_eq!(err.limit, 0, "zero-size buffer limit should be 0");
        assert_eq!(err.attempted, 1, "attempted size should be 1 byte");

        let mut buf2 = BodyBuffer::new(0);
        for _ in 0..65_536 {
            buf2.push(Bytes::new()).unwrap();
        }
        assert_eq!(
            buf2.total_bytes(),
            0,
            "pushing empty bytes into zero-size buffer should succeed"
        );
        assert_eq!(buf2.bytes.capacity(), 0, "empty chunks should not allocate storage");
    }

    #[test]
    fn buffer_overflow_display_message() {
        let err = BodyBufferOverflow {
            limit: 100,
            attempted: 150,
        };

        assert_eq!(
            err.to_string(),
            "body exceeds maximum size: 150 bytes attempted, 100 byte limit",
            "overflow Display should include limit and attempted size"
        );
    }

    // -----------------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------------

    /// Parse the complete retained-body gauge sample as an integer byte count.
    fn body_bytes(handle: &metrics_exporter_prometheus::PrometheusHandle) -> u64 {
        handle
            .render()
            .lines()
            .find_map(|line| line.strip_prefix("praxis_body_buffer_bytes "))
            .expect("body buffering must register its retained-byte gauge")
            .parse()
            .expect("these byte-count samples must be complete nonnegative integers")
    }
}
