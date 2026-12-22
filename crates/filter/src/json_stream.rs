// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Incremental extraction of named top-level JSON object fields from a
//! byte-chunk stream, without buffering the rest of the document.
//!
//! [`JsonFieldScan`] watches a fixed, small set of candidate key names at
//! the root of a JSON object and captures each matched key's complete raw
//! value, however many [`feed`](JsonFieldScan::feed) calls its bytes are
//! split across. Everything else -- unmatched keys, their values, and
//! whitespace -- is scanned just deeply enough to find where it ends, and
//! is never copied anywhere.
//!
//! This exists because [`json_ops`](crate::json_ops) -- the crate's other
//! JSON Pointer engine -- needs the complete body up front: a rewrite has
//! to know the full extent of the document to copy untouched byte spans
//! into its output, and its scanner is a plain index-based walk over one
//! contiguous `&[u8]`. The `ratelimit.llm_output` report under
//! `body_access: read_only` can't pay that cost -- the whole point is to
//! read `usage` without forcing the response to buffer -- so this module
//! takes the narrower, resumable path instead: it only ever needs to
//! understand the root object's own keys, and a candidate's value is
//! opaque internally beyond brace/bracket depth and string boundaries.
//!
//! # Fail-open
//!
//! [`feed`](JsonFieldScan::feed) never returns an error. A document whose
//! root grammar breaks stops the scan at that point; a watched value that
//! nests too deeply or runs implausibly large is dropped. Either way the
//! affected field is indistinguishable from one that was never present.
//! This matches the report this backs: a field we can't make sense of is a
//! field we don't charge tokens for, not a filter failure.
//!
//! Fail-open deliberately stops short of a captured value's own validity:
//! within a value the scanner tracks only depth and string boundaries, so
//! `{"usage":nope}` resolves `usage` to `nope`, and `{"usage":[}}` to `[}`.
//! The caller re-parses each captured span anyway (see "Top level only"),
//! and a span that fails that parse fails open there, with the same effect
//! as the field never resolving.
//!
//! # Known limitations
//!
//! - **Top level only.** Candidates are matched against the root object's own keys; a scalar nested inside a matched
//!   key's value (for example `total_tokens` inside a captured `usage` object) is not addressable directly. The caller
//!   gets the nested value's raw bytes back and must parse them separately (e.g. with `serde_json`) to reach anything
//!   inside.
//! - **No type coercion.** [`finish`](JsonFieldScan::finish) returns raw captured bytes exactly as they appeared in the
//!   document, quotes and all for a string. There is no notion of an expected type to coerce or validate against,
//!   unlike `acutejson`-style callback APIs that distinguish a JSON string from a bare numeric/bool/null token for the
//!   caller.
//! - **Infallible.** [`feed`](JsonFieldScan::feed) never returns an error or a done/need-more status; see "Fail-open"
//!   above for what that means for malformed or oversized input. One consequence is that there is no early-exit signal
//!   once every candidate has resolved; a scan always consumes every chunk it is fed.
//! - **No grouping or aliasing.** Each candidate name resolves independently; there is no concept of alias candidates
//!   for one logical field with "first (or last) to resolve wins" semantics. A caller that wants that -- for example
//!   preferring `prompt_tokens` over `input_tokens` -- builds it on top of the returned map.
//! - A key name is matched byte-for-byte against the candidates and escape sequences inside a key are never decoded, so
//!   no escaped key ever matches: any key carrying one -- from a plain `\t` to a `\uXXXX` spelling (vanishingly rare in
//!   practice; real serializers emit ASCII letters unescaped) -- is simply not a candidate. A leading byte-order mark
//!   before the root `{` is not tolerated. Neither is a defect for the trusted class of input this parses (JSON API
//!   responses); both fail open to "field not found" rather than panicking or misbehaving.

// The policy filter's `ratelimit.llm_output` extraction is this module's
// only caller, and it only compiles under `policy-engine`; without that
// feature, nothing in the crate uses this module. Scoped to exclude
// `cfg(test)` too, since the module's own tests already count as a use
// there, where this expectation would otherwise go unfulfilled.
#![cfg_attr(
    not(any(test, feature = "policy-engine")),
    expect(
        dead_code,
        reason = "consumed by the policy filter's ratelimit.llm_output extraction, which only compiles \
                  under the `policy-engine` feature (praxis-proxy/praxis#1853)"
    )
)]

use std::collections::HashMap;

use bytes::{Bytes, BytesMut};

// -----------------------------------------------------------------------------
// Limits
// -----------------------------------------------------------------------------

/// Maximum object/array nesting a captured candidate's value may reach
/// before its capture is abandoned.
///
/// Counts only nesting *within* one candidate's value, not the document's
/// own root object the value sits inside, so it is not directly
/// comparable to [`json_ops`](crate::json_ops)'s `MAX_JSON_DEPTH`, which
/// counts from the document root -- a value nested this deep sits one
/// level deeper in the whole document than `json_ops` would allow.
/// Exceeding it only drops that one candidate's capture, the same as
/// [`MAX_CAPTURE_BYTES`]; it never stops the scan from finding a later
/// field, including inside an unwatched value nested deeper than this.
const MAX_DEPTH: u32 = 128;

/// Maximum bytes retained for a single candidate's captured value.
///
/// Generous for a `usage`-shaped object (normally well under 200 bytes);
/// bounds memory against a backend that sends an implausibly large value
/// for a field this scanner watches. A value that crosses this cap is
/// dropped entirely rather than truncated, since a truncated span could
/// never parse as valid JSON anyway.
const MAX_CAPTURE_BYTES: usize = 64 * 1024;

/// Maximum bytes retained while scanning a key name.
///
/// A key that runs past this retains its first bytes only, plus an overflow
/// marker that keeps it from matching anything (see
/// [`JsonFieldScan::match_candidate`]): its full spelling is no longer known,
/// and the retained prefix could otherwise compare equal to a candidate of
/// exactly this length.
const MAX_KEY_BYTES: usize = 64;

// -----------------------------------------------------------------------------
// JsonFieldScan
// -----------------------------------------------------------------------------

/// Incrementally scans a top-level JSON object for a fixed set of field
/// names, capturing each matched field's complete raw value.
///
/// Feed it the document as it arrives, in order, via [`feed`](Self::feed);
/// read back whichever fields resolved via [`finish`](Self::finish). A
/// field seen more than once resolves to its last occurrence, matching how
/// `serde_json` and typical backend parsers treat duplicate keys.
///
/// Only the root object's own keys are matched structurally; a candidate's
/// value may itself be arbitrarily nested, but its internal structure is
/// opaque to the scanner -- it only tracks brace/bracket depth and string
/// boundaries well enough to find where the value ends.
pub(crate) struct JsonFieldScan {
    /// Field names this scan resolves values for.
    candidates: &'static [&'static str],
    /// Raw value bytes captured so far, keyed by candidate name.
    resolved: HashMap<&'static str, Bytes>,
    /// Current position in the root object's grammar.
    phase: Phase,
}

/// Where the scan is positioned relative to the root object's grammar.
enum Phase {
    /// Before the root `{`; only whitespace is valid.
    BeforeRoot,
    /// Just after `{` or `,`; expecting a key string. A `}` also terminates
    /// from either position -- including the trailing comma of
    /// `{"usage":1,}`, which strict JSON rejects -- which is deliberate:
    /// [`Phase::Done`] and [`Phase::Failed`] are equally terminal and
    /// indistinguishable through [`finish`](JsonFieldScan::finish), so a
    /// separate after-comma state would add grammar without adding
    /// behavior.
    BeforeKey,
    /// Inside a key string.
    InKey {
        /// The previous byte was an unconsumed `\\`, so this byte is
        /// escaped rather than ending the key string.
        escaped: bool,
        /// The key has run past [`MAX_KEY_BYTES`]; its untracked tail makes
        /// its full spelling unknown, so it can never match a candidate.
        overflowed: bool,
        /// Key bytes accumulated so far, capped at [`MAX_KEY_BYTES`].
        name: BytesMut,
    },
    /// Key string closed; expecting `:`.
    AfterKey {
        /// The key this value belongs to.
        name: Bytes,
        /// Whether the key ran past [`MAX_KEY_BYTES`]; see [`Phase::InKey`].
        overflowed: bool,
    },
    /// Skipping whitespace before the value starts.
    BeforeValue {
        /// The key this value belongs to.
        name: Bytes,
        /// Whether the key ran past [`MAX_KEY_BYTES`]; see [`Phase::InKey`].
        overflowed: bool,
    },
    /// Inside the value.
    InValue {
        /// Structural progress through the value.
        scan: ValueScan,
        /// In-progress capture for a matched candidate; `None` once a
        /// match overflows [`MAX_CAPTURE_BYTES`] (downgrading to a plain
        /// skip) or when the key never matched a candidate.
        capture: Option<(&'static str, BytesMut)>,
    },
    /// A value just closed; expecting `,` or the root's closing `}`.
    AfterValue,
    /// The root object closed; remaining input is ignored.
    Done,
    /// The document can't be made sense of; remaining input is ignored.
    Failed,
}

impl JsonFieldScan {
    /// Start a scan for the given top-level field names.
    pub(crate) fn new(candidates: &'static [&'static str]) -> Self {
        Self {
            candidates,
            resolved: HashMap::new(),
            phase: Phase::BeforeRoot,
        }
    }

    /// Feed the next slice of the document, in order.
    ///
    /// Never errors: a chunk that can't be made sense of moves the scan to
    /// a terminal state that cheaply ignores the rest of this and any later
    /// call, rather than failing anything.
    pub(crate) fn feed(&mut self, chunk: &[u8]) {
        let mut rest = chunk;
        while let Some(&byte) = rest.first() {
            if matches!(self.phase, Phase::Failed | Phase::Done) {
                return;
            }
            let consumed = match self.skip_unwatched_value(rest) {
                0 => {
                    self.step(byte);
                    1
                },
                skipped => skipped,
            };
            rest = rest.get(consumed..).unwrap_or_default();
        }
    }

    /// Skip as much of `bytes` as belongs to an unwatched value, returning
    /// how many bytes were consumed; `0` when the scan is not inside one, or
    /// when a bare scalar ends right before `bytes`.
    ///
    /// The hot path: nearly every byte of a real response sits inside a value
    /// no candidate names, such as `choices`. [`ValueScan::skip`] jumps
    /// between the bytes that can change its state, where [`Self::step`] would
    /// move the whole [`Phase`] through a full grammar dispatch per byte. A
    /// captured value stays on the per-byte path, which enforces
    /// [`MAX_CAPTURE_BYTES`] and [`MAX_DEPTH`] at every byte; a capture that
    /// overflows drops to `None` and joins this path.
    fn skip_unwatched_value(&mut self, bytes: &[u8]) -> usize {
        let Phase::InValue { scan, capture: None } = &mut self.phase else {
            return 0;
        };
        let (consumed, ended) = scan.skip(bytes);
        if ended {
            // A bare scalar's delimiter is not consumed, so the caller steps
            // it next in `AfterValue`, exactly as `StepOutcome::DoneBefore`
            // re-processes it on the per-byte path.
            self.phase = Phase::AfterValue;
        }
        consumed
    }

    /// Finish the scan and return whatever fields resolved.
    ///
    /// Consumes `self`: there is nothing more a caller can usefully do with
    /// a scan once it has read out the result. A document that never
    /// closed its root object (truncated mid-stream) simply yields
    /// whatever resolved before the stream ended.
    pub(crate) fn finish(self) -> HashMap<&'static str, Bytes> {
        self.resolved
    }

    /// Advance the scan by exactly one byte.
    fn step(&mut self, byte: u8) {
        self.phase = match std::mem::replace(&mut self.phase, Phase::Failed) {
            Phase::BeforeRoot => Self::step_before_root(byte),
            Phase::BeforeKey => Self::step_before_key(byte),
            Phase::InKey {
                escaped,
                overflowed,
                name,
            } => Self::step_in_key(byte, escaped, overflowed, name),
            Phase::AfterKey { name, overflowed } => self.step_after_key(byte, name, overflowed),
            Phase::BeforeValue { name, overflowed } => self.step_before_value(byte, name, overflowed),
            Phase::InValue { scan, capture } => self.step_in_value(byte, scan, capture),
            Phase::AfterValue => Self::after_value(byte),
            // `feed` returns before stepping a terminal phase, so this never
            // runs; returning the phase unchanged costs nothing and keeps
            // this module's own no-panic contract even if that ever stopped
            // holding.
            terminal @ (Phase::Done | Phase::Failed) => terminal,
        };
    }

    /// Advance from [`Phase::BeforeRoot`].
    fn step_before_root(byte: u8) -> Phase {
        if is_json_whitespace(byte) {
            Phase::BeforeRoot
        } else if byte == b'{' {
            Phase::BeforeKey
        } else {
            Phase::Failed
        }
    }

    /// Advance from [`Phase::BeforeKey`].
    fn step_before_key(byte: u8) -> Phase {
        if is_json_whitespace(byte) {
            Phase::BeforeKey
        } else if byte == b'"' {
            Phase::InKey {
                escaped: false,
                overflowed: false,
                name: BytesMut::new(),
            }
        } else if byte == b'}' {
            Phase::Done
        } else {
            Phase::Failed
        }
    }

    /// Advance from [`Phase::InKey`].
    fn step_in_key(byte: u8, escaped: bool, mut overflowed: bool, mut name: BytesMut) -> Phase {
        if escaped {
            overflowed |= !Self::push_bounded(&mut name, byte, MAX_KEY_BYTES);
            return Phase::InKey {
                escaped: false,
                overflowed,
                name,
            };
        }
        match byte {
            b'\\' => {
                // Keep the backslash itself: an escaped key is never decoded
                // (see the module's "Known limitations"). Retaining it makes
                // the stored name the encoded spelling, which a decoded
                // candidate can never equal, and [`match_candidate`] rejects
                // any name carrying a backslash so the reverse -- a
                // backslash-spelled candidate matching an escaped key --
                // cannot happen either.
                overflowed |= !Self::push_bounded(&mut name, byte, MAX_KEY_BYTES);
                Phase::InKey {
                    escaped: true,
                    overflowed,
                    name,
                }
            },
            b'"' => Phase::AfterKey {
                name: name.freeze(),
                overflowed,
            },
            _ => {
                overflowed |= !Self::push_bounded(&mut name, byte, MAX_KEY_BYTES);
                Phase::InKey {
                    escaped: false,
                    overflowed,
                    name,
                }
            },
        }
    }

    /// Advance from [`Phase::AfterKey`].
    fn step_after_key(&mut self, byte: u8, name: Bytes, overflowed: bool) -> Phase {
        if is_json_whitespace(byte) {
            Phase::AfterKey { name, overflowed }
        } else if byte == b':' {
            // A later occurrence of a watched key always decides the
            // outcome: drop whatever an earlier occurrence resolved the
            // moment the colon is accepted -- before the replacement value
            // is attempted at all -- so a malformed, oversized, or
            // truncated later value ends up unresolved rather than quietly
            // falling back to the earlier one.
            if let Some(key) = self.match_candidate(&name, overflowed) {
                self.resolved.remove(key);
            }
            Phase::BeforeValue { name, overflowed }
        } else {
            Phase::Failed
        }
    }

    /// Advance from [`Phase::BeforeValue`].
    fn step_before_value(&self, byte: u8, name: Bytes, overflowed: bool) -> Phase {
        if is_json_whitespace(byte) {
            return Phase::BeforeValue { name, overflowed };
        }
        let Some(scan) = ValueScan::start(byte) else {
            return Phase::Failed;
        };
        let capture = self.match_candidate(&name, overflowed).map(|key| {
            let mut buf = BytesMut::new();
            buf.extend_from_slice(&[byte]);
            (key, buf)
        });
        Phase::InValue { scan, capture }
    }

    /// Advance from [`Phase::InValue`].
    fn step_in_value(&mut self, byte: u8, mut scan: ValueScan, mut capture: Option<(&'static str, BytesMut)>) -> Phase {
        match scan.step(byte) {
            StepOutcome::Continue => {
                if let Some((_, buf)) = capture.as_mut() {
                    if buf.len() < MAX_CAPTURE_BYTES && scan.depth() <= MAX_DEPTH {
                        buf.extend_from_slice(&[byte]);
                    } else {
                        // Overflowed, in size or depth: abandon this value
                        // (a truncated or implausibly deep span is not worth
                        // keeping), but keep tracking the scan's own string
                        // and container state so we still find where it
                        // ends and can resume at the next key.
                        capture = None;
                    }
                }
                Phase::InValue { scan, capture }
            },
            StepOutcome::Done => {
                if let Some((key, mut buf)) = capture
                    && buf.len() < MAX_CAPTURE_BYTES
                {
                    buf.extend_from_slice(&[byte]);
                    self.resolved.insert(key, buf.freeze());
                }
                Phase::AfterValue
            },
            StepOutcome::DoneBefore => {
                if let Some((key, buf)) = capture {
                    self.resolved.insert(key, buf.freeze());
                }
                Self::after_value(byte)
            },
        }
    }

    /// Advance from [`Phase::AfterValue`].
    fn after_value(byte: u8) -> Phase {
        if is_json_whitespace(byte) {
            Phase::AfterValue
        } else if byte == b',' {
            Phase::BeforeKey
        } else if byte == b'}' {
            Phase::Done
        } else {
            Phase::Failed
        }
    }

    /// The candidate this key name matches, if any.
    ///
    /// An overflowed key (longer than [`MAX_KEY_BYTES`]) matches nothing:
    /// its retained prefix could equal a candidate of exactly the limit
    /// while its untracked tail makes it a different key. A key carrying an
    /// escape sequence matches nothing either, whatever the candidate: the
    /// retained escape spelling is the *encoded* form, so comparing it
    /// byte-for-byte would match a candidate spelled with a literal
    /// backslash to a key whose decoded name is something else entirely.
    fn match_candidate(&self, name: &[u8], overflowed: bool) -> Option<&'static str> {
        if overflowed || name.contains(&b'\\') {
            return None;
        }
        self.candidates
            .iter()
            .copied()
            .find(|candidate| candidate.as_bytes() == name)
    }

    /// Append `byte` to `buf` unless it is already at `limit`, reporting
    /// whether the byte was stored.
    ///
    /// A caller matching the buffer against names of its own must treat an
    /// unstored byte as the key overflowing the limit: the buffer from then
    /// on holds a strict prefix of the real key.
    fn push_bounded(buf: &mut BytesMut, byte: u8, limit: usize) -> bool {
        if buf.len() < limit {
            buf.extend_from_slice(&[byte]);
            true
        } else {
            false
        }
    }
}

/// Whether `byte` is JSON insignificant whitespace: space, tab, line feed,
/// or carriage return ([RFC 8259 §2]).
///
/// Narrower than [`u8::is_ascii_whitespace`], which also accepts form
/// feed -- not JSON whitespace -- so the two must not be used
/// interchangeably here.
///
/// [RFC 8259 §2]: https://www.rfc-editor.org/rfc/rfc8259#section-2
fn is_json_whitespace(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\r')
}

// -----------------------------------------------------------------------------
// ValueScan
// -----------------------------------------------------------------------------

/// Byte-level progress through exactly one JSON value (string, number,
/// literal, object, or array), resumable across chunk boundaries.
///
/// Only tracks enough structure to find the value's end: brace/bracket
/// depth and string boundaries. A nested object's or array's own keys are
/// opaque -- the scanner never needs them, since only the root object's
/// keys are matched against candidates.
#[derive(Clone, Copy)]
enum ValueScan {
    /// Inside a string literal.
    InString {
        /// The container depth to resume once this string closes; `0`
        /// means the string is the value itself, not nested inside one.
        depth: u32,
        /// The previous byte was an unconsumed `\\`, so this byte is
        /// escaped rather than ending the string.
        escaped: bool,
    },
    /// Inside the value's own container(s), not currently in a string.
    InContainer {
        /// Nesting depth, counting the value's own outer container as 1.
        depth: u32,
    },
    /// A bare scalar (number, `true`, `false`, or `null`) at depth 0.
    BareScalar,
}

/// Progress after consuming one more byte of a value.
enum StepOutcome {
    /// The byte was consumed as part of the value; keep going.
    Continue,
    /// The byte was consumed and completed the value.
    Done,
    /// The byte was not part of the value -- a delimiter that ended a bare
    /// scalar on the *previous* byte -- and must be re-processed by the
    /// caller in the enclosing grammar (`,`, `}`, or whitespace after a
    /// number, `true`, `false`, or `null`).
    DoneBefore,
}

impl ValueScan {
    /// Begin scanning a value whose first byte is `first`.
    ///
    /// `None` when `first` cannot begin any JSON value (for example a
    /// structural byte like `,` or `:` that leaked in through a malformed
    /// document); the caller fails the scan rather than treating it as a
    /// bare scalar, which would otherwise capture nonsense bytes as if they
    /// were a value.
    ///
    /// No valid JSON value is a single byte long when it is itself a
    /// container or string (the shortest are `{}`, `[]`, and `""`, all two
    /// bytes), and a bare scalar's first byte can only be followed, never
    /// completed, by itself -- so starting never yields an outcome.
    fn start(first: u8) -> Option<Self> {
        match first {
            b'"' => Some(Self::InString {
                depth: 0,
                escaped: false,
            }),
            b'{' | b'[' => Some(Self::InContainer { depth: 1 }),
            b'-' | b'0'..=b'9' | b't' | b'f' | b'n' => Some(Self::BareScalar),
            _ => None,
        }
    }

    /// The current container/string nesting depth; `0` for a bare scalar,
    /// which never nests.
    fn depth(self) -> u32 {
        match self {
            Self::InString { depth, .. } | Self::InContainer { depth } => depth,
            Self::BareScalar => 0,
        }
    }

    /// Advance by one more byte (never the value's first; see [`start`](Self::start)).
    fn step(&mut self, byte: u8) -> StepOutcome {
        match *self {
            Self::InString { depth, escaped } => self.step_in_string(depth, escaped, byte),
            Self::InContainer { depth } => self.step_in_container(depth, byte),
            Self::BareScalar => Self::step_bare_scalar(byte),
        }
    }

    /// Consume the longest prefix of `bytes` that belongs to this value,
    /// returning how many bytes it consumed and whether the value ended.
    ///
    /// Equivalent to calling [`step`](Self::step) on each byte in turn, but
    /// only the bytes [`next_significant`](Self::next_significant) finds are
    /// stepped; every byte between them is a plain
    /// [`StepOutcome::Continue`] that leaves the state as it was. A value
    /// closed by its last byte counts that byte as consumed. A bare scalar's
    /// delimiter does not: the caller re-processes it in the enclosing
    /// grammar, so `(0, true)` means the scalar ended before `bytes`.
    fn skip(&mut self, bytes: &[u8]) -> (usize, bool) {
        let mut pos = 0_usize;
        while let Some(rest) = bytes.get(pos..).filter(|rest| !rest.is_empty()) {
            let Some(offset) = self.next_significant(rest) else {
                return (bytes.len(), false);
            };
            pos = pos.saturating_add(offset);
            let Some(&byte) = bytes.get(pos) else {
                return (bytes.len(), false);
            };
            match self.step(byte) {
                StepOutcome::Continue => pos = pos.saturating_add(1),
                StepOutcome::Done => return (pos.saturating_add(1), true),
                StepOutcome::DoneBefore => return (pos, true),
            }
        }
        (pos, false)
    }

    /// Offset of the first byte in `bytes` that can change this state, or
    /// `None` when every byte is a plain [`StepOutcome::Continue`].
    ///
    /// Must stay in step with [`step`](Self::step): a byte this skips over is
    /// one that `step` would consume without changing state.
    fn next_significant(self, bytes: &[u8]) -> Option<usize> {
        match self {
            Self::InString { escaped: true, .. } => (!bytes.is_empty()).then_some(0),
            Self::InString { escaped: false, .. } => bytes.iter().position(|&byte| byte == b'"' || byte == b'\\'),
            Self::InContainer { .. } => bytes
                .iter()
                .position(|&byte| matches!(byte, b'"' | b'{' | b'}' | b'[' | b']')),
            Self::BareScalar => bytes
                .iter()
                .position(|&byte| matches!(byte, b',' | b'}' | b']') || is_json_whitespace(byte)),
        }
    }

    /// Advance while inside a string literal at the remembered `depth`.
    fn step_in_string(&mut self, depth: u32, escaped: bool, byte: u8) -> StepOutcome {
        if escaped {
            *self = Self::InString { depth, escaped: false };
            return StepOutcome::Continue;
        }
        match byte {
            b'\\' => {
                *self = Self::InString { depth, escaped: true };
                StepOutcome::Continue
            },
            b'"' => {
                if depth == 0 {
                    StepOutcome::Done
                } else {
                    *self = Self::InContainer { depth };
                    StepOutcome::Continue
                }
            },
            _ => StepOutcome::Continue,
        }
    }

    /// Advance while inside the value's own container(s) at `depth`.
    ///
    /// Depth is tracked with no ceiling: it is a plain counter, not
    /// recursion, so there is no stack to overflow, and [`MAX_DEPTH`] is
    /// instead enforced by the caller as a capture-abandonment threshold
    /// (see [`JsonFieldScan::step_in_value`]). Capping it here as an error
    /// would desynchronize this counter from the document's real nesting,
    /// misreading a later closing brace as ending the value early.
    fn step_in_container(&mut self, depth: u32, byte: u8) -> StepOutcome {
        match byte {
            b'"' => {
                *self = Self::InString { depth, escaped: false };
                StepOutcome::Continue
            },
            b'{' | b'[' => {
                *self = Self::InContainer {
                    depth: depth.saturating_add(1),
                };
                StepOutcome::Continue
            },
            b'}' | b']' => {
                let depth = depth.saturating_sub(1);
                if depth == 0 {
                    StepOutcome::Done
                } else {
                    *self = Self::InContainer { depth };
                    StepOutcome::Continue
                }
            },
            _ => StepOutcome::Continue,
        }
    }

    /// Advance while inside a bare scalar token.
    fn step_bare_scalar(byte: u8) -> StepOutcome {
        if byte == b',' || byte == b'}' || byte == b']' || is_json_whitespace(byte) {
            StepOutcome::DoneBefore
        } else {
            StepOutcome::Continue
        }
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const USAGE: &[&str] = &["usage"];
    const USAGE_AND_MARKER: &[&str] = &["usage", "marker"];

    /// Feed `body` to a fresh scan for `candidates` in one shot.
    fn scan_whole(candidates: &'static [&'static str], body: &[u8]) -> HashMap<&'static str, Bytes> {
        let mut scan = JsonFieldScan::new(candidates);
        scan.feed(body);
        scan.finish()
    }

    /// Feed `body` to a fresh scan for `candidates` split into `chunk_len`-byte pieces.
    fn scan_chunked(
        candidates: &'static [&'static str],
        body: &[u8],
        chunk_len: usize,
    ) -> HashMap<&'static str, Bytes> {
        let mut scan = JsonFieldScan::new(candidates);
        for piece in body.chunks(chunk_len.max(1)) {
            scan.feed(piece);
        }
        scan.finish()
    }

    /// Feed `body` one [`JsonFieldScan::step`] per byte, the way the scan ran
    /// before [`JsonFieldScan::feed`] learned to skip unwatched values: the
    /// reference the fast path must agree with.
    fn scan_bytewise(candidates: &'static [&'static str], body: &[u8]) -> HashMap<&'static str, Bytes> {
        let mut scan = JsonFieldScan::new(candidates);
        for &byte in body {
            if matches!(scan.phase, Phase::Failed | Phase::Done) {
                break;
            }
            scan.step(byte);
        }
        scan.finish()
    }

    /// Keys a generated document may use: candidates, a non-candidate, and an
    /// escaped spelling of a candidate that must never match.
    fn generated_key() -> impl Strategy<Value = &'static str> {
        prop::sample::select(vec!["usage", "marker", "x", r"us\u0061ge"])
    }

    /// JSON text whose strings carry escapes and structural bytes, nested a
    /// few levels deep.
    fn generated_value() -> impl Strategy<Value = String> {
        let leaf = prop_oneof![
            any::<i32>().prop_map(|n| n.to_string()),
            Just("true".to_owned()),
            Just("null".to_owned()),
            "[a-z{}\\[\\],:\" \\\\]{0,8}".prop_map(|s| serde_json::to_string(&s).unwrap_or_default()),
        ];
        leaf.prop_recursive(4, 32, 4, |inner| {
            prop_oneof![
                prop::collection::vec(inner.clone(), 0..4).prop_map(|items| format!("[{}]", items.join(","))),
                prop::collection::vec((generated_key(), inner), 0..4).prop_map(|pairs| generated_object(&pairs)),
            ]
        })
    }

    /// A JSON object of `pairs`, in order.
    fn generated_object(pairs: &[(&str, String)]) -> String {
        let members: Vec<String> = pairs.iter().map(|(key, value)| format!(r#""{key}":{value}"#)).collect();
        format!("{{{}}}", members.join(","))
    }

    /// `depth` opening brackets followed by as many closing ones.
    fn nested_arrays(depth: u32) -> String {
        let mut out = String::new();
        for _ in 0..depth {
            out.push('[');
        }
        for _ in 0..depth {
            out.push(']');
        }
        out
    }

    /// Leak a single-candidate list naming `MAX_KEY_BYTES` repetitions of `a`.
    fn key_cap_candidate() -> (&'static str, &'static [&'static str]) {
        let candidate: &'static str = Box::leak("a".repeat(MAX_KEY_BYTES).into_boxed_str());
        (candidate, Box::leak(vec![candidate].into_boxed_slice()))
    }

    #[test]
    fn single_chunk_extracts_nested_object() {
        let resolved = scan_whole(USAGE, br#"{"usage":{"total_tokens":42}}"#);
        assert_eq!(
            resolved.get("usage").map(AsRef::as_ref),
            Some(br#"{"total_tokens":42}"#.as_slice()),
            "a nested object value must be captured verbatim, its own braces included"
        );
    }

    #[test]
    fn value_split_across_many_one_byte_chunks_still_resolves() {
        let resolved = scan_chunked(USAGE, br#"{"usage":{"total_tokens":42}}"#, 1);
        assert_eq!(
            resolved.get("usage").map(AsRef::as_ref),
            Some(br#"{"total_tokens":42}"#.as_slice())
        );
    }

    #[test]
    fn an_escape_split_across_chunks_inside_an_unwatched_string_is_skipped_whole() {
        let mut scan = JsonFieldScan::new(USAGE);
        scan.feed(br#"{"x":"a\"#);
        scan.feed(br#""} \\","usage":1}"#);
        assert_eq!(
            scan.finish().get("usage").map(AsRef::as_ref),
            Some(b"1".as_slice()),
            "an escaped quote whose backslash ends one chunk must not close the skipped string"
        );
    }

    #[test]
    fn an_unwatched_scalar_whose_delimiter_starts_the_next_chunk_ends_there() {
        let mut scan = JsonFieldScan::new(USAGE);
        scan.feed(br#"{"x":12345"#);
        scan.feed(br#","usage":2}"#);
        assert_eq!(
            scan.finish().get("usage").map(AsRef::as_ref),
            Some(b"2".as_slice()),
            "the delimiter that ends a skipped scalar is re-read by the root grammar"
        );
    }

    #[test]
    fn an_unwatched_container_holding_structural_bytes_in_strings_is_skipped_whole() {
        let body = br#"{"choices":[{"content":"}]{[\"usage\":9"},[1,{"a":[]}]],"usage":{"total_tokens":3}}"#;
        assert_eq!(
            scan_whole(USAGE, body).get("usage").map(AsRef::as_ref),
            Some(br#"{"total_tokens":3}"#.as_slice()),
            "brackets and a quoted `usage` inside a skipped container's strings must not end it early"
        );
    }

    #[test]
    fn a_large_unwatched_value_is_skipped_in_one_feed() {
        let filler = "x".repeat(MAX_CAPTURE_BYTES * 4);
        let body = format!(r#"{{"choices":[{{"content":"{filler}"}}],"usage":{{"total_tokens":4}}}}"#);
        assert_eq!(
            scan_whole(USAGE, body.as_bytes()).get("usage").map(AsRef::as_ref),
            Some(br#"{"total_tokens":4}"#.as_slice()),
            "a value far past the capture cap is skipped, not captured, and the later field still resolves"
        );
    }

    #[test]
    fn missing_field_does_not_resolve() {
        let resolved = scan_whole(USAGE, br#"{"other":1}"#);
        assert!(
            !resolved.contains_key("usage"),
            "a key that is not a candidate must resolve nothing"
        );
    }

    #[test]
    fn malformed_json_fails_open_without_resolving() {
        let resolved = scan_whole(USAGE, b"{not valid json}");
        assert!(
            resolved.is_empty(),
            "a malformed document must fail open without resolving anything"
        );
    }

    #[test]
    fn truncated_json_fails_open_without_resolving() {
        let resolved = scan_whole(USAGE, br#"{"usage":{"total_tokens":"#);
        assert!(!resolved.contains_key("usage"));
    }

    #[test]
    fn escaped_quote_inside_captured_value_does_not_confuse_the_boundary() {
        let body = br#"{"usage":{"note":"a \"quoted\" word","total_tokens":5}}"#;
        let resolved = scan_whole(USAGE, body);
        assert_eq!(
            resolved.get("usage").map(AsRef::as_ref),
            Some(br#"{"note":"a \"quoted\" word","total_tokens":5}"#.as_slice())
        );
    }

    #[test]
    fn duplicate_key_resolves_to_the_last_occurrence() {
        let body = br#"{"usage":{"a":1},"other":0,"usage":{"a":2}}"#;
        let resolved = scan_whole(USAGE, body);
        assert_eq!(resolved.get("usage").map(AsRef::as_ref), Some(br#"{"a":2}"#.as_slice()));
    }

    #[test]
    fn duplicate_key_whose_last_occurrence_overflows_does_not_fall_back_to_the_earlier_value() {
        let padding = "a".repeat(MAX_CAPTURE_BYTES + 1);
        let body = format!(r#"{{"usage":{{"a":1}},"usage":"{padding}"}}"#);
        let resolved = scan_whole(USAGE, body.as_bytes());
        assert!(
            !resolved.contains_key("usage"),
            "the last occurrence decides the outcome, even when it fails to resolve"
        );
    }

    #[test]
    fn duplicate_key_whose_last_occurrence_is_malformed_does_not_fall_back_to_the_earlier_value() {
        let resolved = scan_whole(USAGE, br#"{"usage":{"a":1},"usage":,}"#);
        assert!(
            !resolved.contains_key("usage"),
            "a malformed later occurrence must leave the key unresolved, not fall back to the \
             earlier value"
        );
    }

    #[test]
    fn duplicate_key_whose_last_occurrence_is_truncated_does_not_fall_back_to_the_earlier_value() {
        let resolved = scan_whole(USAGE, br#"{"usage":{"a":1},"usage":"#);
        assert!(
            !resolved.contains_key("usage"),
            "a later occurrence truncated before its value must leave the key unresolved, not \
             fall back to the earlier value"
        );
    }

    #[test]
    fn an_escaped_key_byte_never_matches_an_unescaped_candidate() {
        const TOTAL_TOKENS: &[&str] = &["total_tokens"];
        let resolved = scan_whole(TOTAL_TOKENS, br#"{"\total_tokens":99}"#);
        assert!(
            resolved.is_empty(),
            "an escaped key must never match an unescaped candidate: `\\t` decodes to a tab, so \
             this key is a tab followed by \"otal_tokens\", not \"total_tokens\""
        );
    }

    #[test]
    fn an_escaped_key_never_matches_a_candidate_with_that_literal_spelling() {
        const BACKSLASH_N: &[&str] = &[r"a\n"];
        let wrong_identity = scan_whole(BACKSLASH_N, br#"{"a\n":1}"#);
        assert!(
            wrong_identity.is_empty(),
            "the escaped key decodes to `a` plus a newline, a different field from the candidate \
             spelled with a literal backslash and `n`, so it must not match"
        );
        let decoded_equal = scan_whole(BACKSLASH_N, br#"{"a\\n":1}"#);
        assert!(
            decoded_equal.is_empty(),
            "even a key whose decoded name equals the candidate must not match: escaped keys are \
             never decoded, so a candidate containing a backslash is unmatchable, period"
        );
    }

    #[test]
    fn a_key_longer_than_the_key_cap_never_matches_a_candidate_of_exactly_the_cap() {
        let (candidate, candidates) = key_cap_candidate();
        let key = "a".repeat(MAX_KEY_BYTES + 1);
        let body = format!(r#"{{"{key}":1}}"#);
        let resolved = scan_whole(candidates, body.as_bytes());
        assert!(
            !resolved.contains_key(candidate),
            "a key one byte over the key cap must not match a candidate of exactly the cap"
        );
    }

    #[test]
    fn a_key_of_exactly_the_key_cap_still_matches() {
        let (candidate, candidates) = key_cap_candidate();
        let body = format!(r#"{{"{candidate}":1}}"#);
        let resolved = scan_whole(candidates, body.as_bytes());
        assert_eq!(
            resolved.get(candidate).map(AsRef::as_ref),
            Some(b"1".as_slice()),
            "a key exactly at the key cap must still match an equal candidate"
        );
    }

    #[test]
    fn oversized_value_is_dropped_but_scanning_continues() {
        let padding = "a".repeat(MAX_CAPTURE_BYTES + 1);
        let body = format!(r#"{{"usage":"{padding}","marker":"ok"}}"#);
        let resolved = scan_whole(USAGE_AND_MARKER, body.as_bytes());
        assert!(!resolved.contains_key("usage"), "oversized value must not resolve");
        assert_eq!(
            resolved.get("marker").map(AsRef::as_ref),
            Some(br#""ok""#.as_slice()),
            "a field after the oversized one must still resolve"
        );
    }

    #[test]
    fn a_value_of_exactly_the_capture_cap_resolves() {
        let padding = "a".repeat(MAX_CAPTURE_BYTES - 2);
        let body = format!(r#"{{"usage":"{padding}"}}"#);
        let resolved = scan_whole(USAGE, body.as_bytes());
        assert_eq!(
            resolved.get("usage").map(Bytes::len),
            Some(MAX_CAPTURE_BYTES),
            "a value exactly at the cap (quotes included) must resolve"
        );
    }

    #[test]
    fn a_value_one_byte_over_the_capture_cap_is_dropped() {
        let padding = "a".repeat(MAX_CAPTURE_BYTES - 1);
        let body = format!(r#"{{"usage":"{padding}"}}"#);
        let resolved = scan_whole(USAGE, body.as_bytes());
        assert!(
            !resolved.contains_key("usage"),
            "a value one byte over the cap (quotes included) must not resolve"
        );
    }

    #[test]
    fn depth_overflow_in_a_later_value_does_not_disturb_an_earlier_resolved_field() {
        let mut junk = String::from(r#"{"usage":{"total_tokens":1},"junk":"#);
        for _ in 0..(MAX_DEPTH + 8) {
            junk.push('[');
        }
        let resolved = scan_whole(USAGE, junk.as_bytes());
        assert_eq!(
            resolved.get("usage").map(AsRef::as_ref),
            Some(br#"{"total_tokens":1}"#.as_slice()),
            "a field resolved before the depth overflow must survive it"
        );
    }

    #[test]
    fn a_candidate_value_exceeding_the_depth_cap_is_dropped_but_scanning_continues() {
        let mut body = String::from(r#"{"usage":"#);
        for _ in 0..(MAX_DEPTH + 8) {
            body.push('[');
        }
        for _ in 0..(MAX_DEPTH + 8) {
            body.push(']');
        }
        body.push_str(r#","marker":"ok"}"#);
        let resolved = scan_whole(USAGE_AND_MARKER, body.as_bytes());
        assert!(
            !resolved.contains_key("usage"),
            "a candidate's own value nested past the depth cap must not resolve"
        );
        assert_eq!(
            resolved.get("marker").map(AsRef::as_ref),
            Some(br#""ok""#.as_slice()),
            "a field after the over-deep one must still resolve"
        );
    }

    #[test]
    fn a_deeply_nested_unwatched_field_does_not_block_a_later_field() {
        let mut body = String::from(r#"{"junk":"#);
        for _ in 0..(MAX_DEPTH + 8) {
            body.push('[');
        }
        for _ in 0..(MAX_DEPTH + 8) {
            body.push(']');
        }
        body.push_str(r#","usage":{"total_tokens":42}}"#);
        let resolved = scan_whole(USAGE, body.as_bytes());
        assert_eq!(
            resolved.get("usage").map(AsRef::as_ref),
            Some(br#"{"total_tokens":42}"#.as_slice()),
            "an unwatched field nested past the depth cap must not stop a later field from resolving"
        );
    }

    #[test]
    fn an_invalid_value_start_byte_fails_open() {
        let resolved = scan_whole(USAGE, br#"{"usage":,"x":1}"#);
        assert!(
            resolved.is_empty(),
            "a value that cannot start validly must fail the scan, not capture garbage"
        );
    }

    #[test]
    fn bare_scalar_value_is_captured() {
        let resolved = scan_whole(USAGE, br#"{"usage":42}"#);
        assert_eq!(resolved.get("usage").map(AsRef::as_ref), Some(b"42".as_slice()));
    }

    #[test]
    fn empty_object_resolves_nothing() {
        assert!(scan_whole(USAGE, b"{}").is_empty());
    }

    #[test]
    fn non_object_root_fails_open() {
        assert!(scan_whole(USAGE, br#"["usage"]"#).is_empty());
        assert!(scan_whole(USAGE, br#""usage""#).is_empty());
    }

    #[test]
    fn insignificant_whitespace_between_every_token_is_skipped() {
        let body = b" \r\n\t{ \"usage\" :\n { \"a\" : 1 } ,\n \"marker\" : 7 \n} ";
        let resolved = scan_whole(USAGE_AND_MARKER, body);
        assert_eq!(
            resolved.get("usage").map(AsRef::as_ref),
            Some(br#"{ "a" : 1 }"#.as_slice()),
            "whitespace around keys, colons and commas must be skipped; inside a value it is captured"
        );
        assert_eq!(
            resolved.get("marker").map(AsRef::as_ref),
            Some(b"7".as_slice()),
            "a bare scalar followed by whitespace must resolve without the whitespace"
        );
        assert_eq!(
            scan_chunked(USAGE_AND_MARKER, body, 1),
            resolved,
            "one-byte chunks must resolve identically when whitespace separates tokens"
        );
    }

    #[test]
    fn form_feed_is_not_json_whitespace() {
        assert!(
            scan_whole(USAGE, b"\x0c{\"usage\":1}").is_empty(),
            "form feed is not JSON whitespace, so a leading one must fail the scan"
        );
    }

    #[test]
    fn a_nested_key_named_like_a_candidate_never_matches() {
        let resolved = scan_whole(USAGE, br#"{"choices":[{"usage":5}],"x":{"usage":6}}"#);
        assert!(
            resolved.is_empty(),
            "only root-level keys are candidates; a nested `usage` must not resolve"
        );
    }

    #[test]
    fn a_key_that_is_a_prefix_or_extension_of_a_candidate_never_matches() {
        assert!(
            scan_whole(USAGE, br#"{"us":1,"usages":2,"":3}"#).is_empty(),
            "keys must match a candidate exactly, byte for byte"
        );
    }

    #[test]
    fn structural_bytes_inside_strings_do_not_end_a_value() {
        let body = br#"{"junk":"}],{[","usage":{"k":"}]"},"marker":1}"#;
        let resolved = scan_whole(USAGE_AND_MARKER, body);
        assert_eq!(
            resolved.get("usage").map(AsRef::as_ref),
            Some(br#"{"k":"}]"}"#.as_slice()),
            "a closing brace or bracket inside a nested string must not close the container"
        );
        assert_eq!(
            resolved.get("marker").map(AsRef::as_ref),
            Some(b"1".as_slice()),
            "structural bytes inside an unwatched string must not desynchronize the root scan"
        );
    }

    #[test]
    fn an_escaped_backslash_does_not_escape_the_closing_quote() {
        let body = br#"{"k\\":1,"usage":"a\\","marker":{"x":"b\\"}}"#;
        let resolved = scan_whole(USAGE_AND_MARKER, body);
        assert_eq!(
            resolved.get("usage").map(AsRef::as_ref),
            Some(br#""a\\""#.as_slice()),
            "`\\\\` is a complete escape, so the following quote must close the string"
        );
        assert_eq!(
            resolved.get("marker").map(AsRef::as_ref),
            Some(br#"{"x":"b\\"}"#.as_slice()),
            "the same must hold for a string nested inside a captured container"
        );
    }

    #[test]
    fn an_escaped_quote_inside_a_key_does_not_end_the_key() {
        let resolved = scan_whole(USAGE, br#"{"us\"age":1,"usage":2}"#);
        assert_eq!(
            resolved.get("usage").map(AsRef::as_ref),
            Some(b"2".as_slice()),
            "an escaped quote must stay inside the key so the scan reaches the real `usage`"
        );
    }

    #[test]
    fn bare_scalars_end_at_a_comma_or_whitespace() {
        let resolved = scan_whole(USAGE_AND_MARKER, b"{\"usage\":true,\"marker\":-1.5e3 }");
        assert_eq!(
            resolved.get("usage").map(AsRef::as_ref),
            Some(b"true".as_slice()),
            "a literal must end at the comma that follows it"
        );
        assert_eq!(
            resolved.get("marker").map(AsRef::as_ref),
            Some(b"-1.5e3".as_slice()),
            "a number must end at the whitespace that follows it"
        );
    }

    #[test]
    fn an_oversized_bare_scalar_is_dropped_but_scanning_continues() {
        let digits = "1".repeat(MAX_CAPTURE_BYTES + 1);
        let body = format!(r#"{{"usage":{digits},"marker":1}}"#);
        let resolved = scan_whole(USAGE_AND_MARKER, body.as_bytes());
        assert!(
            !resolved.contains_key("usage"),
            "a bare scalar past the capture cap must not resolve"
        );
        assert_eq!(
            resolved.get("marker").map(AsRef::as_ref),
            Some(b"1".as_slice()),
            "a field after the oversized scalar must still resolve"
        );
    }

    #[test]
    fn a_value_of_exactly_the_depth_cap_resolves() {
        let arrays = nested_arrays(MAX_DEPTH);
        let body = format!(r#"{{"usage":{arrays}}}"#);
        let resolved = scan_whole(USAGE, body.as_bytes());
        assert_eq!(
            resolved.get("usage").map(AsRef::as_ref),
            Some(arrays.as_bytes()),
            "a value nested exactly to the depth cap must resolve"
        );
    }

    #[test]
    fn a_value_one_level_over_the_depth_cap_is_dropped() {
        let body = format!(r#"{{"usage":{}}}"#, nested_arrays(MAX_DEPTH + 1));
        assert!(
            scan_whole(USAGE, body.as_bytes()).is_empty(),
            "a value nested one level past the depth cap must not resolve"
        );
    }

    #[test]
    fn input_after_the_root_object_closes_is_ignored() {
        let mut scan = JsonFieldScan::new(USAGE);
        scan.feed(br#"{"usage":1}"#);
        scan.feed(br#"{"usage":2}"#);
        assert_eq!(
            scan.finish().get("usage").map(AsRef::as_ref),
            Some(b"1".as_slice()),
            "once the root closes, later chunks must not change the result"
        );
    }

    #[test]
    fn a_grammar_failure_keeps_earlier_fields_and_ignores_later_chunks() {
        let mut scan = JsonFieldScan::new(USAGE_AND_MARKER);
        scan.feed(br#"{"usage":1,"x" 2"#);
        scan.feed(br#","marker":3}"#);
        let resolved = scan.finish();
        assert_eq!(
            resolved.get("usage").map(AsRef::as_ref),
            Some(b"1".as_slice()),
            "a field resolved before the grammar broke must be kept"
        );
        assert!(
            !resolved.contains_key("marker"),
            "a failed scan must ignore every later chunk"
        );
    }

    #[test]
    fn an_overlong_key_does_not_clobber_an_earlier_match() {
        let (candidate, candidates) = key_cap_candidate();
        let overlong = "a".repeat(MAX_KEY_BYTES + 1);
        let body = format!(r#"{{"{candidate}":1,"{overlong}" : 2}}"#);
        assert_eq!(
            scan_whole(candidates, body.as_bytes())
                .get(candidate)
                .map(AsRef::as_ref),
            Some(b"1".as_slice()),
            "an overlong key is not a duplicate of the candidate, so it must not drop the earlier value"
        );
    }

    proptest! {
        #[test]
        fn chunk_split_never_changes_the_result(
            total_tokens in any::<u32>(),
            prefix_len in 0_usize..64,
            suffix_len in 0_usize..64,
            chunk_len in 1_usize..17,
        ) {
            let prefix = "x".repeat(prefix_len);
            let suffix = "y".repeat(suffix_len);
            let body = format!(
                r#"{{"prefix":"{prefix}","usage":{{"total_tokens":{total_tokens}}},"suffix":"{suffix}"}}"#
            );
            let expected = format!(r#"{{"total_tokens":{total_tokens}}}"#);
            let whole = scan_whole(USAGE, body.as_bytes());
            let chunked = scan_chunked(USAGE, body.as_bytes(), chunk_len);
            prop_assert_eq!(
                whole.get("usage").map(AsRef::as_ref),
                Some(expected.as_bytes()),
                "a single-shot scan must resolve the expected usage value"
            );
            prop_assert_eq!(whole, chunked, "a chunked feed must resolve identically to a single-shot feed");
        }

        #[test]
        fn chunk_split_and_whitespace_never_change_the_result(
            ws in prop::array::uniform14(prop::sample::select(vec!["", " ", "\n", "\t", "\r\n  "])),
            value in prop_oneof![
                any::<i64>().prop_map(|n| n.to_string()),
                Just("true".to_owned()),
                Just("null".to_owned()),
                "[a-z{}\\[\\],: ]{0,12}".prop_map(|s| format!(r#""{s}""#)),
                any::<u32>().prop_map(|n| format!(r#"{{"total_tokens":{n},"note":"}}]\\"}}"#)),
            ],
            chunk_len in 1_usize..17,
        ) {
            let [w0, w1, w2, w3, w4, w5, w6, w7, w8, w9, w10, w11, w12, w13] = ws;
            let body = format!(
                "{w0}{{{w1}\"prefix\"{w2}:{w3}\"x\"{w4},{w5}\"usage\"{w6}:{w7}{value}{w8},\
                 {w9}\"suffix\"{w10}:{w11}[1]{w12}}}{w13}"
            );
            let whole = scan_whole(USAGE, body.as_bytes());
            let chunked = scan_chunked(USAGE, body.as_bytes(), chunk_len);
            prop_assert_eq!(
                whole.get("usage").map(AsRef::as_ref),
                Some(value.as_bytes()),
                "the usage value must resolve verbatim whatever its type and surrounding whitespace"
            );
            prop_assert_eq!(whole, chunked, "a chunked feed must resolve identically to a single-shot feed");
        }

        #[test]
        fn skipping_unwatched_values_matches_the_bytewise_scan_on_valid_documents(
            pairs in prop::collection::vec((generated_key(), generated_value()), 0..6),
            chunk_len in 1_usize..33,
        ) {
            let body = generated_object(&pairs);
            let reference = scan_bytewise(USAGE_AND_MARKER, body.as_bytes());
            prop_assert_eq!(
                scan_chunked(USAGE_AND_MARKER, body.as_bytes(), chunk_len),
                reference,
                "skipping unwatched values must resolve exactly what stepping every byte resolves: {}",
                body
            );
        }

        #[test]
        fn skipping_unwatched_values_matches_the_bytewise_scan_on_malformed_documents(
            body in "\\{[a-z0-9{}\\[\\],:\" \\\\]{0,48}",
            chunk_len in 1_usize..17,
        ) {
            let reference = scan_bytewise(USAGE_AND_MARKER, body.as_bytes());
            prop_assert_eq!(
                scan_chunked(USAGE_AND_MARKER, body.as_bytes(), chunk_len),
                reference,
                "skipping must fail open exactly where stepping every byte does: {}",
                body
            );
        }
    }
}
