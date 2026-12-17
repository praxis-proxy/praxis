// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! SSE2-accelerated scanner for JSON string delimiters (`x86_64`).
//!
//! This module is compiled only when `cfg(target_feature = "sse2")` holds for
//! the whole crate (see the gate in `lib.rs`). SSE2 is in the default feature
//! set of every `x86_64` target, so the gate is normally satisfied; a build
//! that disables SSE2 falls back to the scalar scanner instead of relying on
//! an ISA assumption.

use core::arch::x86_64::{
    __m128i, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8, _mm_setzero_si128,
    _mm_subs_epu8,
};

/// Width of one SSE2 register in bytes.
const LANE: usize = 16;

/// Find the first `"`, `\`, or control-char (< 0x20) in `haystack`.
///
/// Inputs shorter than one lane go straight to the scalar scanner; longer
/// inputs are processed 16 bytes per iteration using SSE2 intrinsics, with
/// the scalar scanner handling any remainder.
pub(crate) fn find(haystack: &[u8]) -> Option<usize> {
    if haystack.len() < LANE {
        return super::generic::find(haystack);
    }

    #[expect(unsafe_code, reason = "call into a `#[target_feature(enable = \"sse2\")]` function")]
    // SAFETY:
    // Operation: calling the safe `#[target_feature(enable = "sse2")]` function
    // `find_inner` from a function that does not itself enable `sse2`.
    // Contract (Reference, `attributes.codegen.target_feature.safety-restrictions`
    // and `undefined.target_feature`): a safe `#[target_feature]` function may
    // only be called from an unsafe context unless the caller enables the same
    // features, and executing code compiled with a feature the running
    // platform does not support is UB. The caller must therefore ensure SSE2 is
    // supported by the CPU executing this code.
    // Evidence:
    // - This module exists only under `cfg(target_feature = "sse2")` (gate in `lib.rs`), which the Reference
    //   (`cfg.target_feature.def`) defines as "set for each platform feature available for the current compilation
    //   target". Under that configuration the compiler may already emit SSE2 instructions in every function of this
    //   crate, so a CPU without SSE2 would make the program UB before this call is reached. This call therefore adds no
    //   runtime requirement beyond the one the build configuration already imposes on the whole program.
    // - `find_inner` is a safe function: it has no further preconditions.
    // Postcondition: none. The callee borrows `haystack` immutably and returns
    // a plain `Option<usize>`.
    unsafe {
        find_inner(haystack)
    }
}

/// Inner SIMD loop: 16 bytes per iteration, then the scalar scanner for the
/// remainder.
///
/// Correct for every `haystack` length; when `haystack.len() < LANE` the loop
/// body never runs and the whole slice is handed to the scalar scanner.
#[expect(unsafe_code, reason = "SSE2 load intrinsic reads through a raw pointer")]
#[target_feature(enable = "sse2")]
fn find_inner(haystack: &[u8]) -> Option<usize> {
    // These intrinsics are safe functions carrying
    // `#[target_feature(enable = "sse2")]`; calling them is safe here because
    // this function enables `sse2` (Reference,
    // `attributes.codegen.target_feature.safety-restrictions`).
    let v_quote = _mm_set1_epi8(b'"'.cast_signed());
    let v_backslash = _mm_set1_epi8(b'\\'.cast_signed());
    let v_ctrl_max = _mm_set1_epi8(0x1F);
    let v_zero = _mm_setzero_si128();

    let (lanes, tail) = haystack.as_chunks::<LANE>();
    for (index, bytes) in lanes.iter().enumerate() {
        // SAFETY:
        // Operation: an unaligned 16-byte read through the SSE2 load intrinsic.
        // Contract: the pointer must address 16 initialized, readable bytes.
        // Evidence: as_chunks yields shared references to complete [u8; 16]
        // arrays within the live input slice. The short tail is separate.
        // _mm_loadu_si128 requires no alignment and does not write to the slice.
        // Postcondition: the register contains a copy of this lane's bytes.
        let chunk = unsafe { _mm_loadu_si128(bytes.as_ptr().cast::<__m128i>()) };
        let mask = classify(chunk, v_quote, v_backslash, v_ctrl_max, v_zero);
        if mask != 0 {
            let within = usize::try_from(mask.trailing_zeros()).ok()?;
            return index.checked_mul(LANE)?.checked_add(within);
        }
    }

    let offset = haystack.len().saturating_sub(tail.len());
    super::generic::find(tail).and_then(|pos| offset.checked_add(pos))
}

/// Classify 16 bytes, returning a bitmask where bit *i* is set when lane *i*
/// contains `"`, `\`, or a byte < 0x20.
///
/// Pure register arithmetic: no memory access, no unsafe operation. Safe to
/// call from any function that enables `sse2`.
#[target_feature(enable = "sse2")]
#[inline]
fn classify(chunk: __m128i, v_quote: __m128i, v_backslash: __m128i, v_ctrl_max: __m128i, v_zero: __m128i) -> i32 {
    let m_quote = _mm_cmpeq_epi8(chunk, v_quote);
    let m_backslash = _mm_cmpeq_epi8(chunk, v_backslash);
    // `subs_epu8(byte, 0x1F)` saturates to 0 when byte <= 0x1F.
    // Comparing that result against zero produces 0xFF for control chars.
    let m_control = _mm_cmpeq_epi8(_mm_subs_epu8(chunk, v_ctrl_max), v_zero);
    let combined = _mm_or_si128(_mm_or_si128(m_quote, m_backslash), m_control);
    _mm_movemask_epi8(combined)
}
