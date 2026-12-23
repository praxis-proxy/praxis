// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Canonical request-path form and its refusals.

use std::borrow::Cow;

use serde::{Deserialize, Serialize};

// -----------------------------------------------------------------------------
// Types
// -----------------------------------------------------------------------------

/// What canonicalization does with escaped path separators (`%2F`, `%5C`).
///
/// ```
/// use praxis_core::path::EscapedSlashes;
///
/// let mode: EscapedSlashes = serde_yaml::from_str("keep").unwrap();
/// assert_eq!(mode, EscapedSlashes::Keep);
/// assert_eq!(EscapedSlashes::default(), EscapedSlashes::Reject);
/// ```
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum EscapedSlashes {
    /// Refuse a path containing `%2F` or `%5C`.
    #[default]
    Reject,

    /// Keep `%2F` and `%5C` with uppercase hex, refusing a path in which any
    /// piece between separators is `.` or `..`. An upstream that decodes
    /// `%2F` into `/` sees more segments than a rule on the canonical path
    /// judged, so a rule on `/a/b` does not cover `/a%2Fb`.
    Keep,
}

/// What canonicalization does with a literal `;` in the path.
///
/// ```
/// use praxis_core::path::PathParameters;
///
/// let mode: PathParameters = serde_yaml::from_str("keep").unwrap();
/// assert_eq!(mode, PathParameters::Keep);
/// assert_eq!(PathParameters::default(), PathParameters::Reject);
/// ```
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PathParameters {
    /// Refuse a path containing a literal `;` in any segment. An escaped
    /// `%3B` is ordinary text and passes.
    #[default]
    Reject,

    /// Keep `;` parameters as received. A servlet upstream (Tomcat, Spring)
    /// strips them, so a rule on `/admin` does not cover `/admin;x/users`.
    Keep,
}

/// How a `path_normalization: canonical` listener admits request paths.
///
/// ```
/// use praxis_core::path::{CanonicalPaths, PathParameters};
///
/// let strict = CanonicalPaths::default();
/// assert_eq!(strict.canonicalize("//a/b").unwrap(), "/a/b");
/// assert!(strict.canonicalize("/admin;x/users").is_err());
/// assert!(strict.is_canonical("/admin%3Bx/users"));
///
/// let kept = CanonicalPaths {
///     path_parameters: PathParameters::Keep,
///     ..CanonicalPaths::default()
/// };
/// assert!(kept.is_canonical("/admin;x/users"));
/// assert!(kept.canonicalize("/public/..;/admin").is_err());
/// ```
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CanonicalPaths {
    /// What happens to `%2F` and `%5C`.
    pub escaped_slashes: EscapedSlashes,

    /// What happens to a literal `;`.
    pub path_parameters: PathParameters,
}

/// Why a path has no safe canonical form.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum PathCanonError {
    /// An escaped `/` or `\` (`%2F`, `%5C`) under [`EscapedSlashes::Reject`].
    #[error("path contains an escaped slash (%2F or %5C)")]
    EscapedSeparator,

    /// A literal `\`.
    #[error("path contains a backslash")]
    Backslash,

    /// A `%` not followed by two hex digits.
    #[error("path contains a malformed percent-escape")]
    MalformedEscape,

    /// A `..` segment after decoding, a `.` or `..` piece between escaped
    /// separators under [`EscapedSlashes::Keep`], or a `.` or `..` followed
    /// by `;` parameters (`..;x`), which some upstreams resolve as a dot
    /// segment.
    #[error("path contains a dot-dot segment or a dot segment with parameters")]
    DotDot,

    /// A literal `;` under [`PathParameters::Reject`].
    #[error("path contains a ';' path parameter")]
    PathParameter,
}

impl CanonicalPaths {
    /// Rewrite `path` into its canonical form, as [`canonicalize_path`]
    /// does under `escaped_slashes`, refusing a literal `;` under
    /// [`PathParameters::Reject`].
    ///
    /// `path` is the path alone, so a `;` in the query is never seen. A dot
    /// segment with parameters (`..;`) is refused under either setting.
    ///
    /// # Errors
    ///
    /// Returns the [`PathCanonError`] of [`canonicalize_path`], or
    /// [`PathCanonError::PathParameter`] for a literal `;` under
    /// [`PathParameters::Reject`].
    pub fn canonicalize(self, path: &str) -> Result<Cow<'_, str>, PathCanonError> {
        let canonical = canonicalize_path(path, self.escaped_slashes)?;
        if self.path_parameters == PathParameters::Reject && path.contains(';') {
            return Err(PathCanonError::PathParameter);
        }
        Ok(canonical)
    }

    /// Whether `path` is admitted unchanged: true exactly when
    /// [`Self::canonicalize`] returns the input borrowed.
    pub fn is_canonical(self, path: &str) -> bool {
        matches!(self.canonicalize(path), Ok(Cow::Borrowed(_)))
    }
}

// -----------------------------------------------------------------------------
// Canonicalization
// -----------------------------------------------------------------------------

/// Rewrite a request path into its canonical form.
///
/// `path` is the path alone, with no query string; a `?` or `#` in it is
/// treated as ordinary text. The canonical form merges each run of `/` into
/// one (keeping the leading root), drops `.` segments (a dropped final `.`
/// keeps the trailing `/`), decodes escapes of the unreserved characters
/// `A-Z a-z 0-9 - . _ ~`, uppercases the hex of every other escape, and
/// percent-encodes raw non-ASCII bytes with uppercase hex. Dot segments are
/// judged after decoding, so `%2E` counts as `.`.
///
/// Decoding is a single pass: output is never decoded again, so `%252e`
/// stays `%252e`, and literal text after an escape keeps its case.
///
/// A `..` segment is refused in every spelling the request `..` detectors
/// refuse (`..`, `%2E%2E`, `.%2e`, `%2e.`), so a configured path checked here is
/// held to the same rule as a request. A segment whose part before the first
/// `;` is `.` or `..` (`/public/..;/admin`) is refused too, because servlet
/// containers drop `;` parameters and then resolve the dot segment. Returns
/// [`Cow::Borrowed`] exactly when the path is already canonical; the empty
/// string is returned as is.
/// Only a plain ASCII path with no `%`, `\`, `//` or dot segment skips
/// allocation; any other path is rebuilt before it is compared, even when
/// the result is borrowed.
///
/// ```
/// use praxis_core::path::{EscapedSlashes, canonicalize_path};
///
/// let out = canonicalize_path("//a/./%62/caf%c3%a9", EscapedSlashes::Reject).unwrap();
/// assert_eq!(out, "/a/b/caf%C3%A9");
/// assert!(canonicalize_path("/a%2Fb", EscapedSlashes::Reject).is_err());
/// assert_eq!(
///     canonicalize_path("/a%2fb", EscapedSlashes::Keep).unwrap(),
///     "/a%2Fb"
/// );
/// ```
///
/// # Errors
///
/// Returns a [`PathCanonError`] for a literal `\`, a malformed escape, a
/// `..` segment, an escaped separator under [`EscapedSlashes::Reject`], or
/// a `.` or `..` piece between escaped separators under
/// [`EscapedSlashes::Keep`].
pub fn canonicalize_path(path: &str, slashes: EscapedSlashes) -> Result<Cow<'_, str>, PathCanonError> {
    if needs_no_rewrite(path) {
        return Ok(Cow::Borrowed(path));
    }
    let canonical = rewrite(path, slashes)?;
    Ok(if canonical == path {
        Cow::Borrowed(path)
    } else {
        Cow::Owned(canonical)
    })
}

/// Whether `path` is already canonical and would be admitted unchanged.
///
/// True exactly when [`canonicalize_path`] returns the input borrowed.
///
/// ```
/// use praxis_core::path::{EscapedSlashes, is_canonical_path};
///
/// assert!(is_canonical_path("/a/b", EscapedSlashes::Reject));
/// assert!(!is_canonical_path("/a//b", EscapedSlashes::Reject));
/// ```
pub fn is_canonical_path(path: &str, slashes: EscapedSlashes) -> bool {
    matches!(canonicalize_path(path, slashes), Ok(Cow::Borrowed(_)))
}

// -----------------------------------------------------------------------------
// Utilities
// -----------------------------------------------------------------------------

/// Fast path: plain ASCII with no escape, backslash, `//` or dot segment.
fn needs_no_rewrite(path: &str) -> bool {
    path.bytes()
        .all(|byte| byte.is_ascii() && byte != b'%' && byte != b'\\')
        && !path.contains("//")
        && !path.split('/').any(|segment| segment == "." || is_dot_piece(segment))
}

/// Build the canonical form segment by segment.
fn rewrite(path: &str, slashes: EscapedSlashes) -> Result<String, PathCanonError> {
    let (root, rest) = path.strip_prefix('/').map_or(("", path), |rest| ("/", rest));
    let mut kept = Vec::new();
    let mut trailing_slash = false;
    for raw in rest.split('/') {
        let segment = decode_segment(raw, slashes)?;
        trailing_slash = segment.is_empty() || segment == ".";
        if trailing_slash {
            continue;
        }
        if has_dot_piece(&segment) {
            return Err(PathCanonError::DotDot);
        }
        kept.push(segment);
    }
    let mut out = format!("{root}{}", kept.join("/"));
    if trailing_slash && !kept.is_empty() {
        out.push('/');
    }
    Ok(out)
}

/// Whether a kept segment is `..` or a dot with `;` parameters, or holds
/// such a piece between escaped separators.
///
/// Every `%` in a decoded segment starts a three-byte escape, so splitting
/// on `%2F` and `%5C` finds only real escaped separators.
fn has_dot_piece(segment: &str) -> bool {
    segment
        .replace("%5C", "%2F")
        .split("%2F")
        .any(|piece| piece == "." || is_dot_piece(piece))
}

/// Whether `piece`, up to its first `;`, is `.` or `..`, except a bare `.`.
fn is_dot_piece(piece: &str) -> bool {
    let (name, params) = piece
        .split_once(';')
        .map_or((piece, None), |(name, rest)| (name, Some(rest)));
    name == ".." || (name == "." && params.is_some())
}

/// Decode one segment (the text between two literal `/`) in a single pass.
fn decode_segment(raw: &str, slashes: EscapedSlashes) -> Result<String, PathCanonError> {
    let mut out = String::with_capacity(raw.len());
    let mut bytes = raw.bytes();
    while let Some(byte) = bytes.next() {
        match byte {
            b'\\' => return Err(PathCanonError::Backslash),
            b'%' => push_escape(&mut out, escaped_byte(&mut bytes)?, slashes)?,
            _ if byte.is_ascii() => out.push(char::from(byte)),
            _ => push_encoded(&mut out, byte),
        }
    }
    Ok(out)
}

/// Read the two hex digits after a `%` and return the byte they name.
fn escaped_byte(bytes: &mut impl Iterator<Item = u8>) -> Result<u8, PathCanonError> {
    let mut digit = || {
        bytes
            .next()
            .and_then(|byte| char::from(byte).to_digit(16))
            .and_then(|value| u8::try_from(value).ok())
            .ok_or(PathCanonError::MalformedEscape)
    };
    let high = digit()?;
    let low = digit()?;
    Ok(high.wrapping_mul(16) | low)
}

/// Emit a decoded escape: unreserved bytes as text, the rest re-escaped.
fn push_escape(out: &mut String, byte: u8, slashes: EscapedSlashes) -> Result<(), PathCanonError> {
    match byte {
        b'/' | b'\\' => match slashes {
            EscapedSlashes::Reject => return Err(PathCanonError::EscapedSeparator),
            EscapedSlashes::Keep => push_encoded(out, byte),
        },
        _ if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) => out.push(char::from(byte)),
        _ => push_encoded(out, byte),
    }
    Ok(())
}

/// Append `byte` as `%XX` with uppercase hex.
fn push_encoded(out: &mut String, byte: u8) {
    out.push('%');
    for nibble in [byte / 16, byte % 16] {
        if let Some(digit) = char::from_digit(u32::from(nibble), 16) {
            out.push(digit.to_ascii_uppercase());
        }
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use proptest::prelude::*;

    use super::{
        CanonicalPaths,
        EscapedSlashes::{self, Keep, Reject},
        PathCanonError, PathParameters, canonicalize_path, is_canonical_path,
    };

    #[test]
    fn rewrites_into_canonical_form() -> Result<(), PathCanonError> {
        for &(input, expected) in REWRITES {
            for slashes in [Reject, Keep] {
                let out = canonicalize_path(input, slashes)?;
                assert_eq!(out, expected, "{input:?} under {slashes:?}");
                assert!(matches!(out, Cow::Owned(_)), "{input:?} changed, so it is owned");
            }
        }
        Ok(())
    }

    #[test]
    fn canonical_input_is_borrowed_unchanged() -> Result<(), PathCanonError> {
        for &input in UNCHANGED {
            for slashes in [Reject, Keep] {
                let out = canonicalize_path(input, slashes)?;
                assert!(
                    matches!(out, Cow::Borrowed(borrowed) if std::ptr::eq(borrowed, input)),
                    "{input:?} under {slashes:?} must come back as the input itself, got {out:?}"
                );
                assert!(is_canonical_path(input, slashes), "{input:?} is canonical");
            }
        }
        Ok(())
    }

    #[test]
    fn double_encoded_escape_is_decoded_once() -> Result<(), PathCanonError> {
        assert_eq!(
            canonicalize_path("/a/%252e/b", Reject)?,
            "/a/%252e/b",
            "%25 decodes once only"
        );
        assert_eq!(
            canonicalize_path("/a/%252f/b", Reject)?,
            "/a/%252f/b",
            "literal text after an escape keeps its case"
        );
        Ok(())
    }

    #[test]
    fn escaped_separators_refused_under_reject() {
        for &(input, _) in SEPARATORS {
            assert_eq!(
                canonicalize_path(input, Reject),
                Err(PathCanonError::EscapedSeparator),
                "{input:?} under reject"
            );
            assert!(
                !is_canonical_path(input, Reject),
                "{input:?} is not canonical under reject"
            );
        }
    }

    #[test]
    fn escaped_separators_kept_uppercase_under_keep() -> Result<(), PathCanonError> {
        for &(input, expected) in SEPARATORS {
            assert_eq!(canonicalize_path(input, Keep)?, expected, "{input:?} under keep");
        }
        Ok(())
    }

    #[test]
    fn dot_piece_between_escaped_separators_is_dot_dot_under_keep() {
        for &input in KEEP_DOT_PIECES {
            assert_eq!(
                canonicalize_path(input, Keep),
                Err(PathCanonError::DotDot),
                "{input:?} under keep"
            );
        }
    }

    #[test]
    fn unsafe_spellings_are_refused() {
        for &(input, error) in ERRORS {
            for slashes in [Reject, Keep] {
                assert_eq!(
                    canonicalize_path(input, slashes),
                    Err(error),
                    "{input:?} under {slashes:?}"
                );
                assert!(!is_canonical_path(input, slashes), "{input:?} is not canonical");
            }
        }
    }

    #[test]
    fn raw_and_escaped_utf8_agree() -> Result<(), PathCanonError> {
        assert_eq!(
            canonicalize_path("/café", Reject)?,
            canonicalize_path("/caf%c3%a9", Reject)?,
            "raw and escaped UTF-8 give one spelling"
        );
        assert_eq!(
            canonicalize_path("/é", Reject)?,
            "/%C3%A9",
            "raw non-ASCII is escaped with uppercase hex"
        );
        Ok(())
    }

    #[test]
    fn output_is_idempotent_and_canonical() -> Result<(), PathCanonError> {
        let keep_only = SEPARATORS.iter().map(|&(input, _)| (input, Keep));
        let both = REWRITES
            .iter()
            .map(|&(input, _)| input)
            .chain(UNCHANGED.iter().copied())
            .flat_map(|input| [(input, Reject), (input, Keep)]);
        for (input, slashes) in both.chain(keep_only) {
            let out = canonicalize_path(input, slashes)?;
            assert_canonical_shape(&out, slashes);
        }
        Ok(())
    }

    #[test]
    fn path_parameters_are_refused_under_reject_and_kept_under_keep() -> Result<(), PathCanonError> {
        for &input in PARAMETERS {
            for slashes in [Reject, Keep] {
                assert_eq!(
                    paths(slashes, PathParameters::Reject).canonicalize(input),
                    Err(PathCanonError::PathParameter),
                    "{input:?} under {slashes:?} and reject"
                );
                let kept = paths(slashes, PathParameters::Keep);
                assert!(
                    matches!(kept.canonicalize(input)?, Cow::Borrowed(same) if same == input),
                    "{input:?} under {slashes:?} and keep passes unchanged"
                );
                assert!(kept.is_canonical(input), "{input:?} is canonical under keep");
            }
        }
        Ok(())
    }

    #[test]
    fn escaped_semicolon_is_ordinary_text_under_reject() -> Result<(), PathCanonError> {
        let strict = CanonicalPaths::default();
        assert!(strict.is_canonical("/admin%3Bx/users"), "%3B is not a parameter");
        assert_eq!(strict.canonicalize("/admin%3bx")?, "/admin%3Bx", "hex is uppercased");
        assert_eq!(
            strict.canonicalize("/a/..%3Bx/b")?,
            "/a/..%3Bx/b",
            "an escaped ; does not make a dot segment"
        );
        Ok(())
    }

    #[test]
    fn dot_segment_with_parameters_is_refused_under_either_setting() {
        for input in ["/public/..;/admin", "/a/.;x/b", "/a/%2e%2e;x/b"] {
            for parameters in [PathParameters::Reject, PathParameters::Keep] {
                assert_eq!(
                    paths(Reject, parameters).canonicalize(input),
                    Err(PathCanonError::DotDot),
                    "{input:?} under {parameters:?}"
                );
            }
        }
    }

    #[test]
    fn kept_parameters_are_canonicalized_with_their_segment() -> Result<(), PathCanonError> {
        let kept = paths(Reject, PathParameters::Keep);
        assert_eq!(kept.canonicalize("//%61dmin;x/./users")?, "/admin;x/users");
        assert_eq!(
            paths(Reject, PathParameters::Reject).canonicalize("//%61dmin;x/./users"),
            Err(PathCanonError::PathParameter),
            "a rewritten path is still refused for its ;"
        );
        Ok(())
    }

    proptest! {
        #[test]
        fn parameters_setting_only_adds_the_semicolon_refusal(input in path(), slashes in mode()) {
            let plain = canonicalize_path(&input, slashes);
            prop_assert_eq!(
                &paths(slashes, PathParameters::Keep).canonicalize(&input),
                &plain,
                "keep matches canonicalize_path for {:?}",
                input
            );
            let strict = paths(slashes, PathParameters::Reject).canonicalize(&input);
            if plain.is_ok() && input.contains(';') {
                prop_assert_eq!(strict, Err(PathCanonError::PathParameter), "{:?} holds a ;", input);
            } else {
                prop_assert_eq!(strict, plain, "{:?} holds no ;", input);
            }
        }

        #[test]
        fn canonical_output_is_a_borrowed_fixed_point(input in path(), slashes in mode()) {
            if let Ok(out) = canonicalize_path(&input, slashes) {
                let again = canonicalize_path(&out, slashes);
                prop_assert!(
                    matches!(again, Ok(Cow::Borrowed(same)) if same == &*out),
                    "{out:?} from {input:?} under {slashes:?} must canonicalize to itself, borrowed: {again:?}"
                );
                assert_canonical_shape(&out, slashes);
            }
        }

        #[test]
        fn borrowed_exactly_when_canonical(input in path(), slashes in mode()) {
            let borrowed = matches!(canonicalize_path(&input, slashes), Ok(Cow::Borrowed(_)));
            prop_assert_eq!(
                borrowed,
                is_canonical_path(&input, slashes),
                "is_canonical_path must agree with a borrowed result for {:?} under {:?}",
                input,
                slashes
            );
        }
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    /// Paths that canonicalize to a different spelling, with that spelling.
    const REWRITES: &[(&str, &str)] = &[
        ("/a/%2E/b", "/a/b"),
        ("/a/%2e/b", "/a/b"),
        ("/x/.", "/x/"),
        ("/caf%c3%a9", "/caf%C3%A9"),
        ("/café", "/caf%C3%A9"),
        ("/a%3ab", "/a%3Ab"),
        ("/%7Euser", "/~user"),
        ("/%61dmin", "/admin"),
        ("/%2Eadmin", "/.admin"),
        ("/a%2b", "/a%2B"),
        ("//", "/"),
        ("//admin", "/admin"),
        ("///a", "/a"),
        ("/a//", "/a/"),
        ("/./", "/"),
        ("/.", "/"),
        ("/./admin", "/admin"),
        ("/a/.", "/a/"),
        ("/a/./.", "/a/"),
    ];

    /// Paths that are already canonical under either mode.
    const UNCHANGED: &[&str] = &[
        "",
        "/",
        "/a/",
        "/a/b",
        "/a%20b",
        "/a%3Ab",
        "/caf%C3%A9",
        "/a/%252e/b",
        "/admin;x",
        "/a/...;x/b",
        "/a/..%3Bx/b",
    ];

    /// Paths holding an escaped separator, with their `keep` spelling.
    const SEPARATORS: &[(&str, &str)] = &[
        ("/a%2fb", "/a%2Fb"),
        ("/a%2Fb", "/a%2Fb"),
        ("/a%5cb", "/a%5Cb"),
        ("/a%5Cb", "/a%5Cb"),
        ("/step2/admin%2f", "/step2/admin%2F"),
        ("/group%2fproject", "/group%2Fproject"),
        (
            "/api/v4/projects/group%2fproject//x",
            "/api/v4/projects/group%2Fproject/x",
        ),
    ];

    /// Canonical paths holding a literal `;` that is not on a dot segment.
    const PARAMETERS: &[&str] = &["/admin;x", "/admin;x/users", "/a;b=c/d", "/a/b;", "/;", "/a/...;x/b"];

    /// Paths with a dot piece between escaped separators.
    const KEEP_DOT_PIECES: &[&str] = &["/a/..%2Fb", "/a/.%2Fb", "/a/%2e%2e%5Cb", "/a/b%2F."];

    /// Paths with no canonical form under either mode, with the refusal.
    const ERRORS: &[(&str, PathCanonError)] = &[
        ("/a\\b", PathCanonError::Backslash),
        ("\\", PathCanonError::Backslash),
        ("%", PathCanonError::MalformedEscape),
        ("/a%", PathCanonError::MalformedEscape),
        ("/a%4", PathCanonError::MalformedEscape),
        ("/a%zz", PathCanonError::MalformedEscape),
        ("/a%g0", PathCanonError::MalformedEscape),
        ("/a/../b", PathCanonError::DotDot),
        ("/a/%2e%2e/b", PathCanonError::DotDot),
        ("/a/%2e%2e/b%2f", PathCanonError::DotDot),
        ("/..", PathCanonError::DotDot),
        ("/a/.%2e/b", PathCanonError::DotDot),
        ("/a/%2E./b", PathCanonError::DotDot),
        ("/public/..;/admin", PathCanonError::DotDot),
        ("/..;x/b", PathCanonError::DotDot),
        ("/a/.;x/b", PathCanonError::DotDot),
        ("/a/%2e%2e;x/b", PathCanonError::DotDot),
        ("/a/..;", PathCanonError::DotDot),
    ];

    /// One path segment: ordinary text, a dot segment in any spelling,
    /// a `;` parameter, an empty segment (a repeated `/`), an escape of any byte in
    /// either hex case, an escaped separator, raw or escaped UTF-8, or a
    /// malformed escape.
    fn segment() -> impl Strategy<Value = String> {
        prop_oneof![
            "[a-zA-Z0-9_~-]{1,4}",
            prop::sample::select(vec![".", "..", "%2e", "%2E", ".%2e", "%2e.", ".;p", "..;p", "a;p", ";"])
                .prop_map(str::to_owned),
            Just(String::new()),
            any::<u8>().prop_map(|byte| format!("%{byte:02x}")),
            any::<u8>().prop_map(|byte| format!("%{byte:02X}")),
            prop::sample::select(vec!["%2f", "%2F", "%5c", "%5C"]).prop_map(str::to_owned),
            prop::sample::select(vec!["é", "caf%c3%a9", "日本", "%e2%82%ac"]).prop_map(str::to_owned),
            prop::sample::select(vec!["%", "%g1", "%4"]).prop_map(str::to_owned),
        ]
    }

    /// An absolute path of up to eight generated segments.
    fn path() -> impl Strategy<Value = String> {
        prop::collection::vec(segment(), 0..=8).prop_map(|segments| format!("/{}", segments.join("/")))
    }

    /// Either escaped-slash mode.
    fn mode() -> impl Strategy<Value = EscapedSlashes> {
        prop_oneof![Just(Reject), Just(Keep)]
    }

    /// The listener path handling for `slashes` and `parameters`.
    fn paths(slashes: EscapedSlashes, parameters: PathParameters) -> CanonicalPaths {
        CanonicalPaths {
            escaped_slashes: slashes,
            path_parameters: parameters,
        }
    }

    /// Assert `out` is a fixed point with no merged-away or decodable spelling.
    fn assert_canonical_shape(out: &str, slashes: EscapedSlashes) {
        assert!(is_canonical_path(out, slashes), "{out:?} must be a fixed point");
        assert!(!out.contains("//"), "{out:?} must not contain //");
        assert!(
            !out.split('/').any(|segment| segment == "." || segment == ".."),
            "{out:?} must not contain a dot segment"
        );
        for hex in out.split('%').skip(1).filter_map(|rest| rest.get(..2)) {
            assert!(
                !hex.bytes().any(|byte| byte.is_ascii_lowercase()),
                "{out:?} must use uppercase hex"
            );
            let decoded = u8::from_str_radix(hex, 16).unwrap_or(0);
            assert!(
                !(decoded.is_ascii_alphanumeric() || b"-._~".contains(&decoded)),
                "{out:?} must not escape an unreserved character"
            );
        }
    }
}
