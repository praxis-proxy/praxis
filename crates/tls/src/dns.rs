// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! DNS label validation per [RFC 1035 §2.3.1].
//!
//! Provides shared primitives so that TLS SNI validation, config
//! validation, and filter-level hostname checks all use the same
//! rules rather than reimplementing them independently.
//!
//! [RFC 1035 §2.3.1]: https://datatracker.ietf.org/doc/html/rfc1035#section-2.3.1

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Maximum length of a single DNS label (octets).
const MAX_LABEL_LEN: usize = 63;

/// Maximum total length of a DNS hostname (octets), excluding a
/// trailing dot.
const MAX_HOSTNAME_LEN: usize = 253;

// -----------------------------------------------------------------------------
// DnsLabelError
// -----------------------------------------------------------------------------

/// Why a DNS label failed validation.
///
/// ```
/// use praxis_tls::dns::{DnsLabelError, validate_dns_label};
///
/// assert_eq!(validate_dns_label(""), Err(DnsLabelError::EmptyLabel));
/// assert_eq!(validate_dns_label("ok"), Ok(()));
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum DnsLabelError {
    /// The label is empty (zero bytes).
    #[error("label is empty")]
    EmptyLabel,

    /// The label exceeds 63 bytes.
    #[error("label exceeds 63 characters")]
    LabelTooLong,

    /// The label contains a character other than ASCII alphanumeric
    /// or hyphen (`-`).
    #[error("contains invalid characters")]
    InvalidCharacter,

    /// The label starts or ends with a hyphen.
    #[error("label must not start or end with a hyphen")]
    HyphenBoundary,
}

// -----------------------------------------------------------------------------
// DnsHostnameError
// -----------------------------------------------------------------------------

/// Why a DNS hostname failed validation.
///
/// Wraps [`DnsLabelError`] for per-label failures and adds the
/// hostname-level [`HostnameTooLong`] variant.
///
/// ```
/// use praxis_tls::dns::{DnsHostnameError, DnsLabelError, validate_dns_hostname};
///
/// assert_eq!(validate_dns_hostname("example.com"), Ok(()));
/// assert_eq!(
///     validate_dns_hostname(".."),
///     Err(DnsHostnameError::Label(DnsLabelError::EmptyLabel)),
/// );
/// ```
///
/// [`HostnameTooLong`]: Self::HostnameTooLong
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum DnsHostnameError {
    /// The total hostname exceeds 253 bytes.
    #[error("exceeds 253 characters")]
    HostnameTooLong,

    /// A label within the hostname is invalid.
    #[error(transparent)]
    Label(#[from] DnsLabelError),
}

// -----------------------------------------------------------------------------
// Validation
// -----------------------------------------------------------------------------

/// Validate a single DNS label per [RFC 1035 §2.3.1].
///
/// A valid label is 1–63 bytes long, contains only ASCII
/// alphanumeric characters or hyphens, and does not start or end
/// with a hyphen.
///
/// # Errors
///
/// Returns [`DnsLabelError`] when the label is empty, too long,
/// contains invalid characters, or has boundary hyphens.
///
/// [RFC 1035 §2.3.1]: https://datatracker.ietf.org/doc/html/rfc1035#section-2.3.1
pub fn validate_dns_label(label: &str) -> Result<(), DnsLabelError> {
    validate_label(label, false)
}

/// Validate one label, letting `_` through when `allow_underscore` is set.
fn validate_label(label: &str, allow_underscore: bool) -> Result<(), DnsLabelError> {
    if label.is_empty() {
        return Err(DnsLabelError::EmptyLabel);
    }
    if label.len() > MAX_LABEL_LEN {
        return Err(DnsLabelError::LabelTooLong);
    }
    if !label
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || (allow_underscore && byte == b'_'))
    {
        return Err(DnsLabelError::InvalidCharacter);
    }
    if label.starts_with('-') || label.ends_with('-') {
        return Err(DnsLabelError::HyphenBoundary);
    }
    Ok(())
}

/// Checks total hostname length (≤ 253 bytes) then validates each
/// dot-separated label via [`validate_dns_label`].
///
/// # Errors
///
/// Returns [`DnsHostnameError`] when the hostname exceeds 253 bytes
/// or any individual label fails validation.
pub fn validate_dns_hostname(hostname: &str) -> Result<(), DnsHostnameError> {
    if hostname.len() > MAX_HOSTNAME_LEN {
        return Err(DnsHostnameError::HostnameTooLong);
    }
    for label in hostname.split('.') {
        validate_dns_label(label)?;
    }
    Ok(())
}

/// Validate a hostname the system resolver can look up.
///
/// Like [`validate_dns_hostname`], but also accepts `_` in labels (Docker
/// Compose service names, `/etc/hosts` entries), which RFC 1035 forbids but
/// the resolver accepts, and one trailing dot (`backend.example.com.`), the
/// fully qualified form looked up without search domains.
///
/// ```
/// use praxis_tls::dns::validate_resolvable_hostname;
///
/// assert!(validate_resolvable_hostname("my_backend").is_ok());
/// assert!(validate_resolvable_hostname("backend.example.com.").is_ok());
/// assert!(validate_resolvable_hostname("bad host").is_err());
/// ```
///
/// # Errors
///
/// Returns [`DnsHostnameError`] when the hostname exceeds 253 bytes or any
/// label fails validation.
pub fn validate_resolvable_hostname(hostname: &str) -> Result<(), DnsHostnameError> {
    let name = hostname.strip_suffix('.').unwrap_or(hostname);
    if name.len() > MAX_HOSTNAME_LEN {
        return Err(DnsHostnameError::HostnameTooLong);
    }
    for label in name.split('.') {
        validate_label(label, true)?;
    }
    Ok(())
}

/// Whether a name's last label starts with a digit, as every IPv4 literal's
/// does, including the short and hex forms the system resolver reads as
/// addresses (`10.1`, `0x7f.1`, by `inet_aton`). No top-level domain starts
/// with a digit (RFC 3696 Section 2), so such a name is an address in
/// another spelling. `name` has no trailing dot.
///
/// ```
/// use praxis_tls::dns::ends_in_numeric_label;
///
/// assert!(ends_in_numeric_label("10.1"));
/// assert!(ends_in_numeric_label("0x7f.1"));
/// assert!(!ends_in_numeric_label("api.example.com"));
/// ```
#[must_use]
pub fn ends_in_numeric_label(name: &str) -> bool {
    name.rsplit('.')
        .next()
        .is_some_and(|last| last.starts_with(|first: char| first.is_ascii_digit()))
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::unwrap_used, clippy::expect_used, reason = "tests")]
mod tests {
    use super::*;

    #[test]
    fn accept_simple_label() {
        assert_eq!(validate_dns_label("example"), Ok(()));
    }

    #[test]
    fn accept_alphanumeric_label() {
        assert_eq!(validate_dns_label("abc123"), Ok(()));
    }

    #[test]
    fn accept_label_with_hyphen() {
        assert_eq!(validate_dns_label("my-host"), Ok(()));
    }

    #[test]
    fn accept_single_char_label() {
        assert_eq!(validate_dns_label("a"), Ok(()));
    }

    #[test]
    fn accept_63_char_label() {
        let label = "a".repeat(63);
        assert_eq!(validate_dns_label(&label), Ok(()));
    }

    #[test]
    fn reject_empty_label() {
        assert_eq!(validate_dns_label(""), Err(DnsLabelError::EmptyLabel));
    }

    #[test]
    fn reject_64_char_label() {
        let label = "a".repeat(64);
        assert_eq!(validate_dns_label(&label), Err(DnsLabelError::LabelTooLong));
    }

    #[test]
    fn reject_leading_hyphen() {
        assert_eq!(validate_dns_label("-start"), Err(DnsLabelError::HyphenBoundary));
    }

    #[test]
    fn reject_trailing_hyphen() {
        assert_eq!(validate_dns_label("end-"), Err(DnsLabelError::HyphenBoundary));
    }

    #[test]
    fn reject_underscore() {
        assert_eq!(
            validate_dns_label("has_underscore"),
            Err(DnsLabelError::InvalidCharacter)
        );
    }

    #[test]
    fn reject_space() {
        assert_eq!(validate_dns_label("has space"), Err(DnsLabelError::InvalidCharacter));
    }

    #[test]
    fn reject_asterisk() {
        assert_eq!(validate_dns_label("*"), Err(DnsLabelError::InvalidCharacter));
    }

    #[test]
    fn accept_simple_hostname() {
        assert_eq!(validate_dns_hostname("example.com"), Ok(()));
    }

    #[test]
    fn accept_multi_label_hostname() {
        assert_eq!(validate_dns_hostname("api.us-east.example.com"), Ok(()));
    }

    #[test]
    fn accept_single_label_hostname() {
        assert_eq!(validate_dns_hostname("localhost"), Ok(()));
    }

    #[test]
    fn reject_empty_label_in_hostname() {
        assert_eq!(
            validate_dns_hostname("api..example.com"),
            Err(DnsHostnameError::Label(DnsLabelError::EmptyLabel))
        );
    }

    #[test]
    fn reject_trailing_dot() {
        assert_eq!(
            validate_dns_hostname("example.com."),
            Err(DnsHostnameError::Label(DnsLabelError::EmptyLabel))
        );
    }

    #[test]
    fn reject_leading_dot() {
        assert_eq!(
            validate_dns_hostname(".example.com"),
            Err(DnsHostnameError::Label(DnsLabelError::EmptyLabel))
        );
    }

    #[test]
    fn reject_overlong_hostname() {
        let hostname = format!("{}.example.com", "a".repeat(250));
        assert!(hostname.len() > 253);
        assert_eq!(validate_dns_hostname(&hostname), Err(DnsHostnameError::HostnameTooLong));
    }

    #[test]
    fn accept_hostname_at_253_bytes() {
        let hostname = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61),
        );
        assert_eq!(
            hostname.len(),
            253,
            "three 63-byte labels plus a 61-byte label and 3 dots sum to the 253-byte maximum"
        );
        assert_eq!(validate_dns_hostname(&hostname), Ok(()));
    }

    #[test]
    fn reject_overlong_label_in_hostname() {
        let hostname = format!("{}.example.com", "a".repeat(64));
        assert_eq!(
            validate_dns_hostname(&hostname),
            Err(DnsHostnameError::Label(DnsLabelError::LabelTooLong))
        );
    }

    #[test]
    fn display_label_messages() {
        assert_eq!(DnsLabelError::EmptyLabel.to_string(), "label is empty");
        assert_eq!(DnsLabelError::LabelTooLong.to_string(), "label exceeds 63 characters");
        assert_eq!(
            DnsLabelError::InvalidCharacter.to_string(),
            "contains invalid characters"
        );
        assert_eq!(
            DnsLabelError::HyphenBoundary.to_string(),
            "label must not start or end with a hyphen"
        );
    }

    #[test]
    fn display_hostname_messages() {
        assert_eq!(DnsHostnameError::HostnameTooLong.to_string(), "exceeds 253 characters");
        assert_eq!(
            DnsHostnameError::Label(DnsLabelError::EmptyLabel).to_string(),
            "label is empty"
        );
    }
}
