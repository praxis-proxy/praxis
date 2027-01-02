// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Errors from the interception CA, the leaf minter and the leaf cache.

use thiserror::Error;

/// Errors from loading the interception CA and minting leaves.
///
/// A type of its own rather than variants of [`TlsError`](crate::TlsError),
/// so enabling `tunnel-intercept` changes no enum that other crates match.
///
/// ```
/// use praxis_tls::intercept::InterceptError;
///
/// let err = InterceptError::MintFailed {
///     host: "api.example.com".to_owned(),
///     detail: "outside the interception CA's nameConstraints".to_owned(),
/// };
/// assert!(err.to_string().contains("api.example.com"));
/// ```
#[derive(Debug, Clone, Error)]
pub enum InterceptError {
    /// The interception CA failed a check at load, such as not being a CA,
    /// having expired, or having a key that doesn't match.
    #[error("interception CA {path} refused: {reason}")]
    CaRefused {
        /// The file at fault: the CA certificate, or its key for a problem
        /// with the key.
        path: String,

        /// Which check failed.
        reason: String,
    },

    /// A CA certificate or key file can't be read or parsed.
    #[error("failed to load TLS file {path}: {detail}")]
    FileLoad {
        /// The path that failed to load.
        path: String,

        /// Underlying error description.
        detail: String,
    },

    /// Generating the shared leaf key failed.
    #[error("generating the interception leaf key failed: {detail}")]
    LeafKey {
        /// Underlying error description.
        detail: String,
    },

    /// The leaf validity is outside 1 hour to 7 days.
    #[error("leaf validity of {secs}s is outside 1 hour to 7 days")]
    LeafValidity {
        /// The requested validity, in seconds.
        secs: u64,
    },

    /// Minting a leaf for a tunnel host failed, or the host can't have one.
    #[error("minting a certificate for {host} failed: {detail}")]
    MintFailed {
        /// The tunnel host the leaf was for.
        host: String,

        /// Underlying error description.
        detail: String,
    },

    /// A private key file that other users can read.
    #[error(
        "private key {path} is world-readable (mode {mode:o}); remove read access for other users (0600 or 0440), or \
         mount a Kubernetes Secret volume with defaultMode 0400 or 0440"
    )]
    WorldReadableKey {
        /// The key path.
        path: String,

        /// The file's permission bits.
        mode: u32,
    },
}
