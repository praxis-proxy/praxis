// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Source-aware UDP sockets for datagram forwarding.

#[cfg(all(test, target_os = "linux"))]
mod pktinfo;
#[cfg(test)]
mod socket;
