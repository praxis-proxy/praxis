// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Listener validation rules.

mod address;
mod rules;
mod timeouts;
#[cfg(feature = "udp-proxy")]
mod udp;

pub(in crate::config::validate) use rules::{addresses_overlap, validate_listener_names, validate_listeners};
