// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

#![forbid(unsafe_code)]

//! Server checks that can share one test binary. CLI tests set their
//! environment on child processes. Composition tests stay separate because
//! server startup can change process limits and install a metrics recorder.

mod check_mode_warnings;
mod fips_required;
mod policy_build_contract;
