// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Linux host checks for the unit and integration suites.
//!
//! Write directly to stderr so libtest's output capture leaves the warning visible
//! even when the suite passes.

#![cfg(target_os = "linux")]

use std::io::{self, Write as _};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Leave room for other processes sharing the test user's inotify budget.
const RECOMMENDED_INSTANCES: u32 = 1024;

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn inotify_instance_limit() {
    if let Ok(value) = std::fs::read_to_string("/proc/sys/fs/inotify/max_user_instances")
        && let Some(warning) = inotify_warning(&value)
    {
        drop(io::stderr().write_all(warning.as_bytes()));
    }
}

#[test]
fn low_limit_warning_shows_the_current_value_and_fix() {
    for value in ["128\n", "1023"] {
        let warning = inotify_warning(value).unwrap_or_default();
        assert!(warning.contains("WARNING"), "missing warning for {value:?}");
        assert!(
            warning.contains(&format!("fs.inotify.max_user_instances={}", value.trim())),
            "missing current limit in {warning:?}"
        );
        assert!(
            warning.contains("sudo sysctl -w fs.inotify.max_user_instances=1024"),
            "missing fix in {warning:?}"
        );
    }
}

#[test]
fn sufficient_or_unknown_limits_are_quiet() {
    for value in ["1024\n", "4096", "", "unknown"] {
        assert_eq!(inotify_warning(value), None, "unexpected warning for {value:?}");
    }
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// Suggest a larger limit only when the host reports a known low value.
fn inotify_warning(value: &str) -> Option<String> {
    let limit = value.trim().parse::<u32>().ok()?;

    (limit < RECOMMENDED_INSTANCES).then(|| {
        format!(
            "\n*** WARNING *** Low inotify limit (fs.inotify.max_user_instances={limit})\n\
             File watcher tests may time out or fail. All processes for this user share the limit.\n\
             Run this on the host to raise the limit until reboot\n  \
             sudo sysctl -w fs.inotify.max_user_instances={RECOMMENDED_INSTANCES}\n\n"
        )
    })
}
