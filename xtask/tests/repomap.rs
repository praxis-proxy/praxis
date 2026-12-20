// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Exercise the developer command against the actual checkout.

#![forbid(unsafe_code)]
#![cfg(feature = "dev")]

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::{fs, io, process::Command};

    #[test]
    fn repomap_writes_a_navigable_workspace_from_another_directory() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let output = Command::new(env!("CARGO_BIN_EXE_xtask"))
            .current_dir(directory.path())
            .args(["repomap", "--output", "reports/map.svg"])
            .output()?;
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("reports/map.svg"),
            "report the artifact path"
        );

        let svg = fs::read_to_string(directory.path().join("reports/map.svg"))?;
        assert!(svg.starts_with("<svg ") && svg.ends_with("</svg>\n"), "complete SVG");
        for marker in [
            "crates/filter",
            "tests/conformance",
            "/tests/integration/tests/suite/examples",
            "tests/fuzz",
            "xtask",
            "repomap.rs",
            "mod svg",
            "href=\"#homep0\"",
            "Complexity",
            "Local tests",
        ] {
            assert!(svg.contains(marker), "missing {marker}");
        }
        Ok(())
    }

    #[test]
    fn repomap_reports_output_errors_without_overwriting_a_directory() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let output = Command::new(env!("CARGO_BIN_EXE_xtask"))
            .args(["repomap", "-o"])
            .arg(directory.path())
            .output()?;
        assert!(
            !output.status.success(),
            "a directory cannot hold the output file directly"
        );
        assert!(!output.stderr.is_empty(), "include a diagnostic");
        assert_eq!(directory.path().read_dir()?.count(), 0, "no partial map left behind");
        Ok(())
    }
}
