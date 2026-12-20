// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Tests for source discovery, scoring and SVG navigation.

use std::{fs, io, process::Command};

use super::{Area, insert, scan, svg, write_map};

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn nested_modules_count_methods_decisions_and_test_groups_once() -> io::Result<()> {
    let map = nested_modules()?;
    let group = map
        .children
        .get("crates/demo")
        .ok_or_else(|| io::Error::other("missing crate"))?;
    assert_eq!(
        group.description, "Custom gateway with streaming endpoints.",
        "wrapped first paragraph"
    );
    assert_eq!(map.stats.files, 2, "the declaration does not duplicate its file");
    assert_eq!(map.stats.tests, 3, "include async, ignored and property tests");
    assert_eq!(map.stats.covered, 1, "only the first file has local tests");
    assert_eq!(
        map.stats.functions, 4,
        "include methods and functions outside macro bodies"
    );
    assert_eq!(map.stats.branches, 5, "one if, two loops, two match arms");

    let output = render(&map)?;
    for expected in [
        "mod checks  Exercises the gateway.  (3 local tests)",
        "mod nested",
        "collects()",
        "routes.rs",
    ] {
        assert!(output.contains(expected), "missing detail {expected}");
    }
    Ok(())
}

#[test]
fn profile_separates_domain_size_documentation_and_test_evidence() -> io::Result<()> {
    let mut map = Area::default();
    insert(
        &mut map,
        "crates/tls/src/cache.rs",
        "//! Session cache.\n#[test] fn hit() {}",
    )?;
    insert(&mut map, "crates/demo/src/mountain.rs", "fn authenticate() {}")?;
    insert(
        &mut map,
        "tests/utils/src/lib.rs",
        "//! Fixtures.\n#[expect(clippy::too_many_lines)] fn long() {}",
    )?;
    map.summarize();

    let stats = &map.stats;
    assert_eq!(stats.files, 3, "one entry per source file");
    assert_eq!(stats.security, 1, "TLS is a trust boundary");
    assert_eq!(stats.performance, 1, "cache is a hot path");
    assert_eq!(stats.specialist, 1, "count specialist files once");
    assert_eq!(stats.quality, 1, "require docs and no size exception");
    assert_eq!(stats.covered, 1, "test directories alone are insufficient");
    Ok(())
}

#[test]
fn scripts_and_test_suites_remain_separate() -> io::Result<()> {
    let mut map = Area::default();
    insert(
        &mut map,
        "tests/test_driver.py",
        "# SPDX-License-Identifier: Apache-2.0\n\"\"\"Driver tests.\"\"\"\ndef test_run():\n    if ok: pass",
    )?;
    insert(
        &mut map,
        "tests/integration/check/main.go",
        "// Go comparison\nfunc main() {}",
    )?;
    insert(&mut map, "xtask/assets/script.sh", "#!/bin/sh\n# Verify image\n")?;
    map.summarize();

    assert_eq!(map.children.len(), 3, "scripts, suite and tooling");
    assert_eq!(map.stats.tests, 1, "Python test declaration");
    assert_eq!(map.stats.functions, 2, "Python and Go functions");
    assert_eq!(map.stats.branches, 1, "Python conditional");
    let output = render(&map)?;
    for text in ["tests/scripts", "Driver tests.", "Go comparison", "Verify image"] {
        assert!(output.contains(text), "missing script detail {text}");
    }
    Ok(())
}

#[test]
fn discovery_includes_new_files_omits_ignored_files_and_reports_bad_syntax() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    assert!(
        scan(root).is_err_and(|error| !error.to_string().is_empty()),
        "requires a checkout"
    );
    let status = Command::new("git")
        .args(["init", "--quiet"])
        .current_dir(root)
        .status()?;
    assert!(status.success(), "could not initialize fixture repository");
    assert!(
        scan(root).is_err_and(|error| error.to_string().contains("no source")),
        "empty checkouts must fail"
    );

    fs::write(root.join(".gitignore"), "generated.rs\n")?;
    fs::write(root.join("generated.rs"), "invalid")?;
    fs::write(root.join("local.rs"), "mod {")?;
    assert!(
        scan(root).is_err_and(|error| error.to_string().contains("local.rs")),
        "report the bad file"
    );

    fs::write(root.join("local.rs"), "//! Active.\nconst DOC: &str = \"#[test]\";")?;
    #[cfg(unix)]
    std::os::unix::fs::symlink("local.rs", root.join("link.rs"))?;
    let map = scan(root)?;
    assert_eq!(map.stats.files, 1, "include only the live source file");
    assert_eq!(map.stats.tests, 0, "strings never declare tests");
    Ok(())
}

#[test]
fn failed_scan_preserves_last_complete_map() -> io::Result<()> {
    let directory = tempfile::tempdir()?;
    let root = directory.path();
    let status = Command::new("git")
        .args(["init", "--quiet"])
        .current_dir(root)
        .status()?;
    assert!(status.success(), "could not initialize fixture repository");

    let source = root.join("source.rs");
    let output = root.join("map.svg");
    fs::write(&source, "//! First version.")?;
    write_map(root, &output)?;
    fs::write(&source, "//! Second version.")?;
    write_map(root, &output)?;
    let previous = fs::read_to_string(&output)?;
    assert!(previous.contains("Second version."), "replace stale output");

    fs::write(&source, "fn unfinished(")?;
    assert!(
        write_map(root, &output).is_err_and(|error| error.to_string().contains("source.rs")),
        "diagnose the parse error"
    );
    assert_eq!(fs::read_to_string(output)?, previous, "preserve last complete map");
    Ok(())
}

#[test]
fn svg_escapes_text_and_paginates_stably() -> io::Result<()> {
    let mut map = Area::default();
    for index in (0..33).rev() {
        insert(
            &mut map,
            &format!("crates/demo/src/mod_{index:02}.rs"),
            "//! αβ <x> & y\n",
        )?;
    }
    insert(
        &mut map,
        "crates/demo/src/z&.rs",
        &format!("//! {}\u{1}", "水".repeat(100)),
    )?;
    map.summarize();

    let output = render(&map)?;
    assert_eq!(render(&map)?, output, "identical input must produce identical bytes");
    assert!(output.contains("αβ &lt;x&gt; &amp; y"), "escape docs");
    assert!(output.contains("z&amp;.rs"), "escape file names");
    assert!(!output.contains('\u{1}'), "omit disallowed XML control characters");
    assert!(output.contains("水…"), "truncate on character boundaries");
    assert!(output.contains("3 / 3"), "include final partial page");
    let first = output
        .find("mod_00.rs")
        .ok_or_else(|| io::Error::other("first module missing"))?;
    let last = output
        .find("mod_32.rs")
        .ok_or_else(|| io::Error::other("last module missing"))?;
    assert!(first < last, "stable file order");
    check_links(&output)
}

#[test]
fn oversized_areas_keep_file_markers_within_the_grid() -> io::Result<()> {
    let mut map = Area::default();
    let area = map.children.entry("large".to_owned()).or_default();
    area.stats.files = 601;
    map.summarize();

    let output = render(&map)?;
    assert_eq!(output.matches("width=\"3\" height=\"3\"").count(), 300, "bounded grid");
    assert!(output.contains(">601</text>"), "print the exact total");
    Ok(())
}

#[test]
fn svg_propagates_write_failure() {
    let mut buffer = [0; 5];
    let result = svg::render(&mut buffer.as_mut_slice(), &Area::default());
    assert!(
        result.is_err_and(|error| error.kind() == io::ErrorKind::WriteZero),
        "propagate failure"
    );
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// Render a map into UTF-8 for structural checks.
fn render(map: &Area) -> io::Result<String> {
    let mut bytes = Vec::new();
    svg::render(&mut bytes, map)?;
    String::from_utf8(bytes).map_err(io::Error::other)
}

/// Crate with nested modules, a child file and several test styles.
fn nested_modules() -> io::Result<Area> {
    let mut map = Area::default();
    insert(
        &mut map,
        "crates/demo/src/lib.rs",
        r#"
//! Custom gateway
//! with streaming endpoints.
//!
//! Full reference.
mod routes;
impl Gateway {
    fn route(&self) { if ready { loop { break; } } }
}
#[cfg(test)]
mod checks {
    //! Exercises the gateway.
    #[test]
    #[ignore]
    fn offline() { match state { Ready => (), Other => () }; }
    mod nested {
        #[tokio::test(flavor = "multi_thread")]
        async fn collects() { for entry in entries {} }
        proptest! { #[test] fn property(key in keys()) {} }
    }
}
"#,
    )?;
    insert(&mut map, "crates/demo/src/routes.rs", "//! Routes.\nfn route() {}")?;
    map.summarize();

    Ok(map)
}

/// Each internal link must identify exactly one SVG page.
fn check_links(output: &str) -> io::Result<()> {
    for part in output.split("href=\"#").skip(1) {
        let (id, _) = part.split_once('"').ok_or_else(|| io::Error::other("invalid link"))?;
        assert_eq!(
            output.matches(&format!("id=\"{id}\"")).count(),
            1,
            "target {id} must exist exactly once"
        );
    }
    Ok(())
}
