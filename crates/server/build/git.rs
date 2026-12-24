// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Git inputs for the server's build-time version.

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

/// Return the short commit ID and the files Cargo should watch.
///
/// A linked worktree has a private HEAD and index, but shares branch
/// references with the main checkout. Git resolves both kinds of paths.
pub(super) fn revision(root: &Path, command: impl Fn() -> Command) -> Option<(Option<String>, Vec<PathBuf>)> {
    let sha = short_sha(command(), root);
    let paths = watch_paths(root, command()).map(|mut inputs| {
        watch_tracked(&mut inputs, root, command());
        inputs
    });
    match (sha, paths) {
        (None, None) => None,
        (sha, paths) => Some((sha, paths.unwrap_or_default())),
    }
}

/// Cargo directives require text paths. A non-UTF-8 Git directory can
/// prevent emitting them even when Git knows the current revision.
fn watch_paths(root: &Path, mut git: Command) -> Option<Vec<PathBuf>> {
    let output = git
        .current_dir(root)
        .args(["rev-parse", "--git-path", "HEAD", "--git-path", "index"])
        .arg("--git-common-dir")
        .output()
        .ok()
        .filter(|output| output.status.success())?;
    let stdout = std::str::from_utf8(&output.stdout).ok()?;
    let mut lines = stdout.lines();
    let head = root.join(lines.next()?);
    let index = root.join(lines.next()?);
    let common = root.join(lines.next()?);
    if lines.next().is_some() {
        return None;
    }

    let mut inputs = vec![head.clone()];
    watch_existing(&mut inputs, &index);
    watch_reftable(&mut inputs, &common, &head);
    // Unstaged source edits change the dirty suffix without touching the index.
    for name in ["server", "core", "filter", "protocol", "tls"] {
        inputs.push(root.join("..").join(name).join("src"));
    }
    if let Ok(content) = fs::read_to_string(&head)
        && let Some(reference) = content.trim_end().strip_prefix("ref: refs/")
    {
        watch_branch(&mut inputs, &common, reference);
    }

    // Cargo treats a missing input as dirty on every invocation.
    inputs.retain(|path| path.exists());
    Some(inputs)
}

/// Include tracked edits outside the source trees, without watching
/// untracked build outputs or recursively watching the checkout.
fn watch_tracked(inputs: &mut Vec<PathBuf>, root: &Path, mut git: Command) {
    let Ok(output) = git.current_dir(root).args(["ls-files", "-z", "--", ":/"]).output() else {
        return;
    };
    if !output.status.success() {
        return;
    }
    // Each Cargo directive occupies a single UTF-8 line.
    inputs.extend(
        output
            .stdout
            .split(|byte| *byte == 0)
            .filter_map(|name| std::str::from_utf8(name).ok())
            .filter(|name| !name.is_empty() && !name.contains(['\n', '\r']))
            .map(|name| root.join(name))
            .filter(|path| path.is_file()),
    );
}

/// Resolve the commit independently of the watch paths.
fn short_sha(mut git: Command, root: &Path) -> Option<String> {
    git.current_dir(root)
        .args(["rev-parse", "--short", "HEAD"])
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|sha| sha.trim_end().to_owned())
}

/// Follow symbolic refs to the final branch, including a packed target
/// and its transition back to a loose one.
fn watch_branch(inputs: &mut Vec<PathBuf>, common: &Path, reference: &str) {
    let refs = common.join("refs");
    let mut branch = refs.join(reference);
    while !inputs.contains(&branch) {
        if !branch.is_file() {
            inputs.push(common.join("packed-refs"));
            watch_existing(inputs, &branch);
            break;
        }
        inputs.push(branch.clone());
        let Ok(content) = fs::read_to_string(&branch) else {
            break;
        };
        let Some(target) = content.trim_end().strip_prefix("ref: refs/") else {
            break;
        };
        branch = refs.join(target);
    }
}

/// Watch an existing directory when a file may be created later.
fn watch_existing(inputs: &mut Vec<PathBuf>, path: &Path) {
    if let Some(existing) = path.ancestors().find(|candidate| candidate.exists()) {
        inputs.push(existing.to_path_buf());
    }
}

/// Watch shared and worktree-specific reference stores.
fn watch_reftable(inputs: &mut Vec<PathBuf>, common: &Path, head: &Path) {
    // Reftable updates can leave HEAD and the index untouched.
    inputs.push(common.join("reftable/tables.list"));
    if let Some(private) = head.parent().filter(|path| *path != common) {
        inputs.push(private.join("reftable/tables.list"));
    }
}
