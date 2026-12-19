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
pub(super) fn revision(root: &Path) -> Option<(String, Vec<PathBuf>)> {
    let output = Command::new("git")
        .current_dir(root)
        .args(["rev-parse", "--git-path", "HEAD", "--git-path", "index"])
        .args(["--git-common-dir", "--short", "HEAD"])
        .output()
        .ok()
        .filter(|output| output.status.success())?;
    let stdout = std::str::from_utf8(&output.stdout).ok()?;
    let mut lines = stdout.lines();
    let head = root.join(lines.next()?);
    let index = root.join(lines.next()?);
    let common = root.join(lines.next()?);
    let sha = lines.next()?;
    if lines.next().is_some() {
        return None;
    }

    let mut inputs = vec![head.clone(), index];
    if let Ok(content) = fs::read_to_string(&head)
        && let Some(reference) = content.trim_end().strip_prefix("ref: refs/")
    {
        watch_branch(&mut inputs, &common, reference, &head);
    }

    // Cargo treats a missing input as dirty on every invocation.
    inputs.retain(|path| path.exists());
    Some((sha.to_owned(), inputs))
}

/// Track both a packed reference and its transition back to a loose one.
/// Without a reflog, watch for the new file in its nearest existing directory.
fn watch_branch(inputs: &mut Vec<PathBuf>, common: &Path, reference: &str, head: &Path) {
    let branch = common.join("refs").join(reference);
    if branch.is_file() {
        inputs.push(branch);
        return;
    }

    inputs.push(common.join("packed-refs"));
    let log = head.with_file_name("logs").join("HEAD");
    if log.is_file() {
        inputs.push(log);
    } else if let Some(parent) = branch.ancestors().find(|parent| parent.is_dir()) {
        inputs.push(parent.to_path_buf());
    }
}
