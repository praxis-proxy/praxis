// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

#![forbid(unsafe_code)]

//! Git inputs that invalidate the server build script.

#[path = "../build/git.rs"]
mod git;

#[cfg(test)]
mod tests {
    use std::{fs, io, path::Path};

    use tempfile::TempDir;

    use super::git;

    // -----------------------------------------------------------------------------
    // Constants
    // -----------------------------------------------------------------------------

    /// Resolving a ref needs a valid object ID but never reads the commit.
    const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

    // -----------------------------------------------------------------------------
    // Tests
    // -----------------------------------------------------------------------------

    #[test]
    fn linked_checkout_watches_its_own_head_and_index_and_the_shared_branch() -> io::Result<()> {
        let checkout = checkout()?;
        let root = checkout.path().canonicalize()?;
        let branch = root.join(".git/refs/heads/topic");
        let private = root.join(".git/worktrees/topic");
        let linked = root.join("linked checkout");

        fs::create_dir_all(&private)?;
        fs::create_dir(&linked)?;
        fs::write(linked.join(".git"), "gitdir: ../.git/worktrees/topic\n")?;
        fs::write(private.join("commondir"), "../..\n")?;
        fs::write(private.join("HEAD"), "ref: refs/heads/topic\n")?;
        fs::write(private.join("index"), "")?;
        fs::write(&branch, COMMIT)?;

        assert_inputs(&linked, &[private.join("HEAD"), private.join("index"), branch])
    }

    #[test]
    fn detached_checkout_needs_no_branch_or_missing_index() -> io::Result<()> {
        let checkout = checkout()?;
        let root = checkout.path();
        let head = root.join(".git/HEAD");
        fs::write(&head, COMMIT)?;
        fs::remove_file(root.join(".git/index"))?;

        assert_inputs(root, &[head])
    }

    #[test]
    fn packed_branch_tracks_commits_until_a_loose_reference_appears() -> io::Result<()> {
        let checkout = checkout()?;
        let root = checkout.path();
        let metadata = root.join(".git");
        let branch = metadata.join("refs/heads/main");
        let head = metadata.join("HEAD");
        let index = metadata.join("index");
        let packed = metadata.join("packed-refs");
        let log = metadata.join("logs/HEAD");

        fs::write(&packed, format!("{COMMIT} refs/heads/main\n"))?;
        fs::remove_file(&branch)?;
        assert_inputs(
            root,
            &[head.clone(), index.clone(), packed.clone(), metadata.join("refs/heads")],
        )?;

        fs::create_dir(metadata.join("logs"))?;
        fs::write(&log, "")?;
        assert_inputs(root, &[head.clone(), index.clone(), packed, log])?;

        fs::write(&branch, COMMIT)?;
        assert_inputs(root, &[head, index, branch])
    }

    #[test]
    fn missing_revision_has_no_git_inputs() -> io::Result<()> {
        let checkout = checkout()?;
        fs::remove_file(checkout.path().join(".git/refs/heads/main"))?;
        assert_eq!(git::revision(checkout.path()), None, "no commit on an unborn branch");
        Ok(())
    }

    // -----------------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------------

    /// Lay out only the files Git needs to resolve HEAD in a fresh repository.
    fn checkout() -> io::Result<TempDir> {
        let checkout = tempfile::tempdir()?;
        let metadata = checkout.path().join(".git");
        fs::create_dir_all(metadata.join("refs/heads"))?;
        fs::create_dir(metadata.join("objects"))?;
        fs::write(metadata.join("HEAD"), "ref: refs/heads/main\n")?;
        fs::write(metadata.join("index"), "")?;
        fs::write(metadata.join("refs/heads/main"), COMMIT)?;
        Ok(checkout)
    }

    /// Require the complete set of version inputs so a missing path cannot keep Cargo dirty.
    fn assert_inputs(root: &Path, expected: &[std::path::PathBuf]) -> io::Result<()> {
        let (sha, inputs) = git::revision(root).ok_or_else(|| io::Error::other("Git failed to resolve HEAD"))?;
        assert!(!sha.is_empty() && COMMIT.starts_with(&sha), "unexpected short ID {sha}");
        assert_eq!(inputs, expected, "unexpected build script inputs");
        Ok(())
    }
}
