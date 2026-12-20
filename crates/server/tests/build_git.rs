// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

#![forbid(unsafe_code)]

//! Git inputs that invalidate the server build script.

#[path = "../build/git.rs"]
mod git;

#[cfg(test)]
mod tests {
    use std::{fs, io, path::Path, process::Command};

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

        let tables = private.join("reftable/tables.list");
        fs::create_dir_all(private.join("reftable"))?;
        fs::write(&tables, "")?;
        let source = linked.join("../server/src");
        fs::create_dir_all(&source)?;
        assert_inputs(
            &linked,
            &[private.join("HEAD"), private.join("index"), tables, source, branch],
        )
    }

    #[test]
    fn unstaged_tracked_files_outside_src_are_inputs_but_build_outputs_are_not() -> io::Result<()> {
        let checkout = tempfile::tempdir()?;
        let root = checkout.path();
        let server = root.join("crates/server");
        fs::create_dir_all(&server)?;
        fs::create_dir(root.join("target"))?;
        fs::write(root.join("target/binary"), "")?;
        fs::write(root.join("README.md"), "initial")?;
        assert!(
            fixture_git()
                .current_dir(root)
                .args(["init", "--quiet"])
                .status()?
                .success()
        );
        assert!(
            fixture_git()
                .current_dir(root)
                .args(["add", "--", "README.md"])
                .status()?
                .success()
        );

        fs::write(root.join("README.md"), "edited")?;
        let (_, inputs) =
            git::revision(&server, fixture_git).ok_or_else(|| io::Error::other("Git metadata missing"))?;
        assert!(inputs.contains(&server.join("../../README.md")));
        assert!(!inputs.iter().any(|path| path.starts_with(server.join("../../target"))));
        assert!(!inputs.contains(&server.join("../..")));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn revision_survives_a_non_utf8_git_directory() -> io::Result<()> {
        use std::{ffi::OsStr, os::unix::ffi::OsStrExt as _};

        let checkout = checkout()?;
        let root = checkout.path();
        let metadata = root.join(OsStr::from_bytes(b"git-\xff"));
        fs::rename(root.join(".git"), &metadata)?;
        fs::write(root.join(".git"), b"gitdir: git-\xff\n")?;

        let (sha, _) = git::revision(root, fixture_git).ok_or_else(|| io::Error::other("Git metadata missing"))?;
        assert!(
            sha.is_some_and(|id| !id.is_empty() && COMMIT.starts_with(&id)),
            "the SHA is still available"
        );
        Ok(())
    }

    #[test]
    fn detached_checkout_watches_for_missing_index_recreation() -> io::Result<()> {
        let checkout = checkout()?;
        let root = checkout.path();
        let head = root.join(".git/HEAD");
        fs::write(&head, COMMIT)?;
        fs::remove_file(root.join(".git/index"))?;

        assert_inputs(root, &[head, root.join(".git")])
    }

    #[test]
    fn symbolic_branch_tracks_its_loose_or_packed_target() -> io::Result<()> {
        let checkout = checkout()?;
        let root = checkout.path();
        let metadata = root.join(".git");
        let head = metadata.join("HEAD");
        let index = metadata.join("index");
        let alias = metadata.join("refs/heads/main");
        let target = metadata.join("refs/heads/topic");
        fs::write(&alias, "ref: refs/heads/topic\n")?;
        fs::write(&target, COMMIT)?;
        assert_inputs(root, &[head.clone(), index.clone(), alias.clone(), target.clone()])?;

        fs::remove_file(target)?;
        let packed = metadata.join("packed-refs");
        fs::write(&packed, format!("{COMMIT} refs/heads/topic\n"))?;
        assert_inputs(root, &[head, index, alias, packed, metadata.join("refs/heads")])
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
        assert_inputs(
            root,
            &[head.clone(), index.clone(), packed, metadata.join("refs/heads")],
        )?;

        fs::write(&branch, COMMIT)?;
        assert_inputs(root, &[head, index, branch])
    }

    #[test]
    fn unborn_branch_watches_for_first_commit() -> io::Result<()> {
        let checkout = checkout()?;
        fs::remove_file(checkout.path().join(".git/refs/heads/main"))?;
        let root = checkout.path();
        let (sha, inputs) = git::revision(root, fixture_git).ok_or_else(|| io::Error::other("Git metadata missing"))?;
        assert_eq!(sha, None);
        assert_eq!(
            inputs,
            [
                root.join(".git/HEAD"),
                root.join(".git/index"),
                root.join(".git/refs/heads")
            ]
        );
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

    /// Keep fixture commands pointed at the temporary checkout.
    fn fixture_git() -> Command {
        let mut command = Command::new("git");
        for variable in ["GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE"] {
            command.env_remove(variable);
        }
        command
    }

    /// Require the complete set of version inputs so a missing path cannot keep Cargo dirty.
    fn assert_inputs(root: &Path, expected: &[std::path::PathBuf]) -> io::Result<()> {
        let (sha, inputs) =
            git::revision(root, fixture_git).ok_or_else(|| io::Error::other("Git failed to resolve HEAD"))?;
        let sha = sha.ok_or_else(|| io::Error::other("HEAD has no commit"))?;
        assert!(!sha.is_empty() && COMMIT.starts_with(&sha), "unexpected short ID {sha}");
        assert_eq!(inputs, expected, "unexpected build script inputs");
        Ok(())
    }
}
