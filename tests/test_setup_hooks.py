# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Praxis Contributors
"""Exercise make setup-hooks in disposable Git worktrees."""

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class SetupHooksTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.env = {"HOME": temp.name, "PATH": os.environ["PATH"], "GIT_CONFIG_NOSYSTEM": "1"}
        self.main = Path(temp.name) / "main checkout"
        self.linked = Path(temp.name) / "linked checkout"
        self.main.mkdir()
        self.command(self.main, "git", "init", "-q")
        self.hook = self.main / ".git/hooks/pre-commit"
        self.hook.parent.mkdir(exist_ok=True)
        self.command(self.main, "git", "worktree", "add", "-q", "--orphan", "-b", "linked", self.linked)
        for checkout in (self.main, self.linked):
            shutil.copy(ROOT / "Makefile", checkout)
            shutil.copy(ROOT / "Cargo.toml", checkout)
            shutil.copytree(ROOT / ".hooks", checkout / ".hooks")
            (checkout / ".hooks/pre-commit").write_text(f"#!/bin/sh\necho '{checkout.name}' > executed\n")

    def command(self, checkout, *args, error=None):
        result = subprocess.run(args, cwd=checkout, env=self.env, capture_output=True, text=True)
        if error:
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertIn(error, result.stderr)
        else:
            self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.strip()

    def test_primary_install_then_linked_reinstall(self):
        self.assert_hook_dispatch(self.main, self.linked)

    def test_linked_install_then_primary_reinstall(self):
        self.assert_hook_dispatch(self.linked, self.main)

    def assert_hook_dispatch(self, first, second):
        self.assertFalse(self.hook.exists())
        for source in (first, second):
            self.command(source, "make", "setup-hooks")
            for checkout in (self.main, self.linked):
                self.command(checkout, "git", "hook", "run", "pre-commit")
                marker = checkout / "executed"
                self.assertEqual(marker.read_text().strip(), checkout.name)
                marker.unlink()

    def test_linked_hook_failure_reaches_git(self):
        with (self.linked / ".hooks/pre-commit").open("a") as hook:
            hook.write("echo 'linked hook failed' >&2\nexit 23\n")
        self.command(self.main, "make", "setup-hooks")
        self.command(self.linked, "git", "hook", "run", "pre-commit", error="linked hook failed")
        self.assertEqual((self.linked / "executed").read_text().strip(), self.linked.name)

    def test_custom_hooks_path_is_preserved(self):
        shared = self.main.parent / "shared hooks"
        self.command(self.main, "git", "config", "--global", "core.hooksPath", shared)
        self.command(self.main, "make", "setup-hooks", error="core.hooksPath")
        self.command(self.linked, "make", "setup-hooks", error="core.hooksPath")
        self.assertEqual(self.command(self.linked, "git", "config", "core.hooksPath"), str(shared))
        self.assertFalse(shared.exists())
        self.assertFalse(self.hook.exists())

    def test_existing_custom_pre_commit_is_preserved(self):
        self.hook.write_text("existing hook\n")
        self.command(self.main, "make", "setup-hooks", error="Custom pre-commit")
        self.assertEqual(self.hook.read_text(), "existing hook\n")

    def test_custom_symlink_is_preserved(self):
        self.hook.symlink_to("my-commit-hook")
        self.command(self.linked, "make", "setup-hooks", error="Custom pre-commit")
        self.assertEqual(self.hook.readlink(), Path("my-commit-hook"))

    def test_linked_install_replaces_legacy_symlink_without_editing_its_target(self):
        self.hook.symlink_to("../../.hooks/pre-commit")
        original = self.hook.read_bytes()
        self.command(self.linked, "make", "setup-hooks")
        self.assertEqual((self.main / ".hooks/pre-commit").read_bytes(), original)
        self.command(self.linked, "git", "hook", "run", "pre-commit")
        self.assertEqual((self.linked / "executed").read_text().strip(), self.linked.name)

    def test_migrated_hook_falls_back_to_primary_script_when_linked_hooks_are_absent(self):
        self.hook.symlink_to("../../.hooks/pre-commit")
        shutil.rmtree(self.linked / ".hooks")
        self.command(self.main, "make", "setup-hooks")
        self.command(self.linked, "git", "hook", "run", "pre-commit")
        self.assertEqual((self.linked / "executed").read_text().strip(), self.main.name)

    def test_worktree_override_explains_how_to_install_the_shared_hook(self):
        self.command(self.main, "git", "config", "extensions.worktreeConfig", "true")
        self.command(self.linked, "git", "config", "--worktree", "core.hooksPath", ".hooks")
        output = self.command(self.linked, "make", "setup-hooks")
        self.assertIn("This worktree already uses .hooks", output)
        self.assertIn("run make setup-hooks from a worktree without core.hooksPath", output)
        self.assertNotIn("Git hooks installed", output)
        self.assertFalse(self.hook.exists())
        self.command(self.main, "make", "setup-hooks")
        self.command(self.main, "git", "hook", "run", "pre-commit")
        self.assertEqual((self.main / "executed").read_text().strip(), self.main.name)

    def test_tracked_hook_directory_is_already_configured(self):
        self.command(self.main, "git", "config", "core.hooksPath", ".hooks")
        self.command(self.linked, "make", "setup-hooks")
        self.assertFalse(self.hook.exists())
        self.command(self.linked, "git", "hook", "run", "pre-commit")
        self.assertEqual((self.linked / "executed").read_text().strip(), self.linked.name)
