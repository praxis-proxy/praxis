# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Praxis Contributors

"""Record the Cargo commands issued by the feature isolation targets."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class FeatureChecks(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        cargo = Path(directory.name) / "cargo"
        cargo.write_text("""#!/bin/sh
case "$1" in
    --version) exit 0 ;;
    check) echo "$*" >> "$LOG"; exit "$STATUS" ;;
    *) exit 1 ;;
esac
""")
        cargo.chmod(0o755)
        self.log = Path(directory.name) / "checks"
        self.env = dict(os.environ, PATH=directory.name + os.pathsep + os.environ["PATH"], LOG=str(self.log))
        for key in ("FEATURE", "MAKEFLAGS", "MAKEOVERRIDES", "MFLAGS"):
            self.env.pop(key, None)

    def checks(self, target, *args, status=0, success=True):
        self.log.write_text("")
        result = subprocess.run(
            ["make", target, *args], cwd=ROOT, env=dict(self.env, STATUS=str(status)), capture_output=True, text=True
        )
        self.assertEqual(result.returncode == 0, success, result.stderr)
        return self.log.read_text().splitlines()

    def test_one_feature_uses_only_its_isolation_checks(self):
        matrix = self.checks("check-features")
        for name, count in (("otel", 1), ("hyper", 1), ("filter-docs", 1), ("bandwidth", 2), ("managed-websocket", 3)):
            with self.subTest(name=name):
                expected = [line for line in matrix if name in line.split("--features ")[1].split()[0].split(",")]
                self.assertEqual(len(expected), count)
                self.assertEqual(self.checks("check-feature", f"FEATURE={name}"), expected)

    def test_policy_checks_use_separate_crypto_backends(self):
        prefix = "check -p praxis-proxy --no-default-features --features pingora,policy-api-key,policy-crypto-"
        self.assertEqual(
            self.checks("check-feature", "FEATURE=policy-api-key"),
            [prefix + "default --all-targets", prefix + "fips --all-targets"],
        )

    def test_combined_fips_selection_runs_only_its_own_check(self):
        pair = "policy-api-key,policy-jwt-openssl-fips"
        self.assertEqual(
            self.checks("check-feature", f"FEATURE={pair}"),
            [f"check -p praxis-proxy --no-default-features --features pingora,{pair},policy-crypto-fips --all-targets"],
        )

    def test_missing_or_invalid_selector_never_runs_a_check(self):
        for args in ((), ("FEATURE=",), ("FEATURE=ote",), ("FEATURE=*",), ("FEATURE=otel hyper",)):
            with self.subTest(args=args):
                self.assertEqual(self.checks("check-feature", *args, success=False), [])

    def test_ci_groups_ignore_selector(self):
        matrix = self.checks("check-features")
        self.env["FEATURE"] = "otel"
        pingora = self.checks("check-features-pingora")
        policy = self.checks("check-features-policy")
        self.assertEqual(pingora + policy, matrix)
        self.assertEqual(self.checks("check-features", "FEATURE=unknown"), matrix)

    def test_cargo_failure_stops_the_first_matching_check(self):
        for target in ("check-feature", "check-features-pingora", "check-features-policy"):
            with self.subTest(target=target):
                checks = self.checks(target, "FEATURE=managed-websocket", status=1, success=False)
                self.assertEqual(len(checks), 1)
