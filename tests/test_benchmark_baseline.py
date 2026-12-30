# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Praxis Contributors

"""Exercise the benchmark workflow's Bash steps without GitHub or a benchmark run."""

import subprocess
import tempfile
import textwrap
import unittest
import zipfile
from pathlib import Path

WORKFLOW = (Path(__file__).resolve().parents[1] / ".github/workflows/benchmarks.yaml").read_text()


def step(name):
    block = WORKFLOW.split(f"      - name: {name}\n", 1)[1].split("\n      - ", 1)[0]
    return textwrap.dedent(block)


class BenchmarkBaselineTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.output = self.root / "output"
        self.output.touch()
        self.summary = self.root / "summary"

    def run_step(self, name, stub="", outcome=""):
        script = textwrap.dedent(step(name).split("run: |\n", 1)[1])
        script = script.replace("${{ steps.compare.outcome }}", outcome)
        return subprocess.run(
            ["bash", "-e", "-c", stub + "\n" + script],
            cwd=self.root,
            env={
                "GITHUB_OUTPUT": self.output,
                "GITHUB_STEP_SUMMARY": self.summary,
                "REPO": "example/proxy",
                "THRESHOLD": "0.10",
            },
            timeout=10,
            text=True,
            capture_output=True,
        )

    def test_failed_query_does_not_report_missing_history(self):
        result = self.run_step("Download baseline", "gh() { return 1; }")
        self.assertEqual(result.returncode, 1, result)
        self.assertEqual(self.output.read_text(), "")

    def test_empty_history_starts_a_baseline(self):
        result = self.run_step("Download baseline", "gh() { [[ $2 == */workflows/* ]]; }")
        self.assertEqual(result.returncode, 0, result)
        self.assertEqual(self.output.read_text(), "status=missing\n")

    def test_history_must_be_exhausted_before_starting_a_baseline(self):
        stub = r"""
            gh() {
                case "$2" in
                    */workflows/*"&page=1") printf '%s\n' {20..1} ;;
                    */workflows/*"&page=2") return "$page_status" ;;
                    */runs/*/artifacts) return 0 ;;
                    *) return 1 ;;
                esac
            }
        """
        for status, output in ((0, "status=missing\n"), (1, "")):
            with self.subTest(status=status):
                self.output.write_text("")
                result = self.run_step("Download baseline", f"page_status={status}\n" + stub)
                self.assertEqual(result.returncode, status, result)
                self.assertEqual(self.output.read_text(), output)

    def test_older_page_keeps_the_newest_available_baseline(self):
        with zipfile.ZipFile(self.root / "artifact.zip", "w") as archive:
            archive.writestr("benchmark-results.yaml", "previous")
        stub = r"""
            gh() {
                case "$2" in
                    */workflows/*"&page=1") printf '%s\n' {23..4} ;;
                    */workflows/*"&page=2") printf '3\n2\n1\n' ;;
                    */runs/2/artifacts) echo 42 ;;
                    */runs/1/artifacts) return 1 ;;
                    */runs/*/artifacts) return 0 ;;
                    */artifacts/42/zip) cat artifact.zip ;;
                    *) return 1 ;;
                esac
            }
        """
        result = self.run_step("Download baseline", stub)
        self.assertEqual(result.returncode, 0, result)
        self.assertEqual(self.output.read_text(), "status=ok\n")
        self.assertEqual((self.root / "baseline.yaml").read_text(), "previous")

    def test_comparison_status_reaches_the_summary_and_upload_guard(self):
        for status, label in ((0, "PASS"), (1, "FAIL")):
            with self.subTest(label=label):
                self.summary.write_text("")
                stub = f"cargo() {{ echo {label}; return {status}; }}"
                result = self.run_step("Compare against baseline", stub)
                self.assertEqual(result.returncode, status, result)
                outcome = "failure" if result.returncode else "success"
                summary = self.run_step("Post comparison to job summary", outcome=outcome)
                self.assertEqual(summary.returncode, 0, summary)
                report = self.summary.read_text()
                self.assertIn(label, report)
                self.assertEqual("Warning" in report, status == 1)
        self.assertIn("continue-on-error: true", step("Compare against baseline").splitlines())
        self.assertIn(
            "if: steps.baseline.outputs.status == 'missing' || steps.compare.outcome == 'success'",
            step("Upload baseline").splitlines(),
        )

    def test_invalid_report_warns_without_diagnosing_a_regression(self):
        result = self.run_step("Compare against baseline", "cargo() { echo 'failed to parse YAML' >&2; return 1; }")
        self.assertEqual(result.returncode, 1, result)
        summary = self.run_step("Post comparison to job summary", outcome="failure")
        self.assertEqual(summary.returncode, 0, summary)
        report = self.summary.read_text()
        self.assertIn("Warning", report)
        self.assertNotIn("Regression detected", report)
