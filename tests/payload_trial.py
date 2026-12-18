#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Praxis Contributors
"""Time the same enabled Pingora payload cases together or on two isolated hosts."""

import argparse
import os
from pathlib import Path
import re
import subprocess
import time


BIN = Path("target/payload-trial").resolve()
INSPECTION = "payload_resources::inspect_one_mib_shapes_and_consumers"
FRAMES = "payload_resources::h2_frame_count_preserves_content_with_and_without_preread"


def inventory(*flags):
    """Read exact names from the artifact, including nested modules."""
    output = subprocess.check_output([BIN / "suite", "--list", *flags], text=True)
    return {line.removesuffix(": test") for line in output.splitlines()
            if line.startswith("payload_") and line.endswith(": test")}


def groups():
    """Move the long inspection loop opposite the frame loop to balance elapsed time."""
    active = inventory() - inventory("--ignored")
    resources = {name for name in active if name.startswith("payload_resources::") and name != INSPECTION}
    if FRAMES not in resources or INSPECTION not in active:
        raise ValueError("missing payload workload, check the build and grouping")
    return {"control": active, "resources": resources, "remaining": active - resources}


def run(cases):
    """Use a single libtest worker and keep the resource reports from passing cases."""
    if not cases:
        raise ValueError("an empty filter would run the whole resilience suite")
    expected = sorted(cases)
    command = [BIN / "suite", "--exact", "--test-threads=1", "--show-output", "--color=never", *expected]
    env = dict(os.environ, PRAXIS_BIN=str(BIN / "praxis"))
    passed = []
    started = previous = time.monotonic()
    with subprocess.Popen(command, env=env, stdout=subprocess.PIPE, text=True) as process:
        for line in process.stdout:
            print(line, end="", flush=True)
            if match := re.fullmatch(r"test (\S+) \.\.\. ok\n", line):
                now = time.monotonic()
                passed.append(match[1])
                print(f"Completion gap for {match[1]}: {now - previous:.3f}s", flush=True)
                previous = now
        if process.wait():
            raise subprocess.CalledProcessError(process.returncode, command)
    if sorted(passed) != expected:
        raise RuntimeError(f"expected {expected}, passed {passed}")
    print(f"Verified {len(cases)} cases in {time.monotonic() - started:.3f}s")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("group", choices=("control", "resources", "remaining"))
    args = parser.parse_args()
    run(groups()[args.group])
