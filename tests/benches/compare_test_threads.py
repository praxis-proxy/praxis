#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Praxis Contributors
"""Compare libtest thread counts on one build of the integration suite."""

import argparse
from dataclasses import dataclass
import os
from pathlib import Path
import re
import resource
import signal
import statistics
import subprocess
import sys
import time


@dataclass(frozen=True)
class Sample:
    """One invocation, including unsuccessful trials."""

    elapsed: float
    cpu: float
    passed: bool


def thread_counts(value):
    """Compare half and all available slots unless given an explicit pair."""
    if value:
        counts = tuple(map(int, value.split(",")))
    else:
        cpus = len(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else os.cpu_count()
        limit = int(os.environ.get("RUST_TEST_THREADS", cpus or 1))
        counts = (limit // 2, limit)
    if len(counts) != 2 or min(counts) < 1 or counts[0] == counts[1]:
        raise ValueError("set BENCH_THREADS to two distinct positive counts, e.g. 4,8")
    return counts


def inventory(suite):
    """Identify the exact cases a normal libtest run should execute."""
    def names(*flags):
        listing = subprocess.check_output([suite, "--list", "--format", "terse", *flags], text=True)
        return set(re.findall(r"^(.+): test$", listing, re.MULTILINE))

    active = sorted(names() - names("--ignored"))
    if not active:
        raise ValueError("suite has no active tests")
    return active


def child_cpu():
    """CPU seconds consumed by reaped children, including their waited descendants."""
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return usage.ru_utime + usage.ru_stime


def measure(suite, threads, expected, label, *filters):
    """Run libtest in a separate group so cancellation also stops child proxies."""
    command = [suite, "--test-threads", str(threads), "--format", "pretty", "--color", "never", *filters]
    print(f"{label} threads={threads} tests={len(expected)}", flush=True)
    before = child_cpu()
    start = time.monotonic()
    with subprocess.Popen(command, stdout=subprocess.PIPE, text=True, start_new_session=True) as child:
        try:
            output, _ = child.communicate(timeout=1800)
        except (KeyboardInterrupt, subprocess.TimeoutExpired):
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            raise
    elapsed = time.monotonic() - start
    cpu = child_cpu() - before
    results = re.findall(r"^test (\S+) \.\.\. (ok|FAILED)$", output, re.MULTILINE)
    failed = [name for name, outcome in results if outcome == "FAILED"]
    print(f"  elapsed={elapsed:.3f}s cpu={cpu:.3f}s failed={len(failed)} exit={child.returncode}", flush=True)
    for name in failed:
        print(f"  FAILED {name}", file=sys.stderr)
    if sorted(name for name, _ in results) != expected:
        raise ValueError(f"{label} did not execute the expected test inventory")
    return Sample(elapsed, cpu, not failed and child.returncode == 0)


def summarize(samples):
    """Rank only configurations that passed every trial."""
    eligible = []
    for threads, runs in samples.items():
        failures = sum(not run.passed for run in runs)
        elapsed = statistics.median(run.elapsed for run in runs)
        cpu = statistics.median(run.cpu for run in runs)
        print(f"threads={threads} median elapsed={elapsed:.3f}s cpu={cpu:.3f}s failed runs={failures}/{len(runs)}")
        if not failures:
            eligible.append((elapsed, threads))
    if eligible:
        print(f"Fastest passing configuration: {min(eligible)[1]} threads")
    else:
        print("No configuration passed every trial")
    return int(len(eligible) != len(samples))


def compare(suite, proxy, counts):
    """Warm one build and alternate the first configuration of each pair."""
    def artifacts():
        return [(info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)
                for info in (suite.stat(), proxy.stat())]

    def trial(threads, cases, label, *filters):
        sample = measure(suite, threads, cases, label, *filters)
        if artifacts() != initial:
            raise ValueError("suite or proxy changed during the benchmark")
        return sample

    initial = artifacts()
    expected = inventory(suite)
    subset = expected[:3]
    if not trial(1, subset, "baseline", "--exact", *subset).passed:
        return 1
    if not trial(counts[0], expected, "warmup").passed:
        return 1
    samples = {threads: [] for threads in counts}
    for pair in range(5):
        order = reversed(counts) if pair % 2 else counts
        for threads in order:
            samples[threads].append(trial(threads, expected, f"pair {pair + 1}"))
    return summarize(samples)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("suite", type=Path)
    parser.add_argument("--compare-threads", required=True)
    args = parser.parse_args()
    if not os.environ.get("PRAXIS_BIN"):
        parser.error("run make bench-integration-threads to build the matching proxy")
    try:
        sys.exit(compare(args.suite, Path(os.environ["PRAXIS_BIN"]), thread_counts(args.compare_threads)))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(str(error))
