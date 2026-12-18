# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Praxis Contributors

"""Score completed cargo-mutants shards against the repository ratchet."""

import json
import os
import sys
from collections import Counter
from pathlib import Path


def shard_counts(directory):
    """Match completed scenarios to the shard plan before counting verdicts."""
    plan = json.loads((directory / "mutants.json").read_text())
    report = json.loads((directory / "outcomes.json").read_text())
    outcomes = report["outcomes"]
    baselines = [row["summary"] for row in outcomes if row["scenario"] == "Baseline"]
    if baselines != ["Success"] or not report["end_time"]:
        raise ValueError(f"{directory.name}: baseline failed or run did not finish")
    mutations = [row for row in outcomes if row["scenario"] != "Baseline"]
    planned = Counter(mutant["name"] for mutant in plan)
    finished = Counter(row["scenario"]["Mutant"]["name"] for row in mutations)
    if finished != planned or report["total_mutants"] != len(plan):
        raise ValueError(f"{directory.name}: outcomes do not match the planned mutants")
    counts = Counter(row["summary"] for row in mutations)
    if counts.keys() - {"CaughtMutant", "MissedMutant", "Timeout", "Unviable"}:
        raise ValueError(f"{directory.name}: unknown mutation verdict")
    return counts


def summarize(root, shards, baseline, output):
    """Write the full campaign's counts, then enforce both ratchet limits."""
    counts = Counter()
    for index in range(shards):
        counts.update(shard_counts(root / f"mutants-shard-{index}"))
    tested = counts["CaughtMutant"] + counts["MissedMutant"]
    if not tested:
        raise ValueError("no mutants were tested")
    floor, cap = baseline["min_kill_ratio"], baseline["max_timeout"]
    if type(floor) is not int or type(cap) is not int:
        raise ValueError("mutation ratchet limits must be integers")
    ratio = 100 * counts["CaughtMutant"] // tested
    print("## Mutation Testing Summary\n\n| Metric | Count |\n|---|---:|", file=output)
    for label, verdict in (("Caught", "CaughtMutant"), ("Survived", "MissedMutant"),
                           ("Timed out", "Timeout"), ("Unviable", "Unviable")):
        print(f"| {label} | {counts[verdict]} |", file=output)
    print(f"| Total | {sum(counts.values())} |\n", file=output)
    print(f"Kill ratio: {ratio}% (minimum {floor}%). Timeouts: {counts['Timeout']} (maximum {cap}).", file=output)
    if ratio < floor or counts["Timeout"] > cap:
        raise ValueError(f"mutation ratchet failed: kill ratio {ratio}% (minimum {floor}%), "
                         f"timeouts {counts['Timeout']} (maximum {cap})")


if __name__ == "__main__":
    try:
        with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a") as summary:
            summarize(Path("all-results"), int(os.environ["MUTATION_SHARDS"]),
                      json.loads(Path(".github/mutants-baseline.json").read_text()), summary)
    except (KeyError, OSError, TypeError, ValueError) as error:
        sys.exit(f"::error::{error}")
