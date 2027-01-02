#!/usr/bin/env python3
"""Compare complete proof runs on one pinned checkout. No release gate is replaced."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys

from proof_parallel import proof_commands, run_proof


def git(repo, *args):
    return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()


def benchmark(repo, output, jobs=(1, 2, 3, 4)):
    repo, output = Path(repo).resolve(), Path(output).resolve()
    if output == repo or repo in output.parents:
        raise ValueError("benchmark output must be outside the checkout")
    if not jobs or len(set(jobs)) != len(jobs) or any(j not in (1, 2, 3, 4) for j in jobs):
        raise ValueError("jobs must be distinct values from 1 through 4")
    head = git(repo, "rev-parse", "HEAD")
    if git(repo, "status", "--porcelain"):
        raise ValueError("benchmark requires a clean checkout")
    commands = proof_commands((repo / "tools/ci_check.sh").read_text())
    digest = hashlib.sha256(json.dumps(commands, separators=(",", ":")).encode()).hexdigest()
    output.mkdir(parents=True, exist_ok=False)
    runs = []
    ok = True
    for count in jobs:
        print(f"Starting proof with {count} worker(s)", flush=True)
        report = run_proof(repo, output / f"jobs-{count}", count)
        actual = [r["command"] for r in report["results"]]
        unchanged = git(repo, "rev-parse", "HEAD") == head and not git(repo, "status", "--porcelain")
        passed = actual == commands and all(r["exit"] == 0 for r in report["results"]) and unchanged
        failures = []
        for index, result in enumerate(report["results"]):
            if result["exit"] == 0:
                continue
            failure = dict(command=result["command"], exit=result["exit"])
            log = result.get("log")
            if log and Path(log).is_file():
                directory = output / "failures"
                directory.mkdir(exist_ok=True)
                name = f"jobs-{count}-{index:03d}.log"
                shutil.copyfile(log, directory / name)
                failure["log"] = "failures/" + name
                # Bound the diagnostic preview; preserve the unmodified full log on disk.
                with Path(log).open("rb") as stream:
                    stream.seek(0, os.SEEK_END)
                    stream.seek(max(0, stream.tell() - 4000))
                    tail = stream.read(4000).decode("utf-8", errors="replace")
                print(f"Failed {result['command']} (exit {result['exit']}):\n"
                      + tail, flush=True)
            failures.append(failure)
        runs.append(dict(jobs=count, seconds=report["seconds"], commands=len(actual),
                         passed=passed, unchanged=unchanged, failures=failures))
        print(f"Proof with {count} worker(s): {report['seconds']}s, passed={passed}", flush=True)
        ok = ok and passed
        if not unchanged:
            break
    summary = dict(head=head, command_sha256=digest, platform=platform.platform(),
                   cpu_count=os.cpu_count(), affinity_cpus=len(os.sched_getaffinity(0))
                   if hasattr(os, "sched_getaffinity") else None, runs=runs, passed=ok)
    (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path, help="new directory outside checkout")
    parser.add_argument("--jobs", type=int, nargs="+", default=[1, 2, 3, 4])
    args = parser.parse_args()
    try:
        result = benchmark(Path(__file__).resolve().parents[1], args.out, args.jobs)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        parser.exit(2, f"benchmark: {exc}\n")
    print(json.dumps(result, indent=2))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
