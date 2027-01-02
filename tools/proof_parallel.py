#!/usr/bin/env python3
"""Run the literal proof commands with bounded concurrency and separate logs."""
import argparse
from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import re
import subprocess
import threading
import time

# Accept only the forms currently used in ci_check.sh. Reject shell syntax,
# expansions, redirects, pipelines, arbitrary arguments and non-test commands.
PROOF_COMMAND = re.compile(
    r"python3 (tools/test_[a-z0-9_]+\.py)"
    r"( --compiler (?:mantle|ubeloer)_primitives/self_compiler/bootstrap/seeds/rc2\.seed)?"
)


def proof_commands(text):
    lines = text.splitlines()
    starts = [i for i, line in enumerate(lines) if line.strip() == "proof)"]
    if len(starts) != 1:
        raise ValueError("expected exactly one proof block")
    commands = []
    for line in lines[starts[0] + 1:]:
        line = line.strip()
        if line == ";;":
            if not commands:
                raise ValueError("empty proof block")
            return commands
        match = PROOF_COMMAND.fullmatch(line)
        if not match:
            raise ValueError(f"unsupported proof command: {line!r}")
        command = ["python3", match.group(1)]
        if match.group(2):
            command.extend(match.group(2).split())
        commands.append(command)
    raise ValueError("unterminated proof block")


def run_proof(repo, output, jobs):
    if jobs not in (1, 2, 3, 4):
        raise ValueError("jobs must be 1, 2, 3, or 4")
    repo, output = Path(repo).resolve(), Path(output).resolve()
    commands = proof_commands((repo / "tools/ci_check.sh").read_text())
    output.mkdir(parents=True, exist_ok=False)
    start = time.monotonic()
    # These tests run large native chain fixtures. Overlapping them can exceed
    # the memory limit on hosted runners and terminate the fixtures with SIGKILL.
    condition = threading.Condition()
    active = 0
    waiting_large = 0
    large_chain_tests = {
        "tools/test_chain_segmented_range.py",
        "tools/test_chain_segmented_fork_paths.py",
    }

    @contextmanager
    def reserve(large):
        nonlocal active, waiting_large
        with condition:
            if large:
                waiting_large += 1
                try:
                    condition.wait_for(lambda: active == 0)
                finally:
                    waiting_large -= 1
                    condition.notify_all()
            else:
                condition.wait_for(lambda: waiting_large == 0 and active < jobs)
                # A large test holds the entire worker capacity.
            active += jobs if large else 1
        try:
            yield
        finally:
            with condition:
                active -= jobs if large else 1
                condition.notify_all()

    def run(item):
        index, command = item
        log = output / f"{index:03d}-{Path(command[1]).stem}.log"
        began = time.monotonic()
        with log.open("wb") as stream:
            try:
                with reserve(command[1] in large_chain_tests):
                    result = subprocess.run(command, cwd=repo, stdout=stream, stderr=subprocess.STDOUT)
                code = result.returncode
            except OSError as error:
                stream.write(f"Could not start command: {error}\n".encode())
                code = 127
        return {"command": command, "exit": code, "seconds": round(time.monotonic() - began, 3),
                "log": str(log)}

    with ThreadPoolExecutor(max_workers=jobs) as pool:
        results = list(pool.map(run, enumerate(commands)))
    report = {"jobs": jobs, "seconds": round(time.monotonic() - start, 3), "results": results}
    (output / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jobs", type=int, choices=(1, 2, 3, 4), required=True)
    parser.add_argument("--out", type=Path, required=True, help="new directory for logs and report")
    args = parser.parse_args()
    repo = Path(__file__).resolve().parents[1]
    try:
        report = run_proof(repo, args.out, args.jobs)
    except (OSError, ValueError) as error:
        parser.exit(2, f"proof runner: {error}\n")
    failures = [result for result in report["results"] if result["exit"] != 0]
    for result in failures:
        print(f"FAIL {result['command']} (exit {result['exit']}), log {result['log']}")
    print(f"Proof commands {len(report['results'])}, failures {len(failures)}, "
          f"elapsed {report['seconds']}s, logs {args.out}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
