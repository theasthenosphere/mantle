#!/usr/bin/env python3
"""Rebuild a local fixture and compare its execution before and after stripping."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'tools'))
import elf_strip


def run(cmd, **kwargs):
    return subprocess.run(cmd, capture_output=True, timeout=30, check=True, **kwargs)


def exercise(work):
    original, stripped = work / 'fixture', work / 'fixture.stripped'
    build = ['gcc', '-g', '-O2', '-fno-pie', '-no-pie', str(HERE / 'fixture.c'), '-o', str(original)]
    run(build)
    cli = [sys.executable, str(ROOT / 'tools/elf_strip.py'), str(original), str(stripped)]
    metrics = json.loads(run(cli).stdout)
    cases = []
    for args, data in [([], b''), (['hello'], b'alpha\n'), (['two', 'fail'], b'beta\n')]:
        observations = []
        for binary in (original, stripped):
            p = subprocess.run([str(binary), *args], input=data, capture_output=True, timeout=5)
            observations.append((p.returncode, p.stdout, p.stderr))
        if observations[0] != observations[1]:
            raise AssertionError(f'execution mismatch for {args}')
        code, out, err = observations[0]
        cases.append(dict(args=args, stdin=data.decode(), exit=code,
                          stdout=out.decode(), stderr=err.decode()))
    if metrics['saved_bytes'] <= 0:
        raise AssertionError('debug fixture did not shrink')
    return dict(status='pass', metrics=metrics, cases=cases,
                gcc=run(['gcc', '--version']).stdout.decode().splitlines()[0],
                objcopy=run(['objcopy', '--version']).stdout.decode().splitlines()[0],
                build_argv=build, strip_argv=cli)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for name in ("mantle", "work", "receipt"):
        ap.add_argument("--" + name, type=Path, required=True)
    args = ap.parse_args()
    with tempfile.TemporaryDirectory(dir=args.work) as tmp:
        result = exercise(Path(tmp))
    receipt = dict(status="pass", checks=len(result["cases"]),
                   metrics=result["metrics"], gcc=result["gcc"], objcopy=result["objcopy"])
    args.receipt.write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps(receipt, sort_keys=True))


if __name__ == "__main__":
    main()
