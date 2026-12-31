#!/usr/bin/env python3
"""Rebuild a local fixture and compare its execution before and after stripping."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
TOOL = ROOT / 'tools/elf_strip.py'


def verify_implementation():
    pin = json.loads((HERE / 'manifest.json').read_text())['implementation']
    actual = hashlib.sha256(TOOL.read_bytes()).hexdigest()
    if pin['path'] != 'tools/elf_strip.py' or actual != pin['sha256']:
        raise ValueError('ELF strip implementation hash mismatch')
    return actual


def run(cmd, **kwargs):
    return subprocess.run(cmd, capture_output=True, timeout=30, check=True, **kwargs)


def exercise(work):
    original, stripped = work / 'fixture', work / 'fixture.stripped'
    build = ['gcc', '-g', '-O2', '-fno-pie', '-no-pie',
             f'-fdebug-prefix-map={Path.cwd()}=/work', f'-ffile-prefix-map={ROOT}=/src',
             str(HERE / 'fixture.c'), '-o', str(original)]
    run(build)
    cli = [sys.executable, str(ROOT / 'tools/elf_strip.py'), str(original), str(stripped)]
    metrics = json.loads(run(cli).stdout)
    all_binary = work / 'fixture.stripped-all'
    all_cli = [sys.executable, str(ROOT / 'tools/elf_strip.py'), str(original),
               str(all_binary), '--mode', 'strip-all']
    all_metrics = json.loads(run(all_cli).stdout)
    sectionless = work / 'fixture.sectionless'
    sectionless_cli = [sys.executable, str(ROOT / 'tools/elf_strip.py'), str(original),
                       str(sectionless), '--mode', 'sectionless']
    sectionless_metrics = json.loads(run(sectionless_cli).stdout)
    cases = []
    for args, data in [([], b''), (['hello'], b'alpha\n'), (['two', 'fail'], b'beta\n')]:
        observations = []
        for binary in (original, stripped, all_binary, sectionless):
            p = subprocess.run([str(binary), *args], input=data, capture_output=True, timeout=5)
            observations.append((p.returncode, p.stdout, p.stderr))
        if not all(observations[0] == observation for observation in observations[1:]):
            raise AssertionError(f'execution mismatch for {args}')
        code, out, err = observations[0]
        cases.append(dict(args=args, stdin=data.decode(), exit=code,
                          stdout=out.decode(), stderr=err.decode()))
    if metrics['saved_bytes'] <= 0:
        raise AssertionError('debug fixture did not shrink')
    if all_metrics['output_bytes'] >= metrics['output_bytes']:
        raise AssertionError('strip-all fixture did not shrink beyond debug stripping')
    if sectionless_metrics['output_bytes'] >= all_metrics['output_bytes']:
        raise AssertionError('sectionless fixture did not shrink beyond strip-all')
    return dict(status='pass', metrics=metrics, all_metrics=all_metrics,
                sectionless_metrics=sectionless_metrics, cases=cases,
                gcc=run(['gcc', '--version']).stdout.decode().splitlines()[0],
                objcopy=run(['objcopy', '--version']).stdout.decode().splitlines()[0],
                build_argv=build, strip_argv=cli, strip_all_argv=all_cli,
                sectionless_argv=sectionless_cli)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for name in ("mantle", "work", "receipt"):
        ap.add_argument("--" + name, type=Path, required=True)
    args = ap.parse_args()
    tool_sha256 = verify_implementation()
    with tempfile.TemporaryDirectory(dir=args.work) as tmp:
        result = exercise(Path(tmp))
    if verify_implementation() != tool_sha256:
        raise ValueError("ELF strip implementation changed")
    receipt = dict(status="pass", tool_sha256=tool_sha256, checks=3 * len(result["cases"]),
                   metrics=result["metrics"], all_metrics=result["all_metrics"],
                   sectionless_metrics=result["sectionless_metrics"],
                   cases=result["cases"], gcc=result["gcc"], objcopy=result["objcopy"])
    args.receipt.write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps(receipt, sort_keys=True))


if __name__ == "__main__":
    main()
