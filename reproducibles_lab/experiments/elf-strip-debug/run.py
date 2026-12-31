#!/usr/bin/env python3
"""Rebuild a local fixture and compare its execution before and after stripping."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import struct
import re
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


def verify_segments(original, output):
    # Independent ELF64 parsing. Section table fields may change, but all
    # program headers and their file-backed bytes must remain identical.
    a, b = original.read_bytes(), output.read_bytes()
    if a[:40] != b[:40] or a[48:58] != b[48:58] or b[40:48] != bytes(8) or b[58:64] != bytes(6):
        raise AssertionError("sectionless ELF header mismatch")
    phoff = struct.unpack_from("<Q", a, 32)[0]
    phsize, phnum = struct.unpack_from("<HH", a, 54)
    if phsize != 56 or a[phoff:phoff + phsize * phnum] != b[phoff:phoff + phsize * phnum]:
        raise AssertionError("program header table mismatch")
    for i in range(phnum):
        typ, _, off, _, _, size, _, _ = struct.unpack_from("<IIQQQQQQ", a, phoff + i * phsize)
        if typ and size:
            if off + size > len(b):
                raise AssertionError("truncated program segment")
            x, y = bytearray(a[off:off + size]), bytearray(b[off:off + size])
            for start, end in ((40, 48), (58, 64)):
                lo, hi = max(start, off), min(end, off + size)
                if lo < hi:
                    x[lo-off:hi-off] = y[lo-off:hi-off] = bytes(hi-lo)
            if x != y:
                raise AssertionError("program segment bytes changed")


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
    compact = work / 'fixture.compact'
    compact_cli = [sys.executable, str(ROOT / 'tools/elf_strip.py'), str(original),
                   str(compact), '--mode', 'compact-sectionless']
    compact_metrics = json.loads(run(compact_cli).stdout)
    verify_segments(original, sectionless)
    verify_segments(original, compact)
    cases = []
    for args, data in [([], b''), (['hello'], b'alpha\n'), (['two', 'fail'], b'beta\n')]:
        observations = []
        for binary in (original, stripped, all_binary, sectionless, compact):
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
    if compact_metrics['output_bytes'] >= sectionless_metrics['output_bytes']:
        raise AssertionError('compact fixture did not shrink beyond sectionless')
    return dict(status='pass', metrics=metrics, all_metrics=all_metrics,
                compact_metrics=compact_metrics, segment_verification=True,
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
        tests = subprocess.run([sys.executable, '-m', 'unittest', 'discover', '-s', str(HERE),
                                '-p', 'test_strip.py', '-v'], capture_output=True,
                               text=True, timeout=120)
        if (tests.returncode or 'skipped=' in tests.stderr or '\nOK\n' not in tests.stderr
                or not re.search(r'Ran 19 tests? in ', tests.stderr)):
            raise RuntimeError("ELF rejection tests failed: " + tests.stderr)
    if verify_implementation() != tool_sha256:
        raise ValueError("ELF strip implementation changed")
    receipt = dict(status="pass", tool_sha256=tool_sha256, checks=4 * len(result["cases"]),
                   metrics=result["metrics"], all_metrics=result["all_metrics"],
                   sectionless_metrics=result["sectionless_metrics"],
                   compact_metrics=result["compact_metrics"],
                   segment_verification=result["segment_verification"],
                   rejection_suite="passed", rejection_tests=19, cases=result["cases"], gcc=result["gcc"], objcopy=result["objcopy"])
    args.receipt.write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps(receipt, sort_keys=True))


if __name__ == "__main__":
    main()
