#!/usr/bin/env python3
"""Compile the Mantle host model and compare every bin with a serial oracle."""
import argparse
import collections
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

SIZES = (0, 1, 31, 32, 255, 256, 257, 1023, 1024, 1025, 4099, 65539)
GRIDS = (1, 3, 17)
SEED_SHA256 = "8496df30c6aee917f71a17cd4ddb761a73620c23d771c4fb118b001c862b0299"


def byte_at(i, pattern):
    if pattern == 0:
        return 0
    if pattern == 1:
        return 255
    if pattern == 2:
        return i % 256
    if pattern == 3:
        return (17 * i + i // 7) % 5
    return ((2654435761 * i + 12345) % (1 << 32)) >> 24


def check_output(data):
    lines = iter(data.splitlines())
    cases = bins = elements = 0
    for n in SIZES:
        for grid in GRIDS:
            for pattern in range(5):
                # Serial counting has no block, lane, or merge implementation.
                counts = collections.Counter(byte_at(i, pattern) for i in range(n))
                for b in range(256):
                    line = next(lines, None)
                    expected = f"{n} {grid} {pattern} {b} {counts[b]}".encode()
                    if line != expected:
                        raise AssertionError(f"case {(n, grid, pattern)}, bin {b}: "
                                             f"expected {expected!r}, got {line!r}")
                    bins += 1
                cases += 1
                elements += n
    if next(lines, None) is not None:
        raise AssertionError("unexpected trailing output")
    return dict(cases=cases, bins=bins, input_elements=elements)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mantle", type=Path, required=True)
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True,
                        help="parent directory for a fresh retained run directory")
    args = parser.parse_args()
    root = args.mantle.resolve()
    source = Path(__file__).resolve().with_name("histogram.sigil")
    seed = root / "ubeloer_primitives/self_compiler/bootstrap/seeds/rc2.seed"
    if hashlib.sha256(seed.read_bytes()).hexdigest() != SEED_SHA256:
        raise RuntimeError("compiler seed checksum differs from the pinned base")
    args.work.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="histogram-", dir=args.work.resolve()))
    exe = work / "histogram"
    command = ["python3", str(root / "tools/anvil_compile.py"), str(source), "-o", str(exe),
               "--compiler", str(seed)]
    build = subprocess.run(command, capture_output=True, timeout=120)
    (work / "build.stdout").write_bytes(build.stdout)
    (work / "build.stderr").write_bytes(build.stderr)
    if build.returncode or not exe.is_file() or b"error:" in build.stderr:
        raise RuntimeError(f"compile failed, see {work}")
    run = subprocess.run([str(exe)], capture_output=True, timeout=120)
    (work / "actual.txt").write_bytes(run.stdout)
    (work / "run.stderr").write_bytes(run.stderr)
    run.check_returncode()
    result = check_output(run.stdout)
    # Verify a corrupted bin is detected by the independent checker.
    try:
        check_output(run.stdout.replace(b"0 1 0 0 0", b"0 1 0 0 1", 1))
    except AssertionError:
        pass
    else:
        raise AssertionError("corrupted output passed validation")
    result.update(status="pass", checks=result["bins"], corruption_check="rejected", seed_sha256=SEED_SHA256,
                  build_exit=build.returncode, run_exit=run.returncode,
                  output_sha256=hashlib.sha256(run.stdout).hexdigest(),
                  source_sha256=hashlib.sha256(source.read_bytes()).hexdigest())
    args.receipt.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, sort_keys=True))
    print(f"logs: {work}")


if __name__ == "__main__":
    main()
