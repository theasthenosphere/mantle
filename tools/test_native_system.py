#!/usr/bin/env python3
"""Compile and run the canonical raw syscall interface on Linux x86-64."""
import argparse
from pathlib import Path
import subprocess
import tempfile

from build_native_modules import bundle
from mantle_compile import default_compiler


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compiler", type=Path, default=default_compiler())
    args = p.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        entry = d / "entry.ub"
        entry.write_text("""
fn main() -> i32 {
    if native_system::syscall0(39) <= 0 { return 1; }
    if native_system::syscall1(39, 0) <= 0 { return 2; }
    if native_system::syscall2(39, 0, 0) <= 0 { return 3; }
    if native_system::syscall6(39, 0, 0, 0, 0, 0, 0) <= 0 { return 4; }
    let message: u64 = 281474976710721u64;
    let address: usize = &message as usize;
    if native_system::syscall3(1, 1, address, 2) != 2 { return 5; }
    if native_system::syscall1(3, 2147483647) >= 0 { return 6; }
    0
}
""")
        source, binary = d / "unit.ub", d / "program"
        source.write_text(bundle(entry))
        subprocess.run([str(args.compiler.resolve()), str(source), str(binary)],
                       check=True, timeout=120)
        result = subprocess.run([str(binary)], capture_output=True, timeout=15)
        if result.returncode or result.stdout != bytes([65, 0]) or result.stderr:
            raise SystemExit(f"unexpected syscall result {result.returncode}: {result.stdout!r} {result.stderr!r}")
    print("NATIVE-SYSTEM: five syscall forms and error return passed")


if __name__ == "__main__":
    main()
