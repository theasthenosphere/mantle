#!/usr/bin/env python3
"""Check fixed-difficulty tip preference against Python tuple ordering."""
import argparse
from pathlib import Path
import random
import subprocess
import tempfile

from build_native_modules import bundle

MAX_WORD = 2**32 - 1
MAX_HEIGHT = 2**64 - 1


def word_array(values):
    return "[" + ", ".join(f"{v}u32" for v in values) + "]"


def generate():
    rng = random.Random(60212)
    pairs = []
    for pos in range(8):
        for lo, hi in ((0, 1), (0, MAX_WORD), (0x7fffffff, 0x80000000),
                       (MAX_WORD-1, MAX_WORD)):
            prefix = [rng.randrange(MAX_WORD+1) for _ in range(pos)]
            # The suffix deliberately favors the larger word's hash.
            a = prefix + [lo] + [MAX_WORD] * (7-pos)
            b = prefix + [hi] + [0] * (7-pos)
            pairs.append((a, b))
    for value in (0, 1, MAX_WORD):
        a = [value] * 8
        pairs.append((a, a[:]))
    # Exercise duplicate tips and single-word differences in otherwise
    # identical digests, including the common first-word fast path.
    for pos in range(8):
        a = [0x80000000] * 8
        b = a[:]
        b[pos] += 1
        pairs.append((a, b))
    for _ in range(12):
        pairs.append(([rng.randrange(MAX_WORD+1) for _ in range(8)],
                      [rng.randrange(MAX_WORD+1) for _ in range(8)]))

    heights = ((0, 0), (MAX_HEIGHT, MAX_HEIGHT), (1, 0), (0, 1),
               (MAX_HEIGHT, 0), (0, MAX_HEIGHT), (MAX_HEIGHT, MAX_HEIGHT-1))
    functions = []
    comparisons = 0
    for i, (a, b) in enumerate(pairs):
        checks = []
        for ah, bh in heights:
            for ch, chash, oh, ohash, cn, on in (
                    (ah, a, bh, b, "a", "b"), (bh, b, ah, a, "b", "a")):
                expected = ch > oh or (ch == oh and tuple(chash) < tuple(ohash))
                expr = f"native_chain::chain_prefer_tip({ch}u64, &{cn}, {oh}u64, &{on})"
                checks.append(f"if {expr} != {str(expected).lower()} {{ return false; }}")
                comparisons += 1
        functions.append(f"""fn pair_{i}() -> bool {{
let a: [u32; 8] = {word_array(a)};
let b: [u32; 8] = {word_array(b)};
{chr(10).join(checks)}
true
}}""")
    source = "\n".join(functions) + "\nfn main() -> i32 {\n"
    source += "\n".join(f"if !pair_{i}() {{ return {i+1}; }}" for i in range(len(pairs)))
    return source + "\n0\n}\n", len(pairs), comparisons


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    args = parser.parse_args()
    source_text, pairs, comparisons = generate()
    with tempfile.TemporaryDirectory() as tmp:
        source, binary = Path(tmp) / "test.ub", Path(tmp) / "test.elf"
        source.write_text(source_text)
        source.write_text(bundle(source))
        subprocess.run([str(args.compiler.resolve()), str(source), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        result = subprocess.run([str(binary)], timeout=60)
        if result.returncode:
            raise SystemExit(f"Tip order failed at pair {result.returncode} (1-based)")
    print(f"Passed {comparisons} tip comparisons across {pairs} hash pairs")


if __name__ == "__main__":
    main()
