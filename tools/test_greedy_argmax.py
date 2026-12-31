#!/usr/bin/env python3
"""Check greedy generation against an independent zero-block projection oracle."""
import argparse
import math
from pathlib import Path
import random
import subprocess
import tempfile

from build_native_modules import bundle
from test_native_modules import vec


def source():
    rng = random.Random(311)
    checks = []
    for dim, vocab in ((2, 3), (3, 5), (4, 7), (5, 4)):
        embeddings = [rng.randrange(-8, 9) / 4 for _ in range(dim * vocab)]
        head = [rng.randrange(-8, 9) / 4 for _ in range(dim * vocab)]
        # Equal rows exercise first-index tie handling.
        head[-dim:] = head[:dim]
        ids = [0, 1]
        steps = 4
        positions = [rng.randrange(-4, 5) / 8 for _ in range((len(ids) + steps) * dim)]
        sequence = ids[:]
        expected = []
        for pos in range(len(ids) - 1, len(ids) + steps - 1):
            token = sequence[pos]
            row = [embeddings[token * dim + c] + positions[pos * dim + c] for c in range(dim)]
            logits = [math.fsum(head[r * dim + c] * row[c] for c in range(dim))
                      for r in range(vocab)]
            winner = max(range(vocab), key=logits.__getitem__)
            expected.append(winner)
            sequence.append(winner)
        checks.append("\n".join([
            "{", vec("ids", ids, "usize"), vec("emb", list(map(repr, embeddings))),
            vec("head", list(map(repr, head))), vec("pos", list(map(repr, positions))),
            "let mut weights: Vec<f64> = Vec::new();",
            f"let mut i: usize = 0; while i < {4 * dim * dim + 2 * dim} {{ weights.push(0.0); i = i + 1; }}",
            f"match native_inference::infer_generate_greedy(&ids, &emb, &weights, &head, &pos, {dim}, 1, 1, 1, {steps}, 0.00001) {{",
            f"Some(out) => {{ if out.len() != {steps} {{ return false; }}",
            *[f"if out[{i}] != {v} {{ return false; }}" for i, v in enumerate(expected)],
            "}, None => { return false; }, }", "}",
        ]))
    return "fn check() -> bool {\n" + "\n".join(checks) + """
let mut ids: Vec<usize> = Vec::new(); ids.push(0);
let mut emb: Vec<f64> = Vec::new(); emb.push(1.0); emb.push(2.0);
let mut head: Vec<f64> = Vec::new(); head.push(1.0); head.push(2.0);
let mut pos: Vec<f64> = Vec::new(); pos.push(0.0); pos.push(0.0);
let mut weights: Vec<f64> = Vec::new();
let mut i: usize = 0; while i < 6 { weights.push(0.0); i = i + 1; }
head[0] = 0.0; head[1] = 0.0;
match native_inference::infer_generate_greedy(&ids, &emb, &weights, &head, &pos,
        1, 1, 1, 1, 1, 0.00001) {
    Some(out) => { if out.len() != 1 || out[0] != 0 { return false; } },
    None => { return false; },
}
let zero: f64 = 0.0;
head[1] = zero / zero;
if native_inference::infer_generate_greedy(&ids, &emb, &weights, &head, &pos,
        1, 1, 1, 1, 1, 0.00001).is_some() { return false; }
true
}
fn main() -> i32 { if check() { 0 } else { 1 } }
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mantle-greedy-argmax-") as td:
        root = Path(td)
        entry, unit, binary = root / "entry.ub", root / "unit.ub", root / "probe"
        entry.write_text(source())
        unit.write_text(bundle(entry))
        subprocess.run([str(args.compiler.resolve()), str(unit), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print("Greedy argmax: independent projection, ties and nonfinite rejection passed")


if __name__ == "__main__":
    main()
