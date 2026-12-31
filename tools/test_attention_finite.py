#!/usr/bin/env python3
"""Compare native causal attention with Python and check nonfinite rejection."""
import argparse
import math
from pathlib import Path
import random
import subprocess
import tempfile

from build_native_modules import bundle
from test_native_modules import vec


def reference(q, k, v, dim, heads):
    width = dim // heads
    out = []
    for t in range(len(q) // dim):
        for h in range(heads):
            start = h * width
            scores = [sum(q[t * dim + start + c] * k[j * dim + start + c]
                          for c in range(width)) / math.sqrt(width) for j in range(t + 1)]
            exp = [math.exp(s - max(scores)) for s in scores]
            out.extend(sum(exp[j] * v[j * dim + start + c] for j in range(t + 1)) / sum(exp)
                       for c in range(width))
    return out


def source():
    rng = random.Random(418)
    checks = []
    for tokens, dim, heads in [(1, 2, 1), (1, 15, 5), (1, 17, 17), (4, 4, 1), (7, 13, 1), (5, 6, 3), (3, 8, 2), (6, 12, 3), (3, 15, 5), (2, 17, 17)]:
        q, k, v = [[rng.randrange(-16, 17) / 8 for _ in range(tokens * dim)] for _ in range(3)]
        expected = reference(q, k, v, dim, heads)
        body = ["{", vec("q", list(map(repr, q))), vec("k", list(map(repr, k))),
                vec("v", list(map(repr, v))),
                f"match native_inference::infer_multihead_causal_attention(&q, &k, &v, {dim}, {heads}) {{",
                f"Some(out) => {{ if out.len() != {len(expected)} {{ return false; }}"]
        for i, value in enumerate(expected):
            body.append(f"if out[{i}] != out[{i}] || out[{i}] < {value-1e-10:.12f} || out[{i}] > {value+1e-10:.12f} {{ return false; }}")
        body += ["}, None => { return false; }, }", "}"]
        checks.append("\n".join(body))
    # Cancellation in a score and in the weighted value sum are independent
    # cases. Use fsum to retain the low-order term in the reference.
    for q, k, v, dim in [
        ([0., 0., 0., 1., 1., 1.], [1e16, 1., -1e16, 0., 0., 0.],
         [1., 1., 1., 0., 0., 0.], 3),
        ([0., 0., 0.], [0., 0., 0.], [1e16, 3., -1e16], 1),
    ]:
        expected = []
        for t in range(len(q) // dim):
            scores = [math.fsum(q[t * dim + c] * k[j * dim + c]
                                for c in range(dim)) / math.sqrt(dim)
                      for j in range(t + 1)]
            exps = [math.exp(s - max(scores)) for s in scores]
            probs = [e / math.fsum(exps) for e in exps]
            expected.extend(math.fsum(probs[j] * v[j * dim + c] for j in range(t + 1))
                            for c in range(dim))
        body = ["{", vec("q", list(map(repr, q))), vec("k", list(map(repr, k))),
                vec("v", list(map(repr, v))),
                f"match native_inference::infer_causal_attention(&q, &k, &v, {dim}) {{",
                f"Some(out) => {{ if out.len() != {len(expected)} {{ return false; }}"]
        for i, value in enumerate(expected):
            body.append(f"if out[{i}] != out[{i}] || out[{i}] < {value-1e-10:.12f} || out[{i}] > {value+1e-10:.12f} {{ return false; }}")
        body += ["}, None => { return false; }, }", "}"]
        checks.append("\n".join(body))
    return "fn check() -> bool {\n" + "\n".join(checks) + """
let zero: f64 = 0.0;
let mut q: Vec<f64> = Vec::new(); q.push(1.0); q.push(2.0);
let mut k: Vec<f64> = Vec::new(); k.push(1.0); k.push(2.0);
let mut v: Vec<f64> = Vec::new(); v.push(1.0); v.push(2.0);
q[1] = zero / zero;
if native_inference::infer_causal_attention(&q, &k, &v, 1).is_some() { return false; }
q[1] = 2.0; k[1] = 1.0 / zero;
if native_inference::infer_causal_attention(&q, &k, &v, 1).is_some() { return false; }
k[1] = 2.0; v[1] = -1.0 / zero;
if native_inference::infer_causal_attention(&q, &k, &v, 1).is_some() ||
   native_inference::infer_multihead_causal_attention(&q, &k, &v, 1, 1).is_some() ||
   native_inference::infer_multihead_causal_attention(&q, &k, &v, 2, 2).is_some() { return false; }
v[1] = 2.0; q[1] = 1.0;
let mut huge: f64 = 1.0; let mut i: usize = 0;
while i < 1023 { huge = huge * 2.0; i = i + 1; }
q[0] = huge; k[0] = huge;
if native_inference::infer_causal_attention(&q, &k, &v, 1).is_some() ||
   native_inference::infer_multihead_causal_attention(&q, &k, &v, 1, 1).is_some() { return false; }
q[0] = 1.0; k[0] = 1.0; q[1] = huge; k[1] = huge;
if native_inference::infer_multihead_causal_attention(&q, &k, &v, 2, 2).is_some() { return false; }
if native_inference::infer_causal_attention(&q, &k, &v, 1).is_some() { return false; }
// The singleton compensated sum normalizes negative zero to positive zero.
q[0] = 0.0; k[0] = 0.0; v[0] = -0.0;
q[1] = 0.0; k[1] = 0.0;
match native_inference::infer_causal_attention(&q, &k, &v, 1) {
    Some(out) => { if out[0] != 0.0 || 1.0 / out[0] < 0.0 { return false; } },
    None => { return false; },
}
v[1] = -0.0; q[1] = 0.0; k[1] = 0.0;
match native_inference::infer_multihead_causal_attention(&q, &k, &v, 2, 2) {
    Some(out) => { if out[1] != 0.0 || 1.0 / out[1] < 0.0 { return false; } },
    None => { return false; },
}
true
}
fn main() -> i32 { if check() { 0 } else { 1 } }
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mantle-attention-finite-") as tmp:
        root = Path(tmp)
        entry, unit, binary = root / "entry.ub", root / "unit.ub", root / "probe"
        entry.write_text(source())
        unit.write_text(bundle(entry))
        subprocess.run([str(args.compiler.resolve()), str(unit), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print("Causal attention: Python multihead oracle and nonfinite rejection passed")


if __name__ == "__main__":
    main()
