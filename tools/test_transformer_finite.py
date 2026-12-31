#!/usr/bin/env python3
"""Compare finite transformer blocks with a Python oracle and reject overflow."""
import argparse
import math
from pathlib import Path
import random
import subprocess
import tempfile

from build_native_modules import bundle
from test_native_modules import vec


def reference(x, weights, dim, heads, ff, eps):
    def norm(row):
        mean = sum(row) / len(row)
        var = sum((v - mean) ** 2 for v in row) / len(row)
        return [(v - mean) / math.sqrt(var + eps) for v in row]

    def project(rows, offset, width):
        return [[sum(v * weights[offset + r * len(row) + c] for c, v in enumerate(row))
                 for r in range(width)] for row in rows]

    rows = [x[i:i + dim] for i in range(0, len(x), dim)]
    normalized = list(map(norm, rows))
    square = dim * dim
    q, k, v = [project(normalized, i * square, dim) for i in range(3)]
    width = dim // heads
    attention = []
    for t in range(len(rows)):
        row = []
        for h in range(heads):
            start = h * width
            scores = [sum(q[t][c] * k[j][c] for c in range(start, start + width)) / math.sqrt(width)
                      for j in range(t + 1)]
            exp = [math.exp(s - max(scores)) for s in scores]
            row.extend(sum(exp[j] * v[j][c] for j in range(t + 1)) / sum(exp)
                       for c in range(start, start + width))
        attention.append(row)
    projected = project(attention, 3 * square, dim)
    residual = [[a + b for a, b in zip(row, proj)] for row, proj in zip(rows, projected)]
    up = project(list(map(norm, residual)), 4 * square, ff)
    down = project([[max(0., v) for v in row] for row in up], 4 * square + ff * dim, dim)
    return [a + b for row, delta in zip(residual, down) for a, b in zip(row, delta)]


def source():
    rng = random.Random(109)
    checks = []
    for dim, heads, ff in [(2, 1, 3), (4, 2, 5), (4, 4, 2)]:
        x = [rng.randrange(-8, 9) / 4 for _ in range(3 * dim)]
        w = [rng.randrange(-8, 9) / 16 for _ in range(4 * dim * dim + 2 * ff * dim)]
        expected = reference(x, w, dim, heads, ff, 1e-5)
        calls = [f"native_inference::infer_multihead_block(&x, &w, {dim}, {heads}, {ff}, 0.00001)"]
        if heads == 1:
            calls.append(f"native_inference::infer_transformer_block(&x, &w, {dim}, {ff}, 0.00001)")
        body = ["{", vec("x", list(map(repr, x))), vec("w", list(map(repr, w)))]
        for call in calls:
            body += [f"match {call} {{", f"Some(out) => {{ if out.len() != {len(expected)} {{ return false; }}"]
            for i, val in enumerate(expected):
                body.append(f"if out[{i}] != out[{i}] || out[{i}] < {val-1e-9:.12f} || out[{i}] > {val+1e-9:.12f} {{ return false; }}")
            body += ["}, None => { return false; }, }"]
        checks.append("\n".join(body + ["}"]))
    # The Python reference applies each packed block independently. This
    # catches incorrect offsets as well as incorrect multi-layer results.
    for dim, heads, ff, layers, tokens in [(2, 1, 3, 3, 2), (4, 2, 3, 2, 3), (6, 3, 4, 3, 2)]:
        x = [rng.randrange(-8, 9) / 4 for _ in range(dim * tokens)]
        size = 4 * dim * dim + 2 * dim * ff
        weights = [rng.randrange(-8, 9) / 16 for _ in range(layers * size)]
        expected = x
        for layer in range(layers):
            expected = reference(expected, weights[layer * size:(layer + 1) * size],
                                 dim, heads, ff, 1e-5)
        body = ["{", vec("x", list(map(repr, x))), vec("w", list(map(repr, weights))),
                f"match native_inference::infer_multihead_stack(&x, &w, {dim}, {heads}, {ff}, {layers}, 0.00001) {{",
                f"Some(out) => {{ if out.len() != {len(expected)} {{ return false; }}"]
        for i, value in enumerate(expected):
            body.append(f"if out[{i}] != out[{i}] || out[{i}] < {value - 1e-8:.12f} || out[{i}] > {value + 1e-8:.12f} {{ return false; }}")
        body += ["}, None => { return false; }, }", "}"]
        checks.append("\n".join(body))
        # Compare each cached step with the independent full-prefix oracle.
        cached = ["{", vec("x", list(map(repr, x))), vec("w", list(map(repr, weights))),
                  "let mut ck: Vec<f64> = Vec::new(); let mut cv: Vec<f64> = Vec::new();"]
        for token in range(tokens):
            prefix = x[:(token + 1) * dim]
            for layer in range(layers):
                prefix = reference(prefix, weights[layer * size:(layer + 1) * size],
                                   dim, heads, ff, 1e-5)
            cached += ["{ let mut row: Vec<f64> = Vec::new();"]
            cached += [f"row.push(x[{token * dim + c}]);" for c in range(dim)]
            cached += [f"match native_inference::infer_cached_stack_step(&row, &w, &mut ck, &mut cv, {dim}, {heads}, {ff}, {layers}, 0.00001) {{",
                       f"Some(out) => {{ if out.len() != {dim} {{ return false; }}"]
            for c, value in enumerate(prefix[-dim:]):
                cached.append(f"if out[{c}] != out[{c}] || out[{c}] < {value - 1e-8:.12f} || out[{c}] > {value + 1e-8:.12f} {{ return false; }}")
            cached += ["}, None => { return false; }, }", "}"]
        cached += ["}"]
        checks.append("\n".join(cached))
    return "fn check() -> bool {\n" + "\n".join(checks) + """
let mut x: Vec<f64> = Vec::new(); x.push(1.0); x.push(-1.0);
let mut w: Vec<f64> = Vec::new(); let mut i: usize = 0;
while i < 20 { w.push(0.0); i = i + 1; }
let zero: f64 = 0.0;
w[19] = zero / zero;
if native_inference::infer_transformer_block(&x, &w, 2, 1, 0.00001).is_some() ||
   native_inference::infer_multihead_block(&x, &w, 2, 2, 1, 0.00001).is_some() { return false; }
let mut ck: Vec<f64> = Vec::new(); ck.push(0.25); ck.push(-0.25);
let mut cv: Vec<f64> = Vec::new(); cv.push(0.5); cv.push(-0.5);
if native_inference::infer_cached_stack_step(&x, &w, &mut ck, &mut cv, 2, 2, 1, 1, 0.00001).is_some() ||
   ck.len() != 2 || cv.len() != 2 { return false; }
w[19] = 0.0;
let mut huge: f64 = 1.0; i = 0;
while i < 1023 { huge = huge * 2.0; i = i + 1; }
// The FFN up projection overflows negatively, which ReLU would otherwise hide.
w[16] = -huge * 1.5; w[17] = huge * 1.5;
if native_inference::infer_transformer_block(&x, &w, 2, 1, 0.00001).is_some() ||
   native_inference::infer_multihead_block(&x, &w, 2, 2, 1, 0.00001).is_some() { return false; }
// A finite positive activation overflows in the down projection.
w[16] = 2.0; w[17] = 0.0; w[18] = huge * 1.5;
if native_inference::infer_transformer_block(&x, &w, 2, 1, 0.00001).is_some() ||
   native_inference::infer_multihead_block(&x, &w, 2, 2, 1, 0.00001).is_some() { return false; }
// Incremental decoding must reject both overflow paths and leave
// existing cache entries unchanged on failure.
w[16] = -huge * 1.5; w[17] = huge * 1.5; w[18] = 0.0;
if native_inference::infer_cached_stack_step(&x, &w, &mut ck, &mut cv, 2, 2, 1, 1, 0.00001).is_some() {
    return false;
}
w[16] = 2.0; w[17] = 0.0; w[18] = huge * 1.5;
if native_inference::infer_cached_stack_step(&x, &w, &mut ck, &mut cv, 2, 2, 1, 1, 0.00001).is_some() ||
   ck.len() != 2 || cv.len() != 2 || ck[0] != 0.25 || ck[1] != -0.25 ||
   cv[0] != 0.5 || cv[1] != -0.5 { return false; }
// Embedding lookup validates selected rows, preserving order and repeats.
let mut ids_lookup: Vec<usize> = Vec::new();
ids_lookup.push(2); ids_lookup.push(0); ids_lookup.push(2);
let mut table: Vec<f64> = Vec::new();
table.push(1.0); table.push(2.0); table.push(zero / zero);
table.push(4.0); table.push(5.0); table.push(6.0);
match native_inference::infer_token_embeddings(&ids_lookup, &table, 2) {
    Some(out) => {
        if out.len() != 6 || out[0] != 5.0 || out[1] != 6.0 ||
           out[2] != 1.0 || out[3] != 2.0 || out[4] != 5.0 || out[5] != 6.0 { return false; }
    },
    None => { return false; },
}
ids_lookup[1] = 1;
if native_inference::infer_token_embeddings(&ids_lookup, &table, 2).is_some() { return false; }
table[2] = 3.0; table[3] = 1.0 / zero;
if native_inference::infer_token_embeddings(&ids_lookup, &table, 2).is_some() { return false; }
ids_lookup[1] = 3;
if native_inference::infer_token_embeddings(&ids_lookup, &table, 2).is_some() { return false; }
// Generation validates immutable weights before reusing them.
let mut ids: Vec<usize> = Vec::new(); ids.push(0);
let mut embedding: Vec<f64> = Vec::new(); embedding.push(1.0); embedding.push(-1.0);
let mut positions: Vec<f64> = Vec::new();
positions.push(0.0); positions.push(0.0); positions.push(0.0); positions.push(0.0);
w[19] = zero / zero;
if native_inference::infer_generate_greedy(&ids, &embedding, &w, &embedding, &positions,
        2, 2, 1, 1, 1, 0.00001).is_some() { return false; }
w[19] = 0.0;
// A nonfinite value in a later block must still reject the stack.
let mut stack: Vec<f64> = Vec::new();
i = 0;
while i < 40 { stack.push(0.0); i = i + 1; }
stack[39] = zero / zero;
if native_inference::infer_multihead_stack(&x, &stack, 2, 2, 1, 2, 0.00001).is_some() {
    return false;
}
true
}
fn main() -> i32 { if check() { 0 } else { 1 } }
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mantle-transformer-finite-") as tmp:
        root = Path(tmp)
        entry, unit, binary = root / "entry.ub", root / "unit.ub", root / "probe"
        entry.write_text(source())
        unit.write_text(bundle(entry))
        subprocess.run([str(args.compiler.resolve()), str(unit), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print("Transformer: Python block oracle, nonfinite weights and FFN overflow rejection passed")


if __name__ == "__main__":
    main()
