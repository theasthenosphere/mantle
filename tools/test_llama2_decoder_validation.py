#!/usr/bin/env python3
"""Check native Llama-2 decoder validation against a small Python reference."""
import argparse
import math
from pathlib import Path
import random
import subprocess
import tempfile

from build_native_modules import bundle
from test_native_modules import vec


def fixture():
    dim, hidden, layers, heads, kv_heads, vocab, seq = 4, 4, 2, 2, 1, 3, 3
    kv = dim // heads * kv_heads
    sizes = [vocab * dim, layers * dim, layers * dim * dim,
             layers * dim * kv, layers * dim * kv, layers * dim * dim,
             layers * dim, layers * dim * hidden, layers * hidden * dim,
             layers * dim * hidden, dim, vocab * dim]
    offsets, weights = [], []
    rng = random.Random(943)
    for section, size in enumerate(sizes):
        offsets.append(len(weights))
        weights.extend((1.0 if section in (1, 6, 10) else rng.randrange(-8, 9) / 16)
                       for _ in range(size))
    cache_k = [7.0] * (layers * seq * kv)
    cache_v = [-7.0] * (layers * seq * kv)

    def norm(x, off):
        scale = 1 / math.sqrt(sum(v*v for v in x) / len(x) + 1e-5)
        return [weights[off+i] * (scale*v) for i, v in enumerate(x)]

    def mat(x, off, rows):
        return [sum(weights[off+r*len(x)+c]*v for c, v in enumerate(x))
                for r in range(rows)]

    results = []
    for pos, token in enumerate((1, 2)):
        x = weights[token*dim:(token+1)*dim]
        for layer in range(layers):
            z = norm(x, offsets[1] + layer*dim)
            q = mat(z, offsets[2] + layer*dim*dim, dim)
            k = mat(z, offsets[3] + layer*dim*kv, kv)
            v = mat(z, offsets[4] + layer*dim*kv, kv)
            for i in range(0, dim, 2):
                angle = pos / 10000 ** ((i % (dim//heads)) / (dim//heads))
                co, si = math.cos(angle), math.sin(angle)
                q[i], q[i+1] = q[i]*co - q[i+1]*si, q[i]*si + q[i+1]*co
                if i < kv:
                    k[i], k[i+1] = k[i]*co - k[i+1]*si, k[i]*si + k[i+1]*co
            at = (layer*seq + pos)*kv
            cache_k[at:at+kv], cache_v[at:at+kv] = k, v
            att = []
            for h in range(heads):
                ko = (h // (heads//kv_heads)) * (dim//heads)
                scores = [sum(q[h*(dim//heads)+c]*cache_k[(layer*seq+t)*kv+ko+c]
                              for c in range(dim//heads)) / math.sqrt(dim//heads)
                          for t in range(pos+1)]
                e = [math.exp(s-max(scores)) for s in scores]
                att.extend(sum(e[t]*cache_v[(layer*seq+t)*kv+ko+c] for t in range(pos+1)) / sum(e)
                           for c in range(dim//heads))
            out = mat(att, offsets[5] + layer*dim*dim, dim)
            x = [a+b for a, b in zip(x, out)]
            z = norm(x, offsets[6] + layer*dim)
            a = mat(z, offsets[7] + layer*dim*hidden, hidden)
            b = mat(z, offsets[9] + layer*dim*hidden, hidden)
            h = [v/(1+math.exp(-v))*w for v, w in zip(a, b)]
            out = mat(h, offsets[8] + layer*hidden*dim, dim)
            x = [a+b for a, b in zip(x, out)]
        results.append((mat(norm(x, offsets[10]), offsets[11], vocab),
                        cache_k.copy(), cache_v.copy()))
    return weights, results


def source():
    weights, results = fixture()
    code = ["fn check() -> bool {", vec("cfg", ["4", "4", "2", "2", "1", "3", "3", "0"], "usize"),
            vec("weights", [repr(v) for v in weights]), """
let mut k: Vec<f64> = Vec::new(); let mut v: Vec<f64> = Vec::new();
let mut i: usize = 0;
while i < 12 { k.push(7.0); v.push(-7.0); i = i + 1; }
"""]
    for pos, (logits, keys, values) in enumerate(results):
        code.append(f"let out = match native_inference::infer_llama2_forward({pos+1}, {pos}, &cfg, &weights, &mut k, &mut v) {{ Some(x) => x, None => {{ return false; }}, }};")
        code.append("if out.len() != 3 { return false; }")
        for name, vals in (("out", logits), ("k", keys), ("v", values)):
            for i, val in enumerate(vals):
                code.append(f"if {name}[{i}] < {val-1e-8:.12f} || {name}[{i}] > {val+1e-8:.12f} {{ return false; }}")
    bad = [[], [0, 4, 2, 2, 1, 3, 3, 0], [4, 0, 2, 2, 1, 3, 3, 0],
           [4, 4, 0, 2, 1, 3, 3, 0], [4, 4, 2, 0, 1, 3, 3, 0],
           [4, 4, 2, 2, 0, 3, 3, 0], [4, 4, 2, 3, 1, 3, 3, 0],
           [4, 4, 2, 2, 3, 3, 3, 0], [4, 4, 2, 4, 1, 3, 3, 0],
           [4, 4, 2, 2, 1, 3, 3, 2], [8193, 4, 2, 2, 1, 3, 3, 0]]
    for cfg in bad:
        code += ["{", vec("bad", [str(v) for v in cfg], "usize"),
                 "if !rejected(&bad, &weights) { return false; }", "}"]
    code += ["let empty: Vec<f64> = Vec::new(); if !rejected(&cfg, &empty) { return false; }", "true }", """
fn rejected(cfg: &Vec<usize>, weights: &Vec<f64>) -> bool {
    let mut k: Vec<f64> = Vec::new(); let mut v: Vec<f64> = Vec::new();
    let mut i: usize = 0;
    while i < 12 { k.push(7.0); v.push(-7.0); i = i + 1; }
    match native_inference::infer_llama2_forward(0, 0, cfg, weights, &mut k, &mut v) {
        Some(_) => { return false; }, None => {},
    }
    i = 0;
    while i < 12 { if k[i] != 7.0 || v[i] != -7.0 { return false; } i = i + 1; }
    true
}
fn main() -> i32 { if check() { 0 } else { 1 } }
"""]
    return "\n".join(code)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mantle-llama-validation-") as tmp:
        root = Path(tmp)
        entry, unit, binary = root / "entry.ub", root / "unit.ub", root / "probe"
        entry.write_text(source())
        unit.write_text(bundle(entry))
        subprocess.run([str(args.compiler.resolve()), str(unit), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print("Llama-2: Python reference, two-layer GQA cache and invalid configurations passed")


if __name__ == "__main__":
    main()
