#!/usr/bin/env python3
"""Compare a two-layer packed Q8 GQA decoder to an independent Python model."""
import argparse
import math
from pathlib import Path
import struct
import subprocess
import tempfile

from build_native_modules import bundle

DIM, HIDDEN, LAYERS, HEADS, KV_HEADS, VOCAB, SEQ = 32, 32, 2, 4, 2, 4, 3
HEAD = DIM // HEADS
KV = HEAD * KV_HEADS


def model_weights():
    sizes = (VOCAB * DIM, LAYERS * DIM, LAYERS * DIM * DIM,
             LAYERS * DIM * KV, LAYERS * DIM * KV, LAYERS * DIM * DIM,
             LAYERS * DIM, LAYERS * DIM * HIDDEN, LAYERS * HIDDEN * DIM,
             LAYERS * DIM * HIDDEN, DIM, VOCAB * DIM)
    offsets, weights = [], []
    for section, size in enumerate(sizes):
        offsets.append(len(weights))
        for j in range(size):
            i = len(weights)
            value = ((i * 73 + (i // 11) * 19 + 13) % 257 - 128) / 128
            if section in (1, 6, 10):
                value = 1 + (j % 7) / 32
            weights.append(value)
    return offsets, weights


def quantize(block):
    scale = struct.unpack("<e", struct.pack("<e", max(map(abs, block)) / 127))[0]
    inv = 1 / scale if scale else 0
    codes = [max(-127, min(127, int(abs(v * inv) + 0.5) * (-1 if v < 0 else 1)))
             for v in block]
    return scale, codes


def reference():
    offsets, w = model_weights()
    keys, values = [0.] * (LAYERS * SEQ * KV), [0.] * (LAYERS * SEQ * KV)

    def norm(x, off):
        factor = 1 / math.sqrt(sum(v * v for v in x) / len(x) + 1e-5)
        return [w[off + i] * (v * factor) for i, v in enumerate(x)]

    def project(x, off, rows):
        activation = [quantize(x[i:i+32]) for i in range(0, len(x), 32)]
        result = []
        for row in range(rows):
            total = 0.
            for b, (dx, cx) in enumerate(activation):
                start = off + row * len(x) + b * 32
                dw, cw = quantize(w[start:start+32])
                total += (dw * dx) * sum(a * b for a, b in zip(cw, cx))
            result.append(total)
        return result

    def rope(x, pos):
        x = list(x)
        for base in range(0, len(x), HEAD):
            for j in range(0, HEAD, 2):
                angle = pos / (10000 ** (j / HEAD))
                a, b = x[base+j:base+j+2]
                x[base+j] = a * math.cos(angle) - b * math.sin(angle)
                x[base+j+1] = a * math.sin(angle) + b * math.cos(angle)
        return x

    outputs = []
    for pos, token in enumerate((1, 3, 0)):
        x = w[token*DIM:(token+1)*DIM]
        for layer in range(LAYERS):
            z = norm(x, offsets[1] + layer * DIM)
            q = rope(project(z, offsets[2] + layer * DIM * DIM, DIM), pos)
            k = rope(project(z, offsets[3] + layer * DIM * KV, KV), pos)
            v = project(z, offsets[4] + layer * DIM * KV, KV)
            at = (layer * SEQ + pos) * KV
            keys[at:at+KV], values[at:at+KV] = k, v
            attention = []
            for h in range(HEADS):
                kh = (h // (HEADS // KV_HEADS)) * HEAD
                scores = [sum(q[h*HEAD+c] * keys[(layer*SEQ+t)*KV+kh+c]
                              for c in range(HEAD)) / math.sqrt(HEAD)
                          for t in range(pos+1)]
                probs = [math.exp(s-max(scores)) for s in scores]
                attention.extend(sum(probs[t] * values[(layer*SEQ+t)*KV+kh+c]
                                     for t in range(pos+1)) / sum(probs) for c in range(HEAD))
            out = project(attention, offsets[5] + layer * DIM * DIM, DIM)
            x = [a+b for a, b in zip(x, out)]
            z = norm(x, offsets[6] + layer * DIM)
            a = project(z, offsets[7] + layer * DIM * HIDDEN, HIDDEN)
            b = project(z, offsets[9] + layer * DIM * HIDDEN, HIDDEN)
            hidden = [(v / (1 + math.exp(-v))) * u for v, u in zip(a, b)]
            out = project(hidden, offsets[8] + layer * HIDDEN * DIM, DIM)
            x = [a+b for a, b in zip(x, out)]
        logits = project(norm(x, offsets[10]), offsets[11], VOCAB)
        outputs.append((logits, keys.copy(), values.copy()))
    return outputs


def source():
    offsets, weights = model_weights()
    code = ["""fn check() -> bool {
let mut cfg: Vec<usize> = Vec::new();
cfg.push(32); cfg.push(32); cfg.push(2); cfg.push(4);
cfg.push(2); cfg.push(4); cfg.push(3); cfg.push(0);
let mut weights: Vec<f64> = Vec::new();
let mut i: usize = 0;
while i < @N@ {
    weights.push((((i * 73 + (i / 11) * 19 + 13) % 257) as f64 - 128.0) / 128.0);
    i = i + 1;
}
""".replace("@N@", str(len(weights)))]
    for section, count in ((1, LAYERS*DIM), (6, LAYERS*DIM), (10, DIM)):
        code.append(f"i = 0; while i < {count} {{ weights[{offsets[section]}+i] = 1.0 + ((i % 7) as f64) / 32.0; i = i + 1; }}")
    code.append("""
let mut q8 = match native_inference::infer_llama2_quantize_q8_0(&cfg, &weights) {
    Some(v) => v, None => { return false; },
};
let mut k: Vec<f64> = Vec::new(); let mut v: Vec<f64> = Vec::new();
i = 0; while i < 96 { k.push(0.0); v.push(0.0); i = i + 1; }
""")
    for pos, (token, (logits, keys, values)) in enumerate(zip((1, 3, 0), reference())):
        code.append(f"""{{ let logits = match native_inference::infer_llama2_forward_q8_0({token}, {pos}, &cfg, &weights, &q8, &mut k, &mut v) {{
    Some(x) => x, None => {{ return false; }},
}};
if logits.len() != 4 {{ return false; }}""")
        for name, expected in (("logits", logits), ("k", keys), ("v", values)):
            for i, value in enumerate(expected):
                code.append(f"{{ let err: f64 = {name}[{i}] - ({value:.17f}); "
                            "if err != err || err < -0.000000001 || err > 0.000000001 { return false; } }")
        code.append("}")
    code.append("""
// A corrupt final projection must not commit any layer's staged KV rows.
i = 0; while i < k.len() { k[i] = 7.0; v[i] = -7.0; i = i + 1; }
let last: usize = q8.len() - 34;
q8[last] = 0u8; q8[last + 1] = 124u8;
if native_inference::infer_llama2_forward_q8_0(1, 1, &cfg, &weights, &q8, &mut k, &mut v).is_some() { return false; }
i = 0; while i < k.len() { if k[i] != 7.0 || v[i] != -7.0 { return false; } i = i + 1; }
true }
fn main() -> i32 { if check() { 0 } else { 1 } }
""")
    return "\n".join(code)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compiler", type=Path, required=True)
    a = p.parse_args()
    with tempfile.TemporaryDirectory(prefix="mantle-q8-gqa-") as td:
        root = Path(td)
        entry, unit, binary = root / "entry.ub", root / "unit.ub", root / "probe"
        entry.write_text(source())
        unit.write_text(bundle(entry))
        subprocess.run([str(a.compiler.resolve()), str(unit), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print("Q8 GQA: two-layer Python quantized model, logits and all KV entries passed")


if __name__ == "__main__":
    main()
