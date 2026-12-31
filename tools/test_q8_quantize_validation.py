#!/usr/bin/env python3
"""Check complete Q8 decoder quantization against an independent byte oracle."""
import argparse
from pathlib import Path
import struct
import subprocess
import tempfile

from build_native_modules import bundle
from test_native_modules import vec


def expected():
    weights = [((i * 17 % 37) - 18) / 16 for i in range(6336)]
    # Independent offsets for the one-layer GQA fixture, in packed matrix order.
    spans = ((128, 1152), (1152, 1664), (1664, 2176), (2176, 3200),
             (3232, 4256), (4256, 5280), (5280, 6304), (0, 96))
    output = bytearray()
    for start, end in spans:
        for offset in range(start, end, 32):
            block = weights[offset:offset + 32]
            scale_bytes = struct.pack("<e", max(map(abs, block)) / 127)
            scale = struct.unpack("<e", scale_bytes)[0]
            output.extend(scale_bytes)
            for value in block:
                magnitude = int(abs(value) / scale + 0.5) if scale else 0
                code = min(127, magnitude) * (-1 if value < 0 else 1)
                output.append(code & 255)
    return output


def source():
    packed = expected()
    bad = [[], [32, 32, 1, 2, 1, 3, 0, 1], [32, 32, 1, 3, 1, 3, 3, 1],
           [32, 32, 1, 2, 3, 3, 3, 1], [32, 32, 1, 2, 1, 3, 3, 2],
           [18446744073709551615, 32, 1, 2, 1, 3, 3, 1],
           [32, 32, 129, 2, 1, 3, 3, 1]]
    checks = []
    for cfg in bad:
        checks += ["{", vec("bad", [str(v) for v in cfg], "usize"),
                   "if native_inference::infer_llama2_quantize_q8_0(&bad, &weights).is_some() { return false; }", "}"]
    return "fn check() -> bool {\n" + vec("cfg", ["32", "32", "1", "2", "1", "3", "3", "1"], "usize") + f"""
let mut weights: Vec<f64> = Vec::new();
let mut i: usize = 0;
while i < 6336 {{ weights.push((((i * 17) % 37) as f64 - 18.0) / 16.0); i = i + 1; }}
let encoded = "{packed.hex()}";
let hex = encoded.as_bytes();
let output = match native_inference::infer_llama2_quantize_q8_0(&cfg, &weights) {{
    Some(v) => v, None => {{ return false; }},
}};
if output.len() != {len(packed)} {{ return false; }}
i = 0;
while i < output.len() {{
    let hi: u8 = nibble(hex[2*i]);
    let lo: u8 = nibble(hex[2*i+1]);
    if output[i] != hi * 16u8 + lo {{ return false; }}
    i = i + 1;
}}
""" + "\n".join(checks) + """
weights.push(0.0);
if native_inference::infer_llama2_quantize_q8_0(&cfg, &weights).is_some() { return false; }
weights.pop();
weights[128] = 0.0 / 0.0;
if native_inference::infer_llama2_quantize_q8_0(&cfg, &weights).is_some() { return false; }
true
}
fn nibble(b: u8) -> u8 {
    if b >= 97u8 { b - 87u8 } else { b - 48u8 }
}
fn main() -> i32 { if check() { 0 } else { 1 } }
"""


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compiler", type=Path, required=True)
    a = p.parse_args()
    with tempfile.TemporaryDirectory(prefix="mantle-q8-quantize-") as td:
        root = Path(td)
        entry, unit, binary = root / "entry.ub", root / "unit.ub", root / "probe"
        entry.write_text(source())
        unit.write_text(bundle(entry))
        subprocess.run([str(a.compiler.resolve()), str(unit), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print("Q8 decoder quantization: exact Python byte oracle and invalid layouts passed")


if __name__ == "__main__":
    main()
