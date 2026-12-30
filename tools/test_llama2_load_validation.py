#!/usr/bin/env python3
"""Check Llama binary loading against Python f32 decoding and bad layouts."""
import argparse
from pathlib import Path
import struct
import subprocess
import tempfile

from build_native_modules import bundle
from test_native_modules import vec


def fixture(shared):
    dim, hidden, layers, heads, kv, vocab, seq = 4, 4, 1, 2, 1, 3, 3
    base_count = vocab*dim + 2*layers*dim + 2*layers*dim*dim + 2*layers*dim*(dim//heads*kv) + 3*layers*dim*hidden + dim
    base = [(i*7 % 31 - 15)/8 for i in range(base_count)]
    freq = [0.25] * (seq * (dim//heads))
    classifier = [(i*3 % 11 - 5)/4 for i in range(vocab*dim)]
    header = struct.pack("<7i", dim, hidden, layers, heads, kv, vocab if shared else -vocab, seq)
    floats = base + freq + ([] if shared else classifier)
    blob = header + struct.pack(f"<{len(floats)}f", *floats)
    expected = base + ([] if shared else classifier)
    return blob, expected


def source():
    checks = []
    for shared in (1, 0):
        blob, expected = fixture(shared)
        body = ["{", vec("blob", [str(v) for v in blob], "u8"),
                f"let cfg = match native_inference::infer_llama2_parse_config(&blob) {{ Some(v) => v, None => {{ return false; }}, }};",
                f"if cfg.len() != 8 || cfg[5] != 3 || cfg[7] != {shared} {{ return false; }}",
                "match native_inference::infer_llama2_load_weights(&blob, &cfg) {",
                "Some(w) => {", f"if w.len() != {len(expected)} {{ return false; }}"]
        body.extend(f"if w[{i}] != {v!r} {{ return false; }}" for i, v in enumerate(expected))
        body += ["}, None => { return false; }, }", "}"]
        checks.append("\n".join(body))
    bad_headers = [(4, 4, 1, 0, 1, 3, 3), (4, 4, 1, 2, 0, 3, 3),
                   (4, 4, 1, 2, 1, -(1 << 31), 3), (4, 4, 1, 2, 1, 131073, 3),
                   (4, 4, 1, 3, 1, 3, 3), (4, 4, 1, 4, 1, 3, 3)]
    for header in bad_headers:
        checks.append("{\n" + vec("bad", [str(v) for v in struct.pack("<7i", *header)], "u8") +
                      "\nif native_inference::infer_llama2_parse_config(&bad).is_some() { return false; }\n}")
    invalid = [[], [4, 4, 1, 0, 1, 3, 3, 1], [4, 4, 1, 2, 0, 3, 3, 1],
               [4, 4, 1, 3, 1, 3, 3, 1], [4, 4, 1, 4, 1, 3, 3, 1],
               [4, 4, 1, 2, 1, 3, 3, 2], [8193, 4, 1, 2, 1, 3, 3, 1]]
    for cfg in invalid:
        checks.append("{\n" + vec("cfg", [str(v) for v in cfg], "usize") +
                      "\nif native_inference::infer_llama2_load_weights(&empty, &cfg).is_some() { return false; }\n}")
    blob, _ = fixture(0)
    corrupt = bytearray(blob)
    corrupt[28:32] = struct.pack("<I", 0x7f800000)
    classifier_bad = bytearray(blob)
    classifier_bad[-4:] = struct.pack("<I", 0x7fc00000)
    return "fn check() -> bool {\nlet empty: Vec<u8> = Vec::new();\n" + "\n".join(checks) + "\n" + \
        vec("cfg", ["4", "4", "1", "2", "1", "3", "3", "0"], "usize") + "\n" + \
        vec("bad", [str(v) for v in corrupt], "u8") + "\n" + \
        vec("truncated", [str(v) for v in blob[:-1]], "u8") + "\n" + \
        vec("classifier_bad", [str(v) for v in classifier_bad], "u8") + """
if native_inference::infer_llama2_load_weights(&empty, &cfg).is_some() ||
   native_inference::infer_llama2_load_weights(&bad, &cfg).is_some() ||
   native_inference::infer_llama2_load_weights(&truncated, &cfg).is_some() ||
   native_inference::infer_llama2_load_weights(&classifier_bad, &cfg).is_some() { return false; }
true
}
fn main() -> i32 { if check() { 0 } else { 1 } }
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mantle-loader-") as tmp:
        root = Path(tmp)
        entry, unit, binary = root / "entry.ub", root / "unit.ub", root / "probe"
        entry.write_text(source())
        unit.write_text(bundle(entry))
        subprocess.run([str(args.compiler.resolve()), str(unit), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print("Llama loader: shared/unshared Python f32 oracle and invalid layouts passed")


if __name__ == "__main__":
    main()
