#!/usr/bin/env python3
"""Compare compiled Sigil Q4_K coefficients with pinned DinnerBell C."""
import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
SOURCE_SHA = "0de42a3a78ceb3466b4860252efbd124530bb7e7210f0065bd94d2cf8b6a104b"
SEED_SHA = "8496df30c6aee917f71a17cd4ddb761a73620c23d771c4fb118b001c862b0299"
SEED = "ubeloer_primitives/self_compiler/bootstrap/seeds/rc2.seed"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def extract(text, signature):
    start = text.index(signature)
    opening = text.index("{", start)
    depth = 1
    for pos in range(opening + 1, len(text)):
        depth += (text[pos] == "{") - (text[pos] == "}")
        if depth == 0:
            return text[start:pos + 1]
    raise ValueError("unterminated source function")


def build_oracle(source, work):
    text = source.read_text()
    shim = "#include <stdint.h>\n#include <string.h>\n#define QK_K 256\n"
    for signature in ("static float fp16_to_f32(", "static inline void get_scale_min_k4(",
                      "void dequant_q4_k_block("):
        shim += extract(text, signature) + "\n"
    shim += """
void check_block(const uint8_t *b, uint32_t *sm, float *out) {
    for (int j = 0; j < 8; ++j) {
        uint8_t s, m;
        get_scale_min_k4(j, b + 4, &s, &m);
        sm[j] = ((uint32_t)s << 8) | m;
    }
    dequant_q4_k_block(b, out, 256);
}
"""
    cfile, lib = work / "oracle.c", work / "oracle.so"
    cfile.write_text(shim)
    subprocess.run(["cc", "-std=c11", "-O2", "-ffp-contract=off", "-shared", "-fPIC",
                    str(cfile), "-o", str(lib)], check=True)
    fn = ctypes.CDLL(str(lib)).check_block
    fn.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
    fn.restype = None
    return fn


def block_bytes(case):
    if case == 0:
        data = bytearray(144)
    elif case == 1:
        data = bytearray([255] * 144)
    elif case == 2:
        data = bytearray(range(144))
    else:
        data = bytearray((i * 73 + case * 29 + (i // 7) * 11) & 255 for i in range(144))
    # Finite binary16 values, including subnormals and signed zero.
    halves = (0x3c00, 0x0001, 0x3555, 0x7bff, 0x0400, 0x8000, 0xbc00, 0x0000, 0x83ff)
    data[0:4] = struct.pack("<HH", halves[case % 8], halves[(case // 8 + 3) % 8])
    return data


def reconstruct(data, product, minimum):
    d, dm = struct.unpack_from("<ee", data)
    # Each finite half times a six-bit scale and a four-bit quant is
    # exactly representable in binary32. Round the final subtraction.
    return struct.pack("<f", d * product - dm * minimum)


DRIVER = """
fn main() -> i32 {
    let mut short: Vec<u8> = Vec::new();
    let mut n: usize = 0;
    while n < 143 { short.push(0); n += 1; }
    if q4k_valid(&short, 0) { return 1; }
    short.push(0);
    if !q4k_valid(&short, 0) { return 1; }
    short.push(0);
    if q4k_valid(&short, 0) { return 1; }
    let mut case: usize = 0;
    while case < 259 {
        let mut block: Vec<u8> = Vec::new();
        let mut i: usize = 0;
        while i < 144 {
            let mut v: u8 = ((i * 73 + case * 29 + (i / 7) * 11) & 255) as u8;
            if case == 0 { v = 0; }
            if case == 1 { v = 255; }
            if case == 2 { v = i as u8; }
            block.push(v);
            i += 1;
        }
        if !q4k_valid(&block, 255) || q4k_valid(&block, 256) { return 1; }
        let mut g: usize = 0;
        while g < 8 {
            println!("s {} {} {}", case, g, q4k_scale_min(&block, g));
            g += 1;
        }
        i = 0;
        while i < 256 {
            let c = q4k_coefficients(&block, i);
            println!("v {} {} {} {}", case, i, c >> 32, c & 4294967295u64);
            i += 1;
        }
        case += 1;
    }
    0
}
"""


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mantle", type=Path, required=True)
    parser.add_argument("--source", type=Path, required=True)
    args = parser.parse_args()
    if sys.byteorder != "little":
        raise ValueError("the pinned C source requires a little-endian host")
    seed = args.mantle.resolve() / SEED
    if sha(args.source) != SOURCE_SHA or sha(seed) != SEED_SHA:
        raise ValueError("source or seed checksum mismatch")
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        oracle = build_oracle(args.source, work)
        expected = []
        references = []
        for case in range(259):
            data = block_bytes(case)
            scales = (ctypes.c_uint32 * 8)()
            values = (ctypes.c_float * 256)()
            oracle(ctypes.create_string_buffer(bytes(data)), scales, values)
            references.append((data, scales, values))
            expected.extend(f"s {case} {g} {scales[g]}" for g in range(8))
            for lane in range(256):
                mn = scales[lane // 32] & 255
                # Determine the quant from the upstream scale and packed byte.
                # The independent C dequantizer is checked below as well.
                sc = scales[lane // 32] >> 8
                packed = data[16 + (lane // 64) * 32 + lane % 32]
                q = (packed >> (4 * ((lane // 32) % 2))) & 15
                expected.append(f"v {case} {lane} {sc * q} {mn}")
                if reconstruct(data, sc * q, mn) != struct.pack("<f", values[lane]):
                    raise AssertionError(f"C reconstruction mismatch at {case}:{lane}")
        program, binary = work / "main.sigil", work / "native"
        program.write_text((HERE / "q4k.sigil").read_text() + DRIVER)
        subprocess.run([str(seed), str(program), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        result = subprocess.run([str(binary)], capture_output=True, check=True, timeout=120)
        actual = result.stdout.decode().splitlines()
        if actual != expected:
            for i, (got, want) in enumerate(zip(actual, expected)):
                if got != want:
                    raise AssertionError(f"line {i}: {got!r} != {want!r}")
            raise AssertionError(f"line counts {len(actual)} != {len(expected)}")
        for case, (data, _, values) in enumerate(references):
            start = case * (8 + 256) + 8
            for lane in range(256):
                _, _, _, product, minimum = actual[start + lane].split()
                if reconstruct(data, int(product), int(minimum)) != struct.pack("<f", values[lane]):
                    raise AssertionError(f"compiled coefficient mismatch at {case}:{lane}")
        print(json.dumps({"status": "pass", "blocks": 259, "scale_pairs": 2072,
                          "lanes": 66304, "output_sha256": hashlib.sha256(result.stdout).hexdigest()}))


if __name__ == "__main__":
    main()
