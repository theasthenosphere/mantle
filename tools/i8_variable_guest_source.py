"""Generate bounded, freestanding exact-length SHA and variable model code."""
from pathlib import Path

from tools.i8_sha256_40_guest_source import native_sha_unit
from tools.test_i8_checked_network import native_unit

ROOT = Path(__file__).resolve().parents[1]
MODEL = ROOT / "tools/fixtures/mantleos_i8_variable_network.ub"


def sha_unit():
    source = native_sha_unit().replace("mod native_ledger {", "mod native_variable_sha {")
    source = source.replace("verify_sha256_40(", "verify_sha256_variable(")
    start, end = source.index("let mut w0:"), source.index("let mut aa:")
    setup = ["let len: u64 = m4 >> 56u64;",
             "if len < 14u64 || len > 34u64 { return false; }"]
    for i in range(10):
        parts = []
        for j in range(4):
            pos = 4*i+j
            # The length tag occupies byte 39, outside the accepted message.
            byte = f"if len > {pos}u64 {{ ((m{pos//8} >> {(pos%8)*8}) & 255u64) as u32 }} else {{ if len == {pos}u64 {{ 128u32 }} else {{ 0u32 }} }}"
            setup.append(f"let p{i}_{j}: u32 = {{ {byte} }};")
            parts.append(f"(p{i}_{j} << {(3-j)*8})")
        setup.append(f"let mut w{i}: u32 = " + " | ".join(parts) + ";")
    for i in range(10, 15):
        setup.append(f"let mut w{i}: u32 = 0u32;")
    setup.append("let mut w15: u32 = (len * 8u64) as u32;")
    return source[:start] + "\n".join(setup) + "\n" + source[end:]


def guest_unit():
    source = native_unit()
    if not source.endswith("\n}\n"):
        raise ValueError("native model module layout changed")
    source = source.removesuffix("\n}\n") + "\n" + MODEL.read_text() + "\n}\n"
    return sha_unit() + source + "fn main() -> i32 { 0 }\n"


def tagged_words(blob):
    if not 14 <= len(blob) <= 34:
        raise ValueError("model byte length outside 14..34")
    padded = blob.ljust(40, bytes(1))
    words = [int.from_bytes(padded[i:i+8], "little") for i in range(0, 40, 8)]
    words[4] |= len(blob) << 56
    return words
