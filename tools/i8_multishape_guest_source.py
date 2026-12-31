"""Build bounded 32/40-byte model and SHA routines for the freestanding guest."""
from pathlib import Path
import re

from tools.i8_sha256_40_guest_source import native_sha_unit
from tools.test_i8_checked_network import native_unit

ROOT = Path(__file__).resolve().parents[1]
COMPACT = ROOT / "tools/fixtures/mantleos_i8_compact_network.ub"


def sha32_unit():
    # SHA-256's single-block padding for exactly 32 bytes. The compression
    # rounds and constants are identical to the independently checked 40-byte
    # specialization. The fifth input word is unused.
    source = native_sha_unit().replace("mod native_ledger {", "mod native_sha32 {")
    source = source.replace("verify_sha256_40(", "verify_sha256_32(")
    source, n = re.subn(r"let mut w8: u32 = .*?;\nlet mut w10: u32 = 2147483648u32;",
                        "let mut w8: u32 = 2147483648u32;\nlet mut w9: u32 = 0u32;\nlet mut w10: u32 = 0u32;",
                        source, count=1, flags=re.S)
    if n != 1 or source.count("let mut w15: u32 = 320u32;") != 1:
        raise ValueError("SHA specialization layout changed")
    return source.replace("let mut w15: u32 = 320u32;", "let mut w15: u32 = 256u32;")


def model_unit():
    source = native_unit()
    if not source.endswith("\n}\n"):
        raise ValueError("native model module layout changed")
    return source.removesuffix("\n}\n") + "\n" + COMPACT.read_text() + "\n}\n"


def guest_unit():
    return native_sha_unit() + sha32_unit() + model_unit() + "fn main() -> i32 { 0 }\n"
