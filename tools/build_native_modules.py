#!/usr/bin/env python3
"""Bundle Mantle source modules into a single compilation unit."""
import argparse
from pathlib import Path
import subprocess
import re

ROOT = Path(__file__).resolve().parents[1]
MODULES = {
    "native_system": ["mantle_primitives/native_system/syscalls.ub"],
    "native_numeric": ["mantle_primitives/native_numeric/dinnerbell_round.ub",
                       "mantle_primitives/native_numeric/half.ub",
                       "mantle_primitives/native_numeric/decimal.ub",
                       "mantle_primitives/native_numeric/format_special.ub",
                       "mantle_primitives/native_numeric/format_decimal.ub",
                       "mantle_primitives/native_numeric/format_candidate.ub",
                       "mantle_primitives/native_numeric/format_binary_interval.ub",
                       "mantle_primitives/native_numeric/format_runtime_adapter.ub"],
    "native_inference": ["mantle_primitives/native_inference/inference.ub",
                         "mantle_primitives/native_inference/llama2.ub",
                         "mantle_primitives/native_inference/q8_0.ub"],
    "native_ledger": ["mantle_primitives/native_ledger/sha256.ub",
                      "mantle_primitives/native_ledger/ledger.ub"],
    "native_blocks": ["mantle_primitives/native_blocks/header.ub"],
    "native_merkle": ["mantle_primitives/native_merkle/merkle.ub"],
    "native_crypto": ["mantle_primitives/native_crypto/hmac_hkdf.ub",
                      "mantle_primitives/native_crypto/chacha_poly.ub",
                      "mantle_primitives/native_crypto/rsa_verify.ub",
                      "mantle_primitives/native_crypto/ed25519.ub"],
    "native_transactions": ["mantle_primitives/native_transactions/transfer.ub"],
    "native_chain": ["mantle_primitives/native_chain/state.ub"],
    "native_hashes": ["mantle_primitives/native_hashes/sponge.ub"],
}


def bundle(entry: Path, os_target: bool = False) -> str:
    parts = []
    for name, files in MODULES.items():
        source = "\n".join((ROOT / f).read_text() for f in files)
        # The current compiler resolves module-qualified calls reliably.
        # Qualify sibling calls when embedding standalone source in a module.
        functions = re.findall(r"\bfn\s+(\w+)\s*\(", source)
        pattern = r"(?<![\w:])(?<!fn )\b(" + "|".join(map(re.escape, functions)) + r")(?=\s*\()"
        source = re.sub(pattern, lambda match: name + "::" + match.group(1), source)
        parts.append(f"mod {name} {{\n{source}\n}}\n")
    parts.append(entry.read_text())
    return "\n".join(parts)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("entry", type=Path)
    p.add_argument("--source-out", type=Path, required=True)
    p.add_argument("--os", action="store_true", help="emit native OS-target ELF without an OS SDK")
    p.add_argument("--compiler", type=Path)
    p.add_argument("--binary-out", type=Path)
    a = p.parse_args()
    if bool(a.compiler) != bool(a.binary_out):
        p.error("--compiler and --binary-out must be supplied together")
    a.source_out.write_text(bundle(a.entry, a.os))
    if a.compiler:
        subprocess.run([str(a.compiler.resolve()), str(a.source_out), str(a.binary_out)] + (["--os"] if a.os else []), check=True)


if __name__ == "__main__":
    main()
