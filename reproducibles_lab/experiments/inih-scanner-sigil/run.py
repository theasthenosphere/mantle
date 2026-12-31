#!/usr/bin/env python3
"""Differential test of the inih comment/delimiter scanner."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
SOURCE = "reproducibles_lab/experiments/inih-native-differential/ini.c"
LICENSE = "reproducibles_lab/experiments/inih-native-differential/LICENSE.txt"
SEED = "ubeloer_primitives/self_compiler/bootstrap/seeds/rc2.seed"
HASHES = {
    SOURCE: "817eb7cc6c7854dc0e619c6a9c79ec27e46256aeeba1e279f0b7f647d8ca9aba",
    LICENSE: "9ae3b39e83e9158e44b67733baa3bb2d84e80efdcfb14a5820210a42c7abdf7f",
    SEED: "8496df30c6aee917f71a17cd4ddb761a73620c23d771c4fb118b001c862b0299",
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def compare(actual, expected):
    if actual != expected:
        raise ValueError("Sigil and C outputs differ")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mantle", required=True, type=Path)
    parser.add_argument("--work", required=True, type=Path)
    parser.add_argument("--receipt", required=True, type=Path)
    args = parser.parse_args()
    root = args.mantle.resolve()
    for name, expected in HASHES.items():
        if sha((root / name).read_bytes()) != expected:
            raise ValueError(f"unexpected hash: {name}")
    source = (root / SOURCE).read_text()
    match = re.search(r"^static char\* ini_find_chars_or_comment\(.*?^\}", source, re.M | re.S)
    if not match:
        raise ValueError("upstream function missing")
    function = match.group()
    # Compile the unchanged function in both upstream preprocessor modes.
    oracle = """#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include <limits.h>
#include <locale.h>
_Static_assert(CHAR_BIT == 8, "8-bit bytes required");
#define INI_INLINE_COMMENT_PREFIXES ";"
#define INI_ALLOW_INLINE_COMMENTS 1
#define ini_find_chars_or_comment scan_on
""" + function + """
#undef ini_find_chars_or_comment
#undef INI_ALLOW_INLINE_COMMENTS
#define INI_ALLOW_INLINE_COMMENTS 0
#define ini_find_chars_or_comment scan_off
""" + function + """
int main(void) {
    if (!setlocale(LC_CTYPE, "C")) return 1;
    const char *modes[] = {NULL, "", "=", ";:"};
    for (int a = 0; a < 256; ++a)
        for (int b = 0; b < 256; ++b) {
            char s[] = {(char)(unsigned char)a, (char)(unsigned char)b, 0};
            for (int mode = 0; mode < 4; ++mode)
                for (int enabled = 0; enabled < 2; ++enabled) {
                    char *p = enabled ? scan_on(s, modes[mode]) : scan_off(s, modes[mode]);
                    printf("%d %d %d %d %td\\n", a, b, mode, enabled, p - s);
                }
        }
    const unsigned char alphabet[] = {0,9,10,11,12,13,32,35,59,61,58,65,127,128,255,66};
    int state = 12345;
    for (int id = 0; id < 4096; ++id) {
        char s[17] = {0};
        for (int j = 0; j < 16; ++j) {
            state = (state * 25173 + 13849) % 65521;
            s[j] = (char)alphabet[state % 16];
        }
        for (int mode = 0; mode < 4; ++mode)
            for (int enabled = 0; enabled < 2; ++enabled) {
                char *p = enabled ? scan_on(s, modes[mode]) : scan_off(s, modes[mode]);
                printf("L %d %d %d %td\\n", id, mode, enabled, p - s);
            }
    }
    return 0;
}
"""
    with tempfile.TemporaryDirectory(dir=args.work) as tmp:
        tmp = Path(tmp)
        (tmp / "oracle.c").write_text(oracle)
        subprocess.run(["cc", "-std=c11", "-O2", str(tmp / "oracle.c"), "-o", str(tmp / "oracle")], check=True, timeout=120)
        subprocess.run([sys.executable, str(root / "tools/anvil_compile.py"),
                        str(HERE / "scan.sigil"), "-o", str(tmp / "native"),
                        "--compiler", str(root / SEED)], check=True, timeout=120,
                       stdout=subprocess.DEVNULL)
        expected = subprocess.check_output([str(tmp / "oracle")], timeout=120)
        actual = subprocess.check_output([str(tmp / "native")], timeout=120)
        if len(expected.splitlines()) != (256 * 256 + 4096) * 4 * 2:
            raise ValueError("incomplete oracle")
        compare(actual, expected)
        for bad in (b"changed\n" + actual, actual[:-1]):
            try:
                compare(bad, expected)
            except ValueError:
                continue
            raise ValueError("corrupt output accepted")
    receipt = dict(status="pass", checks=(256 * 256 + 4096) * 4 * 2, cases=(256 * 256 + 4096) * 4 * 2, negative_controls=2,
                   source_sha256=HASHES[SOURCE], seed_sha256=HASHES[SEED],
                   sigil_sha256=sha((HERE / "scan.sigil").read_bytes()),
                   output_sha256=sha(actual))
    args.receipt.write_text(json.dumps(receipt, indent=2) + "\n")
    print(f"{receipt['cases']} cases match; 2/2 corruptions rejected")


if __name__ == "__main__":
    main()
