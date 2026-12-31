#!/usr/bin/env python3
import argparse
import hashlib
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
SHA = "05420ba41c0e8035f20501b6af4b4f19f0b8d005afde9c31eb716adb3e3df066"

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--mantle", type=Path, required=True)
    args = p.parse_args()
    root = args.mantle.resolve()
    source = (HERE / "upstream-base64.c").read_bytes()
    if hashlib.sha256(source).hexdigest() != SHA:
        raise ValueError("upstream source changed")
    s = source.decode()
    table = s[s.index("static const char base64["):s.index("/**", s.index("static const char base64["))]
    fn = s[s.index("size_t base64_encode ("):s.index("/**", s.index("size_t base64_encode ("))]
    wrapper = """
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
""" + table + fn + """
static void emit(int v, int n) {
    uint8_t b[] = {v >> 16, v >> 8, v};
    char out[5];
    size_t len = base64_encode(b, n, out, sizeof out);
    if (len != 4) __builtin_trap();
    printf("%d %d %d %d %d %d\\n", n, v, out[0], out[1], out[2], out[3]);
}
int main(void) {
    for (int i=0;i<256;i++) emit(i*65536,1);
    for (int i=0;i<65536;i++) emit(i*256,2);
    for (int i=0;i<4096;i++) emit((i*4093)&16777215,3);
}
"""
    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        (d / "oracle.c").write_text(wrapper)
        subprocess.run(["cc", "-std=c11", "-O2", str(d/"oracle.c"), "-o", str(d/"oracle")], check=True)
        subprocess.run(["python3", str(root/"tools/anvil_compile.py"), str(HERE/"encode.sigil"),
                        "-o", str(d/"native"), "--compiler",
                        str(root/"ubeloer_primitives/self_compiler/bootstrap/seeds/rc2.seed")], check=True)
        a = subprocess.check_output([str(d/"oracle")])
        b = subprocess.check_output([str(d/"native")])
        if len(a.splitlines()) != 69888 or a != b:
            raise ValueError("differential mismatch")
        if a == b[:-1]:
            raise ValueError("truncation accepted")
        print("69888/69888 match; sha256", hashlib.sha256(b).hexdigest())
if __name__ == "__main__":
    main()
