#!/usr/bin/env python3
"""Link relocation-bearing objects containing relaxed branches against a C oracle."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from mantle_compile import default_compiler

COMPILER = Path(os.environ.get("MANTLE_TEST_COMPILER", os.environ.get("UBELOER_TEST_COMPILER", default_compiler())))


@unittest.skipUnless(all(shutil.which(tool) for tool in ("cc", "objcopy", "readelf")),
                     "C compiler and binutils required")
class RelocationBranches(unittest.TestCase):
    def test_external_calls_across_relaxed_branches(self):
        source = '''
extern "C" fn ext_a(x: i64) -> i64;
extern "C" fn ext_b(x: i64) -> i64;
fn probe(x: i64) -> i64 {
    let mut y: i64 = 0;
    if x < 0 {
        y = ext_a(x) + 11;
    } else {
        if x % 3 == 0 { y = ext_b(x) + 17; }
        else { y = ext_a(x) - 5; }
    }
    ext_a(y) + ext_b(x)
}
fn main() -> i32 { 0 }
'''
        oracle = r'''
#include <stdint.h>
int64_t ext_a(int64_t x) { return 3*x + 7; }
int64_t ext_b(int64_t x) { return x - 4; }
extern int64_t probe(int64_t);
int main(void) {
    for (int64_t x = -100; x <= 100; ++x) {
        int64_t y = x < 0 ? ext_a(x) + 11 :
                    x % 3 == 0 ? ext_b(x) + 17 : ext_a(x) - 5;
        if (probe(x) != ext_a(y) + ext_b(x)) return 1;
    }
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "probe.ub").write_text(source)
            (d / "oracle.c").write_text(oracle)
            subprocess.run([str(COMPILER), str(d / "probe.ub"), str(d / "probe.o")],
                           check=True, capture_output=True, timeout=30)
            relocations = subprocess.check_output(["readelf", "-rW", str(d / "probe.o")], text=True)
            self.assertIn("ext_a", relocations)
            self.assertIn("ext_b", relocations)
            subprocess.run(["objcopy", "--redefine-sym", "main=ubeloer_main",
                            str(d / "probe.o"), str(d / "linked.o")], check=True)
            subprocess.run(["cc", "-no-pie", "-Wl,-z,noexecstack", str(d / "oracle.c"),
                            str(d / "linked.o"), "-o", str(d / "oracle")], check=True)
            subprocess.run([str(d / "oracle")], check=True, timeout=10)


if __name__ == "__main__":
    unittest.main()
