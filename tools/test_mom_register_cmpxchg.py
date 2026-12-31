#!/usr/bin/env python3
import subprocess
import sys

if __name__ == "__main__":
    raise SystemExit(subprocess.call([sys.executable, "-m", "unittest",
        "ubeloer_primitives.self_compiler.mom.tests.test_register_cmpxchg"]))
