#!/usr/bin/env python3
import subprocess
import sys

if __name__ == "__main__":
    raise SystemExit(subprocess.call([sys.executable, "-m", "unittest", "discover",
        "-s", "reproducibles_lab/experiments/elf-strip-debug", "-p", "test_strip.py"]))
