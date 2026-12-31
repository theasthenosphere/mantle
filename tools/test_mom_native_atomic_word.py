#!/usr/bin/env python3
"""Run native MOM word-atomic regression tests."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
if __name__ == "__main__":
    unittest.main(module="ubeloer_primitives.self_compiler.mom.tests.test_native_atomic_word")
