#!/usr/bin/env python3
"""Run bounded native MOM indirect-call regressions through the proof gate."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

if __name__ == "__main__":
    unittest.main(module="ubeloer_primitives.self_compiler.mom.tests.test_native_indirect")
