#!/usr/bin/env python3
"""Run native startup and fallthrough optimization regression tests."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

if __name__ == "__main__":
    unittest.main(module=None, argv=[
        sys.argv[0],
        "mantle_primitives.self_compiler.mom.tests.test_native_fallthrough",
        "mantle_primitives.self_compiler.mom.tests.test_native_start_constants",
        "mantle_primitives.self_compiler.mom.tests.test_xadd_register_lift",
        "mantle_primitives.self_compiler.mom.tests.test_native_virtual_load_reuse",
    ])
