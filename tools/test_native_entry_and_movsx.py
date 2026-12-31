#!/usr/bin/env python3
"""Run native entry-alignment and MOVSX16 regression tests."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

if __name__ == "__main__":
    unittest.main(module=None, argv=[
        sys.argv[0],
        "mantle_primitives.self_compiler.mom.tests.test_pause_lift",
        "mantle_primitives.self_compiler.mom.tests.test_operand_nop_lift",
        "mantle_primitives.self_compiler.mom.tests.test_movsx16_register_lift",
        "mantle_primitives.self_compiler.mom.tests.test_native_entry_alignment",
    ])
