"""Bounded architectural and fail-closed checks for x86-64 PAUSE lifting."""
import unittest
from mantle_primitives.self_compiler.mom import ElfLiftError, lift_function_bytes


class PauseLiftTests(unittest.TestCase):
    def test_pause_is_architectural_nop(self):
        code = bytes.fromhex("b8 07 00 00 00 f3 90 83 c0 05 c3")
        fn = lift_function_bytes("pause_case", code, 0, {}, {}, {})
        self.assertTrue(any(op.kind.name == "NOP" for op in fn.microops))

    def test_noncanonical_pause_prefixes_fail_closed(self):
        for raw in ("f3 41 90 c3", "f3 f3 90 c3", "66 f3 90 c3", "64 f3 90 c3"):
            with self.subTest(raw=raw), self.assertRaises(ElfLiftError):
                lift_function_bytes("bad_pause", bytes.fromhex(raw), 0, {}, {}, {})


if __name__ == "__main__":
    unittest.main()
