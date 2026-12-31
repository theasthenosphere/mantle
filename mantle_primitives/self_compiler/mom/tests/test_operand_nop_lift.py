"""Bounded operand-size NOP and unsupported prefixed forms."""
import unittest
from mantle_primitives.self_compiler.mom import ElfLiftError, lift_function_bytes


class OperandNopTests(unittest.TestCase):
    def test_operand_size_nop(self):
        fn = lift_function_bytes("nop", bytes.fromhex("66 90 c3"), 0, {}, {}, {})
        self.assertEqual([op.kind.name for op in fn.microops], ["NOP", "RET"])

    def test_prefixed_forms_fail_closed(self):
        for raw in ("66 f3 90 c3", "66 2e 90 c3", "66 41 90 c3"):
            with self.subTest(raw=raw), self.assertRaises(ElfLiftError):
                lift_function_bytes("bad_nop", bytes.fromhex(raw), 0, {}, {}, {})


if __name__ == "__main__":
    unittest.main()
