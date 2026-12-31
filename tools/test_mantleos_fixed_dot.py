#!/usr/bin/env python3
"""Check the fixed-score oracle and fail-closed extraction contract."""
from pathlib import Path
from types import SimpleNamespace
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.probe_mantleos_fixed_dot_guest import check_extracted, score


class FixedDotTests(unittest.TestCase):
    def test_scores(self):
        self.assertEqual(score((1, 2, 3, 4)), 42)
        self.assertEqual(score((2, 1, 0, 4)), 32)
        self.assertEqual(score((-1, 0, 1, 0)), 2)

    def test_extraction_requires_one_text_function(self):
        text = SimpleNamespace(index=1, sh_flags=6, sh_size=32, sh_addr=4096, name=".text")
        data = SimpleNamespace(index=2, sh_flags=3, sh_size=8, name=".data")
        fn = SimpleNamespace(st_type=2, name="dot4", st_shndx=1, st_value=4100, st_size=8)
        wrong = SimpleNamespace(st_type=2, name="dot4", st_shndx=2, st_value=4100, st_size=8)
        over = SimpleNamespace(st_type=2, name="dot4", st_shndx=1, st_value=4120, st_size=16)
        for sections, functions, valid in (([text], [fn], True),
                                            ([text, data], [fn], False),
                                            ([text], [], False), ([text], [wrong], False),
                                            ([text], [over], False)):
            image = SimpleNamespace(sections=sections, symbols=functions)
            with patch("tools.probe_mantleos_fixed_dot_guest.parse_elf64", return_value=image):
                with patch.object(Path, "read_bytes", return_value=b""):
                    if valid:
                        check_extracted(Path("unused"))
                    else:
                        with self.assertRaises(ValueError):
                            check_extracted(Path("unused"))


if __name__ == "__main__":
    unittest.main()
