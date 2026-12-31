"""Host checks for size padding and quiet rejection evidence."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.probe_mantleos_exec_size_boundary import LIMIT, quiet_rejection, size_variants
from tools.test_mantleos_elf_admission_recovery import admitted_image


class SizeBoundaryTests(unittest.TestCase):
    def test_exact_sizes_and_unchanged_elf(self):
        image = admitted_image()
        variants = size_variants(image)
        self.assertEqual(len(variants["max.elf"]), LIMIT - 1)
        self.assertEqual(len(variants["over.elf"]), LIMIT)
        self.assertEqual(variants["empty.elf"], b"")
        self.assertEqual(variants["good.elf"], image)
        for name in ("max.elf", "over.elf"):
            self.assertEqual(variants[name][:len(image)], image)
            self.assertFalse(any(variants[name][len(image):]))
        with self.assertRaises(ValueError):
            size_variants(bytes(64))

    def test_quiet_rejection_requires_fresh_shell_and_no_launch(self):
        launch = b"\n> run empty.elf\n"
        good = launch + b"? run empty.elf\n\nRDY>"
        self.assertTrue(quiet_rejection(good, "empty.elf"))
        for bad in (b"? run empty.elf\nRDY>", good + good, good + b"F V=",
                    good.replace(b"RDY>", b""), good.replace(b"empty", b"other"),
                    launch + b"SP E=04000110 X=0000002A K=1\nRDY>"):
            self.assertFalse(quiet_rejection(bad, "empty.elf"))


if __name__ == "__main__":
    unittest.main()
