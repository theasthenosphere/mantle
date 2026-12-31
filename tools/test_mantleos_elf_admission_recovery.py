"""Host checks for structural admission mutations and serial attribution."""
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.probe_mantleos_elf_admission_recovery import CASES, malformed_images, rejection_evidence
from tools.test_mantleos_binary_vertical import validate_elf_admission


def admitted_image():
    image = bytearray(512)
    image[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHIQQQ", image, 16, 2, 62, 1, 0x4000080, 64, 0)
    struct.pack_into("<HHH", image, 52, 64, 56, 3)
    struct.pack_into("<IIQQQQQQ", image, 64, 1, 5, 0, 0x4000000, 0, 256, 256, 4096)
    struct.pack_into("<IIQQQQQQ", image, 120, 1, 6, 0, 0x4100000, 0, 0, 4096, 4096)
    struct.pack_into("<IIQQQQQQ", image, 176, 4, 4, 256, 0, 0, 36, 36, 4)
    struct.pack_into("<III", image, 256, 8, 16, 1)
    image[268:276] = b"UBELoER\0"
    struct.pack_into("<I", image, 276, 1)
    return bytes(image)


class AdmissionRecoveryTests(unittest.TestCase):
    def test_mutations_rejected_with_expected_class(self):
        original = admitted_image()
        validate_elf_admission(original)
        images = list(malformed_images(original))
        self.assertEqual([n for n, _, _ in images], list(CASES))
        self.assertEqual([d for _, _, d in images], [b"ELBAD"] * 7 + [b"NUB"])
        for name, bad, _ in images:
            with self.subTest(name=name), self.assertRaises(ValueError):
                validate_elf_admission(bad)
            self.assertNotEqual(original, bad)
        validate_elf_admission(original)
        with self.assertRaises(ValueError):
            list(malformed_images(bytes(64)))

    def test_rejection_requires_fresh_diagnostic_and_prompt(self):
        launch = b"\n> run note.elf\n"
        for diagnostic in (b"NUB", b"ELBAD"):
            good = launch + b"!" + diagnostic + b"\n? run note.elf\nRDY>"
            self.assertTrue(rejection_evidence(good, "note.elf", diagnostic))
            for bad in (diagnostic + b"\nRDY>", good + good, good + b"F V=",
                        good.replace(b"RDY>", b""), good + b"SP E=04000110",
                        good.replace(b"note.elf", b"other.elf")):
                self.assertFalse(rejection_evidence(bad, "note.elf", diagnostic))


if __name__ == "__main__":
    unittest.main()
