"""Host checks for sparse process-memory variants."""
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.probe_mantleos_bss_reset_guest import memory_variants
from tools.test_mantleos_binary_vertical import validate_elf_admission


def image():
    data = bytearray(0x4000)
    data[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHIQQQ", data, 16, 2, 62, 1, 0x4000080, 64, 0)
    struct.pack_into("<HHH", data, 52, 64, 56, 3)
    struct.pack_into("<IIQQQQQQ", data, 64, 1, 5, 0, 0x4000000, 0, 256, 256, 4096)
    struct.pack_into("<IIQQQQQQ", data, 120, 1, 6, 0x1000, 0x4100000, 0, 0x3000, 0x3000, 4096)
    struct.pack_into("<IIQQQQQQ", data, 176, 4, 4, 256, 0, 0, 36, 36, 4)
    struct.pack_into("<III", data, 256, 8, 16, 1)
    data[268:276] = b"UBELoER\0"
    struct.pack_into("<I", data, 276, 1)
    struct.pack_into("<Q", data, 0x1000, 0x12345678)
    return bytes(data)


class BssResetTests(unittest.TestCase):
    def test_sparse_segments_and_controls(self):
        variants = memory_variants(image())
        self.assertEqual({k: len(v) for k, v in variants.items()},
                         {"clean.elf": 0x1008, "dirty.elf": 0x2008, "badinit.elf": 0x1008})
        for name, data in variants.items():
            validate_elf_admission(data)
            self.assertEqual(struct.unpack_from("<Q", data, 120 + 40)[0], 0x3000)
            self.assertEqual(struct.unpack_from("<Q", data, 120 + 32)[0], len(data) - 0x1000)
        self.assertEqual(struct.unpack_from("<Q", variants["dirty.elf"], 0x2000)[0], 0x1234)
        self.assertNotEqual(variants["clean.elf"][0x1000:0x1008], variants["badinit.elf"][0x1000:0x1008])

    def test_rejects_unexpected_layout_or_nonzero_tail(self):
        for offset in (0x1000, 0x2000, 120 + 32):
            data = bytearray(image())
            data[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                memory_variants(data)
        with self.assertRaises(ValueError):
            memory_variants(image() + b"extra")


if __name__ == "__main__":
    unittest.main()
