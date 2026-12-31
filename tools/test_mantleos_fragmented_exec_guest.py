"""Host checks for the fragmented executable probe."""
from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.probe_mantleos_fragmented_exec_guest import elf_byte_at, fragment_final_cluster


def disk_image():
    image = bytearray(64 * 512)
    struct.pack_into("<H", image, 11, 512)
    image[13] = 1
    struct.pack_into("<H", image, 14, 1)
    image[16] = 2
    struct.pack_into("<I", image, 36, 1)
    image[510:512] = b"\x55\xaa"
    for table in (512, 1024):
        for cluster, value in ((2, 0xfffffff), (3, 4), (4, 5), (5, 0xfffffff)):
            struct.pack_into("<I", image, table + cluster * 4, value)
    for sector, value in ((4, 1), (5, 2), (6, 42)):
        image[sector * 512:(sector + 1) * 512] = bytes([value]) * 512
    return image


class FragmentedExecTests(unittest.TestCase):
    def test_relocation_preserves_file_and_poisons_contiguous_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            disk = Path(tmp) / "disk"
            before = disk_image()
            disk.write_bytes(before)
            result = fragment_final_cluster(disk, 4, 1536)
            self.assertEqual(result["original_chain"], [3, 4, 5])
            chain = result["fragmented_chain"]
            self.assertGreater(chain[-1], 6)
            after = disk.read_bytes()
            self.assertEqual(after[512:1024], after[1024:1536])
            fat = after[512:1024]
            self.assertEqual(struct.unpack_from("<I", fat, 4 * 4)[0], chain[-1])
            self.assertEqual(struct.unpack_from("<I", fat, chain[-1] * 4)[0], 0xfffffff)
            self.assertEqual(struct.unpack_from("<I", fat, 5 * 4)[0], 0)
            self.assertEqual(after[6 * 512:7 * 512], b"\xa5" * 512)
            end = (3 + (chain[-1] - 2)) * 512
            self.assertEqual(after[end:end + 512], before[6 * 512:7 * 512])

    def test_rejects_bad_geometry_mirrors_cycles_and_short_files(self):
        cases = []
        invalid = disk_image()
        invalid[13] = 3
        cases.append((invalid, 1536))
        mismatch = disk_image()
        mismatch[1024 + 12] ^= 1
        cases.append((mismatch, 1536))
        cycle = disk_image()
        for table in (512, 1024):
            struct.pack_into("<I", cycle, table + 4 * 4, 3)
        cases.append((cycle, 1536))
        cases.append((disk_image(), 512))
        with tempfile.TemporaryDirectory() as tmp:
            disk = Path(tmp) / "disk"
            for image, size in cases:
                with self.subTest(size=size):
                    disk.write_bytes(image)
                    with self.assertRaises(ValueError):
                        fragment_final_cluster(disk, 4, size)
                    self.assertEqual(disk.read_bytes(), image)

    def test_elf_oracle_checks_file_backed_bounds(self):
        image = bytearray(121)
        image[:6] = b"\x7fELF\x02\x01"
        struct.pack_into("<Q", image, 32, 64)
        struct.pack_into("<HH", image, 54, 56, 1)
        struct.pack_into("<IIQQQQQQ", image, 64, 1, 4, 120, 0x4000, 0, 1, 1, 1)
        image[120] = 42
        self.assertEqual(elf_byte_at(image, 0x4000), (42, 120))
        with self.assertRaises(ValueError):
            elf_byte_at(image, 0x4001)
        with self.assertRaises(ValueError):
            elf_byte_at(image[:100], 0x4000)


if __name__ == "__main__":
    unittest.main()
