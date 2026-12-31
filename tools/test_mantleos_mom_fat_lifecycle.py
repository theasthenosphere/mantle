"""Host checks for the MOM FAT lifecycle probe's evidence boundaries."""
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.probe_mantleos_fat_exec_guest import launch_evidence, rejection_evidence
from tools.probe_mantleos_mom_fat_lifecycle_guest import (
    fault_target, malformed_elf, verify_serial_faults,
)


class LifecycleTests(unittest.TestCase):
    def test_malformed_elf_changes_magic_only(self):
        original = b"\x7fELF" + bytes(range(64))
        bad = malformed_elf(original)
        self.assertEqual(bad, b"BAD!" + original[4:])
        for data in (b"", b"BAD!" + bytes(64), b"\x7fELF"):
            with self.subTest(data=data), self.assertRaises(ValueError):
                malformed_elf(data)

    def test_fault_sector_must_be_distinct_and_contain_elf(self):
        with tempfile.TemporaryDirectory() as tmp:
            disk = Path(tmp) / "disk"
            disk.write_bytes(bytes(512) + b"\x7fELF" + bytes(508))
            with patch("tools.probe_mantleos_mom_fat_lifecycle_guest.fat32_first_sector",
                       side_effect=(1, 2, 3, 4)):
                self.assertEqual(fault_target(disk), 1)
            with patch("tools.probe_mantleos_mom_fat_lifecycle_guest.fat32_first_sector",
                       side_effect=(1, 2, 1, 4)), self.assertRaisesRegex(ValueError, "overlaps"):
                fault_target(disk)
            with patch("tools.probe_mantleos_mom_fat_lifecycle_guest.fat32_first_sector",
                       side_effect=(2, 3, 4, 5)), self.assertRaisesRegex(ValueError, "ELF header"):
                fault_target(disk)

    def test_whole_serial_rejects_faults_outside_launch_slices(self):
        launch = b"\n> run alt.elf\n!" + (43).to_bytes(8, "little") + b".SP E=04000110 X=0000002B K=1\n"
        self.assertTrue(launch_evidence(launch, "alt.elf", (43).to_bytes(8, "little"), 0x4000110))
        with tempfile.TemporaryDirectory() as tmp:
            serial = Path(tmp) / "serial.log"
            serial.write_bytes(b"boot\n" + launch + b"RDY>\n")
            verify_serial_faults(serial)
            for data in (b"F V=06\n" + launch, launch + b"F V=0",
                         launch + b"RDY>\nF V=0E\n"):
                with self.subTest(data=data):
                    serial.write_bytes(data)
                    with self.assertRaisesRegex(ValueError, "complete guest serial"):
                        verify_serial_faults(serial)

    def test_rejection_and_success_evidence_are_disjoint(self):
        launch = b"\n> run alt.elf\n"
        failure = launch + b"!EF 00000001\nIOERR\n\nRDY>"
        self.assertTrue(rejection_evidence(failure, "alt.elf", b"IOERR"))
        self.assertFalse(rejection_evidence(failure, "ok.elf", b"IOERR"))
        self.assertFalse(rejection_evidence(failure + b"F V=", "alt.elf", b"IOERR"))
        self.assertFalse(launch_evidence(failure, "alt.elf", (43).to_bytes(8, "little"), 0x4000110))
        payload = (43).to_bytes(8, "little")
        success = launch + b"!" + payload + b".SP E=04000110 X=0000002B K=1\n"
        self.assertTrue(launch_evidence(success, "alt.elf", payload, 0x4000110))
        self.assertFalse(rejection_evidence(success, "alt.elf", b"IOERR"))
        self.assertFalse(launch_evidence(success + success, "alt.elf", payload, 0x4000110))


if __name__ == "__main__":
    unittest.main()
