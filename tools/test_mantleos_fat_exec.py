#!/usr/bin/env python3
"""Check FAT execution evidence attribution without booting QEMU."""
from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.probe_mantleos_fat_exec_guest import (CASES, fat32_first_sector, launch_evidence, oracle, rejection_evidence,
                                            write_read_fault_config)


class FatExecTests(unittest.TestCase):
    def test_exact_launch_and_payload_are_required(self):
        payload = oracle(CASES[0][1]).to_bytes(8, "little")
        entry = 0x4000110
        value = int.from_bytes(payload, "little") & 0xffffffff
        prefix = b"\n> run app.elf\n"
        exit_line = f"SP E={entry:08X} X={value:08X} K=1\n".encode()
        good = prefix + payload + b"." + exit_line
        self.assertTrue(launch_evidence(good, "app.elf", payload, entry))
        self.assertTrue(launch_evidence(prefix + b".!." + payload + b"!.." + exit_line,
                                        "app.elf", payload, entry))
        for bad in (good.replace(b"app.elf", b"alt.elf"),
                    good.replace(payload, payload[:-1], 1),
                    good.replace(payload, payload[::-1], 1),
                    good.replace(exit_line, exit_line.replace(b"04000110", b"04000120")),
                    good.replace(exit_line, exit_line.replace(b"K=1", b"K=0")),
                    good + good, good + b"F V=06\n", prefix + payload + b"\n" + exit_line,
                    prefix + b"bad" + payload + exit_line):
            self.assertFalse(launch_evidence(bad, "app.elf", payload, entry))

    def test_rejection_requires_fresh_failure_and_recovered_shell(self):
        good = b"\n> run bad.elf\nELBAD\n? run bad.elf\n\nRDY>"
        self.assertTrue(rejection_evidence(good, "bad.elf"))
        for bad in (good.replace(b"bad.elf", b"app.elf"),
                    good.replace(b"ELBAD", b"NUB"),
                    good.replace(b"ELBAD", b"fakeELBAD"),
                    good.replace(b"RDY>", b""),
                    good.replace(b"ELBAD", b"SP E=04000110 X=00000000 K=1\nELBAD"),
                    good + b"F V=06\n", good + good, b"ELBAD\nRDY>" + good.split(b"ELBAD")[0]):
            self.assertFalse(rejection_evidence(bad, "bad.elf"))

    def test_read_error_requires_the_named_failed_launch(self):
        good = b"\n> run alt.elf\nEF 00000441\nIOERR\n? run alt.elf\n\nRDY>"
        self.assertTrue(rejection_evidence(good, "alt.elf", b"IOERR"))
        self.assertTrue(rejection_evidence(good.replace(b"EF 00000441\n", b""),
                                           "alt.elf", b"IOERR"))
        for bad in (good.replace(b"alt.elf", b"app.elf"), good.replace(b"IOERR", b"ELBAD"),
                    good.replace(b"00000441", b"garbage"), good + b"SP E=123",
                    good.replace(b"RDY>", b""), good + b"F V=06\n"):
            self.assertFalse(rejection_evidence(bad, "alt.elf", b"IOERR"))

    def test_fat_target_and_fault_configuration(self):
        with tempfile.TemporaryDirectory() as tmp:
            image = Path(tmp) / "disk.img"
            raw = bytearray(8 * 512)
            raw[510:512] = bytes((0x55, 0xaa))
            struct.pack_into("<H", raw, 11, 512)
            raw[13] = 1
            struct.pack_into("<H", raw, 14, 1)
            raw[16] = 1
            struct.pack_into("<I", raw, 36, 1)
            struct.pack_into("<I", raw, 44, 2)
            raw[1024:1035] = b"ALT     ELF"
            raw[1035] = 0x20
            struct.pack_into("<H", raw, 1050, 3)
            image.write_bytes(raw)
            self.assertEqual(fat32_first_sector(image, b"ALT     ELF"), 3)
            with self.assertRaises(ValueError):
                fat32_first_sector(image, b"BAD     ELF")
            struct.pack_into("<H", raw, 1050, 100)
            image.write_bytes(raw)
            with self.assertRaises(ValueError):
                fat32_first_sector(image, b"ALT     ELF")
            config = Path(tmp) / "fault.conf"
            write_read_fault_config(config, 3)
            self.assertIn('sector = "3"', config.read_text())
            self.assertIn('once = "on"', config.read_text())
            for invalid in (0, -1, True):
                with self.assertRaises(ValueError):
                    write_read_fault_config(config, invalid)

    def test_syscall_guest_evidence_requires_injected_error_and_success(self):
        from tools.probe_mantleos_fat_read_guest import evidence
        nl = bytes([10])
        good = nl + b"> run app.elf" + nl + b"!EF 00000441" + nl + b"..FAT30_OK.SP E=04000000 X=0000002A K=1" + nl
        self.assertTrue(evidence(good, 0x4000000))
        for invalid in (good.replace(b"EF 00000441", b""), good.replace(b"FAT30_OK", b"FAT30_NO"),
                        good.replace(b"0000002A", b"00000009"), good + good,
                        good + b"F V=06" + nl):
            self.assertFalse(evidence(invalid, 0x4000000))
        self.assertFalse(evidence(good, 0x4000010))

    def test_cases_produce_different_valid_results(self):
        results = [oracle(values) for _, values in CASES]
        self.assertNotEqual(*results)
        self.assertTrue(all(0 <= result < 1 << 40 for result in results))
        self.assertEqual(oracle((-4, 0, 0, 0)), 255)


if __name__ == "__main__":
    unittest.main()
