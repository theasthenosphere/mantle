#!/usr/bin/env python3
"""Check FAT execution evidence attribution without booting QEMU."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.probe_mantleos_fat_exec_guest import CASES, launch_evidence, oracle, rejection_evidence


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

    def test_cases_produce_different_valid_results(self):
        results = [oracle(values) for _, values in CASES]
        self.assertNotEqual(*results)
        self.assertTrue(all(0 <= result < 1 << 40 for result in results))
        self.assertEqual(oracle((-4, 0, 0, 0)), 255)


if __name__ == "__main__":
    unittest.main()
