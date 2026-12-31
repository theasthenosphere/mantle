#!/usr/bin/env python3
"""Check multishape fixture expectations and serial attribution."""
import hashlib
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.i8_multishape_oracle import oracle
from tools.probe_mantleos_i8_multishape_guest import attributable_payload, cases, FEATURES


class MultishapeEvidenceTests(unittest.TestCase):
    def test_fixtures(self):
        c = {row[0]: row for row in cases()}
        for name, length in (("full.elf", 40), ("small.elf", 32)):
            _, _, blob, trusted, status, auth, result = c[name]
            self.assertEqual(len(blob), length)
            self.assertEqual(hashlib.sha256(blob).digest(), trusted)
            self.assertEqual((status, auth, result), (length, 1, oracle(FEATURES, blob)))
            self.assertNotEqual(result, 255)
        for name in ("tamper.elf", "wrong.elf"):
            _, _, blob, trusted, status, auth, result = c[name]
            self.assertNotEqual(hashlib.sha256(blob).digest(), trusted)
            self.assertNotEqual(oracle(FEATURES, blob), 255)
            self.assertEqual((auth, result), (0, 255))
        _, _, blob, trusted, status, auth, result = c["invalid.elf"]
        self.assertEqual(hashlib.sha256(blob).digest(), trusted)
        self.assertEqual((status, auth, result, oracle(FEATURES, blob)), (32, 1, 255, 255))
        for name, status in (("short.elf", 31), ("gap.elf", 33),
                             ("long.elf", (-27) & 0xffffffff), ("miss.elf", (-2) & 0xffffffff)):
            self.assertEqual(c[name][4:], (status, 2, 255))

    def test_evidence_attribution(self):
        entry, result = 0x4000030, 0x40047fdb0048
        payload = struct.pack("<QQQ", 32, 1, result)
        launch = b"\n> run small.elf\n"
        exit_line = f"SP E={entry:08X} X={result & 0xffffffff:08X} K=1\n".encode()
        good = launch + b".!" + payload + b"." + exit_line + b"RDY>"
        check = lambda tail: attributable_payload(tail, "small.elf", entry, 32, 1, result)
        self.assertEqual(check(good), payload)
        for bad in (payload + exit_line, good.replace(launch, b"\n> run other.elf\n"),
                    good.replace(payload, struct.pack("<QQQ", 32, 0, result)),
                    good + exit_line, good + b"F V=0", good.replace(exit_line, b"")):
            self.assertIsNone(check(bad))


if __name__ == "__main__":
    unittest.main()
