#!/usr/bin/env python3
"""Check authentication fixtures and reject misleading serial evidence."""
import hashlib
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.probe_mantleos_i8_auth_file_guest import attributable_payload, cases, FEATURES
from tools.i8_checked_network_oracle import oracle


class AuthenticationEvidenceTests(unittest.TestCase):
    def test_fixtures(self):
        by_name = {case[0]: case for case in cases()}
        for name in ("ok1.elf", "ok2.elf"):
            _, _, blob, trusted, size, auth, result = by_name[name]
            self.assertEqual(hashlib.sha256(blob).digest(), trusted)
            self.assertEqual((size, auth, result), (40, 1, oracle(FEATURES, blob)))
        for name in ("tamper.elf", "wrong.elf"):
            _, _, blob, trusted, size, auth, result = by_name[name]
            self.assertNotEqual(hashlib.sha256(blob).digest(), trusted)
            self.assertNotEqual(oracle(FEATURES, blob), 255)
            self.assertEqual((size, auth, result), (40, 0, 255))
        _, _, blob, trusted, size, auth, result = by_name["invalid.elf"]
        self.assertEqual(hashlib.sha256(blob).digest(), trusted)
        self.assertEqual((size, auth, result), (40, 1, 255))

    def test_evidence_attribution(self):
        entry, result = 0x4000030, 0x40047fdb0048
        payload = struct.pack("<QQQ", 40, 1, result)
        launch = b"\n> run ok1.elf\n"
        exit_line = f"SP E={entry:08X} X={result & 0xffffffff:08X} K=1\n".encode()
        good = launch + b".!" + payload + b"." + exit_line + b"RDY>"
        check = lambda tail: attributable_payload(tail, "ok1.elf", entry, 40, 1, result)
        self.assertEqual(check(good), payload)
        for bad in (payload + exit_line, good.replace(launch, b"\n> run other.elf\n"),
                    good.replace(payload, struct.pack("<QQQ", 40, 0, result)),
                    good + exit_line, good + b"F V=0", good.replace(exit_line, b"")):
            self.assertIsNone(check(bad))


if __name__ == "__main__":
    unittest.main()
