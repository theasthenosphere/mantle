#!/usr/bin/env python3
"""Host-only oracle and serial-attribution checks for the FAT chain probe."""
import hashlib
import struct
import unittest

from probe_mantleos_chain_fat_signed_guest import fixture_source, launch_evidence
from probe_mantleos_chain_signed_guest import vectors
from test_chain_finality_certificate import BASE, L, P, add, mul, pack, recover_x


def decode(encoded):
    if len(encoded) != 32:
        raise ValueError("invalid point length")
    n = int.from_bytes(encoded, "little")
    y, sign = n & ((1 << 255) - 1), n >> 255
    if y >= P:
        raise ValueError("noncanonical point")
    x = recover_x(y)
    if x & 1 != sign:
        x = (-x) % P
    point = (x, y)
    if pack(point) != encoded:
        raise ValueError("noncanonical sign")
    return point


def verify(public, message, signature):
    if len(public) != 32 or len(signature) != 64:
        return False
    try:
        a, r = decode(public), decode(signature[:32])
    except ValueError:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= L:
        return False
    k = int.from_bytes(hashlib.sha512(signature[:32] + public + message).digest(), "little") % L
    return mul(BASE, s) == add(r, mul(a, k))


class FatSignedGuestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = vectors()

    def test_oracle_rejects_only_changed_scalar(self):
        _, _, wire, registry = self.data
        message = b"UBEL-XFER-v1\0" + struct.pack(">QQQQQ", 77, 0, 1, 0, 25)
        sig = wire[152:216]
        bad = bytearray(sig)
        bad[32] ^= 1
        self.assertTrue(verify(registry[:32], message, sig))
        self.assertFalse(verify(registry[:32], message, bytes(bad)))
        self.assertFalse(verify(registry[:32], message.replace(b"v1", b"v2"), sig))

    def test_case_sources_bind_file_contents(self):
        good = fixture_source(0, self.data)
        bad = fixture_source(1, self.data)
        self.assertIn("__ubeloer_syscall3(30, name_ptr, dest, 216)", good)
        self.assertIn("__ubeloer_syscall3(30, name_ptr, dest, 216)", bad)
        self.assertIn("chain_fat_guest(0,", good)
        self.assertIn("chain_fat_guest(1,", bad)
        self.assertNotEqual(good, bad)

    def test_launch_evidence_rejects_misattribution(self):
        good = b"\n> run app.elf\n!.FAT_GOOD.SP E=04002000 X=0000002A K=1\nRDY>"
        self.assertTrue(launch_evidence(good, "app.elf", b"FAT_GOOD", 42, 0x4002000))
        for bad in (good.replace(b"FAT_GOOD", b"FAT_BAD!"),
                    good.replace(b"FAT_GOOD", b"prefixFAT_GOOD"),
                    good.replace(b"FAT_GOOD", b"FAT_GOODsuffix"),
                    good.replace(b"0000002A", b"0000002B"),
                    good.replace(b"04002000", b"04003000"),
                    good + good,
                    good + b"F V=06",
                    good + b"SP E=04002000 X=0000002A K=1"):
            with self.subTest(tail=bad):
                self.assertFalse(launch_evidence(bad, "app.elf", b"FAT_GOOD", 42, 0x4002000))


if __name__ == "__main__":
    unittest.main()
