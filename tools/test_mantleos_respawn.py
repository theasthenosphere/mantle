#!/usr/bin/env python3
"""Check repeated-launch evidence attribution without booting QEMU."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.probe_mantleos_respawn_guest import launch_evidence, validate_output_path


class RespawnTests(unittest.TestCase):
    def test_each_launch_requires_its_own_complete_result(self):
        entry = 0x4000150
        good = b"\n> spawn\n!OS.32.!SP E=04000150 X=0000002A K=1\n"
        self.assertTrue(launch_evidence(b"boot", good, entry))
        self.assertTrue(launch_evidence(b"boot" + good, good, entry))
        for tail in (b"\n> spawn\n", good + good, good.replace(b"32", b"33"),
                     good.replace(b"0000002A", b"00000009"), good + b"F V=06\n"):
            self.assertFalse(launch_evidence(good, tail, entry))
        self.assertFalse(launch_evidence(b"F V=06\n", good, entry))

    def test_qemu_option_paths(self):
        validate_output_path(Path("/tmp/short"))
        for path in ("/tmp/a,b", "/tmp/a:b", "/tmp/a\nb", "/" + "a" * 108):
            with self.assertRaises(ValueError):
                validate_output_path(Path(path))


if __name__ == "__main__":
    unittest.main()
