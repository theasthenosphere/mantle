#!/usr/bin/env python3
"""Host-side layout and evidence checks for the compiled startup probe."""
import hashlib
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ubeloer_primitives.self_compiler.mom.elf_lifter import ElfLiftError
from tools.probe_mantleos_compiled_startup_guest import (
    RANDOM_HEX, build_input, check_evidence, check_input,
)


def sha(data):
    return hashlib.sha256(data).hexdigest()


class CompiledStartupTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("clang") and shutil.which("ld"), "requires clang and ld")
    def test_static_fixture_layout(self):
        with tempfile.TemporaryDirectory() as tmp:
            commands = []
            elf = build_input(Path(tmp), commands)
            self.assertEqual(len(commands), 2)
            check_input(elf)
            broken = Path(tmp) / "broken.elf"
            broken.write_bytes(b"not an ELF")
            with self.assertRaises(ElfLiftError):
                check_input(broken)

    def test_evidence_checks_both_cases(self):
        with tempfile.TemporaryDirectory() as tmp:
            run = Path(tmp)
            for name, data in (("dropped-in.bin", b"input"), ("dropped-in.elf", b"elf"),
                               ("guest.side", b"side")):
                (run / name).write_bytes(data)
            for enabled in (True, False):
                serial = b"\n> spawn\n!" + (b"ME.TA." if enabled else b"") + b"SP E=123 X=2A K=1\n"
                (run / "serial.log").write_bytes(serial)
                dropin = dict(input_sha256=sha(b"input"), process_argv=["session", "argument"],
                              process_env=["MODE=probe", "LANG=C"], process_auxv=True,
                              process_image_auxv=True, process_execfn="/bin/session",
                              process_random_hex=RANDOM_HEX if enabled else None)
                guest = dict(passed=True, kernel_resumed=True, shell_challenge_ok=True,
                             entry_ok=True, faults=0, observed_exit=42 if enabled else 9,
                             kernel_sha256="kernel", dropin=dropin, serial_before_offset=0,
                             artifact_sha256=sha(b"elf"), sidecar_sha256=sha(b"side"))
                self.assertTrue(check_evidence(guest, run, "kernel", sha(b"input"), enabled))
                for key, value in (("passed", False), ("faults", 1), ("kernel_resumed", False),
                                   ("shell_challenge_ok", False), ("artifact_sha256", "bad")):
                    self.assertFalse(check_evidence(dict(guest, **{key: value}), run,
                                                    "kernel", sha(b"input"), enabled))
                wrong = dict(dropin, process_random_hex="wrong")
                self.assertFalse(check_evidence(dict(guest, dropin=wrong), run,
                                                "kernel", sha(b"input"), enabled))
                (run / "serial.log").write_bytes(serial.replace(b"ME.TA.", b"ME.BAD.") if enabled
                                                 else serial.replace(b"!SP", b"!BADSP"))
                self.assertFalse(check_evidence(guest, run, "kernel", sha(b"input"), enabled))


if __name__ == "__main__":
    unittest.main()
