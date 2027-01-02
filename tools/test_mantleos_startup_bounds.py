#!/usr/bin/env python3
"""Check the bounded startup fixture and reject forged guest receipts."""
import hashlib
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.probe_mantleos_startup_bounds_guest import (
    ARGS, ENV, EXECFN, RANDOM, ROOT, check_evidence, check_input, tool_version,
)
from mantle_primitives.self_compiler.mom import native_materialize as native


def sha(data):
    return hashlib.sha256(data).hexdigest()


class StartupBoundsTests(unittest.TestCase):
    def test_full_bounds_and_overflow(self):
        native._emit_linux_process_start(ARGS, ENV, True, bytes.fromhex(RANDOM), (1, 56, 4, 2), EXECFN)
        invalid = [
            (ARGS + ["extra"], ENV, EXECFN),
            (ARGS, ENV + ["EXTRA=x"], EXECFN),
            (["a" * 65], ENV, EXECFN),
            (ARGS, ["K=" + "v" * 63], EXECFN),
            (ARGS, ["K=1", "K=2"], EXECFN),
            (ARGS, ENV, "x" * 65),
        ]
        for args, env, name in invalid:
            with self.subTest(args=len(args), env=len(env), name_len=len(name)):
                with self.assertRaises(native.MaterializeError):
                    native._emit_linux_process_start(args, env, True, bytes(16), (1, 56, 4, 2), name)

    @unittest.skipUnless(shutil.which("clang") and shutil.which("ld"), "requires clang and ld")
    def test_fixture_is_static_elf(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            obj, elf = root / "input.o", root / "input.elf"
            subprocess.run(["clang", "-O1", "-ffreestanding", "-fno-builtin",
                            "-fno-stack-protector", "-fno-pie", "-fno-asynchronous-unwind-tables",
                            "-mno-sse", "-mno-sse2", "-mno-red-zone", "-c",
                            str(ROOT / "tools/fixtures/mantleos_startup_bounds.c"), "-o", str(obj)],
                           check=True, timeout=30)
            subprocess.run(["ld", "-T", str(ROOT / "tools/fixtures/mantleos_startup_session.ld"),
                            "-o", str(elf), str(obj)], check=True, timeout=30)
            check_input(elf)

    def test_evidence_requires_exact_frame_and_real_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            run = Path(tmp)
            for name, data in (("dropped-in.bin", b"input"), ("dropped-in.elf", b"elf"),
                               ("guest.side", b"side")):
                (run / name).write_bytes(data)
            serial = run / "serial.log"
            serial.write_bytes(b"\n> spawn\n!BOUND.SP E=123 X=2A K=1\n")
            drop = dict(input_sha256=sha(b"input"), process_argv=ARGS, process_env=ENV,
                        process_auxv=True, process_image_auxv=True, process_execfn=EXECFN,
                        process_random_hex=RANDOM)
            guest = dict(passed=True, entry_ok=True, kernel_resumed=True, shell_challenge_ok=True,
                         faults=0, observed_exit=42, kernel_sha256="kernel", dropin=drop,
                         serial_before_offset=0, artifact_sha256=sha(b"elf"),
                         sidecar_sha256=sha(b"side"))
            self.assertTrue(check_evidence(guest, run, "kernel", sha(b"input")))
            for key, value in (("process_argv", ARGS[:-1]), ("process_env", ENV[:-1]),
                               ("process_random_hex", "00"), ("process_image_auxv", False),
                               ("process_auxv", False), ("input_sha256", "wrong"),
                               ("process_execfn", "wrong")):
                self.assertFalse(check_evidence(dict(guest, dropin=dict(drop, **{key: value})),
                                                run, "kernel", sha(b"input")))
            for key, value in (
                ("passed", False), ("passed", 1), ("entry_ok", False), ("kernel_resumed", False),
                ("shell_challenge_ok", False), ("faults", 1), ("observed_exit", 9),
                ("kernel_sha256", "wrong"), ("artifact_sha256", "wrong"),
                ("sidecar_sha256", "wrong"), ("serial_before_offset", -1),
                ("serial_before_offset", len(serial.read_bytes()) + 1),
                ("serial_before_offset", "0"), ("serial_before_offset", True),
                ("dropin", None),
            ):
                with self.subTest(key=key, value=value):
                    self.assertFalse(check_evidence(dict(guest, **{key: value}),
                                                    run, "kernel", sha(b"input")))
            self.assertFalse(check_evidence(None, run, "kernel", sha(b"input")))
            self.assertFalse(check_evidence(dict(guest, serial_before_offset=len(serial.read_bytes())),
                                            run, "kernel", sha(b"input")))
            serial.write_bytes(b"\n> spawn\n!BADBOUND.SP E=123 X=2A K=1\n")
            self.assertFalse(check_evidence(guest, run, "kernel", sha(b"input")))


    def test_tool_version_receipt(self):
        path = Path("/example/clang")
        with patch("tools.probe_mantleos_startup_bounds_guest.subprocess.check_output",
                   return_value="clang version test\nother details") as output:
            self.assertEqual(tool_version(path), "clang version test")
            output.assert_called_once_with([str(path), "--version"], text=True,
                                           encoding="utf-8", errors="replace", timeout=30)
        with patch("tools.probe_mantleos_startup_bounds_guest.subprocess.check_output",
                   return_value=""):
            with self.assertRaisesRegex(ValueError, "empty version"):
                tool_version(path)


if __name__ == "__main__":
    unittest.main()
