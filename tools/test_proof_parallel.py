#!/usr/bin/env python3
"""Check proof command coverage, strict parsing, bounded execution and failures."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from proof_parallel import proof_commands, run_proof

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools/ci_check.sh"


class ProofParallelTests(unittest.TestCase):
    def test_commands_match_sequential_shell(self):
        # Execute the actual shell block with a recording python3 on PATH.
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            recorder = directory / "python3"
            recorder.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$RECORD"\n')
            recorder.chmod(0o700)
            record = directory / "commands"
            env = dict(os.environ, PATH=str(directory) + os.pathsep + os.environ["PATH"],
                       RECORD=str(record))
            env.pop("MANTLE_PROOF_JOBS", None)
            env.pop("MANTLE_PROOF_LOG_DIR", None)
            subprocess.run(["bash", str(SCRIPT), "proof"], env=env, check=True)
            actual = [["python3", *line.split()] for line in record.read_text().splitlines()]
        expected = proof_commands(SCRIPT.read_text())
        self.assertTrue(expected)
        self.assertEqual(actual, expected)

    def test_parser_preserves_both_seed_paths(self):
        for prefix in ("mantle", "ubeloer"):
            path = f"{prefix}_primitives/self_compiler/bootstrap/seeds/rc2.seed"
            self.assertEqual(proof_commands(f"proof)\npython3 tools/test_a.py --compiler {path}\n;;"),
                             [["python3", "tools/test_a.py", "--compiler", path]])

    def test_parser_rejects_shell_and_ambiguous_blocks(self):
        for text in (
            "", "proof)\n;;", "proof)\npython3 tools/test_a.py",
            "proof)\npython3 tools/test_a.py\n;;\nproof)\n;;",
            *(f"proof)\n{line}\n;;" for line in (
                "python3 tools/test_a.py; true", "python3 tools/test_a.py | cat",
                "python3 tools/test_a.py > out", "python3 tools/test_${X}.py",
                "python3 tools/test_a.py --extra", "python3 -c 'pass'",
                "python3 tools/test_a.py # comment", "echo anything")),
        ):
            with self.subTest(text=text), self.assertRaises(ValueError):
                proof_commands(text)

    def test_cap_failure_logs_and_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tools").mkdir()
            (root / "tools/ci_check.sh").write_text(
                "proof)\n" + "".join(f"python3 tools/test_{i}.py\n" for i in range(8)) + ";;\n")
            lock = threading.Lock()
            active = peak = 0

            def fake_run(command, *, cwd, stdout, stderr):
                nonlocal active, peak
                with lock:
                    active += 1
                    peak = max(peak, active)
                try:
                    self.assertEqual(cwd, root)
                    stdout.write(command[1].encode())
                    time.sleep(0.025)
                    return subprocess.CompletedProcess(command, 7 if command[1].endswith("3.py") else 0)
                finally:
                    with lock:
                        active -= 1

            with patch("proof_parallel.subprocess.run", side_effect=fake_run):
                report = run_proof(root, root / "logs", 2)
            self.assertEqual(peak, 2)
            self.assertEqual([r["exit"] for r in report["results"]], [0, 0, 0, 7, 0, 0, 0, 0])
            self.assertEqual(json.loads((root / "logs/report.json").read_text()), report)
            for result in report["results"]:
                self.assertEqual(Path(result["log"]).read_text(), result["command"][1])
            with self.assertRaises(FileExistsError):
                run_proof(root, root / "logs", 2)
            with self.assertRaises(ValueError):
                run_proof(root, root / "other", 5)

    def test_launch_error_is_reported_as_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tools").mkdir()
            (root / "tools/ci_check.sh").write_text("proof)\npython3 tools/test_a.py\n;;\n")
            with patch("proof_parallel.subprocess.run", side_effect=FileNotFoundError("missing")):
                report = run_proof(root, root / "logs", 1)
            result = report["results"][0]
            self.assertEqual(result["exit"], 127)
            self.assertIn("Could not start", Path(result["log"]).read_text())

    def test_large_chain_tests_are_exclusive_and_release_capacity(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tools").mkdir()
            commands = ["test_a", "test_b", "test_chain_segmented_range",
                        "test_c", "test_chain_segmented_fork_paths", "test_d"]
            (root / "tools/ci_check.sh").write_text(
                "proof)\n" + "".join(f"python3 tools/{name}.py\n" for name in commands)
                + ";;\n")
            active = set()
            lock = threading.Lock()
            seen_large = []
            large_names = {commands[2], commands[4]}

            class BoundedCondition(threading.Condition):
                def wait_for(self, predicate, timeout=None):
                    if not super().wait_for(predicate, timeout=2):
                        raise AssertionError("proof scheduler did not release capacity")
                    return True

            def fake_run(command, **kwargs):
                name = Path(command[1]).stem
                with lock:
                    if name in large_names:
                        self.assertFalse(active)
                        seen_large.append(name)
                    else:
                        self.assertFalse(active & large_names)
                    active.add(name)
                try:
                    time.sleep(0.025)
                    if name == commands[4]:
                        raise OSError("fixture launch failed")
                    return subprocess.CompletedProcess(command, 7 if name == commands[2] else 0)
                finally:
                    with lock:
                        active.remove(name)

            with patch("proof_parallel.threading", SimpleNamespace(Condition=BoundedCondition)), \
                 patch("proof_parallel.subprocess.run", side_effect=fake_run):
                report = run_proof(root, root / "logs", 3)
            self.assertEqual(set(seen_large), large_names)
            self.assertEqual([r["exit"] for r in report["results"]], [0, 0, 7, 0, 127, 0])
            self.assertFalse(active)

    def test_interrupted_large_wait_releases_pending_reservation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tools").mkdir()
            (root / "tools/ci_check.sh").write_text(
                "proof)\npython3 tools/test_chain_segmented_range.py\n"
                "python3 tools/test_a.py\n;;\n")

            class InterruptedCondition(threading.Condition):
                first = True

                def wait_for(self, predicate, timeout=None):
                    if self.first:
                        self.first = False
                        raise OSError("fixture interrupted wait")
                    # Fail fast instead of hanging if the pending-large count leaks.
                    if not super().wait_for(predicate, timeout=0.2):
                        raise AssertionError("pending large reservation leaked")
                    return True

            def fake_run(command, **kwargs):
                return subprocess.CompletedProcess(command, 0)

            with patch("proof_parallel.threading", SimpleNamespace(Condition=InterruptedCondition)), \
                 patch("proof_parallel.subprocess.run", side_effect=fake_run):
                report = run_proof(root, root / "logs", 1)
            self.assertEqual([r["exit"] for r in report["results"]], [127, 0])

    def test_shell_opt_in_propagates_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            shim = directory / "python3"
            shim.write_text("""#!/bin/sh
if [ "$1" = tools/proof_parallel.py ]; then
    exec "$REAL_PYTHON" "$@"
fi
echo "test output $1"
echo "test stderr" >&2
case "$1" in
    tools/test_rope_finite.py) exit 7 ;;
esac
exit 0
""")
            shim.chmod(0o700)
            env = dict(os.environ, PATH=str(directory) + os.pathsep + os.environ["PATH"],
                       REAL_PYTHON=sys.executable, MANTLE_PROOF_JOBS="2",
                       MANTLE_PROOF_LOG_DIR=str(directory / "logs"),
                       PYTHONDONTWRITEBYTECODE="1")
            result = subprocess.run(["bash", str(SCRIPT), "proof"], env=env, capture_output=True)
            self.assertEqual(result.returncode, 1, result.stderr)
            report = json.loads((directory / "logs/report.json").read_text())
            self.assertEqual([r["command"] for r in report["results"]], proof_commands(SCRIPT.read_text()))
            self.assertEqual([r["exit"] for r in report["results"]].count(7), 1)
            self.assertIn("test stderr", Path(report["results"][0]["log"]).read_text())
            env["MANTLE_PROOF_JOBS"] = "5"
            result = subprocess.run(["bash", str(SCRIPT), "proof"], env=env, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            del env["MANTLE_PROOF_LOG_DIR"]
            result = subprocess.run(["bash", str(SCRIPT), "proof"], env=env, capture_output=True)
            self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()
