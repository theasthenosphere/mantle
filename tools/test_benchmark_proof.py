#!/usr/bin/env python3
import io
import json
from pathlib import Path
import os
import shutil
import sys
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch
from contextlib import contextmanager, redirect_stdout

import benchmark_proof as bench


class BenchmarkTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.repo = self.root / "repo"
        subprocess.run(["git", "init", "-q", self.repo], check=True)
        (self.repo / "tools").mkdir()
        (self.repo / "tools/ci_check.sh").write_text("proof)\npython3 tools/test_a.py\n;;\n")
        subprocess.run(["git", "-C", self.repo, "add", "."], check=True)
        subprocess.run(["git", "-C", self.repo, "-c", "user.name=Test", "-c",
                        "user.email=test@example.invalid", "commit", "-qm", "test"], check=True)

    def tearDown(self):
        self.tmp.cleanup()

    def test_complete_and_failed_reports(self):
        def run(repo, out, jobs):
            return dict(seconds=1.5, results=[dict(command=["python3", "tools/test_a.py"],
                                                   exit=int(jobs == 3))])
        with patch.object(bench, "run_proof", side_effect=run):
            result = bench.benchmark(self.repo, self.root / "out", (1, 3, 4))
        self.assertFalse(result["passed"])
        self.assertEqual([r["passed"] for r in result["runs"]], [True, False, True])
        self.assertEqual(json.loads((self.root / "out/summary.json").read_text()), result)

    def test_rejects_dirty_or_unsafe_output_and_invalid_jobs(self):
        with self.assertRaises(ValueError):
            bench.benchmark(self.repo, self.repo / "out")
        with self.assertRaises(ValueError):
            bench.benchmark(self.repo, self.root / "out", (5,))
        (self.repo / "dirty").write_text("x")
        with self.assertRaises(ValueError):
            bench.benchmark(self.repo, self.root / "out")

    def test_rejects_incomplete_coverage(self):
        with patch.object(bench, "run_proof", return_value=dict(seconds=0, results=[])):
            result = bench.benchmark(self.repo, self.root / "out", (1,))
        self.assertFalse(result["passed"])

    def test_cli_with_real_small_proof_fixture(self):
        # Use an independent clean fixture checkout with the actual runner CLI.
        tools = self.repo / "tools"
        source = Path(bench.__file__).resolve().parent
        for name in ("benchmark_proof.py", "proof_parallel.py"):
            shutil.copyfile(source / name, tools / name)
        (tools / "test_a.py").write_text(
            "print('x' * 8000 + 'fixture failure')\nraise SystemExit(7)\n")
        subprocess.run(["git", "-C", self.repo, "add", "."], check=True)
        subprocess.run(["git", "-C", self.repo, "-c", "user.name=Test", "-c",
                        "user.email=test@example.invalid", "commit", "-qm", "fixture"], check=True)
        out = self.root / "cli-out"
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        result = subprocess.run([sys.executable, str(tools / "benchmark_proof.py"),
                                 "--out", str(out), "--jobs", "2"],
                                env=env, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 1, result.stderr)
        summary = json.loads((out / "summary.json").read_text())
        self.assertFalse(summary["passed"])
        self.assertTrue(summary["runs"][0]["unchanged"])
        failure = summary["runs"][0]["failures"][0]
        self.assertEqual(failure["exit"], 7)
        self.assertEqual((out / failure["log"]).read_text(), "x" * 8000 + "fixture failure\n")
        self.assertIn("fixture failure", result.stdout)
        self.assertNotIn("x" * 4001, result.stdout)

    def test_preserves_failure_log(self):
        log = self.root / "failed.log"
        data = b"x" * 8000 + "tail: café".encode("utf-8") + b"\xff"
        log.write_bytes(data)
        report = dict(seconds=1, results=[dict(command=["python3", "tools/test_a.py"],
                                              exit=2, log=str(log))])
        # Never allow a read_text of the failure log: that would load the entire file.
        original_read_text = Path.read_text

        def read_text(path, *args, **kwargs):
            self.assertNotEqual(path, log, "failure log must be read as bounded bytes")
            return original_read_text(path, *args, **kwargs)

        original_open = Path.open
        preview_reads = []

        @contextmanager
        def preview_stream(path, *args, **kwargs):
            with original_open(path, *args, **kwargs) as stream:
                tracked = Mock(wraps=stream)
                yield tracked
                preview_reads.extend(tracked.read.call_args_list)

        def open_file(path, *args, **kwargs):
            if path == log:
                return preview_stream(path, *args, **kwargs)
            return original_open(path, *args, **kwargs)

        with patch.object(bench, "run_proof", return_value=report), \
             patch.object(Path, "read_text", read_text), patch.object(Path, "open", open_file), \
             redirect_stdout(io.StringIO()) as output:
            result = bench.benchmark(self.repo, self.root / "out", (1,))
        failure = result["runs"][0]["failures"][0]
        self.assertEqual(failure["exit"], 2)
        self.assertEqual((self.root / "out" / failure["log"]).read_bytes(), data)
        self.assertIn(data[-4000:].decode("utf-8", errors="replace"), output.getvalue())
        self.assertNotIn("x" * 4001, output.getvalue())
        self.assertEqual(len(preview_reads), 1)
        self.assertEqual(preview_reads[0].args, (4000,))


if __name__ == "__main__":
    unittest.main()
