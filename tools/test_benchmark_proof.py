#!/usr/bin/env python3
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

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

    def test_preserves_failure_log(self):
        log = self.root / "failed.log"
        log.write_text("fixture failure")
        report = dict(seconds=1, results=[dict(command=["python3", "tools/test_a.py"],
                                              exit=2, log=str(log))])
        with patch.object(bench, "run_proof", return_value=report):
            result = bench.benchmark(self.repo, self.root / "out", (1,))
        failure = result["runs"][0]["failures"][0]
        self.assertEqual(failure["exit"], 2)
        self.assertEqual((self.root / "out" / failure["log"]).read_text(), "fixture failure")


if __name__ == "__main__":
    unittest.main()
