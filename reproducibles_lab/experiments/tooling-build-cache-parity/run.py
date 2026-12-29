#!/usr/bin/env python3
"""Reproducible build-wrapper content-addressed cache parity, invalidation, recovery, and guard checks."""

from __future__ import annotations

import argparse
import hashlib
import json
import statistics
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List
from unittest import mock


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mantle", required=True)
    ap.add_argument("--work", required=True)
    ap.add_argument("--receipt", required=True)
    args = ap.parse_args()

    mantle = Path(args.mantle).resolve()
    work = Path(args.work).resolve()
    sys.path.insert(0, str(mantle / "tools"))

    import ubeloer_build  # type: ignore

    proj = work / "project"
    proj.mkdir()
    src = proj / "main.ub"
    src.write_text("fn main() -> i32 { 42 }\n", encoding="utf-8")
    manifest = proj / "ubeloer.toml"
    manifest.write_text('schema_version = 1\nentry = "main.ub"\ninputs = ["main.ub"]\n', encoding="utf-8")

    positive: List[Dict[str, Any]] = []
    negative: List[Dict[str, Any]] = []

    # 1. Uncached baseline
    t0 = time.perf_counter()
    uncached = ubeloer_build.build(manifest, work / "rel_uncached")
    uncached_ms = (time.perf_counter() - t0) * 1000.0
    ubeloer_build.verify(uncached, project_root=proj, check_compiler=True)
    golden_sha = _sha256(uncached / "program")
    rc = subprocess.run([str(uncached / "program")], timeout=10).returncode
    assert rc == 42
    positive.append({"id": "uncached_baseline", "artifact_sha256": golden_sha, "exit_code": rc})

    # 2. Cold cache-miss build
    cache_dir = work / "cache"
    t0 = time.perf_counter()
    cold = ubeloer_build.build(manifest, work / "rel_cold", cache_dir=cache_dir)
    cold_ms = (time.perf_counter() - t0) * 1000.0
    ubeloer_build.verify(cold, project_root=proj, check_compiler=True)
    cold_sha = _sha256(cold / "program")
    assert cold_sha == golden_sha
    assert subprocess.run([str(cold / "program")], timeout=10).returncode == 42
    positive.append({"id": "cold_cache_miss", "artifact_sha256": cold_sha, "exit_code": 42})

    # 3. Warm cache-hit builds (subprocess.run forbidden -> proves no recompile)
    warm_samples_ms: List[float] = []
    with mock.patch.object(
        ubeloer_build.subprocess, "run", side_effect=AssertionError("unexpected compile on warm cache hit")
    ):
        for i in range(3):
            t0 = time.perf_counter()
            warm = ubeloer_build.build(manifest, work / f"rel_warm_{i}", cache_dir=cache_dir)
            warm_samples_ms.append((time.perf_counter() - t0) * 1000.0)
            ubeloer_build.verify(warm, project_root=proj, check_compiler=True)
            assert _sha256(warm / "program") == golden_sha
    assert subprocess.run([str(work / "rel_warm_0" / "program")], timeout=10).returncode == 42
    positive.append({
        "id": "warm_cache_hit_parity",
        "artifact_sha256": golden_sha,
        "exit_code": 42,
        "warm_runs": 3,
    })

    # 4. Source-edit invalidation
    src.write_text("fn main() -> i32 { 77 }\n", encoding="utf-8")
    edited = ubeloer_build.build(manifest, work / "rel_edited", cache_dir=cache_dir)
    ubeloer_build.verify(edited, project_root=proj, check_compiler=True)
    edited_sha = _sha256(edited / "program")
    edited_rc = subprocess.run([str(edited / "program")], timeout=10).returncode
    assert edited_rc == 77 and edited_sha != golden_sha
    positive.append({"id": "source_edit_invalidation", "artifact_sha256": edited_sha, "exit_code": edited_rc})

    # Restore original source for corruption & guard tests
    src.write_text("fn main() -> i32 { 42 }\n", encoding="utf-8")

    # 5. Corrupt cache entry quarantine & clean rebuild
    corrupt_cache = work / "corrupt_cache"
    ubeloer_build.build(manifest, work / "rel_corrupt_seed", cache_dir=corrupt_cache)
    entry_dirs = [p for p in corrupt_cache.iterdir() if p.is_dir()]
    assert len(entry_dirs) == 1
    (entry_dirs[0] / "build.json").write_text("{corrupt", encoding="utf-8")
    rebuilt = ubeloer_build.build(manifest, work / "rel_corrupt_rebuilt", cache_dir=corrupt_cache)
    ubeloer_build.verify(rebuilt, project_root=proj, check_compiler=True)
    assert _sha256(rebuilt / "program") == golden_sha
    assert subprocess.run([str(rebuilt / "program")], timeout=10).returncode == 42
    positive.append({"id": "corrupt_entry_recovery", "artifact_sha256": golden_sha, "exit_code": 42})

    # 6-9. Fail-closed cache-hit preflight wrapper guard parity (on valid pre-populated cache_dir)
    # 6. Non-Linux OS
    bad_os = work / "bad_os"
    with mock.patch.object(ubeloer_build.platform, "system", return_value="Darwin"):
        try:
            ubeloer_build.build(manifest, bad_os, cache_dir=cache_dir)
            raise AssertionError("expected ValueError for non-Linux OS")
        except ValueError as exc:
            assert "Linux x86-64" in str(exc) and not bad_os.exists()
            negative.append({"id": "reject_cache_hit_non_linux", "error": str(exc)})

    # 7. Non-x86_64 arch
    bad_arch = work / "bad_arch"
    with mock.patch.object(ubeloer_build.platform, "machine", return_value="aarch64"):
        try:
            ubeloer_build.build(manifest, bad_arch, cache_dir=cache_dir)
            raise AssertionError("expected ValueError for non-x86_64 arch")
        except ValueError as exc:
            assert "Linux x86-64" in str(exc) and not bad_arch.exists()
            negative.append({"id": "reject_cache_hit_non_x86_64", "error": str(exc)})

    # 8. Oversized entry source > MAX_SOURCE_BYTES
    bad_size = work / "bad_size"
    with mock.patch.object(ubeloer_build.ubeloer_compile, "MAX_SOURCE_BYTES", 4):
        try:
            ubeloer_build.build(manifest, bad_size, cache_dir=cache_dir)
            raise AssertionError("expected ValueError for oversized entry")
        except ValueError as exc:
            assert "Source exceeds the native limit" in str(exc) and not bad_size.exists()
            negative.append({"id": "reject_cache_hit_oversized_entry", "error": str(exc)})

    # 9. Non-executable compiler copy with identical SHA-256
    nonexec = work / "nonexec_compiler"
    nonexec.write_bytes(ubeloer_build.default_compiler().read_bytes())
    nonexec.chmod(0o644)
    bad_comp = work / "bad_comp"
    with mock.patch.object(ubeloer_build, "default_compiler", return_value=nonexec):
        try:
            ubeloer_build.build(manifest, bad_comp, cache_dir=cache_dir)
            raise AssertionError("expected ValueError for non-executable compiler")
        except ValueError as exc:
            assert "Compiler is missing or not executable" in str(exc) and not bad_comp.exists()
            negative.append({"id": "reject_cache_hit_nonexec_compiler", "error": str(exc)})

    total = len(positive) + len(negative)
    assert len(positive) == 5 and len(negative) == 4 and total == 9
    receipt = {
        "status": "pass",
        "checks": total,
        "positive_checks": len(positive),
        "expected_negative_rejections": len(negative),
        "timing_note": "In-process build-wrapper reuse only; not compiled-program execution speed.",
        "timing_ms": {
            "uncached": round(uncached_ms, 2),
            "cold_cache_miss": round(cold_ms, 2),
            "warm_cache_hit_median": round(statistics.median(warm_samples_ms), 2),
        },
        "positive": positive,
        "negative_boundaries": negative,
    }
    Path(args.receipt).write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
