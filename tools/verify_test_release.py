#!/usr/bin/env python3
"""Verify and smoke-test a trusted Mantle preview bundle before release."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import posixpath
import re
import subprocess
import sys
import tarfile
import tempfile


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def unpack(archive, root, folder):
    """Extract regular files first, then contained symlinks. Never follow archive links."""
    links = []
    seen = set()
    with tarfile.open(archive, "r:gz") as tar:
        members = tar.getmembers()
        link_names = {m.name.rstrip("/") for m in members if m.issym()}
        for m in members:
            name = m.name.rstrip("/")
            path = PurePosixPath(name)
            if (not name or not path.parts or path.is_absolute() or ".." in path.parts or str(path) != name
                    or path.parts[0] != folder or name in seen
                    or any(str(parent) in link_names for parent in path.parents)):
                raise ValueError(f"Unsafe or duplicate archive path: {name}")
            seen.add(name)
            dest = root.joinpath(*path.parts)
            if m.isdir():
                dest.mkdir(parents=True, exist_ok=True)
            elif m.isfile():
                dest.parent.mkdir(parents=True, exist_ok=True)
                source = tar.extractfile(m)
                if source is None:
                    raise ValueError(f"Missing regular file content: {name}")
                with source, dest.open("xb") as out:
                    for chunk in iter(lambda: source.read(1 << 20), b""):
                        out.write(chunk)
                dest.chmod(m.mode & 0o777)
            elif m.issym():
                target = posixpath.normpath(posixpath.join(posixpath.dirname(name), m.linkname))
                if (PurePosixPath(m.linkname).is_absolute()
                        or not (target == folder or target.startswith(folder + "/"))):
                    raise ValueError(f"Escaping symlink: {name}")
                links.append((dest, m.linkname))
            else:
                raise ValueError(f"Unsupported archive entry: {name}")
        for dest, target in links:
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.symlink_to(target)
        for dest, _ in links:
            if not dest.resolve(strict=True).is_relative_to((root / folder).resolve()):
                raise ValueError(f"Escaping symlink chain: {dest}")
    return len(seen)


def verify(bundle, commit):
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("Expected full commit SHA")
    folder = f"mantle-test-{commit[:12]}-linux-x86_64"
    archive = bundle / (folder + ".tar.gz")
    checksum = digest(archive)
    if (bundle / "SHA256SUMS").read_text() != f"{checksum}  {archive.name}\n":
        raise ValueError("Archive checksum or checksum manifest mismatch")
    with tempfile.TemporaryDirectory(prefix="mantle-verify-") as tmp:
        root = Path(tmp)
        count = unpack(archive, root, folder)
        extracted = root / folder
        manifest = json.loads((extracted / "RELEASE.json").read_text())
        if (manifest.get("source_commit") != commit or manifest.get("target") != "linux-x86_64"
                or manifest.get("status") != "experimental-test-preview"):
            raise ValueError("Release manifest does not match the expected preview")
        result = subprocess.run([sys.executable, "smoke_test.py"], cwd=extracted,
                                capture_output=True, encoding="utf-8", errors="replace", timeout=120)
        if result.returncode:
            raise ValueError(f"Extracted smoke test failed: {result.stderr or result.stdout}")
    return dict(schema_version=1, source_commit=commit, target="linux-x86_64",
                archive=archive.name, sha256=checksum, archive_entries=count, smoke="passed")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--bundle-dir", type=Path, required=True)
    p.add_argument("--commit", required=True)
    p.add_argument("--receipt", type=Path, required=True, help="New JSON receipt path")
    a = p.parse_args()
    try:
        receipt = verify(a.bundle_dir, a.commit)
        with a.receipt.open("x") as f:
            json.dump(receipt, f, indent=2, sort_keys=True)
            f.write("\n")
        print("Verified", receipt["archive"])
    except (OSError, ValueError, tarfile.TarError, RuntimeError, subprocess.TimeoutExpired) as exc:
        print(f"Verification failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
