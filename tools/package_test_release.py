#!/usr/bin/env python3
"""Build a deterministic, relocatable Linux x86-64 tester bundle from a Git commit."""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
HEX_COMMIT = re.compile(r"[0-9a-f]{40}\Z")
SEED_ROOT = "mantle_primitives/self_compiler/"
SEED_SELECTOR = SEED_ROOT + "tools/CURRENT_SEED"

QUICKSTART = """# Mantle / Anvil experimental test release

This relocatable Linux x86-64 bundle contains an exact committed source tree,
the pinned native Anvil seed, launchers, and small Sigil examples. It is a
preview for testing trusted source, not a stable release, sandbox, complete
OS, arbitrary-binary compatibility promise, or production crypto toolchain.

Requirements: Linux x86-64, Python 3.11+, tar, and sha256sum. No LLVM, GCC,
assembler, linker, network installation, or root access is needed for the
included compiler smoke tests.

Before extraction, check the separately distributed archive checksum:
  sha256sum -c SHA256SUMS

Extract to a new empty directory and enter the extracted mantle-test-* folder.
Then:
  python3 smoke_test.py
  ./anvil examples/hello.sigil -o ./hello
  ./hello

The smoke test verifies package integrity and the published seed/release
contract, compiles and runs both a simple program and a declared two-module
build, verifies its build provenance, and checks rejection of invalid syntax.
It creates its outputs in a temporary directory that is cleaned up. The
manual example refuses to overwrite an existing output by default.

For longer independent research tests, see source/reproducibles_lab/README.md
and source/README.md. Full proof/corpus checks are separate and have additional
requirements. See RELEASE.json for the pinned commit, compiler digest, target,
and archive format. The source tree retains all original licensing notices.

The GitHub Release should be marked prerelease until the owner explicitly
promotes it. No credentials, local worktree edits, or private materials are
included. Run only code and artifacts you trust.
"""
LAUNCHER = """#!/bin/sh
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
exec python3 "$here/source/tools/mantle_compile.py" "$@"
"""
BUILD = LAUNCHER.replace("mantle_compile.py", "mantle_build.py")
HELLO = 'fn main() -> i32 { println!("Hello, Mantle!"); 0 }\n'
MAIN = 'mod helper;\nfn main() -> i32 { println!("{}", helper::answer()); 0 }\n'
HELPER = 'pub fn answer() -> i64 { 42 }\n'
MANIFEST = 'schema_version = 1\nentry = "main.sigil"\ninputs = ["main.sigil", "helper.sigil"]\n'
SMOKE = r'''#!/usr/bin/env python3
"""Check the tester bundle without installing anything or touching existing files."""
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent

def run(args, **kwargs):
    return subprocess.run(args, cwd=ROOT, check=True, capture_output=True, **kwargs)

def main():
    if sys.platform != "linux" or platform.machine() not in ("x86_64", "AMD64"):
        raise ValueError("This preview requires Linux x86-64")
    manifest = json.loads((ROOT / "RELEASE.json").read_text())
    for line in (ROOT / "FILES.sha256").read_text().splitlines():
        expected, relative = line.split("  ", 1)
        path = ROOT / relative
        if not path.is_file() or path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise ValueError(f"File checksum mismatch: {relative}")
    for relative, target in manifest["symlinks"].items():
        path = ROOT / relative
        if not path.is_symlink() or os.readlink(path) != target:
            raise ValueError(f"Symlink mismatch: {relative}")
    run([sys.executable, str(ROOT / "source/tools/check_release_contract.py")])
    with tempfile.TemporaryDirectory(prefix="mantle-smoke-") as temp:
        work = Path(temp)
        hello = work / "hello"
        run([str(ROOT / "anvil"), str(ROOT / "examples/hello.sigil"), "-o", str(hello)])
        if run([str(hello)]).stdout != b"Hello, Mantle!\n":
            raise ValueError("Hello output did not match")
        build = work / "release"
        run([str(ROOT / "mantle-build"), str(ROOT / "examples/modules/build.toml"), "-o", str(build)])
        run([str(ROOT / "mantle-build"), "--verify", str(build), "--project-root", str(ROOT / "examples/modules"), "--check-compiler"])
        if run([str(build / "program")]).stdout != b"42\n":
            raise ValueError("Module output did not match")
        invalid = work / "invalid.sigil"
        invalid.write_text("fn main( {\n")
        dest = work / "invalid"
        result = subprocess.run([str(ROOT / "anvil"), str(invalid), "-o", str(dest)], cwd=ROOT, capture_output=True)
        if result.returncode == 0 or dest.exists():
            raise ValueError("Invalid source was not safely rejected")
    print("PASS: integrity, pinned seed, hello, module build/provenance, rejection")
    print("Source commit:", manifest["source_commit"])

if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"Smoke test failed: {exc}", file=sys.stderr)
        raise SystemExit(1)
'''
GENERATED = {
    "QUICKSTART.txt": (QUICKSTART, 0o644),
    "anvil": (LAUNCHER, 0o755),
    "mantle-build": (BUILD, 0o755),
    "smoke_test.py": (SMOKE, 0o644),
    "examples/hello.sigil": (HELLO, 0o644),
    "examples/modules/main.sigil": (MAIN, 0o644),
    "examples/modules/helper.sigil": (HELPER, 0o644),
    "examples/modules/build.toml": (MANIFEST, 0o644),
}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def git(*args: str) -> bytes:
    return subprocess.check_output(["git", "-C", str(ROOT), *args])


def package(commit: str, output_dir: Path) -> Path:
    if not HEX_COMMIT.fullmatch(commit) or git("rev-parse", "--verify", commit + "^{commit}").decode().strip() != commit:
        raise ValueError("Use a full, existing commit SHA")
    name = "mantle-test-" + commit[:12] + "-linux-x86_64"
    prefix = name + "/"
    source_prefix = prefix + "source/"
    archive_name = name + ".tar.gz"
    # Output directory is always new, so no file is silently overwritten.
    if output_dir.exists():
        raise FileExistsError(output_dir)
    with tempfile.TemporaryDirectory(prefix="mantle-package-") as tmp:
        raw = Path(tmp) / "source.tar"
        with raw.open("wb") as f:
            subprocess.run(["git", "-C", str(ROOT), "archive", "--format=tar", "--prefix=" + source_prefix, commit], stdout=f, check=True)
        with tarfile.open(raw, "r:") as source:
            members = sorted(source.getmembers(), key=lambda x: x.name)
            def source_file(relative: str) -> bytes:
                member = source.getmember(source_prefix + relative)
                if not member.isfile():
                    raise ValueError(f"Expected regular source file: {relative}")
                return source.extractfile(member).read()
            selector = source_file(SEED_SELECTOR).decode().strip()
            if not selector or PurePosixPath(selector).is_absolute() or ".." in PurePosixPath(selector).parts:
                raise ValueError("Invalid committed CURRENT_SEED")
            seed_path = SEED_ROOT + selector
            seed_member = source.getmember(source_prefix + seed_path)
            if not seed_member.mode & 0o111:
                raise ValueError("Committed seed is not executable")
            seed_data = source_file(seed_path)
            seed_digest = sha256(seed_data)
            sums = source_file(posixpath.join(posixpath.dirname(seed_path), "SHA256SUMS")).decode()
            if [line.split(maxsplit=1)[0] for line in sums.splitlines() if line.strip() and line.split(maxsplit=1)[-1] == posixpath.basename(seed_path)] != [seed_digest]:
                raise ValueError("Committed seed checksum does not match")
            if seed_data[:5] != b"\x7fELF\x02" or seed_data[5] != 1 or seed_data[18:20] != b"\x3e\x00":
                raise ValueError("Committed seed is not Linux x86-64 ELF64 little-endian")
            files: dict[str, str] = {}
            links: dict[str, str] = {}
            # Build in private scratch; only publish after success.
            target = Path(tmp) / archive_name
            with target.open("wb") as dest, gzip.GzipFile(filename="", fileobj=dest, mode="wb", mtime=0) as gz, tarfile.open(fileobj=gz, mode="w|", format=tarfile.PAX_FORMAT) as out:
                def entry(path: str, contents: bytes, mode: int):
                    info = tarfile.TarInfo(prefix + path)
                    info.size, info.mode, info.mtime = len(contents), mode, 0
                    files[path] = sha256(contents)
                    out.addfile(info, io.BytesIO(contents))
                for old in members:
                    path = PurePosixPath(old.name)
                    if not old.name.startswith(source_prefix) and old.name.rstrip("/") not in (name, source_prefix.rstrip("/")):
                        raise ValueError("Unexpected archive path")
                    if path.is_absolute() or ".." in path.parts or "\n" in old.name or "\r" in old.name:
                        raise ValueError("Invalid source path")
                    info = tarfile.TarInfo(old.name)
                    info.mode, info.mtime, info.type = old.mode & 0o777, 0, old.type
                    relative = old.name.removeprefix(prefix)
                    if old.isfile():
                        data = source.extractfile(old).read()
                        info.size = len(data)
                        files[relative] = sha256(data)
                        out.addfile(info, io.BytesIO(data))
                    elif old.isdir():
                        out.addfile(info)
                    elif old.issym():
                        link = old.linkname
                        resolved = posixpath.normpath(posixpath.join(posixpath.dirname(old.name), link))
                        if PurePosixPath(link).is_absolute() or not resolved.startswith(source_prefix):
                            raise ValueError("Source symlink escapes the archive")
                        info.linkname = link
                        links[relative] = link
                        out.addfile(info)
                    else:
                        raise ValueError("Unsupported Git archive entry")
                for path, (value, mode) in sorted(GENERATED.items()):
                    entry(path, value.encode(), mode)
                manifest = {"schema_version": 1, "source_commit": commit,
                            "target": "linux-x86_64", "artifact_format": "elf64",
                            "seed_path": "source/" + seed_path, "seed_sha256": seed_digest,
                            "status": "experimental-test-preview", "symlinks": links}
                entry("RELEASE.json", (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode(), 0o644)
                entry("FILES.sha256", "".join(f"{digest}  {path}\n" for path, digest in sorted(files.items())).encode(), 0o644)
            output_dir.mkdir(parents=False, exist_ok=False)
            out_path = output_dir / archive_name
            # Copy from the completed temporary file, never from live worktree data.
            with target.open("rb") as f, out_path.open("xb") as out:
                while chunk := f.read(1 << 20):
                    out.write(chunk)
            (output_dir / "SHA256SUMS").write_text(f"{sha256(out_path.read_bytes())}  {archive_name}\n")
    return out_path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--commit", default=None, help="Full commit SHA (default: current HEAD)")
    parser.add_argument("--output-dir", type=Path, required=True, help="New directory, must not exist")
    args = parser.parse_args()
    try:
        commit = args.commit or git("rev-parse", "HEAD").decode().strip()
        print(package(commit, args.output_dir))
    except (OSError, ValueError, subprocess.CalledProcessError, tarfile.TarError) as error:
        print(f"Package error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
