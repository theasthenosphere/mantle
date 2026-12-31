#!/usr/bin/env python3
"""Measure guarded ELF compaction on a local, trusted C fixture."""
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

import elf_strip

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'reproducibles_lab/experiments/elf-strip-debug/fixture.c'


def run(argv, **kwargs):
    return subprocess.run(argv, capture_output=True, timeout=30, check=True, **kwargs)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def main():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        original, baseline, sectionless, compact = [root / n for n in
                                                     ('app', 'no-comment', 'sectionless', 'compact')]
        build = ['gcc', '-g', '-O2', '-fno-pie', '-no-pie',
                 f'-ffile-prefix-map={ROOT}=/src', str(SOURCE), '-o', str(original)]
        run(build)
        run(['objcopy', '--strip-all', '--remove-section=.comment', str(original), str(baseline)])
        elf_strip.verify(original.read_bytes(), baseline.read_bytes())
        elf_strip.optimize(original, sectionless, mode='sectionless')
        elf_strip.optimize(original, compact, mode='compact-sectionless')
        a, b = sectionless.read_bytes(), compact.read_bytes()
        # Both outputs must retain all file-backed program segments. Section-header
        # fields are already zero in both outputs, so compare them byte for byte.
        for typ, _, off, _, _, size, _, _ in elf_strip.parse(original.read_bytes())['segments']:
            if typ and size:
                if elf_strip.image_bytes(a, off, size) != elf_strip.image_bytes(b, off, size):
                    raise AssertionError('segment mismatch')
        cases = []
        for args, stdin in [([], b''), (['hello'], b'alpha\n'), (['two', 'fail'], b'beta\n')]:
            observations = []
            for binary in (original, baseline, sectionless, compact):
                p = subprocess.run([str(binary), *args], input=stdin, capture_output=True, timeout=5)
                observations.append((p.returncode, p.stdout, p.stderr))
            if any(x != observations[0] for x in observations):
                raise AssertionError('execution mismatch')
            code, stdout, stderr = observations[0]
            cases.append(dict(args=args, stdin=stdin.decode(), exit=code,
                              stdout=stdout.decode(), stderr=stderr.decode()))
        sizes = {p.name: dict(bytes=p.stat().st_size, sha256=digest(p.read_bytes()))
                 for p in (original, baseline, sectionless, compact)}
        print(json.dumps(dict(status='pass', sizes=sizes,
                              saved_vs_no_comment=baseline.stat().st_size - len(b),
                              saved_vs_sectionless=len(a) - len(b),
                              gcc=run(['gcc', '--version']).stdout.decode().splitlines()[0],
                              objcopy=run(['objcopy', '--version']).stdout.decode().splitlines()[0],
                              build=build, cases=cases, segment_verification=True), indent=2))


if __name__ == '__main__':
    main()
