#!/usr/bin/env python3
"""Check volatile MMIO load/store/zeroize calls survive MOM peepholes.

Covers two guarantees:
1. Multiple same-address volatile stores and a volatile read/zeroize remain
   concrete call sites in emitted code (no dead-store/copy-fold erasure).
2. Polling reads observe a concurrent updater through shared memory, so each
   volatile read is re-executed rather than hoisted/cached.
"""
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

from mantle_compile import default_compiler

COMPILER = Path(os.environ.get("MANTLE_TEST_COMPILER", os.environ.get("UBELOER_TEST_COMPILER", default_compiler())))

SOURCE = """
fn probe_writes(addr: usize) -> i32 {
  __ubeloer_volatile_write64(addr, 0x1111111111111111);
  __ubeloer_volatile_write64(addr, 0x2222222222222222);
  __ubeloer_volatile_zeroize(addr + 8, 8);
  if __ubeloer_volatile_read64(addr) != 0x2222222222222222 { return 1; }
  if __ubeloer_volatile_read64(addr + 8) != 0 { return 2; }
  0
}

fn main() -> i32 {
  // MAP_SHARED | MAP_ANONYMOUS so child updates are visible to the parent.
  let page = __ubeloer_syscall6(9, 0, 4096, 3, 33, -1, 0) as usize;
  if (page as isize) < 0 { return 10; }
  if probe_writes(page + 64) != 0 { return 11; }
  __ubeloer_volatile_write64(page + 0, 0);
  __ubeloer_volatile_write64(page + 8, 0);
  let pid: i64 = __ubeloer_syscall6(57, 0, 0, 0, 0, 0, 0) as i64;
  if pid < 0 { return 12; }
  if pid == 0 {
    let mut round: u64 = 1;
    while round <= 4 {
      let mut cmd: u64 = __ubeloer_volatile_read64(page + 0);
      while cmd != round {
        cmd = __ubeloer_volatile_read64(page + 0);
      }
      __ubeloer_volatile_write64(page + 8, round * 0x1111);
      round = round + 1;
    }
    __ubeloer_syscall1(60, 0);
    return 0;
  }
  let mut round: u64 = 1;
  while round <= 4 {
    __ubeloer_volatile_write64(page + 0, round);
    let mut ack: u64 = __ubeloer_volatile_read64(page + 8);
    while ack != round * 0x1111 {
      ack = __ubeloer_volatile_read64(page + 8);
    }
    round = round + 1;
  }
  __ubeloer_syscall6(61, pid as usize, 0, 0, 0, 0, 0);
  42
}
"""


def _function_disassembly(disassembly, name):
    lines = disassembly.splitlines()
    start = None
    for i, line in enumerate(lines):
        if re.match(r"^[0-9a-f]+ <%s>:$" % re.escape(name), line.strip()):
            start = i
            break
    if start is None:
        raise AssertionError("missing function %s in disassembly" % name)
    end = len(lines)
    for j in range(start + 1, len(lines)):
        if re.match(r"^[0-9a-f]+ <.*>:$", lines[j].strip()):
            end = j
            break
    return "\n".join(lines[start:end])


class VolatileMmioOptimizer(unittest.TestCase):
    def _compile(self, root):
        src = root / "case.ub"
        exe = root / "case"
        src.write_text(SOURCE)
        result = subprocess.run([str(COMPILER), str(src), str(exe)],
                                capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        return exe

    def test_concurrent_shared_update_and_zeroize(self):
        with tempfile.TemporaryDirectory() as tmp:
            exe = self._compile(Path(tmp))
            self.assertEqual(subprocess.run([str(exe)], timeout=10).returncode, 42)

    @unittest.skipUnless(shutil.which("objdump"), "objdump unavailable")
    def test_volatile_call_sites_survive_optimizer(self):
        with tempfile.TemporaryDirectory() as tmp:
            exe = self._compile(Path(tmp))
            disassembly = subprocess.check_output(
                ["objdump", "-d", "-Mintel", str(exe)], text=True)
        block = _function_disassembly(disassembly, "probe_writes")
        self.assertEqual(block.count("<__ubeloer_volatile_write64>"), 2)
        self.assertEqual(block.count("<__ubeloer_volatile_read64>"), 2)
        self.assertEqual(block.count("<__ubeloer_volatile_zeroize>"), 1)


if __name__ == "__main__":
    unittest.main()
