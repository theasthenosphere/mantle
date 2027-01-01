# MantleOS binary vertical: inventory and bounded proposal

Date: 2026-12-29

Status: read-only inventory and implementation proposal. No kernel, loader,
ABI, materializer, or CLI code was changed by this document.

This document answers one narrow question: what is the smallest end-to-end
path for loading and running a MOM-native ELF artifact in MantleOS? It records
what already exists, what is missing, and the shared-interface proposal to
approve before implementation. It deliberately does not claim a boot from
host ELF execution.

## 1. Provenance and exact bases inspected

- Public Mantle repository: `https://github.com/theasthenosphere/mantle.git`.
- Public `main` at inventory time: `369e166df6bd3d2323f4033ae8805a09918e63fc`
  (verified with `git ls-remote origin refs/heads/main`).
  The original assignment base was `39831cecd9d010d6e520a44d7043efcd3262dd4c`;
  public `main` advanced through `0d47d1e9302201ea3e380b7d066f74dbf77ed6e3` and
  `a33d6cc9b6f70969a88f8f2fbd4c1bbe02f7e3d6` to `369e166...` before this
  document was committed. This document is a new file and does not depend on
  those intervening changes.
- MantleOS kernel checkout: the consolidated `os/` tree in the local Mantle
  checkout. `os/` is **untracked** in that checkout: the parent clone's local
  `main` is `8ea13327d15183850fa20a94979eb58525d021c0`, 213 commits behind
  public `main`, and `git status --porcelain os` reports `?? os/`. The tree is
  identified here by its pinned input hashes rather than by a commit on which
  `os/` is tracked:
  - `os/kernel/inputs.sha256.json` SHA-256:
    `3344a2094c8f4bad3ac75b1bec185114a872e602a8b37004ce0fc919368de957`
  - Pinned inputs, all verified against that manifest:
    - `os/kernel/kern_v22j/kernel_sigil_v22j.ub`:
      `829f5fdaec4f843a317700cc2fe51227ef8bec284e84564240889f5407492577`
    - `os/kernel/kern_v22j/ring0_v22j.s`:
      `257806cf80d65ac25d3fb60b5c4527467f035dc25dd4fb2c71b4d3fe683cf5bb`
    - `os/kernel/kern_v22k/make_v22k.py`:
      `657c7c79377a3b18f2a4b19beab12060de1f542a89000754035a36c1e6c6b6c8`
    - `os/kernel/kern_v22k/build_inputs/krt_v3.obj`:
      `f1dc702e8b137c82b4547fd8c260701d5fa52cae74b335a37ea2e22b1870acfc`
    - `os/kernel/kern_v22k/build_inputs/link64_v3.ld`:
      `76e5fb2459ebc72d3a75f868a0663d8a1f37cbe0990478872e0446612f2a34ff`
    - `os/kernel/kern_v22k/testapp/app_ub.fixture`:
      `587c730058cb75ec171cf9b5b703f492b81b9577f0bc7d6586284becb2706e3d`
    - `os/kernel/kern_v22k/elf_preflight.ub`:
      `dc3bf1a2799a7e2d5890e80c6c58f144727208c61cdd9321e437926d8d0654c8`
  - Boot/tooling files:
    - `os/tools/build_kernel.py`:
      `9bf153be48ac9a3f04e17c47bbc80f1736b5f906f072b606fd45f501305ecdbc`
    - `os/tools/build_release.py`:
      `6769f3e1ec2e5a6f6eace562dfa69275cffc15d6a21bc2a6b551309db58f1d12`
    - `os/tools/run_qemu.py`:
      `7c30c7c4ec3fe1bb90002891b7ae298b15f5d90f85bddd4f0f840803945cf189`
- The older `~/ubeloer_pxe/kernel_lineage/kern_v22k` directory is an earlier
  lineage (its `make_v22k.py` SHA-256 is
  `991ff3d9f14eb5b9ab50d763f8abe27652d76274cee9834a4187a737a7fa7b27` and is
  not the consolidated `os/` checkout).

The existing kernel and docs use the names **AsthenOS** and **UBELoER**; this
document uses **MantleOS** for the same `os/` kernel target, matching the
current assignment.

## 2. Current boot evidence and its limits

### 2.1 Recorded RC1 evidence (`os/evidence/`, 2026-12-17)

`os/evidence/rc1-release-manifest.json`
(`cce42ee018bdabb9bebecb8ba57fae03ef99d7882d279dfc11e9a63891bee1e6`)
records the RC1 kernel SHA-256
`4f3866a536765f855721f16a51e99e21d808c2584daa987787a22393f972d892` and
compiler SHA-256
`7356b2d67425494f53b99e793bcd33a94f0fd8b63970a136be9aefa9a5a5da45`.
The recorded QEMU gates are:

- `rc1-qemu-fuzz.txt`: 6 checks, 0 failed. Serial showed `SY T=0000006D ...`,
  `FZ N=00000013 B=00000000 K=1`, and zero `F V=` fault lines.
- `rc1-qemu-network.txt`: `M6.4 GATE: PASS` for the UDP/TFTP socket path,
  including `HELLO-UD` payload and net configuration, with no kernel faults.
- `rc1-qemu-desktop.txt`: `M5-DESKTOP-ORACLE: PASS` (PS/2 focus, close and
  reopen); serial showed `SP E=04002000 X=00000000 K=1` and 0 faults.
- `rc1-qemu-browser.txt`: `M7-BROWSER-PIXEL-ORACLE: PASS` for HTTP `GET /` and
  `/about`, with `BROWSER-HTTP-OK`, `SP E=04002000 X=00000000 K=1`, and 0
  faults.
- `rc1-platform.txt`: unsupported RTL8139 was rejected and the kernel
  self-test completed under TCG.
- `rc1-crucible.txt` records the compiler deep gate (1,561 corpus programs, no
  differences, fixpoint, 111 invalid rejections).

These are real recorded QEMU results, but they are **historical**: the file
timestamps are 2026-12-17, before the 2026-12-26 agent/syscall additions in the
current `os/` tree (`make_v22k.py` has comments through `v22k.150`). The
documented regression driver is `python3 os/tools/run_qemu.py --compiler
<compiler> --kernel <kernel.elf> --out <new-log-dir> --tests fuzz network
desktop browser`; the saved outputs are in `os/evidence/rc1-qemu-*.txt`.
Physical hardware release gates remain open in
`os/docs/RELEASE_CANDIDATE.md`, including physical cold/warm boot, firmware,
USB/storage/NIC coverage, and review of the kernel's RWX load segment.

### 2.1a Fresh control guest boot on current pinned kernel inputs (2026-12-29)

`tools/test_mantleos_binary_vertical.py` was added for the guest gate. A
fresh run on the exact pinned `os/kernel/inputs.sha256.json` inputs produced:

- kernel SHA-256
  `d27d205f964f9c8c66f5802186c04ecf9cb6110baeddf3fb06d9b86c467ab80b`
  (build manifest records the same inputs hashes as §1 and generated Sigil
  SHA-256 `a53e7f79454930e729a221250c51eeae8cd5a73b507ed43c1c0a420b52bd609b`);
- compiler SHA-256
  `0dfb371b64ad1d0cf1fc03c94fb417f0f821db15951b869c9a65d1bee4e16a92`
  (the Dec-19 compiler provenance used by the recorded
  `linux_compat` evidence; see the boot blocker below);
- control native ELF built with `--os` SHA-256
  `bf9b3bcf0cab9da9fdffc909c03dd350dd08114926cbed27de98108baf46734b`;
- QEMU q35/KVM boot with `-kernel <built kernel> -initrd <SIDE sidecar>`,
  typing `spawn` through QMP, produced serial `LNX_OK` and
  `SP E=04002000 X=0000002A K=1`, with 0 `F V=` fault lines and observed
  entry `0x04002000`.

**Boot blocker for current public seed**: building the same pinned kernel
inputs with the current public `rc2.seed`
(`8496df30c6aee917f71a17cd4ddb761a73620c23d771c4fb118b001c862b0299`) fails
during kernel compilation with exit status 67:
`ubeloer: error[E0308]: mismatched types: a condition must be `bool``.
The generated kernel source contains legacy integer-valued conditions such as
`(bitand ...)`/`(bitor ...)`; the current seed enforces boolean conditions,
while the older provenance compiler `0dfb371b...` accepts them and builds the
kernel above. No kernel source edits were made (out of scope per assignment),
so reproducible kernel builds with the current public seed remain blocked.
The fresh control boot therefore establishes the guest gate and existing
loader/ABI path for the pinned kernel inputs with documented old compiler
provenance, not a current-public-seed kernel build.

### 2.1b First dropped-in ELF64/PE32+ producer artifacts run in MantleOS guest

Antigravity's `os_profile="mantleos"` producer handoff commit
`6b1855712708b0b66aa86e155f62f5692e68b87a` materialized MantleOS guest ELFs
from real GCC-compiled inputs:

- `input_elf64.o` (ET_REL, 1024B) SHA-256
  `c5f129f05f38323ab4bb32fbac35212e982e5aee3d00eb8aa4a357366ba7aa4d`;
- `input_pe32plus.dll` (PE32+, 2048B) SHA-256
  `c16f6a4a6c608ca2e37e23245ec9528f57feeb4fa95bcda8a3b9f273205645b2`.

The corrected guest gate (post-launch-tail attribution, entry equality against
the admitted ELF entry, raw byte output check) ran the four staged artifacts
plus Codex's independent ret42 materialization through the existing SIDE
`spawn` path on pinned kernel `d27d205f...` with QEMU q35/KVM:

| Artifact | SHA-256 | Guest result |
| --- | --- | --- |
| ELF64 `ret42` | `d5b2c85cb7edeab4e87eeee69d20fca280d4d382c3fd0fb6733477999040c08b` | entry `0x04000110`, raw LE result `2a00000000000000`, exit `42`, 0 faults |
| PE32+ `ret42` | `b75a3470fdd5bb3b0ab000b168f5d53668d93d243dc173b9bdeb682c15123f05` | entry `0x04000110`, raw LE result `2a00000000000000`, exit `42`, 0 faults |
| ELF64 `add_mul(10,12)` | `9a9b192d884cc2a6b9ef77898d6522e61d43d687b12218deefb97b79be0a34bc` | entry `0x04000110`, raw LE result `2a00000000000000`, exit `42`, 0 faults |
| PE32+ `add_mul(10,12)` | `6fd54b5396136e8552fd3ce948b115f71ef5d2b422620111e6e49973569abac8` | entry `0x04000110`, raw LE result `2a00000000000000`, exit `42`, 0 faults |
| Codex ELF64 `ret42` | `2d1334ef65eb052343d0c2784fcbf41aee4ece65471686ee00576edd2b3336e5` | entry `0x04000110`, raw LE result `2a00000000000000`, exit `42`, 0 faults |

A negative admission run with raw `input_elf64.o` was rejected before boot
(`expected x86-64 ET_EXEC version 1`). The guest gate also passed 10 synthetic
attribution tests covering stale pre-launch success text, missing/wrong current
output, wrong/unattributed entry, raw payload preservation, and pre-launch
faults. Producer artifacts were generated from the reviewed producer commit;
the producer commit was not yet integrated into public `main` at evidence time.

### 2.1c Serial-forgery blocker and out-of-band completion gate

Serial output is guest-writable through ABI v1 syscall 1, so a malicious or
adversarial guest can print an expected payload and a literal
`SP E=... X=0000002A K=1` while continuing to loop in ring 3. The earlier
serial-only gate was therefore blocked by review. The kernel status cells
inspected for a protected completion mailbox are:

- `EXIT_STAT`: `3215896` / `0x311218` (ABI v1 nr 0 writes the u32 exit status
  in `syscall_native_dispatch`; `do_spawn` prints it in the `SP` line;
  `sys_fat_exec` saves/restores it);
- `ring3_live`: `3147852` / `0x30084C` (set in
  `__ubeloer_ring3_enter_cells`; cleared by the native exit path in
  `isr_sys80`);
- `SYST_RET`: `3215880` / `0x311208`; `SYSCALL_NR`: `3215848` / `0x3111E8`;
  entry/stack cells: `3215904`/`3215912` (`0x311220`/`0x311228`); saved kernel
  RSP/RBP: `3215920`/`3215928` (`0x311230`/`0x311238`).

Kernel paging provenance (`pg_own` in `kernel_sigil_v22j.ub`, SHA-256
`829f5fda...`): PML4 at `0x204000`, PDPT at `0x205000`, PD at `0x206000`;
`PD[0..31]` entries are `2 MiB * i | 135` (`0x87` = present|RW|user|PS),
mapping `0..64 MiB` with U/S=1. The user window (`arm16`) maps `PD[32..39]`
with PTEs `|7` (present|RW|user). Therefore the status cells at `0x30084C` and
`0x311xxx` are in user-accessible pages and **not protected from ring-3
direct writes**; `EXIT_STAT` is also not reset by the `spawn` path. QMP memory
observation of these cells alone is not a tamper-proof completion proof, and
no supervisor-protected completion cell exists without a kernel mapping/ABI
change. No kernel mutation was made for this gate correction.

The corrected gate instead uses out-of-band QEMU/hardware state plus kernel
shell liveness, while still treating the post-launch serial tail as untrusted:

1. Wait for the launch marker in the post-launch serial tail, then query HMP
   `info registers` over QMP and require two consecutive samples with
   `CPL=0`, `CS RPL=0`, and `RIP` outside the user window
   `[0x04000000, 0x05000000)`. A looping ring-3 guest stays `CPL=3` in the
   user window and fails/timeouts.
2. Send a fresh per-run random nonce via QMP keyboard (`echo <nonce>`), require
   the kernel shell to echo the nonce and emit a fresh `RDY>` after the
   challenge, and re-sample CPU state to require `CPL=0`/kernel `RIP`. A
   ring-3 guest that never exits cannot service the REPL.
3. Only then apply post-launch-tail output/entry/exit parsing and pass.

The gate re-reads the complete post-launch serial log after the out-of-band
completion and shell-liveness checks and evaluates that final snapshot, never
freezing on an early marker. A guest that prints forged `X=0000002A` and then
delays to `exit(1)` therefore has the authentic later `SP` line
(`X=00000001`) as the last marker, and a guest that later faults has `F V=`
in the final tail.

Evidence on this gate commit:

- `forged_sp_loop.elf` (SHA-256
  `3db0ce7dfdd63fbd7cb6b5439427599974e52938b76aea18607ee2f463f9df38`):
  exits 1, `passed=false`, `kernel_resumed=false`, CPU `CPL=3`, `CS=0x23`,
  `RIP=0x04000126`.
- `forged_sp_delay_exit1.elf` (SHA-256
  `d4e5c72c6c358652685bc9cf18253282b6a87bbc653bf6cb8897529f9b017a7e`):
  exits 1, `passed=false`, authentic final observed exit `1`.
- `forged_sp_delay_fault.elf` (SHA-256
  `ba0fdacefc0c45c2a2beb55b457f8b8eba75b65c35d2af8303c3c7da8b3c05f9`):
  exits 1, `passed=false`, final `faults=1`/rejected.
- Honest control ELF and all five producer artifacts above: `passed=true`,
  `kernel_resumed=true`, shell challenge accepted (nonce output line plus
  fresh `RDY>`), exit 42, and 0 faults.
- Synthetic self-test: 12/12 passing, including forged-marker-then-authentic-
  wrong-exit and forged-marker-then-later-fault cases.

This is a bounded gate hardening, not a blanket kernel-authentication claim.
A future kernel slice should make the completion mailbox genuinely protected
(for example, supervisor-only pages/completion cell and explicit reset on
launch) before relying on QMP memory-cell observation or arbitrary adversarial
guests.

### 2.1d Materialize a dropped-in binary and boot it in one gate

The guest gate accepts `--input-binary` with `--input-entry` to lift an ELF64
or PE32+ function through the existing MantleOS producer. Repeat `--input-arg`
for each integer argument. Use `--input-arg=-1` for a negative value. An
optional `--input-data-base` passes an explicit data address to the producer.
For example, for a `transform(10, 12)` function returning 42:

```bash
python3 tools/test_mantleos_binary_vertical.py \
  --os-root /path/to/os --kernel /path/to/kernel.elf \
  --input-binary /path/to/input.o --input-entry transform \
  --input-arg 10 --input-arg 12 --expect-output-hex 2a00000000000000 \
  --out /path/to/new-guest-run
```

The new output directory contains the input snapshot, materializer log, guest
ELF, sidecar, serial log and report. The report records the input and artifact
hashes and the selected entry and arguments. The guest runs the produced ELF
through `spawn`; the original file is never executed. The producer supports a
bounded set of instructions and functions, so successful runs establish only
the selected function and arguments. The expected output is the raw eight-byte
little-endian result for this producer. The default expected exit is 42 and can
be changed with `--expect-exit`.

On 2026-12-30, the gate booted GCC `-O2` versions of
`long transform(long a, long b) { return a * 3 + b; }` for SysV ELF64 and
Microsoft x64 PE32+. With arguments 10 and 12, both produced the expected
eight bytes, exited 42, and reported zero faults under QEMU/KVM. Both used
kernel SHA-256 `d27d205f964f9c8c66f5802186c04ecf9cb6110baeddf3fb06d9b86c467ab80b`.

| Input | Input SHA-256 | Guest ELF SHA-256 |
| --- | --- | --- |
| ELF64 | `710ed92c60e1bd34d0172c38ad4a1358b7ad1ae9c0aab4458fe74701821584ed` | `aeca6b5678f04b8bf97ce7eee6e5320d330cdbf7a1bb26a7c25bfc3c92f92183` |
| PE32+ | `6cc10e7958d5fb5cad1eb03388c28c3150bcf9dd0f1ac1ba4537d427528d0e42` | `543fa458a650e1ec121bbf5140ee5b35b37dcb0c4ed1d76b4880d83efe2d0a8c` |

The corresponding reports and serial logs are in
`~/Workspace/scratch/2026-12-30_codex_os-dropin-guest-{elf,pe}/`.

### 2.1e Guest execution with relocated writable data

The opt-in probe builds a GCC System V ELF object and a GCC Microsoft x64
object packaged as PE32+. Each fixture updates an initialized volatile global
and reads a constant lookup table. Each case boots a fresh guest, so the
global starts at 10. The probe checks the independent arithmetic result, the
guest report, and an initialized writable load at `0x04100000`.

```bash
python3 tools/probe_mantleos_global_data_guest.py \
  --os-root /path/to/os --kernel /path/to/kernel.elf --out /path/to/new-run
```

On 2026-12-30, all six QEMU/KVM runs passed with zero faults and a successful
shell challenge. Both formats returned 42, 13, and 17 for arguments `(2, 25)`,
`(0, 0)`, and `(-1, -4)` respectively. The kernel SHA-256 was
`d27d205f964f9c8c66f5802186c04ecf9cb6110baeddf3fb06d9b86c467ab80b`.
The ELF input SHA-256 was
`2d8a89b7238661331d727fc9d1eb9bbbf11bf543d09c00ac38a5ce1615b8af18`
and the PE input SHA-256 was
`c0e8f4331c9e7239f51a262086f47945ba1bc6a7a98794820f35a0026fc98401`.
Reports, input snapshots, guest ELFs and serial logs are in
`~/Workspace/scratch/2026-12-30_codex_os-global-data-guest-v2/`.
This covers the selected function and fresh-boot cases. It does not establish
persistent process state across separate guest launches or general PE loading.

### 2.1f Guest execution with eight integer arguments

The opt-in probe compiles a function that weights all eight arguments by their
positions. It checks the compiler output for the two System V stack argument
loads and the four Win64 stack argument loads. It also requires the Win64
function to store its first four register arguments in the caller's shadow
space. The disassemblies are retained with the guest reports. The probe
requires GCC and GNU `objdump` and fails if their output uses a different
instruction pattern.

```bash
python3 tools/probe_mantleos_stack_args_guest.py \
  --os-root /path/to/os --kernel /path/to/kernel.elf --out /path/to/new-run
```

On 2026-12-30, both ELF64 and PE32+ passed two QEMU/KVM guest boots with zero
faults and successful shell challenges. Arguments `(1, 2, 3, 4, 5, 6, 7, 8)`
returned 204. Arguments `(-3, 5, -7, 11, -13, 17, 19, 23)` returned 384.
The kernel SHA-256 was
`d27d205f964f9c8c66f5802186c04ecf9cb6110baeddf3fb06d9b86c467ab80b`.
The ELF input SHA-256 was
`a02fde06b4a29f19d32be9306b2eae7d4a2fd7d86a7dac15fab9edcdc55c2719`.
The PE input SHA-256 was
`c3b8afd6c4a3b5cf2e1c13f375a87280872982c373d0d34140a2a010f30390f7`.
Reports and disassemblies are in
`~/Workspace/scratch/2026-12-30_codex_os-stack-args-guest/`.
This covers integer arguments to one lifted function per boot. It does not
establish floating point argument or variadic calling convention support.

### 2.1g Guest execution with direct calls

The opt-in probe compiles an entry function that calls the same non-inlined
helper twice and combines both results with other live values. It requires
two direct calls to the same target in the disassembly and checks the Win64
caller frame. The disassemblies are retained with the reports. GCC and GNU
`objdump` are required.

```bash
python3 tools/probe_mantleos_calls_guest.py \
  --os-root /path/to/os --kernel /path/to/kernel.elf --out /path/to/new-run
```

On 2026-12-30, ELF64 and PE32+ each passed two QEMU/KVM boots with zero
faults and successful shell challenges. The independent oracle returned 103
for `(3, 7, 11, 13)` and 33 for `(19, -4, 6, 9)`. The kernel SHA-256 was
`d27d205f964f9c8c66f5802186c04ecf9cb6110baeddf3fb06d9b86c467ab80b`.
The ELF input SHA-256 was
`b0c750b23256c5ea37004700189bc705897f1a54ab30dad804bda5640d38908b` and the
PE input SHA-256 was
`8f3f46b49a70779cce080aa1d8958cdfe270800321135bb4f368e930d8cd93cb`.
Reports and disassemblies are in
`~/Workspace/scratch/2026-12-30_codex_os-calls-guest/`.
This covers direct calls in the selected integer functions. Indirect calls,
recursion and exception unwinding remain outside this probe.

### 2.1h Guest execution with bounded control flow

The opt-in probe runs an integer loop with a branch on the low two bits.
It checks the compiled disassembly for the bit test, shift and conditional
backedges before booting. It records the number of iterations on each branch
from an independent Python oracle. GCC and GNU `objdump` are required.

```bash
python3 tools/probe_mantleos_control_flow_guest.py \
  --os-root /path/to/os --kernel /path/to/kernel.elf --out /path/to/new-run
```

On 2026-12-30, eight QEMU/KVM boots passed across ELF64 and PE32+ with zero
faults and successful shell challenges. Inputs `(6, 0)`, `(6, 1)`, `(7, 6)`
and `(10, 7)` returned 6, 3, 4 and 4 respectively. The last two cases each
exercise both branches. The kernel SHA-256 was
`d27d205f964f9c8c66f5802186c04ecf9cb6110baeddf3fb06d9b86c467ab80b`.
The ELF input SHA-256 was
`ff098b7ec335a489951cc840b2d1365004e17b5c5b7398561c21cb26a5301954`.
The PE input SHA-256 was
`6ad204363adae57cb76c5384e3b545df17db174154bbf510a9099749deb3a348`.
Reports and disassemblies are in
`~/Workspace/scratch/2026-12-30_codex_os-flow-guest-v2/`.

An earlier parity branch compiled to `TEST AL,imm8`, which the PE lifter
rejected. The passing probe uses the wider mask shown above. It covers the
selected bounded integer loop and does not establish support for every branch
encoding or arbitrary loops.

### Guest execution of TEST AX and a live zero flag

The opt-in probe compiles a small ELF64 and PE32+ function with an explicit
16-bit accumulator test followed by a conditional jump. It checks the
disassembly for the `66 A9` encoding and the adjacent ZF branch. Each input
runs in a fresh guest through the existing binary vertical gate. The probe
checks the independent expected result, kernel and artifact hashes, shell
challenge, kernel resumption and fault count.

```bash
python3 tools/probe_mantleos_test_ax_guest.py \
  --os-root /path/to/os --kernel /path/to/kernel.elf --out /path/to/new-run
```

On 2026-12-30 eight QEMU/KVM boots passed across both formats with zero
faults. Inputs `0x10000`, `0x8000`, `1` and `0` returned 42, 17, 17 and 42
respectively. The kernel SHA-256 was
`d27d205f964f9c8c66f5802186c04ecf9cb6110baeddf3fb06d9b86c467ab80b`.
The ELF input SHA-256 was
`af4046bf0bfabbc3a1a73f9de8c44d7f0930ecc29cd999c80cdf3a786f4667b5`
and the PE input SHA-256 was
`524aaebcd82720f8eaed680da2b60a1a11b314aea6df1615a604154d375bf4e6`.
Reports, disassemblies and serial logs are in
`~/Workspace/scratch/2026-12-30_codex_os-test-ax-guest/`.
This probe covers the selected AX immediate and ZF branch, including a
nonzero upper bit outside AX. It does not cover arbitrary instruction forms.

### Guest execution with indexed mutable data

The opt-in probe updates a volatile array through one index and reads it
through two indices. It checks the compiler output for an indexed 64-bit
store and subsequent load. The guest artifact must contain the initialized
writable array at `0x04100000`. Each case starts a fresh guest and the
independent oracle computes the result with the updated array, including
indices that alias after masking.

```bash
python3 tools/probe_mantleos_indexed_data_guest.py \
  --os-root /path/to/os --kernel /path/to/kernel.elf --out /path/to/new-run
```

On 2026-12-30 eight QEMU/KVM boots passed across ELF64 and PE32+ with zero
faults and successful shell challenges. Inputs `(2,2,5)`, `(2,1,5)`,
`(7,3,-4)`, and `(0,2,0)` returned 1212, 512, 707, and 703 respectively.
The kernel SHA-256 was
`d27d205f964f9c8c66f5802186c04ecf9cb6110baeddf3fb06d9b86c467ab80b`.
The ELF input SHA-256 was
`52867f7ef4de385cfc1b30b9ee73c322935a68fc3b455faa04f83a3ac4e15677`
and the PE input SHA-256 was
`39ac1d4bb311f5aa92d3d5fa2576c846032c2f8abb0c3050a2ff95b7c302628e`.
Reports, disassemblies and serial logs are in
`~/Workspace/scratch/2026-12-30_codex_os-indexed-data-guest/`.
The probe covers indexed mutation and subsequent reads within one invocation.
It does not establish persistence across separate guest launches.

### Guest execution with indexed stack-local arrays

The opt-in probe initializes a four-element volatile local array from an
argument, updates one indexed element and reads two indexed elements. The
compiler disassembly must show an indexed 64-bit stack store and subsequent
load. The independent oracle covers aliasing and distinct indices after masking.

```bash
python3 tools/probe_mantleos_stack_locals_guest.py \
  --os-root /path/to/os --kernel /path/to/kernel.elf --out /path/to/new-run
```

On 2026-12-30 eight QEMU/KVM boots passed across ELF64 and PE32+ with zero
faults and successful shell challenges. Inputs `(2,2,3,5)`, `(2,1,3,5)`,
`(7,3,3,-4)`, and `(0,2,3,0)` returned 1212, 512, 707, and 703.
The kernel SHA-256 was
`d27d205f964f9c8c66f5802186c04ecf9cb6110baeddf3fb06d9b86c467ab80b`.
The ELF input SHA-256 was
`53c91290b6eec7e6d7f5263ba25e24388ecca4e233347fdefd6593818be497d8`
and the PE input SHA-256 was
`7268771c5763008a936d69e19f4226d467cd4601ed8e6ed81d75a4133e22cf0e`.
Reports, disassemblies and serial logs are in
`~/Workspace/scratch/2026-12-30_codex_os-stack-locals-guest/`.
This covers a bounded initialized local array, including the System V red zone
and Win64 stack frame emitted by the tested compiler. Dynamic stack allocation
and arbitrary stack layouts remain outside this probe.

### Guest execution with integer division and remainder

The opt-in probe compiles signed and unsigned 64-bit quotient/remainder
functions for ELF64 and PE32+. It requires actual `IDIV` and `DIV` in the
disassembly. Each case boots a fresh guest and compares a combination of the
quotient and remainder with an independent Python oracle. Signed division
truncates toward zero. The inputs exclude zero divisors and signed overflow.

```bash
python3 tools/probe_mantleos_division_guest.py \
  --os-root /path/to/os --kernel /path/to/kernel.elf --out /path/to/new-run
```

On 2026-12-30 fourteen QEMU/KVM boots passed across both formats with zero
faults and successful shell challenges. Cases include negative signed dividends
and divisors, a quotient of zero, and unsigned values with the high bit set.
The kernel SHA-256 was
`d27d205f964f9c8c66f5802186c04ecf9cb6110baeddf3fb06d9b86c467ab80b`.
The ELF input SHA-256 was
`023274b7456de68ef7a2b4c9156448c5bb04391b7de4c8851647fac48c725342`
and the PE input SHA-256 was
`f1205dbc5ca490333370e5fed298f26a799a4b1baa169e0f76795e4d663e1eb8`.
Reports, disassemblies and serial logs are in
`~/Workspace/scratch/2026-12-30_codex_os-division-guest/`.
Division exceptions and arbitrary double-width dividends remain outside this
probe.

### Guest execution with scalar binary64 arithmetic

The opt-in probe passes IEEE binary64 bit patterns through integer arguments
and returns the result as bits. It checks disassembly for `MOVQ`, `MULSD`
and `ADDSD`, then compares each guest result with an independent Python
calculation. The selected finite inputs and intermediate results are exactly
representable in binary64.

```bash
python3 tools/probe_mantleos_f64_guest.py \
  --os-root /path/to/os --kernel /path/to/kernel.elf --out /path/to/new-run
```

On 2026-12-30 eight QEMU/KVM boots passed across ELF64 and PE32+ with zero
faults and successful shell challenges. The four results were 3.875, -13.0,
7.0, and 0.5000000018626451. The last result also has nonzero low 32 bits.
The kernel SHA-256 was
`d27d205f964f9c8c66f5802186c04ecf9cb6110baeddf3fb06d9b86c467ab80b`.
The ELF input SHA-256 was
`b78a312b7e4a8289314ea037b34f53c286134fa5c2b306437696d17322238c87`
and the PE input SHA-256 was
`f7ac2cba548f182153cd3795442fcd8f0759d6a087f18f1a338c6218170b3f31`.
Reports, disassemblies and serial logs are in
`~/Workspace/scratch/2026-12-30_codex_os-f64-guest-v2/`.
This probe covers scalar multiply and add with integer bit-pattern entry
arguments. NaNs, infinities, rounding modes, floating-point ABI arguments and
exception handling remain outside its scope.

### Guest execution with scalar integer and binary64 conversions

The opt-in probe converts signed 64-bit integers to binary64 and finite
binary64 values to signed integers with truncation toward zero. The entry ABI
uses integer bit patterns. The disassembly must include `CVTSI2SD`,
`CVTTSD2SI` and `MOVQ`. The integer-to-float fixture uses explicit scalar
assembly to avoid unrelated compiler-generated XMM zeroing.

```bash
python3 tools/probe_mantleos_convert_guest.py \
  --os-root /path/to/os --kernel /path/to/kernel.elf --out /path/to/new-run
```

On 2026-12-30 fourteen QEMU/KVM boots passed across ELF64 and PE32+ with zero
faults and successful shell challenges. Cases include negative values,
fractional truncation toward zero and an exactly representable large integer.
The kernel SHA-256 was
`d27d205f964f9c8c66f5802186c04ecf9cb6110baeddf3fb06d9b86c467ab80b`.
The ELF input SHA-256 was
`19a9d5c1ebbac3cb3f69e2742c7eccb87397ef228d58b90e6ecf93d57c14fdec`
and the PE input SHA-256 was
`03c17c54ce6fcd184e99038ac84d0ecb8bbaed646592fc911894a2b0ffcad7fe`.
Reports, disassemblies and serial logs are in
`~/Workspace/scratch/2026-12-30_codex_os-convert-guest-v2/`.
The probe excludes NaNs, infinities, out-of-range conversions and nondefault
rounding modes. It does not exercise floating-point argument registers.

### Guest execution with scalar binary64 comparisons

The opt-in probe compares two finite binary64 values supplied as integer bit
patterns. It checks disassembly for `UCOMISD`, `SETA` and `SETB`, then
compares the signed three-way result against an independent Python oracle.
The fixture uses explicit scalar assembly to exercise the modeled comparison.

```bash
python3 tools/probe_mantleos_fcmp_guest.py \
  --os-root /path/to/os --kernel /path/to/kernel.elf --out /path/to/new-run
```

On 2026-12-30 twelve QEMU/KVM boots passed across ELF64 and PE32+ with zero
faults and successful shell challenges. Cases cover less, greater, equality,
negative ordering and signed-zero equality. The kernel SHA-256 was
`d27d205f964f9c8c66f5802186c04ecf9cb6110baeddf3fb06d9b86c467ab80b`.
The ELF input SHA-256 was
`952abf1c8bcda0625bed8164d7a74ea379d0d6d6c689846f762d060f6bb5f933`
and the PE input SHA-256 was
`633c0f8bb50e57da71b40e3a11f94e133e91fcc520546fecbc73526c505b592b`.
Reports, disassemblies and serial logs are in
`~/Workspace/scratch/2026-12-30_codex_os-fcmp-guest/`.
Unordered NaN comparisons and floating-point argument registers remain outside
the probe.

### Guest execution with scalar binary64 division

The opt-in probe divides finite binary64 values supplied as integer bit
patterns. It checks disassembly for `MOVQ` and `DIVSD`, then compares the
result bits with an independent Python calculation. Cases include exact and
rounded quotients and negative operands.

```bash
python3 tools/probe_mantleos_fdiv_guest.py \
  --os-root /path/to/os --kernel /path/to/kernel.elf --out /path/to/new-run
```

On 2026-12-30 twelve QEMU/KVM boots passed across ELF64 and PE32+ with zero
faults and successful shell challenges. Inputs `(1,3)`, `(-7,2)`,
`(5,-3)`, `(0,2)`, `(2,4)` and `(22,7)` matched the expected result bits.
The kernel SHA-256 was
`d27d205f964f9c8c66f5802186c04ecf9cb6110baeddf3fb06d9b86c467ab80b`.
The ELF input SHA-256 was
`26730a2d5fb28a260b185a02a1b6d9c16deefd7b9bdc816a125b964056d8d24b`
and the PE input SHA-256 was
`c2ecab9e8c28170752ec8f12d9134c3837f583feaae5506ceb327a93399ef8aa`.
Reports, disassemblies and serial logs are in
`~/Workspace/scratch/2026-12-30_codex_os-fdiv-guest/`.
The probe excludes zero divisors, NaNs, infinities, subnormal behavior and
nondefault rounding modes.

### Guest execution with scalar binary64 square root

The opt-in probe computes square roots of finite nonnegative binary64 values
supplied as integer bit patterns. It checks disassembly for `MOVQ` and
`SQRTSD`, then compares result bits with Python's square-root calculation.
The fixture uses explicit scalar assembly.

```bash
python3 tools/probe_mantleos_fsqrt_guest.py \
  --os-root /path/to/os --kernel /path/to/kernel.elf --out /path/to/new-run
```

On 2026-12-30 twelve QEMU/KVM boots passed across ELF64 and PE32+ with zero
faults and successful shell challenges. Inputs included 0, 0.25, 2, 4,
12345.5 and the binary64 representation of 1/3, covering exact and rounded
roots. The kernel SHA-256 was
`d27d205f964f9c8c66f5802186c04ecf9cb6110baeddf3fb06d9b86c467ab80b`.
The ELF input SHA-256 was
`f48dde2fa29a21c2c603020ac6bc8e1a9f66295929194dd2a10102fe239ac173`
and the PE input SHA-256 was
`09149ecc874bfc6fca4e6e30a26ae0a7d36b9b85f64c4b5f18eca7e9c796985f`.
Reports, disassemblies and serial logs are in
`~/Workspace/scratch/2026-12-30_codex_os-fsqrt-guest/`.
The probe excludes negative inputs, special values, subnormal behavior and
nondefault rounding modes.

### Guest execution with zero initialized BSS data

The opt-in probe reads an uninitialized global, adds a supplied value, writes
it back and reads it again. It checks ELF NOBITS and PE uninitialized section
headers, then verifies that the materialized guest has a zero filled writable
load at the requested address. The ELF fixture is compiled from C. The PE
fixture uses a minimal image with RIP-relative instructions targeting `.bss`.

```bash
python3 tools/probe_mantleos_bss_guest.py \
  --os-root /path/to/os --kernel /path/to/kernel.elf --out /path/to/new-run
```

On 2026-12-30 eight QEMU/KVM boots passed across ELF64 and PE32+ with zero
faults and successful shell challenges. Inputs 0, 42, -17 and 4294967297
returned the same values, including the full 64-bit result. The kernel
SHA-256 was
`d27d205f964f9c8c66f5802186c04ecf9cb6110baeddf3fb06d9b86c467ab80b`.
The ELF input SHA-256 was
`09ffed0a993fd35a8efbddd94b7800d98c228328aba11b93dcbb165f077d4a55`
and the PE input SHA-256 was
`3be5cf748a07decd2865d75d868bcaa3be96fd4dc52c12cdeea210d86296bcba`.
Reports and serial logs are in
`~/Workspace/scratch/2026-12-30_codex_os-bss-guest/`.
Each run starts a fresh guest. The materializer emits the zero bytes in the
load image, so the probe does not establish lazy page initialization or state
persistence across launches.

### Guest execution from a linked ELF64 input

The opt-in probe compiles and links a fixed-address ELF64 executable. It
checks that the ELF entry names the selected function and that its writable
data is linked at `0x04100000`. The drop-in materializer receives the same
data base and the guest checks the function result against an independent
calculation. Each run verifies the initialized data in the materialized load.

```bash
python3 tools/probe_mantleos_linked_elf_guest.py \
  --os-root /path/to/os --kernel /path/to/kernel.elf --out /path/to/new-run
```

On 2026-12-30 four QEMU/KVM boots passed with zero faults and successful
shell challenges. Inputs 0, 25, -20 and 100 returned 51, 126, -9 and 351.
The kernel SHA-256 was
`d27d205f964f9c8c66f5802186c04ecf9cb6110baeddf3fb06d9b86c467ab80b`.
The linked ELF SHA-256 was
`786495f9c4135c83a0573799d78941fbc6016579e2fc1531e7e85df48cb1a72b`.
Reports, source, linker script and serial logs are in
`~/Workspace/scratch/2026-12-30_codex_os-linked-elf-guest/`.
The probe covers one static executable with a fixed data address. It uses
the materializer's entry harness and does not exercise a dynamic linker or
a process startup stack.

### Guest execution with a linked ELF pointer

The opt-in probe links an ELF64 executable containing a pointer initialized
to an array element in writable data. It checks the symbol addresses and
pointer bytes in both the linked input and the materialized guest load.
The guest dereferences the pointer, updates the element and reads it again.

```bash
python3 tools/probe_mantleos_linked_pointer_guest.py \
  --os-root /path/to/os --kernel /path/to/kernel.elf --out /path/to/new-run
```

On 2026-12-30 four QEMU/KVM boots passed with zero faults and successful
shell challenges. Inputs 0, 25, -20 and 100 returned 34, 59, 14 and 134.
The kernel SHA-256 was
`d27d205f964f9c8c66f5802186c04ecf9cb6110baeddf3fb06d9b86c467ab80b`.
The linked ELF SHA-256 was
`aefbea8fd8c01b7454b2e8fd8a65e254853356ec8687df9e6d46894562873a19`.
The pointer at `0x04100000` referred to the second array element at
`0x04100018`. Reports, source, linker script and serial logs are in
`~/Workspace/scratch/2026-12-30_codex_os-linked-pointer-guest/`.
This covers a fixed address pointer in one static executable. Dynamic
relocations and process startup remain outside the probe.

### Guest execution with a relocated PE32+ pointer

The opt-in probe builds a minimal PE32+ image with a DIR64 relocation for
a pointer to an initialized data value. It checks the preferred-base pointer
in the input and the rewritten pointer in the materialized writable load.
The guest dereferences the pointer, updates the value and reads it back.

```bash
python3 tools/probe_mantleos_pe_reloc_guest.py \
  --os-root /path/to/os --kernel /path/to/kernel.elf --out /path/to/new-run
```

On 2026-12-30 four QEMU/KVM boots passed with zero faults and successful
shell challenges. Inputs 0, 25, -20 and 100 returned 17, 42, -3 and 117.
The input pointer `0x140003008` was rewritten to `0x04100008`.
The kernel SHA-256 was
`d27d205f964f9c8c66f5802186c04ecf9cb6110baeddf3fb06d9b86c467ab80b`.
The PE input SHA-256 was
`0b3821a142c89a7e66ed196ae7c3d6f8a7772603d2750a21e9925e60eafc7710`.
Reports and serial logs are in
`~/Workspace/scratch/2026-12-30_codex_os-pe-reloc-guest/`.
The fixture covers a single data pointer relocation and uses the materializer
function harness. Imported functions and a Windows process startup are outside
the probe.

### Guest execution with a PE pointer chain across sections

The opt-in probe builds a minimal PE32+ image with two DIR64 relocations.
A pointer in the read-only input section refers to a pointer in the writable
section, which refers to a value in that section. The probe verifies the
preferred-base addresses and both rewritten addresses in the guest load.
The guest follows the chain, updates the value and reads it back.

```bash
python3 tools/probe_mantleos_pe_chain_guest.py \
  --os-root /path/to/os --kernel /path/to/kernel.elf --out /path/to/new-run
```

On 2026-12-30 four QEMU/KVM boots passed with zero faults and successful
shell challenges. Inputs 0, 25, -20 and 100 returned 17, 42, -3 and 117.
The input pointers `0x140004000` and `0x140004008` became
`0x04100200` and `0x04100208` in the materialized load.
The kernel SHA-256 was
`d27d205f964f9c8c66f5802186c04ecf9cb6110baeddf3fb06d9b86c467ab80b`.
The PE input SHA-256 was
`85d000e2ffcda3d874efb664090787ba5da384696044e8bf9d4aa7e15eb1d185`.
Reports and serial logs are in
`~/Workspace/scratch/2026-12-30_codex_os-pe-chain-guest/`.
The fixture uses a single chain in a synthetic image. The guest load combines
the input data sections, so this probe does not establish separate runtime
page permissions for those sections.

### Guest execution with a static PIE relocation

The opt-in probe compiles an ELF64 static PIE with a pointer initialized
to an array element. It checks the ET_DYN type, absence of a dynamic
interpreter, the R_X86_64_RELATIVE relocation and the original pointer.
It then checks the rebased pointer in the materialized guest load. The guest
dereferences it, updates the element and reads it again.

```bash
python3 tools/probe_mantleos_static_pie_guest.py \
  --os-root /path/to/os --kernel /path/to/kernel.elf --out /path/to/new-run
```

On 2026-12-30 four QEMU/KVM boots passed with zero faults and successful
shell challenges. Inputs 0, 25, -20 and 100 returned 34, 59, 14 and 134.
The kernel SHA-256 was
`d27d205f964f9c8c66f5802186c04ecf9cb6110baeddf3fb06d9b86c467ab80b`.
The static PIE SHA-256 was
`4c0864b736a13ef40a426c1f95832e52f0a92bd6a4deca8e9d64b8c05907628c`.
Reports, source and serial logs are in
`~/Workspace/scratch/2026-12-30_codex_os-static-pie-guest/`.
The fixture uses one relative data relocation and the materializer's
function harness. Shared library imports, a dynamic linker and process
startup remain outside this probe.

### Guest execution with calls in a static PIE

The opt-in probe compiles a static PIE whose entry calls the same helper
twice. The helper updates shared data through a pointer with an
R_X86_64_RELATIVE relocation. The entry combines both return values.
The probe checks the relocation, pointer bytes, direct call targets and
materialized guest data before comparing results with the arithmetic oracle.

```bash
python3 tools/probe_mantleos_pie_calls_guest.py \
  --os-root /path/to/os --kernel /path/to/kernel.elf --out /path/to/new-run
```

On 2026-12-30 four QEMU/KVM boots passed with zero faults and successful
shell challenges. Inputs 0, 25, -20 and 100 returned 69, 194, -31 and 569.
The kernel SHA-256 was
`d27d205f964f9c8c66f5802186c04ecf9cb6110baeddf3fb06d9b86c467ab80b`.
The static PIE SHA-256 was
`f7840bb6a053212cd0318bf055e5472241e3c015360a7ed50b774c3ab9c8e456`.
Reports, source, disassembly and serial logs are in
`~/Workspace/scratch/2026-12-30_codex_os-pie-calls-guest/`.
The probe covers two direct calls within one invocation. Indirect calls,
shared library imports and process startup remain outside its scope.

### Guest execution with bounded recursive calls

The opt-in probe compiles a static PIE with a recursive integer helper.
The helper retains each argument across a direct recursive call. The probe
checks the ELF entry and disassembly for the call and saved stack register,
then compares the guest result with the sum of integers through the input.

```bash
python3 tools/probe_mantleos_recursion_guest.py \
  --os-root /path/to/os --kernel /path/to/kernel.elf --out /path/to/new-run
```

On 2026-12-30 four QEMU/KVM boots passed with zero faults and successful
shell challenges. Inputs 0, 1, 5 and 12 returned 1, 2, 16 and 79.
The kernel SHA-256 was
`d27d205f964f9c8c66f5802186c04ecf9cb6110baeddf3fb06d9b86c467ab80b`.
The static PIE SHA-256 was
`b46c7ff5961c41b042d93dac0bf5e42408e654c9d48a5c8806447f0a25bc70d6`.
Reports, source, disassembly and serial logs are in
`~/Workspace/scratch/2026-12-30_codex_os-recursion-guest-v2/`.
The probe covers one recursive helper to depth 12. Stack exhaustion,
indirect calls and exception unwinding remain outside the probe.

### Guest execution with a linked switch table

The opt-in probe compiles a static PIE with an eight case integer switch.
It checks the read-only table address and its targets in `.text`, along with
the compiler's indirect dispatch instructions. The guest runs each case
and the default against an independent arithmetic oracle.

```bash
python3 tools/probe_mantleos_switch_guest.py \
  --os-root /path/to/os --kernel /path/to/kernel.elf --out /path/to/new-run
```

On 2026-12-30 ten QEMU/KVM boots passed with zero faults and successful
shell challenges. With operands 12 and 5, cases 0 through 7 returned
17, 7, 60, 9, 13, 29, 1 and 24. Inputs -1 and 8 returned -1.
The kernel SHA-256 was
`d27d205f964f9c8c66f5802186c04ecf9cb6110baeddf3fb06d9b86c467ab80b`.
The static PIE SHA-256 was
`e606f4a09e7d87221981f42c3ceb8ad56d6c2109d94b0760bf0a611237b92f7a`.
Reports, source, disassembly and serial logs are in
`~/Workspace/scratch/2026-12-30_codex_os-switch-guest/`.
The materializer lowers this compiler's bounded table to conditional
branches. General indirect jumps and writable tables remain outside the probe.

### Guest execution from a stripped static PIE

The opt-in probe compiles a two-function ELF64 static PIE and strips all
symbols. It checks that the entry and code bytes match the original image,
that no symbol table or interpreter remains, and that the entry calls the
helper twice. The materializer selects the discovered `_start` function.
The guest result is checked against an independent arithmetic calculation.

```bash
python3 tools/probe_mantleos_stripped_guest.py \
  --os-root /path/to/os --kernel /path/to/kernel.elf --out /path/to/new-run
```

On 2026-12-30 four QEMU/KVM boots passed with zero faults and successful
shell challenges. Inputs -7, 0, 5 and 100 returned -22, 20, 50 and 620.
The kernel SHA-256 was
`d27d205f964f9c8c66f5802186c04ecf9cb6110baeddf3fb06d9b86c467ab80b`.
The stripped ELF SHA-256 was
`00e72e4bc307ced84b4ed08eb4915f44317b0cbca4bb107ee0e1aa667a14e0e3`.
The original ELF SHA-256 was
`f7d9af8e38bab6f66643de52179fa2108d109a3f918e20e9fd2e20da96737197`.
Reports, both images, source, disassembly and serial logs are in
`~/Workspace/scratch/2026-12-30_codex_os-stripped-guest-v2/`.
The entry uses the materializer's function harness. General stripped
program startup, indirect calls and dynamic imports remain outside this probe.

### Guest execution with a stripped PIE data pointer

The opt-in probe strips a static PIE containing a relative data pointer
relocation and a helper called twice. It checks that code, data and relocation
bytes survive stripping, then verifies the original and rewritten pointers.
The guest discovers the entry and helper, updates the pointed value twice
and returns the combined results.

```bash
python3 tools/probe_mantleos_stripped_ptr_guest.py \
  --os-root /path/to/os --kernel /path/to/kernel.elf --out /path/to/new-run
```

On 2026-12-30 four QEMU/KVM boots passed with zero faults and successful
shell challenges. Inputs 0, 25, -20 and 100 returned 35, 110, -25 and 335.
The kernel SHA-256 was
`d27d205f964f9c8c66f5802186c04ecf9cb6110baeddf3fb06d9b86c467ab80b`.
The stripped ELF SHA-256 was
`6609df053bfa52c88338d041c2a0773fe77bf355aea8e82e89d46189611592b4`.
The original ELF SHA-256 was
`2bf126f3f8260501e5517a70b5b7f40677d3f0df9ffecce48832e1b1a2390ca2`.
Reports, both images, source, disassembly and serial logs are in
`~/Workspace/scratch/2026-12-30_codex_os-stripped-ptr-guest/`.
The fixture has one relative data relocation and uses the materializer's
function harness. Dynamic imports and process startup remain outside this probe.

### Guest execution with a stripped switch table

The opt-in probe strips a static PIE containing an eight case integer switch.
It checks that the entry, code and read-only table survive stripping, then
runs each case and the default through the discovered `_start` function.
The table targets are checked against the executable text range.

```bash
python3 tools/probe_mantleos_stripped_switch_guest.py \
  --os-root /path/to/os --kernel /path/to/kernel.elf --out /path/to/new-run
```

On 2026-12-30 ten QEMU/KVM boots passed with zero faults and successful
shell challenges. With operands 12 and 5, cases 0 through 7 returned
17, 7, 60, 9, 13, 29, 1 and 24. Inputs -1 and 8 returned -1.
The kernel SHA-256 was
`d27d205f964f9c8c66f5802186c04ecf9cb6110baeddf3fb06d9b86c467ab80b`.
The stripped ELF SHA-256 was
`5a7c427df977685da003aa8feecf20f2be35b4b016db917a743369915e6094af`.
The original ELF SHA-256 was
`e606f4a09e7d87221981f42c3ceb8ad56d6c2109d94b0760bf0a611237b92f7a`.
Reports, images, source, disassembly and serial logs are in
`~/Workspace/scratch/2026-12-30_codex_os-stripped-switch-guest/`.
This covers the selected read-only table and function harness. General indirect
jumps and process startup remain outside the probe.

### 2.2 Recorded Linux-compat admission experiment (local untracked, 2026-12-18)

The local Mantle checkout also contains an untracked
`language_release/linux_compat/` experiment (not present in public `main`
`369e166...`; public `language_release/` tracks only `annotated/` and `antt/`).
Its README and evidence are directly relevant to the binary vertical:

- Translator: `language_release/linux_compat/translate.py` SHA-256
  `a034a4b26635f009680d1c37d0854b2fe3a67d9a945c8531a43e0a78343ba153`.
- QEMU test: `language_release/linux_compat/qemu_test.py` SHA-256
  `a87261c9439df12bd301ea5b070f5c41e65c5cbc125cd6c160305196ddd6ab84`.
- Fixture `hello.S` SHA-256
  `4437e53fa15ecabf8a9affb14ed1ae559c1b97dfe08ae301cb6f4f6a99f8c5b5`,
  linker script `user.ld` SHA-256
  `087d5b87276ad6fff109d6badb835554beef2f1641e0a5fb73694a78881b8803`.
- Reproduce with
  `python3 language_release/linux_compat/qemu_test.py --out <new-dir>`
  (or `--kernel <kernel.elf>` to test an existing build). The test builds the
  `os/` kernel when no kernel is supplied, creates a FAT32 image, boots
  `qemu-system-x86_64 -machine q35 -accel tcg -m 512 -kernel <kernel.elf>`,
  types `ataid`, `gptsel`, `fatinit`, and `run <name>.elf` via QMP, and saves
  per-boot serial logs and `report.json`/`provenance.json` in the output
  directory. The recorded evidence directory is
  `language_release/evidence/linux_compat_admission_rc2/`.
- `language_release/evidence/linux_compat_admission_rc2/report.json`
  (`a99de84db41924554bd871482c1776d4974ddf1495afd837a18989ac0bc3039a`)
  records a kernel SHA-256 of
  `ea0c9bca123e0c606f7a721b6da23ef8a95003679cf0bed1a8882d2f8bec1950`
  (a different build from both the RC1 manifest and the current pinned kernel
  source) and records:
  - raw Linux ELF without the `.note.ubmeta` ABI note: rejected with `NUB`;
    the eight destination bytes at `0x04000000` remained zero after rejection;
  - altered ELF with first PT_LOAD at `0x041e0000`: rejected with `ELBAD`; the
    eight destination bytes at `0x041e0000` remained zero after rejection;
  - translated ELF (built by the compiler with `--os` from the translated
    Sigil): run through the FAT `run native.elf` path, printed `LNX_OK` and
    `SP E=04002000 X=0000002A K=1`, with 0 faults;
  - desktop and browser QEMU regression logs passed on that same kernel
    (`os-regression.json`), and repeat translation/build produced
    byte-identical output.

The experiment translates a tiny static Linux `write`/`exit` ELF into MOM
`Microop` records (trace SHA-256
`dc0ddfcd32ebd93f4cc47dec410d0ac70c8ea7c2905c5cd86d17b007a613c34d`), then
emits Sigil source and compiles it with `--os`. It is **not** the MOM native
materializer: it goes through the compiler and only supports constant register
loads, one RIP-relative address, one 1–7 byte stdout write, and a constant
exit status. It rejects dynamic executables, branches, general memory access,
and other syscalls.

The repository's tracked `docs/` also references this experiment in
`os/docs/LANGUAGE_NORTH_STARS.md` when viewed from the local consolidated
checkout; the experiment and its evidence are local untracked material, not a
public-`main` commit.

### 2.3 What this proves and does not prove

Proven today, for the recorded compiler `--os` ELFs and the recorded kernel,
and for the first OS-profile producer artifacts in §2.1b:

1. The kernel has an ELF admission path, user-window mapping, ring-3 entry,
   ABI v1 `int 0x80` dispatch, serial write, and exit-status recording.
2. A compiler-emitted OS ELF with the native ABI note and in-window W^X loads
   runs via the FAT `run` path and the sidecar `spawn` path.
3. The first dropped-in GCC ELF64 and Win64 PE32+ `ret42`/`add_mul` MOM
   materializations with `os_profile="mantleos"` run in the MantleOS guest via
   the existing `spawn` path and produce exact raw 8-byte result output and
   exit 42 (§2.1b).
4. Missing ABI note, raw non-executable input, and out-of-range loads are
   rejected before segment copy, at least for the tested fixtures.

Not proven by those runs:

1. That the default Linux-profile `native_materialize.py` output is loadable
   in MantleOS; its layout, missing ABI note, and Linux-host syscall harness
   remain incompatible (see §4). The `mantleos` profile artifacts work for the
   narrow no-data/no-TLS/no-foreign-syscall ret42/add_mul scope only.
2. That the current 2026-12-26 `os/` kernel source builds with the current
   public seed. It builds and control-boots with the older recorded compiler
   provenance `0dfb371b...` (§2.1a), but current public seed `8496df30...`
   rejects generated kernel conditions with exit 67 (`E0308`). No matching
   recorded evidence files for `os/tests/opencode_agent_smoke.py` or
   `os/tests/agent_desktop_smoke.py` were found in `os/evidence/`.
3. Physical hardware behavior. A host-side Linux execution test (including
   `tools/mantle_dropin.py run` or `native_materialize` tests) is not a
   MantleOS boot test.

## 3. Existing contracts

### 3.1 Compiler `--os` producer (the working reference producer)

In the public Mantle tree at `369e166...`:

- `mantle_primitives/self_compiler/emit/elf/crate_to_elf.ub` switches the ELF
  writer to `os_mode`; `emit/x86_64/encoder.ub` encodes `MicroopKind::Syscall`
  as `CD 80` (`int 0x80`) when `os_mode` is true instead of Linux `0F 05`.
- `mantle_primitives/self_compiler/emit/elf/writer.ub` uses an execution base
  of `0x04000000` in OS mode, reserves a program header for `PT_NOTE`, and
  emits `.note.ubmeta` via `add_ubmeta_note_default`.
- `emit/elf/section_builder.ub` defines the 36-byte ABI v1 note:
  - `namesz = 8`, `descsz = 16`, `type = 1`;
  - name bytes `"UBELoER\0"` (`55 42 45 4c 6f 45 52 00`);
  - descriptor `(abi_major=1, abi_minor=0, min_kernel=23, flags=0)`.
- OS-mode code uses a fixed in-window heap seed at `0x04500000` with size
  `0x00A00000`; its `_start` stub terminates with `xor eax,eax; int 0x80; hlt`
  (native ABI v1 exit number 0).
- Syscall numbers in `--os` programs are already MantleOS ABI v1 numbers, not
  a translation of arbitrary Linux syscall numbers. The kernel ABI v1 table
  (`syscall_native_dispatch` in `make_v22k.py`) provides: 0 exit, 1 write
  (serial and optional capture; window-validated), 2 open, 3 read, 4 close,
  5 sbrk, 6 ticks, 7 kget, 15 info, 16 count, 17–19 framebuffer, 20–25 network
  sockets, 26–29 FAT32/exec. Unknown numbers return `-EINVAL` (`0xFFFFFFEA`).
- `tools/build_release.py::validate_app` checks the produced app ELF and
  emits the sidecar header used by `spawn`.

### 3.2 Kernel loader and runtime ABI

In `os/kernel/kern_v22k/make_v22k.py` and
`os/kernel/kern_v22k/elf_preflight.ub` (hashes in §1):

- **Sidecar/staging layout**: sidecar header begins with `SIDE` (`0x45444953`
  LE), version `2` at `+4`, image offset `32` at `+24`, and image length at
  `+28`; the ELF image starts at `0x05000020`. `os/tools/build_release.py`
  writes `b"SIDE" + struct.pack("<7I", 2, 32, 0, 32, 0, 32, len(payload)) +
  payload`.
- **Admission (`elf_admit`)**:
  - sidecar image offset `ao` in `[32, 6291392]`, image length `size` in
    `[64, 6291456 - ao]`;
  - ELF64 little-endian, ET_EXEC (`e_type == 2`), EM_X86_64 (`e_machine ==
    62`), `e_version == 1`, `e_ehsize == 64`, `e_phentsize == 56`, `phoff >=
    64`, `phoff <= size`, `1 <= phnum <= 64`, `phnum * 56 <= size - phoff`;
  - reject `PT_DYNAMIC` (2) and `PT_INTERP` (3);
  - `PT_LOAD` (1): `filesz <= memsz`, `va >= 0x04000000`, `va <= 0x041e0000`,
    `memsz <= 0x041e0000 - va`, reject W+X (`(flags & 3) == 3`), no overlap
    with earlier `PT_LOAD`s, and `e_entry` must lie in an executable segment;
  - `PT_NOTE` (4): requires a 36-byte note with `namesz=8`, `descsz=16`,
    `type=1`, name `"UBELoER\0"`, and descriptor first u32 `abi_major == 1`
    (it does not check minor/min_kernel/flags); note is read from the staged
    image at `ea + p_offset`;
  - returns `0` admit, `1` for valid ELF structure without the native ABI note
    (`do_spawn` prints `NUB`), `2` for malformed/out-of-range loads (`ELBAD`).
  - The preflight reads only the low 32 bits of 64-bit ELF fields (offsets,
    VAs, file/mem sizes); all current OS window addresses are below 4 GiB.
- **Entry paths**:
  - `do_spawn` wraps `do_spawn_unchecked`: arms the parent user window with
    `arm16` (16 MiB at `0x04000000..0x05000000`), calls `elf_admit`, copies
    each `PT_LOAD` to its VA, zeroes BSS, and enters ring 3 at `e_entry` with
    user stack top `0x041f0000` (the top 64 KiB `0x041e0000..0x041f0000` is
    reserved below the stack pointer). `run <file>` reads a FAT file into the
    staging window and calls `do_spawn`.
  - `sys_fat_exec` (ABI v1 syscall 29: `name_ptr, out_buf, out_cap`) reads a
    FAT file into the same staging area, calls `elf_admit`, temporarily
    switches `PD[32..39]` to isolated child physical RAM
    `0x10000000..0x11000000` (same VA window `0x04000000..0x05000000`), copies
    `PT_LOAD`s, sets `RSP0=0x228000`, child stack top `0x041f0000`, enables up
    to 4 KiB stdout capture, and runs ring 3 until ABI v1 syscall 0 exits and
    returns the child exit status to the caller.
  - The IDT installs DPL=3 gates for vectors `0x80..0x86` only; there is no
    handler/gate for the x86-64 `syscall` instruction (`0F 05`) and no EFER.SCE
    setup in the kernel. `int 0x80` is dispatch through `isr_sys80`:
    `rax=nr`, `rdi/rsi/rdx` arguments, result in `rax`; process personality
    (0 = native ABI v1, 1 = legacy Doom write/exit ABI) is selected from the
    PCB byte at `+28` when a task is current, otherwise the global
    `CUR_PERS` cell. `do_spawn` sets native personality 0 before entering
    ring 3; `sys_fat_exec` does not explicitly set it and currently inherits
    the parent/global value.
  - The kernel loads no dynamic linker/relocations (ET_DYN/PT_DYNAMIC/PT_INTERP
    rejected) and does not construct an `argc/argv` stack frame. Compiler
    `--os` start stubs read `argc/argv/envp` from the initial stack; tests use
    zeroed maps/stack assumptions. An OS harness should not rely on
    uninitialized stack contents.

### 3.3 MOM native materializer today

In public `main` `369e166...`:

- `mantle_primitives/self_compiler/mom/native_materialize.py`
  (`materialize_crate_to_elf64`, `native_dropin.py`, `tools/mantle_dropin.py`):
  - accepts a single-module `MicroopCrate` with target `X86_64Linux` or
    `X86_64Windows`, an entry function, and up to 64 validated entry args;
  - emits a standalone Linux x86-64 ELF64 for host execution; unsupported
    microops fail closed (`MaterializeError`); `MicroopKind.SYSCALL`
    (`0x90`) is lifted by `elf_lifter.py` but is not handled by
    `_encode_function` and is rejected as unsupported;
  - hardcodes `CODE_VADDR = 0x10000000`, default
    `GLOBAL_DATA_BASE = 0x20000000`, `SCRATCH_BASE = 0x21000000`,
    `FS_TLS_BASE = 0x30000000`, `GS_TLS_BASE = 0x30100000` (4 KiB TLS region);
  - emits 4 PT_LOADs for a data-less crate (RX code at `0x10000000`, RW NOBITS
    scratch at `0x21000000`, RW NOBITS FS and GS TLS at `0x30000000` and
    `0x30100000`), or 5 if a data segment exists (RW at `data_base`);
  - `_emit_start_harness` aligns `rsp`, loads entry args in the crate target
    ABI (SysV or Win64), calls entry, stores 64-bit `RAX` to `_RESULT_ADDR`,
    then emits two Linux x86-64 `syscall` instructions (`0F 05`): `rax=1`
    write(1, result_slot, 8) and `rax=60` exit(0). It emits no `PT_NOTE` and no
    `.note.ubmeta`.
- Observation from a read-only materialization of a trivial `main() -> 42`
  crate on `369e166...` (host-side check, not a MantleOS boot):
  - output size 395 bytes; entry `0x0000000010000120`; `phnum=4`;
  - all PT_LOADs at `0x10000000`, `0x21000000`, `0x30000000`, `0x30100000`;
  - two occurrences of `0F 05`; zero `CD 80`; no `UBELoER\0` note bytes.
- The materializer's own tests (`test_native_materialize.py`) exercise host
  Linux execution and parity only. On `369e166...`,
  `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest
  mantle_primitives.self_compiler.mom.tests.test_native_materialize -q`
  ran 52 tests and exited 0; that result is host-side evidence, not MantleOS
  boot evidence.
- `elf_lifter.py` lifts linked ELF segments and may set
  `DataSegment.data_base` to the original virtual address. That is useful for
  host/relocated execution but can place data outside the MantleOS user window.

### 3.4 Validator inconsistency (needs one shared contract test)

Three different validators currently describe app ELF acceptance differently:

| Validator | Window | Dynamic/Interp | Overlap | Note checks | Other |
| --- | --- | --- | --- | --- | --- |
| Kernel `elf_admit` | `[0x04000000, 0x041e0000]` for `va+memsz` | rejects `PT_DYNAMIC`/`PT_INTERP` | rejects PT_LOAD overlap | exact 36-byte note, name/type, `abi_major==1` | phnum <= 64; reads low 32 bits of 64-bit fields; W+X reject |
| `os/tools/build_release.py::validate_app` | `[0x04000000, 0x05000000)` | ignores dynamic/interp | no check | parses note sequence; requires `(1,0)` descriptor | no phnum cap; W+X reject; entry in executable `memsz` |
| `tools/mantle_compile.py::validate_linux_elf` | unbounded | ignores dynamic/interp/note | no check | none | only header/load/entry-in-filesz; used for generic Linux ELF output invariant |

A future OS-profile test should validate against a Python mirror of the kernel
admission rules in addition to existing validators; aligning the validator
implementations is a separate bounded follow-up unless the first slice owns
those files.

## 4. Missing ABI and loader contracts for a MOM-native ELF

The mismatch between current `materialize_crate_to_elf64` output and the
`os/` loader is concrete:

1. **ABI note missing.** No `PT_NOTE` and no 36-byte `.note.ubmeta`; `elf_admit`
   returns `1` (`NUB`) and `build_release.validate_app` raises
   `missing executable entry or ABI v1 note`. The note must name
   `"UBELoER\0"` type 1 with 16-byte descriptor `(1, 0, 23, 0)`.
2. **Load address window.** `0x10000000` (code), `0x20000000` (data),
   `0x21000000` (scratch), `0x30000000`, `0x30100000` (TLS) are all outside
   the kernel's `[0x04000000, 0x041e0000)` admitted load range and outside the
   `0x04000000..0x05000000` user mapping. `elf_admit` returns `2` (`ELBAD`).
   Stack area `0x041e0000..0x041f0000` must remain reserved.
3. **Syscall instruction and ABI.** The host harness emits `0F 05` (`syscall`),
   while MantleOS only gates `int 0x80` (`CD 80`) and expects native ABI v1
   numbers/register windows. Even after replacing the opcode, Linux exit
   number 60 is not ABI v1 exit number 0, and the result buffer at
   `0x21000000` fails ABI v1's write window check. The OS harness needs
   `int 0x80` with in-window result storage and ABI v1 nr 0/1 semantics.
4. **Personality selection.** Native ABI v1 requires personality 0. `do_spawn`
   sets it, but `sys_fat_exec` relies on inherited state. For a contract that
   allows both `spawn`/`run` and syscall-29 execution, either the loader entry
   path must set native personality explicitly or the test scope must state
   only `do_spawn`/`run` is supported until fixed.
5. **Data and relocation scope.** Absolute data addresses in a lifted crate
   can point outside the user window; moving `DataSegment` without rewriting
   embedded absolute references is unsound. The first slice must fail closed
   when a non-empty data segment has no explicit in-window `data_base`, and
   reject ET_DYN/dynamic inputs (kernel already rejects PT_DYNAMIC/PT_INTERP;
   only ET_EXEC is admitted). General foreign binaries need later relocation
   work.
6. **Stack/argv contract.** The kernel provides `RSP=0x041f0000` and zeroed
   pages in the `arm16`/sidecar path, but does not initialize an
   `argc/argv/envp` frame; `sys_fat_exec` maps child RAM without an explicit
   stack-zeroing step. The MOM OS harness should define entry args itself
   (call entry with the existing register/stack ABI) and not parse `[rsp]`.
7. **Unsupported lifted syscalls.** `MicroopKind.SYSCALL` is lifted but
   rejected by the native materializer. Minimal function-return artifacts can
   avoid it; foreign binaries with syscalls need a later explicit ABI-v1
   syscall lowering (or interpreter path) and cannot be claimed yet.
8. **Provenance.** The `os/` kernel tree is untracked in the parent Mantle
   checkout and absent from public `main` `369e166...`. Before kernel or test
   patches are requested, a canonical tracked home/base for MantleOS must be
   chosen; otherwise changes cannot be handed off through the public Mantle
   branch process.

## 5. Bounded implementation proposal (approval before shared mutations)

### 5.1 Smallest end-to-end vertical

Keep the kernel unchanged for the first vertical and reuse the already
verified loader path:

`MOM MicroopCrate -> OS-profile native ELF bytes -> sidecar /
FAT run -> existing elf_admit -> ring 3 -> ABI v1 int 0x80 write+exit -> QEMU`.

The only new shared-interface change needed for this vertical is in the
materializer API; all verification uses the existing kernel admission and
`do_spawn`/`run` paths. This avoids touching the untracked OS tree for the
first slice and gives a direct QEMU comparison against the recorded
`linux_compat` experiment.

### 5.2 Proposed shared interface (requires Codex approval)

- Add an explicit OS profile parameter to
  `mantle_primitives/self_compiler/mom/native_materialize.py`:
  - `materialize_crate_to_elf64(crate, entry, args=None, *, os_profile="linux")`
  - `native_dropin.materialize_dropin_binary(..., os_profile="linux")` pass-through.
  - Allowed values: `"linux"` (default) and `"mantleos"`. Unknown values raise
    `MaterializeError`.
  - Keep `Target` enum unchanged: `X86_64Linux`/`X86_64Windows` remains the
    crate's calling convention; `os_profile` selects ELF layout/harness only.
  - Default `"linux"` must remain byte-identical for existing host callers.
  - Alternative if keyword-signature churn is undesirable: a dedicated
    `materialize_crate_to_mantleos_elf64(crate, entry, args=None)` wrapper
    around an internal profile-aware builder; default functions remain
    untouched.
- Do not expose `--os-profile` in `tools/mantle_dropin.py` CLI in the first
  slice unless approved; the CLI/API surface can follow after the materializer
  tests and QEMU gate pass.

### 5.3 `mantleos` profile contract

Constants/profile values (proposal):

- `MANTLEOS_CODE_VADDR = 0x04000000`;
- `MANTLEOS_LOAD_LIMIT = 0x041e0000` (exclusive upper bound for `va + memsz`);
- `MANTLEOS_STACK_TOP = 0x041f0000` (documentation/reference; kernel supplies);
- core scratch, result, FS TLS, and GS TLS pages placed inside
  `[0x04000000, MANTLEOS_LOAD_LIMIT)`, page-aligned after code/data, all RW
  and non-overlapping with code (code RX). A 4 KiB scratch page plus 4 KiB
  FS/GS TLS pages fits comfortably for small artifacts; total layout over the
  limit fails closed with `MaterializeError`.
- Refactor module-level scratch/TLS layout constants used by
  `_encode_function` (`_scratch_addr`, `_SAVE_*`, `_RESULT_ADDR`, flag-save
  slots) into a profile/layout object passed to the encoder so Linux defaults
  stay unchanged while MantleOS encodes in-window scratch addresses. Do not
  mutate global `GLOBAL_DATA_BASE`/`SCRATCH_BASE` constants used by host tests.
- Data segment: for `mantleos`, reject if `data_segment.data` is non-empty and
  `data_segment.data_base` is absent or outside `[0x04000000, 0x041e0000)`;
  if present and in-window, emit RW PT_LOAD at that base with the existing
  overlap/risk checks. A crate with no data emits no data segment (or an empty
  one omitted, matching current behavior).
- Emit `PT_NOTE` with the exact 36-byte `.note.ubmeta` note: namesz 8,
  descsz 16, type 1, `"UBELoER\0"`, descriptor `(1, 0, 23, 0)`. Put the note
  bytes in the ELF file within `p_offset/p_filesz` such that both
  `elf_admit` (reads `ea + p_offset`) and `build_release.validate_app` accept
  it; the compiler writer's in-file layout is the reference. Reject/never emit
  `PT_DYNAMIC`/`PT_INTERP`.
- Emit OS harness instead of host Linux harness:
  1. keep existing entry-argument setup per crate target (SysV or Win64),
     with `and rsp,-16` and the kernel's initial `rsp=0x041f0000`;
  2. `call entry`; store 64-bit `RAX` to the in-window result slot;
  3. write the 8-byte result using ABI v1 nr 1 via `CD 80`:
     `rax=1`, `rdi=1`, `rsi=result_addr`, `rdx=8` (buffer in window, length
     <= 512);
  4. exit using ABI v1 nr 0 via `CD 80`: load `rdi = low 32 bits of result`
     (MantleOS exit-status cell is 32-bit), `rax=0`, `int 0x80`, then `hlt`;
  5. no `0F 05` bytes anywhere in the OS profile; no dependence on
     `argc/argv` stack contents.
- Fail closed for: `MicroopKind.SYSCALL`, unsupported target, multi-module,
  duplicate function names, unknown entry, invalid args, out-of-window data,
  layout overflow, note/segment overlap, or any encoding error.

### 5.4 Files and verification for the future implementation slice

The guest gate is `tools/test_mantleos_binary_vertical.py` in this repository.
It verifies pinned kernel inputs, builds or accepts a kernel, validates a
guest ELF against the kernel admission mirror plus `build_release.validate_app`,
wraps the ELF in the existing SIDE sidecar, boots QEMU, invokes `spawn` over
QMP, and writes `serial.log`, `report.json`, and artifacts into a new `--out`
directory. It requires the QMP out-of-band CPU/shell-liveness checks in §2.1c,
accepts `--artifact` for the Antigravity OS-profile producer output, and
defaults to a built-in control `--os` app when omitted. It does not edit
`native_materialize.py`/`native_dropin.py`. A fresh control run passed with
the old compiler provenance and pinned kernel inputs as recorded in §2.1a; the
forged looping fixture fails and honest artifacts pass on this gate.

Producer files (Antigravity ownership after current JSON slice; not changed
here):

- `mantle_primitives/self_compiler/mom/native_materialize.py`
- `mantle_primitives/self_compiler/mom/native_dropin.py` (pass-through only,
  if keyword is added)
- `mantle_primitives/self_compiler/mom/tests/test_native_materialize.py`
  (OS-profile layout/note/harness/fail-closed tests and default-byte-parity
  regression)

Consumer/contract files (OpenCode ownership): this document,
`tools/test_mantleos_binary_vertical.py`, and isolated scratch boot outputs;
kernel source edits require a separate canonical-base decision.

Acceptance tests:

1. Existing host materializer suite remains green and default `"linux"`
   output stays byte-identical; on base `369e166...` the baseline is 52 tests
   passed (reported in this inventory).
2. New tests materialize a small crate (constant `42`, and one argument/ALU
   case) with `os_profile="mantleos"`; assert:
   - every PT_LOAD is within `[0x04000000, 0x041e0000)`, non-overlapping,
     W^X-clean, with `e_entry` in an executable segment;
   - exact `.note.ubmeta` 36-byte contents and PT_NOTE range;
   - all bytes contain `CD 80` harness instructions and no `0F 05`;
   - a Python mirror of `elf_admit` returns 0, and
     `os/tools/build_release.py::validate_app` accepts the bytes;
   - fail-closed cases: out-of-window data base, layout overflow, missing
     entry, `MicroopKind.SYSCALL`, and unmodified default stays Linux-layout.
3. QEMU integration against the pinned local kernel build:
   - build with `os/tools/build_kernel.py --compiler <rc2.seed> --out <new>`
     from the pinned `os/` tree;
   - wrap the OS-profile ELF as the existing sidecar (`SIDE` + fw=2 + image
     offset 32 + length at +28) or place on FAT and use `run`/`spawn`;
   - boot QEMU, assert `SP E=0400.... X=0000002A K=1` (or the chosen harness
     exit-status contract), result bytes/console capture, and zero `F V=`
     fault lines;
   - repeat negative tests (raw Linux ELF -> `NUB`; out-of-window ELF ->
     `ELBAD`; destination bytes remain zero) to preserve admission behavior.
   - Do not record a boot claim until the fresh QEMU log is attached; do not
     substitute host Linux execution for this gate.

### 5.5 Follow-ups after the first vertical

- Set native personality explicitly in `sys_fat_exec` and define/zero the child
  stack area if syscall-29 execution of MOM artifacts becomes a supported path.
- Align kernel `elf_admit`, `build_release.validate_app`, and the generic
  compile validator; add shared fixture/parity tests and consider 64-bit PHDR
  field reads if the window ever grows beyond 4 GiB.
- Support a bounded set of ABI v1 syscalls in the MOM materializer/OS profile
  or keep the interpreter as the reference, then extend the local
  `language_release/linux_compat` translator into a direct MOM-native path for
  dropped-in Linux binaries.
- Establish a canonical tracked repository/base for `os/` before any kernel
  patches or OS-side tests are handed off through public Mantle branches.

## 6. Decisions needed before implementation

1. Approve the materializer OS-profile API shape (`os_profile` keyword vs. a
   dedicated `materialize_crate_to_mantleos_elf64` function).
2. Confirm that the first slice owns only the materializer and its tests in
   public Mantle `main`, with the untracked hashed `os/` tree used read-only
   for QEMU verification.
3. Confirm the OS-profile output contract: write 8-byte `RAX` via ABI v1 write
   plus 32-bit exit status, and initially reject out-of-window data segments
   and `MicroopKind.SYSCALL`.
4. Decide the canonical tracked home/base for the MantleOS kernel tree before
   requesting kernel loader/ABI changes.
5. Decide how to handle the current-public-seed kernel build blocker (`E0308`
   on legacy integer conditions in generated kernel source): use the older
   provenance compiler for guest tests while kernel-source migration is
   scheduled, or authorize a bounded kernel-source update separately.

### Opt-in static Linux process entry

`materialize_crate_to_elf64(..., os_profile="mantleos", process_argv=[...])`
selects a separate Linux x86-64 process-entry harness. It jumps to the lifted
entry with a 16-byte-aligned stack containing argc, argv pointers and strings,
an empty envp and an AT_NULL auxv terminator. The harness supplies 1–8 ASCII
arguments of at most 64 bytes each. The default function-call harness is unchanged.

The opt-in path translates lifted Linux write and exit to MantleOS ABI v1
`int 0x80`. Write is restricted to fd 1, at most 512 bytes, inside the guest
window. Unsupported calls or arguments trap. This is a materializer-provided
startup contract, not kernel Linux ABI support. It does not provide a dynamic
linker, imports, a real environment, other auxv entries, TLS, or general Linux
syscalls. Input provenance and static ET_EXEC checks are performed by the probe;
the crate API itself does not establish the original ELF type.

Run the opt-in guest probe with
`python3 tools/probe_mantleos_process_start_guest.py --os-root <os> --kernel <kernel.elf> --out <new-dir>`.
It builds a static assembly fixture and checks both argc paths in fresh boots,
including stdout, exit status, kernel resumption and artifact hashes.

### Bounded process environment

The opt-in `process_env` argument supplies 0–8 deterministic ASCII
`NAME=VALUE` strings, each at most 64 bytes. Names must be nonempty and
unique. NUL bytes are rejected. The initial stack contains argc, argv pointers,
a null, envp pointers, a null and an AT_NULL/0 pair. Strings live in the same
reserved 4096-byte stack page. Omitting `process_env` preserves the empty
environment and existing output. It requires `process_argv` and the MantleOS
Linux x86-64 process profile. This supplies startup data only, without a
kernel environment service or general auxiliary-vector support.

Run `tools/probe_mantleos_process_env_guest.py` with the same arguments as
the process-start probe to check environment-backed output and empty-env
failure in QEMU.

The drop-in guest gate accepts `--input-process-arg=VALUE` repeatedly,
starting with `argv[0]`, and `--input-process-env=NAME=VALUE` repeatedly.
These options require `--input-binary` and `--input-entry` and cannot be
combined with `--input-arg`. The standalone `mantle_dropin.py materialize`
command exposes the same inputs as `--process-arg` and `--process-env` with
`--os-profile mantleos`. Values are recorded in the local materialization
output and guest report, and are embedded in the generated image. Use public
values for guest probes.

### Optional static process auxiliary vector

For the MantleOS Linux x86-64 process entry path, pass
`process_auxv=True` alongside `process_argv` (and optional `process_env`).
The initial stack contains the existing argc, argv and envp layout followed
by `AT_PAGESZ=4096` and `AT_NULL=0`. The default remains the existing
AT_NULL-only vector. The option requires process mode and accepts only a
boolean. No other auxiliary entries, dynamic linker, or general Linux
process ABI are supplied.

The opt-in guest probe is
`tools/probe_mantleos_process_auxv_guest.py --os-root <os> --kernel <kernel> --out <new-dir>`.
It checks the vector in a lifted static ELF and exercises missing environment
and disabled-vector rejection paths through the QEMU guest gate.

### Bounded static process AT_RANDOM

With `process_argv` and `process_auxv=True`, the optional
`process_random` argument accepts exactly 16 immutable bytes. The startup
frame includes an AT_RANDOM (25) entry pointing to an aligned copy of those
bytes in the reserved stack page, followed by AT_NULL. Omitting the argument
preserves the existing frame. Invalid values and use outside the explicit
process/auxv mode fail materialization.

The caller supplies the bytes. This interface provides no entropy source,
kernel randomness service, or security guarantee. The bytes are embedded in
the executable and should be treated as public. The opt-in guest probe
`tools/probe_mantleos_process_random_guest.py` checks both the supplied
bytes and the missing-entry path through the QEMU binary vertical gate.

### Generated ELF image auxiliary entries

With `process_argv` and `process_auxv=True`, opt in to
`process_image_auxv=True` to add AT_PHDR, AT_PHENT, AT_PHNUM and AT_ENTRY.
These describe the generated MantleOS ELF, including its mapped program
headers and the generated startup stub as its ELF entry. They do not describe
the original input ELF. The option also works through
`native_dropin.materialize_dropin_binary` and can coexist with
`process_random`. Default output remains unchanged.

Run `tools/probe_mantleos_process_image_auxv_guest.py --os-root <os>
--kernel <kernel> --out <new-dir>` to lift a static ELF and check the mapped
header, entry and auxiliary entries in QEMU. The second boot checks the
disabled option. This supplies generated-image metadata only and does not
implement a dynamic linker or a general Linux process ABI.

The drop-in guest gate accepts `--input-process-auxv` with
`--input-process-arg=VALUE` and optionally `--input-process-image-auxv`.
The standalone `mantle_dropin.py materialize` command uses `--process-auxv`
and `--process-image-auxv` with `--process-arg=VALUE` and
`--os-profile mantleos`. Image entries describe the generated ELF.

### Bounded static process AT_EXECFN

With `process_argv` and `process_auxv=True`, pass `process_execfn` to
add AT_EXECFN (31), pointing to a NUL terminated string in the startup
stack page. The value must be a nonempty ASCII string of at most 64 bytes
without embedded NUL. The same option is available through
`native_dropin.materialize_dropin_binary` and can coexist with image
metadata and caller supplied random bytes. Omitting it preserves the
existing startup frame.

The caller supplies the name; the materializer does not resolve a filesystem
path or verify that it names the generated image. This does not implement
kernel execve, a dynamic linker, or general Linux process startup.

Run `tools/probe_mantleos_process_execfn_guest.py --os-root <os> --kernel
<kernel.elf> --out <new-dir>` for the static ELF drop-in QEMU probe. It checks
both the supplied name and the missing entry path, including stdout, exit,
kernel resumption and fault checks.

The standalone materializer accepts `--process-execfn=/bin/example`
alongside `--process-arg=fixture --process-auxv --os-profile=mantleos`.
The guest gate accepts `--input-process-execfn=/bin/example` with
`--input-binary`, `--input-entry=_start`, `--input-process-arg=fixture`
and `--input-process-auxv`. The guest report records the supplied name.
The probe exercises this direct drop-in path for both cases.

On 2026-12-30, the two QEMU/KVM boots passed with zero faults and successful
shell challenges. The supplied name produced `/bin` and exit 42; omitting it
produced exit 9. The input SHA-256 was
`69b7aa4d955946072692b14709cf1c2a20613b65e2bb97706ae1dfc0cbcb0cb1`.
The generated guest hashes were `563696cca8129ee9fdd3d8dedd498d3cca995e56877a4155ccfd0913f7bc8ba3`
and `dab69c4ea9ad705f030c24b6a1cd53b457cb1143cabeee9f2e22f38cf56fc4ac`.
The kernel hash was `d27d205f964f9c8c66f5802186c04ecf9cb6110baeddf3fb06d9b86c467ab80b`,
built from the pinned local inputs with compiler
`0dfb371b64ad1d0cf1fc03c94fb417f0f821db15951b869c9a65d1bee4e16a92`.
The public seed `8496df30c6aee917f71a17cd4ddb761a73620c23d771c4fb118b001c862b0299`
still failed this kernel build with E0308 (integer condition, exit 67).
Reports and serial logs are in
`~/Workspace/scratch/2026-12-30_codex_os_r9/guest/`.

### Compiled PE32+ ordinal exports

Run `tools/probe_mantleos_pe_ordinals_guest.py --os-root <os> --kernel
<kernel.elf> --out <new-dir>` with clang and lld-link available. The probe
compiles a Windows x86-64 DLL with a named export and an ordinal only export.
It selects each entry through the drop-in gate and checks the full eight output
bytes, guest exit status, kernel resumption, fault count and artifact hashes.
The missing ordinal must fail materialization before the guest launches. The
fixture has no imports and does not exercise Windows runtime services.

### Direct drop-in AT_RANDOM

The standalone materializer accepts `--process-random-hex` with exactly
32 hexadecimal digits. Use it with `--process-arg=fixture --process-auxv
--os-profile=mantleos`. The guest gate accepts
`--input-process-random-hex` with `--input-binary`, `--input-entry`,
`--input-process-arg` and `--input-process-auxv`. The gate records the
normalized bytes in its drop-in provenance. Omitting the option preserves
the missing-entry behavior.

These bytes are public caller input embedded in the generated ELF. No kernel
entropy source or cryptographic guarantee is provided.

Run `tools/probe_mantleos_process_random_guest.py --os-root <os> --kernel
<kernel.elf> --out <new-dir>` to compile a static ELF and exercise both paths
through the direct drop-in gate. On 2026-12-30 both QEMU/KVM boots passed,
with zero faults, successful shell challenges and kernel resumption. The
supplied bytes `000102030405060708090a0b0c0d0e0f` were observed on stdout
with exit 42. Omitting the entry gave exit 9 and empty output.

The input SHA-256 was
`2163e158564fb9b5bdae7a5964aed092366acd6ac779de4c79444f9920b5500b`.
The generated ELF hashes were
`b3b97dc675f6b15c17db859b03e9457af285a195f90b965d110d22a2017d8f4a`
and `d20519aaa2bfacfb291370eebf98e432ec60d73420e0ad92d206013f1d920c27`.
The kernel SHA-256 was
`d27d205f964f9c8c66f5802186c04ecf9cb6110baeddf3fb06d9b86c467ab80b`,
built from pinned local inputs with compiler
`0dfb371b64ad1d0cf1fc03c94fb417f0f821db15951b869c9a65d1bee4e16a92`.
The public seed `8496df30c6aee917f71a17cd4ddb761a73620c23d771c4fb118b001c862b0299`
failed the kernel build with E0308 (integer condition, compiler exit 67).
Reports and serial logs are in
`~/Workspace/scratch/2026-12-30_codex_os_r10/guest-final/`.

### Combined startup metadata guest probe

Run `tools/probe_mantleos_process_combined_auxv_guest.py --os-root <os>
--kernel <kernel.elf> --out <new-dir>` with clang and objdump installed.
The probe compiles a static ELF and passes two arguments, one environment
entry and all optional auxiliary metadata through the direct drop-in gate.
The guest checks the argument and environment prefixes, page size, mapped
ELF header and entry, random bytes and executable-name prefix. It writes
all 16 caller-supplied bytes. A second boot omits the extended entries and
must take the failure path. The probe verifies input, artifact, sidecar and
kernel hashes against the gate reports.

On 2026-12-30 both QEMU/KVM boots passed with zero faults, successful shell
challenges and kernel resumption. The observed exits were 42 and 9.
Input SHA-256 was
`1e9f7cd346e80325efba41748c4eb075572c55a0d5d3fe8ee9ba60aef91991d5`.
Generated ELF hashes were
`e8db17ff03155663772f442e1c927cbbd2fb808f6a297881b486c89b1c5a5d7c`
and `e317d3791486b29e3712f81229d9ced3878c21dd1e154779098043bef937cc25`.
The kernel SHA-256 was
`d27d205f964f9c8c66f5802186c04ecf9cb6110baeddf3fb06d9b86c467ab80b`,
built from pinned local inputs with compiler
`0dfb371b64ad1d0cf1fc03c94fb417f0f821db15951b869c9a65d1bee4e16a92`.
The public seed `8496df30c6aee917f71a17cd4ddb761a73620c23d771c4fb118b001c862b0299`
failed this kernel build with E0308 (integer condition, compiler exit 67).
Reports and serial logs are in
`~/Workspace/scratch/2026-12-30_codex_os_r11/guest-final/`.

This checks the generated static startup frame. The random bytes are public
fixture input and do not establish a kernel entropy service.

### Maximum process argument and environment bounds

Run `tools/probe_mantleos_process_bounds_guest.py --os-root <os> --kernel
<kernel.elf> --out <new-dir>` with clang and objdump installed. The probe
compiles a static ELF and passes eight 64-byte arguments and eight 64-byte
environment strings through the direct drop-in gate. The guest checks the
first and last four bytes of each string, the pointer-list terminators and
auxiliary-vector layout, then writes four bytes from the last environment
entry. A second case adds one byte to that entry and requires a materializer
length error before any guest launch.

On 2026-12-30 the QEMU/KVM boot returned 42 with zero faults, successful
shell challenge and kernel resumption. The oversized case failed as expected
before launch. Input SHA-256 was
`d3f548e6719b9af1636cd8662079c2f74f0deccf06c83b517455fcd38f76d1e7`.
The generated ELF SHA-256 was
`b3d825d81298777da0a7b187c483f4633ae99e4b1dff1982a3d0052eb3ec98d9`.
The kernel SHA-256 was
`d27d205f964f9c8c66f5802186c04ecf9cb6110baeddf3fb06d9b86c467ab80b`,
built from pinned local inputs with compiler
`0dfb371b64ad1d0cf1fc03c94fb417f0f821db15951b869c9a65d1bee4e16a92`.
The public seed `8496df30c6aee917f71a17cd4ddb761a73620c23d771c4fb118b001c862b0299`
failed this kernel build with E0308 (integer condition, compiler exit 67).
Reports and serial logs are in
`~/Workspace/scratch/2026-12-30_codex_os_r12/guest-verified/`.

### Repeated stdout writes

Run `tools/probe_mantleos_write_sequence_guest.py --os-root <os> --kernel
<kernel.elf> --out <new-dir>` with clang and objdump installed. The static
ELF performs two four-byte writes from successive parts of an argument,
checks both return counts, then checks that a zero-length write returns
zero. Two boots use different argument bytes. The probe checks both chunks
between the spawn echo and exit marker, allowing incidental kernel debug
periods between or after the chunks. It also checks artifact and sidecar
hashes, kernel resumption and faults.

On 2026-12-30 both QEMU/KVM boots passed with exit 42, zero faults and
successful shell challenges. Input SHA-256 was
`d8756197a4a81e1c98155fbe5e1152d153b992bd060b18b9ce3580034379e197`.
Generated ELF hashes were
`7bc5d324c850992671a4ed1ff92a927d2f89b19bad7e90b45949a37b13e45927`
and `e1063ba3fc281fc7f08f9e08d3a6383cdc276461415bfecfe81a96d15ea0bee5`.
The kernel SHA-256 was
`d27d205f964f9c8c66f5802186c04ecf9cb6110baeddf3fb06d9b86c467ab80b`,
built from pinned local inputs with compiler
`0dfb371b64ad1d0cf1fc03c94fb417f0f821db15951b869c9a65d1bee4e16a92`.
The public seed `8496df30c6aee917f71a17cd4ddb761a73620c23d771c4fb118b001c862b0299`
failed the kernel build with E0308 (integer condition, compiler exit 67).
Reports and serial logs are in
`~/Workspace/scratch/2026-12-30_codex_os_r13/guest-verified/`.

The probe covers bounded stdout writes within the mapped user window.
The gate matches a serial substring and does not establish a general
Linux syscall implementation or arbitrary stream capture.

### Stdout write length boundary

Run `tools/probe_mantleos_write_bound_guest.py --os-root <os> --kernel
<kernel.elf> --out <new-dir>` with clang and objdump installed. The static
ELF writes 512 or 511 bytes from consecutive NUL-terminated startup argument
strings, checks the returned count, and exits. The gate compares the full
binary payload in the serial stream. Both cases remain within the adapter's
512-byte limit.

On 2026-12-30 both QEMU/KVM boots passed with exit 42, zero faults and
successful shell challenges and kernel resumption. Input SHA-256 was
`2b1ead789f439be44f140b5a5ed17b04161d6d1925a450ccd4ee098a3b505cdf`.
Generated ELF hashes were
`9b155aaf4a0bc870d40bae7fe793d0d87ebc2bfd64ab9c4f7d8e0ba1d83aa658`
and `56ee446c376d9630df3faa40627cfeb73721cf4a401d5800a71bea7de7b248b0`.
The kernel SHA-256 was
`d27d205f964f9c8c66f5802186c04ecf9cb6110baeddf3fb06d9b86c467ab80b`,
built from pinned local inputs with compiler
`0dfb371b64ad1d0cf1fc03c94fb417f0f821db15951b869c9a65d1bee4e16a92`.
The public seed `8496df30c6aee917f71a17cd4ddb761a73620c23d771c4fb118b001c862b0299`
failed the kernel build with E0308 (integer condition, compiler exit 67).
Reports and serial logs are in
`~/Workspace/scratch/2026-12-30_codex_os_r14/guest/`.

The gate matches a serial substring. This probe covers accepted lengths
within the mapped user window and does not exercise an oversized write.

### Reproducing the public-seed kernel build with two scratch corrections

The pinned local kernel generator emits two expressions rejected by the
public seed. The integer condition at generated line 13291
`!cond : (bitand pP 1)` needs an explicit comparison
`!cond : (ne (bitand pP 1) 0)`. In `ms_packet`, the declaration
`@ok :: usize : (eq (bitand b0 192) 0)` assigns a boolean to an integer.
Use `@ok :: usize : (cast (eq (bitand b0 192) 0) usize)`.
Each original minimal example exits 67 with E0308 and each corrected example
compiles with exit 0. The first diagnostic names the boolean condition and
the second reports a type mismatch. These are generated-source corrections.
The external kernel tree and public seed remain unchanged.

The following Bash commands reproduce the scratch build. Set `OS` to the
local OS directory containing `kernel/inputs.sha256.json`. The example
requires the exact manifest and seed hashes shown. `WORK` must be a new
directory under Workspace scratch. Run from the repository root. The script copies and verifies the pinned
inputs, generates the source, applies exactly one instance of each correction,
and builds the kernel. Build output is retained in `$WORK/build.log`.

```bash
set -euo pipefail
OS=${OS:-/home/eta235/Workspace/projects/ubeloer/os}
SEED="$PWD/mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed"
WORK=${WORK:-/home/eta235/Workspace/scratch/2026-12-30_codex_os_seed_repro_$(date +%Y%m%dT%H%M%S)_$$}
python3 - "$OS/kernel" "$SEED" "$WORK" <<'PY'
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys

root, seed, work = map(lambda x: Path(x).resolve(), sys.argv[1:])
def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

manifest_path = root / "inputs.sha256.json"
if sha(manifest_path) != "3344a2094c8f4bad3ac75b1bec185114a872e602a8b37004ce0fc919368de957":
    raise SystemExit("unexpected kernel input manifest")
if sha(seed) != "8496df30c6aee917f71a17cd4ddb761a73620c23d771c4fb118b001c862b0299":
    raise SystemExit("unexpected public seed")
manifest = json.loads(manifest_path.read_text())
for name, expected in manifest.items():
    if sha(root / name) != expected:
        raise SystemExit("input hash mismatch: " + name)
work.mkdir(parents=True, exist_ok=False)
for name in manifest:
    dest = work / name
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(root / name, dest)
kernel = work / "kern_v22k"
shutil.copy2(kernel / "testapp/app_ub.fixture", kernel / "testapp/app_ub.elf")
with (work / "build.log").open("wb") as log:
    def run(*cmd):
        subprocess.run(cmd, cwd=kernel, stdout=log, stderr=subprocess.STDOUT, check=True)
    run("python3", "make_v22k.py", "--d13")
    source = kernel / "kernel_sigil_v22k_d13.ub"
    text = source.read_text()
    edits = [
        ("!cond : (bitand pP 1)", "!cond : (ne (bitand pP 1) 0)"),
        ("@ok :: usize : (eq (bitand b0 192) 0)",
         "@ok :: usize : (cast (eq (bitand b0 192) 0) usize)"),
    ]
    for old, new in edits:
        if text.count(old) != 1:
            raise SystemExit("unexpected generated source: " + old)
        text = text.replace(old, new)
    source.write_text(text)
    run(str(seed), source.name, "kernel.o")
    run("as", "--64", "ring0_v22k13.s", "-o", "ring0.o")
    run("ld", "-T", "build_inputs/link64_v3.ld", "-o", "kernel.full.elf",
        "ring0.o", "kernel.o", "build_inputs/krt_v3.obj")
    run("objcopy", "-O", "elf32-i386", "kernel.full.elf", "kernel.elf")
print("generated source:", sha(source))
print("kernel:", sha(kernel / "kernel.elf"))
PY
PYTHONDONTWRITEBYTECODE=1 python3 tools/probe_mantleos_write_bound_guest.py \
  --os-root "$OS" --kernel "$WORK/kern_v22k/kernel.elf" --out "$WORK/guest"
```

On 2026-12-30 the scratch-corrected source SHA-256 was
`a5a905d141359a61eda048a75bf1ce86b7a34b230e409a3695364571a204b3ac`
and kernel SHA-256 was
`c52fbda1bab8003bcf389c41bc85ca051fff732f8a205a4beef6fa51959ab713`.
The compiler, assembler, linker and objcopy exited 0. The two QEMU/KVM
write-boundary boots passed with exit 42, zero faults, successful shell
challenges and kernel resumption. The linker warned of an RWX LOAD segment.
The original unmodified generated source failed compilation with exit 67.
Logs and guest reports are under
`~/Workspace/scratch/2026-12-30_codex_os_r14/`, including
`repro-two-fixes.log` and `public-seed-guest/`.
This establishes a scratch build and the bounded guest probe only. It does
not update the kernel generator or its pinned input manifest.

### Fail-closed syscall rejection in the guest

Run `tools/probe_mantleos_write_rejection_guest.py --os-root <os> --kernel
<kernel.elf> --out <new-dir>` to check the bounded adapter's rejection
paths. The compiled static ELF requests a 513-byte write, descriptor 2,
an unsupported syscall number, a null buffer, and a buffer crossing the
user-window upper bound. Each case must produce a failing guest gate with
one invalid-opcode fault and no exit marker. The probe maps the reported
fault RIP back into the generated executable load. It decodes the syscall
dispatch and write-guard branch targets, and requires the fault at the
corresponding source syscall's dispatch trap or shared write-guard trap.
The four write guards share a trap within each adapter. It also checks the input, artifact, sidecar and kernel
hashes. These expected gate failures make the probe succeed only when the
specified rejection evidence is present.

On 2026-12-30 all five QEMU/KVM cases produced the expected fault and gate
exit 1. The probe exited 0. The kernel was the scratch-corrected public-seed
build described above, SHA-256
`c52fbda1bab8003bcf389c41bc85ca051fff732f8a205a4beef6fa51959ab713`.
Input SHA-256 was
`449d4aabf4b51917e0585da0ef856c66746b9ccdb639d4bf950bdf991ac64e8f`.
Reports and serial logs are in
`~/Workspace/scratch/2026-12-30_codex_os_r16/rejections/`.

This verifies the adapter's trap behavior for these inputs. The normal
gate stops at a rejection and does not establish kernel or shell recovery
after a fault. These requests do not return Linux errno values.

### Initialized data and BSS in one dropped-in process

Run `tools/probe_mantleos_data_bss_start_guest.py --os-root <os> --kernel
<kernel.elf> --out <new-dir>` with clang and ld installed. The linked static
ELF loads and updates an initialized writable cell, reads it back, verifies
that an adjacent BSS cell starts at zero, writes the updated value to BSS,
and writes that cell to stdout. The probe checks the input sections, the
generated writable load's initial bytes, guest output, and artifact hashes.
Two builds exercise positive and negative values.

On 2026-12-30 both QEMU/KVM boots exited 42 with zero faults and successful
shell challenges and kernel resumption. The outputs were the little-endian
64-bit values 42 and -10. The scratch-corrected public-seed kernel SHA-256
was `c52fbda1bab8003bcf389c41bc85ca051fff732f8a205a4beef6fa51959ab713`.
Input hashes were
`991618926092621fbf605684df0d2b2730fa5c726301f5055bbadafcef25dcf6`
and `2bb0ad7e444c40dcd465f0e13bcce97393054a12c795bf6dd151ffe38ec09aba`.
Generated ELF hashes were
`f9cdd47718a4ecd719c213e2400cc3efdd484f1de70a3943d54ca1693e7ac7fc`
and `1c7ee810339fa2d42d8c5ab3695b5fe10a420c30c5aef0c51307f1a4129940ab`.
Reports and serial logs are in
`~/Workspace/scratch/2026-12-30_codex_os_r17/probe/`.

The fixture uses fixed linked addresses and one writable data segment.
This probe does not establish arbitrary ELF relocation or dynamic loading.
### Nested calls and process stack alignment

Run `tools/probe_mantleos_nested_start_guest.py --os-root <os> --kernel
<kernel.elf> --out <new-dir>` with clang and objdump installed. A static ELF
checks initial stack alignment, calls an outer function which calls an inner
function, checks the callee alignment at both levels, and writes the computed
eight-byte result from a stack slot. Two argument values exercise the call
and return path. A separately compiled deliberately misaligned caller must
take the failure exit.

On 2026-12-30 the scratch-corrected public-seed kernel
`c52fbda1bab8003bcf389c41bc85ca051fff732f8a205a4beef6fa51959ab713`
ran all three QEMU/KVM cases. Observed exits were 42, 42 and 9, with zero
faults and successful shell challenges and kernel resumption. The probe
exited 0. Reports, disassembly and serial logs are in
`~/Workspace/scratch/2026-12-30_codex_os_r18/probe-final/`.
This checks two direct calls and one stack alignment failure in a static
fixture. It does not establish general dynamic linking or a full libc ABI.

### Single-task exit_group

The process adapter accepts Linux x86-64 syscall 231 (`exit_group`) and
terminates the single MantleOS task through ABI v1 exit. The current process
profile has no thread groups. Existing syscall 60 (`exit`) remains supported.

Run `tools/probe_mantleos_exit_group_guest.py --os-root <os> --kernel
<kernel.elf> --out <new-dir>` with clang installed. The static ELF selects
exit_group or exit from its startup argument and verifies distinct statuses.
On 2026-12-30 both QEMU/KVM boots passed with zero faults, shell challenge
and kernel resumption. Observed exits were 42 and 7. The scratch-corrected
public-seed kernel SHA-256 was
`c52fbda1bab8003bcf389c41bc85ca051fff732f8a205a4beef6fa51959ab713`.
Reports and serial logs are in
`~/Workspace/scratch/2026-12-30_codex_os_r19/probe/`.
This does not implement thread creation or multi-thread group termination.

### Bounded Linux writev

The MantleOS process adapter accepts Linux x86-64 syscall 20 for stdout
with 0–4 iovecs and at most 512 bytes in total. It checks the descriptor,
vector-array range, each buffer range and the total before issuing any writes.
It performs one ABI-v1 write per nonempty vector and returns the total on success.
An empty vector list ignores the table pointer. Zero-length entries ignore
the buffer pointer and do not issue a write.
Unsupported requests trap. The adapter preserves the argument and temporary
registers and restores the incoming flags, as for the existing write path.

Run `tools/probe_mantleos_writev_guest.py --os-root <os> --kernel <kernel.elf>
--out <new-dir>` with clang installed. The static fixture writes two chunks,
checks the returned total and preserved registers and flags, and tests empty
lists, zero-length entries, mixed entries, and an oversized second vector. The negative case requires an invalid-opcode fault
at the decoded writev body trap before any first-chunk output.

On 2026-12-30 the scratch-corrected public-seed kernel
`c52fbda1bab8003bcf389c41bc85ca051fff732f8a205a4beef6fa51959ab713`
passed two QEMU/KVM positive boots with exit 42 and zero faults. The negative
boot produced the expected gate failure and writev trap. The probe exited 0.
Reports and serial logs are in
`~/Workspace/scratch/2026-12-30_codex_os_r20/probe-final/`.
The existing write rejection probe also passed.

The R21 replay on the same kernel passed five positive boots with exit 42
and zero faults, including empty and all-zero lists and a mixed list with a
null zero-length buffer. The oversized-vector boot faulted at the adapter
trap before output. The probe exited 0. Reports and serial logs are in
`~/Workspace/scratch/2026-12-30_codex_os_r21/probe-final3/`.

This is a bounded stdout adapter. Separate writes do not establish Linux
writev atomicity or partial-write/error semantics. Range checks cover the
configured user window; they do not independently validate page mappings.

### Empty stdout writes

The MantleOS process adapter returns zero for Linux write(1, buffer, 0)
without accessing the buffer or invoking the kernel write ABI. Descriptor and
length checks still precede this path. Nonempty writes retain their existing
range checks and 512-byte limit. The shared write resume path restores flags
and the Linux syscall return register conventions.

Run `tools/probe_mantleos_write_empty_guest.py --os-root <os> --kernel
<kernel.elf> --out <new-dir>` with clang. The probe checks null and
out-of-window pointers at length zero and a four-byte nonempty control.
On 2026-12-30 the scratch-corrected public-seed kernel
`c52fbda1bab8003bcf389c41bc85ca051fff732f8a205a4beef6fa51959ab713`
passed all three QEMU/KVM boots with exit 42 and zero faults. The probe
exited 0. Logs are in
`~/Workspace/scratch/2026-12-30_codex_os_r22/probe/`.

### Empty stdin reads

The process adapter supports Linux read(0, buffer, 0) by returning zero
without accessing the buffer or entering the kernel. Other descriptors and
nonzero reads trap. This does not provide stdin data or general read support.
The path uses the shared syscall resume sequence to restore flags.

Run `tools/probe_mantleos_read_empty_guest.py --os-root <os> --kernel
<kernel.elf> --out <new-dir>` with clang. The probe checks zero-length reads
with null, out-of-window and ordinary pointers, and rejects a nonzero read
and an invalid descriptor at the decoded adapter trap. The 2026-12-30
QEMU/KVM replay on the same scratch-corrected kernel passed three positive
boots and two expected fault boots. The probe exited 0. Logs are in
`~/Workspace/scratch/2026-12-30_codex_os_r22/read/`.

### Chunked stdout writes

The Linux stdout adapter accepts up to 4096 bytes per write. Requests above
512 bytes validate the entire user-window range before issuing consecutive
ABI-v1 writes of at most 512 bytes. The adapter preserves the incoming
argument registers and flags and returns the total on success. Requests
above 4096 or outside the user window trap before output. An unexpected
short kernel write traps and may follow earlier output.

Run `tools/probe_mantleos_write_chunk_guest.py --os-root <os> --kernel
<kernel.elf> --out <new-dir>` with clang. The 2026-12-30 QEMU/KVM replay on
scratch-corrected public-seed kernel
`c52fbda1bab8003bcf389c41bc85ca051fff732f8a205a4beef6fa51959ab713`
passed 512-, 513-, 1024-, and 4096-byte writes and expected trap cases for
4097 bytes and a range crossing the user-window limit. The probe checked
exact serial chunks and no payload on either rejection. The existing
write rejection probe also passed. Logs and reports are in
`~/Workspace/scratch/2026-12-30_codex_os_r23/`.

### Chunked stdout writev

The writev adapter now accepts up to four vectors totaling 4096 bytes.
It validates every vector and the aggregate length before output, then
splits each nonempty vector into ABI-v1 writes of at most 512 bytes.
The caller preserves the additional temporary registers used by the
chunk loop. A short kernel write traps and may follow earlier output.

Run `tools/probe_mantleos_writev_chunks_guest.py --os-root <os> --kernel
<kernel.elf> --out <new-dir>` with clang. The 2026-12-30 QEMU/KVM replay
on scratch-corrected public-seed kernel
`c52fbda1bab8003bcf389c41bc85ca051fff732f8a205a4beef6fa51959ab713`
passed mixed-vector 1024- and 4096-byte writes, including an empty vector.
It rejected a 4097-byte total and a second vector crossing the user-window
limit before any payload. The existing writev guest probe also passed.
Reports and logs are in `~/Workspace/scratch/2026-12-30_codex_os_r24/`.

### Empty stdin readv

The Linux process adapter supports readv on descriptor 0 for up to four
zero-length vectors. A zero vector count ignores the table pointer. A
nonempty table must fit the user window and every vector length must be
zero. Buffer pointers are ignored for zero-length entries. Unsupported
requests trap without performing kernel input.

Run `tools/probe_mantleos_readv_empty_guest.py --os-root <os> --kernel
<kernel.elf> --out <new-dir>` with clang. On 2026-12-30 the scratch-corrected
public-seed kernel
`c52fbda1bab8003bcf389c41bc85ca051fff732f8a205a4beef6fa51959ab713`
passed two positive QEMU/KVM boots and four expected adapter-trap boots
for nonzero length, excess count, crossing table range and wrong descriptor.
The existing empty-read probe also passed. Reports and logs are in
`~/Workspace/scratch/2026-12-30_codex_os_r25/`.

This path does not provide nonempty stdin reads or validate page mappings
independently of the user-window range check.

### EOF-only stdin

The MantleOS Linux process profile supplies a fixed EOF on descriptor 0.
A read of up to 4096 bytes returns zero without touching the destination.
Readv accepts up to four vectors with an aggregate length at most 4096,
validates the vector table and lengths, and returns zero without touching
the buffers. A zero vector count ignores the table pointer. Invalid
descriptors, excessive lengths or counts, and out-of-window tables trap.
This supersedes the earlier empty-only read/readv restriction. No interactive
input, buffering or kernel stdin service is provided.

On 2026-12-30 the updated read and readv guest probes passed on QEMU/KVM
with scratch-corrected public-seed kernel
`c52fbda1bab8003bcf389c41bc85ca051fff732f8a205a4beef6fa51959ab713`.
The probes cover nonzero EOF requests, invalid buffer pointers, the
4096-byte boundary, aggregate overflow and expected adapter traps.
Reports and logs are in `~/Workspace/scratch/2026-12-30_codex_os_r26/`.

### Console stderr writes

The MantleOS process profile routes Linux write descriptors 1 and 2 to the
same kernel console. The adapter preserves the original descriptor in the
returned syscall state. The two streams are inseparable in the serial log.
The existing 4096-byte bound and full-range validation apply to both.

The 2026-12-30 QEMU/KVM stderr probe passed 4-, 512-, 513- and 4096-byte
writes and verified exact rejection traps for descriptor 3 and a crossing
range. The write rejection probe also passed. Reports and logs are in
`~/Workspace/scratch/2026-12-30_codex_os_r27/`.

### Console stderr writev

The same shared-console contract applies to writev on descriptors 1 and 2.
The adapter validates the original descriptor, then uses kernel console
descriptor 1 for each chunk. It restores the original descriptor and other
saved registers before returning. The four-vector and 4096-byte aggregate
limits remain in force.

The QEMU/KVM stderr writev probe passed mixed vectors totaling 1024 and
4096 bytes and rejected an excessive total, a crossing range and descriptor 3
before payload. The existing stdout writev probe also passed. Logs and
reports are in `~/Workspace/scratch/2026-12-30_codex_os_r27/`.

### Descriptor flag queries

The MantleOS Linux process profile supports fcntl F_GETFD and F_GETFL for
descriptors 0–2. All three descriptors have close-on-exec clear. F_GETFL
returns the access mode, O_RDONLY for stdin and O_WRONLY for the shared
console descriptors. Other commands and descriptors trap. Descriptor
mutation, duplication, locking and additional status flags are unsupported.

Run `tools/probe_mantleos_fcntl_guest.py --os-root <os> --kernel <kernel.elf>
--out <new-dir>` with clang. The 2026-12-30 QEMU/KVM replay on the
scratch-corrected public-seed kernel
`c52fbda1bab8003bcf389c41bc85ca051fff732f8a205a4beef6fa51959ab713`
passed all six query combinations in one guest and rejected an invalid
descriptor and command at the adapter trap. Logs and reports are in
`~/Workspace/scratch/2026-12-30_codex_os_r28/`.

### Nonseekable descriptor queries

The Linux process profile treats descriptors 0–2 as nonseekable streams.
Linux lseek returns raw -ESPIPE for whence 0–4, -EINVAL for other whence
values, and -EBADF for other descriptors. Descriptor validation takes
precedence. The offset is ignored and no stream position is maintained.

Run `python3 tools/test_mantleos_lseek.py` for the host Linux pipe oracle
and emitted-branch checks. Run `tools/probe_mantleos_lseek_guest.py --os-root
<os> --kernel <kernel.elf> --out <new-dir>` with clang for the guest matrix.
On 2026-12-30 the QEMU/KVM replay on scratch-corrected public-seed kernel
`c52fbda1bab8003bcf389c41bc85ca051fff732f8a205a4beef6fa51959ab713`
passed 56 queries across descriptors, whence values and offsets, including
register and flag preservation. Logs and report are in
`~/Workspace/scratch/2026-12-30_codex_os_r29/`.

### Positional I/O on streams

The Linux process profile handles pread64 and pwrite64 for its fixed
nonseekable descriptors. A negative offset returns raw -EINVAL before
descriptor validation. Otherwise an unsupported descriptor returns -EBADF
and descriptors 0–2 return -ESPIPE. No buffer is accessed and no stream
position is maintained. This includes zero-byte requests.

Run `python3 tools/test_mantleos_positional_io.py` for the Linux pipe
oracle and emitted control-flow checks. Run
`tools/probe_mantleos_positional_io_guest.py --os-root <os> --kernel
<kernel.elf> --out <new-dir>` with clang for the guest matrix. The
2026-12-30 QEMU/KVM replay on scratch-corrected public-seed kernel
`c52fbda1bab8003bcf389c41bc85ca051fff732f8a205a4beef6fa51959ab713`
passed 72 queries across both syscalls, descriptor classes, offsets and
lengths, checking preserved registers and flags. Reports and logs are in
`~/Workspace/scratch/2026-12-30_codex_os_r30/`.

### Stream sync errors

The Linux process profile handles fsync and fdatasync for its fixed stream
descriptors. Both return raw -EINVAL for descriptors 0–2 and -EBADF for
other descriptors. There is no durable file storage or kernel sync request
on this path.

Run `python3 tools/test_mantleos_stream_sync.py` for the Linux pipe oracle
and emitted branch checks. Run `tools/probe_mantleos_stream_sync_guest.py
--os-root <os> --kernel <kernel.elf> --out <new-dir>` with clang for the
guest matrix. The 2026-12-30 QEMU/KVM replay on the scratch-corrected
public-seed kernel
`c52fbda1bab8003bcf389c41bc85ca051fff732f8a205a4beef6fa51959ab713`
passed eight queries with preserved registers and flags. Reports and logs
are in `~/Workspace/scratch/2026-12-30_codex_os_r31/`.

### Compiled freestanding console session

A freestanding C guest exercises the dropped-in process path as one session.
It checks zero-initialized BSS, copies initialized data into it, queries stdin
EOF, descriptor flags and seekability, writes two stdout vectors, and writes
a final byte through the shared stderr console. Its exit code is 42 only
when each check succeeds.

Run `python3 tools/probe_mantleos_compiled_console_guest.py --os-root <os>
--kernel <kernel.elf> --out <new-dir>` with clang and ld. The probe compiles
the C fixture without libc, links two fixed-address loads, checks ELF
layout and seed bytes, and checks the complete serial payload and guest
resume evidence. The 2026-12-31 QEMU/KVM replay on scratch-corrected
public-seed kernel
`c52fbda1bab8003bcf389c41bc85ca051fff732f8a205a4beef6fa51959ab713`
exited 42 with zero faults and a successful shell challenge. Reports and
logs are in `~/Workspace/scratch/2026-12-31_codex_os_r32/probe-verified/`.

This covers a statically linked freestanding C fixture with the bounded
process ABI. It does not establish general libc, dynamic linking, or
interactive stdin support.

### Repeated guest launches in one boot

The respawn probe launches the same compiled freestanding console ELF twice
in one QEMU process. Each launch checks its initial BSS, writes the expected
console payload, exits 42, and is followed by an out-of-band kernel-state
check and a fresh shell challenge. The probe attributes evidence to each
launch interval and rechecks after the challenge. It records the input,
artifact, sidecar and kernel hashes and checks them again after boot.

Run `python3 tools/probe_mantleos_respawn_guest.py --os-root <os> --kernel
<kernel.elf> --out <new-dir>` with clang, ld and QEMU. Use a short output
path without QEMU option separators because the QMP Unix socket lives in
that directory. The 2026-12-31 QEMU/KVM replay on scratch-corrected
public-seed kernel
`c52fbda1bab8003bcf389c41bc85ca051fff732f8a205a4beef6fa51959ab713`
passed both launches with zero faults and fresh shell challenges. Reports
and serial logs are in
`~/Workspace/scratch/2026-12-31_codex_os_r33/verified/`.

This tests sequential reload of one static image. It does not establish
concurrent processes, scheduling, or general process isolation.

### Compiled startup metadata consumer

The freestanding C startup fixture consumes the initial stack as argc,
argv, envp and auxv. It checks both arguments and environment strings,
AT_PAGESZ, the generated ELF's program-header metadata and entry, the
16 supplied AT_RANDOM bytes, and AT_EXECFN. It writes `ME` and `TA`
in separate syscalls and exits 42 only after all checks pass. A second
boot omits AT_RANDOM and must exit 9 without output.

Run `python3 tools/probe_mantleos_compiled_startup_guest.py --os-root <os>
--kernel <kernel.elf> --out <new-dir>` with clang, ld and QEMU. The probe
checks per-boot output, fault and resume evidence, fresh shell challenges,
input and sidecar hashes, and the materialized process options.

The 2026-12-31 QEMU/KVM run used kernel SHA-256
`c52fbda1bab8003bcf389c41bc85ca051fff732f8a205a4beef6fa51959ab713`.
It was the scratch-corrected v22k build using compiler
`0dfb371b64ad1d0cf1fc03c94fb417f0f821db15951b869c9a65d1bee4e16a92`.
The public seed alone does not build that kernel without the corrections
documented above. Both boots passed with zero faults and successful shell
challenges. Evidence is in
`~/Workspace/scratch/2026-12-31_codex_os-r34-review/guest3/`.

This checks the bounded, caller-supplied startup frame. The random bytes
are public fixture data, and the image entries describe the generated ELF.
It does not establish a kernel entropy source, dynamic linking or general
Linux process startup.

### Rebuild-bound kernel provenance

The compiled-startup probe accepts `--kernel-compiler <rc2.seed>` to
rebuild the pinned kernel before launching either guest. It compares the
rebuilt bytes with the supplied `--kernel`, boots the rebuilt copy and
records the build receipt under `kernel-build/`. Without this option the
report labels the supplied kernel `unverified-supplied`.

The standalone build can also be run without a guest boot.

```sh
python3 tools/build_mantleos_pinned_kernel.py \
  --os-root /path/to/os \
  --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed \
  --out /path/to/new-workspace-scratch-directory \
  --compare-kernel /path/to/kernel.elf
```

The build verifies the pinned input manifest and every named input, the
public compiler, the corrected generated source and assembly, and the
final kernel hash. It applies the two exact-once generated-source
corrections documented above. The optional comparison rejects any supplied
kernel whose bytes differ from the rebuilt kernel, including trailing bytes.
The output directory must be new and retains the build log and JSON receipt.

On 2026-12-31 the independent rebuild reproduced
`c52fbda1bab8003bcf389c41bc85ca051fff732f8a205a4beef6fa51959ab713`;
a kernel with one appended byte was rejected. Both compiled-startup QEMU/KVM
boots passed using the rebuilt kernel. Evidence is under
`~/Workspace/scratch/2026-12-31_codex_os-r35-review/`.

This verifies the specified scratch-corrected build against pinned hashes.
It does not authenticate an upstream release, prove the host toolchain
trustworthy, or establish that the uncorrected kernel sources compile.

### Fixed-point Sigil inference guest

`tools/probe_mantleos_fixed_dot_guest.py` compiles a four-feature fixed
linear score from Sigil using the pinned public seed, extracts its named
function symbol from a text-only ELF, and lifts it through MOM into two
MantleOS guests. The text section also retains other code bytes. The probe
checks the selected symbol’s section and bounds.
The independently computed scores are 42 and 32 for distinct inputs.
Each boot checks the exit, fault-free kernel resume and a fresh shell
challenge. The probe requires the pinned kernel hash documented by
`build_mantleos_pinned_kernel.py`. Use that builder to reproduce the kernel
from the separately supplied OS source tree.

Run `python3 tools/probe_mantleos_fixed_dot_guest.py --os-root <os>
--kernel <kernel.elf> --out <new-dir>`. This establishes a bounded integer
linear-score example. It does not establish floating-point model execution,
general Sigil binary lifting, or GPU inference.

### Bounded two-layer classifier guest

The classifier probe compiles a Sigil function with four signed integer
features, three ReLU hidden units and three output scores. The first maximum
wins ties. The probe supplies four cases covering each class and a signed
nonzero tie, and checks the returned eight-byte value and exit status
(40 through 42), artifact and sidecar hashes, kernel resume, zero faults and
a fresh shell challenge. The host test compares the compiled function across
all 2,401 inputs in the bounded domain `[-3, 3]^4` against a separate matrix
oracle.

Run `python3 tools/probe_mantleos_classifier_guest.py --os-root <os>
--kernel <kernel.elf> --out <new-dir>`. The kernel and compiler must match
the pinned hashes in `tools/build_mantleos_pinned_kernel.py`. Use that
builder to reproduce the scratch-corrected kernel from pinned inputs.

The 2026-12-31 QEMU/KVM replay passed all four boots with zero faults and
successful shell challenges. Reports and serial logs are in
`~/Workspace/scratch/2026-12-31_codex_os-r36-review/guest2/`.
This is a small integer classifier with bounded inputs. It does not establish
floating-point inference, training, general model loading or GPU execution.

### Bounded integer distribution guest

`tools/probe_mantleos_distribution_guest.py` compiles a four-feature, three-hidden-unit
Sigil model and runs its normalized three-class output through the same
drop-in process ABI. Each score has a positive offset. Integer division
rounds the first two shares down to units out of 100 and assigns the remainder
to the third. The result packs the three shares in successive low bytes of a
64-bit return value. The probe checks the complete serial payload, exit value,
input and artifact hashes, fault-free resume and a fresh shell challenge.
Inputs are bounded to `[-3, 3]` by the probe, so the arithmetic stays in range.

Run `python3 tools/probe_mantleos_distribution_guest.py --os-root <os>
--kernel <kernel.elf> --out <new-dir>` with the pinned kernel and compiler
described above. The host test checks all 2,401 inputs against a separate
matrix formulation and compares native compiled samples including corners.
The QEMU/KVM probe covers four inputs. This is integer score normalization,
with a deliberate remainder policy, and does not implement exponential
softmax or arbitrary model loading.

### Startup-argument classifier process

`tools/probe_mantleos_argv_classifier_guest.py` builds one freestanding
x86-64 ELF from `tools/fixtures/mantleos_argv_classifier.S`. Its entry reads
the Linux-style initial stack, validates four canonical signed digits in
`[-3, 3]`, computes three ReLU-layer scores and the first maximum class,
then writes an eight-byte little-endian result. The low four bytes contain
the class code (40–42) and the three scores. Invalid argument counts,
values and spellings exit 9 without output.

Run `python3 tools/probe_mantleos_argv_classifier_guest.py --os-root <os>
--kernel <kernel.elf> --out <new-dir>`. The probe uses the pinned kernel
and checks serial output, exit, fault-free resume, shell challenge, input
and artifact hashes. It records the host Clang version and executable hash,
source and ELF hashes, and exact commands. The kernel rebuild is the
separate pinned provenance check described above.

The native test executes all 2,401 bounded inputs against an independent
matrix oracle and checks malformed arguments. Guest boots cover selected
valid and invalid inputs using the same input ELF. Each boot receives a
separately materialized startup stack, so this demonstrates runtime argument
decoding in the dropped-in program. It does not establish a persistent
inference server, interactive input or a kernel `exec` implementation that
accepts arbitrary command lines.

### Three-pass classifier process

`tools/probe_mantleos_batch_classifier_guest.py` builds a freestanding ELF
that validates four startup arguments and runs the same classifier on three
views within one process. The views are the original features, a one-position
left rotation, and their negation. The process writes three consecutive
eight-byte class-and-score records and exits with the sum of the class codes.
Malformed inputs exit 9 without output.

Run `python3 tools/probe_mantleos_batch_classifier_guest.py --os-root <os>
--kernel <kernel.elf> --out <new-dir>`. The probe checks the pinned kernel,
source, host Clang and input hashes, guest artifact hashes, full serial
payload, exit, resume and shell challenge. It records the toolchain version
and commands. Rebuild the kernel separately with the pinned builder.

The native test checks all 2,401 bounded inputs against a matrix oracle,
including the order of all three records, plus malformed arguments. Guest
boots cover selected valid and invalid inputs. Each startup stack is
materialized on the host. This demonstrates bounded in-process repeated
inference, without a persistent service or arbitrary runtime input stream.

### Independent classifier records

`tools/probe_mantleos_record_classifier_guest.py` runs three independent
four-feature records in one dropped-in process. Its single argument must
contain exactly 12 ASCII digits from 0 through 6. Each digit encodes a
feature by subtracting three. The guest writes the three class-and-score
records in input order and exits with the sum of their class codes. Invalid
lengths, digits or argument counts exit 9 without output.

Run `python3 tools/probe_mantleos_record_classifier_guest.py --os-root <os>
--kernel <kernel.elf> --out <new-dir>`. The probe checks the full 24-byte
serial payload, exit, fault-free resume, shell challenge, pinned kernel and
artifact hashes, and records the host Clang identity. The kernel rebuild is
the separate pinned provenance check.

The native test sweeps all 2,401 inputs at each record position against a
matrix oracle and adds independently varied batches and malformed cases.
Guest boots cover selected batches and rejections. The startup argument is
materialized on the host for each boot. The interface has a fixed batch size
and does not establish a persistent input stream.

### Mantle-compiled signal statistics

`tools/probe_mantleos_signal_stats_guest.py` compiles
`tools/fixtures/mantleos_signal_stats.ub` with the pinned Anvil seed and
runs the bounded `signal_stats4` function as a dropped-in guest. Four signed
samples in `[-3, 3]` produce a packed 64-bit result. Its low five bytes
contain sum plus 12, sum of squares, minimum plus 3, maximum plus 3, and
the number of positive samples. Out-of-range inputs return 255.

Run `python3 tools/probe_mantleos_signal_stats_guest.py --os-root <os>
--kernel <kernel.elf> --out <new-dir>`. The probe checks the compiler and
kernel hashes, the extracted function's text bounds, the complete serial
return value, low-32-bit exit, artifact hashes, kernel resume and a fresh
shell challenge. Use the pinned kernel builder separately to reproduce its
scratch-corrected source build.

The native test compares every bounded input and selected invalid inputs
against a Python oracle. Guest boots cover selected boundaries and invalid
inputs. This is a scalar integer feature calculation with four inputs, not
general tensor execution or a persistent inference service.

### Mantle-compiled linear trend fit

`tools/probe_mantleos_signal_trend_guest.py` compiles the Mantle
`signal_trend4` function with the pinned Anvil seed and runs it in a
dropped-in guest. It fits a least-squares line at times 0, 1, 2 and 3 to
four integer samples in `[-3, 3]`. The result packs three integer fields
into a 64-bit value, with slope times 10 plus 24 in the low byte, intercept
times 20 plus 132 in the next two bytes, and squared residual sum times 400
in the next two bytes. Invalid samples return 255.

Run `python3 tools/probe_mantleos_signal_trend_guest.py --os-root <os>
--kernel <kernel.elf> --out <new-dir>`. The probe checks pinned compiler
and kernel hashes, executable symbol bounds, full serial result, low-32-bit
exit, artifact hashes, fault-free resume and a fresh shell challenge. Use the
separate pinned kernel builder for source-to-kernel reproduction.

The host test checks all 2,401 bounded inputs against rational normal
equations and selected invalid inputs. The guest covers selected cases.
This is a fixed four-sample integer fit, with no general tensor runtime or
persistent stream.

### Mantle-compiled causal smoothing

`tools/probe_mantleos_signal_smoothing_guest.py` compiles
`signal_smoothing4` with the pinned Anvil seed and executes it in a
dropped-in guest. Four samples in `[-3, 3]` initialize the first state to
the first sample, then update the state as `(3*previous + sample)/4`.
The result contains four exact 9-bit fields, each representing
`64*state + 192`, followed by a two-bit count of changes in `state > 0`.
Invalid inputs return 255.

Run `python3 tools/probe_mantleos_signal_smoothing_guest.py --os-root <os>
--kernel <kernel.elf> --out <new-dir>`. The probe checks pinned compiler and
kernel hashes, function bounds, full serial output, low-32-bit exit,
artifact hashes, resume and a fresh shell challenge. The pinned kernel
builder separately reproduces the scratch-corrected kernel.

The native test checks all 2,401 bounded inputs against decimal arithmetic,
along with invalid cases. The guest boots cover selected states and
rejections. This is a fixed four-sample filter, without a persistent stream.

### Mantle-compiled lag-one correlation terms

`tools/probe_mantleos_signal_lag_guest.py` compiles `signal_lag4` using the
pinned Anvil seed. For four samples in `[-3, 3]`, it computes the exact
integer terms for Pearson correlation of `(a,b,c)` and `(b,c,d)`.
The packed result contains the numerator plus 72, both scaled variances,
their product, and a zero-variance flag. The correlation is the numerator
divided by the square root of that product when the flag is clear.
Invalid inputs return 255.

Run `python3 tools/probe_mantleos_signal_lag_guest.py --os-root <os>
--kernel <kernel.elf> --out <new-dir>`. The probe checks pinned compiler and
kernel hashes, function bounds, full serial output, low-32-bit exit, artifact
hashes, resume and a fresh shell challenge. The pinned builder separately
reproduces the scratch-corrected kernel.

The native test checks all 2,401 bounded inputs against a pairwise-difference
oracle. Guest boots cover selected correlations and rejections. This returns
exact terms for three paired observations, without computing a floating-point
square root or supporting arbitrary window lengths.

### Executing files from the guest FAT32 disk

`tools/probe_mantleos_fat_exec_guest.py` compiles the Mantle signal statistics
fixture with the pinned Anvil seed and materializes two ELF executables with
different bounded inputs. It places both files on a FAT32 disk and reads them
back to verify their hashes. QEMU boots the pinned v22k kernel with the disk
attached and no SIDE initrd. The guest shell mounts it with `fatinit` and
launches each file with `run <8.3 name>` in the same boot. Between the
valid launches it attempts to execute a 64-byte invalid ELF from the same
disk, requires the kernel's `ELBAD` rejection and shell recovery, then
checks that the second valid executable still runs.

Each launch requires the named shell command, the exact eight output bytes
from the independent host oracle, the admitted entry and expected exit code,
a return to kernel privilege, and a fresh shell challenge. The probe records
the disk, ELF, source, compiler and kernel hashes and serial evidence. Keyboard
IRQ diagnostics and heartbeat characters are accepted only outside the raw
payload. A guest fault fails the probe.

The original pinned kernel leaves its `ring3_live` flag set when
`arm16` prepares the user window and ELF admission rejects the image before
ring 3 starts. The recovery variant clears the flag on this rejection path.
Build it with `python3 tools/build_mantleos_pinned_kernel.py --os-root <os>
--compiler <rc2.seed> --rejection-recovery --out <new-kernel-directory>`.
The builder checks the original inputs and generated source, the corrected
source hash, and the resulting kernel hash. The default kernel build retains
its original pin.

Run `python3 tools/probe_mantleos_fat_exec_guest.py --os-root <os> --kernel
<kernel.elf> --out <new-directory>` with the recovery variant's kernel.
The host needs QEMU, `mkfs.vfat`, `mcopy` and `objcopy`. This covers
root directory 8.3 files and recovery from an invalid ELF admission.
It does not establish general filesystem write support, shell argument
passing, process concurrency or recovery from disk I/O failures.

### Native signed-byte projection in MantleOS

`infer_i8_dot4` is a bounded integer projection for four signed inputs and
four packed signed-byte weights, with a signed-16-bit bias. Inputs must be in
`[-127, 127]`, and invalid arguments return the reserved sentinel
`-1000000000`. The guest classifier calls this native kernel three times,
then returns the first maximum and the three biased score bytes.

Run `python3 tools/probe_mantleos_i8_classifier_guest.py --os-root <os>
--kernel <kernel.elf> --out <new-dir>` with the pinned compiler and kernel.
The probe extracts the native kernel from its canonical inference source,
compiles it with the classifier wrapper and checks the dropped-in executable
against an independent Python matrix oracle. It checks raw output, exit,
artifact hashes, fault-free resume and a fresh shell challenge. Four valid
and two rejected inputs are exercised. This is a bounded integer classifier,
with no floating-point, arbitrary model loading or GPU execution claim.

### Two-layer signed-byte classifier in MantleOS

`infer_i8_network4` applies a fixed 4–4–3 network to four integers in
[-15, 15]. The first projection is followed by ReLU, integer division by two
and saturation at 31. Three second-layer scores and the lowest-index winning
class are packed into one result. Invalid inputs return 255. This is a fixed
model with integer weights and no model loader.

`tools/test_i8_network.py` compares native results with an independent Python
matrix implementation across boundary, random, tie and invalid cases.
`tools/probe_mantleos_i8_network_guest.py` compiles the actual native functions
and executes the extracted text as a dropped-in MantleOS binary. It checks
the packed scores and class against the oracle through raw guest output and
exit evidence, including all three classes, a tie and rejected inputs. The
probe requires the pinned compiler and kernel and a working QEMU/KVM guest.

### FAT read failure recovery and repeated launches

The opt-in `--fat-read-recovery` kernel build also includes rejection recovery.
It clears the live-user flag when a FAT read fails and reuses the existing
user mapping across launches. The pinned kernel SHA-256 is
`dd27259166ab45bfa60eeeb40711fdd655dc6f4281375247bd18b8c8ba0fe1e3`.

Build the variant with `tools/build_mantleos_pinned_kernel.py` and run
`tools/probe_mantleos_fat_exec_guest.py` with `--fat-read-error`. The
QEMU block-error injection checks the diagnostic, kernel resume, a fresh shell
challenge and successful retry of the same file. The probe also exercises
a malformed ELF and repeated valid launches. The default kernel pin remains
unchanged. This covers a single injected read failure on the bounded FAT
execution path.


### Static process startup at the documented bounds

The bounded startup materializer supports 1–8 ASCII arguments and 0–8
unique ASCII environment entries. Each string is limited to 64 bytes without
its terminator. Optional auxiliary entries include page size, generated ELF
header metadata, a supplied 16-byte random value and a bounded executable
name. The materializer constructs the initial stack in one page. Random bytes
are supplied by the caller for this test and are not a source of entropy.

`tools/test_mantleos_startup_bounds.py` checks the input limits and receipt
validation on the host. To verify the maximum frame in a real guest, rebuild
the pinned FAT syscall kernel with `tools/build_mantleos_pinned_kernel.py
--fat-read-syscall`, then run

```sh
python3 tools/probe_mantleos_startup_bounds_guest.py \
  --os-root <authorized-os-root> --kernel <pinned-kernel.elf> \
  --compiler <pinned-rc2.seed> --out <new-directory>
```

The probe independently rebuilds and compares the kernel, compiles a
freestanding fixture, lifts and materializes it, and checks the guest's
out-of-band exit, exact output, fault-free resume and shell challenge. It
records the input, toolchain, kernel and materialized artifact hashes.
The fixture checks all eight maximum-length arguments and environment values,
the auxiliary vector, random bytes and executable name.

This verifies the materialized static startup frame in the bounded guest
loader. It does not establish a general kernel exec syscall, dynamic linking,
process isolation or arbitrary Linux ABI compatibility. The kernel source
and QEMU toolchain must be supplied by an authorized operator.
