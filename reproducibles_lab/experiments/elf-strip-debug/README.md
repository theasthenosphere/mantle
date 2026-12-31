# ELF debug stripping lab

`tools/elf_strip.py` is an opt-in postprocessor. It invokes GNU objcopy with
`--strip-debug` on a snapshot, verifies the result, and creates a new output
without replacing an existing file. The input is never rewritten. It preserves
ordinary symbols by default and does not change compiler defaults.
The separate `--mode strip-all` option also removes the static symbol table.
It retains the same segment checks and rejects output containing a static
symbol table. Dynamic symbols needed by the loader must remain in the image.
The opt-in `--mode sectionless` removes the terminal section header table
after full symbol stripping. It requires the section table to be disjoint from
program headers and segment data. Programs or tools that inspect section
headers may be incompatible. Sectionless outputs cannot be processed again by
this tool. The default remains `strip-debug`.

```sh
python3 tools/elf_strip.py ./app ./app.stripped
python3 tools/elf_strip.py ./app ./app.stripped-all --mode strip-all
python3 tools/elf_strip.py ./app ./app.sectionless --mode sectionless
python3 tools/elf_strip.py ./app ./app.compact --mode compact-sectionless
python3 -m unittest discover -s reproducibles_lab/experiments/elf-strip-debug -v
python3 reproducibles_lab/lab.py run elf-strip-debug --mantle /path/to/pinned/checkout
```

The lab requires Python 3, GCC and GNU objcopy on x86-64 Linux. The lab builds
and executes only its own C fixture. It compares stdout, stderr and exit status
for three inputs, and prints a JSON receipt with sizes, hashes and tool versions. Temporary binaries are removed after
the run. All modes are compared against the original; a separate unit test
exercises dynamic symbol lookup. Use the lab command with `--receipt NEW_PATH` to
retain a receipt. Compiler version, source path and build directory can affect
debug information and hashes. `receipt-host-20261231.json` records one host run;
the lab verifies its pinned checkout and seed before running the local fixture.

## Contract and limits

Only ELF64 little endian x86-64 version 1 ET_EXEC with ordinary section and
program header tables is admitted. PIE/ET_DYN, relocatable objects, other
architectures, extended numbering and sectionless files are rejected. Set-ID
inputs are rejected. The output directory must support hard links. Input
permissions are copied without special bits; ownership, ACLs, capabilities,
extended attributes and signatures are not preserved. Do not use this tool to
process privileged or untrusted binaries.

The postprocessor rejects remaining debug, compressed-debug, stabs and GDB
index sections. Ordinary symbols, strings or embedded source can remain,
so stripping provides no privacy guarantee.
`strip-all` removes ordinary symbols used by debuggers and offline tools; use
the default mode when those symbols are needed.

The verifier requires the same ELF header fields (except section table
location/count/name index), identical program headers, and identical bytes in
each nonempty program segment, excluding those section table fields in the ELF
header. It validates table and file ranges. This deliberately rejects valid
files that objcopy rewrites in other ways. No program is executed by the
postprocessor. Structural checks do not prove application behavior, security,
debugger compatibility, or acceptance by MantleOS. The lab measures one host
fixture; it makes no runtime speed or general size savings claim. Debug data is
removed, so source level debugging may require retaining the original.

The lab pins the reference Mantle checkout and compiler seed separately from
the lab checkout's postprocessor. It runs the latter and verifies its SHA-256
against the manifest before and after replay, recording the hash in the receipt.
The runner independently compares file-backed program segments for both
sectionless outputs and runs the 19 focused tests, including rejection cases.

## Compact sectionless output

The opt-in `--mode compact-sectionless` also removes .comment and trims
section-name data and zero padding after the last file-backed program segment.
It rejects additional trailing sections and nonzero padding. Segment bytes
are preserved with the same ELF header normalization as sectionless mode.
Section inspection is unavailable. The mode can reject otherwise valid ELFs.

Run `python3 tools/bench_elf_compact.py` to compare the trusted local fixture
with strip-all-no-comment and the existing sectionless mode. The benchmark
checks stdout, stderr and exit status for three inputs and verifies program
segments. It makes no runtime performance or general compatibility claim.
