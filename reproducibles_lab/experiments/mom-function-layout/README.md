# Linux MOM function layout

The materializer normally aligns each function to 16 bytes. For Linux output,
`function_alignment=1` omits inter-function NOP padding. The default remains
16. Other values and unaligned MantleOS output are rejected. This changes code
placement and relocations; it does not strip ELF metadata or change instruction
selection.

Run from the repository root on x86-64 Linux:

```sh
python3 -B reproducibles_lab/experiments/mom-function-layout/measure.py
python3 -B reproducibles_lab/experiments/mom-function-layout/base_parity.py
```

Python 3 standard library and the repository's Python modules are required.
The second command also requires Git and the pinned base object. The first
executes only generated fixtures and checks direct and indirect calls, both
branch paths, interpreter results, ELF load bounds, permissions, alignment,
nonoverlap, and data bytes. The JSON lines include hashes and program headers.
The fixtures are synthetic and include unused functions; they do not establish
typical application savings. Page alignment can absorb all code savings when
initialized data follows the code. No runtime speed measurement was made;
unaligned entries may affect performance. No MantleOS support is claimed.
