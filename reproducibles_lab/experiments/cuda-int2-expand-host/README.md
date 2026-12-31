# DinnerBell INT2 expansion host semantics

This Sigil port expands each two-bit code to a binary16 bit pattern.
The local DinnerBell source used for comparison had SHA-256
`fae918a00ec6e1902015f03eafbac345da7f9f43a281e62fbce9834e59f9dfb6`.
The source revision was not independently established and its code is not
distributed here. The independent host oracle uses a four-entry table.

```sh
python3 reproducibles_lab/lab.py run cuda-int2-expand-host --mantle /path/to/pinned/checkout
```

The 2,060 comparisons cover empty and partial inputs and all packed bytes.
CUDA compilation, GPU execution and performance remain untested.
