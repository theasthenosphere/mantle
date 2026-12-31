# ONNX Runtime binary16 classification

Adapted from `Float16Impl` in
[microsoft/onnxruntime](https://github.com/microsoft/onnxruntime/blob/2d924974ef147392ced8409d36bd6d2e7fcc8a74/include/onnxruntime/core/session/onnxruntime_float16.h)
at commit `2d924974ef147392ced8409d36bd6d2e7fcc8a74`. The upstream
classification methods are MIT licensed. The checker reads the original header
from the Git object and verifies its SHA-256. The header retains its own
third-party notices for unrelated float conversion code.

The Sigil port implements the nine classification predicates as a bit mask,
plus absolute value and NaN-preserving negation. The C++ adapter invokes the
original methods. Each of the 65,536 bit patterns is compared field by field.
A deliberately damaged output is also required to fail.

From a clean Mantle checkout at the manifest commit, on Linux with Python 3,
Git and a C++17 compiler

```sh
python3 reproducibles_lab/lab.py run onnx-fp16-classify \
  --mantle /path/to/mantle --input onnx_source=/path/to/onnxruntime
```

This port excludes float conversions, comparisons, bfloat16 and device code.
