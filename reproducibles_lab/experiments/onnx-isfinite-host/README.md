# ONNX Runtime CUDA scalar classification host conversion
Source: microsoft/onnxruntime commit 2d924974ef147392ced8409d36bd6d2e7fcc8a74,
onnxruntime/contrib_ops/cuda/math/isfinite.cuh and isfinite_impl.cu (MIT).
The float32 scalar predicates are lowered to IEEE bit tests in Mantle.
This covers scalar classification only; CUDA launch, chunk reduction,
half/bfloat16, device execution and performance are not implemented.
Python struct/math supplies the independent oracle.
