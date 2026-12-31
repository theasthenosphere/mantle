"""Wire and independent result oracle for at most sixteen A3 inputs."""
import hashlib
import struct

from tools.i8_batch_fat_oracle import SKIPPED, MASK32, model_result, read_status

CAPACITY = 16
INPUT_CAPACITY = 1 + 4 * CAPACITY
OUTPUT_WORDS = 5 + CAPACITY


def encode_batch16(features):
    if not 1 <= len(features) <= CAPACITY:
        raise ValueError("expected one to sixteen feature words")
    if any(type(x) is not int or not 0 <= x <= MASK32 for x in features):
        raise ValueError("feature words must be u32")
    return bytes([len(features)]) + b"".join(struct.pack("<I", x) for x in features)


def evaluate16(model, trusted, batch):
    empty = (0,) * CAPACITY
    ms = read_status(model, 34)
    if not 14 <= ms <= 34:
        return (ms, 2, SKIPPED, 2, 0, *empty)
    if hashlib.sha256(model).digest() != trusted:
        return (ms, 0, SKIPPED, 2, 0, *empty)
    bs = read_status(batch, INPUT_CAPACITY)
    rejected = (ms, 1, bs, 1, 0, *empty)
    if batch is None or not 1 <= bs <= INPUT_CAPACITY:
        return rejected
    count = batch[0]
    if not 1 <= count <= CAPACITY or bs != 1 + 4*count:
        return rejected
    features = struct.unpack_from(f"<{count}I", batch, 1)
    # Preflight all vectors before evaluating the model.
    for feature in features:
        if any(not -15 <= int.from_bytes(bytes([(feature >> (8*i)) & 255]), "little", signed=True) <= 15
               for i in range(4)):
            return rejected
    results = tuple(model_result(feature, model) for feature in features)
    if 255 in results:
        return rejected
    return (ms, 1, bs, 0, count, *results, *empty[count:])
