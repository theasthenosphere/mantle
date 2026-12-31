"""Independent fixed-point two-model ensemble wire and result oracle."""
import hashlib
import struct

from tools.i8_batch16_oracle import CAPACITY, encode_batch16
from tools.i8_batch_fat_oracle import SKIPPED, model_result, read_status

INPUT_CAPACITY = 3 + 4 * CAPACITY
OUTPUT_WORDS = 8 + CAPACITY


def encode_weighted_batch(weight_a, features):
    if type(weight_a) is not int or not 0 <= weight_a <= 256:
        raise ValueError("weight must be an integer in 0..256")
    return struct.pack("<H", weight_a) + encode_batch16(features)


def combine_weighted(left, right, outputs, weight_a):
    """Mix signed logits with floor rounding and lowest-index tie breaking."""
    if (not 1 <= outputs <= 3 or not 0 <= weight_a <= 256
            or left == 255 or right == 255):
        return 255
    a = [((left >> (2 + 15*i)) & 32767) - 16384 for i in range(3)]
    b = [((right >> (2 + 15*i)) & 32767) - 16384 for i in range(3)]
    scores = [(weight_a*x + (256-weight_a)*y)//256 for x, y in zip(a, b)]
    winner = max(range(outputs), key=lambda i: (scores[i], -i))
    return winner + sum((v+16384) << (2+15*i) for i, v in enumerate(scores))


def evaluate_weighted(model_a, trust_a, model_b, trust_b, batch):
    empty = (0,) * CAPACITY
    a = read_status(model_a, 34)
    if not 14 <= a <= 34:
        return (a, 2, SKIPPED, 2, SKIPPED, 2, 0, *empty, 0)
    if hashlib.sha256(model_a).digest() != trust_a:
        return (a, 0, SKIPPED, 2, SKIPPED, 2, 0, *empty, 0)
    b = read_status(model_b, 34)
    if not 14 <= b <= 34:
        return (a, 1, b, 2, SKIPPED, 2, 0, *empty, 0)
    if hashlib.sha256(model_b).digest() != trust_b:
        return (a, 1, b, 0, SKIPPED, 2, 0, *empty, 0)
    rejected = (a, 1, b, 1, SKIPPED, 1, 0, *empty, 0)
    outputs = model_a[2]
    if not 1 <= outputs <= 3 or model_b[2] != outputs:
        return rejected
    n = read_status(batch, INPUT_CAPACITY)
    rejected = (a, 1, b, 1, n, 1, 0, *empty, 0)
    if batch is None or not 7 <= n <= INPUT_CAPACITY:
        return rejected
    weight_a, count = struct.unpack_from("<HB", batch)
    if not 0 <= weight_a <= 256 or not 1 <= count <= CAPACITY or n != 3 + 4*count:
        return rejected
    features = struct.unpack_from(f"<{count}I", batch, 3)
    for feature in features:
        if any(not -15 <= int.from_bytes(bytes([(feature >> (8*i)) & 255]), "little", signed=True) <= 15
               for i in range(4)):
            return rejected
    results = [combine_weighted(model_result(f, model_a), model_result(f, model_b), outputs, weight_a)
               for f in features]
    if 255 in results:
        return rejected
    return (a, 1, b, 1, n, 0, count, *results, *empty[count:], weight_a)
