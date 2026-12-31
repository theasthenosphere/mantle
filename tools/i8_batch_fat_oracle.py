"""Independent wire and batch-result oracle for bounded FAT inference."""
import hashlib
import struct


SKIPPED = 0xffffffff
MASK32 = (1 << 32) - 1


def encode_batch(features):
    if not 1 <= len(features) <= 4:
        raise ValueError("expected one to four feature words")
    if any(type(x) is not int or not 0 <= x <= MASK32 for x in features):
        raise ValueError("feature words must be u32")
    return bytes([len(features)]) + b"".join(struct.pack("<I", x) for x in features)


def read_status(data, cap):
    if data is None:
        return (-2) & MASK32
    if len(data) > cap:
        return (-27) & MASK32
    return len(data)


def model_result(features, model):
    """Decode A3 independently of the guest's packed-word implementation."""
    if len(model) < 7 or model[0] != 0xa3:
        return 255
    h, o = model[1], model[2]
    if not 1 <= h <= 3 or not 1 <= o <= 3 or len(model) != 7 + 5*h + (h+1)*o:
        return 255
    checksum = 0x811c9dc5
    for byte in model[7:]:
        checksum = ((checksum ^ byte) * 0x01000193) & MASK32
    if checksum != int.from_bytes(model[3:7], "little") or not 0 <= features <= MASK32:
        return 255
    signed = lambda b: b if b < 128 else b - 256
    inputs = [signed((features >> (8*i)) & 255) for i in range(4)]
    if any(abs(x) > 15 for x in inputs):
        return 255
    values = [signed(b) for b in model[7:]]
    hidden = []
    for i in range(h):
        row = values[5*i:5*i+5]
        total = row[4] + sum(x*w for x, w in zip(inputs, row))
        hidden.append(min(31, max(0, total) // 2))
    scores = []
    for i in range(o):
        start = 5*h + (h+1)*i
        row = values[start:start+h+1]
        scores.append(row[h] + sum(x*w for x, w in zip(hidden, row)))
    winner = max(range(o), key=lambda i: (scores[i], -i))
    scores.extend([0] * (3-o))
    return winner + sum((value + 16384) << (2 + 15*i) for i, value in enumerate(scores))


def evaluate(model, trusted, batch):
    """Return model status, auth, input status, batch status, count and results.

    Auth 2 and batch status 2 indicate skipped. Batch status 1 rejects the
    entire batch and clears all output slots. Status 0 publishes all results.
    """
    ms = read_status(model, 34)
    if not 14 <= ms <= 34:
        return (ms, 2, SKIPPED, 2, 0, 0, 0, 0, 0)
    if hashlib.sha256(model).digest() != trusted:
        return (ms, 0, SKIPPED, 2, 0, 0, 0, 0, 0)
    bs = read_status(batch, 17)
    rejected = (ms, 1, bs, 1, 0, 0, 0, 0, 0)
    if batch is None or not 1 <= bs <= 17:
        return rejected
    count = batch[0]
    if not 1 <= count <= 4 or bs != 1 + 4*count:
        return rejected
    results = [model_result(struct.unpack_from("<I", batch, 1 + 4*i)[0], model) for i in range(count)]
    if 255 in results:
        return rejected
    return (ms, 1, bs, 0, count, *results, *([0] * (4-count)))
