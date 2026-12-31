"""Independent integer oracle and wire encoder for the compact 4-3-3 model."""
from tools.i8_checked_network_oracle import checksum, oracle as full_oracle


def encode_compact(hidden, output):
    if len(hidden) != 3 or len(output) != 3 or any(len(r) != 5 for r in hidden) or any(len(r) != 4 for r in output):
        raise ValueError("expected three 4+1 and three 3+1 rows")
    values = [x for row in (*hidden, *output) for x in row]
    if any(type(x) is not int or not -128 <= x <= 127 for x in values):
        raise ValueError("weights and biases must be signed bytes")
    payload = bytes(x & 255 for x in values)
    return b"\xa2" + checksum(payload).to_bytes(4, "little") + payload


def oracle(features, blob):
    if len(blob) == 40:
        return full_oracle(features, blob)
    if len(blob) != 32 or blob[0] != 0xa2 or int.from_bytes(blob[1:5], "little") != checksum(blob[5:]):
        return 255
    if not 0 <= features < 1 << 32:
        return 255
    x = list(int.from_bytes(features.to_bytes(4, "little")[i:i+1], "little", signed=True) for i in range(4))
    if any(not -15 <= v <= 15 for v in x):
        return 255
    values = [int.from_bytes(bytes([b]), "little", signed=True) for b in blob[5:]]
    hidden = [min(31, max(0, sum(x[j]*values[5*r+j] for j in range(4)) + values[5*r+4]) // 2)
              for r in range(3)]
    scores = [sum(hidden[j]*values[15+4*r+j] for j in range(3)) + values[15+4*r+3] for r in range(3)]
    winner = max(range(3), key=lambda i: (scores[i], -i))
    return winner + sum((v + 16384) << (2 + 15*i) for i, v in enumerate(scores))
