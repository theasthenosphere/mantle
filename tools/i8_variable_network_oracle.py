"""Independent encoder and integer oracle for the bounded A3 model format."""
from tools.i8_checked_network_oracle import checksum


def encode_variable(hidden, output):
    h, o = len(hidden), len(output)
    if not 1 <= h <= 3 or not 1 <= o <= 3 or any(len(r) != 5 for r in hidden) or any(len(r) != h+1 for r in output):
        raise ValueError("expected 1..3 hidden and output rows with matching widths")
    values = [x for r in (*hidden, *output) for x in r]
    if any(type(x) is not int or not -128 <= x <= 127 for x in values):
        raise ValueError("weights and biases must be signed bytes")
    payload = bytes(x & 255 for x in values)
    return bytes((0xa3, h, o)) + checksum(payload).to_bytes(4, "little") + payload


def oracle(features, blob):
    if len(blob) < 7 or blob[0] != 0xa3:
        return 255
    h, o = blob[1:3]
    if not 1 <= h <= 3 or not 1 <= o <= 3 or len(blob) != 7 + 5*h + (h+1)*o:
        return 255
    if int.from_bytes(blob[3:7], "little") != checksum(blob[7:]) or not 0 <= features < 1 << 32:
        return 255
    x = [int.from_bytes(bytes([(features >> (8*i)) & 255]), "little", signed=True) for i in range(4)]
    if any(not -15 <= v <= 15 for v in x):
        return 255
    values = [int.from_bytes(bytes([v]), "little", signed=True) for v in blob[7:]]
    hidden = [min(31, max(0, sum(x[j]*values[5*r+j] for j in range(4)) + values[5*r+4]) // 2)
              for r in range(h)]
    scores = [sum(hidden[j]*values[5*h+(h+1)*r+j] for j in range(h)) + values[5*h+(h+1)*r+h]
              for r in range(o)]
    winner = max(range(o), key=lambda i: (scores[i], -i))
    scores += [0] * (3-o)
    return winner + sum((v+16384) << (2+15*i) for i, v in enumerate(scores))
