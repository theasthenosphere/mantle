"""Reference for the tagged, packed 4-4-3 signed-byte network."""

def encode_model(rows):
    if len(rows) != 7 or any(len(row) != 5 for row in rows):
        raise ValueError("expected seven rows of four weights and a bias")
    if any(type(x) is not int or not -128 <= x <= 127 for row in rows for x in row):
        raise ValueError("model values must be signed bytes")
    blob = bytes(x & 255 for row in rows for x in row)
    return tuple(((64 + i) << 56) | int.from_bytes(blob[7*i:7*i+7], "little")
                 for i in range(5))


def encode_features(values):
    if len(values) != 4 or any(type(x) is not int or not -128 <= x <= 127 for x in values):
        raise ValueError("expected four signed bytes")
    return int.from_bytes(bytes(x & 255 for x in values), "little")


def oracle(features, words):
    if not 0 <= features < 1 << 32 or len(words) != 5:
        return 255
    if any(not 0 <= w < 1 << 64 or w >> 56 != 64+i for i, w in enumerate(words)):
        return 255
    x = [int.from_bytes(features.to_bytes(4, "little")[i:i+1], "little", signed=True)
         for i in range(4)]
    if any(not -15 <= v <= 15 for v in x):
        return 255
    blob = b"".join((w & ((1 << 56)-1)).to_bytes(7, "little") for w in words)
    rows = [[int.from_bytes(blob[5*r+c:5*r+c+1], "little", signed=True)
             for c in range(5)] for r in range(7)]

    def affine(values, row):
        return sum(v*w for v, w in zip(values, row[:4])) + row[4]

    hidden = [min(31, max(0, affine(x, row)) // 2) for row in rows[:4]]
    scores = [affine(hidden, row) for row in rows[4:]]
    winner = max(range(3), key=lambda i: (scores[i], -i))
    return winner + sum((score + 16384) << (2 + 15*i) for i, score in enumerate(scores))
