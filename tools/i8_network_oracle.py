"""Independent integer reference for the fixed two-layer classifier."""

def oracle(values):
    if len(values) != 4 or any(type(x) is not int or not -15 <= x <= 15 for x in values):
        return 255
    first = ((2, -1, 3, 0), (-3, 2, 0, 1), (1, -2, -1, 3), (3, 3, -2, -1))
    second = ((2, -1, 1, -2), (-2, 3, -1, 1), (1, 1, -2, 2))
    hidden = [min(31, max(0, sum(a*b for a, b in zip(values, row)) + bias) // 2)
              for row, bias in zip(first, (1, -2, 3, 0))]
    scores = [sum(a*b for a, b in zip(hidden, row)) + bias
              for row, bias in zip(second, (2, -3, 1))]
    winner = max(range(3), key=lambda i: (scores[i], -i))
    return winner + sum((score + 256) << (2 + 9*i) for i, score in enumerate(scores))
