"""Independent reference for the versioned, checksummed model wire format."""
from i8_packed_network_oracle import encode_model, oracle as packed_oracle


def checksum(payload):
    value = 0x811c9dc5
    for byte in payload:
        value = ((value ^ byte) * 0x01000193) % (1 << 32)
    return value


def encode_blob(rows):
    # Validate dimensions and signed-byte values independently of the wire header.
    encode_model(rows)
    payload = bytes(x & 255 for row in rows for x in row)
    return bytes([0xa1]) + checksum(payload).to_bytes(4, "little") + payload


def words(blob):
    if len(blob) != 40:
        raise ValueError("expected exactly 40 bytes")
    return tuple(int.from_bytes(blob[i:i+8], "little") for i in range(0, 40, 8))


def signed_word(word):
    return word if word < 1 << 63 else word - (1 << 64)


def oracle(features, blob):
    if len(blob) != 40 or blob[0] != 0xa1:
        return 255
    payload = blob[5:]
    if int.from_bytes(blob[1:5], "little") != checksum(payload):
        return 255
    tagged = tuple(((64+i) << 56) | int.from_bytes(payload[7*i:7*i+7], "little")
                   for i in range(5))
    return packed_oracle(features, tagged)
