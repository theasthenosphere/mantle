# iPXE base64 encoder, fixed width Sigil port

Source: https://github.com/ipxe/ipxe/blob/b54689abd6f88460954954993835399dd816dc39/src/core/base64.c
The unmodified source is vendored as upstream-base64.c; LICENSE is GPLv2
from the same checkout. The source also offers GPLv2 or later or UBDL.
SHA256 source: 05420ba41c0e8035f20501b6af4b4f19f0b8d005afde9c31eb716adb3e3df066
SHA256 license: 8177f97513213526df2cf6184d8ff986c675afb514d4e68a404010521b880643

encode.sigil lowers the upstream alphabet and bit extraction for inputs of
one, two or three bytes. The integer holds bytes in big endian order in
24 bits, with unused low bytes zero. Each result is four ASCII codes.
The C oracle compiles the original table and base64_encode function verbatim
with standard headers and a driver. The driver uses a five byte output buffer.

From the repository root:
    python3 reproducibles_lab/lab.py run ipxe-base64-sigil --mantle /path/to/pinned/checkout

Requires Python 3, cc and the repository Anvil toolchain and rc2.seed
(SHA256 8496df30c6aee917f71a17cd4ddb761a73620c23d771c4fb118b001c862b0299).
Compares all 256 one byte and 65536 two byte values and 4096 deterministic
three byte values. Exact ordered output comparison also rejects truncation.
This does not cover arbitrary length streams, buffer truncation, terminators,
decoding or performance. No upstream executable or network is required.
