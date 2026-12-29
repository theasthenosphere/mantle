#include <stdint.h>
uint64_t transform(uint64_t a, uint64_t b, uint64_t c) {
    uint64_t x = (a << 7) ^ ~b;
    x += c * UINT64_C(0x9e3779b1);
    return (x >> 3) ^ (x << 5);
}
