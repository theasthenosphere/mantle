#include <stdint.h>

__attribute__((noinline)) int64_t tail_target(int64_t x);

int64_t tail_entry(int64_t x) { return tail_target(x + 1); }

__attribute__((noinline)) int64_t tail_target(int64_t x) {
    int64_t a = x * 3 + 7;
    int64_t b = (x ^ 0x1234) * 5 - 11;
    int64_t c = (a << 2) ^ (b >> 1);
    int64_t d = (c + a) * 7 ^ (b - c);
    int64_t e = (d + b) * 3 - (a ^ c);
    int64_t f = (e << 1) + (d >> 2) - (a * 9);
    return (a + b + c + d + e + f) ^ (x * 13);
}
