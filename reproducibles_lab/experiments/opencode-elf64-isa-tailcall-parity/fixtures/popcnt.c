#include <stdint.h>

int pop64(uint64_t x) { return __builtin_popcountll(x); }
int pop32(uint32_t x) { return __builtin_popcount(x); }
