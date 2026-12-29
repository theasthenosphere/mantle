#include <stdint.h>
// Independent host-only geometry test; not CUDA device code.
int64_t diag_index(int64_t bid, int64_t gx, int64_t gy) {
    int64_t y = bid % gy;
    int64_t x = ((bid / gy) + y) % gx;
    return y * gx + x;
}
