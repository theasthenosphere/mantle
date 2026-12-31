// Adapter for the pinned upstream header. Classification logic lives upstream.
#include "onnxruntime_float16.h"
#include <cstdio>
struct Half : onnxruntime_float16::Float16Impl<Half> {
    static Half FromBits(uint16_t bits) { Half h; h.val = bits; return h; }
};
int main() {
    for (unsigned i = 0; i < 65536; ++i) {
        Half h = Half::FromBits(i);
        unsigned mask = h.IsNegative() | (h.IsNaN()<<1) | (h.IsFinite()<<2)
            | (h.IsPositiveInfinity()<<3) | (h.IsNegativeInfinity()<<4)
            | (h.IsInfinity()<<5) | (h.IsNaNOrZero()<<6)
            | (h.IsNormal()<<7) | (h.IsSubnormal()<<8);
        std::printf("%u %u %u\n", mask, unsigned(h.Abs().val), unsigned(h.Negate().val));
    }
}
