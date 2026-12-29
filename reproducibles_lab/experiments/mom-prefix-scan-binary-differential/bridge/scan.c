#include <stdint.h>
// A bounded host-only prefix-scan semantic slice, not CUDA device code.
// Four 16-bit inputs; all four inclusive prefixes returned exactly, packed.
uint64_t scan4(uint64_t a,uint64_t b,uint64_t c,uint64_t d) {
    uint64_t x[4]={a,b,c,d};
    uint64_t acc=0,out=0;
    for (unsigned i=0;i<4;i++) {
        acc=(acc+x[i]) & 65535;
        out |= acc << (16*i);
    }
    return out;
}
// Same scan algorithm expressed as a scalar, fixed-size source slice.
uint64_t scan4_scalar(uint64_t a,uint64_t b,uint64_t c,uint64_t d) {
    uint64_t p0=a&65535, p1=(p0+b)&65535;
    uint64_t p2=(p1+c)&65535, p3=(p2+d)&65535;
    return p0|(p1<<16)|(p2<<32)|(p3<<48);
}
// 32-bit scan like previous host scan, output selected with fifth argument.
uint32_t scan32(uint32_t a,uint32_t b,uint32_t c,uint32_t d,uint32_t k) {
    uint32_t x[4]={a,b,c,d};
    uint32_t acc=0;
    for(uint32_t i=0;i<=k;i++) acc+=x[i];
    return acc;
}
