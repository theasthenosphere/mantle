#include <stdint.h>
uint64_t wrap32(uint64_t x){return (uint32_t)(x+1);}
uint64_t mov32(uint64_t x){return (uint32_t)x;}
int64_t sx32(uint64_t x){return (int32_t)x;}
