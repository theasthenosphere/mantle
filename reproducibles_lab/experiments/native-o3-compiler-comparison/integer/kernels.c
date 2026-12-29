#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
int64_t compute_kernel(int64_t n,int64_t stride){int64_t acc=0;for(int64_t i=0;i<n;i++){int64_t idx=i*8,scaled=(idx+0)*1,mix=(scaled^0)+i*16+stride;acc+=mix;}return acc;}
int64_t dot_poly(int64_t n){int64_t s=0;for(int64_t i=0;i<n;i++){int64_t a=i*4+1,b=i*2+3;s+=a*b;}return s;}
int64_t classify(int64_t a,int64_t b){int64_t r=0;if(a<b)r+=1;if(a==b)r+=4;else r+=8;if(a>0){if(b<0)r+=16;}if((a&1)!=0)r+=32;if(a>=0)r+=64;else if(b==0)r+=64;return r;}
int64_t clamp(int64_t x,int64_t lo,int64_t hi){if(x<lo)return lo;if(x>hi)return hi;return x;}
int64_t absdiff(int64_t a,int64_t b){return a>=b?a-b:b-a;}
int64_t div_s(int64_t a,int64_t b){return a/b;}
int64_t rem_s(int64_t a,int64_t b){return a%b;}
uint64_t div_u(uint64_t a,uint64_t b){return a/b;}
uint64_t rem_u(uint64_t a,uint64_t b){return a%b;}
uint64_t lcg(int64_t n,uint64_t x){for(int64_t i=0;i<n;i++){x=x*1664525+1013904223;x^=x>>13;}return x;}
#ifdef __cplusplus
}
#endif
