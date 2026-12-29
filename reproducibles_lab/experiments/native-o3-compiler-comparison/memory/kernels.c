#include <stdint.h>
#include <stddef.h>
uint64_t dot64(const uint64_t*a,const uint64_t*b,size_t n){uint64_t s=0;for(size_t i=0;i<n;i++)s+=a[i]*b[i];return s;}
uint64_t prefix64(const uint64_t*a,uint64_t*out,size_t n){uint64_t acc=0;for(size_t i=0;i<n;i++){acc+=a[i];out[i]=acc;}return acc;}
uint64_t hist256(const uint8_t*a,uint64_t*out,size_t n){for(size_t i=0;i<256;i++)out[i]=0;for(size_t i=0;i<n;i++)out[a[i]]++;return n;}
