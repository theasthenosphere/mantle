#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <assert.h>
extern uint64_t dot64(const uint64_t*,const uint64_t*,size_t),prefix64(const uint64_t*,uint64_t*,size_t),hist256(const uint8_t*,uint64_t*,size_t);
#define N 262144
static uint64_t a[N],b[N],out[N+2],ref[N],bins[258],bref[256];static uint8_t bytes[N];
static uint64_t next(uint64_t*x){*x^=*x<<13;*x^=*x>>7;*x^=*x<<17;return *x;}
static double now(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC_RAW,&t);return t.tv_sec+t.tv_nsec*1e-9;}
int main(void){uint64_t seed=0x123456abcdefULL;for(size_t i=0;i<N;i++){a[i]=next(&seed);b[i]=next(&seed);bytes[i]=(uint8_t)next(&seed);}size_t points=0;for(size_t k=0;k<128;k++){size_t n=k<8?(size_t[]){0,1,2,3,7,31,4096,N}[k]:(size_t)(next(&seed)%N);uint64_t d=0,s=0;memset(bref,0,sizeof(bref));for(size_t i=0;i<n;i++){d+=a[i]*b[i];s+=a[i];ref[i]=s;bref[bytes[i]]++;}out[0]=out[n+1]=0xfeedULL;bins[0]=bins[257]=0xfeedULL;assert(dot64(a,b,n)==d);assert(prefix64(a,out+1,n)==s);assert(hist256(bytes,bins+1,n)==n);assert(!memcmp(out+1,ref,n*8));assert(!memcmp(bins+1,bref,256*8));assert(out[0]==0xfeedULL&&out[n+1]==0xfeedULL&&bins[0]==0xfeedULL&&bins[257]==0xfeedULL);points+=n+256+7;}printf("P %zu\n",points);
for(int p=0;p<2;p++){size_t n=p?N:16384;size_t reps=p?256:2048;double st;uint64_t h=0;
st=now();for(size_t j=0;j<reps;j++)h+=dot64(a,b,n-(j%7));printf("T dot%d %.9f %llu\n",p,now()-st,(unsigned long long)h);
h=0;st=now();for(size_t j=0;j<reps;j++)h+=prefix64(a,out+1,n-(j%7));printf("T prefix%d %.9f %llu\n",p,now()-st,(unsigned long long)(h^out[1]));
h=0;st=now();for(size_t j=0;j<reps;j++)h+=hist256(bytes,bins+1,n-(j%7));printf("T hist%d %.9f %llu\n",p,now()-st,(unsigned long long)(h^bins[1]));}return 0;}
