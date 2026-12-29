#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <time.h>
#include <stdlib.h>
extern int64_t compute_kernel(int64_t,int64_t),dot_poly(int64_t),classify(int64_t,int64_t),clamp(int64_t,int64_t,int64_t),absdiff(int64_t,int64_t),div_s(int64_t,int64_t),rem_s(int64_t,int64_t);
extern uint64_t div_u(uint64_t,uint64_t),rem_u(uint64_t,uint64_t),lcg(int64_t,uint64_t);
static double t(void){struct timespec q;clock_gettime(CLOCK_MONOTONIC,&q);return q.tv_sec+q.tv_nsec*1e-9;}
int main(int argc,char**argv){uint64_t h=0;int64_t reps=argc>1?atoll(argv[1]):100000; double st;
for(int64_t i=0;i<128;i++){
  int64_t a=i-63,b=i%17-8;if(!b)b=1;uint64_t u=UINT64_MAX-(uint64_t)i*100000027ULL;
  printf("V %lld %lld %lld %lld %lld %lld %lld %llu %llu %llu\n",(long long)compute_kernel(i%31,b),(long long)dot_poly(i%31),(long long)classify(a,b),(long long)clamp(a,-5,5),(long long)absdiff(a,b),(long long)div_s(a,b),(long long)rem_s(a,b),(unsigned long long)div_u(u,(uint64_t)(b+10)),(unsigned long long)rem_u(u,(uint64_t)(b+10)),(unsigned long long)lcg(i%31,u));
}
st=t();for(int64_t i=0;i<reps;i++)h+=(uint64_t)compute_kernel(64+i%16,i%31-15);printf("T loops %.9f %llu\n",t()-st,(unsigned long long)h);
h=0;st=t();for(int64_t i=0;i<reps;i++)h+=(uint64_t)dot_poly(64+i%16);printf("T poly %.9f %llu\n",t()-st,(unsigned long long)h);
h=0;st=t();for(int64_t i=0;i<reps*16;i++)h+=(uint64_t)(classify(i%131-65,i%29-14)+clamp(i%131-65,-9,9)+absdiff(i%131-65,i%29-14));printf("T branches %.9f %llu\n",t()-st,(unsigned long long)h);
h=0;st=t();for(int64_t i=0;i<reps;i++)h+=lcg(128+i%16,(uint64_t)i);printf("T dependent %.9f %llu\n",t()-st,(unsigned long long)h);
h=0;st=t();for(int64_t i=0;i<reps*8;i++){int64_t a=i-123456,b=i%97+1;uint64_t u=UINT64_MAX-(uint64_t)i*37;h+=(uint64_t)(div_s(a,b)+rem_s(a,b))+div_u(u,(uint64_t)b)+rem_u(u,(uint64_t)b);}printf("T division %.9f %llu\n",t()-st,(unsigned long long)h);return 0;}
