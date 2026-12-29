#include <stdint.h>
int64_t qdot(int64_t a,int64_t b,int64_t c,int64_t d,int64_t e,int64_t f) { return a*b+c*d+e*f; }
double fdot(double a,double b,double c,double d) {return a*b+c*d;}
uint64_t mypid(void) { register uint64_t x __asm__("rax") = 39; __asm__ volatile ("syscall" : "+a"(x) : : "rcx", "r11", "memory"); return x; }
