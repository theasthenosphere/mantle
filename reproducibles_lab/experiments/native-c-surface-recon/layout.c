#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
struct S {uint8_t a; uint32_t b; uint8_t c;};
int main(void){printf("%zu %zu %zu %zu\n",offsetof(struct S,b),offsetof(struct S,c),sizeof(struct S),_Alignof(struct S));}
