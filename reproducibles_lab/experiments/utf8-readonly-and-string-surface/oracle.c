#include "utf8.h"
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
static long off(const utf8_int8_t *a,const utf8_int8_t *p){return p?(long)(p-a):-1;}
int main(void){
 FILE *f=fopen("cases.bin","rb"); if(!f)return 1;
 unsigned char h[4];size_t id=0;
 while(fread(h,1,4,f)==4){
  size_t l=h[0]+256u*h[1],m=h[2]+256u*h[3];
  utf8_int8_t *a=calloc(l+5,1),*c=calloc(m+5,1);
  if(!a||!c||fread(a,1,l,f)!=l||fread(c,1,m,f)!=m)return 2;
  size_t z=utf8size_lazy(a);
  printf("s %zu %zu %zu %zu %d %ld %zu %zu\n",id,utf8len(a),utf8size(a),z,utf8cmp(a,c),off(a,utf8str(a,c)),utf8spn(a,c),utf8cspn(a,c));
  for(size_t n=0;n<=z+1;n++)printf("n %zu %zu %zu %zu %ld\n",id,n,utf8nlen(a,n),utf8nsize_lazy(a,n),off(a,utf8nvalid(a,n)));
  const utf8_int8_t *p=a;while(*p){utf8_int32_t cp=0;const utf8_int8_t *d=utf8codepoint(p,&cp);
   printf("c %zu %ld %d %ld %zu %ld %ld\n",id,off(a,p),cp,(long)(d-p),utf8codepointsize(cp),off(a,utf8chr(a,cp)),off(a,utf8rchr(a,cp)));p=d;}
  printf("t %zu %ld %ld %ld %ld\n",id,off(a,utf8chr(a,0)),off(a,utf8rchr(a,0)),off(a,utf8chr(a,1114111)),off(a,utf8rchr(a,1114111)));
  free(a);free(c);id++;
 }fclose(f);return 0;
}
