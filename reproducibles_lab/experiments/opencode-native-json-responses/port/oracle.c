#include "../jsmn/jsmn.h"
int wrapper_parse(jsmn_parser *p,const char *s,unsigned long n,jsmntok_t *t,unsigned int cap){return jsmn_parse(p,s,n,t,cap);}
void wrapper_init(jsmn_parser *p){jsmn_init(p);}
