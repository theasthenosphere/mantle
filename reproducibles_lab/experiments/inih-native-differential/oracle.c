/* Differential callback driver; parser itself is original inih. */
#include <stdio.h>
#include <string.h>
#include "ini.h"
static void span(const char *s) {
    if (!s) { puts("null"); return; }
    printf("%zu\n",strlen(s));
    for(;*s;s++) printf("%u\n",(unsigned char)*s);
}
static int handler(void *u, const char *s, const char *n, const char *v, int line) {
    (void)u;
    puts("event");
    printf("%d\n",line);
    span(s); span(n); span(v);
    return !n || strcmp(n,"reject");
}
int main(void) {
    int rc=ini_parse("input.ini",handler,NULL);
    printf("return\n%d\n",rc);
    return 0;
}
