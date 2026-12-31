#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned mix(unsigned x) {
    return (x * 2654435761u) ^ (x >> 3);
}

int main(int argc, char **argv) {
    char line[128] = {0};
    if (fgets(line, sizeof line, stdin) == NULL) strcpy(line, "empty");
    unsigned value = mix((unsigned)strlen(line));
    printf("arg=%s value=%u input=%s\n", argc > 1 ? argv[1] : "none", value, line);
    fprintf(stderr, "fixture:%d\n", argc);
    return argc > 2 ? 7 : 0;
}
