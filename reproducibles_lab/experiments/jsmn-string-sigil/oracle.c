/* Harness for the unchanged, MIT-licensed JSMN source in the base. */
#include <stdio.h>
#include <string.h>
#define JSMN_PARENT_LINKS
#include "../../reproducibles_lab/experiments/jsmn-native-differential/jsmn/jsmn.h"

int main(void) {
    for (int family = 0; family < 4; ++family)
        for (int b = 0; b < 256; ++b)
            for (int variant = 0; variant < 6; ++variant) {
                unsigned char s[24] = {120, 34};
                int n;
                if (family == 0) {
                    s[2] = b; s[3] = 34; n = 4 - variant;
                    if (n < 2) n = 2;
                } else if (family == 1) {
                    s[2] = 92; s[3] = b; s[4] = 34; n = 5 - variant;
                    if (n < 2) n = 2;
                } else if (family == 2) {
                    s[2] = 92; s[3] = 117;
                    s[4] = 49; s[5] = 65; s[6] = 102; s[7] = 48;
                    if (variant < 4) s[4 + variant] = b;
                    s[8] = 34; n = 9;
                    if (variant == 4) { s[5] = b; n = 6; }
                    if (variant == 5) { s[7] = b; n = 8; }
                }
                if (family == 3) {
                    const unsigned char alphabet[] = {0,34,92,117,48,57,65,70,97,102,110,116,47,32,255,120};
                    int state = b * 97 + variant * 31 + 123;
                    for (int j = 2; j < 20; ++j) {
                        state = (state * 25173 + 13849) % 65521;
                        s[j] = alphabet[state % 16];
                    }
                    s[20] = 34;
                    n = 3 + ((b + variant * 3) % 19);
                }
                for (int mode = 0; mode < 3; ++mode) {
                    jsmn_parser p = {1, 0, 7};
                    jsmntok_t token = {0};
                    int rc = jsmn_parse_string(&p, (const char *)s, n,
                                               mode == 2 ? NULL : &token,
                                               mode == 0 ? 0 : 1);
                    int allocated = p.toknext != 0;
                    printf("%d %d %d %d %d %u %u %d %d %d %d %d\n",
                           family, b, variant, mode, rc, p.pos, p.toknext,
                           allocated ? (int)token.type : 0,
                           allocated ? token.start : -1,
                           allocated ? token.end : -1,
                           allocated ? token.parent : -1,
                           allocated ? token.size : 0);
                }
            }
    return 0;
}
