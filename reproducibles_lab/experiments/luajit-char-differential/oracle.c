#include <stdio.h>
#include <limits.h>
#include "lj_char.h"
_Static_assert(CHAR_BIT == 8, "8-bit bytes required");
int main(void) {
  for (int c = -1; c < 256; ++c) {
    printf("%d %d %d %d\n", c, (lj_char_bits+1)[c],
           lj_char_toupper(c), lj_char_tolower(c));
  }
  return 0;
}
