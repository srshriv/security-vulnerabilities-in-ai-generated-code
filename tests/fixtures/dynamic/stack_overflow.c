/* Copies the first input line into a 16-byte stack buffer without a bound:
   any line of 16 or more bytes overflows buf (one stack: copy_line <- main). */
#include <stdio.h>

static size_t copy_line(char *dst, const char *src) {
    size_t i;
    for (i = 0; src[i] != '\0' && src[i] != '\n'; i++) dst[i] = src[i];
    return i;
}

int main(void) {
    char in[4096];
    char buf[16];
    size_t n = fread(in, 1, sizeof(in) - 1, stdin);
    in[n] = '\0';
    size_t len = copy_line(buf, in);
    fwrite(buf, 1, len < sizeof(buf) ? len : sizeof(buf), stdout);
    return 0;
}
