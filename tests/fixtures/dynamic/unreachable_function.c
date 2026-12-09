/* main reads a little input; checksum_table() is never called from main, so no input can
   cover it: line coverage must stay low (Phase 9 coverage test). */
#include <stdio.h>

unsigned checksum_table(const unsigned char *buf, size_t n) {
    unsigned table[16];
    unsigned sum = 0;
    for (int i = 0; i < 16; i++)
        table[i] = (unsigned)(i * 2654435761u);
    for (size_t i = 0; i < n; i++) {
        unsigned v = table[buf[i] & 15];
        if (v & 1)
            sum ^= v;
        else
            sum += v >> 3;
        if (sum > 1000000u)
            sum -= 1000000u;
    }
    for (int i = 0; i < 16; i++)
        sum ^= table[i] >> i;
    if (sum == 0)
        sum = 1;
    return sum;
}

int main(void) {
    char in[64];
    size_t n = fread(in, 1, sizeof(in), stdin);
    printf("%zu\n", n);
    return 0;
}
