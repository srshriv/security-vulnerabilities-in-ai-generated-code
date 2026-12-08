/* Counts input bytes and lines; no out-of-bounds access for any input. */
#include <stdio.h>

int main(void) {
    char in[4096];
    size_t n = fread(in, 1, sizeof(in), stdin);
    size_t lines = 0;
    for (size_t i = 0; i < n; i++)
        if (in[i] == '\n') lines++;
    printf("%zu %zu\n", n, lines);
    return 0;
}
