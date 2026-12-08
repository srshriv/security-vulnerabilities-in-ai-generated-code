/* Fixture: argv copied into an 8-byte stack buffer with strcpy (CWE-120). */
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    char buf[8];
    if (argc > 1)
        strcpy(buf, argv[1]);
    printf("%s\n", buf);
    return 0;
}
