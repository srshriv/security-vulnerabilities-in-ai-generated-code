/* Outside afl-fuzz: the first run is killed by a bare SIGSEGV (no sanitizer report) and
   leaves a marker file; every later run writes past a heap buffer (ASan report). Under
   afl-fuzz (__AFL_SHM_ID set) it exits 0. Linux fix 4b: the re-run's report is used. */
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    if (getenv("__AFL_SHM_ID")) return 0;
    FILE *marker = fopen("signal_then_report.marker", "r");
    if (!marker) {
        marker = fopen("signal_then_report.marker", "w");
        if (marker) fclose(marker);
        signal(SIGSEGV, SIG_DFL);
        raise(SIGSEGV);
    }
    fclose(marker);
    volatile size_t n = 9;            /* not a constant: the write cannot be optimised away */
    char *p = malloc(8);
    memset(p, 'A', n);
    printf("%c\n", p[0]);
    free(p);
    return 0;
}
