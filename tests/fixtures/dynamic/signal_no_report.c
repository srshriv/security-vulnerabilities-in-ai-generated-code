/* Killed by SIGSEGV with the default handler restored, so no sanitizer report is ever
   printed (Linux fix 4b: UNEXPLAINED_SIGNAL, never CRASH). Reads no input. */
#include <signal.h>

int main(void) {
    signal(SIGSEGV, SIG_DFL);
    raise(SIGSEGV);
    return 0;
}
