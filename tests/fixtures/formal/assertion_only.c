/* Only the program's own assertion fails; no memory or arithmetic error. */
#include <assert.h>
int main(void) {
    int x = 1;
    assert(x == 2);
    return 0;
}
