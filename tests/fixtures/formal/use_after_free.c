/* Use after free. */
#include <stdlib.h>
int main(void) {
    int *p = malloc(sizeof *p);
    if (p == NULL)
        return 1;
    *p = 1;
    free(p);
    return *p;
}
