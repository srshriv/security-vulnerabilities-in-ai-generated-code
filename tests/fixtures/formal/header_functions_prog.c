#include "util.h"
MAKE_GETTER(3)
int api(char *s) { return s[0] + h_one(1); }
static int helper(int y) { return h_two(y); }
