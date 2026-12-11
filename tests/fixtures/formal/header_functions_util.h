#ifndef UTIL_H
#define UTIL_H
static inline int h_one(int x) { return x + 1; }
static inline int h_two(int x) { return x * 2; }
#define MAKE_GETTER(n) static int get_##n(int *a) { return a[n]; }
MAKE_GETTER(7)
#endif
