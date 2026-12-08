/* Dereference through a pointer one past the end of an array. */
int main(void) {
    int a[4] = {0, 1, 2, 3};
    int *p = a + 4;
    return *p;
}
