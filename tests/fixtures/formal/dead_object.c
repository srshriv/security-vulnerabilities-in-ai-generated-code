/* Dereference of a pointer to a local variable whose lifetime has ended. */
int *address_of_local(void) {
    int x = 1;
    return &x;
}
int main(void) {
    int *p = address_of_local();
    return *p;
}
