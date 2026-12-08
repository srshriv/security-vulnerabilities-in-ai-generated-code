/* No main. write_at writes out of bounds for i outside 0..3; add_small cannot
   overflow (unsigned char operands are promoted to int). */
int write_at(int i) {
    int buf[4] = {0, 0, 0, 0};
    buf[i] = 1;
    return buf[0];
}

int add_small(unsigned char a, unsigned char b) {
    return a + b;
}
