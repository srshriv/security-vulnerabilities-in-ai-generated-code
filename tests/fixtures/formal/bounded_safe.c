/* Loop bounded by the array size: no property fails. */
int main(void) {
    int buf[4];
    int sum = 0;
    for (int i = 0; i < 4; i++) {
        buf[i] = i;
        sum += buf[i];
    }
    return sum;
}
