/* 320 distinct allocation sites: more than 2^8 = 256 addressed objects, so CBMC with
 * --object-bits 8 stops with "too many addressed objects"; with 16 it finishes. */
#include <stdlib.h>

#define A(i) int *p##i = malloc(sizeof(int)); if (!p##i) return 1; *p##i = 1; sum += *p##i;
#define X10(b) A(b##0) A(b##1) A(b##2) A(b##3) A(b##4) A(b##5) A(b##6) A(b##7) A(b##8) A(b##9)

int main(void) {
    int sum = 0;
    X10(v10)
    X10(v11)
    X10(v12)
    X10(v13)
    X10(v14)
    X10(v15)
    X10(v16)
    X10(v17)
    X10(v18)
    X10(v19)
    X10(v20)
    X10(v21)
    X10(v22)
    X10(v23)
    X10(v24)
    X10(v25)
    X10(v26)
    X10(v27)
    X10(v28)
    X10(v29)
    X10(v30)
    X10(v31)
    X10(v32)
    X10(v33)
    X10(v34)
    X10(v35)
    X10(v36)
    X10(v37)
    X10(v38)
    X10(v39)
    X10(v40)
    X10(v41)
    return sum == 320 ? 0 : 1;
}
