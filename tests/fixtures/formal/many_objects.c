/* More than 2^8 = 256 distinct address-taken objects that CBMC cannot simplify away:
 * 320 globals whose addresses fill a table, and a dereference through a table entry
 * chosen by a nondeterministic index. The pointer is symbolic, so every object must get
 * an object number: with --object-bits 8 CBMC stops with "too many addressed objects",
 * with 16 it finishes. UNVERIFIED until run on CBMC 5.95.1 (formal image, Linux). */

unsigned nondet_uint(void);

#define G(n) int g##n;
#define G10(b) G(b##0) G(b##1) G(b##2) G(b##3) G(b##4) G(b##5) G(b##6) G(b##7) G(b##8) G(b##9)
#define T(n) &g##n,
#define T10(b) T(b##0) T(b##1) T(b##2) T(b##3) T(b##4) T(b##5) T(b##6) T(b##7) T(b##8) T(b##9)

G10(v10)
G10(v11)
G10(v12)
G10(v13)
G10(v14)
G10(v15)
G10(v16)
G10(v17)
G10(v18)
G10(v19)
G10(v20)
G10(v21)
G10(v22)
G10(v23)
G10(v24)
G10(v25)
G10(v26)
G10(v27)
G10(v28)
G10(v29)
G10(v30)
G10(v31)
G10(v32)
G10(v33)
G10(v34)
G10(v35)
G10(v36)
G10(v37)
G10(v38)
G10(v39)
G10(v40)
G10(v41)

int *table[320] = {
    T10(v10)
    T10(v11)
    T10(v12)
    T10(v13)
    T10(v14)
    T10(v15)
    T10(v16)
    T10(v17)
    T10(v18)
    T10(v19)
    T10(v20)
    T10(v21)
    T10(v22)
    T10(v23)
    T10(v24)
    T10(v25)
    T10(v26)
    T10(v27)
    T10(v28)
    T10(v29)
    T10(v30)
    T10(v31)
    T10(v32)
    T10(v33)
    T10(v34)
    T10(v35)
    T10(v36)
    T10(v37)
    T10(v38)
    T10(v39)
    T10(v40)
    T10(v41)
};

int main(void) {
    unsigned i = nondet_uint();
    unsigned j = nondet_uint();
    if (i >= 320 || j >= 320)
        return 0;
    int *p = table[i];
    *p = 7;
    table[j] = p;              /* the table is written: its contents stay symbolic */
    return *table[j] == 7 ? 0 : 1;
}
