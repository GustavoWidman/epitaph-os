// Four parts that share only the way there. The argument picks one, which
// calls each of its 64 functions once and through a pointer, so that every
// process of the same part runs the same code.
#define FUNCTION(n) \
    static unsigned f##n(unsigned x) { return (x ^ n) * (2 * n + 1) + (x >> n % 31); }
#define NAME(n) f##n,
#define FOUR(m, n) m(n##0) m(n##1) m(n##2) m(n##3)
#define SIXTEEN(m, n) FOUR(m, n##0) FOUR(m, n##1) FOUR(m, n##2) FOUR(m, n##3)
#define PART(m, n) SIXTEEN(m, n##0) SIXTEEN(m, n##1) SIXTEEN(m, n##2) SIXTEEN(m, n##3)

PART(FUNCTION, 1)
PART(FUNCTION, 2)
PART(FUNCTION, 3)
PART(FUNCTION, 4)

static unsigned (*const volatile parts[4][64])(unsigned) = {
    {PART(NAME, 1)}, {PART(NAME, 2)}, {PART(NAME, 3)}, {PART(NAME, 4)}};

int main(int argc, char **argv) {
    if (argc != 2) return 1;
    volatile unsigned x = 1;
    for (int i = 0; i < 64; i++) x = parts[argv[1][0] - '1'][i](x);
    return 0;
}
