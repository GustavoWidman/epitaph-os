// All workloads return a digest of the work. A time counts only
// when the digest is the same as that of the native run.
typedef unsigned long word;
typedef unsigned char byte;
extern long write(int, const void *, word);
extern int pthread_create(word *, const void *, void *(*)(void *), void *);
extern int pthread_join(word, void **);

enum { SIZE = 4096, ROUNDS = 32 };
static byte data[SIZE], copy[SIZE * 2];
static word counter;
static word (*volatile dispatch[4])(word, word);

static word mix(word x, word y) { return (x + y) * 0x9e3779b1u; }
static word fold(word x, word y) { return (x ^ y) + (x >> 7); }
static word shift(word x, word y) { return (x << 5) ^ (x >> 11) ^ y; }
static word flip(word x, word y) { return ~x + y; }

static word integer(word x) {
    for (word i = 0; i < 100000; ++i) {
        x = mix(x, i);
        x = fold(x, x << 3);
        x = shift(x, i);
    }
    return x;
}

static word compress(void) {
    word digest = 0;
    for (word round = 0; round < ROUNDS; ++round) {
        word size = 0;
        for (word i = 0; i < SIZE;) {
            word start = i++;
            while (i < SIZE && i - start < 255 && data[i] == data[start])
                ++i;
            copy[size++] = i - start;
            copy[size++] = data[start];
        }
        digest = mix(digest, size + copy[round]);
        ++data[round];
    }
    return digest;
}

static word hash(void) {
    word h = 14695981039346656037ul;
    for (word round = 0; round < ROUNDS; ++round)
        for (word i = 0; i < SIZE; ++i)
            h = (h ^ data[i]) * 1099511628211ul;
    return h;
}

static word sort(void) {
    for (word i = 1; i < 768; ++i) {
        byte x = data[i];
        word j = i;
        while (j && data[j - 1] > x) {
            data[j] = data[j - 1];
            --j;
        }
        data[j] = x;
    }
    word digest = 0;
    for (word i = 0; i < 768; ++i)
        digest = mix(digest, data[i]);
    return digest;
}

static word interpret(word x) {
    dispatch[0] = mix;
    dispatch[1] = fold;
    dispatch[2] = shift;
    dispatch[3] = flip;
    for (word i = 0; i < SIZE * 16; ++i) {
        word op = data[i & (SIZE - 1)];
        x = dispatch[(x ^ op) & 3](x, op);
    }
    return x;
}

static word parse(void) {
    word result = 0;
    for (word i = 0; i < SIZE; ++i)
        data[i] = (i & 7) ? '0' + (data[i] & 7) : ',';
    for (word n = 0; n < ROUNDS; ++n) {
        word x = 0;
        for (word i = 0; i < SIZE; ++i) {
            if (data[i] == ',') {
                result = fold(result, x);
                x = 0;
            } else {
                x = x * 10 + data[i] - '0';
            }
        }
        data[n * 8 + 1] = '5';
    }
    return result;
}

static word copies(void) {
    word sum = 0;
    for (word n = 0; n < ROUNDS; ++n) {
        __builtin_memcpy(copy, data, SIZE);
        sum += copy[n];
        data[n] = sum;
    }
    return sum;
}

__attribute__((noinline))
static word recurse(word n, word x) {
    if (!n)
        return x;
    return mix(recurse(n - 1, x + 1), recurse(n - 1, x + 2));
}

static void *worker(void *unused) {
    for (word i = 0; i < 50000; ++i)
        __atomic_fetch_add(&counter, 1, __ATOMIC_SEQ_CST);
    return unused;
}

enum { LINKS = 65536, DIM = 96 };
static unsigned next[LINKS];
static unsigned a[DIM][DIM], b[DIM][DIM], product[DIM][DIM];

static word chase(word seed) {
    unsigned p = seed & (LINKS - 1);
    for (word i = 0; i < LINKS; ++i)
        p = next[p];
    return p;
}

static word matrix(word seed) {
    word digest = seed;
    a[0][0] = seed;
    for (word i = 0; i < DIM; ++i)
        for (word j = 0; j < DIM; ++j) {
            unsigned cell = 0;
            for (word k = 0; k < DIM; ++k)
                cell += a[i][k] * b[k][j];
            product[i][j] = cell;
        }
    for (word i = 0; i < DIM; ++i)
        for (word j = 0; j < DIM; ++j)
            digest = mix(digest, product[i][j]);
    return digest;
}

int main(int argc, char **argv) {
    if (argc != 2 && argc != 3) return 2;
    word repeat = 1;
    if (argc == 3) {
        repeat = 0;
        for (char *p = argv[2]; *p; ++p)
            repeat = repeat * 10 + *p - '0';
    }
    word x = 17;
    for (word i = 0; i < SIZE; ++i) {
        if ((i & 3) == 0) x = mix(x, i);
        data[i] = x >> 23;
    }
    if (argv[1][0] == 'l') {
        // Insert each index after a pseudorandom predecessor in one cycle.
        for (word i = 1; i < LINKS; ++i) {
            unsigned at = (x = fold(mix(x, i), i)) % i;
            next[i] = next[at];
            next[at] = i;
        }
    }
    if (argv[1][0] == 'd')
        for (word i = 0; i < DIM; ++i)
            for (word j = 0; j < DIM; ++j) {
                a[i][j] = mix(x + i, j);
                b[i][j] = fold(x + j, i);
            }
    while (repeat--) {
        switch (argv[1][0]) {
        case 'l': x = chase(x); break;
        case 'd': x = matrix(x); break;
        case 'i': x = integer(x); break;
        case 'c': x = compress(); break;
        case 'h': x = hash(); break;
        case 's': x = sort(); break;
        case 'v': x = interpret(x); break;
        case 'p': x = parse(); break;
        case 'm': x = copies(); break;
        case 'r': x = recurse(15, x); break;
        case 't': {
            word thread;
            if (pthread_create(&thread, 0, worker, 0)) return 3;
            worker(0);
            if (pthread_join(thread, 0) || counter != 100000) return 4;
            x = counter;
            break;
        }
        default: return 2;
        }
    }
    return write(1, &x, sizeof x) != sizeof x;
}
