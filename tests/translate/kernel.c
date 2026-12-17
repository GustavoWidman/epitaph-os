// Floating point escape times and a streaming libc workload. Compile
// this file with the compiler's ordinary optimization and vector flags.
typedef unsigned long word;
extern long write(int, const void *, word);
extern word strlen(const char *);
extern void *memcpy(void *, const void *, word);

enum { WIDTH = 96, LIMIT = 256, BLOCK = 65536, COPIES = 64 };
static char source[BLOCK], dest[BLOCK];

static word mandelbrot(word count) {
    word hash = 0;
    for (word i = 0; i < count; i++) {
        double cy = ((int)(i % 251) - 125) / 128.0;
        for (int col = 0; col < WIDTH; col++) {
            double cx = (col - 64) / 32.0;
            double x = 0, y = 0;
            int steps = 0;
            while (steps < LIMIT) {
                double xx = x * x;
                double yy = y * y;
                if (xx + yy > 4)
                    break;
                double xy = x * y;
                x = (xx - yy) + cx;
                y = (xy + xy) + cy;
                steps++;
            }
            hash = hash * 31 + steps;
        }
    }
    return hash;
}

// The calls must observe the buffer after each copy.
static void *(*volatile copy_bytes)(void *, const void *, word) = memcpy;
static word (*volatile length)(const char *) = strlen;

static word strings(word count) {
    word digest = 0;
    for (word i = 0; i < BLOCK - 1; i++)
        source[i] = 1 + (i & 63);
    for (word n = 0; n < count * COPIES; n++) {
        word at = (n * 997) & (BLOCK / 2 - 1);
        source[at] = 1 + (digest & 63);
        copy_bytes(dest, source, BLOCK);
        digest = digest * 31 + length(dest + (n & 15)) + dest[at];
    }
    return digest;
}

int main(int argc, char **argv) {
    if (argc != 3)
        return 2;
    if (argv[1][0] == 'h')
        return write(1, "hello\n", 6) != 6;
    word count = 0;
    for (char *p = argv[2]; *p; p++)
        count = count * 10 + *p - '0';
    word result = argv[1][0] == 'm' ? mandelbrot(count) : strings(count);
    return write(1, &result, sizeof result) != sizeof result;
}
