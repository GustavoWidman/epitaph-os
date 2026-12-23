// Maps a file with a function that returns a constant, changes the constant
// in memory if asked to, and compares what the function returns. The first
// argument is the file, the second how, the third the expected result.
// With 'd' it writes the constant's address and waits for a debugger.
typedef unsigned long word;
typedef unsigned long thread;
extern void *mmap(void *, word, int, int, int, long);
extern int mprotect(void *, word, int);
extern int open(const char *, int, ...);
extern long read(int, void *, word), write(int, const void *, word);
extern int getrlimit(int, word *), setrlimit(int, const word *);
extern int pthread_create(thread *, const void *, void *(*)(void *), void *);

enum { PAGE = 4096, READ = 1, WRITE = 2, EXEC = 4, PRIVATE = 2, NOFILE = 7 };

static void *sleeper(void *arg) {
    for (;;) __asm__ volatile("" ::: "memory");
    return arg;
}

// The byte with the constant, for one below 8.
static unsigned char *constant(unsigned char *text, int value, unsigned char *byte) {
#ifdef __x86_64__
    *byte = (unsigned char)value; // MOV EAX,imm32
    return text + 1;
#else
    *byte = (unsigned char)(value << 5); // MOVZ W0,imm
    return text;
#endif
}

int main(int argc, char **argv) {
    if (argc != 4) return 1;
    char how = argv[2][0];
    int expected = argv[3][0] - '0';
    thread t;
    if (how == 't' && pthread_create(&t, 0, sleeper, 0)) return 2;
    int fd = open(argv[1], 0);
    word limit[2];
    if (fd < 0 || getrlimit(NOFILE, limit)) return 3;
    word none[2] = {(word)fd + 1, limit[1]};
    if (how == 'l' && setrlimit(NOFILE, none)) return 4;
    unsigned char *text = mmap(0, PAGE, READ | EXEC, PRIVATE, fd, 0);
    if (text == (void *)-1) return 5;
    // The next number is free, unless there is none.
    if (open("/dev/null", 0) != (how == 'l' ? -1 : fd + 1)) return 6;
    if (setrlimit(NOFILE, limit)) return 7;
    unsigned char byte, *place = constant(text, expected, &byte);
    if (how == 'w') {
        if (mprotect(text, PAGE, READ | WRITE)) return 8;
        *place = byte;
        if (mprotect(text, PAGE, READ | EXEC)) return 9;
    }
    if (how == 'd') {
        if (write(1, &place, sizeof place) != sizeof place) return 10;
        if (read(0, &byte, 1) != 1) return 10;
    }
#ifdef __aarch64__
    __asm__ volatile("dc cvau, %0; dsb ish; ic ivau, %0; dsb ish; isb" ::"r"(place) : "memory");
#endif
    int (*function)(void) = (int (*)(void))text;
    for (int i = 0; i < 100; i++)
        if (function() != expected) return 11;
    return 0;
}
