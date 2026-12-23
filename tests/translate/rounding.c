// The rounding mode and the floating-point exceptions belong to a thread.
// They must survive calls, reach a handler through its context, come back
// from there as the handler left them, and go along with a fork or a thread.
typedef unsigned long word;
typedef unsigned long thread;
struct action {
    void (*function)(int, void *, void *);
    word mask[16];
    int flags;
    void *restorer;
};
extern int sigaction(int, const struct action *, struct action *);
extern int raise(int);
extern int fork(void), waitpid(int, int *, int), getppid(void);
extern int pthread_create(thread *, const void *, void *(*)(void *), void *);
extern int pthread_join(thread, void **);
extern long write(int, const void *, word);
extern void _exit(int);

enum { SEGV = 11, USR1 = 10, SIGINFO = 4 };
enum { INVALID = 1, DIVIDE = 2, OVERFLOW = 4, UNDERFLOW = 8, INEXACT = 16, ALL = 31 };
enum { NEAREST, UP, DOWN, ZERO };

#define CHECK(ok) do { if (!(ok)) fail(__LINE__); } while (0)

static void fail(int line) {
    char text[] = "rounding.c:0000 fails\n";
    for (int at = 14; at > 10; --at, line /= 10) text[at] = '0' + line % 10;
    write(2, text, sizeof text - 1);
    _exit(1);
}

#ifdef __x86_64__
// MXCSR has the denormal operand between the first two exceptions and the
// two directed modes in the other order.
static unsigned exceptions(unsigned mxcsr) { return (mxcsr & 1) | (mxcsr >> 1 & 30); }
static unsigned mode_of(unsigned mxcsr) {
    unsigned rc = mxcsr >> 13 & 3;
    return rc == 1 ? DOWN : rc == 2 ? UP : rc;
}
static unsigned word_of(unsigned mode, unsigned raised) {
    unsigned rc = mode == DOWN ? 1 : mode == UP ? 2 : mode;
    return 0x1f80 | rc << 13 | (raised & 1) | (raised & 30) << 1;
}
static unsigned read_word(void) {
    unsigned value;
    __asm__ volatile("stmxcsr %0" : "=m"(value));
    return value;
}
static void set(unsigned mode, unsigned raised) {
    unsigned value = word_of(mode, raised);
    __asm__ volatile("ldmxcsr %0" :: "m"(value));
}
static unsigned raised(void) { return exceptions(read_word()); }
static unsigned mode(void) { return mode_of(read_word()); }
#define BINARY(op, a, b) \
    ({ double r_ = (a); __asm__ volatile(op "sd %1, %0" : "+x"(r_) : "x"((double)(b))); r_; })
#define ADD(a, b) BINARY("add", a, b)
#define MUL(a, b) BINARY("mul", a, b)
#define DIV(a, b) BINARY("div", a, b)
#define PAIR(a, b) \
    ({ pair r_ = (a); __asm__ volatile("addpd %1, %0" : "+x"(r_) : "x"(b)); r_; })
// The arithmetic and the fault are neighbours, with no call between them.
#define DIVIDE_AND_FAULT(a, b) \
    ({ double r_ = (a); __asm__ volatile("divsd %1, %0; movl (%%rdi), %%eax" : "+x"(r_) \
                                         : "x"((double)(b)), "D"(0UL) : "rax", "memory"); })
#define FAULT_LENGTH 2
#else
static unsigned raised(void) {
    word value;
    __asm__ volatile("mrs %0, fpsr" : "=r"(value));
    return value & ALL;
}
static unsigned mode(void) {
    word value;
    __asm__ volatile("mrs %0, fpcr" : "=r"(value));
    return value >> 22 & 3;
}
static void set(unsigned mode, unsigned raised) {
    __asm__ volatile("msr fpcr, %0; msr fpsr, %1" :: "r"((word)mode << 22), "r"((word)raised));
}
#define BINARY(op, a, b) \
    ({ double r_; __asm__ volatile(op " %d0, %d1, %d2" : "=w"(r_) : "w"((double)(a)), \
                                   "w"((double)(b))); r_; })
#define ADD(a, b) BINARY("fadd", a, b)
#define MUL(a, b) BINARY("fmul", a, b)
#define DIV(a, b) BINARY("fdiv", a, b)
#define PAIR(a, b) \
    ({ pair r_; __asm__ volatile("fadd %0.2d, %1.2d, %2.2d" : "=w"(r_) : "w"(a), "w"(b)); r_; })
#define DIVIDE_AND_FAULT(a, b) \
    __asm__ volatile("fdiv d7, %d0, %d1; ldr w9, [%2]" :: "w"((double)(a)), "w"((double)(b)), \
                     "r"(0UL) : "x9", "d7", "memory")
#define FAULT_LENGTH 4
#endif
typedef double pair __attribute__((vector_size(16)));

static const double SMALL = 0x1p-60, LEAST = 0x1p-1000, MOST = 0x1p1000;

// What an operation with one exception as its cause raises altogether.
static unsigned cause(unsigned n) {
    switch (n) {
    case 0: DIV(0.0, 0.0); return INVALID;
    case 1: DIV(1.0, 0.0); return DIVIDE;
    case 2: MUL(MOST, MOST); return OVERFLOW | INEXACT;
    case 3: MUL(LEAST, LEAST); return UNDERFLOW | INEXACT;
    default: DIV(1.0, 3.0); return INEXACT;
    }
}

// Rounds by the mode in force, in a scalar and in both lanes of a vector.
static int rounds(unsigned mode) {
    double above = mode == UP ? 1 + 0x1p-52 : 1;
    double below = mode == DOWN ? -1 - 0x1p-52 : -1;
    pair both = PAIR(((pair){1, -1}), ((pair){SMALL, -SMALL}));
    return ADD(1.0, SMALL) == above && ADD(-1.0, -SMALL) == below && both[0] == above &&
           both[1] == below;
}

// A thread or a process with these exceptions and this mode.
struct expected { unsigned raised, mode; };
static int has(struct expected e) {
    return raised() == e.raised && mode() == e.mode && rounds(e.mode);
}

static struct expected before, after;
static volatile int handled;

static void receive(int sig, void *info, void *context) {
    (void)info;
    word *frame = context;
#ifdef __x86_64__
    CHECK(has((struct expected){0, NEAREST}));
    unsigned *control = (unsigned *)frame[28] + 6;
    CHECK(exceptions(*control) == before.raised && mode_of(*control) == before.mode);
    *control = word_of(after.mode, after.raised);
    if (sig == SEGV) frame[21] += FAULT_LENGTH;
#else
    CHECK(has(before));
    unsigned *control = (unsigned *)(frame + 59);
    CHECK((control[0] & ALL) == before.raised && (control[1] >> 22 & 3) == before.mode);
    control[0] = after.raised;
    control[1] = after.mode << 22;
    if (sig == SEGV) frame[55] += FAULT_LENGTH;
#endif
    // Nothing that a handler does to its own environment comes back.
    set(ZERO - before.mode, ALL);
    ++handled;
}

static void *started(void *expected) {
    CHECK(has(*(struct expected *)expected));
    set(NEAREST, INVALID);
    return 0;
}

// A new mode counts for the next operation, with no system call between
// them. The later turns stay in code that has run before.
static void changes(void) {
    for (unsigned turn = 0; turn < 400; ++turn) {
        set(turn % 4, turn % 32);
        CHECK(rounds(turn % 4) && raised() == (turn % 32 | INEXACT));
    }
}

static void travels(unsigned n, unsigned rounding) {
    set(rounding, 0);
    CHECK(raised() == 0 && mode() == rounding);
    unsigned flags = cause(n);
    CHECK(raised() == flags);
    getppid();
    CHECK(raised() == flags && mode() == rounding);
    // Exceptions add up, and a write replaces them.
    CHECK(rounds(rounding) && raised() == (flags | INEXACT));
    set(rounding, flags);
    CHECK(raised() == flags);

    before = (struct expected){flags, rounding};
    after = (struct expected){1u << (n + 1) % 5, (rounding + 1) % 4};
    int count = handled;
    raise(USR1);
    CHECK(handled == count + 1 && raised() == after.raised && mode() == after.mode);
    CHECK(rounds(after.mode));

    set(rounding, flags);
    int status, child = fork();
    if (child == 0) {
        CHECK(raised() == flags && mode() == rounding && rounds(rounding));
        set(NEAREST, ALL);
        _exit(0);
    }
    CHECK(child > 0 && raised() == flags && mode() == rounding);
    CHECK(waitpid(child, &status, 0) == child && status == 0);

    thread other;
    struct expected here = {flags, rounding};
    CHECK(pthread_create(&other, 0, started, &here) == 0 && pthread_join(other, 0) == 0);
    CHECK(raised() == flags && mode() == rounding);
}

// The exceptions of the instructions right before a fault.
static void faults(unsigned rounding) {
    const struct { double a, b; unsigned raised; } divisions[] = {
        {0, 0, INVALID}, {1, 0, DIVIDE}, {MOST, LEAST, OVERFLOW | INEXACT},
        {LEAST, MOST, UNDERFLOW | INEXACT}, {1, 3, INEXACT},
    };
    for (unsigned n = 0; n < 5; ++n) {
        before = (struct expected){divisions[n].raised, rounding};
        after = (struct expected){1u << (n + 1) % 5, (rounding + 1) % 4};
        int count = handled;
        set(rounding, 0);
        DIVIDE_AND_FAULT(divisions[n].a, divisions[n].b);
        CHECK(handled == count + 1 && raised() == after.raised && mode() == after.mode);
        CHECK(rounds(after.mode));
    }
}

#ifndef __x86_64__
// A flushed result is an underflow that is not inexact. A flushed input has
// an exception of its own, in bit 7.
static void flushes(void) {
    word status;
    __asm__ volatile("msr fpcr, %0; msr fpsr, xzr" :: "r"(1UL << 24 | (word)UP << 22));
    CHECK(MUL(LEAST, 0x1p-50) == 0 && raised() == UNDERFLOW);
    CHECK(ADD(0x1p-1074, 0.0) == 0);
    __asm__ volatile("mrs %0, fpsr" : "=r"(status));
    CHECK((status & 159) == (128 | UNDERFLOW));
    CHECK(rounds(UP));
    set(DOWN, 0);
    CHECK(MUL(LEAST, 0x1p-50) == 0x1p-1050 && raised() == 0 && rounds(DOWN));
}
#endif

int main(void) {
    changes();
    struct action action = {receive, {0}, SIGINFO, 0};
    if (sigaction(USR1, &action, 0) || sigaction(SEGV, &action, 0)) return 1;
    for (unsigned rounding = NEAREST; rounding <= ZERO; ++rounding) {
        for (unsigned n = 0; n < 5; ++n) travels(n, rounding);
        faults(rounding);
    }
#ifndef __x86_64__
    flushes();
#endif
    set(NEAREST, 0);
    return 0;
}
