// Check a real libc restorer, register changes through ucontext, delivery
// on an alternate stack and a timer interrupting a linked, syscall-free loop.
typedef unsigned long word;
typedef void (*handler)(int, void *, void *);
struct action {
    handler function;
    word mask[16];
    int flags;
    void *restorer;
};
struct stack { void *base; int flags; word size; };
extern int sigaction(int, const struct action *, struct action *);
extern int sigaltstack(const struct stack *, struct stack *);
extern int raise(int);
extern long syscall(long,...);
extern int fork(void),waitpid(int,int *,int);
extern int setitimer(int, const long *, long *);
extern int pipe(int *);
extern long read(int, void *, word);
extern int *__errno_location(void);
extern void _exit(int);
static unsigned char alt[65536];
static volatile int count;
#ifdef __x86_64__
static unsigned char from[8192] __attribute__((aligned(4096)));
static unsigned char to[8192] __attribute__((aligned(4096)));
extern int mprotect(void *, word, int);
static volatile int resumed, protection, divides;
// The exception and its error code. A child whose jump faults expects these.
static volatile word error, number, fetching;
enum { TRAP = 5, PRESENT = 1, WRITE = 2, USER = 4, FETCH = 16, PAGE_FAULT = 14 };
#endif
enum { ILL = 4, FPE = 8, SEGV = 11, ALRM = 14, USR1 = 10, ONSTACK = 0x08000000, SIGINFO = 4 };

static void receive(int sig, void *info, void *uc) {
    if ((word)&uc < (word)alt || (word)&uc >= (word)(alt + sizeof(alt))) _exit(21);
    if (*(int *)info != sig) _exit(22);
    word *frame = uc;
#ifdef __x86_64__
    error = frame[24];
    number = frame[25];
    if (fetching)
        _exit(sig != SEGV || number != PAGE_FAULT || error != fetching ||
              ((int *)info)[2] != 1 + (int)(error & PRESENT) || ((word *)info)[2] != frame[21]);
    if (sig == FPE) {
        // The exception precedes both quotient and remainder writes.
        if (((int *)info)[2]!=1 || ((word *)info)[2]!=frame[21] ||
            frame[18]!=(1UL<<63) || frame[17]!=~0UL ||
            frame[19]!=(divides ? ~0UL : 0)) _exit(36);
        frame[21]+=3;  // IDIV RCX
        ++divides;
        return;
    }
    if (protection) {
        if (sig != SEGV || ((int *)info)[2] != 128 || ((word *)info)[2] || number != 13 ||
            error != (protection == 1 ? 0 : (word)protection)) _exit(30);
        _exit(0);
    }
    // REP MOVSB must resume with precisely the bytes before the
    // protected page committed, even after a sequence of wide stores.
    if (sig == SEGV && ((word *)info)[2] == (word)(to + 4096)) {
        if (frame[13] != (word)(to + 4096) || frame[14] != (word)(from + 4096)
            || frame[19] != 4096 || mprotect(to + 4096, 4096, 3)) _exit(25);
        ++resumed;
        return;
    }
    word *pc = frame + 21;
    word *value = frame + 18;
    word *vector = (word *)frame[28] + 20;
    const unsigned length = sig == ILL ? 2 : 3;
#else
    word *pc = frame + 55;
    word *value = frame + 23;
    word *vector = frame + 60;
    const unsigned length = 4;
#endif
    if (sig == ILL || sig == SEGV) {
        if (((word *)info)[2] != (sig == ILL ? *pc : 0)) _exit(23);
        if (vector[0] != 125) _exit(24);
        *pc += length;
        *value = 42;
        vector[0] = 126;
    }
    ++count;
}

int main(int argc, char **argv) {
    (void)argv;
    (void)argc;
    struct stack stack = {alt, 0, sizeof(alt)};
    struct action action = {receive, {0}, SIGINFO | ONSTACK, 0};
    if (sigaltstack(&stack, 0) || sigaction(ILL, &action, 0) ||
        sigaction(SEGV, &action, 0) || sigaction(ALRM, &action, 0) ||
        sigaction(USR1, &action, 0)) return 1;
    int child = fork(), status;
    if (child == 0) {
        action.flags = SIGINFO;
        if (sigaction(SEGV, &action, 0)) _exit(26);
#ifdef __x86_64__
        __asm__ volatile("xor %%esp,%%esp; mov (%%rsp),%%rax" ::: "memory");
#else
        __asm__ volatile("mov x0,#0; mov sp,x0; ldr x0,[sp]" ::: "memory");
#endif
        __builtin_unreachable();
    }
    if (child < 0 || waitpid(child,&status,0) != child || (status & 127) != SEGV) return 27;
#ifdef __x86_64__
    if (sigaction(FPE, &action, 0)) return 37;
    for (word n=0; n<2; n++) {
        word divisor=n ? ~0UL : 0;
        word low=1UL<<63, high=~0UL;
        __asm__ volatile("idivq %%rcx" : "+a"(low), "+d"(high) : "c"(divisor) : "memory","cc");
        if (divides!=(int)n+1 || low!=(1UL<<63) || high!=~0UL) return 38;
        if (number || error) return 39;
    }
    // Instructions for the kernel. HLT is how musl ends a program.
    for (int op = 0; op < 5; op++) {
        child = fork();
        if (child == 0) {
            protection = 1;
            if (op == 0) __asm__ volatile("hlt");
            if (op == 1) __asm__ volatile("cli");
            if (op == 2) __asm__ volatile("inb $0x80, %%al" ::: "eax");
            if (op == 3) __asm__ volatile("mov %%cr0, %%rax" ::: "rax");
            protection = 0x21 * 8 + 2;
            if (op == 4) __asm__ volatile("int $0x21");
            _exit(31);
        }
        if (child < 0 || waitpid(child,&status,0) != child || status) return 50+op;
    }
    for (int present = 0; present < 2; present++) {
        void (*target)(void) = (void (*)(void))(present ? (word)from : 4096);
        from[0] = 1;
        child = fork();
        if (child == 0) {
            fetching = USER | FETCH | present;
            target();
            _exit(31);
        }
        if (child < 0 || waitpid(child,&status,0) != child || status) return 40+present;
    }
    if (argc > 1) {
        word gs, magic = 0x12345678, readback;
        if (syscall(158,0x1001,&magic) || syscall(158,0x1004,&gs) || gs != (word)&magic) return 28;
        __asm__ volatile("mov %%gs:0,%0" : "=r"(readback) :: "memory");
        if (readback != magic || syscall(158,0x1001,0)) return 29;
        for (int op = 0; op < 3; op++) {
            child = fork();
            if (child == 0) {
                unsigned image[128] __attribute__((aligned(16))) = {0};
                image[6] = 0x10000;
                protection = 1;
                if (op == 0) __asm__ volatile("ldmxcsr %0" :: "m"(image[6]));
                if (op == 1) __asm__ volatile("fxrstor %0" :: "m"(image) : "memory");
                if (op == 2) __asm__ volatile("movdqa (%0), %%xmm0" :: "r"(image+1) : "xmm0");
                _exit(31);
            }
            if (child < 0 || waitpid(child,&status,0) != child || status) return 32+op;
        }
    }
#endif
    if (raise(USR1) || count != 1) return 2;
    word value, vector;
#ifdef __x86_64__
#define FAULT(op) __asm__ volatile("mov $125, %%eax; movq %%rax, %%xmm0; xor %%eax, %%eax; " op "; movq %%xmm0, %1" : "=a"(value), "=r"(vector) :: "xmm0", "memory", "cc")
    FAULT("ud2");
    if (value != 42 || vector != 126 || count != 2 || number != 6 || error) return 3;
    FAULT("mov %%rax, (%%rax)");
    if (value != 42 || number != PAGE_FAULT || error != (USER | WRITE)) return 42;
    if (sigaction(TRAP, &action, 0)) return 43;
    __asm__ volatile("int3");
    if (number != 3 || error) return 44;
    count = 2;
    FAULT("mov (%%rax), %%rax");
    if (number != PAGE_FAULT || error != USER) return 45;
#else
#define FAULT(op) __asm__ volatile("mov x0, #125; fmov d0, x0; mov x0, #0; " op "; mov %0, x0; fmov %1, d0" : "=r"(value), "=r"(vector) :: "x0","v0","memory")
    FAULT(".inst 0");
    if (value != 42 || vector != 126 || count != 2) return 3;
    FAULT("ldr x0, [x0]");
#endif
    if (value != 42 || vector != 126 || count != 3) return 4;
    long timer[4] = {0, 0, 0, 20000};
    if (setitimer(0, timer, 0)) return 5;
    // Keep this loop free of calls so only a generated poll can deliver
    // the timer. Bound it in case the poll disappears.
    for (word spins = 0; count == 3; ++spins)
        if (spins == 1000000000UL) return 35;
    if (count != 4) return 6;
    int fds[2];
    char byte;
    if (pipe(fds) || setitimer(0, timer, 0)) return 7;
    if (read(fds[0], &byte, 1) != -1 || *__errno_location() != 4 || count != 5) return 8;
#ifdef __x86_64__
    for (word i = 0; i < sizeof(from); i++) from[i] = 1 + (i & 127);
    // The page has to be there, so that the fault is one of its protection.
    *(volatile unsigned char *)(to + 4096) = 0;
    if (mprotect(to + 4096, 4096, 1)) return 9;
    unsigned char *src = from, *dst = to;
    word remaining = sizeof(from);
    __asm__ volatile("rep movsb" : "+S"(src), "+D"(dst), "+c"(remaining) :: "memory");
    if (number != PAGE_FAULT || error != (USER | WRITE | PRESENT)) return 46;
    if (resumed != 1 || remaining || src != from + sizeof(from) || dst != to + sizeof(to)) return 10;
    for (word i = 0; i < sizeof(from); i++) if (to[i] != from[i]) return 11;
#endif
    return 0;
}
