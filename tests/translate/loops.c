// What a handler sees of the flags in a loop. Each loop runs 250 times over
// words, and its head reads memory while the flags of the last round are
// still there. A page without access stops it after 200 rounds, a timer stops
// it anywhere. The expected flags come from the same instruction with the
// operands that the handler finds in the registers. Another part compares
// repeated moves with moves of single elements.
typedef unsigned long word;
typedef void (*handler)(int, void *, void *);
struct action {
    handler function;
    word mask[16];
    int flags;
    void *restorer;
};
extern int sigaction(int, const struct action *, struct action *);
extern int setitimer(int, const long *, long *);
extern int mprotect(void *, word, int);
extern void _exit(int);

enum { SEGV = 11, ALRM = 14, SIGINFO = 4, ROUNDS = 250, UNTIL_FAULT = 200, PAGE = 4096 };
enum { STATUS = 0x8d5 }; // OF, SF, ZF, AF, PF and CF
enum { R8 = 5, RDI = 13, RSI = 14, RDX = 17, RAX = 18, RCX = 19, RIP = 21, RFLAGS = 22 };

static word data[2 * PAGE / 8] __attribute__((aligned(4096)));

struct registers { word rax, rcx, rsi, r8; };
struct loop {
    word (*run)(const struct registers *);
    // The flags at the head, at the read that faults and after the loop.
    word (*head)(const word *), (*fault)(const word *);
    const char *start, *resume;
    struct registers registers;
};

#define VOLATILE "cc", "memory", "xmm0", "xmm1"
#define FLAGS(name, code)                                                                    \
    __attribute__((noinline)) static word name(const word *frame) {                          \
        word rax = frame[RAX], rcx = frame[RCX], rsi = frame[RSI], flags;                    \
        register word r8 __asm__("r8") = frame[R8];                                          \
        __asm__ volatile("lea -128(%%rsp), %%rsp; " code "; pushfq; pop %0; lea 128(%%rsp), %%rsp" \
                         : "=&d"(flags), "+a"(rax), "+c"(rcx), "+S"(rsi), "+r"(r8)::VOLATILE); \
        return flags & STATUS;                                                               \
    }

// Returns the flags after the loop, or all ones after a fault.
#define LOOP(name, body) LOOP_AFTER("", name, body)
#define LOOP_AFTER(before, name, body)                                                       \
    extern const char name##_start[], name##_resume[];                                       \
    __attribute__((noinline)) static word name(const struct registers *r) {                  \
        word rax = r->rax, rcx = r->rcx, rsi = r->rsi, flags;                                \
        register word r8 __asm__("r8") = r->r8;                                              \
        __asm__ volatile("lea -128(%%rsp), %%rsp; jmp " #name "_start; .balign 16;"          \
                         before #name "_start: 1: " body "; 2: pushfq; pop %0;" #name "_resume: "   \
                         "lea 128(%%rsp), %%rsp"                                             \
                         : "=&d"(flags), "+a"(rax), "+c"(rcx), "+S"(rsi), "+r"(r8)::VOLATILE); \
        return flags;                                                                        \
    }

#define READ "mov (%%rax), %%rdx; "
#define NEXT "lea 8(%%rax), %%rax; "

LOOP(search, READ "test %%rdx, %%rdx; jne 2f; add $8, %%rax; jmp 1b")
FLAGS(search_head, "lea -8(%%rax), %%rax; add $8, %%rax")
LOOP(compare, READ "add $8, %%rax; cmp %%rcx, %%rax; jne 1b")
FLAGS(compare_head, "cmp %%rcx, %%rax")
LOOP(byte, READ NEXT "add $3, %%esi; cmp $0x77, %%sil; jne 1b")
FLAGS(byte_head, "cmp $0x77, %%sil")
LOOP(count, READ NEXT "sub $1, %%ecx; jnz 1b")
FLAGS(count_head, "lea 1(%%rcx), %%ecx; sub $1, %%ecx")
LOOP(carry, READ NEXT "cmp %%r8, %%rax; dec %%rcx; jnz 1b")
FLAGS(carry_head, "lea 1(%%rcx), %%rcx; cmp %%r8, %%rax; dec %%rcx")
LOOP(sign, READ NEXT "lea -1(%%rsi), %%esi; test %%esi, %%esi; jns 1b")
FLAGS(sign_head, "test %%esi, %%esi")
LOOP(mask, READ NEXT "lea -1(%%rcx), %%rcx; mov %%rcx, %%rsi; test $0x3ff, %%esi; jne 1b")
FLAGS(mask_head, "test $0x3ff, %%esi")
LOOP(half, READ NEXT "add $0x111, %%si; jne 1b")
FLAGS(half_head, "sub $0x111, %%si; add $0x111, %%si")
LOOP(step, READ NEXT "add %%r8, %%rsi; jne 1b")
FLAGS(step_head, "sub %%r8, %%rsi; add %%r8, %%rsi")
LOOP(both, READ NEXT "lea 1(%%rcx), %%rcx; test %%rcx, %%rsi; je 1b")
FLAGS(both_head, "test %%rcx, %%rsi")
// The head changes all flags but CF before it reads memory.
LOOP(kept, "inc %%rsi; " READ NEXT "cmp %%rcx, %%rax; jne 1b")
FLAGS(kept_fault, "lea -1(%%rsi), %%rsi; cmp %%rcx, %%rax; inc %%rsi")
// The read comes after a branch that goes forward.
LOOP(forward, NEXT "cmp %%r8, %%rcx; je 2f; mov -8(%%rax), %%rdx; sub $1, %%rcx; jnz 1b")
FLAGS(forward_head, "lea 1(%%rcx), %%rcx; sub $1, %%rcx")
FLAGS(forward_fault, "cmp %%r8, %%rcx")
// The condition reads flags that the end of the loop leaves behind.
LOOP(passed, READ NEXT "lea -1(%%rcx), %%rcx; cmp %%r8, %%rcx; jbe 2f; jmp 1b")
FLAGS(passed_head, "cmp %%r8, %%rcx")
// A page that can only be read lets the first half of this instruction pass.
LOOP(update, "add %%rsi, (%%rax); " NEXT "sub $1, %%rcx; jnz 1b")
FLAGS(update_head, "lea 1(%%rcx), %%rcx; sub $1, %%rcx")
// A loop of its own leads to the head, which never reads its flags.
LOOP_AFTER("3: sub $1, %%rsi; jnz 3b; ", nested,
           NEXT "sub $1, %%rcx; mov -8(%%rax), %%rdx; jz 2f; "
           "test $1, %%cl; jne 1b; mov $2, %%esi; jmp 3b")
FLAGS(nested_head, "test $1, %%cl; jne 3f; mov $1, %%esi; sub $1, %%esi; 3:")
FLAGS(nested_fault, "lea 1(%%rcx), %%rcx; sub $1, %%rcx")
// The head follows a comparison of floating point numbers or a test.
#define ORDER                                                                                \
    "mov %%ecx, %%esi; and $3, %%esi; cvtsi2sd %%esi, %%xmm0; mov $1, %%esi; "               \
    "cvtsi2sd %%esi, %%xmm1; ucomisd %%xmm1, %%xmm0; "
LOOP(order, READ NEXT "sub $1, %%rcx; jz 2f; " ORDER "jbe 1b; test %%rcx, %%rcx; jmp 1b")
FLAGS(order_head, ORDER "jbe 3f; test %%rcx, %%rcx; 3:")

#define ENTRY(name, fault, ...) \
    {name, name##_head, fault, name##_start, name##_resume, {0, __VA_ARGS__}}
static struct loop loops[] = {
    ENTRY(search, search_head, 0, 0, 0),
    ENTRY(compare, compare_head, ROUNDS * 8, 0, 0),
    ENTRY(byte, byte_head, 0, 0x77 - 3 * ROUNDS, 0),
    ENTRY(count, count_head, ROUNDS, 0, 0),
    ENTRY(carry, carry_head, ROUNDS, 0, ROUNDS * 4),
    ENTRY(sign, sign_head, 0, ROUNDS - 1, 0),
    ENTRY(mask, mask_head, ROUNDS, 0, 0),
    ENTRY(half, half_head, 0, -0x111UL * ROUNDS, 0),
    ENTRY(step, step_head, 0, -0x1234567UL * ROUNDS, 0x1234567),
    ENTRY(both, both_head, 256 - ROUNDS, 256, 0),
    {kept, compare_head, kept_fault, kept_start, kept_resume, {0, ROUNDS * 8, 0, 0}},
    ENTRY(forward, forward_fault, ROUNDS, 0, 1000),
    ENTRY(passed, passed_head, ROUNDS, 0, 0),
    ENTRY(update, update_head, ROUNDS, 0, 0),
    ENTRY(nested, nested_fault, ROUNDS, 0, 0),
    ENTRY(order, order_head, ROUNDS + 2, 0, 0),
};
enum { LOOPS = sizeof(loops) / sizeof(loops[0]) };

static struct loop *volatile current;
static volatile int faults, seen, ticks;

static void receive(int sig, void *info, void *uc) {
    word *frame = uc;
    struct loop *loop = current;
    (void)info;
    if (sig == ALRM) {
        ++ticks;
        if (!loop || frame[RIP] != (word)loop->start) return;
        ++seen;
        // The first round has the flags from before the loop.
        if (frame[RAX] == loop->registers.rax) return;
        if ((frame[RFLAGS] & STATUS) != loop->head(frame)) _exit(100 + (int)(loop - loops));
        return;
    }
    if (((word *)info)[2] != (word)data + PAGE) _exit(3);
    if ((frame[RFLAGS] & STATUS) != loop->fault(frame)) _exit(50 + (int)(loop - loops));
    ++faults;
    frame[RIP] = (word)loop->resume;
}

static int flags(void) {
    for (int i = 0; i < LOOPS; i++) {
        struct loop *loop = &loops[i];
        word rcx = loop->registers.rcx, r8 = loop->registers.r8;
        // The registers of these hold addresses.
        int limit = loop->run == compare || loop->run == kept, middle = loop->run == carry;
        for (int fault = 0; fault < 2; fault++) {
            word start = (word)data + (fault ? PAGE - UNTIL_FAULT * 8 : 0);
            loop->registers.rax = start;
            loop->registers.rcx = rcx + (limit ? start : 0);
            loop->registers.r8 = r8 + (middle ? start : 0);
            int access = !fault ? 3 : loop->run == update;
            if (mprotect((char *)data + PAGE, PAGE, access)) return 1;
            current = loop;
            for (int turn = 0; turn < 4; turn++) loop->run(&loop->registers);
            if (faults != 4 * fault) return 10 + i;
            faults = 0;
            if (fault) continue;
            // Until a timer has stopped it a few times.
            long timer[4] = {0, 500, 0, 500}, stop[4] = {0};
            if (setitimer(0, timer, 0)) return 2;
            for (int turn = 0, first = ticks; ticks < first + 40 && turn < 1000000; turn++)
                loop->run(&loop->registers);
            if (setitimer(0, stop, 0)) return 2;
        }
        current = 0;
    }
    return 0;
}

// The flags where a loop ends, by way of a register to compare.
static int after(void) {
    word frame[23] = {0};
    data[ROUNDS - 1] = 1;
    for (int i = 0; i < LOOPS; i++) {
        struct registers r = loops[i].registers;
        word (*run)(const struct registers *) = loops[i].run;
        r.rax = (word)data;
        if (run == compare || run == kept) r.rcx = r.rax + ROUNDS * 8;
        if (run == carry) r.r8 = r.rax + ROUNDS * 4;
        frame[RAX] = r.rax + ROUNDS * 8;
        frame[RCX] = r.rcx;
        frame[RSI] = r.rsi;
        frame[R8] = r.r8;
        if (run == count || run == carry || run == forward || run == update || run == nested)
            frame[RCX] = 0;
        if (run == byte) frame[RSI] = 0x77;
        if (run == sign) frame[RSI] = 0xffffffff;
        if (run == mask || run == half || run == step) frame[RSI] = 0;
        if (run == both) frame[RCX] = 256;
        if (run == passed) frame[RCX] = 0;
        word expected = run == search ? 0 : loops[i].head(frame); // 1 has odd parity
        if (run == order) expected = 0x44; // 1 - 1 sets ZF and PF
        for (int turn = 0; turn < 100; turn++)
            if ((run(&r) & STATUS) != expected) return 150 + i;
    }
    return 0;
}

typedef word __attribute__((may_alias)) any;
static unsigned char bytes[3 * PAGE] __attribute__((aligned(4096)));
static unsigned char model[3 * PAGE] __attribute__((aligned(4096)));

static int copy(word from, word to, word count, int size, int backward) {
    any *actual = (any *)bytes, *expected = (any *)model;
    for (word i = 0; i < sizeof(bytes) / 8; i++)
        actual[i] = expected[i] = (i + 1) * 0x9e3779b97f4a7c15;
    for (word i = 0; i < count; i++) {
        word at = (backward ? count - 1 - i : i) * (word)size;
        unsigned char element[8];
        for (int b = 0; b < size; b++) element[b] = model[from + at + (word)b];
        for (int b = 0; b < size; b++) model[to + at + (word)b] = element[b];
    }
    word offset = backward && count ? (count - 1) * (word)size : 0;
    word source = (word)bytes + from + offset, target = (word)bytes + to + offset, left = count;
    if (backward) __asm__ volatile("std" ::: "cc");
    if (size == 1) __asm__ volatile("rep movsb" : "+S"(source), "+D"(target), "+c"(left)::"memory");
    if (size == 2) __asm__ volatile("rep movsw" : "+S"(source), "+D"(target), "+c"(left)::"memory");
    if (size == 4) __asm__ volatile("rep movsl" : "+S"(source), "+D"(target), "+c"(left)::"memory");
    if (size == 8) __asm__ volatile("rep movsq" : "+S"(source), "+D"(target), "+c"(left)::"memory");
    if (backward) __asm__ volatile("cld" ::: "cc");
    word moved = count * (word)size * (backward ? -1UL : 1);
    if (left || source != (word)bytes + from + offset + moved ||
        target != (word)bytes + to + offset + moved)
        return 1;
    for (word i = 0; i < sizeof(bytes) / 8; i++)
        if (actual[i] != expected[i]) return 1;
    return 0;
}

static int copies(void) {
    static const word lengths[] = {0, 1, 8, 16, 24, 48, 64, 72, 128, 200, 512, 1000, 4096, 5000};
    static const word places[] = {0, 1, 8, 16, 32, 40, 48, 64, 80, 2048, 4032, 4048, 4080, 4096};
    enum { LENGTHS = sizeof(lengths) / 8, PLACES = sizeof(places) / 8 };
    for (int size = 1; size <= 8; size *= 2)
        for (int n = 0; n < LENGTHS; n++)
            for (int from = 0; from < PLACES; from++)
                for (int to = (from + n + size) % 5; to < PLACES; to += 5)
                    if (copy(places[from], places[to], lengths[n] / (word)size, size, (from + to) % 5 == 0))
                        return 1;
    return 0;
}

int main(int argc, char **argv) {
    (void)argv;
    struct action action = {receive, {0}, SIGINFO, 0};
    if (sigaction(SEGV, &action, 0) || sigaction(ALRM, &action, 0)) return 1;
    int result = after();
    if (result) return result;
    data[ROUNDS - 1] = 1;
    result = flags();
    if (result) return result;
    // Generated code delivers a signal at the head of a loop.
    if (argc > 1 && !seen) return 4;
    if (copies()) return 5;
    return 0;
}
