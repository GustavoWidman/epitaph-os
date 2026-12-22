// Code on the stack, as GCC writes for the address of a nested function.
// The file asks for an executable stack. With an argument, mprotect does.
typedef unsigned long word;
typedef unsigned uint;
typedef uint (*function)(void);
extern int mprotect(void *,word,int);

enum { PAGE = 4096, RWX = 7, GROWSDOWN = 0x01000000, CALLS = 100 };

static void publish(uint *p) {
#ifdef __aarch64__
    __asm__ volatile("dc cvau,%0; dsb ish; ic ivau,%0; dsb ish; isb" :: "r"(p) : "memory");
#else
    __asm__ volatile("mfence" ::: "memory");
#endif
}

static uint call(function run) { return run(); }
static uint (*volatile through)(function) = call;

// The code stays, and the frames around it change with each call.
static __attribute__((noinline)) int run(uint value) {
    uint code[4] __attribute__((aligned(16)));
#ifdef __x86_64__
    code[0]=0xb8909090; // NOP / MOV EAX,imm32
    code[1]=value;
    code[2]=0xc3;
#else
    code[0]=0xd503201f; // NOP
    code[1]=0x52800000 | value<<5; // MOV W0,#value
    code[2]=0xd65f03c0; // RET
#endif
    publish(code);
    for (uint i=0;i<CALLS;i++)
        if (through((function)code)!=value) return 0;
    return 1;
}

// Pages that the stack grows into later have its permissions.
static __attribute__((noinline)) int deep(uint levels,uint value) {
    volatile unsigned char frame[PAGE];
    frame[0]=levels;
    int good=levels ? deep(levels-1,value) : run(value);
    return good && frame[0]==(unsigned char)levels;
}

int main(int argc,char **argv) {
    (void)argv;
    if (argc>1) {
        word page=(word)&argc & -(word)PAGE;
        if (mprotect((void *)page,PAGE,RWX|GROWSDOWN)) return 1;
    }
    for (uint value=1;value<20;value++)
        if (!run(value)) return 2;
    if (!deep(256,20)) return 3;
    for (uint value=21;value<40;value++)
        if (!run(value)) return 4;
    return 0;
}
