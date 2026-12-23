// Code that changes through something other than the mapping that runs it:
// a second mapping of the same memory, or a descriptor.
typedef unsigned long word;
typedef unsigned uint;
typedef uint (*function)(void);
extern void *mmap(void *,word,int,int,int,long);
extern void *mremap(void *,word,word,int,...);
extern int mprotect(void *,word,int),munmap(void *,word);
extern long syscall(long,...);
extern int ftruncate(int,long),close(int),usleep(unsigned);
extern long pwrite(int,const void *,word,long);
extern int pthread_create(word *,const void *,void *(*)(void *),void *);
extern int pthread_join(word,void **);

enum { PAGE = 4096, R = 1, RW = 3, RX = 5, SHARED = 1, PRIVATE = 2, FIXED = 16 };
#ifdef __aarch64__
enum { MEMFD_CREATE = 279 };
#else
enum { MEMFD_CREATE = 319 };
#endif
// Enough calls to leave the first translation behind.
enum { ROUNDS = 8, CALLS = 100 };

static uint instruction(uint value) {
#ifdef __x86_64__
    return value;
#else
    return 0x52800000 | value << 5; // MOV W0,#value
#endif
}

// The writable address names the data, the executable one the instructions.
static void publish(volatile uint *data,volatile uint *text) {
#ifdef __aarch64__
    __asm__ volatile("dc cvau,%0; dsb ish; ic ivau,%1; dsb ish; isb"
                     :: "r"(data),"r"(text) : "memory");
#else
    (void)data;
    (void)text;
    __asm__ volatile("mfence" ::: "memory");
#endif
}

// A direct jump, a constant result and a return.
static void initialize(uint *p,uint value) {
#ifdef __x86_64__
    p[0]=0xb89000eb;
    p[2]=0xc3;
#else
    p[0]=0x14000001;
    p[2]=0xd65f03c0;
#endif
    p[1]=instruction(value);
}

static int returns(void *text,uint value) {
    for (uint i=0;i<CALLS;i++)
        if (((function)text)()!=value) return 0;
    return 1;
}

static int store(uint *data,uint *text,uint first) {
    for (uint i=first;i<first+ROUNDS;i++) {
        data[1]=instruction(i);
        publish(data+1,text+1);
        if (!returns(text,i)) return 0;
    }
    return 1;
}

static int copy(int file,uint *text,uint first) {
    for (uint i=first;i<first+ROUNDS;i++) {
        uint next=instruction(i);
        if (pwrite(file,&next,4,4)!=4) return 0;
        publish(text+1,text+1);
        if (!returns(text,i)) return 0;
    }
    return 1;
}

// A caller in ordinary memory keeps no way past the change either.
static __attribute__((noinline)) uint sum(function run) {
    uint total=0;
    for (uint i=0;i<CALLS;i++) total+=run();
    return total;
}

// Another thread waits in a loop until its jump becomes a NOP. Emulated CPUs
// may need more than one store for that, as patched_loop in code.c says.
static uint waiting;
static void *spin(void *text) {
    __atomic_store_n(&waiting,1,__ATOMIC_RELEASE);
    ((function)text)();
    __atomic_store_n(&waiting,2,__ATOMIC_RELEASE);
    return 0;
}
static int loop(uint *data,uint *text,int emulated) {
#ifdef __x86_64__
    data[8]=0x9090feeb; // JMP to itself
    data[9]=0xc3;
    uint nop=0x90909066;
#else
    data[8]=0x14000000; // B to itself
    data[9]=0xd65f03c0;
    uint nop=0xd503201f;
#endif
    publish(data+8,text+8);
    word thread;
    void *result;
    if (pthread_create(&thread,0,spin,text+8)) return 0;
    while (!__atomic_load_n(&waiting,__ATOMIC_ACQUIRE)) {}
    usleep(20000);
    __atomic_store_n(data+8,nop,__ATOMIC_RELEASE);
    publish(data+8,text+8);
    while (emulated && __atomic_load_n(&waiting,__ATOMIC_ACQUIRE)!=2) {
        usleep(1000);
        __atomic_store_n(data+8,nop,__ATOMIC_RELEASE);
        publish(data+8,text+8);
    }
    return !pthread_join(thread,&result);
}

// Any argument says that the CPUs are emulated.
int main(int count,char **arguments) {
    (void)arguments;
    int file=syscall(MEMFD_CREATE,"code",0);
    if (file<0 || ftruncate(file,PAGE)) return 1;
    uint *data=mmap(0,PAGE,RW,SHARED,file,0);
    uint *text=mmap(0,PAGE,RX,SHARED,file,0);
    if (data==(void *)-1 || text==(void *)-1) return 2;
    initialize(data,7);
    publish(data,text);
    if (!returns(text,7)) return 3;
    if (!store(data,text,8)) return 4;
    if (!copy(file,text,16)) return 5;
    for (uint i=24;i<32;i++) {
        data[1]=instruction(i);
        publish(data+1,text+1);
        if (sum((function)text)!=i*CALLS) return 6;
    }
    if (!loop(data,text,count>1)) return 7;

    // The kind of a mapping survives new permissions and a move.
    if (mprotect(text,PAGE,R) || mprotect(text,PAGE,RX) || !store(data,text,32)) return 8;
    uint *moved=mmap(0,PAGE,R,PRIVATE|32,-1,0);
    if (moved==(void *)-1 || mremap(text,PAGE,PAGE,3,moved)!=moved) return 9;
    if (!store(data,moved,40) || munmap(moved,PAGE)) return 10;

    // One shared mapping that alternates between writing and running.
    for (uint i=48;i<56;i++) {
        if (mprotect(data,PAGE,RW)) return 11;
        data[1]=instruction(i);
        if (mprotect(data,PAGE,RX)) return 12;
        publish(data+1,data+1);
        if (!returns(data,i)) return 13;
    }

    // A private mapping shows its file until the first store to the page.
    text=mmap(0,PAGE,RX,PRIVATE,file,0);
    if (text==(void *)-1 || !returns(text,55)) return 14;
    if (!copy(file,text,56)) return 15;
    return close(file);
}
