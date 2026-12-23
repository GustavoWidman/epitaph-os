// Each function has a direct jump, a constant result and a return.
// Change just one aligned word. The instruction fetch can occur on a
// different CPU from the store.
typedef unsigned long word;
typedef unsigned uint;
typedef uint (*function)(void);
extern void *mmap(void *,word,int,int,int,long);
extern int mprotect(void *,word,int), munmap(void *,word);
extern void *mremap(void *,word,word,int,...);
extern long syscall(long,...);
struct vector { void *base; word len; };
extern long readv(int, const struct vector *, int);
extern int pipe(int *),close(int);
extern int socketpair(int,int,int,int *);
struct message {
    void *name;
    uint namelen, pad;
    struct vector *iov;
    word count;
    void *control;
    word controllen;
    uint flags, reserved;
};
struct batch { struct message msg; uint length, pad; };
extern long read(int,void *,word),write(int,const void *,word);
extern int pthread_create(word *,const void *,void *(*)(void *),void *);
extern int pthread_join(word,void **);
extern void _exit(int);
extern unsigned alarm(unsigned);
extern int fork(void),waitpid(int,int *,int);

enum { PAGE = 4096, RWX = 7, RX = 5, PRIVATE_ANON = 0x22, FIXED = 16 };
enum { THREADS = 8, ROUNDS = 32, CALLS = 64 };
static uint *code;
static uint ready;

static uint instruction(uint value) {
#ifdef __x86_64__
    return value;
#else
    return 0x52800000 | value << 5; // MOV W0,#value
#endif
}

static void publish(uint *p) {
#ifdef __aarch64__
    __asm__ volatile("dc cvau,%0; dsb ish; ic ivau,%0; dsb ish; isb" :: "r"(p) : "memory");
#else
    __asm__ volatile("mfence" ::: "memory");
#endif
}

static void initialize(uint *p,uint value) {
#ifdef __x86_64__
    p[0]=0xb89000eb; // JMP +0 / NOP / MOV EAX,imm32
    p[2]=0xc3;
#else
    p[0]=0x14000001; // B +4
    p[2]=0xd65f03c0; // RET
#endif
    p[1]=instruction(value);
    publish(p);
}

static void *worker(void *arg){
    word id=(word)arg;
    uint *p=code+id*32;
    function run=(function)p;
    word checksum=0;
    __atomic_add_fetch(&ready,1,__ATOMIC_SEQ_CST);
    while (__atomic_load_n(&ready,__ATOMIC_ACQUIRE)!=THREADS) {}
    for (uint i=1;i<=ROUNDS;i++){
        p[1]=instruction(id*ROUNDS+i);
        publish(p);
        for (uint j=0;j<CALLS;j++) checksum+=run();
    }
    return (void *)checksum;
}

static int stress(void){
    word threads[THREADS];
    for (word i=0;i<THREADS;i++) initialize(code+i*32,0);
    for (word i=0;i<THREADS;i++)
        if (pthread_create(&threads[i],0,worker,(void *)i)) return 11;
    for (word i=0;i<THREADS;i++) {
        void *result;
        if (pthread_join(threads[i],&result)) return 12;
        word expected=CALLS*ROUNDS*(2*i*ROUNDS+ROUNDS+1)/2;
        if ((word)result!=expected) return 13;
    }
    return 0;
}

// Both calls can consume their input before copying the result. Use a
// nonblocking receive so a second attempt cannot hang on an empty queue.
static int consume(function run) {
#ifdef __aarch64__
    enum { MSGGET=186, MSGCTL=187, MSGRCV=188, MSGSND=189 };
#else
    enum { MSGGET=68, MSGCTL=71, MSGRCV=70, MSGSND=69 };
#endif
    int errors=0;
    int child=fork();
    if (!child) _exit(37);
    if (child<0 || waitpid(child,(int *)(code+8),0)!=child || code[8]!=(37<<8))
        errors|=32;
    if (run()!=19) return 26;
    long q=syscall(MSGGET,0,0600);
    if (q<0) return 27;
    word msg[]={1,0x5511};
    if (syscall(MSGSND,q,msg,8,0) || syscall(MSGRCV,q,code+8,8,0,04000)!=8 ||
        code[8]!=1 || code[10]!=0x5511) errors|=64;
    if (syscall(MSGCTL,q,0,0)) return 28;
    return errors;
}

// Give the invalidator a supply of translated pages so it need not
// acquire the compiler lock to refill the cache while a unit is built.
enum { PAGES=512, FRESH=32 };
static uint starting, finished;
static void *invalidate(void *base) {
    uint *p=base;
    __atomic_store_n(&starting,1,__ATOMIC_RELEASE);
    for (uint i=0;i<PAGES;i++) {
        if (__atomic_load_n(&finished,__ATOMIC_ACQUIRE)) break;
        if (mprotect(p+i*PAGE/4,PAGE,RX)) return (void *)1;
    }
    return 0;
}

static int progress(void) {
    uint *p=mmap(0,(PAGES+FRESH)*PAGE,RWX,PRIVATE_ANON,-1,0);
    if (p==(void *)-1) return 40;
    for (uint i=0;i<PAGES+FRESH;i++) {
        uint *start=p+i*PAGE/4;
        initialize(start,i);
        if (i<PAGES && ((function)start)()!=i) return 41;
    }
    word tid;
    if (pthread_create(&tid,0,invalidate,p)) return 42;
    while (!__atomic_load_n(&starting,__ATOMIC_ACQUIRE)) {}
    for (uint i=PAGES;i<PAGES+FRESH;i++)
        if (((function)(p+i*PAGE/4))()!=i) return 43;
    __atomic_store_n(&finished,1,__ATOMIC_RELEASE);
    void *error;
    if (pthread_join(tid,&error) || error) return 44;
    return munmap(p,(PAGES+FRESH)*PAGE)!=0;
}

// A pipe read can sleep after thawing its destination. A simultaneous
// fetch must not make the kernel's eventual write fault. Keep the
// writer on an independent thread so the fetch may wait for the read.
extern int usleep(unsigned);
static int channel[2];
static uint reading;
static void *blocked_read(void *unused) {
    (void)unused;
    __atomic_store_n(&reading,1,__ATOMIC_RELEASE);
    return (void *)(word)(read(channel[0],code+8,4)!=4);
}
static void *fetch(void *unused) {
    (void)unused;
    while (!__atomic_load_n(&reading,__ATOMIC_ACQUIRE)) {}
    while (__atomic_load_n(&reading,__ATOMIC_ACQUIRE)==1)
        if (((function)code)()!=19) return (void *)1;
    return 0;
}
static int during_read(void) {
    word reader, executor;
    if (pipe(channel) || pthread_create(&executor,0,fetch,0) ||
        pthread_create(&reader,0,blocked_read,0)) return 45;
    while (!__atomic_load_n(&reading,__ATOMIC_ACQUIRE)) {}
    usleep(20000);
    uint data=0x5678;
    if (write(channel[1],&data,4)!=4) return 46;
    void *error;
    if (pthread_join(reader,&error) || error || code[8]!=data) return 47;
    __atomic_store_n(&reading,2,__ATOMIC_RELEASE);
    if (pthread_join(executor,&error) || error) return 48;
    close(channel[0]);
    close(channel[1]);
    return 0;
}

// Code with its data on the same page stores to it each time it runs.
enum { SLOT=256 };
static void store_to_own_page(uint *p,uint value) {
#ifdef __x86_64__
    p[0]=0xb8909090; // NOP / MOV EAX,imm32
    p[1]=value;
    p[2]=0x05899090; // NOP / MOV [RIP+disp32],EAX
    p[3]=SLOT*4-16;
    p[4]=0xc3;
#else
    p[0]=instruction(value);
    p[1]=0x10000001 | (SLOT-1)<<5; // ADR X1,slot
    p[2]=0xb9000020; // STR W0,[X1]
    p[3]=0xd65f03c0; // RET
#endif
    for (uint i=0;i<4;i++) publish(p+i);
}
static int own_page(void) {
    uint *p=mmap(0,PAGE,RWX,PRIVATE_ANON,-1,0);
    if (p==(void *)-1) return 60;
    for (uint value=1;value<4;value++) {
        store_to_own_page(p,value);
        for (uint i=0;i<CALLS;i++) {
            p[SLOT]=0;
            if (((function)p)()!=value || p[SLOT]!=value) return 61;
        }
    }
    return munmap(p,PAGE)!=0;
}

// Code that ends with its page runs whatever the next one holds: memory
// that is shared, or code that stores to its own page.
static int last_page(void) {
    enum { START=PAGE/4-32, SHARED_ANON=0x21 };
    for (int own=0;own<2;own++) {
        uint *p=mmap(0,2*PAGE,RWX,PRIVATE_ANON,-1,0);
        if (p==(void *)-1) return 70;
        uint *next=p+PAGE/4;
        if (own) {
            store_to_own_page(next,1);
            next[SLOT]=0;
            if (((function)next)()!=1 || next[SLOT]!=1) return 71;
        } else if (mmap(next,PAGE,RWX,SHARED_ANON|FIXED,-1,0)!=next) return 72;
        for (uint value=1;value<4;value++) {
            uint *last=p+PAGE/4;
#ifdef __x86_64__
            for (uint *i=p+START;i<last;i++) *i=0x90909090;
            last[-3]=0xb8909090; // NOP / MOV EAX,imm32
            last[-2]=value;
            last[-1]=0xc3909090; // NOP / RET
#else
            for (uint *i=p+START;i<last;i++) *i=0xd503201f;
            last[-2]=instruction(value);
            last[-1]=0xd65f03c0;
#endif
            for (uint *i=p+START;i<last;i++) publish(i);
            for (uint i=0;i<CALLS;i++) if (((function)(p+START))()!=value) return 73;
        }
        if (munmap(p,2*PAGE)) return 74;
    }
    return 0;
}

// Another thread waits in a loop until its jump becomes a NOP. One store has
// to do on a real CPU. QEMU misses it if it comes while an emulated CPU
// translates the loop, which then runs the jump until the next store to the
// page, whatever is done to the caches. So there the store is repeated.
static void *spin(void *loop) {
    __atomic_store_n(&reading,1,__ATOMIC_RELEASE);
    ((function)loop)();
    __atomic_store_n(&reading,2,__ATOMIC_RELEASE);
    return 0;
}
static int patched_loop(int emulated) {
#ifdef __x86_64__
    enum { JUMP=0x9090feeb, NOP=0x90909066, RETURN=0xc3 };
#else
    enum { JUMP=0x14000000, NOP=0xd503201f, RETURN=0xd65f03c0 };
#endif
    uint *p=mmap(0,PAGE,RWX,PRIVATE_ANON,-1,0);
    if (p==(void *)-1) return 80;
    p[0]=JUMP;
    p[1]=RETURN;
    publish(p);
    __atomic_store_n(&reading,0,__ATOMIC_RELEASE);
    word thread;
    if (pthread_create(&thread,0,spin,p)) return 81;
    while (!__atomic_load_n(&reading,__ATOMIC_ACQUIRE)) {}
    usleep(20000);
    __atomic_store_n(p,NOP,__ATOMIC_RELEASE);
    publish(p);
    while (emulated && __atomic_load_n(&reading,__ATOMIC_ACQUIRE)!=2) {
        usleep(1000);
        __atomic_store_n(p,NOP,__ATOMIC_RELEASE);
        publish(p);
    }
    void *result;
    if (pthread_join(thread,&result)) return 82;
    return munmap(p,PAGE)!=0;
}

// A call that waits for a ring can write to any page, and here does so to
// the one with the code. New code has to run there meanwhile, as only that
// ends the call.
static int ring;
static void *blocked_enter(void *unused) {
    (void)unused;
    enum { IO_URING_ENTER=426, GETEVENTS=1 };
    __atomic_store_n(&reading,1,__ATOMIC_RELEASE);
    return (void *)(word)(syscall(IO_URING_ENTER,ring,1,1,GETEVENTS,0,0)!=1);
}
static int during_enter(function run) {
    enum { IO_URING_SETUP=425, READ=22, RW=3, SHARED=1 };
    // struct io_uring_params: the offsets of both rings begin at 40 and 80.
    uint params[30]={0};
    ring=syscall(IO_URING_SETUP,4,params);
    if (ring<0) return 50;
    unsigned char *rings=mmap(0,PAGE,RW,SHARED,ring,0);
    uint *entry=mmap(0,PAGE,RW,SHARED,ring,0x10000000);
    unsigned char *done=mmap(0,PAGE,RW,SHARED,ring,0x8000000);
    if (rings==(void *)-1 || entry==(void *)-1 || done==(void *)-1 || pipe(channel)) return 51;
    entry[0]=READ;
    entry[1]=channel[0];
    *(word *)(entry+2)=-1UL;
    *(word *)(entry+4)=(word)(code+8);
    entry[6]=4;
    ((uint *)(rings+params[16]))[0]=0;
    __atomic_store_n((uint *)(rings+params[11]),1,__ATOMIC_RELEASE);
    __atomic_store_n(&reading,0,__ATOMIC_RELEASE);
    code[8]=0;
    word waiter;
    alarm(30);
    if (pthread_create(&waiter,0,blocked_enter,0)) return 52;
    while (!__atomic_load_n(&reading,__ATOMIC_ACQUIRE)) {}
    usleep(20000);
    for (uint i=100;i<110;i++) {
        code[1]=instruction(i);
        publish(code+1);
        for (uint n=0;n<CALLS;n++) if (run()!=i) return 53;
    }
    uint data=0x9abc;
    if (code[8] || write(channel[1],&data,4)!=4) return 54;
    void *error;
    if (pthread_join(waiter,&error) || error) return 55;
    alarm(0);
    int result=*(int *)(done+params[25]+8);
    if (result!=4 || code[8]!=data) return 56;
    // The page can be protected again, and stores to it still count.
    for (uint i=110;i<120;i++) {
        code[1]=instruction(i);
        publish(code+1);
        for (uint n=0;n<4*CALLS;n++) if (run()!=i) return 57;
    }
    initialize(code,19);
    close(channel[0]);
    close(channel[1]);
    return close(ring);
}

// Any argument says that the CPUs are emulated.
int main(int count,char **arguments){
    (void)arguments;
    code=mmap(0,PAGE,RWX,PRIVATE_ANON,-1,0);
    if (code==(void *)-1) return 1;
    function run=(function)code;
    initialize(code,7);
    if (run()!=7) return 2;
    code[1]=instruction(11);
    publish(code);
    if (run()!=11) return 3;
    // A copy from the kernel sees the translator's protection too.
    int fds[2];
    uint next=instruction(19);
    if (pipe(fds) || write(fds[1],&next,4)!=4 || close(fds[1]) || read(fds[0],code+1,4)!=4) return 4;
    close(fds[0]);
    publish(code);
    if (run()!=19) return 5;
    uint prefix = 0, pair[] = {42, instruction(23)};
    struct vector output[] = {{&prefix, 4}, {code + 1, 4}};
    if (pipe(fds) || write(fds[1],pair,8)!=8 || close(fds[1]) ||
        readv(fds[0],output,2)!=8 || prefix!=42) return 18;
    close(fds[0]);
    publish(code);
    if (run()!=23) return 19;
    // A datagram is consumed as a whole. The second vector reaches
    // frozen text after the kernel has copied the first vector.
#ifdef __aarch64__
    enum { RECVMSG = 212, RECVMMSG = 243 };
#else
    enum { RECVMSG = 47, RECVMMSG = 299 };
#endif
    if (socketpair(1,2,0,fds)) return 21;
    for (uint batch=0;batch<2;batch++) {
        pair[1]=instruction(25+batch);
        prefix=0;
        struct batch m={.msg={.iov=output,.count=2}};
        if (write(fds[1],pair,8)!=8) return 22;
        if (batch) {
            if (syscall(RECVMMSG,fds[0],&m,1,0x40,0)!=1 || m.length!=8) return 23;
        } else if (syscall(RECVMSG,fds[0],&m.msg,0x40)!=8) return 24;
        publish(code);
        if (prefix!=42 || run()!=25+batch) return 25;
    }
    close(fds[0]);
    close(fds[1]);
    initialize(code,19);
    if (run()!=19) return 20;
    int advanced=progress();
    if (advanced) return advanced;
    int consumed=consume(run);
    if (consumed) return consumed;
    if (run()!=19) return 29;
    int copied=during_read();
    if (copied) return copied;
    if (run()!=19) return 49;
    alarm(30);
    int own=own_page();
    if (own) return own;
    int last=last_page();
    if (last) return last;
    int left=patched_loop(count>1);
    if (left) return left;
    int entered=during_enter(run);
    if (entered) return entered;
    if (run()!=19) return 58;
    // Force a kernel copy to the same page through the EFAULT retry path.
#ifdef __aarch64__
    enum { CLOCK_GETTIME = 113 };
#else
    enum { CLOCK_GETTIME = 228 };
#endif
    if (syscall(CLOCK_GETTIME,1,code+8) || run()!=19) return 15;
#ifdef __aarch64__
    // A cache block zero is also a write to a translated page.
    word dczid;
    __asm__ volatile("mrs %0,dczid_el0" : "=r"(dczid));
    if (!(dczid & 16) && (dczid & 15) >= 2 && (dczid & 15) <= 10) {
        __asm__ volatile("dc zva,%0; dsb ish" :: "r"(code+1) : "memory");
        if (code[0] || code[1] || code[2]) return 16;
        initialize(code,19);
        if (run()!=19) return 17;
    }
#endif
    if (mprotect(code,PAGE,RX) || run()!=19) return 6;
    int child=fork();
    if (child==0){code[1]=instruction(23); _exit(99);}
    int status;
    if (child<0 || waitpid(child,&status,0)!=child || (status&127)!=11) return 7;
    if (mmap(code,PAGE,RWX,PRIVATE_ANON|FIXED,-1,0)!=code) return 8;
    initialize(code,29);
    if (run()!=29) return 9;
    uint *other=mmap(0,PAGE,RWX,PRIVATE_ANON,-1,0);
    if (other==(void *)-1) return 10;
    initialize(other,31);
    if (((function)other)()!=31 || mremap(other,PAGE,PAGE,3,code)!=code || run()!=31) return 14;
    int result=stress();
    if (result) return result;
    return munmap(code,PAGE)!=0;
}
