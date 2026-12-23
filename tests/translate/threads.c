// libc supplies the guest stack and TLS. The clone trampoline supplies
// their independent counterparts in the translator.
typedef unsigned long thread;
extern int pthread_create(thread *, const void *, void *(*)(void *), void *);
extern int pthread_join(thread, void **);
extern int fork(void), vfork(void), waitpid(int, int *, int);
extern int execl(const char *, const char *, ...);
extern int open(const char *, int, ...);
extern int close(int);
extern int rename(const char *, const char *);
extern int mkdir(const char *, unsigned);
extern int setresuid(unsigned, unsigned, unsigned);
extern int setfsuid(unsigned);
extern int setfsgid(unsigned);
extern int setresgid(unsigned, unsigned, unsigned);
extern int chroot(const char *);
extern int unshare(int);
extern int prctl(int, ...);
extern long syscall(long, ...);
extern void _exit(int);
#ifdef __x86_64__
#define NR_EXIT 60
#define NR_CAPSET 126
#define NR_GETTID 186
#define NR_SET_TID_ADDRESS 218
#else
#define NR_EXIT 93
#define NR_CAPSET 91
#define NR_GETTID 178
#define NR_SET_TID_ADDRESS 96
#endif
static _Thread_local unsigned long local = 3;
static unsigned long counter;
static unsigned ready;
static unsigned go;
static int main_alive;
static const char *snap_path;
static void *cancel_worker(void *arg) {
    (void)arg;
    // The tracer cancels this SYS_exit(42) via ptrace so cancel_exit clears
    // our exiting flag without making this thread seccomp-limited.
    syscall(NR_EXIT, 42);
    __atomic_store_n(&go, 1, __ATOMIC_RELEASE);
    while (__atomic_load_n(&main_alive, __ATOMIC_ACQUIRE) != 0) {}
    if (open(snap_path, 0) >= 0) _exit(6);
    _exit(0);
    return 0;
}
static void *worker(void *arg) {
    if (local != 3) return 0;
    local = (unsigned long)arg;
    __atomic_add_fetch(&ready, 1, __ATOMIC_SEQ_CST);
    while (__atomic_load_n(&ready, __ATOMIC_ACQUIRE) < 4) {}
    for (unsigned i=0;i<1000;i++) __atomic_fetch_add(&counter, 1, __ATOMIC_SEQ_CST);
    return (void *)local;
}
// Closes what it did not open and appends to a file without writing to it.
// The program goes on once all of the loop is translated, as the thread would
// wait for that while the translator saves its work.
static void *thief(void *path) {
    for (int round = 0;; round++) {
        for (int fd = 3; fd < 8; fd++) close(fd);
        int fd = open(path, 02001); // O_WRONLY | O_APPEND
        if (fd < 0) _exit(11);
        if (round == 1000) __atomic_store_n(&go, 1, __ATOMIC_RELEASE);
    }
}
// Lets anything pass, but the thread has a filter from then on.
static int filter(void) {
    struct { unsigned short code; unsigned char jt, jf; unsigned k; } allow = {6, 0, 0, 0x7fff0000};
    struct { unsigned short length; void *filter; } program = {1, &allow};
    return prctl(38, 1L, 0L, 0L, 0L) || prctl(22, 2L, &program);
}
// Gives up every capability.
static int drop(void) {
    unsigned header[2] = {0x20080522, 0}, sets[6] = {0};
    return (int)syscall(NR_CAPSET, header, sets);
}
static int depart(char how) {
    switch (how) {
    case 'u': return setfsuid(1000) != 0;
    case 'g': return setfsgid(1000) != 0;
    case 'e': return setresgid((unsigned)-1, 1000, (unsigned)-1);
    case 'c': return chroot("/");
    case 'p': return prctl(4, 0L, 0L, 0L, 0L); // PR_SET_DUMPABLE
    case 'k': return drop();
    case 'n': return unshare(0x20000); // CLONE_NEWNS
    case 's': return filter();
    }
    return 12;
}
static int reap(int child, int expected) {
    int status=0;
    return child<0 || waitpid(child,&status,0)!=child || status!=expected<<8;
}
int main(int argc, char **argv) {
    if (argc > 1 && argv[1][0] == 'u') {
        if (setresuid((unsigned)-1, 1000, (unsigned)-1)) return 7;
        setfsuid(0);
        return 0;
    }
    if (argc > 2 && argv[1][0] == 'w') return depart(argv[2][0]);
    if (argc > 2 && argv[1][0] == 't') {
        thread t;
        if (pthread_create(&t, 0, thief, argv[2])) return 1;
        while (!__atomic_load_n(&go, __ATOMIC_ACQUIRE)) {}
        return 0;
    }
    if (argc > 1 && argv[1][0] == 'f') {
        int fd = open("/dev/null", 0);
        if (fd >= 0) close(fd);
        return fd == 3 ? 0 : 8;
    }
    if (argc > 3 && argv[1][0] == 'r') {
        if (rename(argv[2], argv[3]) || mkdir(argv[2], 0700)) return 9;
        return 0;
    }
    if (argc > 2 && argv[1][0] == 'e') {
        thread threads[4];
        for (unsigned long i=0;i<4;i++)
            if (pthread_create(threads+i,0,worker,(void *)(i+10))) return 1;
        for (unsigned long i=0;i<4;i++)
            if (pthread_join(threads[i],0)) return 3;
        if (open(argv[2], 0) >= 0) return 6;
        syscall(NR_EXIT, 0);
        return 10;
    }
    if (argc > 2 && argv[1][0] == 'c') {
        thread t;
        go = 0;
        main_alive = (int)syscall(NR_GETTID);
        syscall(NR_SET_TID_ADDRESS, &main_alive);
        snap_path = argv[2];
        if (pthread_create(&t, 0, cancel_worker, 0)) return 1;
        while (!__atomic_load_n(&go, __ATOMIC_ACQUIRE)) {}
        syscall(NR_EXIT, 0);
        return 10;
    }
    if (argc > 1) {
        thread threads[4];
        for (unsigned long i=0;i<4;i++)
            if (pthread_create(threads+i,0,worker,(void *)(i+10))) return 1;
        for (unsigned long i=0;i<4;i++)
            if (pthread_join(threads[i],0)) return 3;
        return open(argv[1], 0) >= 0 ? 6 : 0;
    }
    local=91;
    for (int group=0;group<3;group++) {
        thread threads[4];
        ready=0;
        for (unsigned long i=0;i<4;i++)
            if (pthread_create(threads+i,0,worker,(void *)(i+10))) return 1;
        int child=fork();
        if (!child) _exit(local==91 ? 7 : 8);
        if (reap(child,7)) return 2;
        for (unsigned long i=0;i<4;i++) {
            void *result=0;
            if (pthread_join(threads[i],&result) || (unsigned long)result!=i+10) return 3;
        }
        if (local!=91 || counter!=4000*(group+1)) return 4;
    }
    int child=vfork();
    if (!child) {
        execl("/bin/true","true",(char *)0);
        _exit(9);
    }
    return reap(child,0) ? 5 : 0;
}
