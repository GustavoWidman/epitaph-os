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
extern long syscall(long, ...);
extern void _exit(int);
#ifdef __x86_64__
#define NR_EXIT 60
#define NR_GETTID 186
#define NR_SET_TID_ADDRESS 218
#else
#define NR_EXIT 93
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
