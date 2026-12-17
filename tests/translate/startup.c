// Start the interval after fork and descriptor setup. A shared page
// keeps the parent's copy of the timestamp across the child's execve.
typedef unsigned long word;
extern void *mmap(void *, word, int, int, int, long);
extern int fork(void), pipe(int *), close(int), dup2(int, int);
extern int execve(const char *, char **, char **), waitpid(int, int *, int);
extern long read(int, void *, word);
extern void _exit(int);
extern long write(int, const void *, word);

enum { SHARED_ANONYMOUS = 0x21, READ_WRITE = 3, SAMPLES = 21 };

extern int unlink(const char *);
extern int clock_gettime(int, word *);
extern int usleep(unsigned);
#ifdef __x86_64__
static word monotonic(void) {
    word t[2];
    if (clock_gettime(1,t)) _exit(5);
    return t[0]*1000000000UL+t[1];
}
#endif
static word counter(int native) {
#ifdef __x86_64__
    if (!native) return monotonic();
    unsigned lo, hi;
    __asm__ volatile("lfence; rdtsc" : "=a"(lo),"=d"(hi) :: "memory");
    return (word)hi<<32 | lo;
#else
    (void)native;
    word value;
    __asm__ volatile("isb; mrs %0, cntvct_el0" : "=r"(value) :: "memory");
    return value;
#endif
}

int main(int argc, char **argv) {
    if (argc != 4) return 1;
    volatile word *start = mmap(0, 4096, READ_WRITE, SHARED_ANONYMOUS, -1, 0);
    if (start == (void *)-1) return 1;
    char *path = argv[1];
    int entry = argv[2][0]!='t', native=argv[2][0]=='n';
    int cold = argv[3][0]=='c', warm=argv[3][0]=='w';
    char *env[] = {"EPITAPH_TRANSLATOR_CACHE=/tmp/timing-cache",0};
    word samples[SAMPLES], frequency;
#ifdef __aarch64__
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(frequency));
    const char *cache="/tmp/timing-cache/units-arm";
#else
    const char *cache="/tmp/timing-cache/units-x86";
    frequency=1000000000UL;
    if (native) {
        word before=monotonic(), ticks=counter(1);
        usleep(20000);
        ticks=counter(1)-ticks;
        frequency=ticks*1000000000UL/(monotonic()-before);
    }
#endif
    unlink(cache);
    for (int n = -warm; n < SAMPLES; n++) {
        if (cold) unlink(cache);
        int fd[2], status;
        if (pipe(fd)) return 1;
        int child = fork();
        if (child < 0) return 2;
        if (!child) {
            char *args[] = {path, 0};
            close(fd[0]);
            if (dup2(fd[1], 1) != 1) _exit(2);
            close(fd[1]);
            *start = counter(native);
            execve(path, args, cold || warm ? env : args + 1);
            _exit(3);
        }
        close(fd[1]);
        if (waitpid(child, &status, 0) != child || status) return 3;
        word end = counter(native);
        if (entry && read(fd[0], &end, sizeof(end)) != sizeof(end)) return 4;
        close(fd[0]);
        if (n<0) continue;
        word elapsed = end - *start;
        int i = n;
        while (i && samples[i-1] > elapsed) {
            samples[i] = samples[i-1];
            i--;
        }
        samples[i] = elapsed;
    }
    word nanos = samples[SAMPLES/2] * 1000000000UL / frequency;
    return write(1, &nanos, sizeof(nanos)) != sizeof(nanos);
}
