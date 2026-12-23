// Usage: startup native|entry|true off|cold|warm PROGRAM [ARGUMENT...]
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

extern char **environ;
extern int unlinkat(int, const char *, int), dirfd(void *), closedir(void *);
extern void *opendir(const char *);
struct entry { word inode; long offset; unsigned short length; unsigned char type; char name[256]; };
extern struct entry *readdir(void *);

// Forgets the translations of the processes before.
static void forget(const char *path) {
    void *directory = opendir(path);
    if (!directory) return;
    for (struct entry *e; (e = readdir(directory));)
        unlinkat(dirfd(directory), e->name, 0);
    closedir(directory);
}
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
    if (argc < 4) return 1;
    volatile word *start = mmap(0, 4096, READ_WRITE, SHARED_ANONYMOUS, -1, 0);
    if (start == (void *)-1) return 1;
    int entry = argv[1][0]!='t', native=argv[1][0]=='n';
    int cold = argv[2][0]=='c', warm=argv[2][0]=='w';
    const char *saved = "/tmp/saved";
    word samples[SAMPLES], frequency;
#ifdef __aarch64__
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(frequency));
#else
    frequency=1000000000UL;
    if (native) {
        word before=monotonic(), ticks=counter(1);
        usleep(20000);
        ticks=counter(1)-ticks;
        frequency=ticks*1000000000UL/(monotonic()-before);
    }
#endif
    forget(saved);
    for (int n = -warm; n < SAMPLES; n++) {
        if (cold) forget(saved);
        int fd[2], status;
        if (pipe(fd)) return 1;
        int child = fork();
        if (child < 0) return 2;
        if (!child) {
            close(fd[0]);
            if (dup2(fd[1], 1) != 1) _exit(2);
            close(fd[1]);
            *start = counter(native);
            execve(argv[3], argv + 3, environ);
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
