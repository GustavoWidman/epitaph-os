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

static word counter(void) {
    word value;
    __asm__ volatile("isb; mrs %0, cntvct_el0" : "=r"(value) :: "memory");
    return value;
}

int main(int argc, char **argv) {
    if (argc != 2 && argc != 3) return 1;
    volatile word *start = mmap(0, 4096, READ_WRITE, SHARED_ANONYMOUS, -1, 0);
    if (start == (void *)-1) return 1;
    char *path = argv[1];
    int entry = argc == 3;
    word samples[SAMPLES], frequency;
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(frequency));
    for (int n = 0; n < SAMPLES; n++) {
        int fd[2], status;
        if (pipe(fd)) return 1;
        int child = fork();
        if (child < 0) return 2;
        if (!child) {
            char *args[] = {path, 0};
            close(fd[0]);
            if (dup2(fd[1], 1) != 1) _exit(2);
            close(fd[1]);
            *start = counter();
            execve(path, args, args + 1);
            _exit(3);
        }
        close(fd[1]);
        if (waitpid(child, &status, 0) != child || status) return 3;
        word end = counter();
        if (entry && read(fd[0], &end, sizeof(end)) != sizeof(end)) return 4;
        close(fd[0]);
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
