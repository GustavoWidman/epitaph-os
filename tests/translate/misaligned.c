// Loads and stores at addresses that are not multiples of their size, by two
// threads that run the same code. A page boundary splits one in 512.
typedef unsigned long thread;
extern int pthread_create(thread *, const void *, void *(*)(void *), void *);
extern int pthread_join(thread, void **);
extern long write(int, const void *, unsigned long);

enum { PASSES = 100, WORDS = 1023 };
static _Alignas(4096) unsigned char memory[2][8192];

// One load and one store in the program, whatever the compiler prefers.
__attribute__((noinline)) static void *worker(void *arg) {
    volatile unsigned long *words = (volatile unsigned long *)((char *)arg + 1);
    unsigned long sum = 0;
    for (unsigned long pass = 0; pass < PASSES; pass++)
#pragma clang loop unroll(disable)
        for (unsigned long i = 0; i < WORDS; i++) {
            words[i] = pass * i;
            sum += words[i];
        }
    return (void *)sum;
}

int main(void) {
    thread other;
    void *sums[2];
    if (pthread_create(&other, 0, worker, memory[1])) return 1;
    sums[0] = worker(memory[0]);
    if (pthread_join(other, &sums[1])) return 2;
    if (write(1, sums, sizeof sums) != sizeof sums) return 3;
    return write(1, memory, sizeof memory) != sizeof memory;
}
