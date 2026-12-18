// What a program finds under the filter of user::translator_filtered, which
// refuses getppid, a mode with S_ISUID and an open with O_NOFOLLOW, and lets
// every other call of the machine's architecture through. musl makes open
// and chmod calls of their own on x86_64, and openat and fchmodat on aarch64.
// With `calls N` the program makes N calls of getpid, for timings.
extern int open(const char *, int, ...);
extern int close(int);
extern int chmod(const char *, unsigned);
extern int getpid(void);
extern int getppid(void);
extern int unlink(const char *);
extern long write(int, const void *, unsigned long);
extern int *__errno_location(void);
extern long atol(const char *);

#ifdef __x86_64__
#define O_NOFOLLOW 0400000
#else
#define O_NOFOLLOW 0100000
#endif
#define O_WRONLY 01
#define O_CREAT 0100
#define EPERM 1

static int refused(int result) {
    return result == -1 && *__errno_location() == EPERM;
}

int main(int count, char **arguments) {
    if (count == 3) {
        for (long i = atol(arguments[2]); i > 0; i--) getpid();
        return 0;
    }
    if (count != 2) return 1;
    const char *name = arguments[1];
    int fd = open(name, O_CREAT | O_WRONLY, 0644);
    if (fd < 0 || close(fd)) return 2;
    if (chmod(name, 0755)) return 3;
    if (!refused(chmod(name, 04755))) return 4;
    if (!refused(open(name, O_NOFOLLOW))) return 5;
    fd = open(name, 0);
    if (fd < 0 || close(fd)) return 6;
    // musl returns what the call returns.
    if (getppid() != -EPERM) return 7;
    if (getpid() <= 0) return 8;
    if (unlink(name)) return 9;
    return write(1, "sandboxed\n", 10) != 10;
}
