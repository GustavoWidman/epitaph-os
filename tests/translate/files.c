// Both Linux ABIs place st_size at byte 48. The mode and link count
// have different positions and widths.
extern int open(const char *, int, ...);
extern int close(int);
extern long pread(int, void *, unsigned long, long);
extern long lseek(int, long, int);
extern int fstat(int, void *);
extern int stat(const char *, void *);
extern long write(int, const void *, unsigned long);
extern int pipe(int *);
struct pollfd { int fd; short events, revents; };
extern int poll(struct pollfd *, unsigned long, int);
extern void *mmap(void *, unsigned long, int, int, int, long);
extern int mprotect(void *, unsigned long, int);
extern int munmap(void *, unsigned long);
extern long read(int, void *, unsigned long);

struct metadata {
    unsigned long dev, ino;
#ifdef __x86_64__
    unsigned long links;
    unsigned mode, uid, gid, pad;
    unsigned long rdev;
#else
    unsigned mode, links, uid, gid;
    unsigned long rdev, pad;
#endif
    long size;
    unsigned long rest[11];
};

int main(void) {
    const char *name = "/bin/c-x86_64";
    int fd = open(name, 0);
    struct metadata a, b;
    if (fd < 0 || fstat(fd, &a) || stat(name, &b)) return 1;
    if (!a.links || (a.mode & 0170000) != 0100000 || a.ino != b.ino ||
        a.size != b.size || a.size != lseek(fd, 0, 2)) return 2;
    // A private writable mapping can change without changing the file.
    volatile unsigned *page = mmap(0, 4096, 3, 2, fd, 0);
    if (page == (void *)-1 || *page != 0x464c457f) return 6;
    *page = 0;
    if (mprotect((void *)page, 4096, 1) || *page || munmap((void *)page, 4096)) return 7;
    unsigned header;
    if (pread(fd, &header, 4, 0) != 4 || header != 0x464c457f || close(fd)) return 3;
    int p[2];
    if (pipe(p) || write(p[1], &header, 4) != 4 || close(p[1])) return 4;
    struct pollfd check = {p[0], 1, 0};
    if (poll(&check, 1, 0) != 1 || !(check.revents & 1)) return 8;
    unsigned copy;
    if (read(p[0], &copy, 4) != 4 || copy != header || close(p[0])) return 5;
    return write(1, "files\n", 6) != 6;
}
