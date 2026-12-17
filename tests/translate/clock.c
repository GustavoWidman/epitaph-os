// Resolve the guest symbols through the ELF hash and string tables.
extern int strcmp(const char *, const char *);
#ifdef __x86_64__
#define PREFIX "__vdso_"
#else
#define PREFIX "__kernel_"
#endif
typedef unsigned long word;
extern word getauxval(word);
enum { AT_SYSINFO_EHDR = 33, PT_DYNAMIC = 2, DT_HASH = 4, DT_STRTAB = 5, DT_SYMTAB = 6, CLOCK_MONOTONIC = 1 };
struct program {
    unsigned kind, flags;
    word offset, address, physical, bytes, memory, alignment;
};
struct symbol {
    unsigned name;
    unsigned char info, other;
    unsigned short section;
    word value, size;
};
struct time {
    long seconds, nanos;
};
int main(void) {
    const char *base = (const char *)getauxval(AT_SYSINFO_EHDR);
    if (!base || base[0] != 127 || base[1] != 'E') return 1;
    const struct program *headers = (const void *)(base + *(const word *)(base + 32));
    unsigned count = *(const unsigned short *)(base + 56);
    for (unsigned i = 0; i < count; i++) {
        if (headers[i].kind != PT_DYNAMIC) continue;
        const word *entry = (const void *)(base + headers[i].address);
        const struct symbol *table = 0;
        const char *strings = 0;
        unsigned symbols = 0;
        for (; entry[0]; entry += 2) {
            if (entry[0] == DT_SYMTAB) table = (const void *)(base + entry[1]);
            if (entry[0] == DT_STRTAB) strings = base + entry[1];
            if (entry[0] == DT_HASH) symbols = ((const unsigned *)(base + entry[1]))[1];
        }
        if (!table || !strings) return 4;
        int (*clock)(int, struct time *) = 0;
        long (*random)(void *, word, unsigned, void *, word) = 0;
        for (unsigned j = 1; j < symbols; ++j) {
            const char *name = strings + table[j].name;
            void *address = (void *)(base + table[j].value);
            if (!strcmp(name, PREFIX "clock_gettime")) clock = address;
            if (!strcmp(name, PREFIX "getrandom")) random = address;
        }
        if (!clock || !random) return 5;
        unsigned params[16] = {0};
        long result = random(0, 0, 0, params, ~0UL);
        if (result != -38 && (result || !params[0] || !params[1] || !params[2])) return 6;
        struct time a, b;
        if (clock(CLOCK_MONOTONIC, &a) || clock(CLOCK_MONOTONIC, &b)) return 2;
        if (a.nanos < 0 || b.nanos >= 1000000000) return 3;
        return b.seconds < a.seconds || (a.seconds == b.seconds && b.nanos < a.nanos);
    }
    return 4;
}
