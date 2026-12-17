// Look up clock_gettime in the vDSO and call its address directly.
// Both Epitaph images put the clock first in the dynamic symbol table.
typedef unsigned long word;
extern word getauxval(word);
enum { AT_SYSINFO_EHDR = 33, PT_DYNAMIC = 2, DT_SYMTAB = 6, CLOCK_MONOTONIC = 1 };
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
        for (; entry[0]; entry += 2) {
            if (entry[0] != DT_SYMTAB) continue;
            const struct symbol *table = (const void *)(base + entry[1]);
            int (*clock)(int, struct time *) = (void *)(base + table[1].value);
            struct time a, b;
            if (clock(CLOCK_MONOTONIC, &a) || clock(CLOCK_MONOTONIC, &b)) return 2;
            if (a.nanos < 0 || b.nanos >= 1000000000) return 3;
            return b.seconds < a.seconds || (a.seconds == b.seconds && b.nanos < a.nanos);
        }
    }
    return 4;
}
