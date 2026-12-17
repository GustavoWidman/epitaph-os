// A raw, position-independent text segment straddles a page boundary.
// The load faults after a PC-relative address has reached a register.
typedef unsigned long word;
struct action {
    void (*function)(int,void *,void *);
    word mask[16];
    int flags;
    void *restorer;
};
extern int sigaction(int, const struct action *, struct action *);
extern void *mmap(void *,word,int,int,int,long);
extern int open(const char *,int,...);
extern void _exit(int);

static word entry;
static volatile unsigned faults;
static void receive(int signal, void *info, void *context) {
    word *frame=context;
    if (signal!=11 || ((word *)info)[2]!=0) _exit(10);
#ifdef __x86_64__
    if (frame[21]!=entry+7 || frame[18]!=entry+7 || frame[17]) _exit(11);
    frame[21]+=2; // MOV ECX,[RDX]
#else
    if (frame[55]!=entry+4 || frame[23]!=entry || frame[25]) _exit(12);
    frame[55]+=4; // LDR W1,[X2]
#endif
    faults++;
}

int main(int argc,char **argv) {
    if (argc!=3) return 1;
    word address=argv[1][0]=='a' ? 0x50000000UL : 0x1234560000UL;
    unsigned expected=argv[2][0]-'0';
    int fd=open("/tmp/fixture.text",0);
    if (fd<0 || mmap((void *)address,8192,5,0x12,fd,0)!=(void *)address) return 2;
    struct action action={receive,{0},4,0};
    if (sigaction(11,&action,0)) return 3;
    entry=address+4088;
    unsigned (*call)(word,word,word)=(void *)entry;
    for (int i=0;i<40;i++) {
        if (call(0,0,0)!=expected) return 4;
    }
    return faults!=40;
}
