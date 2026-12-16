// This goes through musl's normal startup, TLS setup and exit handlers.
extern long write(int, const void *, unsigned long);

int main(int argc, char **argv) {
    if (argc != 2)
        return 1;
    unsigned long n = 0;
    for (const char *p = argv[1]; *p; ++p)
        n = n * 10 + (*p - '0');
    volatile unsigned long divisor = argc + 11;
    n = (n / divisor) ^ ((n % divisor) << 32);
    char text[17];
    text[16] = '\n';
    for (int i = 15; i >= 0; --i) {
        text[i] = "0123456789abcdef"[n & 15];
        n >>= 4;
    }
    return write(1, text, sizeof text) != sizeof text;
}
