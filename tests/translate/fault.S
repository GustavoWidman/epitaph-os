.text
.globl _start
_start:
    nop
#ifdef ILLEGAL
#ifdef __aarch64__
    .inst 0
#else
    ud2
#endif
#else
#ifdef __aarch64__
    ldr x1, [x0]
#else
    mov (%rax), %rdx
#endif
#endif
