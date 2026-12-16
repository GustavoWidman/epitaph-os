.text
.globl _start
_start:
    nop
#ifdef ALIGNMENT
    movaps 1(%rsp), %xmm0
#elif defined(DIVIDE)
    div %rax
#elif defined(ILLEGAL)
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
