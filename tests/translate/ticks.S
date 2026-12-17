// Report the counter at the first instruction. The x86 guest's RDTSC
// reads the same virtual counter as the Arm parent.
.text
.globl _start
_start:
#ifdef __aarch64__
    mrs x0, cntvct_el0
    str x0, [sp, #-16]!
    mov x0, #1
    mov x1, sp
    mov x2, #8
    mov x8, #64
    svc #0
    mov x0, #0
    mov x8, #93
    svc #0
#else
    rdtsc
    shl $32, %rdx
    or %rdx, %rax
    push %rax
    mov $1, %edi
    mov %rsp, %rsi
    mov $8, %edx
    mov $1, %eax
    syscall
    xor %edi, %edi
    mov $60, %eax
    syscall
#endif
