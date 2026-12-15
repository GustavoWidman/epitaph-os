// The data page: the sequence counter, odd while the kernel writes, then
// the TSC value at boot, nanoseconds per tick in 32.32 fixed point, and
// the realtime clock at boot in nanoseconds.
.set VVAR_SEQ, 0
.set VVAR_BASE_TICKS, 8
.set VVAR_NANOS_PER_TICK, 16
.set VVAR_REALTIME, 24
// CLOCK_REALTIME, MONOTONIC, MONOTONIC_RAW, REALTIME_COARSE,
// MONOTONIC_COARSE and BOOTTIME.
.set SERVED_CLOCKS, 0xf3

// rax: nanoseconds on the monotonic clock; rcx: the realtime clock at
// boot. Clobbers rdx, r8 and r9.
.macro monotonic
    lea r8, [rip + vdso_image_start - 4096]
1:
    mov r9d, dword ptr [r8 + VVAR_SEQ]
    test r9d, 1
    jnz 3f
    // Unlike rdtsc, it waits for the loads before it: what the caller read
    // of another CPU's time, and the counter above.
    rdtscp
    shl rdx, 32
    or rax, rdx
    sub rax, qword ptr [r8 + VVAR_BASE_TICKS]
    jae 2f
    xor eax, eax
2:
    mul qword ptr [r8 + VVAR_NANOS_PER_TICK]
    shrd rax, rdx, 32
    mov rcx, qword ptr [r8 + VVAR_REALTIME]
    cmp r9d, dword ptr [r8 + VVAR_SEQ]
    je 4f
3:
    pause
    jmp 1b
4:
.endm

// rax: seconds, rdx: nanoseconds of the nanoseconds in rax. Clobbers rcx.
.macro split
    xor edx, edx
    mov ecx, 1000000000
    div rcx
.endm

    .balign 16
vdso_clock_gettime:
    cmp edi, 7
    ja 9f
    mov eax, SERVED_CLOCKS
    bt eax, edi
    jnc 9f
    monotonic
    test edi, edi
    je 5f
    cmp edi, 5
    jne 6f
5:
    add rax, rcx
6:
    split
    mov qword ptr [rsi], rax
    mov qword ptr [rsi + 8], rdx
    xor eax, eax
    ret
9:
    mov eax, 228                            // clock_gettime
    syscall
    ret

    .balign 16
vdso_gettimeofday:
    test rdi, rdi
    je 5f
    monotonic
    add rax, rcx
    split
    mov qword ptr [rdi], rax
    mov rax, rdx
    xor edx, edx
    mov ecx, 1000
    div rcx
    mov qword ptr [rdi + 8], rax
5:
    test rsi, rsi
    je 6f
    mov qword ptr [rsi], 0
6:
    xor eax, eax
    ret

    .balign 16
vdso_time:
    monotonic
    add rax, rcx
    split
    test rdi, rdi
    je 5f
    mov qword ptr [rdi], rax
5:
    ret

    .balign 16
vdso_clock_getres:
    cmp edi, 7
    ja 9f
    mov eax, SERVED_CLOCKS
    bt eax, edi
    jnc 9f
    test rsi, rsi
    je 5f
    mov qword ptr [rsi], 0
    mov qword ptr [rsi + 8], 1
5:
    xor eax, eax
    ret
9:
    mov eax, 229                            // clock_getres
    syscall
    ret

    .balign 16
vdso_getcpu:
    mov eax, 309                            // getcpu
    syscall
    ret

    .global vdso_image_end
vdso_image_end:
    .popsection
