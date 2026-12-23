// The data page: the sequence counter, odd while the kernel writes, then
// a counter value, nanoseconds per tick since then in 32.32 fixed point,
// what the monotonic clock read then, and how far the realtime clock is
// ahead of it, in nanoseconds; then the first two for the counter at boot
// and its own rate, which is all CLOCK_MONOTONIC_RAW knows; and the
// generation of random keys, 0 before the kernel has one.
.set VVAR_SEQ, 0
.set VVAR_BASE_TICKS, 8
.set VVAR_NANOS_PER_TICK, 16
.set VVAR_BASE_NANOS, 24
.set VVAR_REALTIME, 32
.set VVAR_RAW, 32                           // from VVAR_BASE_TICKS
.set VVAR_RANDOM, 56
.set CLOCK_MONOTONIC_RAW, 4
// CLOCK_REALTIME, MONOTONIC, MONOTONIC_RAW, REALTIME_COARSE,
// MONOTONIC_COARSE and BOOTTIME.
.set SERVED_CLOCKS, 0xf3
// Those of them that resolve to a nanosecond. The kernel answers for the
// coarse ones, with a tick.
.set EXACT_CLOCKS, 0x93
.set CLOCK_REALTIME_COARSE, 5
// How far the coarse clocks go at a time, in nanoseconds, as in the kernel.
.set COARSE_STEP, 1000000

// rax: nanoseconds on the monotonic clock; rcx: how far the realtime clock
// is ahead. Clobbers rdx, r8 and r9.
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
    add rax, qword ptr [r8 + VVAR_BASE_NANOS]
    mov rcx, qword ptr [r8 + VVAR_REALTIME]
    cmp r9d, dword ptr [r8 + VVAR_SEQ]
    je 4f
3:
    pause
    jmp 1b
4:
.endm

// rax: nanoseconds since boot by the counter alone. Nothing it reads
// changes. Clobbers rcx, rdx and r8.
.macro raw
    lea r8, [rip + vdso_image_start - 4096]
    rdtscp
    shl rdx, 32
    or rax, rdx
    sub rax, qword ptr [r8 + VVAR_BASE_TICKS + VVAR_RAW]
    jae 2f
    xor eax, eax
2:
    mul qword ptr [r8 + VVAR_NANOS_PER_TICK + VVAR_RAW]
    shrd rax, rdx, 32
.endm

// rax: seconds, rdx: nanoseconds of the nanoseconds in rax. Clobbers rcx.
.macro split
    xor edx, edx
    mov ecx, 1000000000
    div rcx
.endm

    .balign 16
    .global vdso_clock_gettime
vdso_clock_gettime:
    cmp edi, 7
    ja 9f
    mov eax, SERVED_CLOCKS
    bt eax, edi
    jnc 9f
    cmp edi, CLOCK_MONOTONIC_RAW
    je 7f
    monotonic
    test edi, edi
    je 5f
    lea edx, [rdi - CLOCK_REALTIME_COARSE]
    cmp edx, 1                              // or CLOCK_MONOTONIC_COARSE
    ja 6f
    mov r9d, COARSE_STEP
    xor edx, edx
    div r9
    imul rax, r9
    cmp edi, CLOCK_REALTIME_COARSE
    jne 6f
5:
    add rax, rcx
    jmp 6f
7:
    raw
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
    test rsi, rsi                           // the kernel has the time zone
    jnz 9f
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
    xor eax, eax
    ret
9:
    mov eax, 96                             // gettimeofday
    syscall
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
    mov eax, EXACT_CLOCKS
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

// ssize_t getrandom(void *buffer, size_t len, unsigned flags,
//                   void *state, size_t state_len)
//
// Random bytes from a state that the caller keeps, one for each thread. The
// state holds a key and a batch of bytes that came with it, which one pass
// of ChaCha20 writes over the last: a pass replaces the key it ran with.
// Bytes are wiped as they are taken. A request for more than the batch
// holds gets whole passes under the same key straight into its buffer.
//
// The state names the generation of kernel keys its own key came from, and
// the system call gives it another key when the kernel has moved on. The
// caller keeps it in memory that a forked child finds zeroed, and that the
// kernel may zero at any time. Zeros name no generation, so whoever finds
// them asks for a key; a request checks once more when it is done, and
// starts over if its state went away underneath it.
//
// What it does not serve goes to the system call: odd flags or lengths, a
// kernel without a seed, and a signal handler that interrupted a request
// on the same state.
//
// With no buffer, length or flags and a state_len of -1 it describes the
// state: its size, and the protection and flags to map its memory with.
.set STATE_BATCH, 32                        // after the key
.set STATE_BATCH_END, 192
.set STATE_GENERATION, 192
.set STATE_NEXT, 192+8                     // u16: the first byte not taken
.set STATE_IN_USE, 192+10                  // u8
.set STATE_SIZE, 192+16
.set STATE_PROT, 3                          // PROT_READ | PROT_WRITE
.set STATE_MAP_FLAGS, 0x28                  // MAP_DROPPABLE | MAP_ANONYMOUS

    .balign 64
vdso_getrandom:
    cmp r8, -1
    je .Lrandom_describe
.Lrandom_request:
    mov eax, ecx
    and eax, 4095
    cmp eax, 4096 - STATE_SIZE
    ja .Lrandom_straddles
    cmp edx, 7
    ja .Lrandom_syscall
    cmp r8, STATE_SIZE
    jne .Lrandom_syscall
    cmp rsi, 0x40000000
    jae .Lrandom_syscall
    mov rax, qword ptr [rip + vdso_image_start - 4096 + VVAR_RANDOM]
    test rax, rax
    jz .Lrandom_syscall
    test rsi, rsi
    jz .Lrandom_nothing
    cmp byte ptr [rcx + STATE_IN_USE], 0
    jne .Lrandom_syscall
    mov byte ptr [rcx + STATE_IN_USE], 1
    mov r8, rsi                             // the length, to start over
.Lrandom_start:
    movzx r10d, word ptr [rcx + STATE_NEXT]
    cmp rax, qword ptr [rcx + STATE_GENERATION]
    jne .Lrandom_new_key

    // Takes r9 bytes of the batch, at r11.
.Lrandom_take:
    mov r9d, STATE_BATCH_END
    sub r9, r10
    cmp r9, rsi
    cmova r9, rsi
    sub rsi, r9
    lea r11, [rcx + r10]
    add r10, r9
    pxor xmm1, xmm1
5:
    sub r9, 16
    jb 6f
    movdqu xmm0, [r11]
    movdqu [r11], xmm1
    movdqu [rdi], xmm0
    add r11, 16
    add rdi, 16
    jmp 5b
6:  // The low bits of r9 still count what is left.
    test r9b, 8
    jz 7f
    mov rax, qword ptr [r11]
    mov qword ptr [r11], 0
    mov qword ptr [rdi], rax
    add r11, 8
    add rdi, 8
7:
    test r9b, 4
    jz 8f
    mov eax, dword ptr [r11]
    mov dword ptr [r11], 0
    mov dword ptr [rdi], eax
    add r11, 4
    add rdi, 4
8:
    test r9b, 2
    jz 9f
    mov ax, word ptr [r11]
    mov word ptr [r11], 0
    mov word ptr [rdi], ax
    add r11, 2
    add rdi, 2
9:
    test r9b, 1
    jz 5f
    mov al, byte ptr [r11]
    mov byte ptr [r11], 0
    mov byte ptr [rdi], al
    inc rdi
5:
    test rsi, rsi
    jnz .Lrandom_make
    mov word ptr [rcx + STATE_NEXT], r10w
    mov rax, qword ptr [rip + vdso_image_start - 4096 + VVAR_RANDOM]
    cmp rax, qword ptr [rcx + STATE_GENERATION]
    jne .Lrandom_again
    mov byte ptr [rcx + STATE_IN_USE], 0
    mov rax, r8
    ret

    // Makes a new batch, after the whole passes the buffer has room for.
.Lrandom_make:
    mov r9d, 3                              // the block the buffer gets
.Lrandom_pass:
    cmp rsi, 192
    jb 5f
    mov r10, rdi
    jmp 6f
5:
    xor r9d, r9d                            // and the state, last of all
    mov r10, rcx
6:
    chacha_pass rcx, r9, r10
    cmp r9, 3
    je 7f
    mov rdi, r10
    sub rsi, 192
    jmp .Lrandom_pass
7:
    .irp i, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 14, 15
    pxor xmm\i, xmm\i
    .endr
    mov r10d, STATE_BATCH
    jmp .Lrandom_take

    // The generation goes in first: should the state be zeroed from here
    // on, it names none.
.Lrandom_new_key:
    mov qword ptr [rcx + STATE_GENERATION], rax
    push rdi
    push rsi
    push rdx
    push rcx
    mov rdi, rcx
    mov esi, 32
    xor edx, edx
    mov eax, 318                            // getrandom
    syscall
    pop rcx
    pop rdx
    pop rsi
    pop rdi
    mov r10d, STATE_BATCH_END
    cmp rax, 32
    je .Lrandom_take
    mov qword ptr [rcx + STATE_GENERATION], 0
    jmp .Lrandom_give_up

    // Once is enough: someone may have the kernel take key after key. The
    // top bit of the flags remembers.
.Lrandom_again:
    sub rdi, r8
    mov rsi, r8
    bts edx, 31
    jnc .Lrandom_start
.Lrandom_give_up:
    and edx, 7
    mov byte ptr [rcx + STATE_IN_USE], 0
.Lrandom_syscall:
    mov eax, 318                            // getrandom
    syscall
    ret
.Lrandom_nothing:
    xor eax, eax
    ret
.Lrandom_straddles:
    mov rax, -14                            // EFAULT
    ret

.Lrandom_describe:
    mov rax, rdi
    or rax, rsi
    jnz .Lrandom_request
    test edx, edx
    jnz .Lrandom_request
    pxor xmm0, xmm0
    movdqu [rcx], xmm0
    movdqu [rcx + 16], xmm0
    movdqu [rcx + 32], xmm0
    movdqu [rcx + 48], xmm0
    mov dword ptr [rcx], STATE_SIZE
    mov dword ptr [rcx + 4], STATE_PROT
    mov dword ptr [rcx + 8], STATE_MAP_FLAGS
    xor eax, eax
    ret

    .global vdso_image_end
vdso_image_end:
    .popsection
