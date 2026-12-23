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

// x9: nanoseconds on the monotonic clock; x10: how far the realtime clock is
// ahead. Clobbers x11 to x15.
.macro monotonic
    adr x15, vdso_image_start - 4096
1:
    ldar w11, [x15]                         // VVAR_SEQ
    tbnz w11, #0, 1b
    isb
    mrs x12, cntvct_el0
    ldr x13, [x15, #VVAR_BASE_TICKS]
    subs x12, x12, x13
    csel x12, xzr, x12, lo
    ldr x13, [x15, #VVAR_NANOS_PER_TICK]
    mul x14, x12, x13
    umulh x12, x12, x13
    extr x9, x12, x14, #32
    ldp x13, x10, [x15, #VVAR_BASE_NANOS]
    add x9, x9, x13
    dmb ishld
    ldr w13, [x15, #VVAR_SEQ]
    cmp w11, w13
    b.ne 1b
.endm

// x9: nanoseconds since boot by the counter alone. Nothing it reads
// changes. Clobbers x12 to x15.
.macro raw
    adr x15, vdso_image_start - 4096
    isb
    mrs x12, cntvct_el0
    ldp x13, x14, [x15, #VVAR_BASE_TICKS + VVAR_RAW]
    subs x12, x12, x13
    csel x12, xzr, x12, lo
    mul x13, x12, x14
    umulh x12, x12, x14
    extr x9, x12, x13, #32
.endm

// x12: seconds and x13: nanoseconds of the nanoseconds in x9. Clobbers x11.
.macro split
    mov x11, #0xca00
    movk x11, #0x3b9a, lsl #16
    udiv x12, x9, x11
    msub x13, x12, x11, x9
.endm

    .balign 16
    .global vdso_clock_gettime
vdso_clock_gettime:
    cmp w0, #7
    b.hi 9f
    mov w9, #SERVED_CLOCKS
    lsr w9, w9, w0
    tbz w9, #0, 9f
    cmp w0, #CLOCK_MONOTONIC_RAW
    b.eq 7f
    monotonic
    cbz w0, 5f
    sub w11, w0, #CLOCK_REALTIME_COARSE
    cmp w11, #1                             // or CLOCK_MONOTONIC_COARSE
    b.hi 6f
    mov w11, #(COARSE_STEP & 0xffff)
    movk w11, #(COARSE_STEP >> 16), lsl #16
    udiv x12, x9, x11
    mul x9, x12, x11
    cmp w0, #CLOCK_REALTIME_COARSE
    b.ne 6f
5:
    add x9, x9, x10
    b 6f
7:
    raw
6:
    split
    stp x12, x13, [x1]
    mov x0, #0
    ret
9:
    mov x8, #113                            // clock_gettime
    svc #0
    ret

    .balign 16
vdso_gettimeofday:
    cbnz x1, 9f                             // the kernel has the time zone
    cbz x0, 5f
    monotonic
    add x9, x9, x10
    split
    mov x11, #1000
    udiv x13, x13, x11
    stp x12, x13, [x0]
5:
    mov x0, #0
    ret
9:
    mov x8, #169                            // gettimeofday
    svc #0
    ret

    .balign 16
vdso_clock_getres:
    cmp w0, #7
    b.hi 9f
    mov w9, #EXACT_CLOCKS
    lsr w9, w9, w0
    tbz w9, #0, 9f
    cbz x1, 5f
    mov x9, #1
    stp xzr, x9, [x1]
5:
    mov x0, #0
    ret
9:
    mov x8, #114                            // clock_getres
    svc #0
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
.set STATE_BATCH_END, 384
.set STATE_GENERATION, 384
.set STATE_NEXT, 384+8                     // u16: the first byte not taken
.set STATE_IN_USE, 384+10                  // u8
.set STATE_SIZE, 384+16
.set STATE_PROT, 3                          // PROT_READ | PROT_WRITE
.set STATE_MAP_FLAGS, 0x28                  // MAP_DROPPABLE | MAP_ANONYMOUS

    .balign 64
vdso_getrandom:
    cmn x4, #1
    b.eq .Lrandom_describe
.Lrandom_request:
    and x9, x3, #4095
    cmp x9, #(4096 - STATE_SIZE)
    b.hi .Lrandom_straddles
    cmp w2, #7
    b.hi .Lrandom_syscall
    cmp x4, #STATE_SIZE
    b.ne .Lrandom_syscall
    lsr x9, x1, #30
    cbnz x9, .Lrandom_syscall
    adr x15, vdso_image_start - 4096
    add x15, x15, #VVAR_RANDOM
    ldar x14, [x15]
    cbz x14, .Lrandom_syscall
    cbz x1, .Lrandom_nothing
    ldrb w9, [x3, #STATE_IN_USE]
    cbnz w9, .Lrandom_syscall
    mov w9, #1
    strb w9, [x3, #STATE_IN_USE]
    mov x5, x0                              // the request, to start over
    mov x6, x1
    mov w7, #0                              // whether it did
.Lrandom_start:
    ldrh w11, [x3, #STATE_NEXT]
    ldr x9, [x3, #STATE_GENERATION]
    cmp x9, x14
    b.ne .Lrandom_new_key

    // Takes x12 bytes of the batch, at x13.
.Lrandom_take:
    mov w12, #STATE_BATCH_END
    sub x12, x12, x11
    cmp x12, x1
    csel x12, x12, x1, lo
    sub x1, x1, x12
    add x13, x3, x11
    add x11, x11, x12
5:
    subs x12, x12, #16
    b.lo 6f
    ldp x9, x10, [x13]
    stp xzr, xzr, [x13], #16
    stp x9, x10, [x0], #16
    b 5b
6:  // The low bits of x12 still count what is left.
    tbz x12, #3, 7f
    ldr x9, [x13]
    str xzr, [x13], #8
    str x9, [x0], #8
7:
    tbz x12, #2, 8f
    ldr w9, [x13]
    str wzr, [x13], #4
    str w9, [x0], #4
8:
    tbz x12, #1, 9f
    ldrh w9, [x13]
    strh wzr, [x13], #2
    strh w9, [x0], #2
9:
    tbz x12, #0, 5f
    ldrb w9, [x13]
    strb wzr, [x13]
    strb w9, [x0], #1
5:
    cbnz x1, .Lrandom_make
    strh w11, [x3, #STATE_NEXT]
    ldar x14, [x15]
    ldr x9, [x3, #STATE_GENERATION]
    cmp x9, x14
    b.ne .Lrandom_again
    strb wzr, [x3, #STATE_IN_USE]
    mov x0, x6
    ret

    // Makes a new batch, after the whole passes the buffer has room for.
    // The caller's halves of v8 to v15 wait on the stack.
.Lrandom_make:
    stp d8, d9, [sp, #-64]!
    stp d10, d11, [sp, #16]
    stp d12, d13, [sp, #32]
    stp d14, d15, [sp, #48]
    chacha_load x3
    mov x12, #6                             // the block the buffer gets
.Lrandom_pass:
    cmp x1, #384
    b.lo 5f
    mov x13, x0
    b 6f
5:
    mov x12, #0                             // and the state, last of all
    mov x13, x3
6:
    chacha_pass x12, x13
    cmp x12, #6
    b.eq 7f
    mov x0, x13
    sub x1, x1, #384
    b .Lrandom_pass
7:
    .irp i, 0, 1, 2, 3, 4, 5, 6, 7, 16, 17, 18, 19, 20, 21, 22, 23, 24, 29, 30
    movi v\i\().2d, #0
    .endr
    // These clear the upper halves.
    ldp d10, d11, [sp, #16]
    ldp d12, d13, [sp, #32]
    ldp d14, d15, [sp, #48]
    ldp d8, d9, [sp], #64
    mov x11, #STATE_BATCH
    b .Lrandom_take

    // The generation goes in first: should the state be zeroed from here
    // on, it names none.
.Lrandom_new_key:
    str x14, [x3, #STATE_GENERATION]
    mov x13, x1
    mov w12, w2
    mov x0, x3
    mov x1, #32
    mov w2, #0
    mov x8, #278                            // getrandom
    svc #0
    cmp x0, #32
    mov x0, x5
    mov x1, x13
    mov w2, w12
    mov x11, #STATE_BATCH_END
    b.eq .Lrandom_take
    str xzr, [x3, #STATE_GENERATION]
    b .Lrandom_give_up

    // Once is enough: someone may have the kernel take key after key.
.Lrandom_again:
    mov x0, x5
    mov x1, x6
    cbnz w7, .Lrandom_give_up
    mov w7, #1
    b .Lrandom_start
.Lrandom_give_up:
    strb wzr, [x3, #STATE_IN_USE]
.Lrandom_syscall:
    mov x8, #278                            // getrandom
    svc #0
    ret
.Lrandom_nothing:
    mov x0, #0
    ret
.Lrandom_straddles:
    mov x0, #-14                            // EFAULT
    ret

.Lrandom_describe:
    cbnz x0, .Lrandom_request
    cbnz x1, .Lrandom_request
    cbnz w2, .Lrandom_request
    mov w9, #STATE_SIZE
    mov w10, #STATE_PROT
    stp w9, w10, [x3]
    mov w9, #STATE_MAP_FLAGS
    stp x9, xzr, [x3, #8]
    stp xzr, xzr, [x3, #24]
    stp xzr, xzr, [x3, #40]
    str xzr, [x3, #56]
    ret

// The bytes unwinders recognise as Linux's signal return.
    .balign 16
    .global vdso_rt_sigreturn
vdso_rt_sigreturn:
    mov x8, #139                            // rt_sigreturn
    svc #0

    .global vdso_image_end
vdso_image_end:
    .popsection
