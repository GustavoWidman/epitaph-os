// The data page: the sequence counter, odd while the kernel writes, then
// the counter value at boot, nanoseconds per tick in 32.32 fixed point,
// and the realtime clock at boot in nanoseconds.
.set VVAR_SEQ, 0
.set VVAR_BASE_TICKS, 8
.set VVAR_NANOS_PER_TICK, 16
.set VVAR_REALTIME, 24
// CLOCK_REALTIME, MONOTONIC, MONOTONIC_RAW, REALTIME_COARSE,
// MONOTONIC_COARSE and BOOTTIME.
.set SERVED_CLOCKS, 0xf3

// x9: nanoseconds on the monotonic clock; x10: the realtime clock at
// boot. Clobbers x11 to x15.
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
    ldr x10, [x15, #VVAR_REALTIME]
    dmb ishld
    ldr w13, [x15, #VVAR_SEQ]
    cmp w11, w13
    b.ne 1b
.endm

// x12: seconds and x13: nanoseconds of the nanoseconds in x9. Clobbers x11.
.macro split
    mov x11, #0xca00
    movk x11, #0x3b9a, lsl #16
    udiv x12, x9, x11
    msub x13, x12, x11, x9
.endm

    .balign 16
vdso_clock_gettime:
    cmp w0, #7
    b.hi 9f
    mov w9, #SERVED_CLOCKS
    lsr w9, w9, w0
    tbz w9, #0, 9f
    monotonic
    cbz w0, 5f
    cmp w0, #5
    b.ne 6f
5:
    add x9, x9, x10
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
    cbz x0, 5f
    monotonic
    add x9, x9, x10
    split
    mov x11, #1000
    udiv x13, x13, x11
    stp x12, x13, [x0]
5:
    cbz x1, 6f
    str xzr, [x1]
6:
    mov x0, #0
    ret

    .balign 16
vdso_clock_getres:
    cmp w0, #7
    b.hi 9f
    mov w9, #SERVED_CLOCKS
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

// The bytes unwinders recognise as Linux's signal return.
    .balign 16
    .global vdso_rt_sigreturn
vdso_rt_sigreturn:
    mov x8, #139                            // rt_sigreturn
    svc #0

    .global vdso_image_end
vdso_image_end:
    .popsection
