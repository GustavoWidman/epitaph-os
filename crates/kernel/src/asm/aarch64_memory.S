// memcpy, memmove, memset and memcmp, which the compiler calls, in place of
// the loops of its own library. They use no FPU or SIMD register.
//
// A copy of up to 96 bytes loads all of it before it stores any: the blocks
// from the start and those from the end meet or overlap in the middle. A
// longer one keeps 64 bytes in registers, so each block is loaded before
// the stores reach it, from whichever end that takes.

.pushsection .text.memory, "ax", %progbits

// memcpy(dst, src, len) -> dst, and memmove, as either may overlap.
.balign 64
.global memcpy
.type memcpy, %function
.global memmove
.type memmove, %function
memcpy:
memmove:
    add x4, x1, x2                  // the end of src
    add x5, x0, x2                  // the end of dst
    cmp x2, #16
    b.hi 4f
    tbz x2, #4, 1f
    ldp x6, x7, [x1]
    stp x6, x7, [x0]
    ret
1:  tbz x2, #3, 2f
    ldr x6, [x1]
    ldr x7, [x4, #-8]
    str x6, [x0]
    str x7, [x5, #-8]
    ret
2:  tbz x2, #2, 3f
    ldr w6, [x1]
    ldr w7, [x4, #-4]
    str w6, [x0]
    str w7, [x5, #-4]
    ret
3:  cbz x2, 5f                      // 1, 2 or 3: first, middle and last
    lsr x3, x2, #1
    ldrb w6, [x1]
    ldrb w7, [x1, x3]
    ldrb w8, [x4, #-1]
    strb w6, [x0]
    strb w7, [x0, x3]
    strb w8, [x5, #-1]
    ret

4:  cmp x2, #96
    b.hi aarch64_copy_long
    ldp x6, x7, [x1]
    ldp x8, x9, [x4, #-16]
    cmp x2, #32
    b.ls 6f
    ldp x10, x11, [x1, #16]
    ldp x12, x13, [x4, #-32]
    cmp x2, #64
    b.ls 7f
    ldp x14, x15, [x1, #32]
    ldp x16, x17, [x4, #-48]
    stp x14, x15, [x0, #32]
    stp x16, x17, [x5, #-48]
7:  stp x10, x11, [x0, #16]
    stp x12, x13, [x5, #-32]
6:  stp x6, x7, [x0]
    stp x8, x9, [x5, #-16]
5:  ret

aarch64_copy_long:
    sub x14, x0, x1
    cmp x14, x2
    b.lo 3f                         // dst starts inside src

    // Forward, from the first 16-byte boundary of dst after its start.
    ldp x12, x13, [x1]
    and x14, x0, #15
    bic x3, x0, #15
    sub x1, x1, x14
    add x2, x2, x14
    ldp x6, x7, [x1, #16]
    stp x12, x13, [x0]
    ldp x8, x9, [x1, #32]
    ldp x10, x11, [x1, #48]
    ldp x12, x13, [x1, #64]!
    subs x2, x2, #144               // all but 64 of what is not loaded yet
    b.ls 2f
1:  stp x6, x7, [x3, #16]
    ldp x6, x7, [x1, #16]
    stp x8, x9, [x3, #32]
    ldp x8, x9, [x1, #32]
    stp x10, x11, [x3, #48]
    ldp x10, x11, [x1, #48]
    stp x12, x13, [x3, #64]!
    ldp x12, x13, [x1, #64]!
    subs x2, x2, #64
    b.hi 1b
2:  ldp x14, x15, [x4, #-64]        // what is left is in the last 64
    stp x6, x7, [x3, #16]
    ldp x6, x7, [x4, #-48]
    stp x8, x9, [x3, #32]
    ldp x8, x9, [x4, #-32]
    stp x10, x11, [x3, #48]
    ldp x10, x11, [x4, #-16]
    stp x12, x13, [x3, #64]
    stp x14, x15, [x5, #-64]
    stp x6, x7, [x5, #-48]
    stp x8, x9, [x5, #-32]
    stp x10, x11, [x5, #-16]
    ret

    // Backward, from the last 16-byte boundary of dst before its end.
3:  cbz x14, 6f
    ldp x12, x13, [x4, #-16]
    and x14, x5, #15
    sub x4, x4, x14
    sub x2, x2, x14
    ldp x6, x7, [x4, #-16]
    stp x12, x13, [x5, #-16]
    sub x5, x5, x14
    ldp x8, x9, [x4, #-32]
    ldp x10, x11, [x4, #-48]
    ldp x12, x13, [x4, #-64]!
    subs x2, x2, #128
    b.ls 5f
4:  stp x6, x7, [x5, #-16]
    ldp x6, x7, [x4, #-16]
    stp x8, x9, [x5, #-32]
    ldp x8, x9, [x4, #-32]
    stp x10, x11, [x5, #-48]
    ldp x10, x11, [x4, #-48]
    stp x12, x13, [x5, #-64]!
    ldp x12, x13, [x4, #-64]!
    subs x2, x2, #64
    b.hi 4b
5:  ldp x14, x15, [x1, #48]
    stp x6, x7, [x5, #-16]
    ldp x6, x7, [x1, #32]
    stp x8, x9, [x5, #-32]
    ldp x8, x9, [x1, #16]
    stp x10, x11, [x5, #-48]
    ldp x10, x11, [x1]
    stp x12, x13, [x5, #-64]
    stp x14, x15, [x0, #48]
    stp x6, x7, [x0, #32]
    stp x8, x9, [x0, #16]
    stp x10, x11, [x0]
6:  ret
.size memcpy, .-memcpy

// memset(dst, byte, len) -> dst.
.balign 64
.global memset
.type memset, %function
memset:
    and x1, x1, #0xff
    orr x1, x1, x1, lsl #8
    orr x1, x1, x1, lsl #16
    orr x1, x1, x1, lsl #32
    add x5, x0, x2                  // the end
    cmp x2, #16
    b.hs 3f
    tbz x2, #3, 1f
    str x1, [x0]
    str x1, [x5, #-8]
    ret
1:  tbz x2, #2, 2f
    str w1, [x0]
    str w1, [x5, #-4]
    ret
2:  cbz x2, 4f
    strb w1, [x0]
    tbz x2, #1, 4f
    strh w1, [x5, #-2]
4:  ret

3:  stp x1, x1, [x0]
    stp x1, x1, [x5, #-16]
    cmp x2, #32
    b.ls 4b
    stp x1, x1, [x0, #16]
    stp x1, x1, [x5, #-32]
    cmp x2, #64
    b.ls 4b
    stp x1, x1, [x0, #32]
    stp x1, x1, [x0, #48]
    stp x1, x1, [x5, #-64]
    stp x1, x1, [x5, #-48]
    cmp x2, #128
    b.ls 4b
    // The first and the last 64 bytes are set. The 64-byte blocks of dst
    // between its ends cover the rest.
    add x3, x0, #64
    bic x3, x3, #63
    sub x2, x5, x3
    subs x2, x2, #64
    b.lo 4b
    cbnz x1, 5f
    cmp x2, #192
    b.lo 5f
    mrs x4, dczid_el0               // whether `dc zva` may be used, and
    cmp x4, #4                      // zeroes 64 bytes
    b.ne 5f
6:  dc zva, x3
    add x3, x3, #64
    subs x2, x2, #64
    b.hs 6b
    ret
5:  stp x1, x1, [x3]
    stp x1, x1, [x3, #16]
    stp x1, x1, [x3, #32]
    stp x1, x1, [x3, #48]
    add x3, x3, #64
    subs x2, x2, #64
    b.hs 5b
    ret
.size memset, .-memset

// memcmp(a, b, len) -> less than, equal to or greater than 0, and bcmp.
.balign 64
.global memcmp
.type memcmp, %function
.global bcmp
.type bcmp, %function
memcmp:
bcmp:
    subs x2, x2, #8
    b.lo 3f
1:  ldr x3, [x0], #8
    ldr x4, [x1], #8
    cmp x3, x4
    b.ne 2f
    subs x2, x2, #8                 // 8 less than what is left
    b.hs 1b
    cmn x2, #8
    b.eq 5f
    ldr x3, [x0, x2]                // the last 8, some of them again
    ldr x4, [x1, x2]
    cmp x3, x4
    b.eq 5f
2:  rev x3, x3                      // the first byte counts most
    rev x4, x4
    cmp x3, x4
    cset w0, hi
    csinv w0, w0, wzr, hs
    ret
3:  adds x2, x2, #8
    b.eq 5f
    tbz x2, #2, 4f
    ldr w3, [x0]
    ldr w4, [x1]
    cmp w3, w4
    b.ne 2b
    sub x2, x2, #4
    ldr w3, [x0, x2]
    ldr w4, [x1, x2]
    cmp w3, w4
    b.ne 2b
5:  mov w0, #0
    ret
4:  ldrb w3, [x0], #1
    ldrb w4, [x1], #1
    subs w3, w3, w4
    b.ne 6f
    subs x2, x2, #1
    b.ne 4b
6:  mov w0, w3
    ret
.size memcmp, .-memcmp

.popsection
