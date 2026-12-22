// AES-XTS on the Armv8 AES instructions, eight blocks at once.
//
//   xts_load                 takes the round keys at x0 into v8 to v15 and
//                            v24 to v30
//   xts_tweak                makes the tweak of the sector numbered x5 in
//                            x10 and x11; overwrites v0, v31, x12 and x13
//   xts_pass op, mix         works on the 128 bytes at x1 with `op` and
//                            `mix`, writes them at x2 and moves x1, x2 and
//                            the tweak on; overwrites v0 to v7, v16 to v23,
//                            x12 and x13
//
// Round keys end at the last of their 15 places, so a key with 10 rounds
// starts at the fifth. x7 holds the number of rounds and x14 the polynomial
// of the field. No key and no tweak is written to memory. The caller puts
// back the vector registers it needs.
.arch_extension fp
.arch_extension simd
.arch_extension aes

.macro xts_load
    ld1 {v8.16b-v11.16b}, [x0], #64
    ld1 {v12.16b-v15.16b}, [x0], #64
    ld1 {v24.16b-v27.16b}, [x0], #64
    ld1 {v28.16b-v30.16b}, [x0], #48
.endm

.macro xts_tweak
    fmov d31, x5
    mov w12, #14
    sub x12, x12, x7
    add x13, x0, x12, lsl #4
    sub x12, x7, #1
5:
    ldr q0, [x13], #16
    aese v31.16b, v0.16b
    aesmc v31.16b, v31.16b
    subs x12, x12, #1
    b.ne 5b
    ldp q0, q1, [x13]
    aese v31.16b, v0.16b
    eor v31.16b, v31.16b, v1.16b
    fmov x10, d31
    fmov x11, v31.d[1]
.endm

.macro xts_block op, mix, block, key
    \op \block\().16b, \key\().16b
    \mix \block\().16b, \block\().16b
.endm

.macro xts_last op, block
    \op \block\().16b, v29.16b
    eor \block\().16b, \block\().16b, v30.16b
.endm

// One round on every block.
.macro xts_round op, mix, key
    xts_block \op, \mix, v0, \key
    xts_block \op, \mix, v1, \key
    xts_block \op, \mix, v2, \key
    xts_block \op, \mix, v3, \key
    xts_block \op, \mix, v4, \key
    xts_block \op, \mix, v5, \key
    xts_block \op, \mix, v6, \key
    xts_block \op, \mix, v7, \key
.endm

// The tweak of one block, and the next one: times x in GF(2^128).
.macro xts_next low, tweak
    fmov \low, x10
    fmov \tweak\().d[1], x11
    and x12, x14, x11, asr #63
    extr x11, x11, x10, #63
    eor x10, x12, x10, lsl #1
.endm

.macro xts_pass op, mix
    xts_next d16, v16
    xts_next d17, v17
    xts_next d18, v18
    xts_next d19, v19
    xts_next d20, v20
    xts_next d21, v21
    xts_next d22, v22
    xts_next d23, v23
    ld1 {v0.16b-v3.16b}, [x1], #64
    ld1 {v4.16b-v7.16b}, [x1], #64
    eor v0.16b, v0.16b, v16.16b
    eor v1.16b, v1.16b, v17.16b
    eor v2.16b, v2.16b, v18.16b
    eor v3.16b, v3.16b, v19.16b
    eor v4.16b, v4.16b, v20.16b
    eor v5.16b, v5.16b, v21.16b
    eor v6.16b, v6.16b, v22.16b
    eor v7.16b, v7.16b, v23.16b
    cmp x7, #10
    b.eq 6f
    xts_round \op, \mix, v8
    xts_round \op, \mix, v9
    xts_round \op, \mix, v10
    xts_round \op, \mix, v11
6:
    xts_round \op, \mix, v12
    xts_round \op, \mix, v13
    xts_round \op, \mix, v14
    xts_round \op, \mix, v15
    xts_round \op, \mix, v24
    xts_round \op, \mix, v25
    xts_round \op, \mix, v26
    xts_round \op, \mix, v27
    xts_round \op, \mix, v28
    xts_last \op, v0
    xts_last \op, v1
    xts_last \op, v2
    xts_last \op, v3
    xts_last \op, v4
    xts_last \op, v5
    xts_last \op, v6
    xts_last \op, v7
    eor v0.16b, v0.16b, v16.16b
    eor v1.16b, v1.16b, v17.16b
    eor v2.16b, v2.16b, v18.16b
    eor v3.16b, v3.16b, v19.16b
    eor v4.16b, v4.16b, v20.16b
    eor v5.16b, v5.16b, v21.16b
    eor v6.16b, v6.16b, v22.16b
    eor v7.16b, v7.16b, v23.16b
    st1 {v0.16b-v3.16b}, [x2], #64
    st1 {v4.16b-v7.16b}, [x2], #64
.endm

// x0: data round keys and then those of the tweak; x1: `Work`.
.macro xts_run op, mix
    sub sp, sp, #512
    stp q0, q1, [sp]
    stp q2, q3, [sp, #32]
    stp q4, q5, [sp, #64]
    stp q6, q7, [sp, #96]
    stp q8, q9, [sp, #128]
    stp q10, q11, [sp, #160]
    stp q12, q13, [sp, #192]
    stp q14, q15, [sp, #224]
    stp q16, q17, [sp, #256]
    stp q18, q19, [sp, #288]
    stp q20, q21, [sp, #320]
    stp q22, q23, [sp, #352]
    stp q24, q25, [sp, #384]
    stp q26, q27, [sp, #416]
    stp q28, q29, [sp, #448]
    stp q30, q31, [sp, #480]
    ldp x5, x6, [x1, #32]
    ldp x3, x4, [x1, #16]
    ldr x7, [x1, #48]
    ldp x1, x2, [x1]
    mov x14, #0x87
    xts_load
3:
    xts_tweak
    mov x9, x4
4:
    xts_pass \op, \mix
    subs x9, x9, #1
    b.ne 4b
    add x5, x5, x6
    subs x3, x3, #1
    b.ne 3b
    ldp q0, q1, [sp]
    ldp q2, q3, [sp, #32]
    ldp q4, q5, [sp, #64]
    ldp q6, q7, [sp, #96]
    ldp q8, q9, [sp, #128]
    ldp q10, q11, [sp, #160]
    ldp q12, q13, [sp, #192]
    ldp q14, q15, [sp, #224]
    ldp q16, q17, [sp, #256]
    ldp q18, q19, [sp, #288]
    ldp q20, q21, [sp, #320]
    ldp q22, q23, [sp, #352]
    ldp q24, q25, [sp, #384]
    ldp q26, q27, [sp, #416]
    ldp q28, q29, [sp, #448]
    ldp q30, q31, [sp, #480]
    add sp, sp, #512
    mov x10, xzr
    mov x11, xzr
    mov x12, xzr
    ret
.endm
