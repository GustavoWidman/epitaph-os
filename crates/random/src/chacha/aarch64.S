// ChaCha20 (RFC 8439) with a 64-bit block counter and a nonce of 64 bits, six
// blocks at once. A block keeps the four rows of its state, a to d, in a
// vector register each, so a round mixes its columns side by side; six
// blocks fill the registers and the time the rounds wait for one another.
// Only the output is written to memory, so no key reaches the stack.
//
//   chacha_load key           takes the 32 bytes at key into v28 to v31
//   chacha_pass counter, out, nonce
//                             writes 384 bytes at out and moves both past
//                             them; overwrites v0 to v24, x9 and x10.
//                             Without a nonce it is zero.
//
// The caller puts back the vector registers it needs.
.arch_extension fp
.arch_extension simd

// Runs the macro `step` on every block: its rows, then what follows.
.macro chacha_blocks step, x, y, z
    \step v0, v6, v12, v18, 0, \x, \y, \z
    \step v1, v7, v13, v19, 1, \x, \y, \z
    \step v2, v8, v14, v20, 2, \x, \y, \z
    \step v3, v9, v15, v21, 3, \x, \y, \z
    \step v4, v10, v16, v22, 4, \x, \y, \z
    \step v5, v11, v17, v23, 5, \x, \y, \z
.endm

.macro chacha_load key
    movz x9, #0x7865                        // "expand 32-byte k"
    movk x9, #0x6170, lsl #16
    movk x9, #0x646e, lsl #32
    movk x9, #0x3320, lsl #48
    movz x10, #0x2d32
    movk x10, #0x7962, lsl #16
    movk x10, #0x6574, lsl #32
    movk x10, #0x6b20, lsl #48
    mov v28.d[0], x9
    mov v28.d[1], x10
    ldp q29, q30, [\key]
    // The bytes of each word one to the left, for a rotation by 8.
    movz x9, #0x0003
    movk x9, #0x0201, lsl #16
    movk x9, #0x0407, lsl #32
    movk x9, #0x0605, lsl #48
    movz x10, #0x0808
    movk x10, #0x0808, lsl #16
    movk x10, #0x0808, lsl #32
    movk x10, #0x0808, lsl #48
    add x10, x9, x10
    mov v31.d[0], x9
    mov v31.d[1], x10
.endm

// Row d of a block: its counter, then the nonce.
.macro chacha_last_row row, index, counter, nonce
    add x9, \counter, #\index
    movi \row\().2d, #0
    mov \row\().d[0], x9
    .ifnb \nonce
    mov \row\().d[1], \nonce
    .endif
.endm

.macro chacha_start a, b, c, d, index, counter, nonce, unused
    mov \a\().16b, v28.16b
    mov \b\().16b, v29.16b
    mov \c\().16b, v30.16b
    chacha_last_row \d, \index, \counter, \nonce
.endm

.macro chacha_mix_16 a, b, c, d, index, x, y, z
    add \a\().4s, \a\().4s, \b\().4s
    eor \d\().16b, \d\().16b, \a\().16b
    rev32 \d\().8h, \d\().8h
.endm

.macro chacha_mix_8 a, b, c, d, index, x, y, z
    add \a\().4s, \a\().4s, \b\().4s
    eor \d\().16b, \d\().16b, \a\().16b
    tbl \d\().16b, {\d\().16b}, v31.16b
.endm

.macro chacha_mix a, b, c, d, index, left, right, z
    add \c\().4s, \c\().4s, \d\().4s
    eor v24.16b, \b\().16b, \c\().16b
    shl \b\().4s, v24.4s, #\left
    sri \b\().4s, v24.4s, #\right
.endm

// Turns the rows, which lines the diagonals up as columns or the columns
// back up.
.macro chacha_turn a, b, c, d, index, left, right, z
    ext \b\().16b, \b\().16b, \b\().16b, #\left
    ext \c\().16b, \c\().16b, \c\().16b, #8
    ext \d\().16b, \d\().16b, \d\().16b, #\right
.endm

// Four quarter rounds in each block, on its columns as they stand.
.macro chacha_quarters
    chacha_blocks chacha_mix_16
    chacha_blocks chacha_mix, 12, 20
    chacha_blocks chacha_mix_8
    chacha_blocks chacha_mix, 7, 25
.endm

.macro chacha_finish a, b, c, d, index, counter, nonce, out
    chacha_last_row v24, \index, \counter, \nonce
    add \a\().4s, \a\().4s, v28.4s
    add \b\().4s, \b\().4s, v29.4s
    add \c\().4s, \c\().4s, v30.4s
    add \d\().4s, \d\().4s, v24.4s
    st1 {\a\().16b}, [\out], #16
    st1 {\b\().16b}, [\out], #16
    st1 {\c\().16b}, [\out], #16
    st1 {\d\().16b}, [\out], #16
.endm

.macro chacha_pass counter, out, nonce
    chacha_blocks chacha_start, \counter, \nonce
    mov x10, #10
2:
    chacha_quarters
    chacha_blocks chacha_turn, 4, 12
    chacha_quarters
    chacha_blocks chacha_turn, 12, 4
    subs x10, x10, #1
    b.ne 2b
    chacha_blocks chacha_finish, \counter, \nonce, \out
    add \counter, \counter, #6
.endm
