// ChaCha20 (RFC 8439) with a 64-bit block counter and a nonce of 64 bits,
// three blocks at once, with SSE2 alone. A block keeps the four rows of its
// state, a to d, in an XMM register each, so a round mixes its columns side
// by side. Only the output is written to memory, so no key reaches the
// stack.
//
//   chacha_pass key, counter, out, nonce
//                                   writes 192 bytes at out and moves
//                                   counter and out past them; overwrites
//                                   rax, r11 and every XMM register.
//                                   Without a nonce it is zero.
//
// The caller puts back the XMM registers it needs.

// Turns each word of `row` left by `bits`.
.macro chacha_rotate row, bits
    movdqa xmm12, \row
    pslld \row, \bits
    psrld xmm12, 32 - \bits
    por \row, xmm12
.endm

// x += y, then z ^= x, in every block.
.macro chacha_add_xor x0, y0, z0, x1, y1, z1, x2, y2, z2
    paddd \x0, \y0
    paddd \x1, \y1
    paddd \x2, \y2
    pxor \z0, \x0
    pxor \z1, \x1
    pxor \z2, \x2
.endm

// Four quarter rounds in each block, on its columns as they stand.
.macro chacha_quarters
    chacha_add_xor xmm0, xmm3, xmm9, xmm1, xmm4, xmm10, xmm2, xmm5, xmm11
    .irp row, xmm9, xmm10, xmm11
    pshuflw \row, \row, 0xb1
    pshufhw \row, \row, 0xb1
    .endr
    chacha_add_xor xmm6, xmm9, xmm3, xmm7, xmm10, xmm4, xmm8, xmm11, xmm5
    .irp row, xmm3, xmm4, xmm5
    chacha_rotate \row, 12
    .endr
    chacha_add_xor xmm0, xmm3, xmm9, xmm1, xmm4, xmm10, xmm2, xmm5, xmm11
    .irp row, xmm9, xmm10, xmm11
    chacha_rotate \row, 8
    .endr
    chacha_add_xor xmm6, xmm9, xmm3, xmm7, xmm10, xmm4, xmm8, xmm11, xmm5
    .irp row, xmm3, xmm4, xmm5
    chacha_rotate \row, 7
    .endr
.endm

// Turns rows b, c and d by the words that line the diagonals up as columns,
// or the columns back up.
.macro chacha_turn b, d
    .irp row, xmm3, xmm4, xmm5
    pshufd \row, \row, \b
    .endr
    .irp row, xmm6, xmm7, xmm8
    pshufd \row, \row, 0x4e
    .endr
    .irp row, xmm9, xmm10, xmm11
    pshufd \row, \row, \d
    .endr
.endm

// Row d of a block: its counter, then the nonce, by way of `spare`.
.macro chacha_last_row row, counter, spare, nonce
    movq \row, \counter
    .ifnb \nonce
    movq \spare, \nonce
    punpcklqdq \row, \spare
    .endif
.endm

// Adds what a block started from to its rows and writes them at `at`.
// `index` is the block's place in the pass.
.macro chacha_finish a, b, c, d, index, counter, out, nonce
    paddd \a, xmm13
    movdqu [\out + 64 * \index], \a
    paddd \b, xmm14
    paddd \c, xmm15
    lea rax, [\counter + \index]
    chacha_last_row xmm12, rax, \a, \nonce
    paddd \d, xmm12
    movdqu [\out + 64 * \index + 16], \b
    movdqu [\out + 64 * \index + 32], \c
    movdqu [\out + 64 * \index + 48], \d
.endm

.macro chacha_pass key, counter, out, nonce
    movabs rax, 0x3320646e61707865          // "expand 32-byte k"
    movq xmm13, rax
    movabs rax, 0x6b20657479622d32
    movq xmm14, rax
    punpcklqdq xmm13, xmm14
    movdqu xmm14, [\key]
    movdqu xmm15, [\key + 16]
    .irp row, xmm0, xmm1, xmm2
    movdqa \row, xmm13
    .endr
    .irp row, xmm3, xmm4, xmm5
    movdqa \row, xmm14
    .endr
    .irp row, xmm6, xmm7, xmm8
    movdqa \row, xmm15
    .endr
    chacha_last_row xmm9, \counter, xmm12, \nonce
    lea rax, [\counter + 1]
    chacha_last_row xmm10, rax, xmm12, \nonce
    lea rax, [\counter + 2]
    chacha_last_row xmm11, rax, xmm12, \nonce
    mov r11d, 10
2:
    chacha_quarters
    chacha_turn 0x39, 0x93
    chacha_quarters
    chacha_turn 0x93, 0x39
    dec r11d
    jnz 2b
    chacha_finish xmm0, xmm3, xmm6, xmm9, 0, \counter, \out, \nonce
    chacha_finish xmm1, xmm4, xmm7, xmm10, 1, \counter, \out, \nonce
    chacha_finish xmm2, xmm5, xmm8, xmm11, 2, \counter, \out, \nonce
    add \counter, 3
    add \out, 192
.endm
