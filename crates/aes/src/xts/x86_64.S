// AES-XTS on AES-NI, eight blocks at once.
//
//   xts_tweak                makes the tweak of the sector numbered r9 in
//                            r10 and r11; overwrites xmm0 and rax
//   xts_pass op, last        works on the 128 bytes at rsi with `op` and
//                            `last`, writes them at rdx and moves rsi, rdx
//                            and the tweak on; overwrites every XMM register
//                            and rax
//
// Round keys, at rdi, end at the last of their 15 places, so a key with 10
// rounds starts at the fifth. They are aligned, and after them come those of
// the tweak. ebx holds the number of rounds. No key and no tweak is written to
// memory. The caller puts back the XMM registers it needs.

.macro xts_tweak
    movq xmm0, r9
    mov eax, 14
    sub eax, ebx
    shl eax, 4
    lea rax, [rdi + rax + 240]
    pxor xmm0, [rax]
5:
    add rax, 16
    aesenc xmm0, [rax]
    lea r10, [rdi + 240 + 13 * 16]
    cmp rax, r10
    jne 5b
    aesenclast xmm0, [rax + 16]
    movq r10, xmm0
    pextrq r11, xmm0, 1
.endm

// One round on every block, with the key in place `key`.
.macro xts_round op, key
    .irp n, 0, 1, 2, 3, 4, 5, 6, 7
    \op xmm\n, [rdi + 16 * \key]
    .endr
.endm

.macro xts_add
    pxor xmm0, xmm8
    pxor xmm1, xmm9
    pxor xmm2, xmm10
    pxor xmm3, xmm11
    pxor xmm4, xmm12
    pxor xmm5, xmm13
    pxor xmm6, xmm14
    pxor xmm7, xmm15
.endm

.macro xts_pass op, last
    // The tweaks, each the one before times x in GF(2^128).
    .irp n, 8, 9, 10, 11, 12, 13, 14, 15
    movq xmm\n, r10
    pinsrq xmm\n, r11, 1
    mov rax, r11
    sar rax, 63
    and eax, 0x87
    shld r11, r10, 1
    add r10, r10
    xor r10, rax
    .endr
    .irp n, 0, 1, 2, 3, 4, 5, 6, 7
    movdqu xmm\n, [rsi + 16 * \n]
    .endr
    xts_add
    cmp ebx, 10
    je 6f
    xts_round pxor, 0
    xts_round \op, 1
    xts_round \op, 2
    xts_round \op, 3
    xts_round \op, 4
    jmp 7f
6:
    xts_round pxor, 4
7:
    .irp key, 5, 6, 7, 8, 9, 10, 11, 12, 13
    xts_round \op, \key
    .endr
    xts_round \last, 14
    xts_add
    .irp n, 0, 1, 2, 3, 4, 5, 6, 7
    movdqu [rdx + 16 * \n], xmm\n
    .endr
    sub rsi, -128
    sub rdx, -128
.endm

// rdi: data round keys and then those of the tweak; rsi: `Work`.
.macro xts_run op, last
    push rbx
    sub rsp, 256
    .irp n, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
    movups [rsp + 16 * \n], xmm\n
    .endr
    mov rdx, [rsi + 8]
    mov rcx, [rsi + 16]
    mov r9, [rsi + 32]
    mov rbx, [rsi + 48]
    // `Work` stays in reach under the saved registers.
    push rsi
    mov rsi, [rsi]
3:
    xts_tweak
    mov rax, [rsp]
    mov r8, [rax + 24]
4:
    xts_pass \op, \last
    dec r8
    jnz 4b
    mov rax, [rsp]
    add r9, [rax + 40]
    dec rcx
    jnz 3b
    pop rsi
    .irp n, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
    movups xmm\n, [rsp + 16 * \n]
    .endr
    add rsp, 256
    pop rbx
    xor eax, eax
    xor r10d, r10d
    xor r11d, r11d
    ret
.endm
