# memcpy, memmove, memset and memcmp, which the compiler calls, in place of
# those of its own library, which start a string instruction for every length
# or compare a byte at a time.
# They use no SSE register.
#
# A copy of up to 32 bytes loads all of it before it stores any: the blocks
# from the start and those from the end meet or overlap in the middle.

.pushsection .text.memory, "ax", @progbits

# memmove(rdi dst, rsi src, rdx len) -> dst.
.balign 64
.global memmove
.type memmove, @function
memmove:
    mov rcx, rdi
    sub rcx, rsi
    cmp rcx, rdx
    jb 2f                           # dst starts inside src
    neg rcx
    cmp rcx, rdx
    jae memcpy
    cmp rdx, 32
    jbe memcpy
    # Forward over an overlap: what is loaded lies ahead of the stores.
    mov rax, rdi
1:  mov r8, [rsi]
    mov r9, [rsi + 8]
    mov r10, [rsi + 16]
    mov r11, [rsi + 24]
    add rsi, 32
    mov [rdi], r8
    mov [rdi + 8], r9
    mov [rdi + 16], r10
    mov [rdi + 24], r11
    add rdi, 32
    sub rdx, 32
    cmp rdx, 32
    ja 1b
    jmp x86_64_copy_small

2:  cmp rdx, 32
    jbe memcpy
    # Backward.
    mov rax, rdi
    test rcx, rcx
    jz 4f
3:  mov r8, [rsi + rdx - 8]
    mov r9, [rsi + rdx - 16]
    mov r10, [rsi + rdx - 24]
    mov r11, [rsi + rdx - 32]
    mov [rdi + rdx - 8], r8
    mov [rdi + rdx - 16], r9
    mov [rdi + rdx - 24], r10
    mov [rdi + rdx - 32], r11
    sub rdx, 32
    cmp rdx, 32
    ja 3b
    jmp x86_64_copy_small
4:  ret
.size memmove, .-memmove

# memcpy(rdi dst, rsi src, rdx len) -> dst. Up to 32 bytes may overlap.
.balign 64
.global memcpy
.type memcpy, @function
memcpy:
    mov rax, rdi
    cmp rdx, 32
    ja 4f
x86_64_copy_small:
    cmp edx, 16
    jb 1f
    mov r8, [rsi]
    mov r9, [rsi + 8]
    mov r10, [rsi + rdx - 16]
    mov r11, [rsi + rdx - 8]
    mov [rdi], r8
    mov [rdi + 8], r9
    mov [rdi + rdx - 16], r10
    mov [rdi + rdx - 8], r11
    ret
1:  cmp edx, 8
    jb 2f
    mov r8, [rsi]
    mov r9, [rsi + rdx - 8]
    mov [rdi], r8
    mov [rdi + rdx - 8], r9
    ret
2:  cmp edx, 4
    jb 3f
    mov r8d, [rsi]
    mov r9d, [rsi + rdx - 4]
    mov [rdi], r8d
    mov [rdi + rdx - 4], r9d
    ret
3:  test edx, edx
    jz 7f
    movzx r8d, byte ptr [rsi]       # 1, 2 or 3: first, middle and last
    movzx r9d, byte ptr [rsi + rdx - 1]
    shr edx, 1
    movzx r10d, byte ptr [rsi + rdx]
    mov [rdi + rdx], r10b
    mov [rdi], r8b
    adc rdx, rdx                    # the length: `shr` left its last bit
    mov [rdi + rdx - 1], r9b
7:  ret

4:  cmp rdx, 256
    jae 6f
    # 32 bytes at a time while more than that are left, then the last 32.
5:  mov r8, [rsi]
    mov r9, [rsi + 8]
    mov r10, [rsi + 16]
    mov r11, [rsi + 24]
    add rsi, 32
    mov [rdi], r8
    mov [rdi + 8], r9
    mov [rdi + 16], r10
    mov [rdi + 24], r11
    add rdi, 32
    sub rdx, 32
    cmp rdx, 32
    ja 5b
    mov r8, [rsi + rdx - 32]
    mov r9, [rsi + rdx - 24]
    mov r10, [rsi + rdx - 16]
    mov r11, [rsi + rdx - 8]
    mov [rdi + rdx - 32], r8
    mov [rdi + rdx - 24], r9
    mov [rdi + rdx - 16], r10
    mov [rdi + rdx - 8], r11
    ret
6:  mov r8, [rsi + rdx - 8]
    lea r9, [rdi + rdx - 8]
    mov rcx, rdx
    shr rcx, 3
    rep movsq
    mov [r9], r8
    ret
.size memcpy, .-memcpy

# memset(rdi dst, esi byte, rdx len) -> dst.
.balign 64
.global memset
.type memset, @function
memset:
    mov r8, rdi
    movzx esi, sil
    movabs rax, 0x0101010101010101
    imul rax, rsi
    cmp rdx, 16
    jb 2f
    cmp rdx, 256
    jae 4f
    mov [rdi + rdx - 16], rax
    mov [rdi + rdx - 8], rax
1:  mov [rdi], rax
    mov [rdi + 8], rax
    add rdi, 16
    sub rdx, 16
    cmp rdx, 16
    jae 1b
    mov rax, r8
    ret
2:  cmp edx, 8
    jb 3f
    mov [rdi], rax
    mov [rdi + rdx - 8], rax
    mov rax, r8
    ret
3:  cmp edx, 4
    jb 5f
    mov [rdi], eax
    mov [rdi + rdx - 4], eax
    mov rax, r8
    ret
5:  test edx, edx
    jz 6f
    mov [rdi], al
    mov [rdi + rdx - 1], al
    shr edx, 1
    mov [rdi + rdx], al
6:  mov rax, r8
    ret
4:  mov [rdi + rdx - 8], rax
    mov rcx, rdx
    shr rcx, 3
    rep stosq
    mov rax, r8
    ret
.size memset, .-memset

# memcmp(rdi a, rsi b, rdx len) -> less than, equal to or greater than 0,
# and bcmp.
.balign 64
.global memcmp
.type memcmp, @function
.global bcmp
.type bcmp, @function
memcmp:
bcmp:
    sub rdx, 8
    jb 3f
1:  mov rax, [rdi]
    mov rcx, [rsi]
    cmp rax, rcx
    jne 2f
    add rdi, 8
    add rsi, 8
    sub rdx, 8                      # 8 less than what is left
    jae 1b
    cmp rdx, -8
    je 5f
    mov rax, [rdi + rdx]            # the last 8, some of them again
    mov rcx, [rsi + rdx]
    cmp rax, rcx
    je 5f
2:  bswap rax                       # the first byte counts most
    bswap rcx
    cmp rax, rcx
    sbb eax, eax                    # -1 if below, 0 if above
    or eax, 1
    ret
3:  add rdx, 8
    jz 5f
    cmp edx, 4
    jb 4f
    mov eax, [rdi]
    mov ecx, [rsi]
    cmp eax, ecx
    jne 2b
    mov eax, [rdi + rdx - 4]
    mov ecx, [rsi + rdx - 4]
    cmp eax, ecx
    jne 2b
5:  xor eax, eax
    ret
4:  movzx eax, byte ptr [rdi]
    movzx ecx, byte ptr [rsi]
    sub eax, ecx
    jne 6f
    inc rdi
    inc rsi
    dec edx
    jnz 4b
6:  ret
.size memcmp, .-memcmp

.popsection
