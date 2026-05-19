global _start
extern arch_entry

section .text
bits 64
_start:
    call arch_entry
.hang:
    hlt
    jmp .hang
