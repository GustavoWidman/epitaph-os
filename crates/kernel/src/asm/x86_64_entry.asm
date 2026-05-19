.global _start
.extern arch_entry

.text
.code64
_start:
    call arch_entry
1:
    hlt
    jmp 1b
