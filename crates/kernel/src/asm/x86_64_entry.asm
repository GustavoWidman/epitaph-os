.global _start
.extern kernel_main

.text
.code64
_start:
    lea rsp, [rip + boot_stack_top]
    xor ebp, ebp
    call kernel_main
1:
    hlt
    jmp 1b

.section .bss.boot_stack, "aw", @nobits
.balign 16
boot_stack:
    .skip 65536
boot_stack_top:

// Assembly that names no section may follow in the same codegen unit.
.text
