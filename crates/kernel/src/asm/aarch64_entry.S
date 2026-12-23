.global _start
.extern kernel_main

.text
_start:
    msr spsel, #1
    adrp x1, boot_stack_top
    add x1, x1, :lo12:boot_stack_top
    mov sp, x1
    bl kernel_main
1:
    wfe
    b 1b

.section .bss.boot_stack, "aw", %nobits
.balign 16
boot_stack:
    .skip 65536
boot_stack_top:

// Assembly that names no section may follow in the same codegen unit.
.text
