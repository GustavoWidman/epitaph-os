.extern aarch64_current_el_sync_entry
.extern aarch64_unhandled_exception_entry

.macro save_exception_registers first, second, third
    mrs \first, ESR_EL1
    mrs \second, ELR_EL1
    mrs \third, FAR_EL1
.endm

.text
.balign 2048
.global aarch64_exception_vectors
.type aarch64_exception_vectors, %function
aarch64_exception_vectors:
    .balign 128
    save_exception_registers x0, x1, x2
    b aarch64_current_el_sync_entry
    .balign 128
    mov x0, #1
    save_exception_registers x1, x2, x3
    b aarch64_unhandled_exception_entry
    .balign 128
    mov x0, #2
    save_exception_registers x1, x2, x3
    b aarch64_unhandled_exception_entry
    .balign 128
    mov x0, #3
    save_exception_registers x1, x2, x3
    b aarch64_unhandled_exception_entry

    .balign 128
    save_exception_registers x0, x1, x2
    b aarch64_current_el_sync_entry
    .balign 128
    mov x0, #5
    save_exception_registers x1, x2, x3
    b aarch64_unhandled_exception_entry
    .balign 128
    mov x0, #6
    save_exception_registers x1, x2, x3
    b aarch64_unhandled_exception_entry
    .balign 128
    mov x0, #7
    save_exception_registers x1, x2, x3
    b aarch64_unhandled_exception_entry

    .balign 128
    mov x0, #8
    save_exception_registers x1, x2, x3
    b aarch64_unhandled_exception_entry
    .balign 128
    mov x0, #9
    save_exception_registers x1, x2, x3
    b aarch64_unhandled_exception_entry
    .balign 128
    mov x0, #10
    save_exception_registers x1, x2, x3
    b aarch64_unhandled_exception_entry
    .balign 128
    mov x0, #11
    save_exception_registers x1, x2, x3
    b aarch64_unhandled_exception_entry

    .balign 128
    mov x0, #12
    save_exception_registers x1, x2, x3
    b aarch64_unhandled_exception_entry
    .balign 128
    mov x0, #13
    save_exception_registers x1, x2, x3
    b aarch64_unhandled_exception_entry
    .balign 128
    mov x0, #14
    save_exception_registers x1, x2, x3
    b aarch64_unhandled_exception_entry
    .balign 128
    mov x0, #15
    save_exception_registers x1, x2, x3
    b aarch64_unhandled_exception_entry
.size aarch64_exception_vectors, .-aarch64_exception_vectors
