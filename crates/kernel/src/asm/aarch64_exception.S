.extern aarch64_current_el_sync_entry
.extern aarch64_unhandled_exception_entry
.extern aarch64_irq_entry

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
    b aarch64_irq_from_kernel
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

// An IRQ taken at EL1 on SP_EL1. Saves what the call may clobber, plus
// ELR and SPSR.
aarch64_irq_from_kernel:
    sub sp, sp, #176
    stp x0, x1, [sp, #0]
    stp x2, x3, [sp, #16]
    stp x4, x5, [sp, #32]
    stp x6, x7, [sp, #48]
    stp x8, x9, [sp, #64]
    stp x10, x11, [sp, #80]
    stp x12, x13, [sp, #96]
    stp x14, x15, [sp, #112]
    stp x16, x17, [sp, #128]
    stp x18, x30, [sp, #144]
    mrs x0, elr_el1
    mrs x1, spsr_el1
    stp x0, x1, [sp, #160]
    bl aarch64_irq_entry
    ldp x0, x1, [sp, #160]
    msr elr_el1, x0
    msr spsr_el1, x1
    ldp x18, x30, [sp, #144]
    ldp x16, x17, [sp, #128]
    ldp x14, x15, [sp, #112]
    ldp x12, x13, [sp, #96]
    ldp x10, x11, [sp, #80]
    ldp x8, x9, [sp, #64]
    ldp x6, x7, [sp, #48]
    ldp x4, x5, [sp, #32]
    ldp x2, x3, [sp, #16]
    ldp x0, x1, [sp, #0]
    add sp, sp, #176
    eret
