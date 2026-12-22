.arch_extension fp
.arch_extension simd
.extern aarch64_current_el_sync_entry
.extern aarch64_kernel_sync_entry
.extern aarch64_stack_overflow_entry
.extern aarch64_unhandled_exception_entry
.extern aarch64_irq_entry
.extern aarch64_el0_sync_entry
.extern aarch64_el0_irq_entry

// The `TrapFrame` of an entry from EL0: x0 to x30, sp, pc, pstate, then
// orig_x0 and a spare word that keep it 16-byte aligned.
.set EL0_FRAME_SIZE, 304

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
    b aarch64_kernel_sync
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
    b aarch64_el0_sync
    .balign 128
    b aarch64_el0_irq
    .balign 128
    b aarch64_el0_irq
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
    mov x0, sp
    mov x1, x29
    bl aarch64_irq_entry
aarch64_return_to_el1:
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

// A synchronous exception taken at EL1 on SP_EL1. Saves what the call may
// clobber, plus ELR and SPSR, in the layout of `uaccess::KernelFrame`, so
// that a fault in a user-access routine can resume at its fixup.
//
// A stack that ran into the unmapped page below it cannot take the frame,
// and storing there would raise the same exception without end, so the
// address translation instruction asks first. SP_EL0 is free to hold x0
// meanwhile: the user's is in the `TrapFrame`.
aarch64_kernel_sync:
    msr sp_el0, x0
    sub x0, sp, #176
    at s1e1w, x0
    isb
    mrs x0, par_el1
    tbnz x0, #0, aarch64_stack_overflow
    mrs x0, sp_el0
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
    mov x0, sp
    bl aarch64_kernel_sync_entry
    b aarch64_return_to_el1

// Reports an overflow from a stack all CPUs share. The first to get here
// has it, and any other stops.
aarch64_stack_overflow:
    adrp x1, overflow_stack_taken
    add x1, x1, :lo12:overflow_stack_taken
    mov w2, #1
1:  ldaxr w0, [x1]
    cbnz w0, 2f
    stxr w0, w2, [x1]
    cbnz w0, 1b
    mov x0, sp
    mov x1, x30
    mrs x2, elr_el1
    adrp x3, overflow_stack_top
    add x3, x3, :lo12:overflow_stack_top
    mov sp, x3
    bl aarch64_stack_overflow_entry
2:  wfe
    b 2b

.section .bss.overflow_stack, "aw", %nobits
.balign 16
.skip 16384
overflow_stack_top:
overflow_stack_taken:
    .skip 4
.text

// An exception from EL0 lands on SP_EL1, the top of the task's kernel
// stack, and saves the whole user register file there.
.macro el0_entry handler
    sub sp, sp, #EL0_FRAME_SIZE
    stp x0, x1, [sp, #0]
    stp x2, x3, [sp, #16]
    stp x4, x5, [sp, #32]
    stp x6, x7, [sp, #48]
    stp x8, x9, [sp, #64]
    stp x10, x11, [sp, #80]
    stp x12, x13, [sp, #96]
    stp x14, x15, [sp, #112]
    stp x16, x17, [sp, #128]
    stp x18, x19, [sp, #144]
    stp x20, x21, [sp, #160]
    stp x22, x23, [sp, #176]
    stp x24, x25, [sp, #192]
    stp x26, x27, [sp, #208]
    stp x28, x29, [sp, #224]
    mrs x0, sp_el0
    stp x30, x0, [sp, #240]
    mrs x0, elr_el1
    mrs x1, spsr_el1
    stp x0, x1, [sp, #256]
    mov x0, sp
    bl \handler
    b aarch64_return_to_el0
.endm

aarch64_el0_sync:
    el0_entry aarch64_el0_sync_entry

aarch64_el0_irq:
    el0_entry aarch64_el0_irq_entry

// Restores the frame at sp and returns to EL0, leaving SP_EL1 at the top
// of the kernel stack for the next entry.
.global aarch64_return_to_el0
aarch64_return_to_el0:
    ldp x0, x1, [sp, #256]
    msr elr_el1, x0
    msr spsr_el1, x1
    ldp x30, x0, [sp, #240]
    msr sp_el0, x0
    ldp x28, x29, [sp, #224]
    ldp x26, x27, [sp, #208]
    ldp x24, x25, [sp, #192]
    ldp x22, x23, [sp, #176]
    ldp x20, x21, [sp, #160]
    ldp x18, x19, [sp, #144]
    ldp x16, x17, [sp, #128]
    ldp x14, x15, [sp, #112]
    ldp x12, x13, [sp, #96]
    ldp x10, x11, [sp, #80]
    ldp x8, x9, [sp, #64]
    ldp x6, x7, [sp, #48]
    ldp x4, x5, [sp, #32]
    ldp x2, x3, [sp, #16]
    ldp x0, x1, [sp, #0]
    add sp, sp, #EL0_FRAME_SIZE
    eret

// aarch64_enter_user(frame: *const TrapFrame) -> !
.global aarch64_enter_user
aarch64_enter_user:
    mov sp, x0
    b aarch64_return_to_el0

// aarch64_fpsimd_save(state: *mut [u128; 32] followed by fpsr, fpcr)
.global aarch64_fpsimd_save
aarch64_fpsimd_save:
    stp q0, q1, [x0, #0]
    stp q2, q3, [x0, #32]
    stp q4, q5, [x0, #64]
    stp q6, q7, [x0, #96]
    stp q8, q9, [x0, #128]
    stp q10, q11, [x0, #160]
    stp q12, q13, [x0, #192]
    stp q14, q15, [x0, #224]
    stp q16, q17, [x0, #256]
    stp q18, q19, [x0, #288]
    stp q20, q21, [x0, #320]
    stp q22, q23, [x0, #352]
    stp q24, q25, [x0, #384]
    stp q26, q27, [x0, #416]
    stp q28, q29, [x0, #448]
    stp q30, q31, [x0, #480]
    mrs x1, fpsr
    mrs x2, fpcr
    add x0, x0, #512
    stp x1, x2, [x0]
    ret

// aarch64_fpsimd_restore(state: *const ...)
.global aarch64_fpsimd_restore
aarch64_fpsimd_restore:
    ldp q0, q1, [x0, #0]
    ldp q2, q3, [x0, #32]
    ldp q4, q5, [x0, #64]
    ldp q6, q7, [x0, #96]
    ldp q8, q9, [x0, #128]
    ldp q10, q11, [x0, #160]
    ldp q12, q13, [x0, #192]
    ldp q14, q15, [x0, #224]
    ldp q16, q17, [x0, #256]
    ldp q18, q19, [x0, #288]
    ldp q20, q21, [x0, #320]
    ldp q22, q23, [x0, #352]
    ldp q24, q25, [x0, #384]
    ldp q26, q27, [x0, #416]
    ldp q28, q29, [x0, #448]
    ldp q30, q31, [x0, #480]
    add x0, x0, #512
    ldp x1, x2, [x0]
    msr fpsr, x1
    msr fpcr, x2
    ret
