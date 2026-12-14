.text

// aarch64_switch_context(save: *mut usize, next: usize)
.global aarch64_switch_context
aarch64_switch_context:
    sub sp, sp, #96
    stp x19, x20, [sp, #0]
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp x25, x26, [sp, #48]
    stp x27, x28, [sp, #64]
    stp x29, x30, [sp, #80]
    mov x9, sp
    str x9, [x0]
    mov sp, x1
    ldp x19, x20, [sp, #0]
    ldp x21, x22, [sp, #16]
    ldp x23, x24, [sp, #32]
    ldp x25, x26, [sp, #48]
    ldp x27, x28, [sp, #64]
    ldp x29, x30, [sp, #80]
    add sp, sp, #96
    ret

// The first return of a new task: `initial_frame` left the entry in x19
// and its argument in x20.
.global aarch64_task_trampoline
aarch64_task_trampoline:
    mov x0, x20
    blr x19
    brk #0
