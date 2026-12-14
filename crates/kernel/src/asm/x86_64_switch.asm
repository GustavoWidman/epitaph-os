.text
.code64

// x86_64_switch_context(save: *mut usize, next: usize)
.global x86_64_switch_context
x86_64_switch_context:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov [rdi], rsp
    mov rsp, rsi
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

// The first return of a new task: `initial_frame` left the entry in rbx
// and its argument in r12.
.global x86_64_task_trampoline
x86_64_task_trampoline:
    mov rdi, r12
    call rbx
    ud2
