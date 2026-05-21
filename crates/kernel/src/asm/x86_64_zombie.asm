.extern zombie_breakpoint_entry

.section .text.zombie_exec,"ax",@progbits
.global zombie_exec_scratch
zombie_exec_scratch:
    .space 257, 0x90

.text
.code64
.global zombie_breakpoint_stub
zombie_breakpoint_stub:
    push rax
    push rcx
    push rdx
    push rbx
    push rbp
    push rsi
    push rdi
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15
    mov rdi, rsp
    lea rsi, [rsp + 15 * 8]
    sub rsp, 8
    call zombie_breakpoint_entry
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rbp
    pop rbx
    pop rdx
    pop rcx
    pop rax
    iretq

.global zombie_exec_invoke
zombie_exec_invoke:
    sub rsp, 8
    call rdi
    add rsp, 8
    ret

.global zombie_exec_recovery
zombie_exec_recovery:
    add rsp, 16
    ret
