.extern x86_64_exception_entry

.macro push_registers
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
.endm

.macro pop_registers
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
.endm

.macro exception_stub name, vector
    .text
    .code64
    .global \name
\name:
    push_registers
    mov edi, \vector
    mov rsi, rsp
    lea rdx, [rsp + 15 * 8]
    xor ecx, ecx
    sub rsp, 8
    call x86_64_exception_entry
    add rsp, 8
    pop_registers
    iretq
.endm

.macro exception_stub_with_error_code name, vector
    .text
    .code64
    .global \name
\name:
    push_registers
    mov rcx, [rsp + 15 * 8]
    mov edi, \vector
    mov rsi, rsp
    lea rdx, [rsp + 16 * 8]
    call x86_64_exception_entry
    pop_registers
    add rsp, 8
    iretq
.endm

exception_stub exception_stub_nmi, 2
exception_stub exception_stub_breakpoint, 3
exception_stub exception_stub_invalid_opcode, 6
exception_stub_with_error_code exception_stub_double_fault, 8
exception_stub_with_error_code exception_stub_general_protection, 13
exception_stub_with_error_code exception_stub_page_fault, 14
