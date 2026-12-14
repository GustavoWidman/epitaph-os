.extern x86_64_trap
.extern x86_64_syscall

// Every entry builds a `TrapFrame`, from the lowest address: r15 to rax,
// orig_rax, vector, error code, then the rip, cs, rflags, rsp and ss of
// the interrupt frame. The offsets below count from the frame start.
.set FRAME_CS, 152
.set FRAME_GPRS, 15 * 8

.macro push_gprs
    push rax
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    push rbp
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15
.endm

.macro pop_gprs
    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rbp
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rax
.endm

// One 16-byte stub per vector. Each pushes a zero error code where the
// CPU pushes none, then its vector, and joins the common path.
.text
.code64
.balign 16
.global x86_64_trap_stubs
x86_64_trap_stubs:
.set trap_vector, 0
.rept 256
    .balign 16
    .if (trap_vector != 8) && (trap_vector != 10) && (trap_vector != 11) && (trap_vector != 12) && (trap_vector != 13) && (trap_vector != 14) && (trap_vector != 17) && (trap_vector != 21) && (trap_vector != 29) && (trap_vector != 30)
    push 0
    .endif
    .byte 0x68
    .long trap_vector
    jmp x86_64_trap_common
.set trap_vector, trap_vector + 1
.endr

x86_64_trap_common:
    sub rsp, 8
    test byte ptr [rsp + FRAME_CS - FRAME_GPRS], 3
    jz 1f
    swapgs
1:
    push_gprs
    mov qword ptr [rsp + FRAME_GPRS], -1
    mov rdi, rsp
    cld
    sub rsp, 8
    call x86_64_trap
    add rsp, 8
// Restores the frame at rsp and returns to whoever it came from.
.global x86_64_trap_return
x86_64_trap_return:
    pop_gprs
    test byte ptr [rsp + FRAME_CS - FRAME_GPRS], 3
    jz 2f
    swapgs
2:
    add rsp, 24
    iretq

// `syscall` leaves the user rip in rcx and rflags in r11 and masks
// interrupts through FMASK. The per-CPU block holds the stack switch.
.global x86_64_syscall_entry
x86_64_syscall_entry:
    swapgs
    mov qword ptr gs:[8], rsp
    mov rsp, qword ptr gs:[16]
    push 0x1b
    push qword ptr gs:[8]
    push r11
    push 0x23
    push rcx
    push 0
    push 0
    push rax
    push_gprs
    mov rdi, rsp
    cld
    sub rsp, 8
    call x86_64_syscall
    add rsp, 8
    test al, al
    jnz x86_64_trap_return
    pop_gprs
    mov rcx, qword ptr [rsp + 24]
    mov r11, qword ptr [rsp + 40]
    mov rsp, qword ptr [rsp + 48]
    swapgs
    sysretq

// x86_64_enter_user(frame: *const TrapFrame) -> !
.global x86_64_enter_user
x86_64_enter_user:
    mov rsp, rdi
    jmp x86_64_trap_return
