.extern x86_64_trap
.extern x86_64_syscall

// Every entry builds a `TrapFrame`, from the lowest address: r15 to rax,
// orig_rax, vector, error code, then the rip, cs, rflags, rsp and ss of
// the interrupt frame. The offsets below count from the frame start.
.set FRAME_RIP, 144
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

// Clears what the kernel left in the buffers of the core, just before a program
// goes on. Only the form with a memory operand does. It changes ZF. A CPU that
// need not or cannot has the 7 bytes at \name replaced when the kernel starts.
.macro clear_buffers name
    .global \name
\name:
    verw word ptr [rip + x86_64_any_segment]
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

// Which segment `verw` looks at makes no difference, but one of data is fastest.
.balign 64
.global x86_64_any_segment
x86_64_any_segment:
    .word 0x10
.balign 64

x86_64_trap_common:
    sub rsp, 8
    test byte ptr [rsp + FRAME_CS - FRAME_GPRS], 3
    jnz x86_64_trap_swap
// The `iretq` to user mode faults in the kernel, with the program's GS base.
    push rax
    lea rax, [rip + x86_64_iretq_to_user]
    cmp rax, [rsp + 8 + FRAME_RIP - FRAME_GPRS]
    pop rax
    jne x86_64_trap_fence
x86_64_trap_swap:
    swapgs
// The CPU may guess wrong about the jump and use the GS base of the program.
x86_64_trap_fence:
    lfence
x86_64_trap_save:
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
    add rsp, 24
    clear_buffers x86_64_clear_before_iretq
x86_64_iretq_to_user:
    iretq
2:
    add rsp, 24
    iretq

// A debug exception has a stack of its own. After a `mov ss`, a hit of a
// breakpoint waits for the next instruction, and behind a `syscall` that is
// the kernel's first, which still has the user's stack and GS base.
.global x86_64_debug_entry
x86_64_debug_entry:
    test byte ptr [rsp + 8], 3
    jnz 3f
// One from the kernel: that, or a watchpoint on user memory that the kernel
// copied. No signal comes of either. DR6 goes back to its first state.
    push rax
    mov eax, 0xffff0ff0
    mov dr6, rax
    pop rax
    and qword ptr [rsp + 16], ~0x100
    iretq
// One from user space goes on from the task's stack, like any other trap.
3:
    swapgs
    lfence
    push rax
    push rbx
    mov rax, rsp
    mov rsp, qword ptr gs:[16]
    push qword ptr [rax + 48]
    push qword ptr [rax + 40]
    push qword ptr [rax + 32]
    push qword ptr [rax + 24]
    push qword ptr [rax + 16]
    push 0
    push 1
    mov rbx, qword ptr [rax]
    mov rax, qword ptr [rax + 8]
    sub rsp, 8
    jmp x86_64_trap_save

// `syscall` leaves the user rip in rcx and rflags in r11 and masks
// interrupts through FMASK. The per-CPU block holds the stack switch.
.global x86_64_syscall_entry
x86_64_syscall_entry:
    swapgs
    mov qword ptr gs:[8], rsp
    mov rsp, qword ptr gs:[16]
    push 0x2b
    push qword ptr gs:[8]
    push r11
    push 0x33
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
    clear_buffers x86_64_clear_before_sysretq
    sysretq

// x86_64_enter_user(frame: *const TrapFrame) -> !
.global x86_64_enter_user
x86_64_enter_user:
    mov rsp, rdi
    jmp x86_64_trap_return
