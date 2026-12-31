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

// Loads the GS base of the kernel. These exceptions may come before the `swapgs`
// of an entry from user mode, or after that of a return, so CS does not say
// whose base is loaded.
//
// With `CR4.FSGSBASE`, bit 16, a program may have written any base, also one of
// the kernel's. So the CPU's own comes from the top of its stack, \frame bytes
// above the saved registers, and RBX keeps the one that was loaded. Without it,
// the kernel's alone is in the upper half, and EBX keeps the upper half of the
// one that was loaded. The number is that of IA32_GS_BASE. R12 keeps CR4.
//
// The CPU may guess wrong about each jump and go on with the program's base.
.macro load_kernel_gs frame
    cld
    mov r12, cr4
    bt r12d, 16
    jc 1f
    mov ecx, 0xc0000101
    rdmsr
    mov ebx, edx
    test ebx, ebx
    js 2f
    swapgs
    jmp 2f
1:
    rdgsbase rbx
    mov rax, [rsp + 15 * 8 + \frame]
    wrgsbase rax
2:
    lfence
.endm

// NMIs, machine checks and double faults run on their own stacks; every other
// vector goes through x86_64_trap_stubs. Only an NMI returns.
.extern x86_64_nmi
.global x86_64_nmi_entry
x86_64_nmi_entry:
    push_registers
    load_kernel_gs 5 * 8
    call x86_64_nmi
    bt r12d, 16
    jc 3f
    test ebx, ebx
    js 4f
    swapgs
    jmp 4f
3:
    wrgsbase rbx
4:
    pop_registers
// As `clear_buffers` does, for the case that a program goes on.
.global x86_64_clear_after_nmi
x86_64_clear_after_nmi:
    verw word ptr [rip + x86_64_any_segment]
    iretq

.extern x86_64_machine_check
.global x86_64_machine_check_entry
x86_64_machine_check_entry:
    push_registers
    load_kernel_gs 5 * 8
    lea rdi, [rsp + 15 * 8]
    call x86_64_machine_check
    ud2

.global x86_64_double_fault_entry
x86_64_double_fault_entry:
    push_registers
    load_kernel_gs 6 * 8
    mov rcx, [rsp + 15 * 8]
    mov edi, 8
    mov rsi, rsp
    lea rdx, [rsp + 16 * 8]
    sub rsp, 8
    call x86_64_exception_entry
    ud2
