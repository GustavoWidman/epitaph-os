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

// Loads the kernel's GS base, and leaves its upper half as it was in EBX. These
// exceptions may come before the `swapgs` of an entry from user mode, or after
// that of a return, so whose GS base is loaded says more than CS. The kernel's
// alone is in the upper half: a program cannot write its own, as `CR4.FSGSBASE`
// is clear on every CPU (see `control.rs`). The number is that of IA32_GS_BASE.
.macro load_kernel_gs
    cld
    mov ecx, 0xc0000101
    rdmsr
    mov ebx, edx
    test ebx, ebx
    js 1f
    swapgs
1:
    lfence
.endm

// NMIs, machine checks and double faults run on their own stacks; every other
// vector goes through x86_64_trap_stubs. Only an NMI returns.
.extern x86_64_nmi
.global x86_64_nmi_entry
x86_64_nmi_entry:
    push_registers
    load_kernel_gs
    call x86_64_nmi
    test ebx, ebx
    js 2f
    swapgs
2:
    pop_registers
    iretq

.extern x86_64_machine_check
.global x86_64_machine_check_entry
x86_64_machine_check_entry:
    push_registers
    load_kernel_gs
    lea rdi, [rsp + 15 * 8]
    call x86_64_machine_check
    ud2

.global x86_64_double_fault_entry
x86_64_double_fault_entry:
    push_registers
    load_kernel_gs
    mov rcx, [rsp + 15 * 8]
    mov edi, 8
    mov rsi, rsp
    lea rdx, [rsp + 16 * 8]
    sub rsp, 8
    call x86_64_exception_entry
    ud2
