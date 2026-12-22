// The first code an application processor runs after its startup IPI, in
// real mode at CS:0 with CS = page >> 4. The kernel copies it to a page
// below 1 MiB and fills in the parameters at `OFF_CR3` onward. It enters
// protected mode, turns on PAE paging with the temporary root at `OFF_CR3`,
// which maps the low 2 MiB one to one and the kernel half as the kernel
// does, enters long mode, and jumps to the entry at `OFF_ENTRY` with the
// argument at `OFF_ARG` on the stack at `OFF_STACK`. Those are for the
// processor whose APIC ID is at `OFF_OWNER`. Any other stops.
//
// Everything is addressed relative to the start of the copy: in real mode
// through DS = CS, afterwards through EBX, which holds its physical address.
// The code and data sit at fixed offsets, set by `.org`.

.set GDT_CODE32, 0x08
.set GDT_DATA, 0x10
.set GDT_CODE64, 0x18
.set OFF_PROTECTED, 0x80
.set OFF_LONG, 0x100
.set OFF_GDT, 0x200
.set OFF_GDTR, 0x220
.set OFF_FAR32, 0x228
.set OFF_FAR64, 0x230
.set OFF_CR3, 0x240
.set OFF_STACK, 0x248
.set OFF_ARG, 0x250
.set OFF_ENTRY, 0x258
.set OFF_OWNER, 0x260

.section .text.ap_trampoline, "ax"
.code16
.balign 16
.global x86_64_ap_trampoline
x86_64_ap_trampoline:
    cli
    cld
    mov ax, cs
    mov ds, ax
    mov es, ax
    mov ss, ax
    xor ebx, ebx
    mov bx, ax
    shl ebx, 4
    mov eax, ebx
    add eax, OFF_GDT
    mov dword ptr [OFF_GDTR + 2], eax
    mov eax, ebx
    add eax, OFF_PROTECTED
    mov dword ptr [OFF_FAR32], eax
    .byte 0x66
    lgdt [OFF_GDTR]
    mov eax, cr0
    or eax, 1
    mov cr0, eax
    // jmp far dword [ap_far32]
    .byte 0x66, 0xff, 0x2e
    .word OFF_FAR32

.code32
.org OFF_PROTECTED
ap_protected:
    mov ax, GDT_DATA
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov eax, cr4
    or eax, 1 << 5
    mov cr4, eax
    mov eax, dword ptr [ebx + OFF_CR3]
    mov cr3, eax
    // EFER: long mode enable and no-execute enable.
    mov ecx, 0xc0000080
    rdmsr
    or eax, (1 << 8) | (1 << 11)
    wrmsr
    mov eax, cr0
    or eax, 1 << 31
    mov cr0, eax
    mov eax, ebx
    add eax, OFF_LONG
    mov dword ptr [ebx + OFF_FAR64], eax
    // jmp far dword [ebx + OFF_FAR64]
    .byte 0xff, 0xab
    .long OFF_FAR64

.code64
.org OFF_LONG
ap_long:
    mov ebx, ebx
    xor eax, eax
    mov ss, ax
    mov rsp, qword ptr [rbx + OFF_STACK]
    mov rdi, qword ptr [rbx + OFF_ARG]
    mov rbp, qword ptr [rbx + OFF_ENTRY]
    // The APIC ID, as `hardware_id` finds it. The owner is read after the
    // others: `prepare_cpu` clears it before it changes them.
    mov rsi, rbx
    xor eax, eax
    cpuid
    cmp eax, 0xb
    jb ap_initial_id
    mov eax, 0xb
    xor ecx, ecx
    cpuid
    test ebx, ebx
    jnz ap_has_id
ap_initial_id:
    mov eax, 1
    cpuid
    mov edx, ebx
    shr edx, 24
ap_has_id:
    cmp qword ptr [rsi + OFF_OWNER], rdx
    jne ap_stop
    mov rax, rbp
    xor ebp, ebp
    call rax
    ud2
ap_stop:
    hlt
    jmp ap_stop

.org OFF_GDT
ap_gdt:
    .quad 0
    .quad 0x00cf9a000000ffff
    .quad 0x00cf92000000ffff
    .quad 0x00af9a000000ffff
.org OFF_GDTR
    .word 4 * 8 - 1
    .long 0
.org OFF_FAR32
    .long 0
    .word GDT_CODE32
.org OFF_FAR64
    .long 0
    .word GDT_CODE64

.org OFF_CR3
.global x86_64_ap_params
x86_64_ap_params:
    .quad 0
    .quad 0
    .quad 0
    .quad 0
    .quad 0
.global x86_64_ap_trampoline_end
x86_64_ap_trampoline_end:
.text
