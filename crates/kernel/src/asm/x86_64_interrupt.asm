.extern x86_64_irq_entry

// One 16-byte stub per vector from 32 to 255; each pushes its vector and
// joins the common path.
.text
.code64
.balign 16
.global x86_64_irq_stubs
x86_64_irq_stubs:
.set irq_vector, 32
.rept 224
    .balign 16
    .byte 0x68
    .long irq_vector
    jmp x86_64_irq_common
.set irq_vector, irq_vector + 1
.endr

// Stack on arrival: vector, rip, cs, rflags, rsp, ss. An interrupt from
// user space swaps GS in and out.
x86_64_irq_common:
    test byte ptr [rsp + 16], 3
    jz 1f
    swapgs
1:
    push rax
    push rcx
    push rdx
    push rsi
    push rdi
    push r8
    push r9
    push r10
    push r11
    movzx edi, byte ptr [rsp + 9 * 8]
    cld
    sub rsp, 8
    call x86_64_irq_entry
    add rsp, 8
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rax
    test byte ptr [rsp + 16], 3
    jz 2f
    swapgs
2:
    add rsp, 8
    iretq
