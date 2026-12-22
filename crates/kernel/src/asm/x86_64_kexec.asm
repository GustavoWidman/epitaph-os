// The last code of a kernel that starts another one. It runs at its physical
// address, which the old tables and the new ones map one to one, with
// interrupts masked:
//
//   rdi  the boot information, for the next kernel
//   rsi  the next kernel's entry
//   rdx  its root table
//   rcx  CR4 without global pages and address space tags
//
// Both kernels are linked at the same address and map it with global entries.
// Turning those off drops them from the TLB, and loading CR3 drops the rest.

.section .text.kexec, "ax"
.code64
.balign 4096
.global x86_64_leave_kernel
x86_64_leave_kernel:
    mov cr4, rcx
    mov cr3, rdx
    jmp rsi
.text
