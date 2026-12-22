// The first code a CPU that PSCI `CPU_ON` started runs: at its physical
// address, at EL1 or EL2, with the MMU off and every exception masked. x0 holds
// the physical address of the boot parameters `prepare_cpu` wrote:
//
//   0 MAIR_EL1   8 TCR_EL1   16 TTBR0_EL1   24 TTBR1_EL1   32 SCTLR_EL1
//  40 stack top  48 argument  56 entry
//
// TTBR0_EL1 maps this page one to one, so turning the MMU on keeps it in
// place; the entry and the stack are kernel addresses under TTBR1_EL1.

.section .text.secondary, "ax"
.balign 4096
.global aarch64_secondary_start
aarch64_secondary_start:
    leave_el2
    ldp x1, x2, [x0, #0]
    msr mair_el1, x1
    msr tcr_el1, x2
    ldp x1, x2, [x0, #16]
    msr ttbr0_el1, x1
    msr ttbr1_el1, x2
    ldp x5, x2, [x0, #32]
    ldp x3, x4, [x0, #48]
    // TCR2_EL1, where the CPU has it, may have the tables mean something else.
    mrs x6, S3_0_C0_C7_3
    tst x6, #0xf
    b.eq 1f
    msr S3_0_C2_C0_3, xzr
1:  isb
    tlbi vmalle1
    dsb nsh
    isb
    msr sctlr_el1, x5
    isb
    msr spsel, #1
    mov sp, x2
    mov x0, x3
    br x4

// Leaves the kernel for another one, with x0 as above. The caller runs with
// the MMU on and maps this page one to one as well.
.global aarch64_leave_kernel
aarch64_leave_kernel:
    dsb sy
    mrs x1, sctlr_el1
    bic x1, x1, #1
    msr sctlr_el1, x1
    isb
    b aarch64_secondary_start
.global aarch64_secondary_end
aarch64_secondary_end:
.text
