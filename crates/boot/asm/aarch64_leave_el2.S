// leave_el2: goes on at EL1 with the MMU off, on a CPU that the firmware
// starts at EL2, as it does where there may be a hypervisor. Does nothing at
// EL1. Every exception is masked before, and the code runs at its physical
// address. Changes x8 and the flags alone.
//
// From here on nothing goes to EL2 but a hypervisor call, which nobody makes.
.macro leave_el2
    mrs x8, CurrentEL
    cmp x8, #(2 << 2)
    b.ne .Lat_el1_\@
    mrs x8, sctlr_el2
    bic x8, x8, #1
    msr sctlr_el2, x8
    isb
    // EL1 has 64 bits, and pointer authentication and memory tags of its own.
    movz x8, #0x8000, lsl #16
    movk x8, #0x0300, lsl #32
    movk x8, #0x0100, lsl #48
    msr hcr_el2, x8
    isb
    // The counters and timers are EL1's, and the virtual one is no other.
    mov x8, #3
    msr cnthctl_el2, x8
    msr cntvoff_el2, xzr
    // EL1 reads the CPU's own identity.
    mrs x8, midr_el1
    msr vpidr_el2, x8
    mrs x8, mpidr_el1
    msr vmpidr_el2, x8
    // No traps for floating point or for system registers, and no second
    // stage of translation.
    mov x8, #0x33ff
    msr cptr_el2, x8
    msr hstr_el2, xzr
    msr vttbr_el2, xzr
    // No traps for debugging, and all performance counters, if there are any
    // that are Arm's.
    mrs x8, id_aa64dfr0_el1
    ubfx x8, x8, #8, #4
    sub x8, x8, #1
    cmp x8, #14
    mov x8, xzr
    b.hs .Lno_counters_\@
    mrs x8, pmcr_el0
    ubfx x8, x8, #11, #5
.Lno_counters_\@:
    msr mdcr_el2, x8
    // The GIC's registers of EL1: ICC_SRE_EL2 lets them through, and
    // ICH_HCR_EL2 traps none.
    mrs x8, id_aa64pfr0_el1
    ubfx x8, x8, #24, #4
    cbz x8, .Lno_gic_\@
    mrs x8, S3_4_C12_C9_5
    orr x8, x8, #(1 << 0)
    orr x8, x8, #(1 << 3)
    msr S3_4_C12_C9_5, x8
    isb
    msr S3_4_C12_C11_0, xzr
.Lno_gic_\@:
    // The fine-grained traps: HFGRTR_EL2, HFGWTR_EL2, HFGITR_EL2,
    // HDFGRTR_EL2 and HDFGWTR_EL2.
    mrs x8, id_aa64mmfr0_el1
    ubfx x8, x8, #56, #4
    cbz x8, .Lno_fine_traps_\@
    msr S3_4_C1_C1_4, xzr
    msr S3_4_C1_C1_5, xzr
    msr S3_4_C1_C1_6, xzr
    msr S3_4_C3_C1_4, xzr
    msr S3_4_C3_C1_5, xzr
.Lno_fine_traps_\@:
    // HCRX_EL2 lets programs have the instructions that copy memory.
    mrs x8, id_aa64mmfr1_el1
    ubfx x8, x8, #40, #4
    cbz x8, .Lno_more_\@
    mov x8, #(1 << 11)
    msr S3_4_C1_C2_2, x8
.Lno_more_\@:
    // SCTLR_EL1: the bits that are to be 1, instruction caches, and stack
    // pointers that have to be aligned.
    movz x8, #0x1818
    movk x8, #0x30d0, lsl #16
    msr sctlr_el1, x8
    // EL1 with a stack pointer of its own and every exception masked.
    mov x8, #0x3c5
    msr spsr_el2, x8
    adr x8, .Lat_el1_\@
    msr elr_el2, x8
    eret
.Lat_el1_\@:
.endm
