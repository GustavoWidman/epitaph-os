// The exception tests stop the machine through QEMU's gdbstub, write a
// faulting instruction over the start of `gdbstub_exception_patch_point`,
// set `gdbstub_exception_armed` and let the machine go on.
//
// The loop calls the patch point only once it is armed. A CPU that ran the
// NOPs before could be stopped between two of them, and resume in the
// middle of the instruction written over them: after the first NOP, the
// second byte of `ud2` or of `mov eax, [rax]` starts an instruction whose
// memory operand is `[rax + 0x90909090]`.

.text
.code64
.equ GDBSTUB_EXCEPTION_PAGE_FAULT_ADDR, 0x100000
.global gdbstub_exception_test_loop
.type gdbstub_exception_test_loop, @function
gdbstub_exception_test_loop:
    pause
    cmp byte ptr [rip + gdbstub_exception_armed], 0
    je gdbstub_exception_test_loop
    movabs rax, GDBSTUB_EXCEPTION_PAGE_FAULT_ADDR
    call gdbstub_exception_patch_point
    jmp gdbstub_exception_test_loop
.size gdbstub_exception_test_loop, .-gdbstub_exception_test_loop

.global gdbstub_exception_patch_point
.type gdbstub_exception_patch_point, @function
gdbstub_exception_patch_point:
    nop
    nop
    nop
    nop
    nop
    nop
    nop
    nop
    nop
    nop
    nop
    nop
    nop
    nop
    nop
    ret
.size gdbstub_exception_patch_point, .-gdbstub_exception_patch_point

.pushsection .data
.global gdbstub_exception_armed
.type gdbstub_exception_armed, @object
gdbstub_exception_armed:
    .byte 0
.size gdbstub_exception_armed, .-gdbstub_exception_armed
.popsection
