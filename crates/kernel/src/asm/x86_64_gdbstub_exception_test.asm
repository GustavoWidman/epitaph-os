.text
.code64
.equ GDBSTUB_EXCEPTION_PAGE_FAULT_ADDR, 0xffff800000000000
.global gdbstub_exception_test_loop
.type gdbstub_exception_test_loop, @function
gdbstub_exception_test_loop:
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
