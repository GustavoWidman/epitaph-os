.text
.global gdbstub_exception_test_loop
.type gdbstub_exception_test_loop, %function
gdbstub_exception_test_loop:
    mov x0, #0x40000000
    bl gdbstub_exception_patch_point
    b gdbstub_exception_test_loop
.size gdbstub_exception_test_loop, .-gdbstub_exception_test_loop

.global gdbstub_exception_patch_point
.type gdbstub_exception_patch_point, %function
gdbstub_exception_patch_point:
    nop
    nop
    nop
    ret
.size gdbstub_exception_patch_point, .-gdbstub_exception_patch_point
