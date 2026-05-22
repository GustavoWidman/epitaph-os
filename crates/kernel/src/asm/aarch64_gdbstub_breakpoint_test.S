.text
.global gdbstub_breakpoint_test_loop
.type gdbstub_breakpoint_test_loop, %function
gdbstub_breakpoint_test_loop:
    bl gdbstub_breakpoint_patch_point
    b gdbstub_breakpoint_test_loop
.size gdbstub_breakpoint_test_loop, .-gdbstub_breakpoint_test_loop

.global gdbstub_breakpoint_patch_point
.type gdbstub_breakpoint_patch_point, %function
gdbstub_breakpoint_patch_point:
    nop
    ret
.size gdbstub_breakpoint_patch_point, .-gdbstub_breakpoint_patch_point
