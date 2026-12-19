// The exception tests stop the machine through QEMU's gdbstub, write a
// faulting instruction over the start of `gdbstub_exception_patch_point`,
// set `gdbstub_exception_armed` and let the machine go on. The loop calls
// the patch point only once it is armed, so no CPU is inside it while it
// changes.

.text
.global gdbstub_exception_test_loop
.type gdbstub_exception_test_loop, %function
gdbstub_exception_test_loop:
    adrp x1, gdbstub_exception_armed
    ldrb w1, [x1, :lo12:gdbstub_exception_armed]
    cbz w1, gdbstub_exception_test_loop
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

.pushsection .data
.global gdbstub_exception_armed
.type gdbstub_exception_armed, %object
gdbstub_exception_armed:
    .byte 0
.size gdbstub_exception_armed, .-gdbstub_exception_armed
.popsection
