// The x86_64 vDSO: what glibc and musl look up under LINUX_2.6. The clocks
// read the TSC and turn it into nanoseconds with the kernel's own base and
// rate from the data page, under its sequence counter; a clock they do not
// serve goes to the system call. getrandom is described at its code.

.set VDSO_MACHINE, 62                       // EM_X86_64
.set VDSO_VERSION_HASH, 0x03ae75f6          // elf_hash("LINUX_2.6")
.macro vdso_version_name
    .asciz "LINUX_2.6"
.endm
.macro vdso_each_symbol op
    \op __vdso_clock_gettime, vdso_clock_gettime
    \op __vdso_gettimeofday, vdso_gettimeofday
    \op __vdso_time, vdso_time
    \op __vdso_clock_getres, vdso_clock_getres
    \op __vdso_getcpu, vdso_getcpu
    \op __vdso_getrandom, vdso_getrandom
.endm
