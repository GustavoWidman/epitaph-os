// The aarch64 vDSO: what glibc and musl look up under LINUX_2.6.39, and
// the instructions a signal handler without SA_RESTORER returns through.
// The clocks read CNTVCT_EL0 and turn it into nanoseconds with the
// kernel's own base and rate from the data page, under its sequence
// counter; a clock they do not serve goes to the system call. getrandom is
// described at its code.

.set VDSO_MACHINE, 183                      // EM_AARCH64
.set VDSO_VERSION_HASH, 0x075fcb89          // elf_hash("LINUX_2.6.39")
.macro vdso_version_name
    .asciz "LINUX_2.6.39"
.endm
.macro vdso_each_symbol op
    \op __kernel_clock_gettime, vdso_clock_gettime
    \op __kernel_gettimeofday, vdso_gettimeofday
    \op __kernel_clock_getres, vdso_clock_getres
    \op __kernel_rt_sigreturn, vdso_rt_sigreturn
    \op __kernel_getrandom, vdso_getrandom
.endm
