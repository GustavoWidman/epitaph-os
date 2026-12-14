# Architecture

Epitaph is a monolithic kernel for `x86_64` and `aarch64` that runs unmodified Linux binaries. Linux compatibility is the Unix story: busybox, coreutils, and anything nixpkgs builds for `x86_64-linux` or `aarch64-linux` should run without a recompile.

This page records the decisions every subsystem builds on. Change a decision here before you change the code that depends on it.

## Goals

1. Run static and dynamic Linux ELF binaries for both architectures.
2. Keep the user-visible ABI layer independent of the CPU the kernel runs on, so the same syscall code serves an `x86_64` process and an `aarch64` process.
3. Beat Linux on the paths we measure: syscall entry, `fork` and `exec`, page faults, pipes, and file metadata. Every speed claim comes from a benchmark that runs the same binary on Linux and on Epitaph in the same virtual machine.

Running Mach-O binaries is not a goal. A macOS binary needs `libSystem`, `dyld`, and Apple's frameworks, and Apple does not license those for redistribution.

## Personalities

A personality is one user ABI: a syscall number table, an argument register convention, flag encodings, structure layouts, a signal frame layout, and an ELF machine type. The `abi` crate defines two:

- `LinuxX86_64`: `EM_X86_64`, the `syscall_64.tbl` numbers, the `x86_64` `struct stat`, and `O_DIRECTORY = 0o200000`.
- `LinuxAarch64`: `EM_AARCH64`, the `asm-generic` numbers, the generic `struct stat`, and `O_DIRECTORY = 0o40000`.

Each process carries its personality. A syscall arrives as raw registers, the personality decodes it into a canonical `Sysno` and canonical argument types, the handler runs on canonical types only, and the personality encodes any structure the handler writes back. Legacy calls fold into their modern form at decode time: `x86_64` `open` becomes `openat(AT_FDCWD, ...)`, and `fork` becomes `clone(SIGCHLD)`.

Both personalities compile into every kernel. A process whose personality uses a different instruction set than the host CPU needs a binary translator, which does not exist yet. `execve` returns `ENOEXEC` for such a binary until it does. The translator will feed decoded syscalls into the same dispatcher, so it adds no second syscall implementation.

## Virtual memory layout

Both architectures use 4 KiB pages, four translation levels, and 48-bit virtual addresses. The kernel uses the same constants on both.

| Range | Use |
| --- | --- |
| `0x0000_0000_0000_0000` to `0x0000_7fff_ffff_ffff` | User space |
| `0xffff_8000_0000_0000` to `0xffff_bfff_ffff_ffff` | Direct map of all physical memory, `virt = phys + PHYS_OFFSET` |
| `0xffff_c000_0000_0000` to `0xffff_dfff_ffff_ffff` | Kernel dynamic mappings: kernel stacks with guard pages, device MMIO |
| `0xffff_ffff_8000_0000` to the top | Kernel image |

On `x86_64`, PML4 slots 256 to 511 belong to the kernel. The kernel allocates their next-level tables at boot and copies the 256 entries into every new address space, so later kernel mappings appear everywhere without a sync step. On `aarch64`, `TTBR1_EL1` holds the kernel tables and `TTBR0_EL1` holds the current process tables.

The loader builds the first tables. It maps the kernel image at its link address, maps the direct map, and keeps an identity map of low memory for the jump into the kernel. The kernel removes the identity map before it starts the first process.

## User address spaces

A user address space is a root table and an ordered map of VMAs. Each VMA covers whole pages with one protection, private or shared, and is either anonymous or backed by a memory object that supplies frames by page index, such as a tmpfs file. On `x86_64` the root is a PML4 whose slots 256 to 511 copy the kernel's; on `aarch64` it is a `TTBR0_EL1` table with user mappings only, all non-global under ASID 0, and a switch drops that ASID's TLB entries.

Pages appear on first touch. A read of untouched private anonymous memory maps one shared zero page read-only; a write maps a zeroed page. `fork` makes private pages read-only in both copies and adds a reference in `PageInfo`; a write fault copies a page that still has other owners and takes back write access to one that does not. A `PROT_NONE` page stays mapped for the kernel only, so it keeps its contents. The kernel copies to and from user memory by walking the address space's tables and going through the direct map, resolving faults on the way, so the address space need not be active.

| Address | Use |
| --- | --- |
| `0x0000_7fff_ffff_f000` | Top of the 8 MiB initial stack |
| 256 MiB below the stack top | `mmap` base: mappings placed anywhere go top-down from here |
| `0x5555_5555_4000` | Load address of a position-independent executable |
| Past the executable's last segment | Program break |

## Physical memory

A buddy allocator owns every usable frame. A `PageInfo` array, indexed by frame number, holds a reference count and flags for each frame. Copy-on-write, shared file mappings, and page cache pages all count references there. The kernel reaches any frame through the direct map, so it never maps a page only to touch it.

The kernel heap is a size-class slab allocator for small objects and the buddy allocator for large ones. Both hand out direct-map addresses.

## Kernel code and floating point

The kernel never uses floating point or SIMD registers. `x86_64` builds for `x86_64-unknown-none`, which is soft-float. `aarch64` builds for `aarch64-unknown-none-softfloat`. Because of that, a trap from user space saves only general registers. Each user task keeps a `UserContext` with its FPU and SIMD registers (`FXSAVE64` on `x86_64`; `q0` to `q31`, `FPSR`, and `FPCR` on `aarch64`) and its TLS pointer, and the scheduler saves and restores it on a context switch. While a task runs, the CPU registers hold the truth, so a syscall that reads or sets TLS goes to the register, not to the trap frame.

## CPUs, traps, and scheduling

Per-CPU data lives behind `GS` on `x86_64` (with `swapgs` on entry from user space) and `TPIDR_EL1` on `aarch64`. User TLS uses `FS` and `TPIDR_EL0`. In the kernel, `GS_BASE` holds the per-CPU block and `KERNEL_GS_BASE` holds the user value. The block starts with its own address at offset 0, a slot for the user stack pointer at offset 8, and the running task's kernel stack top at offset 16, so the entry assembly reaches them with fixed offsets.

The `x86_64` GDT is per CPU: kernel code `0x08`, kernel data `0x10`, user data `0x18`, user code `0x20`, and the TSS at `0x28`. `STAR[63:48]` is `0x10`, so `sysret` loads the user selectors. Double faults run on IST 1 and NMIs on IST 2.

User space enters the kernel through `syscall` on `x86_64` and `svc #0` on `aarch64`. Every entry from user space, whether a syscall, an exception, or an interrupt, builds one `TrapFrame` in a slot reserved at the top of the task's kernel stack. The architecture code exposes the frame through accessors for the instruction pointer, the stack pointer, the syscall number, six arguments, and the return value. On `x86_64` all 256 IDT vectors share one entry that pushes the same frame as `syscall`; a syscall returns with `sysret` unless the frame now holds state that only `iretq` restores, such as a non-canonical `rip`. On `aarch64` the lower-EL vectors save the frame and `SP_EL1` points at the stack top. The frame keeps a copy of the register that the return value overwrites, the syscall number in `orig_rax` and the first argument in `orig_x0`, so that a restarted syscall can recover it.

Before it returns to user space, the kernel disables interrupts and switches tasks while a reschedule is pending, so a slice that ends during a syscall or interrupt takes effect there. That return path is where signal delivery will rewrite the frame.

A user page fault goes to `AddressSpace::handle_fault`. When the fault does not resolve, or a user instruction raises any other exception, the kernel prints `Epitaph process killed pid=N signal=NAME ip=0x...` and ends the process as if killed by that signal. A fault in kernel code is still a kernel exception report.

The kernel does not preempt kernel code. A timer interrupt sets a reschedule flag, and the switch happens on the way back to user space or when a task blocks. That rule keeps locking simple: a spinlock that an interrupt handler also takes must disable interrupts, and every other lock may assume it is not interrupted by a task switch.

Each CPU has its own run queue. Tasks block on wait queues. A task runs only on its home CPU, so only that CPU pops its queue. Moving tasks between CPUs needs a handshake that keeps a task off a second CPU until the first has switched off its stack. Round-robin slices last 10 ms. The boot thread of each CPU becomes its idle task, which halts with interrupts enabled. Kernel stacks are 32 KiB in the kernel dynamic region, with an unmapped page on each side.

A wait queue re-checks its condition after it queues the task, so a wakeup that comes between the check and the sleep is not lost. A wakeup can also reach a task after it stopped waiting, so every waiter loops on its condition.

## Time and interrupts

The monotonic clock counts nanoseconds from the TSC on `x86_64` and from `CNTVCT_EL0` on `aarch64`. The kernel measures the TSC against PIT channel 2 at boot. The wall clock is the monotonic clock plus a base that the kernel reads once from the CMOS RTC or the PL031.

Each CPU has one one-shot timer: the local APIC timer on `x86_64` and the EL1 virtual timer on `aarch64`. It fires at the earlier of the next sleeper's deadline and the end of the current slice, and the slice counts only while another task waits to run. A CPU with nothing to wait for has no timer interrupt.

| `x86_64` vector | Source |
| --- | --- |
| `0x20` to `0x2f` | The legacy PIC, remapped and masked. Only its spurious IRQs 7 and 15 can arrive. |
| `0x30 + n` | I/O APIC input `n`. COM1 uses ISA IRQ 4 through any MADT override. |
| `0xf0` | Local APIC timer |
| `0xff` | Local APIC spurious interrupt |

On `aarch64` the GICv3 delivers INTID 27 for the virtual timer and INTID 33 for the PL011, which is SPI 1 on QEMU `virt`. The kernel finds the I/O APICs, the GIC distributor, and the GIC redistributors in the ACPI MADT.

## Processes

A task is one thread. A thread group is one process with one PID. A scheduler task that runs user code owns a `Thread`, which holds its TID, its `Process`, its signal mask and alternate stack, `clear_child_tid`, the robust list head, and its `UserContext`. The `Process` holds what every thread in the group shares and nothing can unshare: the PID, the parent, the process group and session, the credentials, the personality, the resource limits, and the exit status.

Each thread also points at `Resources`, the parts `clone` decides to share or copy: the address space (`Mm`), the file descriptor table, the filesystem context (root, working directory, umask), and the signal handler table. Each part is reference-counted on its own. `fork`, `vfork`, and `pthread_create` are all `clone`.

`execve` loads static and dynamic ELF files through the VFS. A dynamic file loads its `PT_INTERP` interpreter at a separate base. `#!` scripts run their interpreter, up to four levels deep. A successful `execve` gives the thread a new address space, closes close-on-exec descriptors, resets caught signals to their defaults, and rewrites the trap frame to the new entry point and stack.

At boot the kernel unpacks the initramfs into a tmpfs root, frees the initramfs frames, mounts devfs at `/dev`, and runs `/init` as PID 1 with descriptors 0, 1, and 2 open on `/dev/console`. If PID 1 exits, the kernel prints `Epitaph init exited status=N`, where `N` is the exit code, or 128 plus the signal number for a killed process.

The syscall entry asks the process personality to decode the number into a `Sysno`, and one handler per `Sysno` lives in a module for its area under `syscall/`. A syscall without a handler returns `ENOSYS` and prints `Epitaph syscall unimplemented <name>` the first time each name appears.

## Files

The VFS uses inodes, open file descriptions, and a mount table. The root filesystem is a tmpfs that the kernel fills from the initramfs, a `newc` cpio archive that the loader reads from the EFI system partition. devfs provides `/dev/console`, `/dev/tty`, `/dev/null`, `/dev/zero`, and `/dev/urandom`. procfs provides the `/proc` files that libc and busybox read.

The serial console is a tty with a line discipline: canonical mode, echo, and `^C`, `^Z`, and `^\` signals. The `tty` crate holds that state machine; the kernel feeds it from the UART receive interrupt, drains its transmit queue to the UART, and blocks readers on a wait queue. The console's foreground process group starts as PID 1's group so that an interactive shell's job control sees itself in the foreground.

`poll` and `ppoll` wait on one global generation counter that every source of readiness bumps. A waiter records the counter, checks its descriptors, and sleeps until the counter moves or its deadline passes, which is simple and correct while few tasks poll.

## Hardware discovery

Both architectures discover hardware through ACPI, which OVMF and AAVMF provide. The loader passes the RSDP address. `x86_64` uses the local APIC timer, the I/O APIC, and a 16550 UART. `aarch64` uses GICv3, the generic timer, and a PL011 UART.

## Tests

`cargo xtask test` boots QEMU for both architectures and reads one result per test from the serial console, in the record protocol of [testing.md](testing.md). Kernel tests run in one boot of the `ktest` kernel. Userspace tests run under the nixpkgs Linux kernel first and then under Epitaph, so a test proves what Linux does before Epitaph has to match it. Tests check behavior that a user can see: the kernel boots, a program runs, a shell pipeline prints the right line. Pure crates, such as `abi`, also have host unit tests through `cargo test`.
