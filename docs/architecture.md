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

A tmpfs file keeps its data in pages that are frames of their own, so its pages are its page cache: `read`, `write` and mappings all reach the same frames. A file-backed VMA asks the file for the frame of each page it faults on; the file hands it out with a new reference in `PageInfo`, so a page outlives its file while a mapping holds it. A shared mapping maps the file's own page, and its stores are the file's data at once; `msync` has nothing to write back. A private mapping maps the page read-only and copies it on the first write. A read fault also maps the file's other present pages in the same aligned 16-page group, read-only for a private mapping, which saves a fault per page when a program walks its libraries. Truncating a file unmaps its pages past the new end from every address space that maps it, so a later touch there raises `SIGBUS`, as on Linux. `mremap` shrinks a mapping in place, grows it in place when the pages after it are free, or moves its page table entries with their references to a new range.

| Address | Use |
| --- | --- |
| `0x0000_7fff_ffff_f000` | Top of the 8 MiB initial stack |
| 256 MiB below the stack top | `mmap` base: mappings placed anywhere go top-down from here |
| `0x5555_5555_4000` | Load address of a position-independent executable |
| Past the executable's last segment | Program break |

## Physical memory

A buddy allocator owns every usable frame. Frames the firmware or the loader ran code from are zeroed before they join it: an emulator such as QEMU keeps its translations of a page's old code, and until all of them are gone every store to the page takes its self-modifying-code path. A `PageInfo` array, indexed by frame number, holds a reference count and flags for each frame. Copy-on-write, shared file mappings, and page cache pages all count references there. The kernel reaches any frame through the direct map, so it never maps a page only to touch it.

The kernel heap is a size-class slab allocator for small objects and the buddy allocator for large ones. Both hand out direct-map addresses.

Each CPU keeps a cache of up to 64 free single frames and, for each slab size class, a magazine of up to 32 free objects, which it uses with interrupts masked and without a lock. An empty cache refills half of itself from the shared allocator under its lock, and a full one gives half back, so a CPU takes the shared lock once per many allocations. Cached frames count as free. A caller that compares free memory exactly, as the kernel tests do, first has every CPU empty its caches through the reschedule IPI.

## Kernel code and floating point

The kernel never uses floating point or SIMD registers. `x86_64` builds for `x86_64-unknown-none`, which is soft-float. `aarch64` builds for `aarch64-unknown-none-softfloat`. Because of that, a trap from user space saves only general registers. Each user task keeps a `UserContext` with its FPU and SIMD registers (`FXSAVE64` on `x86_64`; `q0` to `q31`, `FPSR`, and `FPCR` on `aarch64`) and its TLS pointer, and the scheduler saves and restores it on a context switch. While a task runs, the CPU registers hold the truth, so a syscall that reads or sets TLS goes to the register, not to the trap frame.

## CPUs, traps, and scheduling

Per-CPU data lives behind `GS` on `x86_64` (with `swapgs` on entry from user space) and `TPIDR_EL1` on `aarch64`. User TLS uses `FS` and `TPIDR_EL0`. In the kernel, `GS_BASE` holds the per-CPU block and `KERNEL_GS_BASE` holds the user value. The block starts with its own address at offset 0, a slot for the user stack pointer at offset 8, and the running task's kernel stack top at offset 16, so the entry assembly reaches them with fixed offsets.

The `x86_64` GDT is per CPU: kernel code `0x08`, kernel data `0x10`, user data `0x18`, user code `0x20`, and the TSS at `0x28`. `STAR[63:48]` is `0x10`, so `sysret` loads the user selectors. Double faults run on IST 1 and NMIs on IST 2.

User space enters the kernel through `syscall` on `x86_64` and `svc #0` on `aarch64`. Every entry from user space, whether a syscall, an exception, or an interrupt, builds one `TrapFrame` in a slot reserved at the top of the task's kernel stack. The architecture code exposes the frame through accessors for the instruction pointer, the stack pointer, the syscall number, six arguments, and the return value. On `x86_64` all 256 IDT vectors share one entry that pushes the same frame as `syscall`; a syscall returns with `sysret` unless the frame now holds state that only `iretq` restores, such as a non-canonical `rip`. On `aarch64` the lower-EL vectors save the frame and `SP_EL1` points at the stack top. The frame keeps a copy of the register that the return value overwrites, the syscall number in `orig_rax` and the first argument in `orig_x0`, so that a restarted syscall can recover it.

Before it returns to user space, the kernel disables interrupts and switches tasks while a reschedule is pending, so a slice that ends during a syscall or interrupt takes effect there. The same path takes pending signals and rewrites the frame for a handler, as described under Signals.

A user page fault goes to `AddressSpace::handle_fault`. When the fault does not resolve, or a user instruction raises any other exception, the kernel forces the matching signal on the thread (`SIGSEGV` with `SEGV_MAPERR` or `SEGV_ACCERR`, `SIGBUS`, `SIGILL`, `SIGFPE`, `SIGTRAP`), unblocking it and resetting it to the default action when it is blocked or ignored, as Linux does. A handler may catch it; a process the signal kills prints `Epitaph process killed pid=N signal=NAME ip=0x...` first. A fault in kernel code is still a kernel exception report.

The kernel does not preempt kernel code. A timer interrupt sets a reschedule flag, and the switch happens on the way back to user space or when a task blocks. That rule keeps locking simple: a spinlock that an interrupt handler also takes must disable interrupts, and every other lock may assume it is not interrupted by a task switch.

The boot CPU starts every other CPU the MADT lists, one at a time. On `x86_64` it copies a real-mode trampoline into one of four pages below 1 MiB that the frame allocator holds back, and sends INIT and two STARTUP IPIs through the x2APIC when the CPU has one, else the xAPIC. On `aarch64` it calls PSCI `CPU_ON` over the conduit the FADT names, with an identity-mapped page that turns the MMU on with the kernel's translation registers. Each new CPU gets its per-CPU block, a kernel stack, its GDT and TSS or vector base, its local APIC or GIC redistributor and CPU interface, and its timer; its boot thread becomes its idle task, and it prints `Epitaph cpu N up`. CPUs are numbered from 0 in start order; up to 64 run.

Each CPU has its own run queue under its own lock, and pops only its own. A woken task goes back to the CPU it ran on last unless that CPU is busy and another it may run on is idle, so a task keeps its cache and a burst of wakeups spreads. A CPU that queues a task on an empty remote queue sends that CPU the reschedule IPI. An idle CPU steals a runnable task from the back of another CPU's queue before it halts, and a CPU that switches with work still queued wakes an idle CPU to steal it. A task's affinity mask (`sched_setaffinity`) limits where it is queued, stolen to and woken; a running task whose mask no longer holds its CPU moves at its next switch. A task's stack stays in use from the switch to it until the switch away has finished, which its `on_cpu` flag marks, and a CPU about to run a task another CPU has just left waits for that flag to clear. Round-robin slices last 10 ms. The idle task halts with interrupts enabled and wakes on the reschedule IPI or its timer. Kernel stacks are 32 KiB in the kernel dynamic region, with an unmapped page on each side; each CPU's stack cache keeps freed stacks mapped for reuse.

Locks are spinlocks that mask interrupts while held, so an interrupt handler on the same CPU never spins on a lock its task holds. A CPU that spins on a lock still serves TLB shootdowns sent to it, so two CPUs that each wait on the other through a lock and a shootdown both make progress. The lock order is: a futex bucket (the lower-numbered one first when `requeue` holds two); a wait queue's or file's own lock; a task's `wake_lock`; one CPU's scheduler lock. No code holds two scheduler locks; stealing only tries the other CPU's lock. Below all of them, and never held while taking one above: the kernel page-table lock, the dynamic-region free list, the heap and the frame allocator.

A wait queue re-checks its condition after it queues the task, so a wakeup that comes between the check and the sleep is not lost. A wakeup can also reach a task after it stopped waiting, so every waiter loops on its condition. Across CPUs, the waiter marks itself blocked with a full barrier before its last check, and the waker issues one before it reads that mark, so one of the two always sees the other.

## TLB shootdown

Each CPU records the user root it has loaded. A kernel thread keeps whatever user root the CPU had, so switching to it costs no TLB flush. A change that takes a translation away (unmap, a protection that removes a right, copy-on-write at `fork`, a remap) collects its pages in a batch, which flushes them on this CPU and on every other CPU that has the root loaded, then frees the pages' frames: no CPU can reach a frame through a stale entry after it is reused. A change to the kernel half goes to every CPU. A batch of more than 16 pages flushes the whole TLB instead, and one that holds 512 frames flushes early to free them. The sender writes its request to a per-sender slot of each target, sends the reschedule IPI, and spins until every target has flushed, serving shootdowns sent to it meanwhile. On `aarch64` the flush instructions broadcast to every CPU in the inner shareable domain, so only the request that makes CPUs drop a root sends IPIs. Before an address space is freed, every CPU that still has its root loaded switches to the kernel's.



## Time and interrupts

The monotonic clock counts nanoseconds from the TSC on `x86_64` and from `CNTVCT_EL0` on `aarch64`. The kernel measures the TSC against PIT channel 2 at boot. Each new CPU and the boot CPU then take turns reading their clocks for 2000 rounds; the most one read behind a value the other had already read is printed as `clock_skew_ns` in the CPU's line. The kernel relies on the firmware for synchronized counters and does not correct them. The wall clock is the monotonic clock plus a base that the kernel reads once from the CMOS RTC or the PL031.

Each CPU has one one-shot timer: the local APIC timer on `x86_64` and the EL1 virtual timer on `aarch64`. It fires at the earliest of the next sleeper's deadline, the next kernel timer, and the end of the current slice, and the slice counts only while another task waits to run. A CPU with nothing to wait for has no timer interrupt.

A kernel timer is an object with an `Expiry` callback, armed for a monotonic deadline on the current CPU's sorted list and run from the timer interrupt once its deadline passes. `timerfd` is its user: the callback counts expirations, re-arms a periodic timer, and wakes the file's readers.

| `x86_64` vector | Source |
| --- | --- |
| `0x20` to `0x2f` | The legacy PIC, remapped and masked. Only its spurious IRQs 7 and 15 can arrive. |
| `0x30 + n` | I/O APIC input `n`. COM1 uses ISA IRQ 4 through any MADT override. |
| `0x50` to `0xef` | Message-signalled interrupts, handed out in order |
| `0xf0` | Local APIC timer |
| `0xf1` | Reschedule IPI: a queue filled, a TLB shootdown, a cache drain |
| `0xff` | Local APIC spurious interrupt |

On `aarch64` the GICv3 delivers INTID 27 for the virtual timer, SGI 0 for the reschedule IPI, and INTID 33 for the PL011, which is SPI 1 on QEMU `virt`. The kernel finds the I/O APICs, the GIC distributor, and the GIC redistributors in the ACPI MADT.

A device that signals interrupts by message, a PCI function with MSI-X, asks `irq::allocate_msi` for one message per target CPU. On `x86_64` each message is a local APIC vector, written to `0xfee00000` with the target's APIC ID in bits 12 to 19. On `aarch64` each is an LPI from 8192 up, translated by the GIC ITS that the MADT names: the kernel gives every redistributor a property and a pending table, maps the function's requester ID as the ITS DeviceID with room for 64 events, maps each event to the LPI and the target CPU's collection, and the device writes the event number to `GITS_TRANSLATER`. Either way the interrupt runs its handler on the CPU it targets, from one table of 256 handlers set once before the device learns the message.

## Processes

A task is one thread. A thread group is one process with one PID. A scheduler task that runs user code owns a `Thread`, which holds its TID, its `Process`, its signal mask, alternate stack and pending signals, `clear_child_tid`, the robust list head, the restart record of an interrupted syscall, and its `UserContext`. The `Process` holds what every thread in the group shares: the PID, the parent and children, the process group and session, the credentials, the personality, the resource limits, the signal handler table (shared further with `CLONE_SIGHAND`), the process-wide pending signals, its threads, and its life state.

Each thread also points at `Resources`, the parts `clone` decides to share or copy: the address space (`Mm`), the file descriptor table, and the filesystem context (root, working directory, umask). Each part is reference-counted on its own. `fork`, `vfork`, `clone`, `clone3`, and `pthread_create` are all `clone`, which takes every flag glibc and musl pass. `fork` copies the address space copy-on-write. `vfork` (`CLONE_VM | CLONE_VFORK`) copies no page tables: the child borrows the parent's `Mm` and the parent sleeps until the child calls `execve` or exits. `CLONE_THREAD` adds a thread to the caller's process; `CLONE_PARENT` makes the new process a sibling; `CLONE_SETTLS`, `CLONE_PARENT_SETTID`, `CLONE_CHILD_SETTID`, and `CLONE_CHILD_CLEARTID` act as on Linux. Namespace flags fail with `EPERM`.

A process is `Running`, `Stopped` by a job-control signal, `Exiting` once a thread called `exit_group` or a signal killed it, or a `Zombie` once its last thread is gone. Each thread ends on its own way back to user mode; the last one turns the process into a zombie, hands its children to PID 1, sends its parent the exit signal it was created with (normally `SIGCHLD`), and wakes the parent's `wait4`. A parent that ignores `SIGCHLD` or sets `SA_NOCLDWAIT` has its children reaped at once. `wait4` and `waitid` select children by PID, by process group, or any, and report exits, stops (`WUNTRACED`), and continues (`WCONTINUED`), with `WNOHANG` and `WNOWAIT`. A thread that exits writes zero to its `clear_child_tid` and wakes a futex there, which is how `pthread_join` returns.

`execve` loads static and dynamic ELF files through the VFS. A dynamic file loads its `PT_INTERP` interpreter at a separate base. `#!` scripts run their interpreter, up to four levels deep. A successful `execve` in a multithreaded process first ends every other thread and waits for them, then gives the caller a new address space, a descriptor table of its own if it shared one, and a handler table of its own with caught signals reset to their defaults; it closes close-on-exec descriptors, wakes a `vfork` parent, and rewrites the trap frame to the new entry point and stack. Each `PT_LOAD` segment maps its file's pages as a private file mapping, and anonymous zero pages cover the part of the segment past the file's bytes; the tail of the last file page past those bytes, the start of the bss, is zeroed in the process's private copy of that page. An `execve` of a file that ran before costs page table entries, not copies. The new address space remembers the program and where its argument and environment strings lie, for `/proc/<pid>/exe`, `cmdline` and `environ`, and each thread is named after the program it ran, up to 15 bytes, as `PR_SET_NAME` and `/proc/<pid>/comm` show. There is no vDSO: `AT_SYSINFO_EHDR` is absent from the auxiliary vector, and libc makes its time calls as system calls.

`prctl` keeps a process's death signal, which the process gets when its parent ends, its dumpability and its `no_new_privs` flag, and lets root move the argument and environment ranges, as `PR_SET_MM` does. Other options fail with `EINVAL`. `sched_setaffinity` and `sched_getaffinity` set and report a thread's mask of the CPUs that are up, `getcpu` the CPU it runs on, and the other scheduling calls describe `SCHED_OTHER`.

At boot the kernel unpacks the initramfs into a tmpfs root, frees the initramfs frames, mounts devfs at `/dev`, and runs `/init` as PID 1 with descriptors 0, 1, and 2 open on `/dev/console`. If PID 1 exits, the kernel prints `Epitaph init exited status=N`, where `N` is the exit code, or 128 plus the signal number for a killed process. `reboot` with the Linux magic numbers powers off (`POWER_OFF`, `HALT`) or resets the machine (`RESTART`, through the ACPI reset register or the keyboard controller on `x86_64` and PSCI `SYSTEM_RESET` on `aarch64`), for root only.

The syscall entry asks the process personality to decode the number into a `Sysno`, and one handler per `Sysno` lives in a module for its area under `syscall/`. A syscall without a handler returns `ENOSYS` and prints `Epitaph syscall unimplemented <name>` the first time each name appears.

## Signals

A signal goes to one thread (`tkill`, `tgkill`, a fault) or to the process (`kill`, `rt_sigqueueinfo`, the terminal). Each target has a pending set: standard signals collapse into one pending instance, and real-time signals queue each `siginfo`, up to 1024. Generation acts at once on `SIGKILL` (the process starts exiting and every thread wakes), on `SIGCONT` (a stopped process runs again and pending stop signals are dropped), and on the stop signals (a pending `SIGCONT` is dropped), as Linux does. Then it wakes one thread that does not block the signal.

A thread takes its signals on the way back to user mode: thread-pending first, faults before anything else, then process-pending. The default action ignores the signal, stops the process (and tells the parent with `CLD_STOPPED` unless `SA_NOCLDSTOP`), or kills it, with the core bit in the wait status for the signals Linux dumps core for. A handler gets the personality's exact Linux `rt_sigframe`: on `x86_64` the return address, `ucontext` with `sigcontext` and the signal mask, `siginfo`, and a 64-byte aligned FXSAVE area that `sigcontext.fpstate` points at; on `aarch64` `siginfo`, then `ucontext` whose `sigcontext.__reserved` holds an `fpsimd_context` record and an end marker, then a frame record for unwinders. The handler returns through `SA_RESTORER` on `x86_64`, where libc always sets it, and on `aarch64` through the restorer or else a one-page trampoline (`mov x8, #139; svc #0`) that `execve` maps, as Linux returns through its vDSO. `SA_SIGINFO`, `SA_ONSTACK` with `SS_AUTODISARM`, `SA_NODEFER`, and `SA_RESETHAND` act as on Linux, and `rt_sigreturn` restores registers, mask, and alternate stack from the frame, keeping only the flag bits user code owns.

A blocking wait (a pipe, a socket, the console, `wait4`, `nanosleep`, `poll`, `epoll_wait`, `futex`, `pause`) also wakes for a pending unblocked signal, a stop, or an exit, and fails with `EINTR`, recording how the call restarts. On the way out the kernel restarts it when no handler runs, or when the handler has `SA_RESTART` and the call is one Linux restarts, by putting the original syscall number or first argument back and moving the instruction pointer back over the syscall instruction. The `epoll_wait` family is never restarted, as on Linux. A relative `nanosleep` or `clock_nanosleep` cut short by a stop resumes through `restart_syscall` with the same end time. `rt_sigsuspend` and `ppoll` replace the mask for the wait and restore it after the handler is set up.

## Job control

The console starts as nobody's controlling terminal, because Linux never makes `/dev/console` one on open. A session leader takes it with `TIOCSCTTY` (`setsid -c` does), which puts its group in the foreground. `^C`, `^Z`, and `^\` signal the foreground group; a background group that reads gets `SIGTTIN`, and one that writes under `TOSTOP` or changes the foreground group gets `SIGTTOU`, unless it ignores or blocks the signal or nothing can continue it. `TIOCGPGRP`, `TIOCSPGRP`, and `TIOCGSID` answer only to the console's session. When the session leader exits, its foreground group gets `SIGHUP` and `SIGCONT` and the console is free again. `setpgid` and `setsid` follow Linux's rules: a process moves itself or a child of its own session that leads no session, into a new group or one of its session, and a group leader cannot start a session.

## Futexes and pipes

A futex word is known by its address space and address, or by its physical address when it lies in a shared mapping and the call is not `FUTEX_PRIVATE_FLAG`. Waiters sit in 256 buckets by the hash of their key, each a list in wait order under its own lock, so futexes on different words do not contend. `FUTEX_WAIT` reads the word under its bucket's lock, so a waker that changes the word and then wakes cannot slip between the check and the sleep. `FUTEX_WAIT` takes a relative monotonic timeout, `FUTEX_WAIT_BITSET` an absolute one on either clock, and `FUTEX_REQUEUE` and `FUTEX_CMP_REQUEUE` move waiters between words by changing their key and, under both buckets' locks, their bucket.

A pipe is a ring shared by its two ends, 64 KiB until `F_SETPIPE_SZ` resizes it to a power-of-two number of pages (up to 1 MiB without privilege, never below what it holds). A write of up to `PIPE_BUF` (4 KiB) bytes goes in whole or waits; a larger one goes in pieces as room appears. Reading with no writers left gives end of file; writing with no readers left raises `SIGPIPE` and fails with `EPIPE`. Each change notifies the pipe's readiness head, below.

`splice`, `tee`, `sendfile` and `copy_file_range` copy through a 64 KiB kernel buffer rather than moving pages. A pipe on the reading side is peeked and gives up only the bytes the writing side took, so a short write loses nothing, and a pipe on the writing side is offered only what it has room for.

## Files

The VFS uses inodes, open file descriptions, and a mount table. The root filesystem is a tmpfs that the kernel fills from the initramfs, a `newc` cpio archive that the loader reads from the EFI system partition. devfs provides `/dev/console`, `/dev/tty`, `/dev/null`, `/dev/zero`, `/dev/urandom` and the block devices. `mount` attaches a new tmpfs or procfs, the one devfs, or an ext4 filesystem from a block device, for root; `MS_MOVE` moves a mount, and `chroot` changes a process's root, which an initramfs's `switch_root` uses to hand over to a root on disk. A read-only mount refuses changes with `EROFS`.

procfs is read-only and keeps no state: each file is written whole from the current state of the kernel when it is read. `/proc/self` links to the reader's PID. A PID directory holds `cmdline`, `comm`, `environ`, `maps`, `stat`, `statm` and `status`, the `cwd`, `exe` and `root` links, and `fd`, with a link per open descriptor to its path or to a name such as `pipe:[N]`. `cpuinfo` and `stat` list every CPU that is up, with `stat` counting the time each ran tasks as user time and the rest as idle. The root also holds `cpuinfo`, `filesystems`, `loadavg`, `meminfo`, `mounts`, `stat`, `uptime`, `version`, and `sys/kernel`, `sys/vm` and `sys/fs` files that libc and Python read.

`memfd_create` makes a regular file in a tmpfs that is mounted nowhere, so its pages are the page cache and map shared like any tmpfs file; its `/proc` link reads `/memfd:<name> (deleted)`. A tmpfs regular file carries `F_SEAL_*` seals, which `F_ADD_SEALS` adds to a memfd made with `MFD_ALLOW_SEALING`; every other file starts sealed with `F_SEAL_SEAL`. Shrink, grow, write, future-write and exec seals refuse the change they name with `EPERM`. Each shared mapping that may write the file holds a count on it: `F_SEAL_WRITE` fails with `EBUSY` while the count is not zero, and a write-sealed file maps shared only read-only, never to be made writable by `mprotect`.

A file without a path, such as a pipe end, still has an inode for `fstat` and `statx` on its descriptor: a pipe is a FIFO with mode 0600 and the inode number its `/proc` link shows. glibc programs stat their standard streams before they use them.

The serial console is a tty with a line discipline: canonical mode, echo, and `^C`, `^Z`, and `^\` signals. The `tty` crate holds that state machine; the kernel feeds it from the UART receive interrupt, drains its transmit queue to the UART, and blocks readers on a wait queue. Its job control is described above.

## PCI and virtio

The kernel finds PCI functions through the ECAM windows the ACPI MCFG lists, walking each window's first bus and the buses behind its bridges. A driver claims a function by vendor and device ID, sizes and maps its memory BARs, enables memory decoding and bus mastering, disables INTx and programs the MSI-X table with the messages `irq::allocate_msi` gave it.

virtio devices use the modern PCI transport only: the common, notification, ISR and device configuration structures come from vendor capabilities, and the driver refuses a device without `VIRTIO_F_VERSION_1`. Each queue is a split virtqueue in frames the driver allocates, with its own MSI-X vector and doorbell. The virtqueue code is the `virtio` crate, which keeps descriptor chains and indirect tables, and with event index suppresses notifications both ways; it only sees bus addresses, which on both machines are physical addresses, since there is no IOMMU.

## Block devices

A block device is a disk or one of its partitions. Its driver takes batches of requests: an operation (read, write, flush, discard or write-zeroes), a start sector and segments, each a physical range of memory. Reads and writes go straight between the device and page cache frames, with no bounce buffer. A `Batch` merges a request with the one before it when they are contiguous on disk and, inside a request, coalesces segments contiguous in memory, within the driver's segment and size limits. A `Completion` counts a batch's outstanding requests and wakes the tasks that wait for it; a request that fails fails the whole batch with `EIO`.

virtio-blk negotiates indirect descriptors, event index, multiqueue, flush, discard, write-zeroes, read-only and the segment limits, and runs one queue per CPU, up to the device's count. A task submits on the queue of the CPU it runs on, under that queue's own lock, and the queue's vector is steered to that CPU, so a request completes on the CPU that sent it and no lock covers the whole device. The interrupt takes finished requests off the queue and completes them after it drops the lock.

Each disk has a page cache of 4 KiB pages keyed by page index, in 32 shards with a lock each. A page is either loading, with the completion of its read, or ready; a reader that finds a page loading waits for it. A miss reads up to 8 pages ahead in one batch. Partitions come from the GPT, read through the cache by the `gpt` crate, which accepts the protective MBR. Disks appear in devtmpfs as `/dev/vda`, `/dev/vdb` and on, and partitions as `/dev/vda1` and on, with Linux's numbers: major 254 and 16 minors a disk. Opening one gives a file that reads and writes at any byte offset through the cache and answers `BLKGETSIZE64`, `BLKGETSIZE`, `BLKSSZGET`, `BLKPBSZGET`, `BLKROGET`, `BLKFLSBUF`, `BLKDISCARD` and `BLKZEROOUT`. A device the host attached read-only refuses writes with `EPERM`.

## ext4

`mount -t ext4 -o ro` mounts an ext4 filesystem from a block device; a read-write mount fails with `EROFS`, since the kernel does not write ext4 or replay its journal, and a filesystem that needs recovery mounts with a warning. The `ext4` crate parses the filesystem with no state and no cache: superblock and group descriptors, inodes with nanosecond times, extent trees and block maps, linear, htree and inline directories, symlinks and extended attributes. It verifies every metadata checksum, refuses by e2fsprogs name the features it does not read (`compression`, `journal_dev`, `ea_inode`, `dirdata`, `encrypt`, `casefold`), and bounds every on-disk length, offset and count before use, so a hostile image yields an error, never a panic or an endless loop. The kernel reports corrupt metadata and bad checksums as `EUCLEAN` and device errors as `EIO`. The crate reads through a `BlockSource`, which the kernel implements over the disk's page cache, so a metadata read borrows the cached page. It builds at `opt-level = 2` in debug profiles, since unoptimized CRC32C dominates its cost.

The kernel keeps each inode it has looked up, with its own page cache, until `/proc/sys/vm/drop_caches` empties the caches. A file's pages are read from the extents straight into the file's pages; holes and uninitialized extents read as zeros. Sequential reads trigger readahead in a window that starts at 32 pages, doubles to 256, and is read in the background ahead of the reader. `read` copies from cached pages directly to user memory. Mappings fault in clusters of 32 pages, so `execve` and `mmap` of programs and libraries on the disk work like tmpfs files. A fault runs under the address space's spin lock and cannot wait for a disk: the file answers that its page is missing, the address space records the page, and the faulting path loads it with the lock dropped and retries. Each directory keeps a cache of the names looked up in it, negative entries included. `statfs`, `getxattr` and `listxattr` answer from the filesystem, and `/proc/mounts` shows each mount's device and `ro`.

## Readiness and events

Every file whose readiness changes (a pipe, a socket, the console, an eventfd, a timerfd, a signalfd, an epoll instance) has a readiness head: a list of watchers, each with the events it cares about. A change notifies the head with the events it may have caused, which wakes only the watchers whose events intersect, outside the file's own lock. A file whose `FileOps` has no head is always ready, as a regular file is. Notifying allocates nothing.

`poll`, `ppoll`, `select` and `pselect6` check each descriptor first and return at once when any is ready. Otherwise the calling task becomes a watcher on the head of every descriptor it waits on, checks again, sleeps until a head wakes it, its deadline passes or a signal arrives, and leaves every head before it returns. `select` reports its sets the way Linux maps `POLLIN`, `POLLOUT` and `POLLPRI` onto them and writes back the time left.

An epoll instance keeps its interest list in a map keyed by descriptor and open file, and a ready list of interests. Each interest is a watcher on its file's head, so a wakeup queues the interest on the ready list and wakes the epoll's own head; `epoll_wait` checks only the queued interests, so its cost follows the ready descriptors, not the watched ones. A level-triggered interest that is still ready goes back on the list after it is reported, an edge-triggered one waits for the next notification, and `EPOLLONESHOT` disables an interest until `EPOLL_CTL_MOD` re-arms it. Closing the last descriptor of a file removes it from every interest list through a release hook on the open file. An epoll instance can watch another one up to four levels deep; a loop fails with `ELOOP`. `EPOLLEXCLUSIVE` is accepted and wakes every waiter.

An eventfd holds a 64-bit counter, read whole or, with `EFD_SEMAPHORE`, one at a time. A timerfd counts the expirations of its kernel timer on the realtime or monotonic clock (`CLOCK_BOOTTIME` reads the monotonic clock, since the machine never suspends); an absolute realtime deadline is converted to the monotonic clock when it is set, and `TFD_TIMER_CANCEL_ON_SET` is accepted but never fires. A signalfd dequeues pending signals in its mask as `signalfd_siginfo` records and watches the head each process has for newly queued signals.

## Unix sockets

`AF_UNIX` sockets come in stream, datagram and sequenced-packet kinds; every other family fails with `EAFNOSUPPORT`. A name is a path, where `bind` makes a socket inode that `connect` finds by inode, or an abstract name in one kernel-wide table; `bind` with only the address family picks an abstract name of five hex digits, as Linux does.

A listening stream socket makes the server end of each connection when the client connects and queues it until `accept4` takes it; a full backlog makes the client wait. Each socket's receive queue holds messages: a stream reads across message boundaries, stopping before a message that carries descriptors, while datagram and sequenced-packet reads take one message at a time and cut it to the buffer (`MSG_TRUNC` reports the whole length). `MSG_PEEK`, `MSG_DONTWAIT`, `MSG_WAITALL`, `MSG_NOSIGNAL` and `MSG_CMSG_CLOEXEC` act as on Linux, and a write to a closed peer raises `SIGPIPE` unless `MSG_NOSIGNAL`.

`SCM_RIGHTS` messages carry references to open files, which the kernel holds until the receiver installs them as new descriptors or the message is dropped; `SCM_CREDENTIALS` carries a checked `ucred`, which a receiver with `SO_PASSCRED` gets on every message. `SO_PEERCRED` reports the peer's credentials from `connect`, `listen` or `socketpair`. The bytes a socket has queued at its peer, plus a fixed 256 bytes per message, may not pass the sender's `SO_SNDBUF`, so no process pins unbounded kernel memory. Nothing collects cycles of sockets in flight: a socket sent into its own queue lives until the kernel stops. What bounds such cycles is Linux's rule that a user other than root with more files in flight than its descriptor limit cannot send more (`ETOOMANYREFS`).

## Hardware discovery

Both architectures discover hardware through ACPI, which OVMF and AAVMF provide. The loader passes the RSDP address. The MADT lists the CPUs: enabled or online-capable local APIC and x2APIC entries on `x86_64`, GIC CPU interface entries with their MPIDR on `aarch64`. `x86_64` uses the local APIC timer, the I/O APIC, and a 16550 UART. `aarch64` uses GICv3, the generic timer, and a PL011 UART. The MCFG lists the PCI ECAM windows, and on `aarch64` the MADT also names the GIC ITS that translates message-signalled interrupts.

## Tests

`cargo xtask test` boots QEMU for both architectures and reads one result per test from the serial console, in the record protocol of [testing.md](testing.md). Kernel tests run in one boot of the `ktest` kernel. Userspace tests run under the nixpkgs Linux kernel first and then under Epitaph, so a test proves what Linux does before Epitaph has to match it. The nix image runs unmodified glibc builds of bash, coreutils and Python from nixpkgs the same way, from a `/nix/store` in its initramfs. Tests check behavior that a user can see: the kernel boots, a program runs, a shell pipeline prints the right line. Pure crates, such as `abi`, also have host unit tests through `cargo test`.
