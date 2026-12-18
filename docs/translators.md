# Programs of the other architecture

Epitaph runs Linux programs for x86_64 on an aarch64 machine and the other way round, if it is given a *translator*: a program of Epitaph's that turns the instructions of one architecture into those of the other as it comes across them. The kernel does the rest of what an architecture means to a program. It lays the program out in memory as that architecture's Linux does, makes its calls with that architecture's numbers, flags and structures, and keeps its signals.

So a translated program is a process like any other. It has its own name, file, arguments and memory in `/proc`, its children and its threads are the kernel's, and a call costs what it costs a program of the machine's own.

The [NixOS image](nixos.md#the-disk) with Epitaph's service manager carries the [translator](translation.md) at `/usr/lib/epitaph/translator`. On Epitaph the manager registers it before starting any service. Set `boot.epitaph.translator.enable = false;` to leave it out of the image.

The call `install(fd)` registers a translator for the whole system from the next `execve` on, and takes `CAP_SYS_ADMIN`. Until then programs of the other architecture fail with `ENOEXEC`.

The crate `userspace/epitaph` has the calls in its module `translation`, and `abi::native::translation` the numbers and structures with what each field means. The test `user::translated_program` is a translator that translates nothing, and goes through all of the below.

## How one starts

| Part of the address space | What is in it |
| --- | --- |
| Below `0x7f00_0000_0000` | The program, its interpreter, heap, stack and mappings |
| From there on, 1 TiB | The translator, its stack, vDSO and mappings |

`execve` maps both and starts the translator, as it starts any program. The translator's auxiliary vector says where the program starts and what its stack pointer is (`AT_PROGRAM_ENTRY`, `AT_PROGRAM_STACK`). On that stack are the program's arguments, environment and auxiliary vector. What the program is to think of its CPU is zero there, and the translator fills it in: `AT_HWCAP`, its successors, and `AT_SYSINFO_EHDR`.

A translator is linked statically. It is position-independent, or says an address in its part. A runtime that sets signal handlers of its own when it starts, as that of Rust's standard library does, sets those of the program: the translator has to do without it.

## Calls

Every call a translator makes is one of two kinds, by its number.

With `PROGRAM` added it is the program's: `PROGRAM | 39` is `getpid` for a program for x86_64, on whatever machine. The arguments and the result go in the registers of the machine's own calls, so the translated code for a system call is a few moves and the instruction that enters the kernel.

Without it, the call is the translator's, with the numbers and structures of the machine. `mmap` finds a place in the translator's part, and `brk` fails. The memory of the program stays below, whatever address it asks for. `munmap`, `mprotect` and their like take any address, so the translator has to look at those of the program, as it does anyway to learn of new code. Both kinds act on the one process: they have the same files, credentials and signal handlers.

A `seccomp` filter sees every call in the ABI of the call that installed it. A filter that the program installed sees the program's calls as they are. One that a program of the machine installed before it ran the program, as Nix does for its builders, sees them as the machine's, as if the program ran in an emulator that makes the machine's calls for it. That is the number of the same call, its arguments in the machine's order, and the bits of the machine for the flags of `open`, `dup3`, `pipe2` and `fcntl(F_SETFL)`. A call that the machine makes under another name becomes that call, as the machine's C library makes it. `open` becomes `openat(AT_FDCWD, ...)`, `chmod` becomes `fchmodat`, `stat` becomes `newfstatat` and `fork` becomes `clone`. `poll` and `pause` become `ppoll`, `select` becomes `pselect6`, `epoll_wait` becomes `epoll_pwait` and `time` becomes `clock_gettime`. `dup2` becomes `dup3`, or `fcntl(F_GETFL)` when it puts a descriptor onto itself. `abi::Personality::convert_syscall` has the rest, and its test goes through every call of both architectures. Addresses stay as they are. Where the machine's call takes an address for a value the program passed, such as the timeout of `poll`, the filter sees `abi::NO_ADDRESS`, which no process has memory at.

A call that the machine has nothing like stays as the program made it, under the program's architecture, and a filter that checks the architecture refuses it, as libseccomp's do. For x86_64 programs on aarch64 those are `arch_prctl`, `iopl`, `modify_ldt` and the calls Linux keeps for old programs. Every call of aarch64 is one of x86_64 too. The same holds the other way round: a program of the machine that a translated program starts meets the translated one's filters in the translated one's ABI. On x86_64 the C library of such a program sets its thread pointer with `arch_prctl`, so a filter of aarch64 ends it there.

The conversion happens at most once a call, and only when a filter's ABI is not the call's. A process without filters does none of it.

What a filter's answer does is still the program's business. The `SIGSYS` of `SECCOMP_RET_TRAP`, `SECCOMP_RET_KILL_THREAD` and `SECCOMP_RET_KILL_PROCESS` names the call and its architecture as the program made it, as on Linux. It goes to a handler of the program, which reads it against the program's registers. A tracer told of `SECCOMP_RET_TRACE` sees the program's call too. So does the line on the console for `SECCOMP_RET_LOG` and for a call that ends a thread, which names the architecture beside the number. A supervisor behind `SECCOMP_RET_USER_NOTIF` installed the filter, and is told of the call as its filter saw it. Its answer goes to the program's call as it is.

Filters cannot judge the translator's own calls. A program could have taken the translator over, as nothing keeps them apart but the translator's care, so in a process with filters the translator's own calls fail with `EPERM` unless they concern nothing but the memory and the threads of the process, such as the thread pointer that a translator on x86_64 sets with `arch_prctl`.

The program cannot make a few calls whose meaning lies in registers: `arch_prctl`, `rt_sigreturn`, `rseq` and `ptrace`. The first two are for the translator to do, and the others say that they do not exist.

## Signals

The kernel cannot run a handler of the program, since it does not know the program's registers: they are wherever the translator has them at that instruction. So it tells the translator that there is a signal, and the translator asks for it at a place where it knows them.

Each thread gives the kernel an `Area`, a few words that both write. When a signal that has a handler comes for the thread, its `state` becomes `SIGNALLED`. Translated code looks at that where it goes back in a loop and after a call. The translator then sets the state to 0 and calls `signal`, which takes one signal and does all that Linux does besides moving registers: it blocks what is to be blocked, and puts the handler back for `SA_RESETHAND`. The `Delivery` says which handler is to run, on which stack and with what in its frame. Another thread may have taken the signal by then, and there is none. The translator writes the frame and goes on at the handler. When the program returns from it, the translator reads the registers from the frame and calls `restore` with the mask and the alternate stack.

From the announcement on, signals with handlers do not interrupt the thread's calls, so the translator can finish what it is at. The program makes no more calls until the translator has asked.

Other signals are no matter of the translator's. The kernel stops, continues or ends the process by itself, at any instruction, and has a tracer see each signal first.

A call of the program that a signal interrupts, or that the program makes while one waits, fails with `INTERRUPTED`. Whether the program sees `EINTR` depends on the handler, so the next `Delivery` says: the call fails, is made again, or goes on as `restart_syscall`.

## Faults

An instruction that faults can be the program's or the translator's, and only the translator can tell. So a fault does not become a signal at first. The thread goes on at `Area.handler`, on `Area.stack`, with the registers that a signal handler has: the signal, its `siginfo` and a `ucontext` with the registers at the fault.

The translator looks up which of its program's instructions that was. It may put the cause right and return, as for code that the program changes and that the translator has made read-only. Or it works out the program's registers and calls `signal` with the fault, which then is the program's, with its handlers and its mask.

The kernel sets `Area.handler` to 0 each time. A fault that finds 0 there ends the process, so a translator that faults while it looks at a fault does not go round in circles.

## Threads and processes

`clone` starts a thread on the stack that the call names and with the thread pointer that it names, which are both to be the translator's. The program's are registers like others. A new thread has no area until it says where one is.

A process that `fork` makes has a copy of everything, and its area is at the same address. One that shares its parent's memory, as with `vfork`, has none.

When a thread ends or runs another program, its area's state becomes `GONE`, before anyone who waits for the thread hears of it. Nothing of the thread runs after that, and the translator can use its stack for something else.

## What is missing

A tracer sees the translator and its registers. A translated process leaves no core dump. `/proc/cpuinfo` is that of the machine.
