# Binary translation

`translator <program> <arguments>...` runs a static little-endian Linux
ELF64 image. Both x86_64 and aarch64 are guest and host instruction sets.
The matching pairs let the same CPU execute both sides of a test. The
translator is an ordinary program. There is no kernel entry path yet.

## From bytes to a block

[translate](../crates/translate/src/lib.rs) takes the two instruction sets,
host features, a guest PC and a byte slice. It uses `alloc`, forbids unsafe
code and has no runtime dependencies. The decoders follow the
[AMD64 APM, volume 3](https://www.amd.com/content/dam/amd/en/documents/processor-tech-docs/programmer-references/24594.pdf),
[Intel SDM, volume 2](https://www.intel.com/content/www/us/en/developer/articles/technical/intel-sdm.html)
and [Arm DDI 0602](https://developer.arm.com/documentation/ddi0602/latest/).

Decoding stops at a transfer of control, the end of the input, an unknown
instruction or 64 instructions. A valid prefix runs before a decode error
on the next instruction. A block contains relocatable bytes for a C
function taking a state pointer, a sorted list of guest PCs and host byte
offsets, and an exit. Direct and conditional exits retain their targets.
The state holds the chosen next PC. Calls retain the return PC, and
returns are distinct from other indirect jumps. A supervisor trap saves
the following PC. A checked x86 division leaves the PC on the instruction
until the caller completes it with the library's double-width arithmetic.

[The IR](../crates/translate/src/ir.rs) is a sequence of guest instructions.
Each instruction has an ordered list of operations with two operands each.
An operand is a constant, an incoming state slot or a temporary defined
earlier in the instruction. Operations cover integer and scalar floating
point computation, loads, stores, atomic read-modify-write, fences and an
early exit for a zero repeat count or failed reservation. Register writes
commit together after the last possible fault. This makes address
writeback and overlapping sources and destinations explicit.

The builder folds constants. A reverse walk discards overwritten results
and their unused inputs. A [unit](../crates/translate/src/unit.rs)
follows direct jumps and both successors of conditional branches. It
stops adding blocks at 16 blocks or after reaching 192 instructions.
A speculative decode failure leaves an external edge. It cannot report a
fault until control reaches that address. The liveness pass iterates
through back edges until the set of live inputs stops changing. All
slots are live at exits to the runtime and on entry to any operation
that may fault. An internal branch consumes its predicate directly.

## Register contract

A unit enters through the host C ABI with a pointer to `State` and a
pointer to 4096 pairs of guest PC and host entry address. Its prologue
saves the host callee-saved registers and loads the fixed mapping.
Direct and indirect links enter after the prologue. A common epilogue
writes the registers back and restores the host caller. The return
value is zero for a lookup miss or a one-based trap or division token.

[The register table](../crates/translate/src/lib.rs) uses instruction
encoding numbers. The same mapping applies inside a unit and at links.
On Arm, X0 holds the state pointer, X29 the lookup table and SP the host
stack. X18 stays free. V16 through V31 hold XMM0 through XMM15. The
x86 Linux system call number is in X6. Arguments in order are X13, X12,
X8, X16, X14 and X15.

| Guest x86_64 | Host aarch64 |
| --- | --- |
| RAX, RCX, RDX, RBX | X6, X7, X8, X9 |
| RSP, RBP, RSI, RDI | X10, X11, X12, X13 |
| R8, R9, R10, R11 | X14, X15, X16, X17 |
| R12, R13, R14, R15 | X19, X20, X21, X22 |

On x86_64, RDI holds the state pointer and RSP the host stack. R15
points to the base of the host return records with the lookup pointer
at offset zero. The Arm Linux system call number X8 is in R12. The
first four arguments are in R9, RBP, R8 and RBX. X4 and X5 are in
`State.r[4]` and `State.r[5]` at a system call. Inside a unit R10 and
R11 can cache two additional general registers. The unit records their
guest numbers for fault recovery and spills them before any external
jump, return or trap. Internal jumps skip the loads at unit entry.

| Guest aarch64 | Host x86_64 |
| --- | --- |
| X0, X1, X2, X3 | R9, RBP, R8, RBX |
| X8, X9, SP | R12, R13, R14 |

For an x86 guest on Arm, NZCV contains SF, ZF, inverted CF and OF at
unit boundaries. A subtraction sets this carry directly. An addition
inverts it when carry is live. If the only possible observer is a
fault, the instruction map can instead record direct carry or the
full signed 32-bit product in X4. A product outside the signed 32-bit
range sets both CF and OF. Alignment stubs inherit the same rule. X27 holds the low
byte whose even parity gives PF and bit 4 of X28 gives AF. These
operands let a branch read ZF without calculating parity.

Other registers have memory homes in `State`. Vector slots contain low
and high halves in that order. C, Z, N, V, P, A and D are individual
bits in separate words. C means borrow on x86 subtraction and no borrow
on Arm subtraction. TLS, the exclusive monitor and pending divisor
also live in the state. Guest SP is always distinct from host SP.

## Ordering and faults

On a baseline Arm host, x86 loads have a trailing DMB ISH and stores a
leading DMB ISH. With RCpc, units use LDAPR and STLR at the operand
width. RCpc2 also allows LDAPUR and STLUR with a signed nine-bit
displacement. A synchronous BUS_ADRALN at a recorded ordered instruction
replaces it with a branch to an ordinary access and barrier, then
retries. The fallback has its own PC record. The standalone block API
has no signal handler and checks alignment before an ordered access.
The caller can omit this ordering with `Features::tso` when the kernel
has already enabled x86 ordering on the thread. The program never
assumes that mode. Arm guest acquire, release and barrier instructions
use explicit fences. Plain Arm memory operations require no extra fence
on x86.

Atomic operations use locked x86 instructions or a compare-exchange
loop, and Arm load-exclusive/store-exclusive loops or LSE instructions.
The runtime supplies RCpc, RCpc2, FlagM and LSE from the host. FlagM
allows CFINV to invert carry in one instruction. The library probes
nothing. LSE2, AFP, BMI and AVX have no special lowering yet.
The Arm guest exclusive monitor saves address, width and value. A
conditional store checks the reservation and compares the saved value
atomically. An intervening guest store, trap or CLREX clears the
reservation. This cannot detect another writer changing a value and
changing it back. It is sufficient only for private guest memory in this
single-threaded runtime. Misaligned locked x86 operations can fault on
Arm. A 128-bit transfer uses two accesses and a fault on its second half
can leave the first store visible. There is no general guarantee of
atomicity for unaligned or split accesses.

At a synchronous fault the host instruction offset identifies the last
site at or before it. The signal frame supplies the pinned registers. Other values
are still in the state. The site supplies the fault PC. A musl signal handler reports
that address and re-raises the signal. Unknown instructions print the
address and up to 15 bytes of x86 input or one Arm word and raise SIGILL.
An x86 divide error raises SIGFPE. There is no recovery into a guest
handler or asynchronous state reconstruction between commit writes.

## Process and cache

[The program](../userspace/translator/src/main.rs) installs guest pages
below 2^47 with MAP_FIXED_NOREPLACE. A guest pointer is a host pointer.
There are no generated address checks. Conflicts with existing host
mappings fail allocation. The executable and the host loader still
share the low region on kernels without a separate runtime layout.
The Arm Epitaph user limit is currently 2^47. The kernel would need to
extend it for runtime placement above that address.

An 8 MiB stack at the top of the first 112 TiB contains arguments,
environment, random bytes and a small auxiliary vector. Private
anonymous mappings grow down below it and the program break grows
up from the image. Unmapped holes are not reused. The loader accepts ET_EXEC and
self-relocating ET_DYN at a fixed 64 MiB bias with the program headers
in a loadable segment. It rejects overlapping pages, writable executable
segments and PT_INTERP. The decoder reads the original executable file
bytes. Dynamic loading, executable mappings and self-modifying code
are unsupported.

The cache indexes units by guest entry PC. Each miss allocates writable
pages, copies the emitted code, synchronizes the Arm instruction cache
and changes the mapping to read/execute. Known external direct targets
are patched with a relative jump while the guest is stopped. A target
out of reach retains the dispatcher stub. Restoring the original jump
unlinks an edge. Indirect transfers probe a 4096-entry table indexed
by bits 2 through 13 of the PC and compare the full tag before jumping.
The register contract is identical at each link. A fault may belong to
any published unit. At 8192 units the dispatcher clears all links,
addresses and exit tokens together.

[The supervisor boundary](../userspace/translator/src/calls.rs) reads the
guest argument registers and uses the two ABI number tables. It forwards
read, write, writev, close, clock_gettime, getrandom, futex, ppoll,
set_tid_address, getpid, gettid, sched_yield and process exit with their
arguments unchanged. The arena owns brk, anonymous private mmap, munmap
and mprotect. ARCH_SET_FS changes guest state. Other calls return ENOSYS
and print the name or unknown number once. There is no structure
conversion. Use trusted guest programs only. They share the runtime's
address space and descriptors, and nested pointers such as writev
payloads are not isolated.

Guest pthreads cannot run here. The two clone ABIs disagree on the TLS
and child TID argument positions. A child also needs independent host
TLS, a dispatcher stack and a guest register frame. Forwarding raw clone
would resume host code with guest registers and stack. The kernel needs
to accept the guest personality and register frame, deliver child and
signal continuations back to the dispatcher with the correct guest PC,
and distinguish guest mappings and TLS from the host's. Guest signal
actions and masks must leave the runtime's fault handling intact. A
per-thread memory-ordering mode must be inherited across clone and
reported to the runtime before code selection.

## Coverage

Both decoders handle common compiler integer arithmetic with flags,
shifts and rotates, comparisons, branches, calls, returns, multiply,
divide, bit operations and scalar loads and stores. x86 includes partial
register writes, SIB, RIP and FS addressing, repeated strings, exchanges
and a subset of LOCK. Arm includes indexing and writeback, pairs,
conditional selects and compares, single-register exclusives and a
subset of LSE. CPUID advertises a synthetic vendor, CMOV, CMPXCHG16B, long mode and
SYSCALL. Advertising all of baseline x86_64 would include extensions
that are incomplete.

Vector support includes common moves, logic, packed integer add,
subtract and equality, selected permutations, scalar single and double
arithmetic and comparisons. The host uses default rounding and the IR
selects NaN results. There is no full FP control or exception state.
Missing instructions include x87, many SSE2 and Advanced SIMD operations,
paired Arm exclusives and unaligned Arm-host CMPXCHG8B. The decoder tests sample the
supported families. They cannot rule out every reserved encoding.

## Tests

Run in the development shell with one machine at a time.

```sh
export NIX_CONFIG="post-build-hook ="
nix develop -c cargo test -p translate -p xtask
nix develop -c cargo xtask test translate --jobs 1
EPITAPH_TRANSLATE_CASES=16384 nix develop -c cargo xtask test translate::cpu --jobs 1
nix develop -c tests/translate/bench compare
```

The library tests interpret the IR before and after pruning, including
faults. They check 2048 operand pairs for add and subtract on both
architectures, 4096 x86 addressing encodings against iced-x86 and 4096
Arm immediate arithmetic encodings against yaxpeax-arm. They also
sample 131072 arbitrary inputs per decoder for acceptance and x86
length agreement, and 16384 byte strings through both decoders and both
emitters for bounded translation.

The dedicated boot runs on Linux and Epitaph for each architecture.

- `translate::cpu` checks 512 deterministic cases by default. Half have
  one instruction, the rest two to eight. The generator uses three
  working registers and a fixed memory base, randomized initial state
  and 64 bytes of data. It compares the whole state and data area.
  Undefined x86 AF after logic and shifts is excluded. The generator
  does not randomize every encoding, register allocation or vector
  operation. The longer run uses the same seed on both kernels.
- `translate::programs` compares native and translated output for C,
  Rust, atomics and floating point on both guest architectures. Rust
  tests include a core-only program and a standard-library Vec reversal
  with formatted output. Both use the C entry point. Rust's normal
  entry point attempts guest signal setup and aborts on ENOSYS.
- `translate::fault` checks a bad access, illegal instruction bytes and
  address, a divide error and the terminating signals.
- `translate::ordering` runs 4096 rounds of message passing, fenced
  store buffering and contended increments per guest with two host
  threads executing generated code. It also exercises available host
  features. These tests cover ordering within generated code independently
  of guest thread creation.

The x86 recording in [tests/translate](../tests/translate/x86_64.txt)
has 64 provisional cases from Linux under QEMU TCG. Replay regenerates
the inputs from the versioned seed and checks the recorded results.
To replace it on a real x86_64 Linux CPU, run the static x86_64 example
built by the test boot from the checkout root.

```sh
userspace/translator/target/x86_64-unknown-linux-musl/release/examples/vectors record 4096 > tests/translate/x86_64.txt
```

## First measurements

[The workloads](../tests/translate/work.c) compile from the same C source
for both targets at -O2 with loop and SLP vectorization disabled. They
exercise integer mixing, run-length encoding, FNV-1a, insertion sort,
indirect calls, decimal parsing, copies, binary recursion and two threads
incrementing an atomic counter. The Arm build uses baseline exclusive
operations. The separate atomic correctness fixture also builds an LSE
version for translation.

[The timing driver](../userspace/translator/examples/timing.rs) measures
the median of three fresh processes in microseconds, including startup,
ELF loading, translation and exit. Each successful run has to match the
native eight-byte digest. A two-second alarm bounds each attempt. The
benchmark script without an argument measures just the translator. With
`compare` it also puts the nixpkgs QEMU user-mode, box64 and FEX binaries
in the Arm Linux image.

The aarch64 Linux VM uses Apple's hypervisor. The x86_64 Linux VM uses
QEMU TCG, so its numbers include emulation of the host instructions.
Each ratio uses the native executable on that same VM as denominator.
The two sets of ratios cannot measure the relative speed of the physical
CPUs. The inputs are small and process startup matters.

### Linux timings in microseconds

| Work | Arm native | x86 on Arm | Ratio | x86 native | Arm on x86 | Ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Integer | 305.8 | 2235.2 | 7.31 | 2532.0 | 38541.1 | 15.22 |
| Compress | 143.8 | 6299.8 | 43.80 | 2854.0 | 77093.2 | 27.01 |
| Hash | 198.5 | 1562.8 | 7.87 | 1583.0 | 37627.1 | 23.77 |
| Sort | 113.2 | 4051.4 | 35.80 | 1988.0 | 51397.7 | 25.85 |
| Interpreter | 356.3 | 4399.7 | 12.35 | 2916.0 | 47487.8 | 16.29 |
| Parse | 255.5 | 4834.3 | 18.92 | 2248.0 | 50291.7 | 22.37 |
| Copy | 71.2 | 827.8 | 11.63 | 1384.0 | 19541.9 | 14.12 |
| Recursion | 105.2 | 3447.2 | 32.75 | 2845.0 | 40021.8 | 14.07 |
| Threads | 595.9 | failed | — | 2450.0 | failed | — |
| Geometric mean of ratios | | | 17.30 | | | 19.18 |

Both translated pthread workloads returned status 3 after clone returned
ENOSYS. The means include the eight programs with matching output.

### The same x86 images on Arm Linux

Each entry gives microseconds and the ratio to Arm native time.
The shared mean excludes threads for every executable.

| Work | QEMU user mode | box64 | FEX |
| --- | ---: | ---: | ---: |
| Integer | 4050.4 (13.25×) | 2100.0 (6.87×) | 2248.9 (7.36×) |
| Compress | 2209.2 (15.36×) | 1551.3 (10.79×) | 2018.8 (14.04×) |
| Hash | 2329.5 (11.74×) | 1609.6 (8.11×) | 2041.4 (10.28×) |
| Sort | 2708.0 (23.93×) | 1871.9 (16.54×) | 1932.5 (17.08×) |
| Interpreter | 3442.8 (9.66×) | 2254.4 (6.33×) | 2246.0 (6.30×) |
| Parse | 2421.6 (9.48×) | 1910.2 (7.48×) | 1934.0 (7.57×) |
| Copy | 2146.3 (30.16×) | 1859.1 (26.12×) | 2120.8 (29.80×) |
| Recursion | 2889.6 (27.45×) | 1919.5 (18.24×) | 2061.1 (19.58×) |
| Threads | 3738.9 (6.27×) | timeout | 3597.6 (6.04×) |
| Geometric mean, successful | 14.43× (9) | 11.06× (8) | 11.32× (9) |
| Geometric mean, shared | 16.02× | 11.06× | 12.24× |

### Profiles

A separate run of the two largest ratios on each host sets
`EPITAPH_TRANSLATE_PROFILE=1`. The dispatcher times each compilation
including publication, and each entry into generated code. The rest
includes lookup, supervisor calls, bookkeeping and the clocks themselves.
Times below are microseconds. The clocks perturb short blocks heavily,
so these totals cannot be used as fractions of uninstrumented time.

| Host | Work | Entries | Misses | Compile | Generated code and entry | Dispatch and clocks |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Arm | Compress | 460764 | 93 | 504 | 8700 | 12581 |
| Arm | Sort | 261260 | 98 | 584 | 4936 | 7335 |
| x86 | Compress | 462786 | 99 | 11952 | 86663 | 120007 |
| x86 | Sort | 264305 | 99 | 11725 | 49184 | 67154 |

Each program visits fewer than 100 distinct blocks and returns to the
dispatcher hundreds of thousands of times. Direct links for the loop
edges would eliminate repeated hash lookups and C ABI transitions.
Keeping guest registers live across those edges and propagating flag
liveness would also remove work inside the generated code. Measure
those changes with counters or sampling before deciding how much to
invest in faster compilation.
