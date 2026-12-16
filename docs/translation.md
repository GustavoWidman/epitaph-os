# Binary translation

`translator <program> <arguments>...` runs a static little-endian Linux
ELF64 image. Both x86_64 and aarch64 are guest and host instruction sets.
The matching pairs let the same CPU execute both sides of a test. The
translator is an ordinary program. There is no kernel entry path yet.

## From bytes to executable code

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
the following PC. Standalone blocks return a checked division token with the PC on the
instruction. Linked units fetch the divisor before touching the dividend.
On Arm they concatenate the two halves for widths up to 32 bits and
check that extending the low quotient reproduces the full result. A
64-bit dividend with zero or sign-extension in RDX uses UDIV or SDIV
and MSUB. Wider dividends, zero divisors and overflow take the checked
exit. On x86 the host DIV or IDIV operates on copies of the dividend
registers, so a host overflow trap preserves the original guest inputs.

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
stack. X26 is the stack base for return records and X30 carries the
host return address. X18 stays free. V16 through V31 hold XMM0 through
XMM15. The x86 Linux system call number is in X6. Arguments in order are X13, X12,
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
range sets both CF and OF. Alignment stubs inherit the same rule.
Even parity of the low byte of X27 gives PF. Bit 4 of X28 gives AF. These
operands let a branch read ZF without calculating parity.

For Arm on x86, a conditional branch can read RFLAGS immediately
after arithmetic. A loop ending in an immediate comparison and a
branch to its start can defer writing NZCV until it exits. The loop
must have no other flag uses, and all faulting operations must be
simple loads at the top. The first iteration has a copy of those
loads with flags in State. The back edge enters another copy with
the result of CMP in RFLAGS. On a fault in this copy, the runtime
recovers C from inverted CF, Z from ZF, N from SF and V from OF.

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
Arm. A single Q or XMM move uses one host vector access. Arm pairs and
structure transfers can issue multiple accesses, leaving an earlier
store visible on a later fault. There is no general guarantee of
atomicity for unaligned or split accesses.

At a synchronous fault the host instruction offset identifies the last
site at or before it. The signal frame supplies the pinned registers.
Other values are still in the state. The site supplies the fault PC.
A musl signal handler reports that address and re-raises the signal.
Unknown instructions print the address and up to 15 bytes of x86 input
or one Arm word and raise SIGILL.
An x86 divide error raises SIGFPE. There is no recovery into a guest
handler or asynchronous state reconstruction between commit writes.

## Process and cache

[The program](../userspace/translator/src/main.rs) installs guest pages
below 2^47 with MAP_FIXED_NOREPLACE. A guest pointer is a host pointer.
There are no generated address checks. Conflicts with existing host
mappings fail allocation. The Arm executable starts 64 GiB below
2^47. Its [linker script](../userspace/translator/static-arm.ld) places
an empty dynamic table near the start code so that the reference to
the weak symbol is within ADRP range. The x86 executable is a static
PIE. Its startup objects use relocations that cannot reach that high
fixed address.

Generated code uses a 128 MiB reservation. On Arm the first candidate
starts at 2^47. Both hosts can use a second candidate 32 GiB below
2^47. The reservation keeps all the units inside it in direct branch
range. Each unit owns whole pages, so publishing or patching it cannot
make a neighbor writable. If neither range is available or the
reservation fills, the dispatcher asks the host for fresh anonymous
pages. A cache flush discards all pointers before reusing any page.

The host loader, stack and allocator still share the low region with
the guest. The Arm Epitaph user limit is currently 2^47. Reserving
all runtime mappings above that address requires a higher user limit
and loader support. The x86 loader would need to place the static PIE,
stack and allocations in a reserved region at the top.

An 8 MiB stack at the top of the first 112 TiB contains arguments,
environment, random bytes and a small auxiliary vector. File-backed
and anonymous data mappings grow down below it and the program break
grows up from the image. Unmapped holes are not reused. The loader
accepts ET_EXEC and self-relocating ET_DYN at a fixed 64 MiB bias
with the program headers
in a loadable segment. It rejects overlapping pages, writable executable
segments and PT_INTERP. The decoder reads the original executable file
bytes. Dynamic loading, executable mappings and self-modifying code
are unsupported.

The cache indexes units by guest entry PC. Each miss takes writable
pages, copies the emitted code, synchronizes the Arm instruction cache
and changes the mapping to read/execute. Known external direct targets
are patched with a relative jump while the guest is stopped. A target
out of reach retains the dispatcher stub. Restoring the original jump
unlinks an edge. Indirect transfers probe a 4096-entry table indexed
by bits 2 through 13 of the PC and compare the full tag before jumping.
The register contract is identical at each link. A translated call
also records the expected guest return address on the host stack. A
matching guest return can use the host return instruction. On a
mismatch, or after 256 outstanding calls, generated code drops the
predictions. The guest stack always determines control flow.

The signal handler finds the preceding code base in an ordered address
index and checks that the fault lies inside its text. This covers both
pooled pages and independent mappings. At 8192 units the dispatcher
clears all links, addresses and exit tokens together.

[The supervisor boundary](../userspace/translator/src/calls.rs) reads the
guest argument registers and uses the two ABI number tables. It
normalizes open, stat, lstat, access, readlink and pipe into their
modern counterparts. It permutes file status flags and converts stat
results to the guest layout. A process_vm_writev to the current process
lets the kernel validate the destination. The supported calls include
scalar and vectored I/O, positioned reads and writes, descriptor
operations, clock_gettime, getrandom, futex, ppoll and process exit.
The arena owns brk, non-fixed data mmap, munmap and mprotect.
ARCH_SET_FS changes guest state. Other calls return ENOSYS and print
the name or unknown number once. Use trusted guest programs only. They
share the runtime's address space and descriptors. Nested pointers
such as writev payloads are not isolated.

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
divide, bit operations and scalar loads and stores. x86 includes double
shifts, rotates through carry, partial register writes, SIB, RIP and FS
addressing, repeated strings, exchanges
and a subset of LOCK. Arm includes indexing and writeback, pairs,
conditional selects and compares, single-register exclusives and a
subset of LSE. CPUID advertises a synthetic vendor, CMOV, CMPXCHG16B,
long mode and SYSCALL. Advertising all of baseline x86_64 would include extensions
that are incomplete.

Vector support includes moves, integer logic and arithmetic, selected
saturation and permutation operations, Arm structure transfers, scalar
and packed floating arithmetic, comparisons, integer conversion and
truncation. A register-only packed integer operation can lower to one
NEON instruction on Arm, or two loads, an SSE2 operation and a store
on x86. The host uses default rounding. The IR chooses NaN results
and handles the two architectures' different invalid truncation values.
Only the Arm saturation bit QC is modeled in floating-point status.
Missing instructions include x87, many SSE2 and Advanced SIMD operations
and paired Arm exclusives. There is no complete FP control or exception
state. Misaligned CMPXCHG8B can fault on Arm. The decoder tests sample
the supported families and cannot rule out every reserved encoding.
The Arm auxiliary vector omits optional hardware capability bits.
The two assembler modules contain both named instruction constructors
and fixed instruction sequences. Independent disassembly checks the
sampled encodings. It cannot establish their semantics on every input.

## Tests

Run in the development shell with one machine at a time.

```sh
export NIX_CONFIG="post-build-hook ="
taskpolicy -c utility nix develop -c cargo test -j4 -p translate -p xtask
taskpolicy -c utility nix develop -c cargo test -j4 --manifest-path userspace/translator/Cargo.toml
taskpolicy -c utility nix develop -c cargo xtask test translate --jobs 1
EPITAPH_TRANSLATE_CASES=16384 EPITAPH_TIMEOUT_SCALE=20 taskpolicy -c utility nix develop -c cargo xtask test translate::cpu --jobs 1
EPITAPH_TRANSLATE_HOST=aarch64 taskpolicy -c utility nix develop -c tests/translate/bench compare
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
  [Family tables](../userspace/translator/examples/vectors/families.rs)
  exercise scalar and packed operations, immediate shifts, special
  floating values, carry chains, vector register aliases, indexed
  accesses and both outcomes of pair comparisons. Each encoding runs
  through the standalone and linked paths when the instruction falls
  through. [Integer tests](../userspace/translator/examples/vectors/integer.rs)
  cover condition codes, bit strings, register aliases, locked operations,
  acquire and release, LSE where present and pair addressing modes.
  Branch tests rejoin at a common address after conditionally skipping
  a register write. The host executes its own encodings directly.
  Undefined flags are identified in the tables.
  [Long programs](../userspace/translator/examples/vectors/program.rs)
  preload linked units for sixteen calls interspersed with random
  arithmetic, branches, carry consumers and memory accesses. Their final
  store crosses into a protected page at each split from one to fifteen
  bytes. The signal handler checks the writable prefix, records the
  fault state and enables the second page for a retry. The test compares
  the recovered state with the final registers and checks the matching
  guest against direct execution, including flags and memory contents.
  These cases do not exhaust all encodings or register assignments.
- `translate::programs` compares native and translated output for C,
  Rust, atomics, file metadata, pipes and floating point on both guest
  architectures. Rust tests include a core-only program and a
  standard-library Vec reversal with formatted output. Both use the C
  entry point. Rust's normal entry point attempts guest signal setup
  and aborts on ENOSYS.
- `translate::fault` checks a bad access, illegal instruction bytes and
  address, a divide error and the terminating signals.
- `translate::ordering` runs 4096 rounds of message passing, fenced
  store buffering and contended increments per guest with two host
  threads executing generated code. It also exercises available host
  features. These tests cover ordering within generated code independently
  of guest thread creation.

Runtime tests check direct linking, unlinking, indirect tag collisions,
cache invalidation, alignment retries, conditional branches and deep
recursion. A synthetic signal frame checks the PC, deferred flags and
all pinned registers at a load and its alignment fallback. Library tests
compare the register table, decode emitted text with independent
disassemblers and check recovery rules at faults and alignment stubs.

The x86 recording in [tests/translate](../tests/translate/x86_64.txt)
has 64 provisional cases from Linux under QEMU TCG. Replay regenerates
the inputs from the versioned seed and checks the recorded results.
To replace it on a real x86_64 Linux CPU, run the static x86_64 example
built by the test boot from the checkout root.

```sh
userspace/translator/target/x86_64-unknown-linux-musl/release/examples/vectors record 4096 > tests/translate/x86_64.txt
```

## Throughput measurements

[The benchmark](../tests/translate/bench) runs on Linux with one VM at
a time. Set `EPITAPH_TRANSLATE_HOST` to `aarch64` or `x86_64`. The
default workload list is `gzip bzip2 sha256sum links dense vm`. Set
`EPITAPH_TRANSLATE_WORK="sqlite zstd"` for the additional static
packages. An optional `compare` argument includes QEMU user mode on
both hosts and box64 and FEX on Arm. Set `EPITAPH_TRANSLATE_WORK=short`
for small process-level tests, including the unsupported thread case.
The short mode reports ratios including startup.

The compression and hashing programs take the same deterministic stream
of three-bit symbols, in units of 64 KiB. gzip, bzip2 and sha256sum are
applets from the nixpkgs static BusyBox for each architecture. zstd runs
with one thread. SQLite executes a recursive integer sum in memory, in
units of 4096 rows. The [C kernels](../tests/translate/work.c) use the
same source at -O2 with loop and SLP vectorization disabled. One unit of
`links` follows a shuffled cycle of 65536 indices. `dense` multiplies
96 by 96 integer matrices. `vm` dispatches through function pointers.

[The driver](../userspace/translator/examples/timing.rs) first measures
five launches with zero work. The count table in the driver fixes the
input size per host across runs. A workload without a count doubles or
scales its input until the native median after startup reaches 300 ms. It runs each tool five
times on that input and compares every byte of output with native. Input
generation and output comparison are outside the timer. Each child has
a 30-second alarm. A failure has no ratio. Each row compares identical inputs on one host.

Use `tests/translate/bench profile` for one instrumented execution per
workload, with output checked against native. This build alone links the
disassemblers. It splits the selected host code at branches, continuations
and destinations. Each run increments a private counter without changing
the incoming flags. Relocation adjusts link sites, recovery offsets and
alignment branches. The report counts the original instructions, including
entry, exit and link code, and excludes probes and dispatcher work.
Per-form totals use the guest PC map, excluding shared entry and link
stubs. They are sorted by excess host instructions over guest instructions.
The three units with the most host work show guest and host assembly
together. Entry counts include internal jumps to the entry address.
An alignment retry counts the replacement branch and the executed stub,
excluding the faulting attempt. Profile runs do not measure throughput.

The machine is an Apple M6. Both Linux VMs use four virtual CPUs.
Native means the Linux binary compiled for that VM's instruction set.
The application and emulator packages come from the same pinned nixpkgs
revision as the test image. The static programs include BusyBox 1.37,
SQLite 3.54.1 and zstd 1.6.0.

All times below are milliseconds. The first two columns of times
give the native and translator zero-work medians. Compile is the median
cumulative time to translate and publish code during a full run. The
remaining times are full-run medians minus each tool's own startup
median. Compilation is included in elapsed time and is not subtracted a
second time. Ratios divide by native elapsed time on the same host.
Tools can advertise different CPU features, so a given executable can
select different optimized routines. No hardware ordering mode is
assumed. Host load and CPU frequency can vary during a run.

### x86_64 guests on Arm under Apple's hypervisor

| Work | Count | Native start | Translator start | Compile | Native | Translator | QEMU | box64 | FEX |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| gzip | 130 | 0.13 | 10.01 | 9.48 | 932.4 | 1434.4 (1.54×) | 1584.9 (1.70×) | 708.4 (0.76×) | 767.5 (0.82×) |
| bzip2 | 128 | 0.43 | 14.02 | 16.38 | 559.3 | 1398.6 (2.50×) | 2783.8 (4.98×) | 481.9 (0.86×) | 603.6 (1.08×) |
| sha256sum | 2688 | 0.09 | 7.41 | 7.85 | 607.4 | 911.9 (1.50×) | 1338.6 (2.20×) | 307.8 (0.51×) | 152.0 (0.25×) |
| links | 3328 | 0.20 | 1.67 | 0.92 | 406.4 | 524.6 (1.29×) | 532.6 (1.31×) | 513.8 (1.26×) | 699.8 (1.72×) |
| dense | 1664 | 0.09 | 0.88 | 1.30 | 654.7 | 1252.5 (1.91×) | 1509.1 (2.31×) | 477.1 (0.73×) | 754.2 (1.15×) |
| vm | 1664 | 0.09 | 0.79 | 0.94 | 412.7 | 711.3 (1.72×) | 1952.1 (4.73×) | 733.2 (1.78×) | 608.5 (1.47×) |
| sqlite | 1536 | 0.24 | 77.56 | 67.55 | 421.6 | 5173.1 (12.27×) | 13431.3 (31.86×) | 1177.0 (2.79×) | 1632.9 (3.87×) |
| zstd | 1280 | 0.12 | 15.56 | 45.04 | 485.4 | 2573.7 (5.30×) | 2457.4 (5.06×) | 362.4 (0.75×) | 755.2 (1.56×) |
| Geometric mean | | | | | 1.00× | 2.51× | 3.79× | 1.02× | 1.19× |

### Arm guests on an emulated x86_64 host

QEMU TCG executes the entire x86_64 VM on an Arm machine. The QEMU
column includes user-mode emulation inside that VM. These numbers
cannot establish performance on a physical x86_64 CPU.

| Work | Count | Native start | Translator start | Compile | Native | Translator | QEMU |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| gzip | 21 | 2.40 | 121.79 | 123.80 | 545.0 | 2145.6 (3.94×) | 3700.0 (6.79×) |
| bzip2 | 13 | 2.68 | 104.45 | 137.70 | 513.8 | 1586.8 (3.09×) | 2867.2 (5.58×) |
| sha256sum | 384 | 1.48 | 112.38 | 95.58 | 486.5 | 3748.8 (7.71×) | 4001.3 (8.23×) |
| sqlite | 38 | 3.33 | 1038.97 | 818.49 | 425.4 | 1286.5 (3.02×) | 5475.0 (12.87×) |
| zstd | 146 | 1.51 | 253.50 | 448.75 | 535.1 | 2579.6 (4.82×) | 3809.7 (7.12×) |
| links | 1664 | 1.94 | 21.22 | 14.00 | 411.8 | 1537.8 (3.73×) | 2490.5 (6.05×) |
| dense | 128 | 1.21 | 17.28 | 14.56 | 390.6 | 2431.1 (6.22×) | 3519.8 (9.01×) |
| vm | 512 | 1.03 | 16.20 | 13.59 | 495.0 | 1843.4 (3.72×) | 13563.2 (27.40×) |
| Geometric mean | | | | | 1.00× | 4.31× | 8.99× |

The Arm comparison used a single eight-workload run. The x86 comparison
used one boot for the five applications and one for the three kernels.
Repeated calibration can change both the work count and the ratio.
For example, at 1536 SQLite repetitions on Arm a separate run took
731 ms natively and 4396 ms translated. The variation in the native
baseline makes small differences between tools inconclusive.

### Effects observed in separate runs

These are selected median comparisons on the same machine. Inputs
calibrated to different counts are normalized per repetition. The numbers
come from individual runs and cannot be added to predict the
geometric mean. Host contention and frequency changes preclude
attributing small differences to one cause.

| Change | Host and work | Observation |
| --- | --- | --- |
| Direct links and inline lookups | Arm, 1664 indirect-call repetitions | 4942 to 2460 ms after subtracting startup |
| Pinned registers | Arm, matrix | 5.40 to 4.10 ms per repetition. Indirect calls stayed near 2.5 seconds |
| Direct register operands and result coalescing | Arm, three kernels | Geometric mean from 5.69× to 2.81× |
| Native integer flags and branches | Arm, three kernels | Geometric mean from 2.81× to 2.10× |
| Paired host calls and returns | Arm, 1664 indirect-call repetitions | 897 to 801 ms |
| Widening signed products and simpler masks | Arm, matrix | 3.28× to 2.88× |
| Recover transient carry and overflow on faults | Arm, 1664 matrix repetitions | 1138 to 764 ms |
| Two local register slots | Emulated x86, matrix | 30.8 to 28.9 ms per repetition |
| Indexed loads and multiply-add selection | Emulated x86, matrix | 28.9 to 27.2 ms per repetition |
| Move independent compares next to branches and fold immediates | Emulated x86, matrix | 27.2 to 25.2 ms per repetition |
| Keep Arm loop comparisons live on x86 | Emulated x86, matrix | 25.2 to 21.7 ms per repetition. Pointer chasing stayed at 0.86 ms |
| Packed register selection, slot reuse and self tests together | Arm, zstd | 2.04 to 1.48 ms per input block. Native also fell from 0.35 to 0.23 ms per block |

The register and ordering contracts also serve correctness. There is
no isolated throughput estimate for address placement, graph building,
barrier fallback, RCpc2, FlagM, or the choice of individual registers.
The code reservation keeps more units within branch range. In separate
Arm runs, median compile and publish time for SQLite went from 65 ms
to 68 ms. On the emulated x86 host it went from 1026 ms to 818 ms.
These measurements include other changes to the instruction set and
do not isolate the cost of virtual memory operations.

A trial using a native rotate for SHA-256 showed no improvement.
Elapsed time relative to native rose from 2.48× to 3.37×
on Arm and from 7.20× to 7.47× on the emulated x86 host. Load varied
between runs. The optimization was dropped and the rotate tests kept.

The xz executable attempts to install a guest signal handler and exits
when rt_sigaction returns ENOSYS. It has no measured throughput here.
