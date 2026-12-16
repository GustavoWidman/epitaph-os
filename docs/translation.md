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
instruction, 64 instructions or 1024 intermediate operations, whichever
comes first. The decoder checks both limits between instructions. A
valid prefix runs before a decode error on the next instruction. A
block contains relocatable bytes for a C function taking a state
pointer, a sorted list of guest PCs and host byte offsets, and an exit.
Direct and conditional exits retain their targets.
The state holds the chosen next PC. Calls retain the return PC, and
returns are distinct from other indirect jumps. A supervisor trap saves
the following PC. Standalone blocks return a checked division token
with the PC on the instruction. Linked units fetch the divisor before
touching the dividend.
Host division runs inline when the quotient fits. A checked exit
retains the original dividend and guest PC on zero or overflow.

[The IR](../crates/translate/src/ir.rs) is a sequence of guest instructions.
Each instruction has an ordered list of operations with two operands each.
An operand is a constant, an incoming state slot or a temporary defined
earlier in the instruction. Operations cover integer and scalar floating
point computation, loads, stores, atomic read-modify-write, fences and an
early exit for a zero repeat count or failed reservation. Register writes
commit together after the last possible fault. This makes address
writeback and overlapping sources and destinations explicit.

The builder folds constants. A reverse walk marks live definitions
in place and discards overwritten results. Allocation reuses scratch
storage and records temporary locations in one array per block. A [unit](../crates/translate/src/unit.rs)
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
value is zero for a lookup miss or a one-based index into the table of
traps, checked divisions and x87 operations.

[The register table](../crates/translate/src/lib.rs) uses instruction
encoding numbers. The same mapping applies inside a unit and at links.
On Arm, X0 holds the state pointer, X29 the lookup table and SP the host
stack. X26 is the stack base for return records and X30 carries the
host return address. X18 stays free. V16 through V31 hold XMM0 through
XMM15. The x86 Linux system call number is in X6. Arguments in order
are X13, X12, X8, X16, X14 and X15.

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
A block with a branch back to itself gets priority for these registers.
Calls can share the unit with a loop. The caller reloads its locals
after a matched return because the callee can use different slots.

| Guest aarch64 | Host x86_64 |
| --- | --- |
| X0, X1, X2, X3 | R9, RBP, R8, RBX |
| X8, X9, SP | R12, R13, R14 |

For an x86 guest on Arm, NZCV contains SF, ZF, inverted CF and OF at
unit boundaries. A subtraction sets this carry directly. An addition
inverts it when carry is live. If the only possible observer is a
fault, the instruction map can instead record direct carry or the
full signed 32-bit product in X4. A product outside the signed 32-bit
range sets both CF and OF. Shifts can keep the original operand in
X4 until the next flag writer. The fault handler reconstructs status
from that operand and the immediate or unchanged CL. A masked count of
zero takes the incoming flags. Alignment stubs inherit the same rule.
Even parity of the low byte of X27 gives PF. Bit 4 of X28 gives AF. These
operands let a branch read ZF without calculating parity.

For Arm on x86, a conditional branch can read RFLAGS immediately
after arithmetic. A loop ending in an immediate comparison or
counter decrement and a branch to its start can defer writing NZCV
until it exits. The loop
must have no other flag uses, and all faulting operations must be
simple loads at the top. The first iteration has a copy of those
loads with flags in State. The back edge enters another copy with
the subtraction flags in RFLAGS. On a fault in this copy, the runtime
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

The library assumes shared memory unless the caller proves otherwise.
`Features::tso` requires hardware ordering. `Features::private_memory`
allows ordinary accesses and grouping of adjacent operations. The
[dispatcher](../userspace/translator/src/ordering.rs) starts a fresh
x86 ELF on Arm with private memory because it has one guest thread
and copies every segment, stack and heap into private anonymous pages.
Set `EPITAPH_TRANSLATE_ORDERED=1` to start with ordering.

Before a file mapping, shared mapping, shared memory attachment or
thread creation attempt, the dispatcher discards every unit, direct
link, indirect target, fault site and exit token. All subsequent units
use ordered accesses, even after failure or unmapping. This includes
read-only and private file mappings because another process can
modify the file. A future kernel entry with inherited mappings or
threads must start ordered unless it can establish the same invariant.
The trusted guest must only access its own mappings.

Private loads can use a scaled register index. Register pushes, pops
and returns can update the guest stack pointer in the transfer itself.
A forward repeated move can copy 16 bytes at once if both addresses are
16-byte aligned. Neither access can straddle a page, and no earlier
store is needed by a later read within the group. Pointers and count
advance only after the store succeeds. Backward moves, other alignments
and tails use the element loop.

Arm guest acquire, release and barrier instructions
use explicit fences. Plain Arm memory operations require no extra fence
on x86.

Atomic operations use locked x86 instructions or a compare-exchange
loop, and Arm load-exclusive/store-exclusive loops or LSE instructions.
The runtime supplies RCpc, RCpc2, FlagM and LSE from the host. FlagM
allows CFINV to invert carry in one instruction. Feature detection stays in the runtime.
The Arm guest exclusive monitor saves address, width and value. A
conditional store checks the reservation and compares the saved value
atomically. An intervening guest store, trap or CLREX clears the
reservation. This cannot detect another writer changing a value and
changing it back. It is sufficient only for private guest memory in this
single-threaded runtime. Misaligned locked x86 operations can fault on
Arm. A single Q or XMM move uses one host vector access. Integer
STP and STNP assemble both values before one 8-byte or 16-byte store.
Vector pairs and structure transfers can issue multiple accesses,
leaving an earlier store visible on a later fault. There is no general
guarantee of atomicity for unaligned or split accesses.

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
range. On Linux the runtime tries two shared mappings of a memfd, one
read/write and one read/execute. It checks that a write through the
first mapping is visible through the second before using this arrangement.
Units start at 64-byte boundaries and can share pages. The dispatcher
writes through the writable alias while guest execution is stopped.
On Arm it cleans data cache lines at the write address and invalidates
instruction cache lines at the execution address.

When shared executable mappings are unavailable each unit owns whole
pages. The runtime switches these between read/write and read/execute
when publishing or patching. If neither range is available or the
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
with the program headers in a loadable segment. It rejects overlapping pages, writable executable
segments and PT_INTERP. The decoder reads the original executable file
bytes. Dynamic loading, executable mappings and self-modifying code
are unsupported.

The cache indexes units by guest entry PC. Each miss translates and
publishes one unit. Known external direct targets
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
normalizes open, stat, lstat, access, readlink, poll and pipe into their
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
addressing, repeated strings, exchanges and a subset of LOCK. Arm
includes indexing and writeback, pairs,
conditional selects and compares, single and paired exclusives, CRC32,
CRC32C and a subset of LSE. CPUID advertises a synthetic vendor, CMOV,
CMPXCHG16B, POPCNT, long mode and SYSCALL. The Arm auxiliary vector
advertises CRC32. Both CRC polynomials have a software path.
MOVBE swaps bytes at the memory operand width. PCLMULQDQ uses PMULL
or PCLMULQDQ for register operands on supporting hosts, with a scalar
polynomial product for other cases. The six legacy
[AES-NI instructions](../crates/translate/src/x86/aes.rs) use field arithmetic
on eight bytes at once without table lookups. Register forms can use
AES-NI or the Arm AES extension. Arm adds the key before substitution,
so the [Arm emitter](../crates/translate/src/emit/arm/asm/aes.rs)
uses a zero input and the x86 state as the first key, then adds
the x86 key after the round. The four legacy SSE4.2
[packed string comparisons](../crates/translate/src/x86/packed_strings.rs)
use scalar operations for aggregation, validity and mask selection.
CPUID omits the SSE family while baseline floating-point support is
incomplete.

Vector support includes moves, integer logic and arithmetic, selected
saturation and permutation operations, Arm structure transfers, scalar
and packed floating arithmetic, comparisons, integer conversion and
truncation. A register-only packed integer operation can lower to one
NEON instruction on Arm, or two loads, an SSE2 operation and a store
on x86. The host uses default rounding. The IR chooses NaN results
and handles the two architectures' different invalid truncation values.
A scalar operation on pinned XMM registers can use the Arm scalar
instruction and insert the low lane, preserving the upper bits. A NaN
result branches to a separate copy of the expression that selects
the guest payload. If no subsequent instruction or fault can observe
the incoming flags, FCMP can test the result for NaN. Otherwise
FCMEQ does the test while preserving NZCV. Ordered and
unordered comparisons use host floating-point condition codes.
If neither successor reads the flags before replacing them, an x86
unsigned branch can use the signed condition for the same pair of
ordered and unordered outcomes from FCMP.
Arm FPCR and FPSR can be read and written. Saturating operations update
QC. The remaining arithmetic does not track all floating-point exceptions
or honor nondefault FPCR or MXCSR modes.

[The x87 stack](../crates/translate/src/x86/x87.rs) holds eight explicit
64-bit significands with sign and exponent words. A generated load or
store precedes the dispatcher operation that changes the stack. Narrow
stores use conversions prepared when the top value or control word
changes. Integer arithmetic with a 128-bit accumulator preserves all 64
significand bits through addition, subtraction, multiplication and
division. A sticky bit records discarded nonzero bits. The control word
selects rounding direction and a precision of 24, 53 or 64 bits.

MMX operations use the physical x87 registers. The selector maps each
number to the corresponding logical slot using TOP. Once the guest
memory operation succeeds, the dispatcher rotates the values into
physical order, marks the stack full and writes the destination with an
all-ones sign and exponent word. EMMS marks all eight slots empty.
Integer lane operations share their implementation with SSE2.

Missing instructions include x87 transcendental and environment
operations, FXSAVE, FXRSTOR, parts of SSE through SSE4.2, SHA,
AVX, AVX2, BMI, F16C and FMA, and parts of Arm base and Advanced SIMD.
The x87 implementation assumes masked exceptions. Unsupported extended
encodings, stack faults and exception flags have limited coverage.
Misaligned locked operations can fault on Arm. A ten-byte x87 store
can commit the low eight bytes before the upper two fault. Decoder
tests sample the supported families and cannot rule out every reserved
encoding. The assembler modules provide named instruction constructors
and branch fixups. Independent disassembly checks sampled encodings.

## Tests

Run from the checkout root with one machine at a time.

```sh
export NIX_CONFIG="post-build-hook ="
taskpolicy -c utility nix develop --builders '' -c cargo test -j4 -p translate -p xtask
taskpolicy -c utility nix develop --builders '' -c cargo test -j4 --manifest-path userspace/translator/Cargo.toml
taskpolicy -c utility nix develop --builders '' -c cargo xtask test translate --jobs 1
EPITAPH_TRANSLATE_CASES=16384 EPITAPH_TIMEOUT_SCALE=20 taskpolicy -c utility nix develop --builders '' -c cargo xtask test translate::cpu --jobs 1
EPITAPH_TRANSLATE_HOST=aarch64 taskpolicy -c utility nix develop --builders '' -c tests/translate/bench compare
```

The library tests interpret the IR before and after pruning, including
faults. They check 2048 operand pairs for add and subtract on both
architectures, 4096 x86 addressing encodings against iced-x86 and 4096
Arm immediate arithmetic encodings against yaxpeax-arm. They also
sample 131072 arbitrary inputs per decoder for acceptance and x86
length agreement, and 16384 byte strings through both decoders and both
emitters for bounded translation.

The dedicated boot runs on Linux and Epitaph for each architecture.
The CPU test runs four processes, each with its own data pages and
fault handler. They reuse immutable mappings for identical code bytes
and generate each standalone and linked translation independently.

- `translate::cpu` checks 512 deterministic cases by default. Half have
  one instruction, the rest two to eight. The generator uses three
  working registers and a fixed memory base, randomized initial state
  and 64 bytes of data. It compares the whole state and data area.
  The host runs its own encodings directly. The tests compare
  standalone and linked code with randomized integer, floating-point,
  vector and x87 inputs. On Arm the x86 cases compare both ordering
  modes, including scaled addresses, overlapping copies and register
  aliases. [Linked programs](../userspace/translator/examples/vectors/program.rs)
  include branches, calls, carry consumers and balanced stack operations.
  A final store crosses a protected page at every split from one to
  fifteen bytes. The handler checks the writable prefix, records the
  fault state and enables the second page for retry. The recovered
  register state must agree with the completed execution.
- `translate::extensions` checks MOVBE and PCLMULQDQ against independent
  byte and bit operations, compares floating-point branches including
  NaNs, verifies loop locals across direct and indirect calls, and
  faults after shifts to check the saved flags.
- `translate::aes` compares rounds and key expansion with independent
  substitution tables and column matrices. It exercises aliases,
  memory operands, software paths and available host instructions.
- `translate::packed_strings` checks every seven-bit control setting
  for each of the four instructions. A slice-based reference handles
  signed ranges, null termination, explicit lengths and mask expansion.
  The reference uses the original signed minimum lengths. The x86 CPU
  check substitutes the equivalent full length for those inputs because
  QEMU TCG reports an empty prefix for the 64-bit minimum.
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

[Additional kernels](../tests/translate/kernel.c) use ordinary -O2 flags.
`mandelbrot` computes escape times in double precision and `strings`
copies 64 KiB buffers and measures their lengths. `hello` prints one
line and reports startup separately. `lua` evaluates a floating-point
recurrence. `json` parses newline-delimited records with serde_json and
sums one integer field. `jq` computes the same reduction. `rg` counts
matching warning lines. Both require the corresponding static packages
for each architecture. The OpenSSL workloads `aes-ctr` and `sha256` use
fixed input sizes and check ciphertext or digest bytes. The separate
`aes` and `sha` commands use OpenSSL speed, which controls its own timer
and requires guest signal support.

[The driver](../userspace/translator/examples/timing.rs) first measures
five launches with zero work. The count table in the driver fixes the
input size per host across runs. A workload without a count doubles or
scales its input until the native median after startup reaches 300 ms.
It runs each tool five times on that input and compares every byte of
output with native. Input generation and comparison are outside the
timer. Each child has
a 30-second alarm by default. Set `EPITAPH_TRANSLATE_BENCH_SECONDS`
when building the timing driver to allow a slower emulator more time
with the same input. A failure has no ratio. Each row compares
identical inputs on one host.

For the full set of fixed-count workloads, run the following in the
development shell. Use one host and one VM at a time.

```sh
export EPITAPH_TRANSLATE_WORK="hello sqlite zstd sha256sum bzip2 dense gzip links vm mandelbrot strings lua json aes-ctr sha256"
export EPITAPH_TRANSLATE_HOST=aarch64
EPITAPH_TRANSLATE_BENCH_SECONDS=75 tests/translate/bench compare
```

Use `tests/translate/bench profile` for one instrumented execution per
workload, with output checked against native. This build alone links the
disassemblers. It splits the selected host code at branches, continuations
and destinations. Each run increments a private counter without changing
the incoming flags. Relocation adjusts link sites, recovery offsets and
alignment branches. The report counts the original instructions, including
entry, exit and link code, and excludes probes and dispatcher work.
Per-form totals use the guest PC map, excluding shared entry and link
stubs. They are sorted by excess host instructions over guest instructions.
A counted string loop contributes one guest iteration per element and
one for an empty transfer. Guest PCs that share an offset can have
indistinguishable entry counts. Code shared between blocks and deferred
exclusive probes can complicate per-form attribution.
The three units with the most host work show guest and host assembly
together. Entry counts include internal jumps to the entry address.
An alignment retry counts the replacement branch and the executed stub,
excluding the faulting attempt. Profile runs do not measure throughput.

The Arm VM runs under the Apple hypervisor. Both Linux VMs use four virtual CPUs.
Native means the Linux binary compiled for that VM's instruction set.
The application and emulator packages come from the same pinned nixpkgs
revision as the test image. The static programs include BusyBox 1.37,
SQLite 3.54.1 and zstd 1.6.0.

### Fixed workloads

The timing columns give elapsed time relative to native for x86_64
guests on Arm. Each tool subtracts its own median startup. Automatic
mode uses the private-memory proof above. Ordered mode forces x86
ordering from entry. Both include compilation and publication. The
compile column gives milliseconds spent on these during the full
automatic run, including startup.

The two instruction columns give executed host instructions per
guest instruction, first for x86_64 guests on Arm in automatic mode
and then for Arm guests on x86_64. Instruction counts come from
separate profile runs. The x86_64 host uses QEMU TCG, so its elapsed
time gives little information about hardware performance.

The first geometric mean ends at `vm`. The second covers all fourteen
rows with equal weight. The Arm timing ratios use the median of
three boots for each translator mode and one comparison boot per
workload for the external tools. Each boot takes five samples.
The comparison runs split the workload list into three groups to
bound the duration of each boot. CPU frequency and host load vary.
Programs can also choose different routines based on CPUID.

| Work | Count | Compile ms | Automatic | Ordered | QEMU | box64 | FEX | Arm host | x86 host |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| sqlite | 1536 | 51.4 | 2.39× | 4.04× | 15.53× | 1.56× | 1.75× | 2.573 | 3.768 |
| zstd | 1280 | 29.0 | 1.52× | 3.06× | 4.36× | 1.21× | 3.20× | 2.325 | 4.241 |
| sha256sum | 2688 | 6.5 | 1.39× | 1.74× | 1.80× | 0.75× | 0.37× | 1.475 | 2.509 |
| bzip2 | 128 | 9.4 | 1.33× | 1.67× | 3.82× | 1.24× | 1.54× | 2.283 | 3.521 |
| dense | 1664 | 1.0 | 0.79× | 1.93× | 3.33× | 0.67× | 1.82× | 1.931 | 1.894 |
| gzip | 130 | 8.0 | 1.00× | 1.25× | 2.25× | 1.29× | 1.29× | 2.571 | 4.415 |
| links | 3328 | 0.8 | 1.03× | 1.29× | 1.32× | 1.29× | 1.31× | 1.457 | 1.011 |
| vm | 1664 | 0.8 | 1.45× | 1.57× | 4.54× | 1.71× | 1.44× | 3.139 | 3.842 |
| mandelbrot | 49152 | 0.9 | 2.11× | 2.13× | 13.43× | 2.08× | 1.13× | 2.906 | 6.300 |
| strings | 2304 | 0.9 | 1.95× | 2.61× | 9.20× | 1.57× | 1.16× | 2.001 | 2.909 |
| lua | 32768 | 22.0 | 3.93× | 4.54× | 41.99× | 4.64× | 3.40× | 2.650 | 4.280 |
| json | 5120 | 6.1 | 2.34× | 3.73× | 22.97× | 2.03× | 2.20× | 2.377 | 4.119 |
| aes-ctr | 2560 | 29.0 | 1.73× | 2.27× | 0.52× | 0.11× | 0.10× | 1.656 | 3.915 |
| sha256 | 3712 | 29.7 | 1.14× | 1.15× | 1.84× | 0.96× | 0.51× | 1.461 | 3.247 |
| Mean of 8 | | | 1.30× | 1.91× | 3.47× | 1.16× | 1.39× | 2.150 | 2.869 |
| Mean of 14 | | | 1.58× | 2.14× | 4.68× | 1.19× | 1.15× | 2.134 | 3.309 |

All outputs matched the native executable on the same host. The
one-line startup median was 0.07 ms natively, 0.73 ms in automatic
mode and 0.62 ms with forced ordering. Only the translator modes
have repeated boots for each ratio. For example, the automatic
sha256sum ratio varied from 1.33× to 3.38× across boots.

Automatic mode spends less time than forced ordering on each workload.
It exceeds 1.5 times the faster of box64 and FEX on SQLite, sha256sum,
Mandelbrot, strings, AES-CTR and SHA-256. The biggest difference is
AES-CTR. OpenSSL selects its software path because the translator
withholds the AES feature bit along with the incomplete SSE family.

The Arm pointer-chasing loop on x86_64 uses one indexed load, one
decrement and one conditional branch. Its base and index can stay
in local registers even if the loop exit leads to a call. Scalar
floating-point code remains expensive in both directions. The
instruction counts exclude work in the dispatcher and do not predict
the effect of caches, branch prediction or parallel execution.
