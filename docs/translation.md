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
the following PC. Standalone blocks return a checked division token
with the PC on the instruction. Linked units fetch the divisor before
touching the dividend.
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
with the program headers
in a loadable segment. It rejects overlapping pages, writable executable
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
addressing, repeated strings, exchanges
and a subset of LOCK. Arm includes indexing and writeback, pairs,
conditional selects and compares, single and paired exclusives, CRC32,
CRC32C and a subset of LSE. CPUID advertises a synthetic vendor, CMOV,
CMPXCHG16B, POPCNT, long mode and SYSCALL. The Arm auxiliary vector
advertises CRC32. Both CRC polynomials have a software path.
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

The legacy SSE encodings include packed and scalar square roots,
variable shifts, arithmetic, unpacking and shuffles. SSE3 coverage
includes horizontal and alternating arithmetic, duplicate moves,
unaligned loads and truncation to integer memory operands. SSSE3 uses
the same lane rules for XMM and MMX, including byte table lookups,
rounded products, horizontal arithmetic and saturation. SSE4 integer
support includes widening, signed and unsigned min and max, packed
products, equality, signed 64-bit comparison, PTEST, blends, insertion
and extraction. Narrow memory sources load only the bytes used by the
widening operation.

Missing instructions include x87 transcendental and environment
operations, FXSAVE, FXRSTOR, parts of SSE and SSE2, SSE4.1 floating
point dot products and rounding, SSE4.2 string comparisons, AES and SHA
instructions, and parts of Arm base and Advanced SIMD.
The x87 implementation assumes masked exceptions. Unsupported extended
encodings, stack faults and exception flags have limited coverage.
Misaligned locked operations can fault on Arm. A ten-byte x87 store
can commit the low eight bytes before the upper two fault. Decoder
tests sample the supported families and cannot rule out every reserved
encoding. The assembler modules provide named instruction constructors
and branch fixups. Independent disassembly checks sampled encodings.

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
  [Stack tests](../userspace/translator/examples/vectors/x87.rs)
  load random signed integers and compare all ten stored result bytes
  after arithmetic in each rounding direction. They also exercise
  conversions, partial reductions, comparisons and special values.
  QEMU TCG can report zero quotient bits after a completed FPREM1.
  For integer inputs the test independently rounds the quotient to
  nearest with ties to even and checks C0, C3 and C1 against its low
  three bits, as specified in the [Intel SDM, volume 1](https://cdrdv2-public.intel.com/843827/253665-sdm-vol-1-dec-24.pdf#page=207).
  [Long programs](../userspace/translator/examples/vectors/program.rs)
  preload linked units for sixteen calls interspersed with random
  arithmetic, branches, carry consumers and memory accesses. Their final
  vector store crosses into a protected page at each split from one
  to fifteen bytes. Arm also exercises STP at these splits. The signal handler checks the writable prefix,
  records the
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
It runs each tool five times on that input and compares every byte of output with native. Input
generation and output comparison are outside the timer. Each child has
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

The machine is an Apple M6. Both Linux VMs use four virtual CPUs.
Native means the Linux binary compiled for that VM's instruction set.
The application and emulator packages come from the same pinned nixpkgs
revision as the test image. The static programs include BusyBox 1.37,
SQLite 3.54.1 and zstd 1.6.0.

All times below are milliseconds. The first two columns of times
give the native and translator zero-work medians. Compile is the median
cumulative time to translate and publish code during a full run. The
Host/guest column reports dynamic host instructions per guest
instruction. All other times are full-run medians minus each tool's
own startup median. Compilation is included in elapsed time and is
not subtracted a second time. Ratios divide by native elapsed time on the same host.
Tools can advertise different CPU features, so a given executable can
select different optimized routines. No hardware ordering mode is
assumed. Host load and CPU frequency can vary during a run.

The first mean covers the eight integer and application workloads ending
with vm. The second includes all workloads with valid results from each
tool on the host. Both are geometric means of ratios, with equal weight
for each workload. Separate boots use smaller groups of workloads to
bound the duration of individual runs. Each row uses one boot for
all of its timing columns. Instruction counts come from separate runs.

### x86_64 guests on Arm under Apple's hypervisor

One-line startup took 0.06 ms natively, 0.75 ms with the translator,
1.69 ms with QEMU, 1.61 ms with box64 and 2.62 ms with FEX.

| Work | Count | Native start | Translator start | Compile | Host/guest | Native | Translator | QEMU | box64 | FEX |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| sqlite | 1536 | 0.22 | 64.69 | 61.92 | 2.792 | 401.6 | 1716.9 (4.28×) | 6976.4 (17.37×) | 1113.4 (2.77×) | 1460.4 (3.64×) |
| zstd | 1280 | 0.11 | 12.66 | 32.02 | 2.783 | 302.2 | 841.7 (2.79×) | 1518.1 (5.02×) | 356.2 (1.18×) | 839.4 (2.78×) |
| sha256sum | 2688 | 0.11 | 6.51 | 7.13 | 1.517 | 428.3 | 765.0 (1.79×) | 831.7 (1.94×) | 341.8 (0.80×) | 155.5 (0.36×) |
| bzip2 | 128 | 0.13 | 5.46 | 10.26 | 2.495 | 440.9 | 718.9 (1.63×) | 2760.9 (6.26×) | 534.4 (1.21×) | 644.6 (1.46×) |
| dense | 1664 | 0.09 | 0.86 | 1.09 | 2.153 | 414.0 | 754.0 (1.82×) | 1445.3 (3.49×) | 285.9 (0.69×) | 794.4 (1.92×) |
| gzip | 130 | 0.15 | 8.15 | 18.61 | 3.047 | 819.3 | 1644.7 (2.01×) | 1627.4 (1.99×) | 777.7 (0.95×) | 695.2 (0.85×) |
| links | 3328 | 0.19 | 0.90 | 0.85 | 2.181 | 408.0 | 516.1 (1.26×) | 525.1 (1.29×) | 505.3 (1.24×) | 505.4 (1.24×) |
| vm | 1664 | 0.08 | 0.71 | 1.39 | 3.812 | 422.7 | 781.8 (1.85×) | 1640.3 (3.88×) | 725.9 (1.72×) | 607.3 (1.44×) |
| mandelbrot | 49152 | 0.07 | 0.69 | 0.89 | 3.453 | 558.1 | 1189.6 (2.13×) | 9016.3 (16.16×) | 1139.8 (2.04×) | 586.1 (1.05×) |
| strings | 2304 | 0.13 | 0.98 | 1.02 | 2.445 | 481.4 | 1344.3 (2.79×) | 3821.3 (7.94×) | 627.4 (1.30×) | 566.9 (1.18×) |
| lua | 32768 | 0.17 | 36.25 | 30.76 | 2.917 | 1675.0 | 2234.7 (1.33×) | 19902.0 (11.88×) | 2099.3 (1.25×) | 1331.2 (0.80×) |
| json | 5120 | 0.15 | 5.78 | 10.44 | 3.007 | 1044.9 | 1828.0 (1.75×) | 12012.2 (11.50×) | 1145.9 (1.10×) | 1110.0 (1.06×) |
| aes-ctr | 2560 | 1.38 | 67.53 | 55.00 | 1.930 | 880.4 | 2248.1 (2.55×) | 819.3 (0.93×) | 382.0 (0.43×) | 450.7 (0.51×) |
| sha256 | 3712 | 0.53 | 37.29 | 34.27 | 1.510 | 405.3 | 472.6 (1.17×) | 745.0 (1.84×) | 384.1 (0.95×) | 208.2 (0.51×) |
| Mean of 8 |  |  |  |  |  | 1.00× | 2.04× | 3.72× | 1.20× | 1.41× |
| Mean of 14 |  |  |  |  |  | 1.00× | 1.96× | 4.42× | 1.14× | 1.11× |

The one-line median includes 0.62 ms of translation. Another five-run
sample took 1.25 ms, including 0.97 ms of translation. Both are below
5 ms. The absolute times and ratios for long runs varied substantially.
For example, a separate sample with the same inputs gave the following
startup-subtracted times.

| Work | Native (ms) | Translator (ms) | Ratio |
| --- | ---: | ---: | ---: |
| sqlite | 1039.2 | 2135.1 | 2.06× |
| zstd | 644.1 | 934.8 | 1.45× |
| mandelbrot | 560.4 | 1279.7 | 2.28× |
| lua | 467.5 | 2091.1 | 4.47× |
| sha256 | 1621.8 | 565.1 | 0.35× |

Native time for these workloads varied by up to a factor of four.
The main table uses the latest complete comparison for each
workload. The two samples span different host loads and code selections.
They cannot isolate the timing gain from a single change.

The JSON row includes the last successful box64 measurement. In two
other samples box64 terminated with SIGSEGV. The translator produced
the correct output both times, taking 1403.0 ms and 1402.2 ms after
startup against 367.9 ms and 374.9 ms natively. Using the latter
sample would give a 14-workload translator mean of 2.07×. Excluding
JSON from all tools gives 1.98× for the translator, 4.11× for QEMU,
1.15× for box64 and 1.11× for FEX.

### Arm guests on an emulated x86_64 host

QEMU TCG executes the whole x86_64 VM. The QEMU column includes
user-mode emulation inside that VM. Ratios on a hardware x86_64 host
can differ.

One-line startup took 2.66 ms natively, 42.20 ms with the translator
and 49.51 ms with QEMU.

| Work | Count | Native start | Translator start | Compile | Host/guest | Native | Translator | QEMU |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| sqlite | 38 | 5.16 | 1639.77 | 716.57 | 3.832 | 613.7 | 534.0 (0.87×) | 3677.0 (5.99×) |
| zstd | 146 | 2.83 | 274.75 | 640.26 | 4.390 | 591.6 | 2883.8 (4.87×) | 3653.7 (6.18×) |
| sha256sum | 384 | 1.33 | 106.07 | 75.02 | 2.852 | 492.9 | 3247.0 (6.59×) | 3617.5 (7.34×) |
| bzip2 | 13 | 2.80 | 88.65 | 117.65 | 3.813 | 623.7 | 1604.5 (2.57×) | 2826.1 (4.53×) |
| dense | 128 | 1.42 | 16.13 | 12.64 | 2.037 | 389.9 | 2427.8 (6.23×) | 3432.7 (8.80×) |
| gzip | 21 | 2.33 | 113.98 | 104.13 | 4.438 | 493.9 | 2243.4 (4.54×) | 4871.4 (9.86×) |
| links | 1664 | 2.01 | 19.17 | 11.28 | 4.336 | 406.0 | 1400.2 (3.45×) | 2360.9 (5.82×) |
| vm | 512 | 1.11 | 14.67 | 12.14 | 3.842 | 495.6 | 1863.1 (3.76×) | 13755.1 (27.75×) |
| mandelbrot | 2816 | 1.04 | 15.17 | 13.23 | 6.300 | 396.9 | 1657.3 (4.18×) | 14515.0 (36.57×) |
| strings | 156 | 1.42 | 18.08 | 14.26 | 2.955 | 530.0 | 1435.2 (2.71×) | 3260.7 (6.15×) |
| lua | 896 | 6.43 | 633.46 | 421.45 | 4.280 | 522.1 | 1820.7 (3.49×) | 20132.1 (38.56×) |
| json | 174 | 2.51 | 121.02 | 152.98 | 4.127 | 441.0 | 1530.9 (3.47×) | 5734.7 (13.00×) |
| aes-ctr | 640 | 12.74 | 1004.37 | 522.64 | 4.270 | 593.9 | 6608.4 (11.13×) | 7444.6 (12.54×) |
| sha256 | 768 | 9.26 | 776.99 | 453.69 | 3.270 | 484.3 | 5389.6 (11.13×) | 4363.7 (9.01×) |
| Mean of 8 |  |  |  |  |  | 1.00× | 3.57× | 8.03× |
| Mean of 14 |  |  |  |  |  | 1.00× | 4.15× | 10.58× |

On the emulated x86 host the SQLite full run took 2173.8 ms with the
translator and 618.9 ms natively. Its large startup cost makes the
subtracted result unreliable. A separate five-run sample with the
same input took 2157.1 ms with the translator and 629.1 ms natively.
The translator's startup median rose to 1792.9 ms, reducing the ratio
after subtraction to 0.59×. Neither sample shows a shorter total
runtime than native. The repeat gave 2.79× for zstd. The tables and
means retain the first sample for both workloads.

### Startup of the comparison tools

These zero-work medians in milliseconds are the amounts subtracted
from the other emulators' full-run medians in the tables above.

| Work | QEMU on Arm | box64 on Arm | FEX on Arm | QEMU on emulated x86_64 |
| --- | ---: | ---: | ---: | ---: |
| sqlite | 24.79 | 23.95 | 34.12 | 4414.26 |
| zstd | 6.35 | 6.66 | 9.86 | 333.89 |
| sha256sum | 4.60 | 3.54 | 4.51 | 201.30 |
| bzip2 | 4.10 | 3.78 | 4.93 | 134.27 |
| dense | 1.85 | 1.59 | 2.00 | 56.81 |
| gzip | 5.53 | 4.07 | 5.73 | 138.91 |
| links | 2.21 | 1.57 | 2.10 | 41.36 |
| vm | 1.72 | 1.49 | 1.93 | 40.81 |
| mandelbrot | 1.65 | 1.54 | 1.93 | 39.07 |
| strings | 2.22 | 1.97 | 2.54 | 39.54 |
| lua | 15.40 | 12.59 | 21.29 | 753.10 |
| json | 3.61 | 4.61 | 4.19 | 221.54 |
| aes-ctr | 34.51 | 24.98 | 32.62 | 2170.62 |
| sha256 | 20.78 | 15.23 | 17.36 | 885.99 |

### Instruction costs

Dynamic counts include linked code and omit dispatcher work. Compiling
with counters changes the layout and execution time. Comparing instruction
counts avoids attributing changes in CPU frequency to the translator.
The measurements below use the fixed inputs from the tables.

| Selection | Program and host | Measured effect |
| --- | --- | --- |
| Checked division in generated code | SQLite on Arm | 6,291,901 division exits reduced to zero |
| Empty repeat count in generated code | SQLite on Arm | 25,165,940 miscellaneous exits reduced to zero |
| Narrow arithmetic with native flags | SQLite on Arm | TEST byte in memory 49.56 to 8.56 instructions, AND byte in memory 62 to 11 |
| Byte immediate masks and comparison with zero | SQLite on Arm | TEST byte in memory 8.56 to 5.25 instructions, CMP byte in memory 7.25 to 5.58 |
| Register shifts with a separate zero path | zstd on Arm | SHR by CL 138.02 to 12.61 instructions |
| Direction and count outside the copy loop | zstd on Arm | MOVSQ 39.99 to 9 instructions per counted iteration |
| Single byte transfer | SQLite on Arm | MOVSB 16 to 7 instructions |
| Shared stack operands | SQLite on Arm | Direct call 13 to 10 instructions, return 12.09 to 9 |
| Scalar floating point and comparison | Mandelbrot on Arm | 9 instructions per UCOMISD and 6 per register MULSD with inline NaN handling |
| Separate NaN path and use of dead flags | Mandelbrot on Arm | ADDSD, SUBSD and MULSD 6 to 4 instructions each. Overall 4.539 to 3.453 host instructions per guest instruction |
| Separate NaN path and use of dead flags | Lua on Arm | 2.955 to 2.917 host instructions per guest instruction |
| Shifted operands and rotates | sha256sum on emulated x86 | 8.237 to 2.873 host instructions per guest instruction |
| Shifted operands and rotates | zstd on emulated x86 | 6.206 to 5.397 host instructions per guest instruction |

For Mandelbrot the general floating-point expressions took 22174.5 ms
after startup, with a native median of 580.9 ms. Selecting scalar
arithmetic but expanding comparisons used 10.337 host instructions
per guest instruction. Selecting both brings the count to 3.453.
The full run with both selections took 1190.3 ms, including startup.

The emulated x86 host uses 5.49 host instructions per pre-indexed
64-bit STP in SQLite and 9.81 per register CCMP W in zstd. Expanding
those forms into individual operations costs 12.35 and 89.33
respectively. Selecting those forms and the related branch and immediate
forms reduces SQLite from 4.863 to 3.832 host instructions per guest
instruction and zstd from 5.397 to 4.390.

Across these selections SQLite on Arm went from 7.119 to 2.792 host
instructions per guest instruction, zstd from 8.555 to 2.783, sha256sum
from 2.580 to 1.517, bzip2 from 4.201 to 2.495 and the integer matrix
product from 2.227 to 2.153. A separate pair of Arm runs with the
same SQLite input took 6522 and 1767 ms including startup with
page-per-unit and shared mappings respectively. Cumulative compilation
took 90 and 55 ms. Native time varied across the runs, so these timings
do not isolate the effect of layout and cache locality. The fault index,
assembler organization, vector transfer fault handling and feature
detection have no isolated elapsed-time measurements.

### Limits of the measurements

The timer for OpenSSL speed requires guest signal handlers. Fixed-input
encryption and hashing avoid that dependency. The static Arm packages
for jq, ripgrep and Python were unavailable from the binary cache.
The JSON parser runs under musl startup to avoid Rust's signal setup.
The xz executable requires rt_sigaction and has no throughput result.
