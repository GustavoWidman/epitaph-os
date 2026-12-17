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

The decoders produce one list of operations and a set of register
commits per instruction. A load or store can fault before those commits.
The [IR](../crates/translate/src/ir.rs) keeps memory effects, floating
point exceptions and every register that a fault might expose live.
A backward pass propagates liveness around loops until it stabilizes.
Emitters can recognize a complete expression, for example a packed
operation, and use a host instruction in place of the scalar expansion.
The expansion also works without optional host features.

The block API emits one C function over a caller-owned `State`. The
[unit API](../crates/translate/src/unit.rs) follows direct edges within
a bounded graph. Fetching an unreadable successor leaves an exit to
the dispatcher. Only an invalid instruction at the requested entry is
an immediate error. Internal branches pass control directly between
instruction bodies. External links enter after the C prologue, with a
common register assignment and a shared floating-point environment.
An exit returns zero for lookup or a one-based token for a system
call, division, fused multiply-add or x87 operation. Exit tokens belong
to the code cache generation that issued them.

## Registers and arithmetic

[The register table](../crates/translate/src/lib.rs) uses instruction
encoding numbers. The same mapping applies inside a unit and at links.
On Arm, X0 holds the state pointer, X29 the lookup table and SP the host
stack. X26 is the lower bound for return records and X30 carries the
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

A matched return reloads the caller's locals. Guest and host stacks stay
separate. The allocator assigns scratch registers within an instruction
and reserves one spill frame for the block.

Arm keeps x86 carry inverted so that subtraction feeds unsigned branches
directly. The fault site describes any pending flag calculation, including
parity and auxiliary carry. A fault can recover a signed multiply's
overflow from the product or a zero idiom's flags from constants.
The reverse backend can fuse a comparison with its immediate branch
consumer. Other Arm flag values live in State.

An x86 guest sees x86-64-v2, AES, PCLMULQDQ, MOVBE and SHA in CPUID.
The runtime chooses optional host instructions separately. In particular
Arm SHA-256 operates on four rounds while the guest consumes two.
The emitter extracts the intermediate words and reuses the final pair
when a shuffle selects the remaining two inputs and the state matches.
V7 holds a zero round key across links so Arm can perform SubBytes and
MixColumns in place before adding the x86 round key.

For x86 guests, entry saves the host floating-point environment and
return restores it. An x86 host uses MXCSR directly. Arm uses FPCR for
rounding and FPSR for cumulative exceptions. It handles input denormals
and output flushing separately because x86 can enable either one alone.
The guest status includes accrued exceptions on STMXCSR, FXSAVE, exit
and fault recovery. The supported mode masks floating-point traps.
For a run of scalar double additions, subtractions and multiplications,
the Arm emitter checks the input exponents once. It bounds both
magnitude and spacing of intermediate results to exclude overflow and
subnormals even on cancellation. Across a conditional branch it can
extend the proof along the fallthrough and commit the results before
each side exit. Direct scalar writes also require the displaced upper
lanes to be zero. Other inputs use per-operation checks.
SSE arithmetic on an x86 host retains the CPU's NaN choice. On Arm it
follows the first-NaN rule in Intel SDM volume 1, table 4-8.

The x87 stack uses software extended precision in logical stack order.
FXSAVE rotates the tag mask into physical order. Instruction and operand
pointers and the last x87 opcode are untracked. The x87 transcendental
instruction set remains incomplete.

CPUID keeps v3 disabled. REP-prefixed bit scans retain their v2
meaning unless `Features::guest_bit_counts` selects TZCNT and LZCNT.
The [VEX decoder](../crates/translate/src/x86/avx.rs) fetches the full
source before arithmetic and reuses SSE expressions for 128-bit lanes.
For FMA, generated code captures the third operand before an exit. The
dispatcher aligns the full product and addend in 128 bits and rounds
once. This also works on an x86 host without FMA.

YMM high halves occupy `State.v[16..32]`. VEX.128 writes clear them.
On Arm a register-only run caches up to seven halves in V0 through V6,
writing them back before a possible fault or exit. Eight successive
VPADDD operations on the same pair take 20 Arm instructions compared
with 48 for eight isolated operations.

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

Arm pairs adjacent private word loads, stores, pushes or pops only
after a check that all accesses lie in one page. Grouped string copies also
check direction and overlap. At a page boundary each transfer keeps
its own commit and fault PC. Reusing an address requires unchanged
inputs and scratch storage.

Before a file mapping, shared mapping, shared memory attachment or
thread creation attempt, the dispatcher discards every unit, direct
link, indirect target, fault site and exit token. All subsequent units
use ordered accesses, even after failure or unmapping. This includes
read-only and private file mappings because another process can
modify the file. A future kernel entry with inherited mappings or
threads must start ordered unless it can establish the same invariant.
The trusted guest must only access its own mappings.

Atomic operations use locked x86 instructions or a compare-exchange
loop, and Arm load-exclusive/store-exclusive loops or LSE instructions.
The runtime supplies RCpc, RCpc2, FlagM and LSE from the host. FlagM
allows CFINV to invert carry in one instruction.
The Arm guest exclusive monitor saves address, width and value. A
conditional store checks the reservation and compares the saved value
atomically. An intervening guest store, trap or CLREX clears the
reservation. This cannot detect another writer changing a value and
changing it back. It is sufficient only for private guest memory in this
single-threaded runtime. Misaligned locked x86 operations can fault on
Arm. A gather expands the sign bits of its mask, then commits each
loaded element and clears its mask entry before the next access. On a
fault the guest can restart at the same PC.

An x86 split vector store probes the first and last selected bytes
with atomic additions of zero if they lie on different pages. This
requires ordinary memory and stable mappings throughout the instruction.
A masked-off element never needs a probe. A single Q or XMM move uses
one host vector access. Arm vector pairs and structure transfers can
leave an earlier store visible on a later fault. Split accesses have
no general atomicity guarantee.

At a synchronous fault the host instruction offset identifies the last
site at or before it. The signal frame supplies the pinned registers.
Other values are still in the state. The site supplies the fault PC.
A musl signal handler reports that address and re-raises the signal.
Unknown instructions print the address and up to 15 bytes of x86 input
or one Arm word and raise SIGILL.
An x86 divide error raises SIGFPE. There is no recovery into a guest
handler or asynchronous state reconstruction between commit writes.

## Process and cache

Use trusted guests only. Guest pointers address the runtime's own
process and guests share its file descriptors. The loader maps below
2^47 with MAP_FIXED_NOREPLACE, copies the executable segments into
anonymous pages and creates a guest stack with a Linux auxiliary vector.
It accepts ET_EXEC and self-relocating ET_DYN images. Overlapping or
writable executable segments and PT_INTERP are rejected. Instruction
fetch reads the original file. Executable mmap, dynamic linking and
self-modifying code are unsupported.

The code cache reserves 128 MiB within direct branch range. Arm tries
2^47 first. Both hosts can try 32 GiB below it. On Linux a memfd can
back both a writable and an executable alias. The runtime verifies
coherence before packing 64-byte-aligned units into shared pages. On
Arm, publication cleans data cache lines at the writable alias and
invalidates instruction cache lines at the executable alias.

Without aliases each unit owns pages that switch between read/write
and read/execute. A full or unavailable reservation falls back to
anonymous pages. A flush discards all pointers before reusing pages.

The cache indexes units by guest entry PC. A new entry initially
compiles just its first basic block. A countdown runs on entry from
C or a link. On the 32nd visit, the unit returns before executing a
guest instruction. The dispatcher recompiles the root with observed
successors, preferring the busier arm of each branch. It redirects
the old entry to the new one when within branch range. The old code
and its fault map remain valid until the next flush. Self-contained
loops can stay entirely inside the first unit. Setting
`EPITAPH_TRANSLATE_EAGER=1` uses speculative graph translation on
the first visit.

The dispatcher patches direct jumps while the guest is stopped. A target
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

The [system call adapter](../userspace/translator/src/calls.rs) maps
numbers through the two ABI tables, reorders arguments and converts
layouts such as stat. It implements guest TLS changes in State. Unknown
calls return ENOSYS. The runtime owns its signal handlers.

## Kernel contracts

The host loader, stack and allocator still share the low region with
the guest. The Arm Epitaph user limit is currently 2^47. Reserving
all runtime mappings above that address requires a higher user limit
and loader support. The x86 loader would need to place the static PIE,
stack and allocations in a reserved region at the top.

Guest pthreads cannot run here. The two clone ABIs disagree on the TLS
and child TID argument positions. A child also needs independent host
TLS, a dispatcher stack and a guest register frame. Forwarding raw clone
would resume host code with guest registers and stack. The kernel needs
to accept the guest personality and register frame, deliver child and
signal continuations back to the dispatcher with the correct guest PC,
and distinguish guest mappings and TLS from the host's. Guest signal
actions and masks must leave the runtime's fault handling intact. A
per-thread memory-ordering mode must be inherited across clone and
reported to the runtime before code selection. Concurrent changes to
mappings or permissions would require a kernel facility to keep the
pages of a split store writable from its first probe to its last write.

## Verification

Run `cargo test -p translate` and `cargo xtask test translate` in the
development shell. The first suite checks decoding, emitted encodings,
liveness, links and the state before a fault. The boot suite runs
generated code and complete programs on Linux and Epitaph. Randomized
blocks execute directly on the matching CPU, through an independent
block and through linked units. A protected page lets the signal handler
save the interrupted state and resume the faulting instruction.

The [inventory test](../crates/translate/src/tests/inventory.rs) enumerates
legacy long-mode opcodes in the independent decoder's MMX, FXSR,
SSE through SSE4.2, CMOV, CX8, CX16, POPCNT, AES, SHA, PCLMULQDQ and
MOVBE tables, plus LAHF, SAHF and PAUSE. It checks both emitters and
compares the generated forms against [the CPU recording](../tests/translate/v2.txt).
This covers 513 opcode entries and 913 register and memory forms. It
does not enumerate the entire base integer and x87 instruction sets.

Each row ends with a checksum over four deterministic random cases per
form. The [boot test](../userspace/translator/examples/vectors/inventory.rs)
also compares full results against direct execution when the CPU has
the feature. `vectors inventory record` requires an x86 CPU with the
optional extensions. The estimate instructions permit different low
bits on different CPUs. Their error bounds, signed zeros, NaNs and
exception behavior have separate tests.

The [AVX recording](../tests/translate/avx.txt) covers 669 long-mode
VEX entries requiring only AVX, AVX2, F16C, FMA, AES or PCLMULQDQ. Its
1,231 forms give 5,260 cases, including all 32 compare predicates.
`vectors avx record` checks full YMM state on a capable x86 CPU.
The [bit operation table](../tests/translate/bmi.rs) supplies another
32 entries and 64 forms for BMI1, BMI2, TZCNT and LZCNT. The boot tests
compare them with independent integer operations and with the CPU when
available. The inventory excludes the XSAVE family and XGETBV, which
would also be needed to advertise AVX to programs.

## Measurement

From the development shell run
`EPITAPH_TRANSLATE_HOST=aarch64 EPITAPH_TRANSLATE_WORK=sqlite tests/translate/bench`.
The workload variable accepts a space-separated list. The optional
argument `profile` counts dynamic instructions and prints hot code.
The argument `compare` includes QEMU user mode and, on Arm, box64 and
FEX. The x86 host uses emulation here, so compare instructions per
guest instruction in that direction. Each timed workload validates
output, takes five samples and subtracts each tool's own median startup.
Compilation and code publication count toward the total. Ordered mode
forces shared-memory ordering from process entry.

## Results

Times are ratios to native Arm on Linux. Automatic and ordered columns
are medians of three boots per workload with v2 enabled. The table
combines a full pass with separate reruns of SQLite, SHA-256, sha256sum
and Mandelbrot after tuning their hot paths. All outputs matched.
The box64 and FEX columns retain the single-boot reference measurements.
Means are geometric. The eight-workload set ends at VM.

| Work | Count | Automatic | Ordered | box64 | FEX |
| --- | ---: | ---: | ---: | ---: | ---: |
| sqlite | 1536 | 2.292× | 4.138× | 1.56× | 1.75× |
| zstd | 1280 | 1.643× | 2.752× | 1.21× | 3.20× |
| sha256sum | 2688 | 0.402× | 0.493× | 0.75× | 0.37× |
| bzip2 | 128 | 1.336× | 1.688× | 1.24× | 1.54× |
| dense | 1664 | 0.781× | 1.918× | 0.67× | 1.82× |
| gzip | 130 | 1.029× | 1.266× | 1.29× | 1.29× |
| links | 3328 | 0.993× | 1.258× | 1.29× | 1.31× |
| vm | 1664 | 1.398× | 1.498× | 1.71× | 1.44× |
| mandelbrot | 49152 | 1.217× | 1.214× | 2.08× | 1.13× |
| strings | 2304 | 1.412× | 2.222× | 1.57× | 1.16× |
| lua | 32768 | 4.324× | 3.606× | 4.64× | 3.40× |
| json | 5120 | 2.310× | 3.528× | 2.03× | 2.20× |
| aes-ctr | 2560 | 0.106× | 0.172× | 0.11× | 0.10× |
| sha256 | 3712 | 0.657× | 0.662× | 0.96× | 0.51× |
| Mean of 8 | | 1.107× | 1.602× | 1.16× | 1.39× |
| Mean of 14 | | 1.073× | 1.443× | 1.19× | 1.15× |

Individual boots varied substantially. Dense ranged from 0.76× to
1.72× and Lua from 2.88× to 4.42×. The native Arm Lua 5.5.1 reference
was cross-compiled with Zig at -O2, which also limits comparability.
The x86 guest used the packaged static build.

A separate Mandelbrot comparison used 2,048 iterations and identical
native Arm code. The x86 workload was compiled at `-O2` with contraction
disabled and `-march=x86-64-v2` or `-march=x86-64-v3`. Over three boots per
build, v2 took 1.237× native and v3 took 14.964×. Both results matched.
The scalar SSE fast path does not cover the equivalent VEX loop.

On Arm, SQLite used 2.342 host instructions per guest instruction,
Lua 2.497 and VM 2.848. A register jump took seven instructions and
an indexed memory jump eight. In the reverse direction VM used 3.504
x86 instructions per Arm instruction. Its indirect call took 19 and
its return six. These counts include table checks and the host
return prediction. The emulated x86 host provides no hardware timing.
