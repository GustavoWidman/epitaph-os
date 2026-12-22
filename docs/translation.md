# Binary translation

[The kernel interface](translators.md) lets Epitaph start an x86_64 Linux
program on AArch64 or an AArch64 Linux program on x86_64. Build the
translator with `userspace/translator/build aarch64` or
`userspace/translator/build x86_64` in the development shell. The resulting
`userspace/translator/target/<arch>-unknown-linux-musl/release/translator`
uses the target's core and allocation libraries. It has no C startup,
unwinder, dynamic relocations or Rust standard library.

## From bytes to executable code

[translate](../crates/translate/src/lib.rs) takes the two instruction sets,
host features, a guest PC and a byte slice. It uses `alloc` and forbids unsafe
code. The crate also includes a bounded binary codec for persisted units. The
decoders follow the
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

Addresses go to the host as the program has them. Linux lets an Arm
program keep a tag in the top byte of a pointer, which an x86 host
refuses, so programs that do so, such as those built with HWASan, end
with SIGSEGV there. A mask on each access would slow down all others.
The other way round an Arm host ignores the top byte of an x86
program's pointer, where an x86 CPU raises #GP for one that is not
canonical.

An x86 guest sees x86-64-v2, AES, PCLMULQDQ, MOVBE and SHA in CPUID.
Its segment registers take the selectors of Linux's own descriptors and
the null selector. Any other raises #GP, as do the instructions that
only a kernel may run, misaligned vectors and addresses that are not
canonical. Far jumps, calls and returns, IRET and loads of far pointers
are not there and raise SIGILL. INT 4, a gate that Linux opens to
programs, raises #GP too and not the overflow trap.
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

x86 tests tininess after rounding the significand at the destination
precision with an unbounded exponent. At the smallest normal result,
the Arm emitter repeats a multiply, divide or narrowing conversion with
twice the first operand. That puts the exact result in the normal range
and exposes the bit that gradual underflow would discard. Software FMA
and x87 test for the same carry before clamping the exponent. The x87
precision control selects 24, 53 or 64 significand bits for arithmetic.

For Arm guests each instruction that uses host floating-point arithmetic
installs the current guest rounding mode, accumulates exceptions in FPSR
and restores the caller's environment. The IR also applies FPCR to
integer implementations of conversions, comparisons, rounding and NaN
selection. Input flushing records IDC. A flushed output under Arm FZ
raises UFC without the inexact flag that accompanies an x86 FTZ result.
On x86, SSE handles common packed arithmetic and permutations, among
them the absolute differences, halving and saturating additions,
saturating narrows and widening products of media codecs. The ordinary
lane operations handle exceptional values and missing features.
Arm detects tininess before rounding. When a product, quotient or
narrowing conversion rounds to the smallest normal magnitude, a second
SSE operation toward zero distinguishes an exact tiny result from a
normal one. Each lane retains its own exception flags until the runtime
has applied the guest flush rule.

The x87 stack uses software extended precision in logical stack order.
Arm units can continue past MMX operations when TOP and the tags already
describe a full, unrotated stack and ST(0) is unchanged. A register
addition to another stack slot can also stay in the unit when its
significands add exactly and the exponent stays in range.
FXSAVE rotates the tag mask into physical order. Instruction and operand
pointers and the last x87 opcode are untracked. The x87 transcendental
instruction set remains incomplete.

CPUID keeps v3 disabled. REP-prefixed bit scans retain their v2
meaning unless `Features::guest_bit_counts` selects TZCNT and LZCNT.
The [VEX decoder](../crates/translate/src/x86/avx.rs) fetches the full
source before arithmetic and reuses SSE expressions for 128-bit lanes.
For FMA, generated code captures the third operand before an exit. The
dispatcher aligns the full product and addend in 128 bits and rounds
once. On x86 with FMA3 and OS support for AVX state, Arm scalar fused
operations on ordinary inputs can continue in the unit. The dispatcher
handles input flushing, special results and the boundary at which Arm
and x86 differ on the detection of tininess.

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
resumes at an ordinary access and barrier without changing the
instruction other threads execute. The fallback has its own PC record. The standalone block API
has no signal handler and checks alignment before an ordered access.

The library assumes shared memory unless the caller proves otherwise.
`Features::tso` requires hardware ordering. `Features::private_memory`
allows ordinary accesses and grouping of adjacent operations.

The dispatcher starts with one thread and private memory. It drops
those units before a clone sharing memory, except for vfork, where
the parent waits. MAP_SHARED, shmat, io_setup and io_uring_setup with
IORING_SETUP_NO_MMAP also end private execution. A private file mapping
does not. The transition is permanent, even if the call fails.

Arm pairs adjacent private word loads, stores, pushes or pops only
after a check that all accesses lie in one page. Grouped string copies also
check direction and overlap. At a page boundary each transfer keeps
its own commit and fault PC. Reusing an address requires unchanged
inputs and scratch storage.

Atomic operations use locked x86 instructions or a compare-exchange
loop, and Arm load-exclusive/store-exclusive loops or LSE instructions.
The runtime supplies RCpc, RCpc2, FlagM and LSE from the host. FlagM
allows CFINV to invert carry in one instruction.
The Arm guest exclusive monitor saves address, width and value. A
conditional store checks the reservation and compares the saved value
atomically. An intervening guest store, trap or CLREX clears the
reservation. This cannot detect another writer changing a value and
changing it back. A shared Arm guest that relies on such a store
failing can observe this limitation. Misaligned locked x86 operations can fault on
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

## Dynamic linking and clocks

The first guest PC belongs to the interpreter when the executable names
one. The interpreter opens and maps the libraries itself. Its checks of
the auxiliary vector see FP and ASIMD on Arm. On x86, the HWCAP mask
comes from the same bits as CPUID leaf 1 EDX. The vendor string
selects glibc’s generic Intel path. With an unknown vendor, the loader
skips leaf 1 and rejects even baseline x86-64 libraries. HotSpot probes
the writable AC and ID bits before CPUID and ignores the feature bits
for family 4 and below. The translator reports family 6, model zero.
It preserves AC without enforcing alignment checks on ordinary accesses.
Neither CPU uses shadow stacks. Landing pads and checks for disabled control-flow protection
execute as architectural hints.

The [guest vDSO](../userspace/translator/src/vdso.rs) uses the same ELF
tables, symbol lists and versions as the kernel. Each address names a
trap. The dispatcher recognizes these addresses on entry and reads time
through the host vDSO into a local variable. A checked copy transfers
the result to the guest. An invalid output pointer returns EFAULT.
The getrandom parameter query returns ENOSYS so libc can use the
system call without allocating an opaque vDSO state.

## Process and cache

A thread has a private mapping for its register state, kernel area,
indirect jump table and two stacks. The runtime allocates short-lived
vectors from size classes backed by anonymous pages. Larger allocations
have mappings of their own. [Instruction fetch](../userspace/translator/src/access.rs)
copies bytes through a routine with fault fixups. A speculative fetch
can fail without raising a fault for an untaken path.

The process reserves 128 MiB of private anonymous executable memory,
within direct branch range. The dispatcher copies a new unit into a
64-byte-aligned slot. On Arm it cleans the data cache to the point of
unification and invalidates the instruction cache before publishing
the entry address.

The arena begins with the gate: the code that saves the host's registers,
loads the guest's and jumps to a unit, and the way back out of it. It is
the same for every unit of a process and longer than most units, so they
all use one copy. The dispatcher puts the address of the unit into the
state and calls the gate. A unit with nothing more to run jumps to the
way out.

The cache indexes units by guest entry PC. A new entry initially
compiles just its first basic block. A countdown runs on entry from
C or a link. On the 32nd visit, the unit returns before executing a
guest instruction. The dispatcher recompiles the root with observed
successors, preferring the busier arm of each branch. It redirects
the old entry to the new one when within branch range. The old code
and its fault map remain valid until the next flush.

A generation lock serializes cache misses. The cache lock protects
source reads, map changes, reclamation and publication. The decoder and
emitters run outside that lock. Invalidating a source of the unit being
built or changing the memory mode discards the translation.
Unrelated invalidations leave the compiler running. Fork takes both
locks in generation order so the child inherits a consistent cache and heap.
A thread or vfork child runs on its own block. A direct vfork gives
the translator no way to pass a separate host stack. The runtime uses
clone with CLONE_VM, CLONE_VFORK and SIGCHLD, so a syscall filter sees
clone. The pool can reuse the block after the kernel publishes GONE.

New code becomes reachable only after cache maintenance. A cold entry
starts with a fallthrough jump reserved for promotion. The dispatcher
publishes a complete B instruction on Arm or the naturally aligned
displacement of E9 on x86. Concurrent decrements can lose visits. The
counter saturates at zero so a later entrant still sees a hot unit. A target
out of reach retains the dispatcher stub. Restoring the original jump
unlinks an edge. Indirect transfers probe a 4096-entry table indexed
by bits 2 through 13 of the PC and compare the full tag before jumping.
The register contract is identical at each link. A translated call
also records the expected guest return address on the host stack. A
matching guest return can use the host return instruction. On a
mismatch, or after 256 outstanding calls, generated code drops the
predictions. The guest stack always determines control flow.

The host test `ordering::litmus::x86_ordering` runs store buffering,
message passing, load buffering and independent reads with plain
accesses, MFENCE and a locked add. With `EPITAPH_LITMUS_ROUNDS=2000000`
on Arm, all twelve variants completed without an outcome forbidden on
x86. Both loads saw zero in 122,256 plain store-buffering rounds and
in none of the fenced or locked rounds.

## Reusing units across exec

Set `EPITAPH_TRANSLATOR_CACHE` to an existing private directory in the guest
before starting a translated program. For example, create one directory per user
with `mkdir -m 700 "$HOME/translations"` and run
`export EPITAPH_TRANSLATOR_CACHE="$HOME/translations"`. Only the first
`EPITAPH_TRANSLATOR_CACHE=` entry in the environment is read, matching
`getenv`, even if it is empty or longer than 4,000 bytes. Unset the variable or
set it to an empty value to disable both reads and writes. To clear the cache,
stop writers and remove `units-arm`, `units-x86` and any `units-*.tmp.*` files
from that directory.

Because cached files supply native machine code, the directory must be dedicated
to one user and never writable by a sandboxed or less-trusted process that
shares it with a trusted process. The file checksum detects damage only and does
not authenticate the writer. The runtime enforces the following trust policy:

- Caching is disabled with no filesystem I/O when `AT_SECURE` (auxiliary vector
  type 23) is nonzero, or when the real and effective user or group IDs differ.
- The directory is resolved to an absolute path before guest entry and opened
  with `openat2` (`O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`, `RESOLVE_NO_SYMLINKS`),
  rejecting a symlink in any path component. It must be a directory owned by the
  effective UID with no group or other write bits (`mode & 0o022 == 0`);
  otherwise the cache stays off.
- No descriptor is kept while the guest runs, except during the flush itself,
  when other threads of an exiting or exec-ing process may still be running (a
  sibling could close or `dup2` over that descriptor before `renameat`, though
  the same user can already write to the directory). After loading the
  snapshot, the runtime records `st_dev` and `st_ino` and closes both
  descriptors. At flush time, it reopens the directory with the same `openat2`
  and `fstat` checks and publishes only if `st_dev` and `st_ino` still match.
- Every snapshot `openat`, `newfstatat`, `renameat` and `unlinkat` runs strictly
  relative to the opened directory descriptor.
- After opening the snapshot, `fstat` must report a regular file owned by the
  effective UID with `mode & 0o022 == 0` and `nlink == 1`, and the read length
  comes from `fstat`. Otherwise the snapshot is ignored.
- At publication, the write is skipped if the effective UID differs from the one
  observed when the directory was opened.

The [archive](../userspace/translator/src/archive.rs) reads a bounded
snapshot before guest entry, closes both descriptors and indexes the
records in memory. Its header identifies the linker build ID, format,
guest ABI, both architectures and all emitter features. The lookup
includes the memory ordering mode and promotion tier. A page offset and
first byte narrow the search across all programs and libraries. No file
name, inode or timestamp can authorize a hit.

The decoder retains the exact bytes consumed at every node. Before
publication the runtime checks that each rebased span still belongs to
executable, nonwritable file pages and compares every byte using the
fault-handled copy routine under the map lock. It records all source
pages in the invalidation index. Writable, anonymous and shared mappings
and pages made writable then executable are excluded. An unreadable or
changed span sends the root through normal compilation.

The IR distinguishes guest addresses from numeric constants. The
emitters record the fields of MOVZ/MOVK sequences or MOVABS, including
PC-relative data, return predictions and exit stubs. Installation
applies a page-aligned slide to guest fields, recovery PCs, links and
continuations. It binds each token to the new exit table and each cold
entry to a fresh countdown. The ordinary installer publishes the text
and resolves links. Each process collects its own visits and promotes
at the same threshold. A promoted graph also carries the successor
counts used to select its nodes. A different profile triggers compilation.

New templates enter the memory buffer before link patching. Units whose direct
branch targets fall outside the guest user address range or wrap around are not
cached because their back-edge poll placement depends on the load address.
`exit_group`, the `exit` of the last live thread, `execve` and `execveat` flush
dirty snapshots (individual non-final thread exits do not). Before publishing,
the writer scans the directory and removes up to 64 regular files per flush
matching `units-arm.tmp.<16-hex-pid>.<16-hex-nonce>` or
`units-x86.tmp.<16-hex-pid>.<16-hex-nonce>` (lowercase hexadecimal, 47 bytes
total) that are owned by the effective UID and whose `mtime` is more than an
hour old (`newfstatat` with `AT_SYMLINK_NOFOLLOW`, so directories and symlinks
are left alone). Publication writes to an exclusively created temporary file
with the same pattern, calls `fsync`, and renames the complete file into place
relative to the reopened directory descriptor so a killed writer cannot block
later writes. Concurrent
readers get one complete version. Concurrent writers can lose additions when the
last rename wins. A signal can discard unflushed work. Each host has a limit of
8 MiB per snapshot and evicts the oldest complete records in batches. A
hand-written bounded binary format validates every length, discriminant,
register index, sorted table, fixup offset/range and link offset before use
(skipping any corrupt record in a bucket rather than aborting lookup), and a
4-lane 64-bit word-at-a-time checksum (format 5, measured at 0.039 ms/MiB on
AArch64) covers the header and all records. A failed read, a different build or
a checksum mismatch starts an empty cache.
`EPITAPH_TRANSLATE_LOG=1` reports generated, restored and relocated
unit counts at flush time. In the four-CPU cache test, x86 `true` on Arm
generated 2,803 units with an empty directory. Arm `true` on x86 generated
2,346. The second invocation in each direction relocated every unit and
generated zero new units.

## Executable memory

The [map tracker](../userspace/translator/src/mappings.rs) reads the
load permissions of the two initial images, then follows mapping calls.
It records the permissions the guest requested separately from the
pages it made read-only. It freezes a writable code page before the
first instruction fetch and checks its bytes again before publication.
A store fault there retires the units that read the page, restores write
access and retries the guest instruction. A write forbidden by the
guest's own protection goes through normal signal delivery.

Write protection says nothing about memory that something else can
change. The tracker marks each mapping that is shared, and each private
file mapping made from a descriptor open for writing, as a private page
shows its file until the first store to it. The mark outlives
`mprotect` and `mremap`. The stack has it too, down to its limit, as a
page of it that holds code takes stores all the time. It is executable
when `PT_GNU_STACK` of the program says so, or after an `mprotect` with
`PROT_GROWSDOWN`, which reaches down to its start. A page gets the mark
when a store faults in a unit from that very page: the unit could never
get past the store while the page is protected. An instruction from a
marked page makes its unit a checked one:

- The unit keeps the bytes it was decoded from. The dispatcher compares
  them with memory before each entry and translates again when they
  differ. It never puts the unit into the lookup table, and no other
  unit links to it.
- Loops, calls and returns leave the unit, and a call from it records no
  return prediction. Changed bytes therefore count from the next jump
  backwards, call or return at the latest.
- The page stays writable, and no saved unit comes from it. A unit that
  starts in other memory ends before such a page.

`CTR_EL0` has IDC and DIC clear, so that Arm programs clean and
invalidate the lines they change. `IC IVAU` ends its unit and retires
every unit with an instruction from that line.

Some changes stay unseen: those that another process, or a descriptor
opened later, makes to a file under a private mapping, and those to
System V segments. On Arm an `IC IVAU` in the process covers them. A
process with a system call filter does not learn the mode of the
descriptor, and its private file mappings count as unchanging.

A replacement mapping invalidates old code before entering the kernel.
Only side-effect-free queries can retry a kernel copy after EFAULT.
Reads, waits, receives and other consuming calls thaw their destinations
before entering the kernel. The map tracker excludes those ranges from
freezing through the return of the call, even if another thread compiles
from the same page. A blocked root registers a generation under the map
lock and waits on a private futex after releasing both locks. Returning
calls advance the generation before waking waiters. A 10 ms timeout
allows signal and mapping checks during an indefinitely blocked call.
Indirect requests such as `ioctl` and ring submissions can write to any
page and take any time. For the duration of such a call all writable
code pages stay writable, and new units from them are checked ones, so
that no thread waits for another's call. After the call each gives way
to an ordinary unit within 64 entries. Asynchronous
writes after the call returns still require kernel coordination.

A dispatcher publishes the current epoch in its thread slot and checks
it again before following the atomic bucket chain. A changed epoch
forces a retry. Installed lookups, entry and exit take no cache lock.
Invalidation removes the affected roots from the index,
clears cached targets on all threads and redirects links to exit stubs.
It then advances the epoch. Until the last thread in an earlier epoch
returns, the code, recovery sites, counters and exit tokens stay live.
Threads that run code at that time get an empty notification, at which a
loop returns to the dispatcher, as a loop within a retired unit would
otherwise go on with the old instructions forever.
The [arena](../userspace/translator/src/arena.rs) coalesces their spans
for reuse once the dispatcher can no longer return to them. On exhaustion,
the dispatcher requests a poll from threads that could retain old code.
The executable arena holds the linked machine code.
`user::translator_code` checks replacements, syscall copies and a checksum
from eight threads changing functions on the same page.

## Signal delivery and recovery

A jump to an earlier instruction or itself enters a label that polls the
thread's notification word. On Arm this takes LDR and CBNZ, on x86 a
memory CMP and JNE. Other paths to that label can share the poll. The
liveness pass treats the entire guest state as observable at the label.
On an indirect jump the same check leads to the table miss path. Calls
and returns leave notification to the next jump or dispatcher entry.

On an Arm host, `cargo test --release --example vectors poll_cost --
--ignored --nocapture` in the translator workspace times a translated
x86 SUB and JNZ loop. Alternating the two versions, the median of eleven
runs of 100 million iterations was 22.503 ms without the poll and
22.538 ms with it. That 0.16% difference is specific to this loop.

[Signal delivery](../userspace/translator/src/signal.rs) writes a Linux
frame to the selected program stack. An interrupted syscall may have to
run again. In that case the saved PC points at the trap, with arguments
still in place. A handler can edit the saved PC, general registers,
condition codes and floating-point image. On x86 that image includes
the x87 stack in FXSAVE order, and the number and error code of the
thread's last exception. The host instruction tells reads from writes
for a page fault. One that both reads and writes memory counts as a
read when the page is missing, unless it has LOCK. On Arm the frame
record links to the interrupted caller and the vDSO supplies the default
return address.

The [fault entry](../userspace/translator/src/access.rs) recognizes
faults in the checked copy by its instruction range. For generated
code, the cache finds the unit and its recovery map. A misaligned
ordered access resumes at a fallback with explicit barriers. After
sixteen of them at one guest instruction the unit is retired, and those
that replace it have the fallback in the place of the access.
Otherwise the runtime reconstructs the state and reenters the dispatcher
on an empty host stack. A fault elsewhere in the translator is fatal.

## Verification

Run `cargo test -p translate` for the decoding, liveness and encoding
tests. In `userspace/translator`, `cargo test --example vectors` runs
units on the host. Boot `cargo xtask test user::translator_static` to
compare native and translated C and Rust binaries, including a direct
vDSO lookup. Use `user::translator_dynamic` for the foreign glibc,
coreutils and bash and `user::translator_vectors_cpu` to compare
generated blocks with native results. `user::translator_signals` checks
alternate stacks, edits to signal frames, fault addresses, a timer in
a loop and a signal interrupting a blocked read.
`user::translator_filtered` runs a C program of either architecture
under a seccomp filter of the machine's, as nix runs its builders. The
filter ends a thread that makes a call of another architecture, and
refuses a mode with `S_ISUID` and an `open` with `O_NOFOLLOW`.

The translator test harness repeats commands with caching disabled,
with an empty directory and with the preceding run's cache. The foreign
glibc programs take long on emulated CPUs, so the last two are a test of
their own there, `user::translator_dynamic_cached`.
`user::translator_cache` checks unit counts across exec, cross-program reuse
and fork and exec chains. `user::translator_cache_integrity` covers concurrent
writers, corrupted files, rewrites with restored timestamps, replacement by
rename and truncation; it maps a text fixture at two different addresses and
checks the fault PC, saved registers and resumption across a page boundary.
Writable and anonymous copies of the same instructions must still miss after
becoming executable. `user::translator_cache_trust` covers the trust policy,
stale temporary-file reaping and exit/flush lifecycle.
Run `cargo test -p translate` to compare relocated units with fresh output from
both emitters, including the seeded randomized differential test across all four
guest/host pairs and every tier. The vectors example also checks every
single-bit flip and truncation of a sample archive.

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

The [Arm inputs](../tests/translate/arm-host/src/lib.rs) include
positive and negative cases at the normal boundary in both precisions
and every rounding and flush mode. The hardware test records these
alongside the random inputs. The vectors program replays them through
both standalone blocks and linked units on each host. The
[x86 results](../tests/translate/native.txt) include SSE, VEX, FMA and
x87 boundary cases. For integer divide errors the recording checks
SIGFPE, the fault address relative to the instruction and the register
image before either result register changes.

The [Arm SIMD decoder test](../crates/translate/src/tests/baseline.rs)
reads the floating-point and Advanced SIMD encodings of Armv8.0 from
[a table](../tests/translate/arm-host/src/baseline.rs) independent of
the decoder, and requires every word to translate except those of the
mnemonics it lists. `cargo test --example vectors advsimd` in
`userspace/translator` runs each register-only word as a block and a
unit, with the host's instructions and without. An Arm host compares
them with its CPU, and both hosts with the
[digests](../tests/translate/simd.txt) that an Arm CPU recorded into the
file named by `EPITAPH_RECORD_SIMD`.

## Applications

Run `EPITAPH_TRANSLATE_APPS=1 cargo xtask test apps --kernel epitaph
--arch aarch64 --jobs 2` for x86 programs on Arm, or choose
`--arch x86_64` for Arm programs on x86. The runner, shell and installer
are native. The profile on the disk contains the other architecture's
programs and libraries. The installer registers the translator before
the shell adds that profile to its search path. Podman places a BusyBox
of the profile's architecture in its containers. The containers' seccomp
filter is the translated runtime's, and it sees the calls of a native
program in its own ABI, so it ends one at a call that its architecture
has no counterpart for. On x86_64 that is the `arch_prctl` with which the
C library sets its thread pointer. On aarch64 a native BusyBox runs under
it too. A run restricted to
`apps::commands` needs only bash and coreutils. Omit
`EPITAPH_TRANSLATE_APPS` to test the corresponding native profile.

## Timings

In the development shell on Arm, run

```
EPITAPH_TIMEOUT_SCALE=50 cargo xtask bench user::translator_bench --kernel epitaph --arch aarch64 --rounds 3
```

Set `EPITAPH_TRANSLATE_WORK` to a space-separated selection of the
fourteen workloads, `startup` for the entry and exit measurements,
`script` for a translated Bash loop running coreutils `true` 200 times, or
`exits` for three threads making system calls while a fourth runs a
sequence of newly generated functions.
Each [workload](../userspace/translator/examples/timing.rs) alternates
five native and five translated processes on identical inputs. It
compares all output bytes, takes each executable's median wall time and
subtracts its own median with zero work. The reported ratio divides the
translated difference by the native difference. Translation, linking
and cache maintenance are timed. For cold samples the driver clears the
directory before each translated process. For warm samples it primes the
directory once with the same input, separately for zero and full work.
The command takes the median ratio across boots.

For startup on Arm the child reads the virtual counter immediately before
`execve`. The first instruction in the short static program is either
a native counter read or a translated RDTSC, which reads the same clock.
The latter includes entering the dispatcher to execute RDTSC. The
coreutils measurement ends when the parent returns from waiting for
the child, so it also includes process teardown and wakeup. Each boot
reports the median of 21 samples for each program. On x86 the native
counter is RDTSC calibrated against the monotonic clock over 20 ms.
Translated CNTVCT reads the monotonic clock in nanoseconds. The driver
clears the cache before each cold sample and primes it once per program
for warm samples. The script starts with an empty directory, shares it
among all 200 children and runs a second time with the same directory.

The published Arm baseline with four virtual CPUs had three-boot medians
of 7.79 µs to native entry, 24.92 µs to translated entry and 14.15 ms to
the end of x86 coreutils `true`. A separate diagnostic build with
retained code buffers timed each miss, from instruction
fetch through inserting and linking the unit. In that build `true`
took 26.81 ms, including 25.78 ms generating and publishing 2,758 units
across the loader, libc and program. This is about 96% of elapsed time.
The persistent cache reuses these units after the source checks
described above.

### Process startup

These timings use four virtual CPUs and the median of three boots.
Arm runs on hardware with x86-64 programs. The reverse direction uses
`--arch x86_64` under QEMU TCG with Arm programs. TCG also translates
the x86 instructions installed from the cache, so these numbers
describe the emulator as well as the guest runtime. Arm `base` is the same tree without the cache, measured with the same
three-round `EPITAPH_TRANSLATE_WORK=startup` command as Arm
`off`/`cold`/`warm`.
`x86 TCG` `base` was measured separately on release 0.128.0 with the two-architecture
clock driver. Off uses the cache-capable translator with the variable unset.

| Host | Cache | Native entry (µs) | Translated entry (µs) | Translated `true` (ms) | 200 commands (s) |
| --- | --- | ---: | ---: | ---: | ---: |
| Arm | base | 6.291 | 20.458 | 12.591 | — |
| Arm | off | 7.333 | 25.416 | 10.189 | — |
| Arm | cold | 6.666 | 28.541 | 10.812 | 1.557 |
| Arm | warm | 6.750 | 25.666 | 2.438 | 1.433 |
| x86 TCG | base (0.128.0) | 165.145 | 647.999 | 447.158 | — |
| x86 TCG | off | 106.083 | 478.988 | 357.001 | — |
| x86 TCG | cold | 120.040 | 643.982 | 379.135 | 74.333 |
| x86 TCG | warm | 119.002 | 570.983 | 277.483 | 72.290 |

On Arm, translated entry time was 25.416 µs with the cache off (22.083–26.541 µs),
28.541 µs cold (28.208–31.083 µs), and 25.666 µs warm (25.083–29.791 µs),
compared to 20.458 µs (19.875–22.125 µs) without the cache. A tiny static program has little translation to
amortize the directory lookup and snapshot handling. For dynamic `true`, a warm
run took 2.438 ms (22.5% of the 10.812 ms cold time, a 4.43× speedup); cold time
includes saving the snapshot and was 0.62 ms above the same build with the cache
off (10.189 ms). The x86 virtual machine took 73.2% of cold time on a hit.
Neither direction reached a fifth of cold time. In the cold script the first
`true` can reuse library code from Bash. The other 199 calls can also reuse code
from the first `true` in both runs.

The concurrent `exits` workload runs 100,000 calls per worker on Arm
and 10,000 on x86 while another thread executes 4,096 distinct
functions. On a four-CPU Arm guest, median elapsed time relative to
native execution was 18.48
with the dispatcher lock and 2.22 with epoch-protected lookup. Each
ratio is the median of three boots with process startup subtracted.

### Workloads with persistent translations

Each entry gives elapsed time divided by native time after subtracting
startup, as a median and range across three complete four-CPU boots.
Base runs the same fixed counts on release 0.128.0. Each workload ran in
one or more selected groups, with three boots per build. Cold and warm
ran in sequence on the same boot, each with its own native samples.
Every output comparison passed. Compare ratios within a host. The
counts differ between hosts, and instruction emulation changes both
the native and translated costs on x86.

#### Arm host

| Workload | Count | Base | Cold | Warm |
| --- | ---: | ---: | ---: | ---: |
| sqlite | 1536 | 2.524 (2.502–2.547) | 2.419 (2.364–2.524) | 2.396 (2.374–2.504) |
| zstd | 1280 | 1.755 (1.705–1.795) | 1.711 (1.686–1.741) | 1.665 (1.597–1.669) |
| sha256sum | 2688 | 0.450 (0.443–0.486) | 0.540 (0.528–0.554) | 0.542 (0.537–0.554) |
| bzip2 | 128 | 1.615 (1.443–1.628) | 1.426 (1.417–1.427) | 1.394 (1.383–1.427) |
| dense | 1664 | 1.255 (1.213–1.297) | 1.206 (1.164–1.252) | 1.153 (1.149–1.224) |
| gzip | 130 | 1.016 (1.006–1.084) | 1.031 (1.025–1.041) | 1.018 (1.017–1.024) |
| links | 3328 | 0.978 (0.957–1.000) | 1.000 (0.994–1.002) | 0.997 (0.968–1.016) |
| vm | 1664 | 1.545 (1.515–1.549) | 1.452 (1.444–1.453) | 1.450 (1.447–1.452) |
| mandelbrot | 49152 | 1.785 (1.702–1.829) | 1.644 (1.639–1.644) | 1.635 (1.627–1.637) |
| strings | 2304 | 1.791 (1.702–1.925) | 1.616 (1.607–1.744) | 1.625 (1.604–1.700) |
| lua | 32768 | 3.620 (3.602–3.747) | 3.772 (3.677–3.773) | 3.767 (3.695–3.800) |
| json | 5120 | 2.352 (2.200–2.391) | 2.311 (2.303–2.317) | 2.330 (2.305–2.331) |
| aes-ctr | 2560 | 0.127 (0.106–0.131) | 0.115 (0.111–0.116) | 0.101 (0.100–0.104) |
| sha256 | 3712 | 0.554 (0.531–0.644) | 0.650 (0.605–0.652) | 0.649 (0.647–0.650) |
| exits | 100000 | 2.854 (2.168–2.951) | 2.302 (2.218–2.353) | 2.194 (2.089–2.444) |

#### Emulated x86 host

| Workload | Count | Base | Cold | Warm |
| --- | ---: | ---: | ---: | ---: |
| sqlite | 38 | 2.880 (2.609–3.099) | 2.818 (2.723–2.830) | 2.563 (2.395–2.825) |
| zstd | 146 | 2.146 (1.725–2.527) | 3.390 (1.646–3.577) | 1.867 (1.628–2.493) |
| sha256sum | 384 | 4.671 (4.621–5.040) | 4.763 (4.723–4.836) | 4.650 (4.621–4.679) |
| bzip2 | 13 | 3.277 (2.745–3.462) | 3.165 (2.151–3.247) | 2.520 (2.087–2.722) |
| dense | 128 | 6.923 (6.909–7.364) | 7.046 (6.898–7.566) | 6.998 (6.948–7.004) |
| gzip | 21 | 4.463 (4.049–4.550) | 4.352 (4.346–4.397) | 4.496 (4.334–4.615) |
| links | 1664 | 2.875 (2.576–2.897) | 2.693 (2.305–2.767) | 2.733 (2.214–2.800) |
| vm | 512 | 3.218 (3.019–3.337) | 2.972 (2.803–3.215) | 2.922 (2.794–3.072) |
| mandelbrot | 2816 | 23.056 (19.438–23.342) | 19.330 (18.771–19.371) | 19.046 (18.695–19.196) |
| strings | 156 | 2.688 (2.681–2.715) | 2.719 (2.657–2.831) | 2.622 (2.514–2.674) |
| lua | 896 | 4.751 (4.673–5.257) | 4.401 (4.310–4.630) | 4.450 (4.445–4.532) |
| json | 174 | 3.494 (3.275–3.506) | 3.390 (3.288–3.494) | 3.352 (3.305–3.355) |
| aes-ctr | 640 | 10.654 (9.760–11.848) | 10.033 (8.879–10.941) | 11.885 (9.249–12.537) |
| sha256 | 768 | 12.003 (11.482–13.658) | 11.182 (11.068–12.773) | 12.628 (11.649–13.221) |
| exits | 10000 | 63.266 (55.321–78.032) | 68.339 (67.530–96.951) | 68.236 (40.250–73.164) |

#### Variation between boots

In the Arm table above, three workloads regressed noticeably against base:
`sha256sum` rose from 0.450 (0.443–0.486) to 0.540 cold (0.528–0.554) and 0.542
warm (0.537–0.554), `sha256` rose from 0.554 (0.531–0.644) to 0.650 cold
(0.605–0.652) and 0.649 warm (0.647–0.650), and Lua stayed 4% above base
(3.620 to 3.772 cold and 3.767 warm; 3–4% in the paired rerun below). For
`sha256sum` both cold and warm ranges do not overlap base, and for `sha256` the
warm range does not overlap base. Taking spread as the highest minus the lowest
base ratio, on emulated x86 only cold `zstd` exceeded the base median by more
than one spread. The ranges include changes in the native denominator. For
example, on Arm the median native net time for `sha256sum` was 574 ms in the
base group and 415 ms in the warm group, while the corresponding translated times
were 258 ms and 225 ms.

A second comparison alternated the two builds in three pairs of boots, reversing
the order in the middle pair, with the same counts and sampling method (only the
base spread/range and the three-boot medians were recorded):

| Host | Workload | Base (range or spread) | Cold | Warm |
| --- | --- | ---: | ---: | ---: |
| Arm | `sha256sum` | 0.548 (spread 0.026) | 0.552 | 0.544 |
| Arm | `sha256` | 0.650 (spread 0.017) | 0.655 | 0.633 |
| Arm | `lua` | 3.577 (3.541–3.602) | 3.712 | 3.698 |
| x86 TCG | `zstd` | 2.404 (2.057–3.739) | 2.799 | 3.290 |

In the paired rerun, `sha256sum` and `sha256` stayed within one base spread of
the base median, while Lua remained 3–4% above base (3.712 cold and 3.698 warm
against 3.577 base).

### Linux and polling comparison

The reference column uses the Linux translator with automatic ordering
on Arm. The other two columns use Epitaph on Arm with the same workload
counts and x86-64-v2 guests. Each entry is a median over three boots,
in units of native time on that system. The last column is a diagnostic
build with the notification check disabled. All output comparisons
passed. Boot groups ran separately, so differences between columns
include variation between runs.

| Workload | Count | Linux reference | Epitaph | Epitaph without polls |
| --- | ---: | ---: | ---: | ---: |
| sqlite | 1536 | 2.292 | 2.311 | 2.347 |
| zstd | 1280 | 1.643 | 1.744 | 1.626 |
| sha256sum | 2688 | 0.402 | 0.540 | 0.544 |
| bzip2 | 128 | 1.336 | 1.442 | 1.404 |
| dense | 1664 | 0.781 | 1.177 | 1.156 |
| gzip | 130 | 1.029 | 1.031 | 1.052 |
| links | 3328 | 0.993 | 1.012 | 1.153 |
| vm | 1664 | 1.398 | 1.457 | 1.522 |
| mandelbrot | 49152 | 1.217 | 1.676 | 1.191 |
| strings | 2304 | 1.412 | 1.863 | 1.542 |
| lua | 32768 | 4.324 | 4.044 | 3.234 |
| json | 5120 | 2.310 | 2.292 | 2.196 |
| aes-ctr | 2560 | 0.106 | 0.150 | 0.114 |
| sha256 | 3712 | 0.657 | 0.655 | 0.608 |
| Geometric mean | | 1.073 | 1.219 | 1.131 |

The cost of a poll depends on what the loop carries. Besides the load
and branch, the compiler must keep every guest register recoverable
at the loop header. Removing that constraint and the checks brought
Mandelbrot and zstd back to their reference ratios. In the wide REP
copy loop, each 16 bytes copied pays for a poll. Removing it reduced
the strings ratio by 17%. The AES loop is fast enough that other costs
matter too. With polls the translated net times were 53–92 ms for
160 MiB of input, after subtracting 49–54 ms of startup.

Several differences survive that experiment. The dense ratio lies in
the reference spread of 0.76–1.72. VM varied from 1.44 to 1.66 without
polls. The bzip2 ranges overlap with and without checks. The BusyBox
sha256sum test reads 168 MiB through the guest syscall path, and its
ratio changed by less than 1% when the checks were removed. These
measurements include different kernels, I/O paths and code layouts.
They do not isolate the remaining differences for these four workloads.
