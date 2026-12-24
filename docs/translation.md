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
At the end of a loop most flags wait in the same way. The next round
replaces them after a few loads, but a fault or a signal could look at
them before. While the operands stay in their registers, the emitter
leaves out PF and AF, and all flags if the way back has no condition. The
instruction is repeated for its flags in the recovery of a fault, on the
way out to a signal and on an edge to code that expects them. The head of
a loop is also entered from outside with the flags ready, so the way back
leads to a second copy of it.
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
A branch on a comparison reads the flags of FCMP as they are. The flags of
the guest take longer to calculate. If only one side of the branch reads
them, or a signal could, the comparison is repeated on the way to that side
alone. The status bits accumulate, so the second one adds none.
SSE arithmetic on an x86 host retains the CPU's NaN choice. On Arm it
follows the first-NaN rule in Intel SDM volume 1, table 4-8.

x86 tests tininess after rounding the significand at the destination
precision with an unbounded exponent. At the smallest normal result,
the Arm emitter repeats a multiply, divide or narrowing conversion with
twice the first operand. That puts the exact result in the normal range
and exposes the bit that gradual underflow would discard. Software FMA
and x87 test for the same carry before clamping the exponent. The x87
precision control selects 24, 53 or 64 significand bits for arithmetic.

On an x86 host an Arm guest runs with its rounding mode in MXCSR, from
entry to return, and its exceptions accrue there. Reading FPSR, return
and fault recovery add them to those in the state. A write to FPSR
clears them and a write to FPCR changes the mode. Under FZ each
instruction that uses host floating-point arithmetic installs an
environment of its own instead and restores the one around it. On an Arm
host, where only tests run Arm guests, every such instruction does. The
IR also applies FPCR to integer implementations of conversions,
comparisons, rounding and NaN selection. Input flushing records IDC. A flushed output under Arm FZ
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

With private memory, x86 scalar moves between memory and a vector register
are one LDR or STR of an S or D register, and the load clears the rest of
the register as MOVSD, MOVSS and MOVQ do. These instructions promise no order,
and SIMD registers have ordered ones only with FEAT_LRCPC3. With shared
memory the value therefore goes through a general register, with the same
LDAPR, STLR or barrier as any other access. `vectors ordering` runs a message
passing test through vector registers.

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
check direction and overlap. They move 64 bytes between two polls, within
one page of the destination. Where the source reaches the end of a page
they go on in steps of 16 bytes, so that a fault finds the registers at
the element that caused it. At a page boundary each transfer keeps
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
stop writers and remove the files `units-arm.*` and `units-x86.*` from that
directory. On NixOS `boot.epitaph.translator.saveForLogins` [does this for
logins](nixos.md#saved-translations).

Each file that programs run code from has a file of translations: the
executable, its loader and every library. All programs with the same libc so
share what was translated of it, and a start reads only the files of what it
maps. The name is `units-arm.` or `units-x86.` for the machine and two numbers
of 16 hexadecimal digits, with a dot between them. The first is a checksum of
what made the translations: the build ID of the translator, the format, both
architectures and ABIs, and the features of the CPU that it uses. Two builds, or
two machines with different CPUs, that share a directory so keep their files
beside each other. The second is a checksum of what `stat` tells of the file
(inode, size, and the times of the last modification and change to the
nanosecond) and of its first page, where the headers are and usually the build
ID. A file that is replaced, or written to in place, gets a new name, and so do
two files that have the same path in two containers. The device number is left
out because an overlay gets another one with each mount. The executable is what
`/proc/self/exe` leads to, for a script its interpreter. Without `/proc` its
translations are not saved.

The translations of the executable and its loader are read before the program
starts, those of a library when the program maps it to run code from it. That
happens only while the process has one thread, as another could close the
descriptor. What a program with threads opens with `dlopen` is translated anew
in each run. Neither is anything read when no descriptor is free. A file that
is mapped without the right to execute and gets it from `mprotect` later has no
file of translations either.

Because cached files supply native machine code, the directory must be dedicated
to one user and never writable by a sandboxed or less-trusted process that
shares it with a trusted process. The file checksum detects damage only and does
not authenticate the writer. Whoever runs as the user can put machine code
there that the user's other programs run, as with their shell's startup files.
So no program with more rights than that may read it. Groups are an exception,
as they are not compared: a process with one more group than others of its user,
as after `newgrp` or in a session from after the user joined one, runs what they
wrote. The runtime enforces the following trust policy:

- Caching is disabled with no filesystem I/O when `AT_SECURE` (auxiliary vector
  type 23) is nonzero, as after a set-user-ID program or one with file
  capabilities, or when the real and effective user or group IDs differ.
- It is disabled as well for a process that has a capability without being root,
  such as an ambient one that a service manager gave it, which sets no
  `AT_SECURE`, and for one that `PR_GET_DUMPABLE` says is not dumpable, such as
  a program that its user may run but not read. The first may do more than the
  other processes of the user, and those may not see the memory of the second.
  All processes of root count as one user, whatever capabilities they have.
- The directory is resolved to an absolute path before guest entry and opened
  with `openat2` (`O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`, `RESOLVE_NO_SYMLINKS`),
  rejecting a symlink in any path component. It must be a directory owned by the
  effective UID with no group or other write bits (`mode & 0o022 == 0`);
  otherwise the cache stays off.
- No descriptor is kept while the guest runs. Files are read before it starts
  and within its `mmap`, and closed before that returns or a handler runs.
  Another thread could close a descriptor, or get its number for a file of its
  own that the translations would then go into. At the end of a process with
  other threads the flush takes a descriptor table of its own first, with
  `unshare(CLONE_FILES)`. Before an `execve`, which can fail and leave the
  program running, a process with other threads saves nothing, and neither does
  the child of a `vfork`, whose parent has the same translations. The runtime
  records `st_dev` and `st_ino` of the directory at the start. Each time that it
  opens the directory again it does so with the same `openat2` and `fstat`
  checks, and goes on only if `st_dev` and `st_ino` still match.
- Every snapshot `openat`, `newfstatat`, `renameat` and `unlinkat` runs strictly
  relative to the opened directory descriptor.
- After opening the snapshot, `fstat` must report a regular file owned by the
  effective UID with `mode & 0o022 == 0` and `nlink == 1`, and the read length
  comes from `fstat`. Otherwise the snapshot is ignored.
- Nothing is read or written if the effective UID differs from the one at the
  start.
- Files are neither read nor written for the rest of a process that changes who
  it is, what it may do, who may look into it or where its paths lead: after a
  successful call that sets a user, group, `fsuid` or `fsgid`, after `capset`,
  `PR_SET_DUMPABLE`, `seccomp`, `landlock_restrict_self`, `chroot`,
  `pivot_root`, `unshare` and `setns`, in a
  child with a namespace of its own, and in both processes after a `clone` that
  shares descriptors or the root without the memory. The kernel would refuse
  the runtime's own calls in a process with a filter, with `EPERM`, also in one
  that had the filter before it started. `PR_SET_NO_NEW_PRIVS` changes nothing
  by itself. A set-user-ID program that starts after it has the rights of its
  caller and shares their translations.

The [archive](../userspace/translator/src/archive.rs) indexes the records of
each file in memory. The header identifies the linker build ID, format, guest
ABI, both architectures, all emitter features and the mapped file. The lookup
includes the memory ordering mode and promotion tier. A page offset and first
byte narrow the search within the file that the address belongs to. No file
name, inode or timestamp can authorize a hit. They only say which file is worth
reading. A unit is saved only if all its instructions come from one file, and
without links to other units.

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
at the same threshold. A promoted graph takes in the successors that the
program has entered by then, and its record says of each whether it had. The
graph serves another process that has entered the same ones, however often. Any
other graph would run the program just as well, only with more exits.

New templates enter the memory buffer before link patching. Units whose direct
branch targets fall outside the guest user address range or wrap around are not
cached because their back-edge poll placement depends on the load address.
`exit_group`, the `exit` of the last live thread, `execve` and `execveat` flush
what is new (individual non-final thread exits do not). The new translations
of a file have to be at least 1/32 of it, as writing it costs its whole size. A
few units that differ from run to run so leave it alone. One process writes at
most 32 files and 64 MiB, those with the most new translations first. The rest
waits for another run.

The writer puts the complete file under a temporary name,
`units-arm.tmp.<16-hex-pid>.<16-hex-nonce>`, and renames it. It adds to what the
file has just before. Of two processes that do so at the same time the last one
wins, and a later run makes again what only the other had. A reader gets one
complete version. A write that fails, for lack of space or because of
`RLIMIT_FSIZE`, leaves the file that was there. Nothing waits for the disk: the
checksum rejects what a power failure may leave.

A file holds up to 128 MiB. Beyond that the units go first that the last run
did not use. A program that uses more than that keeps the units that it
has, so that the next run finds them. The files of a directory hold up to 512
MiB together, with those that other writers have not finished. Before a writer
adds to them it removes those that nobody has used for 30 days, such as those of
a library or a translator that an update replaced, and then those used longest
ago until there is room. That takes the names, sizes and modification times
alone, and only a run that writes looks at them. A run that finds its file older
than an hour sets the modification time to the present. The writer also removes
temporary files that are more than an hour old. It touches only regular files of
the effective UID with exactly these names. A signal can discard unsaved work. A
hand-written bounded binary format validates every length, discriminant,
register index, sorted table, fixup offset/range and link offset before use
(skipping any corrupt record in a bucket rather than aborting lookup), and a
4-lane 64-bit word-at-a-time checksum (measured at 0.039 ms/MiB on AArch64)
covers the header and all records. A failed read, a different build or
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
a loop and a signal interrupting a blocked read. It also raises each
floating-point exception under each rounding mode and looks for both
after a call, a fault and a signal, in the signal frame, in a fork and
in a new thread.
`user::translator_filtered` runs a C program of either architecture
under a seccomp filter of the machine's, as nix runs its builders. The
filter ends a thread that makes a call of another architecture, and
refuses a mode with `S_ISUID` and an `open` with `O_NOFOLLOW`.

The translator test harness repeats commands with caching disabled,
with an empty directory and with the preceding run's cache. The foreign
glibc programs take long on emulated CPUs, so the last two are a test of
their own there, `user::translator_dynamic_cached`.
`user::translator_cache` checks unit counts across fork and exec chains.
`user::translator_cache_files` replaces programs, shares a directory between two
roots, ends processes at the same time, and fills the file system and the
directory. `user::translator_cache_integrity` covers concurrent
writers, corrupted files, rewrites with restored timestamps, replacement by
rename and truncation; it maps a text fixture at two different addresses and
checks the fault PC, saved registers and resumption across a page boundary.
A program that changes an instruction of a library before the first call must
run the changed one, and so must one whose debugger does. One that has no free
descriptor, or a second thread, when it maps a library must translate it anew.
Writable and anonymous copies of the same instructions must still miss after
becoming executable. `user::translator_cache_trust` covers the trust policy,
stale temporary-file reaping and exit/flush lifecycle. It also checks that
nothing is saved after each of the calls that change where the runtime's own
files lead, and that a process that shares its descriptors with another leaves
that one's alone. Run `cargo test -p translate` to compare relocated units with
fresh output from both emitters, including the seeded randomized differential
test across all four guest/host pairs and every tier. The vectors example also
checks every single-bit flip and truncation of a sample archive.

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

In the development shell on an Arm host with a hypervisor, run

```
EPITAPH_TIMEOUT_SCALE=150 EPITAPH_TRANSLATE_TOOLS="warm ordered fex box64 box64_strong4 qemu" \
    cargo xtask bench user::translator_bench --arch aarch64 --rounds 3
```

It boots Epitaph and Linux in turn on the same four virtual CPUs. On
Epitaph the translator runs the x86-64 programs. On Linux the emulators of
nixpkgs run the same files on the same inputs. `EPITAPH_TRANSLATE_WORK`
selects some of the fourteen workloads, or

- `startup` for coreutils `true` and the first instruction of a static program,
- `script` for a Bash loop that runs `true` 200 times,
- `programs` for python3 and node,
- `exits` for three threads making system calls while a fourth runs a
  sequence of newly generated functions.

`EPITAPH_TRANSLATE_TOOLS` names the ways to run them: `off`, `cold`, `warm`
and `ordered` on Epitaph, and `qemu`, `box64_off`, `box64`, `box64_strong1`,
`box64_strong4` and `fex` on Linux. `ordered` is a build of the translator
that keeps x86's order of memory accesses from the first instruction.
`--arch x86_64` runs Arm programs on x86.

Each [workload](../userspace/translator/examples/timing/work.rs) alternates
five native and five translated processes on identical inputs. It compares
all output bytes, takes each executable's median wall time and subtracts
its own median with no work. The ratio divides the translated time by the
native time on the same system, so translating counts and startup does
not. Cold samples find an empty cache directory. Warm samples find what
one run on the same input left there. A process that takes over a minute
counts as hanging.

Lua, the JSON parser and the small programs each come from one compiler for
both architectures. The rest are static builds of nixpkgs, but OpenSSL for
Arm is the ordinary package, since the static one has no assembly.

Epitaph 0.252, box64 0.4.4, FEX 2612.1 and QEMU 11.1.2 took these
multiples of the native time, as medians of three boots. The last column
is Arm programs on an x86-64 machine under KVM. Epitaph has a warm cache in
all three of its columns.

| Workload | Epitaph | Epitaph, ordered | FEX | box64 | box64, ordered | QEMU | Epitaph, Arm on x86 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| sqlite | 2.30 | 4.02 | 3.66 | 2.77 | 16.12 | 17.09 | 3.72 |
| zstd | 1.55 | 2.85 | 2.50 | 1.19 | 4.81 | 5.13 | 4.77 |
| sha256sum | 0.54 | 0.67 | 0.37 | 0.76 | 0.75 | 1.83 | 12.86 |
| bzip2 | 1.36 | 1.67 | 1.53 | 1.22 | 3.67 | 3.97 | 2.76 |
| dense | 1.14 | 2.03 | 1.89 | 0.72 | 2.52 | 3.38 | 7.12 |
| gzip | 1.01 | 1.27 | 1.25 | 1.28 | 1.63 | 2.21 | 1.91 |
| links | 1.00 | 1.28 | 1.28 | 1.28 | 1.28 | 1.31 | 1.03 |
| vm | 1.42 | 1.52 | 1.45 | 1.75 | 1.75 | 4.56 | 1.77 |
| mandelbrot | 1.22 | 1.22 | 1.05 | 2.04 | 2.05 | 14.23 | 6.93 |
| strings | 1.12 | 1.97 | 1.15 | 1.56 | 1.93 | 8.54 | 3.50 |
| lua | 3.06 | 4.86 | 2.53 | 3.69 | 16.76 | 27.18 | 3.91 |
| json | 2.19 | 3.65 | 2.28 | 2.04 | crashes | 12.73 | 4.27 |
| aes-ctr | 1.49 | 2.37 | 1.22 | 1.39 | 2.39 | 11.50 | 23.42 |
| sha256 | 3.28 | 3.37 | 2.66 | 5.00 | 5.09 | 10.11 | 30.18 |
| geometric mean | 1.46 | 2.04 | 1.56 | 1.64 | 3.00 | 6.25 | 4.89 |

The emulators have their default settings, and box64 also has
`BOX64_DYNAREC_STRONGMEM=4` in the ordered column. They differ in what they
do about the order in which other threads see memory accesses. FEX keeps
that of x86 for all but vector accesses, `rep movs` and `rep stos`
(`VectorTSOEnabled` and `MemcpySetTSOEnabled` are off). Epitaph and QEMU keep
it once a program has a second thread or shares memory, which none of
these workloads does. box64 keeps it only when it is told to.

Epitaph's ordered column is what a program pays from its second thread on.
Every load and store then has to be one that Arm keeps in order, and vector
accesses need a barrier each. FEX's column is the one to compare it with.
QEMU has no setting that keeps the order of a program with one thread.

box64 ended with a segmentation fault on `json` in four of six boots with
its defaults and in all six with the order kept. The table has the median
of the two that passed, and the mean of the ordered column is of the other
thirteen workloads. On Arm all medians but QEMU's lie within a tenth of
every boot. QEMU's vary by up to 78%, for `sha256sum`. On x86-64 a boot was
up to 14% off.

BusyBox computes `sha256sum` with the SHA instructions of x86 and in plain C
on Arm, so the translated program is the faster one. Mandelbrot is a loop of
double arithmetic. An Arm guest on x86 is told of no AES or SHA instructions,
so OpenSSL computes both with ordinary vector code while the native program
uses the processor's.

Whole programs count from `execve` until the parent has waited for them.
`EPITAPH_TRANSLATE_WORK` was `startup`, `script` and `programs`. Without
`EPITAPH_TRANSLATOR_CACHE` in its environment a program saves nothing, which
is the first column. box64 saves its code by default, and QEMU and FEX do
not. The programs are python3 3.14.10 and node 24.22.3.

| Program | Native | Epitaph | Epitaph, warm | FEX | box64 | QEMU |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `true` | 0.12 ms | 9.6 ms | 2.4 ms | 12.3 ms | 4.7 ms | 11.5 ms |
| Bash running `true` 200 times | 27 ms | 2.05 s | 0.61 s | 2.62 s | 0.95 s | 2.31 s |
| python3 compiling five packages | 89 ms | 466 ms | 298 ms | 391 ms | 201 ms | 1037 ms |
| node sorting and parsing records | 53 ms | 0.61 s | 0.55 s | 0.72 s | does not finish | 1.31 s |

The native times are Epitaph's. On Linux they are 0.19, 40, 90 and 61 ms.

box64 0.4.4 with its defaults and `BOX64_NOBANNER=1` does not get node to
an end, also not on another aarch64 Linux machine with 4 KiB pages. There
the program of the table, and `node -e "console.log(1)"` too, took one to
two seconds of processor time and then none until they were killed after ten
minutes. One of their three threads waited for events and the others for a
futex. `BOX64_DYNACACHE=0` changes nothing, and `node --version` ends.

The first instruction of a static program comes 7 µs after `execve` when it
is native and 25 µs after it when it is translated.
