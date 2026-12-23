//! Translate x86_64 and Arm instructions into relocatable host code.
//! [translate] produces an independent block with the C ABI. [unit]
//! follows direct edges, keeps guest registers live between blocks and
//! records where another unit can be linked. Both APIs use guest virtual
//! addresses directly and return a map for synchronous fault recovery.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod arm;
mod codec;
mod emit;
#[cfg(feature = "profile")]
pub use emit::profile;
mod host;
pub use host::arm_writes;
mod ir;
mod simd;
mod unit;
mod x86;
pub use emit::{gate, Gate};
pub use unit::replay::Replay;
pub use unit::{tiered_unit, unit, Incoming, Link, Tier, Unit};

pub use simd::fused::Fma;
/// A faulting page reserved for synthetic x86 general protection faults.
/// The offset is the error code of INT n, whose low bits are 010. Misaligned
/// vectors reach the first multiples of four.
pub const GENERAL_PROTECTION: u64 = (1 << 60) | (1 << 55);

pub use x86::{Division, FloatingStack, X87};

#[cfg(test)]
mod tests;

use alloc::vec::Vec;
use ir::{Builder, Instruction, Value};

/// Instruction set of either end of a translation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arch {
    /// Long mode.
    X86,
    /// Little-endian A64.
    Arm,
}

/// Host properties the caller knows when it makes the code.
#[derive(Default, Clone, Copy, Debug)]
pub struct Features {
    /// Retain decoded inputs and emit patchable addresses for a saved unit.
    pub relocatable: bool,
    /// Units leave out the way in and out that they all share. [`gate`]
    /// makes it once, and the installer points `exits` at it.
    pub gated: bool,
    /// The code can change unseen, so the caller compares the retained
    /// inputs before each entry. Every loop, call and return then leaves
    /// the unit, and none of them can come back into its middle.
    pub checked: bool,
    /// Byte offset from State to the kernel's notification word, if present.
    pub signal: Option<u16>,
    /// Decode the REP aliases of BSF and BSR as TZCNT and LZCNT.
    /// The v2 guest keeps the baseline meanings.
    pub guest_bit_counts: bool,
    /// No other observer can access guest memory for this unit's lifetime.
    /// Allows batching accesses within a page as well as ordinary ordering.
    pub private_memory: bool,
    /// Hardware supplies x86 ordering even on shared memory.
    pub tso: bool,
    /// Armv8.1 large system extensions for atomic read-modify-write.
    pub lse: bool,
    /// Arm load-acquire RCpc instructions are available.
    pub rcpc: bool,
    /// Arm unscaled RCpc transfers with a signed nine-bit displacement.
    pub rcpc2: bool,
    /// Arm flag manipulation instructions, including CFINV.
    pub flagm: bool,
    /// Hardware CRC instructions (Castagnoli only on an x86 host).
    pub crc32: bool,
    /// Hardware population count on an x86 host.
    pub popcnt: bool,
    /// SSSE3 byte shuffles on an x86 host.
    pub ssse3: bool,
    /// FMA3 with OS support for the AVX register state.
    pub fma: bool,
    /// PMULL on Arm or PCLMULQDQ on x86.
    pub carryless: bool,
    /// Arm AES instructions or x86 AES-NI.
    pub aes: bool,
    /// Arm SHA1 and SHA2 or x86 SHA extensions.
    pub sha: bool,
}

/// Where control goes after a block. The state holds the chosen address,
/// including the address just after a trap instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    /// Fall through or jump to a known address.
    Direct(u64),
    /// The taken and fall-through addresses, in that order.
    Branch(u64, u64),
    /// Jump through a register or memory.
    Indirect,
    /// A call and its return address.
    Call(u64),
    /// A return from a call.
    Return,
    /// Enter the supervisor.
    Trap,
    /// Resume after an x86 software breakpoint.
    Breakpoint,
    /// Read the virtual counter. Arm supplies a destination register,
    /// x86 splits the result between EDX and EAX.
    Counter(Option<u8>),
    /// Drop what was made from the instruction cache line whose address
    /// is in this Arm register.
    Flush(u8),
    /// Complete a double-width x86 division or report a divide error.
    Divide(Division),
    /// Finish a register-stack operation after its last guest memory access.
    X87(X87),
    /// Round a captured ternary operation once at the guest precision.
    Fma(Fma),
}

/// The instruction that produced the last result. X4 retains its
/// input and a variable count remains available in the pinned RCX.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShiftRecovery(crate::ir::Shift);

impl ShiftRecovery {
    fn flags(self, regs: &[u64; 31]) -> Option<[u64; 6]> {
        use crate::ir::ShiftKind::*;
        let shift = self.0;
        let bits = shift.bits;
        let count = shift.count.unwrap_or(regs[7] as u8) & (bits - 1);
        if count == 0 {
            return None;
        }
        let value = regs[4] & ir::mask(bits);
        let sign = |v: u64| v >> (bits - 1);
        let last = (value >> (count - 1)) & 1;
        let (result, carry, overflow) = match shift.kind {
            Left => {
                let result = (value << count) & ir::mask(bits);
                let carry = (value >> (bits - count)) & 1;
                (result, carry, carry ^ sign(result))
            }
            Right => (value >> count, last, sign(value)),
            SignedRight => {
                let signed = ((value << (64 - bits)) as i64) >> (64 - bits);
                ((signed >> count) as u64 & ir::mask(bits), last, 0)
            }
            RotateLeft | RotateRight => unreachable!(),
        };
        Some([
            carry,
            u64::from(result == 0),
            sign(result),
            overflow,
            u64::from((result as u8).count_ones().is_multiple_of(2)),
            ((value ^ result) >> 4) & 1,
        ])
    }
}

/// Where to recover guest flags at a synchronous fault.
/// Arm hosts use inverted carry at links. On x86 hosts the normal
/// source at a link is the flag homes in State.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlagSource {
    /// NZCV contains SF, ZF, inverted CF and OF.
    Inverted,
    /// ADD left the carry in its original polarity.
    Direct,
    /// X4 contains the full signed product of two 32-bit operands.
    Product,
    /// X4 is the high product XOR the sign extension of the low half.
    WideProduct,
    /// Subtracting a register from itself or clearing it with XOR.
    Zero,
    /// A shift defers its status until a synchronous fault.
    Shift(ShiftRecovery),
    /// The operands are still in their registers.
    Replay(Replay),
    /// The x86 host is re-entering an Arm loop with CMP flags still live.
    ArmCompare,
    /// A paired store is using RBX as a compare-exchange operand.
    /// R10 holds its original guest value until the store completes.
    SavedRbx,
}

impl FlagSource {
    /// Recover C, Z, N and V from x86 RFLAGS after a deferred compare.
    /// Otherwise State already holds those flags.
    pub fn arm_flags(self, eflags: u64) -> Option<[u64; 4]> {
        (self == Self::ArmCompare).then_some([
            (!eflags) & 1,
            (eflags >> 6) & 1,
            (eflags >> 7) & 1,
            (eflags >> 11) & 1,
        ])
    }

    /// Recover CF, ZF, SF, OF, PF and AF from the Arm signal frame.
    pub fn recover(self, pstate: u64, regs: &[u64; 31]) -> [u64; 6] {
        let [c, z, n, v] = [29, 30, 31, 28].map(|bit| (pstate >> bit) & 1u64);
        let (carry, overflow) = match self {
            Self::Shift(s) => {
                if let Some(flags) = s.flags(regs) {
                    return flags;
                }
                // A masked count of zero preserves the incoming flags.
                (c ^ 1, v)
            }
            Self::Inverted => (c ^ 1, v),
            Self::Replay(r) => {
                let flags = r.flags(regs);
                if r.whole {
                    return flags;
                }
                return [c ^ 1, z, n, v, flags[4], flags[5]];
            }
            Self::ArmCompare | Self::SavedRbx => unreachable!(),
            Self::Direct => (c, v),
            Self::Zero => return [0, 1, 0, 0, 1, 0],
            Self::WideProduct => {
                let overflow = u64::from(regs[4] != 0);
                (overflow, overflow)
            }
            Self::Product => {
                let full = regs[4] as i64;
                let overflow = u64::from(i32::try_from(full).is_err());
                (overflow, overflow)
            }
        };
        let parity = u64::from((regs[27] as u8).count_ones().is_multiple_of(2));
        [carry, z, n, overflow, parity, (regs[28] >> 4) & 1]
    }
}

/// The first host byte of an instruction. At a memory access, all guest
/// registers still have their values on entry to this instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Site {
    /// Recovery rule at a synchronous fault.
    pub flags: FlagSource,
    /// Offset from the beginning of the code.
    pub offset: usize,
    /// Address in the guest.
    pub pc: u64,
}

/// Host text and its two-way address map, in guest program order.
#[derive(Debug)]
pub struct Block {
    /// Machine code with the signature `extern "C" fn(*mut State)`.
    pub code: Vec<u8>,
    /// Instructions in order, including those reduced to zero bytes.
    pub sites: Vec<Site>,
    /// The last transfer of control.
    pub exit: Exit,
}

impl Block {
    /// Guest instruction containing a host byte offset. When dead writes
    /// disappear, several instructions can begin at the same host byte.
    /// Only the last of those owns code.
    pub fn guest_pc(&self, offset: usize) -> Option<u64> {
        Some(self.site(offset)?.pc)
    }

    /// Recovery metadata for a host instruction.
    pub fn site(&self, offset: usize) -> Option<Site> {
        if offset >= self.code.len() {
            return None;
        }
        Site::find(&self.sites, offset)
    }
}

impl Site {
    /// Find the instruction for an offset inside an installed code span.
    /// The caller checks the span length after releasing the code buffer.
    pub fn find(sites: &[Self], offset: usize) -> Option<Self> {
        let after = sites.partition_point(|s| s.offset <= offset);
        sites.get(after.checked_sub(1)?).copied()
    }
}

/// SSE control and accumulated exceptions, zero extended to a state slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(transparent)]
pub struct Mxcsr(pub u64);

impl Default for Mxcsr {
    fn default() -> Self {
        Self(0x1f80)
    }
}

impl Mxcsr {
    /// Merge the five IEEE exceptions. Input denormals are handled
    /// separately because FPSR.IDC applies only in flush mode.
    pub fn accumulate(&mut self, fpsr: u32) {
        self.0 |= u64::from((fpsr & 1) | ((fpsr & 0x1e) << 1));
    }
}

/// State shared with generated code. Registers follow instruction encoding
/// order. SP on Arm is register 31, RSP on x86 is register 4.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct State {
    /// General registers. On x86 only the first sixteen are addressable.
    /// The next slot holds the RFLAGS.AC and RFLAGS.ID bits.
    pub r: [u64; 32],
    /// Address of the next instruction.
    pub pc: u64,
    /// Thread pointer (FS base or TPIDR_EL0).
    pub tls: u64,
    /// Carry (borrow on x86 subtraction), zero, sign, overflow, parity,
    /// auxiliary carry and direction, one bit apiece.
    pub flags: [u64; 7],
    /// Low and high halves of each vector.
    pub v: [[u64; 2]; 32],
    /// Local exclusive monitor. The first word holds an address and
    /// width tag, zero when clear. The second holds the loaded value.
    pub exclusive: [u64; 2],
    /// Operand captured before a [Division] exit.
    pub divisor: u64,
    /// Arm floating point status, including cumulative saturation.
    pub fpsr: u64,
    /// High half of the value read by a 128-bit Arm exclusive load.
    pub expected_high: u64,
    /// x86 extended-precision stack and status.
    pub x87: FloatingStack,
    /// Arm floating-point control register.
    pub fpcr: u64,
    /// x86 SSE control and status.
    pub mxcsr: Mxcsr,
    /// Operand captured before an [Exit::Fma].
    pub fma_input: [u64; 4],
    /// Host address of the unit that a [`Gate`] goes to.
    pub target: u64,
}

impl State {
    /// Adds the exceptions that an Arm guest left in the MXCSR of an x86
    /// host to its FPSR, which has none for a denormal input here.
    pub fn raise(&mut self, mxcsr: u32) {
        self.fpsr |= u64::from((mxcsr & 1) | (mxcsr >> 1 & 0x1e));
    }
}

const PC: u8 = 32;
const TLS: u8 = PC + 1;
const C: u8 = TLS + 1;
const Z: u8 = C + 1;
const N: u8 = Z + 1;
const V: u8 = N + 1;
const P: u8 = V + 1;
const A: u8 = P + 1;
const D: u8 = A + 1;
const VECTOR: u8 = D + 1;
const RESERVATION: u8 = VECTOR + 64;
const EXPECTED: u8 = RESERVATION + 1;
const DIVISOR: u8 = EXPECTED + 1;
const FPSR: u8 = DIVISOR + 1;
const EXPECTED_HIGH: u8 = FPSR + 1;
const X87: u8 = EXPECTED_HIGH + 1;
const FPCR: u8 = X87 + 16;
const MXCSR: u8 = FPCR + 1;
// Dispatcher scratch is populated after the last guest access and
// consumed at the exit. It never participates in register liveness.
const FMA_INPUT: u8 = MXCSR + 1;
const SLOTS: usize = core::mem::offset_of!(State, fma_input) / size_of::<u64>();
const _: () = assert!(SLOTS == MXCSR as usize + 1 && SLOTS <= 128);

/// Exclusive upper limit for guest allocations. Generated accesses use
/// the guest pointer directly and rely on the process page tables.
pub const LIMIT: u64 = 1 << 47;

/// A failed decode at the entry point. The caller can present the bytes
/// at this address or retry with more of the executable mapping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Illegal {
    /// Address of the offending instruction.
    pub pc: u64,
}

const MAX_BLOCK: usize = 64;
// A single packed string comparison can expand to over a thousand
// operations. Bound the distance to branch targets in a linked unit
// even for a stream of such instructions.
const MAX_BLOCK_STEPS: usize = 1024;

/// Translates up to a control transfer, end of input or the block limit.
/// An unknown instruction after a valid prefix ends the block before it,
/// so an earlier fault or trap always takes precedence.
pub fn translate(
    guest: Arch,
    host: Arch,
    features: Features,
    pc: u64,
    bytes: &[u8],
) -> Result<Block, Illegal> {
    let (mut instructions, exit, _) = decode_for(guest, host, features, pc, bytes)?;
    ir::prune(&mut instructions);
    Ok(emit::block(
        guest,
        host,
        Features {
            tso: features.tso || features.private_memory || guest == Arch::Arm,
            ..features
        },
        &instructions,
        exit,
    ))
}

#[cfg(test)]
fn decode(guest: Arch, pc: u64, bytes: &[u8]) -> Result<(Vec<Instruction>, Exit), Illegal> {
    decode_for(guest, Arch::Arm, Features::default(), pc, bytes).map(|(i, e, _)| (i, e))
}

fn decode_for(
    guest: Arch,
    host: Arch,
    features: Features,
    mut pc: u64,
    mut bytes: &[u8],
) -> Result<(Vec<Instruction>, Exit, usize), Illegal> {
    let start = pc;
    let mut instructions = Vec::new();
    let mut steps = 0;
    for _ in 0..MAX_BLOCK {
        let mut b = Builder::new(guest);
        b.relocatable = features.relocatable;
        b.guest_bit_counts = features.guest_bit_counts;
        b.native_sse = guest == Arch::X86 && host == Arch::X86;
        b.hosted = guest == Arch::Arm && host == Arch::X86;
        let decoded = match guest {
            Arch::Arm => arm::read(&b, pc, bytes),
            Arch::X86 => x86::read(&b, pc, bytes),
        };
        let Some(len) = decoded else { break };
        let next = pc.wrapping_add(len as u64);
        let exit = b.exit.get();
        if let Some(Exit::Trap | Exit::Breakpoint | Exit::Counter(_) | Exit::Flush(_)) = exit {
            b.write(PC, Value::Imm(next));
        }
        let instruction = b.finish(pc);
        steps += instruction.steps.len();
        instructions.push(instruction);
        if let Some(exit) = exit {
            return Ok((instructions, exit, next.wrapping_sub(start) as usize));
        }
        bytes = &bytes[len..];
        pc = next;
        if steps >= MAX_BLOCK_STEPS {
            break;
        }
    }
    let last = instructions.last_mut().ok_or(Illegal { pc })?;
    last.writes.push((PC, Value::Imm(pc)));
    Ok((
        instructions,
        Exit::Direct(pc),
        pc.wrapping_sub(start) as usize,
    ))
}

/// Guest register number and host register number, in encoding order.
/// The table applies on entry to every linked unit, including same-ISA
/// translations. All other integer slots remain in State.
pub const fn registers(host: Arch) -> &'static [(u8, u8)] {
    match host {
        Arch::Arm => &[
            (0, 6),
            (1, 7),
            (2, 8),
            (3, 9),
            (4, 10),
            (5, 11),
            (6, 12),
            (7, 13),
            (8, 14),
            (9, 15),
            (10, 16),
            (11, 17),
            (12, 19),
            (13, 20),
            (14, 21),
            (15, 22),
        ],
        Arch::X86 => &[(0, 9), (1, 5), (2, 8), (3, 3), (8, 12), (9, 13), (31, 14)],
    }
}

/// First host SIMD register containing guest vector zero on Arm.
/// The next fifteen registers hold vectors one through fifteen.
pub const ARM_VECTOR_BASE: u8 = 16;

/// Slot in State.r for writable high bits of RFLAGS.
pub const X86_EXTRA_FLAGS: u8 = 16;
/// Slot in State.r for the x86 GS segment base. FS uses State.tls.
pub const X86_GS: u8 = 17;
/// Processor probes toggle AC to identify a 486 or newer and ID for CPUID.
pub const X86_AC_ID: u64 = (1 << 18) | (1 << 21);
/// The slot of the flags holds the selectors of ES, DS, FS and GS in its
/// upper half, a byte each. This is the first bit of that of FS and of GS.
pub const X86_FS_SELECTOR: u32 = 48;
pub const X86_GS_SELECTOR: u32 = 56;

/// CPUID leaf one EDX and AT_HWCAP. FPU, TSC, CX8, CMOV, CLFSH, MMX, FXSR, SSE and SSE2.
pub const X86_HWCAP: u64 =
    1 | 1 << 4 | 1 << 8 | 1 << 15 | 1 << 19 | 1 << 23 | 1 << 24 | 1 << 25 | 1 << 26;
