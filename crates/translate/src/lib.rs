//! Decode x86_64 and AArch64 instructions into operations and register commits.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod arm;
mod ir;
mod simd;
mod x86;
pub use x86::{Division, FloatingStack, Fma, X87};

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
    /// Complete a double-width x86 division or report a divide error.
    Divide(Division),
    /// Finish a register-stack operation after its last guest memory access.
    X87(X87),
    /// Round a captured ternary operation once at the guest precision.
    Fma(Fma),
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
    /// General registers.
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

#[cfg(test)]
fn decode(guest: Arch, pc: u64, bytes: &[u8]) -> Result<(Vec<Instruction>, Exit), Illegal> {
    decode_for(guest, Arch::Arm, Features::default(), pc, bytes)
}

fn decode_for(
    guest: Arch,
    host: Arch,
    features: Features,
    mut pc: u64,
    mut bytes: &[u8],
) -> Result<(Vec<Instruction>, Exit), Illegal> {
    let mut instructions = Vec::new();
    let mut steps = 0;
    for _ in 0..MAX_BLOCK {
        let mut b = Builder::new(guest);
        b.guest_bit_counts = features.guest_bit_counts;
        b.native_sse = guest == Arch::X86 && host == Arch::X86;
        let decoded = match guest {
            Arch::Arm => arm::read(&b, pc, bytes),
            Arch::X86 => x86::read(&b, pc, bytes),
        };
        let Some(len) = decoded else { break };
        let next = pc.wrapping_add(len as u64);
        let exit = b.exit.get();
        if let Some(Exit::Trap) = exit {
            b.write(PC, Value::Imm(next));
        }
        let instruction = b.finish(pc);
        steps += instruction.steps.len();
        instructions.push(instruction);
        if let Some(exit) = exit {
            return Ok((instructions, exit));
        }
        bytes = &bytes[len..];
        pc = next;
        if steps >= MAX_BLOCK_STEPS {
            break;
        }
    }
    let last = instructions.last_mut().ok_or(Illegal { pc })?;
    last.writes.push((PC, Value::Imm(pc)));
    Ok((instructions, Exit::Direct(pc)))
}
