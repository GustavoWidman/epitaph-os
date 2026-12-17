//! Operations and register commits for x86_64 and AArch64.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod ir;
mod simd;

/// Instruction set of either end of a translation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arch {
    /// Long mode.
    X86,
    /// Little-endian A64.
    Arm,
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
const SLOTS: usize = MXCSR as usize + 1;
