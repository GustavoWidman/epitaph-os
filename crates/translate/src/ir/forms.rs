//! Optional forms for instruction selection. The ordinary operations
//! specify dependencies and serve hosts without a matching instruction.
use super::{Alu, Value};

#[derive(Clone, Copy, Debug)]
pub(crate) enum Selection {
    Move {
        code: u8,
        dst: u8,
        src: u8,
        bits: u8,
    },
    Set {
        code: u8,
        dst: u8,
        high: bool,
    },
}

/// An A64 binary operation whose right operand is shifted before use.
/// Register 31 denotes zero on both sides.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Shifted {
    pub op: Alu,
    pub bits: u8,
    pub lhs: u8,
    pub rhs: u8,
    pub kind: ShiftKind,
    pub count: u8,
    pub invert: bool,
}

/// Register shifts keep the encoded count for native selection. The
/// ordinary IR still specifies flags including the zero-count case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "persist", derive(bincode::Encode, bincode::Decode))]
pub(crate) struct Shift {
    pub kind: ShiftKind,
    pub bits: u8,
    pub reg: u8,
    /// None selects the low byte of RCX.
    pub count: Option<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "persist", derive(bincode::Encode, bincode::Decode))]
pub(crate) enum ShiftKind {
    Left,
    Right,
    SignedRight,
    RotateLeft,
    RotateRight,
}

/// A string transfer with full-width indices and no segment override.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Repeat {
    pub counted: bool,
    pub bits: u8,
    pub copy: bool,
}

/// Full-width stack transfers. An indirect call samples its register
/// target before pushing the continuation, even for CALL RSP.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Stack {
    Push(u8),
    Pop(u8),
    Call { next: u64, target: Option<u8> },
    Return(u32),
}

/// AArch64 forms that can directly update register homes or test an
/// operand on x86. The ordinary operations define their dependencies.
#[derive(Clone, Copy, Debug)]
pub(crate) enum ArmForm {
    Neon(u32),
    StorePair {
        first: u8,
        second: u8,
        base: u8,
        bits: u8,
        offset: i32,
        update: i32,
    },
    Test {
        reg: u8,
        bits: u8,
        bit: Option<u8>,
        nonzero: bool,
    },
    Keep {
        reg: u8,
        bits: u8,
        shift: u8,
        value: u16,
    },
    Compare {
        lhs: u8,
        rhs: Value,
        bits: u8,
        op: Alu,
        cond: u8,
        fallback: u8,
    },
}

/// SSE operations that have a shorter representation on NEON.
#[derive(Clone, Copy, Debug)]
pub(crate) enum SseForm {
    Shuffle {
        dst: u8,
        src: u8,
        kind: Shuffle,
    },
    AddMemory {
        dst: u8,
        base: u8,
        offset: u64,
        bits: u8,
    },
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Shuffle {
    Bytes,
    Align(u8),
    Words { mixed: bool, control: u8 },
}
