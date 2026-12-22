//! The arithmetic and the comparisons of extended programs.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Math {
    Add,
    Subtract,
    Multiply,
    Divide,
    Or,
    And,
    Left,
    Right,
    Negate,
    Remainder,
    Xor,
    Move,
    RightSigned,
}

impl Math {
    /// What the upper half of an instruction's code asks for.
    pub(crate) fn decode(code: u8) -> Option<Math> {
        Some(match code >> 4 {
            0x0 => Math::Add,
            0x1 => Math::Subtract,
            0x2 => Math::Multiply,
            0x3 => Math::Divide,
            0x4 => Math::Or,
            0x5 => Math::And,
            0x6 => Math::Left,
            0x7 => Math::Right,
            0x8 => Math::Negate,
            0x9 => Math::Remainder,
            0xa => Math::Xor,
            0xb => Math::Move,
            0xc => Math::RightSigned,
            _ => return None,
        })
    }

    /// Whether `value` may be the constant operand: no divisor of zero, and
    /// no shift by all the bits or more.
    pub(crate) fn takes(self, wide: bool, value: i32) -> bool {
        let bits = if wide { 64 } else { 32 };
        match self {
            Math::Divide | Math::Remainder => value != 0,
            Math::Left | Math::Right | Math::RightSigned => (0..bits).contains(&value),
            _ => true,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Test {
    Equal,
    Greater,
    GreaterEqual,
    AnyBit,
    NotEqual,
    GreaterSigned,
    GreaterEqualSigned,
    Less,
    LessEqual,
    LessSigned,
    LessEqualSigned,
}

impl Test {
    /// What the upper half of a branch's code asks for.
    pub(crate) fn decode(code: u8) -> Option<Test> {
        Some(match code >> 4 {
            0x1 => Test::Equal,
            0x2 => Test::Greater,
            0x3 => Test::GreaterEqual,
            0x4 => Test::AnyBit,
            0x5 => Test::NotEqual,
            0x6 => Test::GreaterSigned,
            0x7 => Test::GreaterEqualSigned,
            0xa => Test::Less,
            0xb => Test::LessEqual,
            0xc => Test::LessSigned,
            0xd => Test::LessEqualSigned,
            _ => return None,
        })
    }
}

pub(crate) fn math(what: Math, wide: bool, left: u64, right: u64) -> u64 {
    let bits = if wide { 64 } else { 32 };
    let (left, right) = match wide {
        true => (left, right),
        false => (u64::from(left as u32), u64::from(right as u32)),
    };
    let shift = (right % bits) as u32;
    let result = match what {
        Math::Add => left.wrapping_add(right),
        Math::Subtract => left.wrapping_sub(right),
        Math::Multiply => left.wrapping_mul(right),
        Math::Divide => left.checked_div(right).unwrap_or(0),
        Math::Remainder => left.checked_rem(right).unwrap_or(left),
        Math::Or => left | right,
        Math::And => left & right,
        Math::Xor => left ^ right,
        Math::Left => left << shift,
        Math::Right => left >> shift,
        Math::RightSigned if wide => (left as i64 >> shift) as u64,
        Math::RightSigned => (left as i32 >> shift) as u64,
        Math::Negate => left.wrapping_neg(),
        Math::Move => right,
    };
    match wide {
        true => result,
        false => u64::from(result as u32),
    }
}

pub(crate) fn holds(test: Test, wide: bool, left: u64, right: u64) -> bool {
    let (left, right) = match wide {
        true => (left as i64, right as i64),
        false => (i64::from(left as i32), i64::from(right as i32)),
    };
    // Extending the sign of both keeps their order without one too.
    let (bare_left, bare_right) = (left as u64, right as u64);
    match test {
        Test::Equal => left == right,
        Test::NotEqual => left != right,
        Test::AnyBit => left & right != 0,
        Test::Greater => bare_left > bare_right,
        Test::GreaterEqual => bare_left >= bare_right,
        Test::Less => bare_left < bare_right,
        Test::LessEqual => bare_left <= bare_right,
        Test::GreaterSigned => left > right,
        Test::GreaterEqualSigned => left >= right,
        Test::LessSigned => left < right,
        Test::LessEqualSigned => left <= right,
    }
}
