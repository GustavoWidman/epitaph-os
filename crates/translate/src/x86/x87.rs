//! The x87 register stack is stored in logical ST order. A memory
//! operation runs in generated code before committing status or a pop.
//! Rounded stores are prepared whenever ST(0) or the control word changes.

mod fx;
mod mmx;
mod number;
use super::{Operand, Reader};
use crate::{
    ir::{Alu::*, Value::*},
    State,
};
use core::cmp::Ordering;
use number::{Number, Rounding, INVALID, ROUNDED_UP};

const TOP: u16 = 7 << 11;
const C0: u16 = 1 << 8;
const C2: u16 = 1 << 10;
const C3: u16 = 1 << 14;
const STACK_FAULT: u16 = 1 << 6;
const CONTROL: u8 = crate::X87 + 10;
const STORES: u8 = CONTROL + 1;

/// Extended precision values, their control and status words, and the
/// narrow forms of the top value used by generated memory stores.
#[repr(C)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloatingStack {
    values: [u64; 8],
    high: [u16; 8],
    control: u16,
    status: u16,
    empty: u16,
    tags: u16,
    stores: [u64; 5],
}

impl Default for FloatingStack {
    fn default() -> Self {
        let mut stack = Self {
            values: [Number::INDEFINITE.parts().0; 8],
            high: [Number::INDEFINITE.parts().1; 8],
            control: 0x037f,
            status: 0,
            empty: 0xff,
            tags: 0,
            stores: [0; 5],
        };
        stack.prepare();
        stack
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Binary {
    Add,
    Mul,
    Sub,
    Div,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Input {
    Float(u8),
    Integer(u8),
    Register(u8),
    Zero,
    One,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Store {
    Float(u8),
    Integer(u8),
    Truncate(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    Initialize,
    Examine,
    Free(u8),
    FreePop(u8),
    Rotate(bool),
    Constant(u8),
    Extract,
    Scale,
    LoadDecimal,
    StoreDecimal,
    RestoreImage,
    Restore,
    Environment,
    Empty,
    Mmx(Option<u8>),
    Clear,
    Control,
    Load(Input),
    Save(Store, bool),
    SaveRegister(u8, bool),
    Exchange(u8),
    Conditional {
        src: u8,
        condition: u8,
        invert: bool,
    },
    Sign(bool),
    Remainder(bool),
    Integral,
    Sqrt,
    Calculate {
        kind: Binary,
        src: Input,
        dst: u8,
        reverse: bool,
        pop: bool,
    },
    Compare {
        src: Input,
        quiet: bool,
        pop: u8,
        flags: bool,
    },
}

/// The register operation that remains after the memory access has
/// succeeded. Complete it before dispatching the next guest instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct X87(Action);

impl FloatingStack {
    fn top(&self) -> u16 {
        (self.status & TOP) >> 11
    }

    fn read(&mut self, index: u8) -> Number {
        if self.empty & (1 << index) != 0 {
            self.status |= INVALID | STACK_FAULT;
            return Number::INDEFINITE;
        }
        Number::extended(self.values[index as usize], self.high[index as usize])
    }
    fn write(&mut self, index: u8, value: Number) {
        self.empty &= !(1 << index);
        (self.values[index as usize], self.high[index as usize]) = value.parts();
    }
    fn push(&mut self, mut value: Number) {
        if self.empty & 0x80 == 0 {
            self.status |= INVALID | STACK_FAULT | ROUNDED_UP;
            value = Number::INDEFINITE;
        }
        self.status = (self.status & !TOP) | ((self.top().wrapping_sub(1) & 7) << 11);
        self.values.rotate_right(1);
        self.high.rotate_right(1);
        self.empty = (self.empty << 1) & 0xff;
        self.write(0, value);
    }
    fn pop(&mut self) {
        self.status = (self.status & !TOP) | (((self.top() + 1) & 7) << 11);
        self.values.rotate_left(1);
        self.high.rotate_left(1);
        self.empty = (self.empty >> 1) | 0x80;
    }
    fn convert(&self, value: Number, format: Store) -> (u64, u16) {
        let mode = Rounding::new(self.control);
        match format {
            Store::Float(80) => (value.parts().0, 0),
            Store::Float(bits) => value.encode(bits, mode),
            Store::Integer(bits) => value.to_integer(bits, mode),
            Store::Truncate(bits) => value.to_integer(bits, Rounding::Zero),
        }
    }
    fn prepare(&mut self) {
        self.tags = self.tag_word();
        let value = if self.empty & 1 == 0 {
            self.read(0)
        } else {
            Number::INDEFINITE
        };
        self.stores = [0; 5];
        for (format, word, shift) in STORE_FORMATS {
            let bits = format.width();
            let raw = self.convert(value, format).0 & crate::ir::mask(bits);
            self.stores[word as usize] |= raw << shift;
        }
    }
}

impl Store {
    fn width(self) -> u8 {
        match self {
            Self::Float(bits) | Self::Integer(bits) | Self::Truncate(bits) => bits,
        }
    }
}

// Format, state word and bit position. FISTTP always truncates, even
// when FIST and FISTP use the same operand with a different rounding mode.
const STORE_FORMATS: [(Store, u8, u8); 8] = [
    (Store::Float(32), 0, 0),
    (Store::Float(64), 1, 0),
    (Store::Integer(16), 2, 0),
    (Store::Integer(32), 2, 32),
    (Store::Integer(64), 3, 0),
    (Store::Truncate(16), 2, 16),
    (Store::Truncate(32), 0, 32),
    (Store::Truncate(64), 4, 0),
];

pub(crate) enum Inline {
    Mmx(Option<u8>),
    Add(u8),
}

impl X87 {
    pub(crate) fn encode(self, w: &mut crate::codec::Writer<'_>) {
        fn put_binary(w: &mut crate::codec::Writer<'_>, b: Binary) {
            w.put_u8(match b {
                Binary::Add => 0,
                Binary::Mul => 1,
                Binary::Sub => 2,
                Binary::Div => 3,
            });
        }
        fn put_input(w: &mut crate::codec::Writer<'_>, i: Input) {
            match i {
                Input::Float(bits) => {
                    w.put_u8(0);
                    w.put_u8(bits);
                }
                Input::Integer(bits) => {
                    w.put_u8(1);
                    w.put_u8(bits);
                }
                Input::Register(r) => {
                    w.put_u8(2);
                    w.put_u8(r);
                }
                Input::Zero => w.put_u8(3),
                Input::One => w.put_u8(4),
            }
        }
        fn put_store(w: &mut crate::codec::Writer<'_>, s: Store) {
            match s {
                Store::Float(bits) => {
                    w.put_u8(0);
                    w.put_u8(bits);
                }
                Store::Integer(bits) => {
                    w.put_u8(1);
                    w.put_u8(bits);
                }
                Store::Truncate(bits) => {
                    w.put_u8(2);
                    w.put_u8(bits);
                }
            }
        }
        match self.0 {
            Action::Initialize => w.put_u8(0),
            Action::Examine => w.put_u8(1),
            Action::Free(i) => {
                w.put_u8(2);
                w.put_u8(i);
            }
            Action::FreePop(i) => {
                w.put_u8(27);
                w.put_u8(i);
            }
            Action::Rotate(inc) => {
                w.put_u8(3);
                w.put_bool(inc);
            }
            Action::Constant(i) => {
                w.put_u8(4);
                w.put_u8(i);
            }
            Action::Extract => w.put_u8(5),
            Action::Scale => w.put_u8(6),
            Action::LoadDecimal => w.put_u8(7),
            Action::StoreDecimal => w.put_u8(8),
            Action::RestoreImage => w.put_u8(9),
            Action::Restore => w.put_u8(10),
            Action::Environment => w.put_u8(11),
            Action::Empty => w.put_u8(12),
            Action::Mmx(dst) => {
                w.put_u8(13);
                w.put_opt(dst, crate::codec::Writer::put_u8);
            }
            Action::Clear => w.put_u8(14),
            Action::Control => w.put_u8(15),
            Action::Load(src) => {
                w.put_u8(16);
                put_input(w, src);
            }
            Action::Save(dst, pop) => {
                w.put_u8(17);
                put_store(w, dst);
                w.put_bool(pop);
            }
            Action::SaveRegister(r, pop) => {
                w.put_u8(18);
                w.put_u8(r);
                w.put_bool(pop);
            }
            Action::Exchange(r) => {
                w.put_u8(19);
                w.put_u8(r);
            }
            Action::Conditional {
                src,
                condition,
                invert,
            } => {
                w.put_u8(20);
                w.put_u8(src);
                w.put_u8(condition);
                w.put_bool(invert);
            }
            Action::Sign(abs) => {
                w.put_u8(21);
                w.put_bool(abs);
            }
            Action::Remainder(nearest) => {
                w.put_u8(22);
                w.put_bool(nearest);
            }
            Action::Integral => w.put_u8(23),
            Action::Sqrt => w.put_u8(24),
            Action::Calculate {
                kind,
                src,
                dst,
                reverse,
                pop,
            } => {
                w.put_u8(25);
                put_binary(w, kind);
                put_input(w, src);
                w.put_u8(dst);
                w.put_bool(reverse);
                w.put_bool(pop);
            }
            Action::Compare {
                src,
                quiet,
                pop,
                flags,
            } => {
                w.put_u8(26);
                put_input(w, src);
                w.put_bool(quiet);
                w.put_u8(pop);
                w.put_bool(flags);
            }
        }
    }

    pub(crate) fn decode(r: &mut crate::codec::Reader<'_>) -> Option<Self> {
        fn get_slot(r: &mut crate::codec::Reader<'_>) -> Option<u8> {
            let v = r.get_u8()?;
            (v < 8).then_some(v)
        }
        fn get_binary(r: &mut crate::codec::Reader<'_>) -> Option<Binary> {
            match r.get_u8()? {
                0 => Some(Binary::Add),
                1 => Some(Binary::Mul),
                2 => Some(Binary::Sub),
                3 => Some(Binary::Div),
                _ => None,
            }
        }
        fn get_input(r: &mut crate::codec::Reader<'_>) -> Option<Input> {
            match r.get_u8()? {
                0 => {
                    let bits = r.get_u8()?;
                    matches!(bits, 32 | 64 | 80).then_some(Input::Float(bits))
                }
                1 => {
                    let bits = r.get_u8()?;
                    matches!(bits, 16 | 32 | 64).then_some(Input::Integer(bits))
                }
                2 => Some(Input::Register(get_slot(r)?)),
                3 => Some(Input::Zero),
                4 => Some(Input::One),
                _ => None,
            }
        }
        fn get_store(r: &mut crate::codec::Reader<'_>) -> Option<Store> {
            match r.get_u8()? {
                0 => {
                    let bits = r.get_u8()?;
                    matches!(bits, 32 | 64 | 80).then_some(Store::Float(bits))
                }
                1 => {
                    let bits = r.get_u8()?;
                    matches!(bits, 16 | 32 | 64).then_some(Store::Integer(bits))
                }
                2 => {
                    let bits = r.get_u8()?;
                    matches!(bits, 16 | 32 | 64).then_some(Store::Truncate(bits))
                }
                _ => None,
            }
        }
        let action = match r.get_u8()? {
            0 => Action::Initialize,
            1 => Action::Examine,
            2 => Action::Free(get_slot(r)?),
            27 => Action::FreePop(get_slot(r)?),
            3 => Action::Rotate(r.get_bool()?),
            4 => {
                let i = r.get_u8()?;
                if !(1..=5).contains(&i) {
                    return None;
                }
                Action::Constant(i)
            }
            5 => Action::Extract,
            6 => Action::Scale,
            7 => Action::LoadDecimal,
            8 => Action::StoreDecimal,
            9 => Action::RestoreImage,
            10 => Action::Restore,
            11 => Action::Environment,
            12 => Action::Empty,
            13 => Action::Mmx(r.get_opt(get_slot)?),
            14 => Action::Clear,
            15 => Action::Control,
            16 => Action::Load(get_input(r)?),
            17 => Action::Save(get_store(r)?, r.get_bool()?),
            18 => Action::SaveRegister(get_slot(r)?, r.get_bool()?),
            19 => Action::Exchange(get_slot(r)?),
            20 => {
                let src = get_slot(r)?;
                let condition = r.get_u8()?;
                if condition >= 4 {
                    return None;
                }
                Action::Conditional {
                    src,
                    condition,
                    invert: r.get_bool()?,
                }
            }
            21 => Action::Sign(r.get_bool()?),
            22 => Action::Remainder(r.get_bool()?),
            23 => Action::Integral,
            24 => Action::Sqrt,
            25 => Action::Calculate {
                kind: get_binary(r)?,
                src: get_input(r)?,
                dst: get_slot(r)?,
                reverse: r.get_bool()?,
                pop: r.get_bool()?,
            },
            26 => {
                let src = get_input(r)?;
                let quiet = r.get_bool()?;
                let pop = r.get_u8()?;
                if pop > 2 {
                    return None;
                }
                Action::Compare {
                    src,
                    quiet,
                    pop,
                    flags: r.get_bool()?,
                }
            }
            _ => return None,
        };
        Some(Self(action))
    }

    // Updating ST(0) also requires the prepared store conversions.
    pub(crate) fn inline(self) -> Option<Inline> {
        match self.0 {
            Action::Mmx(dst) if dst != Some(0) => Some(Inline::Mmx(dst)),
            Action::Calculate {
                kind: Binary::Add,
                src: Input::Register(0),
                dst,
                pop: false,
                ..
            } if dst != 0 => Some(Inline::Add(dst)),
            _ => None,
        }
    }

    /// Commit the x87 result. The ordinary masked exception modes
    /// preserve sticky status until FNCLEX or FNINIT.
    pub fn complete(self, state: &mut State) {
        let f = &mut state.x87;
        let operand = state.divisor;
        let high = state.expected_high as u16;
        let input = |f: &mut FloatingStack, src| match src {
            Input::One => Number::integer(1),
            Input::Zero => Number::default(),
            Input::Register(r) => f.read(r),
            Input::Integer(bits) => {
                Number::integer(((operand << (64 - bits)) as i64) >> (64 - bits))
            }
            Input::Float(80) => Number::extended(operand, high),
            Input::Float(bits) => {
                let (value, flags) = Number::binary(operand, bits);
                f.status |= flags;
                value
            }
        };
        if !matches!(
            self.0,
            Action::Restore
                | Action::Environment
                | Action::Control
                | Action::Clear
                | Action::Mmx(_)
                | Action::Empty
        ) {
            f.status &= !ROUNDED_UP;
        }
        match self.0 {
            Action::Restore => {}
            Action::RestoreImage => {
                // FRSTOR supplies logical values along with the new TOP.
                f.status = (operand >> 16) as u16;
                f.load_environment(operand);
            }
            Action::Free(index) => f.empty |= 1 << index,
            Action::FreePop(index) => {
                f.empty |= 1 << index;
                f.pop();
            }
            Action::Rotate(increment) => {
                let delta = if increment { 1 } else { 7 };
                f.values.rotate_left(delta);
                f.high.rotate_left(delta);
                f.empty = u16::from((f.empty as u8).rotate_right(delta as u32));
                f.status = (f.status & !TOP) | (((f.top() + delta as u16) & 7) << 11);
            }
            Action::Constant(index) => f.push(Number::constant(index, f.control)),
            Action::Examine => {
                let exp = f.high[0] & 0x7fff;
                let sig = f.values[0];
                let class = match (f.empty & 1, exp, sig) {
                    (1, _, _) => C3 | C0,
                    (_, 0, 0) => C3,
                    (_, 0, _) => C3 | C2,
                    (_, _, v) if v >> 63 == 0 => 0,
                    (_, 0x7fff, 0x8000000000000000) => C2 | C0,
                    (_, 0x7fff, _) => C0,
                    _ => C2,
                };
                f.status = (f.status & !(C3 | C2 | C0)) | class | ((f.high[0] >> 15) << 9);
            }
            Action::Extract => {
                let (exponent, significand, flags) = f.read(0).extract();
                f.write(0, exponent);
                f.push(significand);
                f.status |= flags;
            }
            Action::Scale => {
                let (value, flags) = f.read(0).scale(f.read(1), f.control);
                f.status |= flags;
                f.write(0, value);
            }
            Action::LoadDecimal => {
                let digits = u128::from(operand) | (u128::from(high & 0xff) << 64);
                let value = (0..18)
                    .rev()
                    .fold(0i64, |a, k| a * 10 + ((digits >> (4 * k)) & 15) as i64);
                let mut number = Number::integer(value);
                number.negative = high >> 15 != 0;
                f.push(number);
            }
            Action::StoreDecimal => {
                let (rounded, flags) = f.read(0).to_integer(64, Rounding::new(f.control));
                f.status |= if (rounded as i64).unsigned_abs() >= 1_000_000_000_000_000_000 {
                    INVALID
                } else {
                    flags
                };
                f.pop();
            }
            Action::Environment => f.load_environment(operand),
            Action::Initialize => *f = FloatingStack::default(),
            Action::Empty => f.empty = 0xff,
            Action::Mmx(dst) => {
                let top = f.top() as usize;
                f.values.rotate_right(top);
                f.high.rotate_right(top);
                f.status &= !TOP;
                f.empty = 0;
                if let Some(r) = dst {
                    f.values[r as usize] = operand;
                    f.high[r as usize] = u16::MAX;
                }
            }
            Action::Clear => f.status &= 0x7f00,
            Action::Control => f.control = (operand as u16 & 0x1f3f) | 0x40,
            Action::Conditional {
                src,
                condition,
                invert,
            } => {
                let [carry, zero, _, _, parity, ..] = state.flags;
                let test = [carry, zero, carry | zero, parity][condition as usize];
                // Both stack operands must exist even when the move is skipped.
                let empty = f.empty & (1 | (1 << src)) != 0;
                if empty || (test != 0) != invert {
                    let value = if empty {
                        f.status |= INVALID | STACK_FAULT;
                        Number::INDEFINITE
                    } else {
                        f.read(src)
                    };
                    f.write(0, value);
                }
            }
            Action::Load(src) => {
                let value = input(f, src);
                f.push(value);
            }
            Action::Save(dst, pop) => {
                let value = f.read(0);
                f.status |= f.convert(value, dst).1;
                if pop {
                    f.pop();
                }
            }
            Action::SaveRegister(r, pop) => {
                let value = f.read(0);
                f.write(r, value);
                if pop {
                    f.pop();
                }
            }
            Action::Exchange(r) => {
                let (x, y) = (f.read(0), f.read(r));
                f.write(0, y);
                f.write(r, x);
            }
            Action::Sign(abs) => {
                let mut x = f.read(0);
                x.negative = !abs && !x.negative;
                f.write(0, x);
            }
            Action::Remainder(nearest) => {
                let (value, flags) = f.read(0).remainder(f.read(1), nearest);
                f.status = (f.status & !(C0 | C2 | C3)) | flags;
                f.write(0, value);
            }
            Action::Integral | Action::Sqrt => {
                let x = f.read(0);
                let (value, flags) = if self.0 == Action::Integral {
                    x.integral(f.control)
                } else {
                    x.sqrt(f.control)
                };
                f.status |= flags;
                f.write(0, value);
            }
            Action::Calculate {
                kind,
                src,
                dst,
                reverse,
                pop,
            } => {
                let (x, y) = (f.read(dst), input(f, src));
                let (a, b) = if reverse { (y, x) } else { (x, y) };
                let (value, flags) = a.arithmetic(b, kind, f.control);
                f.status |= flags;
                f.write(dst, value);
                if pop {
                    f.pop();
                }
            }
            Action::Compare {
                src,
                quiet,
                pop,
                flags,
            } => {
                let (x, y) = (f.read(0), input(f, src));
                let (less, equal, unordered) = match x.compare(y) {
                    None => {
                        if !quiet || x.signaling() || y.signaling() {
                            f.status |= INVALID;
                        }
                        (1, 1, 1)
                    }
                    Some(Ordering::Equal) => (0, 1, 0),
                    Some(Ordering::Less) => (1, 0, 0),
                    Some(Ordering::Greater) => (0, 0, 0),
                };
                if flags {
                    state.flags[..6].copy_from_slice(&[less, equal, 0, 0, unordered, 0]);
                } else {
                    f.status = (f.status & !(C0 | C2 | C3))
                        | (less as u16 * C0)
                        | (equal as u16 * C3)
                        | (unordered as u16 * C2);
                }
                for _ in 0..pop {
                    f.pop();
                }
            }
        }
        f.prepare();
    }
}

fn arithmetic(group: u8, src: Input, dst: u8, swap: bool, pop: bool) -> Option<Action> {
    let kind = match group {
        0 => Binary::Add,
        1 => Binary::Mul,
        4 | 5 => Binary::Sub,
        6 | 7 => Binary::Div,
        _ => return None,
    };
    Some(Action::Calculate {
        kind,
        src,
        dst,
        reverse: group >= 4 && ((group & 1 != 0) ^ swap),
        pop,
    })
}

impl Reader<'_> {
    /// Decode legacy register and memory forms using the normal
    /// effective-address reader. All stack operations use physical 80-bit data.
    pub(super) fn x87(&mut self, op: u8) -> Option<()> {
        use Action::*;
        use Input::*;
        let b = self.b;
        let (group, rm) = self.modrm(64)?;
        let group = group & 7;
        let action = if let Operand::Register(reg) = rm {
            let r = reg & 7;
            let src = Register(r);
            match (op, group, r) {
                (0xda | 0xdb, 0..=3, _) => Conditional {
                    src: r,
                    condition: group,
                    invert: op == 0xdb,
                },
                (0xdb, 4, 3) => Initialize,
                (0xdb, 4, 2) => Clear,
                // FNENI, FNDISI and FNSETPM do nothing since the 80387.
                (0xdb, 4, 0 | 1 | 4) => return Some(()),
                (0xd9, 0, _) => Load(src),
                // The columns DC, DD, DE and DF repeat a few instructions.
                (0xd9 | 0xdd | 0xdf, 1, _) => Exchange(r),
                (0xd9, 2, 0) => return Some(()), // FNOP
                (0xd9, 4, 0 | 1) => Sign(r == 1),
                (0xd9, 4, 4) => Compare {
                    src: Zero,
                    quiet: false,
                    pop: 0,
                    flags: false,
                },
                (0xd9, 4, 5) => Examine,
                (0xd9, 5, 1..=5) => Constant(r),
                (0xd9, 6, 4) => Extract,
                (0xd9, 6, 6 | 7) => Rotate(r == 7),
                (0xd9, 7, 5) => Scale,
                (0xdd, 0, _) => Free(r),
                (0xdf, 0, _) => FreePop(r),
                (0xd9, 5, 0) => Load(One),
                (0xd9, 5, 6) => Load(Zero),
                (0xd9, 6, 5) => Remainder(true),
                (0xd9, 7, 0) => Remainder(false),
                (0xd9, 7, 2) => Sqrt,
                (0xd9, 7, 4) => Integral,
                (0xdf, 4, 0) => {
                    self.put(Operand::Register(0), 16, b.alu(Shr, Reg(CONTROL), Imm(16)));
                    return Some(());
                }
                (0xdd, 2, _) => SaveRegister(r, false),
                (0xd9 | 0xdd, 3, _) | (0xdf, 2 | 3, _) => SaveRegister(r, true),
                (0xdd, 4 | 5, _) => Compare {
                    src,
                    quiet: true,
                    pop: group & 1,
                    flags: false,
                },
                (0xdb | 0xdf, 5 | 6, _) => Compare {
                    src,
                    quiet: group == 5,
                    pop: u8::from(op == 0xdf),
                    flags: true,
                },
                (0xda, 5, 1) | (0xde, 3, 1) => Compare {
                    src,
                    quiet: op == 0xda,
                    pop: 2,
                    flags: false,
                },
                (0xd8 | 0xdc, 2 | 3, _) | (0xde, 2, _) => Compare {
                    src,
                    quiet: false,
                    pop: u8::from(group == 3 || op == 0xde),
                    flags: false,
                },
                (0xd8, _, _) => arithmetic(group, src, 0, false, false)?,
                (0xdc | 0xde, _, _) => arithmetic(group, Register(0), r, true, op == 0xde)?,
                _ => return None,
            }
        } else {
            let addr = self.addr(rm, true)?;
            let fetch = |bits| b.write(crate::DIVISOR, b.load(addr, bits));
            match (op, group) {
                (0xd9, 4 | 6) => return self.environment(addr, group == 4, false),
                (0xdd, 4 | 6) => return self.environment(addr, group == 4, true),
                (0xdf, 4) => {
                    fetch(64);
                    b.write(crate::EXPECTED_HIGH, b.load(b.alu(Add, addr, Imm(8)), 16));
                    LoadDecimal
                }
                (0xdf, 6) => {
                    self.store_decimal(addr);
                    StoreDecimal
                }
                (0xd9, 5) => {
                    fetch(16);
                    Control
                }
                (0xd9, 7) | (0xdd, 7) => {
                    let value = if op == 0xd9 {
                        Reg(CONTROL)
                    } else {
                        b.alu(Shr, Reg(CONTROL), Imm(16))
                    };
                    b.store(addr, 16, value);
                    return Some(());
                }
                (0xdb, 5) => {
                    fetch(64);
                    b.write(crate::EXPECTED_HIGH, b.load(b.alu(Add, addr, Imm(8)), 16));
                    Load(Float(80))
                }
                (0xdb, 7) => {
                    let empty = b.bit(Reg(CONTROL), 32);
                    let (lo, hi) = Number::INDEFINITE.parts();
                    b.store(addr, 64, b.select(empty, Imm(lo), Reg(crate::X87)));
                    b.store(
                        b.alu(Add, addr, Imm(8)),
                        16,
                        b.select(empty, Imm(hi.into()), Reg(crate::X87 + 8)),
                    );
                    Save(Store::Float(80), true)
                }
                (0xd8 | 0xda | 0xdc | 0xde, _) => {
                    let bits = match op {
                        0xde => 16,
                        0xdc => 64,
                        _ => 32,
                    };
                    fetch(bits);
                    let src = if op & 2 == 0 {
                        Float(bits)
                    } else {
                        Integer(bits)
                    };
                    if matches!(group, 2 | 3) {
                        Compare {
                            src,
                            quiet: false,
                            pop: group & 1,
                            flags: false,
                        }
                    } else {
                        arithmetic(group, src, 0, false, false)?
                    }
                }
                (0xd9 | 0xdd, 0) => {
                    let bits = if op == 0xd9 { 32 } else { 64 };
                    fetch(bits);
                    Load(Float(bits))
                }
                (0xdb | 0xdf, 0) | (0xdf, 5) => {
                    let bits = if group == 5 {
                        64
                    } else if op == 0xdb {
                        32
                    } else {
                        16
                    };
                    fetch(bits);
                    Load(Integer(bits))
                }
                (0xd9 | 0xdb | 0xdd | 0xdf, 2 | 3) | (0xdf, 7) | (0xdb | 0xdd | 0xdf, 1) => {
                    let index = match (op, group) {
                        (0xdf, 1) => 5,
                        (0xdb, 1) => 6,
                        (0xdd, 1) => 7,
                        (0xd9, _) => 0,
                        (0xdd, _) => 1,
                        (0xdb, _) => 3,
                        (0xdf, 7) => 4,
                        _ => 2,
                    };
                    let (format, word, shift) = STORE_FORMATS[index];
                    let bits = format.width();
                    b.store(
                        addr,
                        bits,
                        b.alu(Shr, Reg(STORES + word), Imm(shift.into())),
                    );
                    Save(format, group & 1 != 0)
                }
                _ => return None,
            }
        };
        b.jump(Imm(self.next()), crate::Exit::X87(X87(action)));
        Some(())
    }
}
