//! Stands in for one instruction of a guest, step by step. Each step says what
//! it needs from memory or a port, and whoever runs the guest knows whether a
//! device, the guest's memory or a fault is there. The registers change once
//! nothing can fail any more.

use crate::decode::{
    sign_extended, Address, BitOperation, Instruction, Operation, Register, Segment, Source,
    StringOperation, What,
};

const CARRY: u64 = 1 << 0;
const PARITY: u64 = 1 << 2;
const ADJUST: u64 = 1 << 4;
const ZERO: u64 = 1 << 6;
const SIGN: u64 = 1 << 7;
/// Strings go down.
const DOWN: u64 = 1 << 10;
const OVERFLOW: u64 = 1 << 11;
const OF_RESULT: u64 = CARRY | PARITY | ADJUST | ZERO | SIGN | OVERFLOW;
/// No breakpoint at the instruction that runs again after a debugger.
const RESUME: u64 = 1 << 16;

const RAX: u8 = 0;
const RCX: usize = 1;
const RDX: usize = 2;
const RSI: usize = 6;
const RDI: usize = 7;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Registers {
    pub general: [u64; 16],
    pub rip: u64,
    pub flags: u64,
}

impl Registers {
    pub fn get(&self, register: Register) -> u64 {
        let value = self.general[usize::from(register.number)];
        let value = if register.is_high { value >> 8 } else { value };
        value & mask(register.size)
    }

    /// As in every program, four bytes clear the upper half, and one or two
    /// leave the rest.
    pub fn set(&mut self, register: Register, value: u64) {
        let old = &mut self.general[usize::from(register.number)];
        let shift = if register.is_high { 8 } else { 0 };
        let mask = mask(register.size) << shift;
        let kept = if register.size == 4 { 0 } else { *old & !mask };
        *old = kept | value << shift & mask;
    }
}

/// The bits of `size` bytes.
fn mask(size: u8) -> u64 {
    !0 >> (64 - 8 * u32::from(size))
}

/// Where the segments start, in the order of [`Segment`]. In 64-bit code only
/// the last two start anywhere but at 0.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Segments {
    pub bases: [u64; 6],
    pub is_long: bool,
}

impl Segments {
    fn linear(&self, segment: Segment, offset: u64) -> u64 {
        let base = match (self.is_long, segment) {
            (true, Segment::Es | Segment::Cs | Segment::Ss | Segment::Ds) => 0,
            _ => self.bases[segment as usize],
        };
        let address = base.wrapping_add(offset);
        if self.is_long {
            address
        } else {
            address & mask(4)
        }
    }
}

/// What an instruction needs next. The addresses are those that go through the
/// guest's page tables. A value has its first byte lowest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Need {
    /// The bytes there, with the next [`Run::next`].
    Load {
        at: u64,
        size: u8,
    },
    Store {
        at: u64,
        size: u8,
        value: u128,
    },
    /// The value of the port, with the next [`Run::next`].
    In {
        port: u16,
        size: u8,
    },
    Out {
        port: u16,
        size: u8,
        value: u32,
    },
    /// A string goes on. The registers are as they are between two of its
    /// elements, so the guest may as well run it again.
    More,
    /// The instruction is over. Maybe a vector register gets a value.
    Done(Option<(u8, u128)>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Start,
    /// The operand comes.
    Loaded,
    /// The result is where it belongs. The flags that tell of it and a register
    /// get these, if any.
    Stored {
        flags: Option<u64>,
        register: Option<(Register, u64)>,
    },
    /// An element of a string is where it belongs.
    Moved,
    Over,
}

pub struct Run {
    instruction: Instruction,
    segments: Segments,
    registers: Registers,
    /// Of an instruction that stores a vector register.
    vector: u128,
    step: Step,
}

impl Run {
    /// `vector` returns what a vector register has, if one is needed.
    pub fn new(
        instruction: Instruction,
        registers: Registers,
        segments: Segments,
        vector: impl FnOnce(u8) -> u128,
    ) -> Run {
        Run {
            instruction,
            segments,
            registers,
            vector: match instruction.what {
                What::StoreVector(number) => vector(number),
                _ => 0,
            },
            step: Step::Start,
        }
    }

    /// Those of the guest, at [`Need::More`] and [`Need::Done`].
    pub fn registers(&self) -> &Registers {
        &self.registers
    }

    /// Goes on as if the guest had come to the instruction, or to this element
    /// of a string, with `registers`. What it loaded stays.
    pub fn set_registers(&mut self, registers: &Registers) {
        self.registers = *registers;
    }

    /// Goes on with what the last step asked for, or 0.
    pub fn next(&mut self, loaded: u128) -> Need {
        if let What::String { operation, repeats } = self.instruction.what {
            return self.string(operation, repeats, loaded);
        }
        let Instruction { size, what, .. } = self.instruction;
        let at = self.address();
        let value = loaded as u64 & mask(size.min(8));
        match (self.step, what) {
            (Step::Start, What::Store(source)) => self.store(at, self.source(source), None),
            (Step::Start, What::StoreVector(_)) => {
                let value = self.vector & (!0 >> (128 - 8 * u32::from(size)));
                self.stored(at, value, None, None)
            }
            (Step::Start, _) => {
                self.step = Step::Loaded;
                Need::Load { at, size }
            }
            (Step::Loaded, What::Load { to, is_signed }) => {
                let value = match is_signed {
                    true => sign_extended(value, size) as u64,
                    false => value,
                };
                self.registers.set(to, value);
                self.end()
            }
            (Step::Loaded, What::LoadVector(number)) => {
                self.end();
                let value = loaded & (!0 >> (128 - 8 * u32::from(size)));
                Need::Done(Some((number, value)))
            }
            (Step::Loaded, What::Change(operation, source)) => {
                let flags = self.registers.flags;
                let (value, flags) = compute(operation, size, value, self.source(source), flags);
                if matches!(operation, Operation::Compare | Operation::Test) {
                    self.registers.flags = flags;
                    return self.end();
                }
                self.stored(at, value.into(), Some(flags), None)
            }
            (Step::Loaded, What::Combine(operation, register)) => {
                let own = self.registers.get(register);
                let flags = self.registers.flags;
                let (value, flags) = compute(operation, size, own, value, flags);
                if operation != Operation::Compare {
                    self.registers.set(register, value);
                }
                self.registers.flags = flags;
                self.end()
            }
            (Step::Loaded, What::Exchange(register)) => {
                let own = self.registers.get(register);
                self.store(at, own, Some((register, value)))
            }
            (Step::Loaded, What::Bit(operation, source)) => {
                let bit = 1 << (self.source(source) & (8 * u64::from(size) - 1));
                let carry = if value & bit != 0 { CARRY } else { 0 };
                let flags = self.registers.flags & !CARRY | carry;
                let value = match operation {
                    BitOperation::Test => {
                        self.registers.flags = flags;
                        return self.end();
                    }
                    BitOperation::Set => value | bit,
                    BitOperation::Reset => value & !bit,
                    BitOperation::Complement => value ^ bit,
                };
                self.stored(at, value.into(), Some(flags), None)
            }
            (Step::Stored { flags, register }, _) => {
                if let Some(flags) = flags {
                    self.registers.flags = self.registers.flags & !OF_RESULT | flags & OF_RESULT;
                }
                if let Some((register, value)) = register {
                    self.registers.set(register, value);
                }
                self.end()
            }
            (Step::Loaded | Step::Moved | Step::Over, _) => Need::Done(None),
        }
    }

    fn source(&self, source: Source) -> u64 {
        match source {
            Source::Register(register) => self.registers.get(register),
            Source::Immediate(value) => value & mask(self.instruction.size),
        }
    }

    fn store(&mut self, at: u64, value: u64, register: Option<(Register, u64)>) -> Need {
        self.stored(at, value.into(), None, register)
    }

    /// Stores `value`, and has the registers get the rest after that.
    fn stored(
        &mut self,
        at: u64,
        value: u128,
        flags: Option<u64>,
        register: Option<(Register, u64)>,
    ) -> Need {
        self.step = Step::Stored { flags, register };
        let size = self.instruction.size;
        Need::Store { at, size, value }
    }

    /// Goes to the next instruction.
    fn end(&mut self) -> Need {
        self.step = Step::Over;
        self.registers.rip = self.next_rip();
        self.registers.flags &= !RESUME;
        Need::Done(None)
    }

    fn next_rip(&self) -> u64 {
        let rip = self.registers.rip;
        let next = rip.wrapping_add(self.instruction.length.into());
        if self.segments.is_long {
            next
        } else {
            next & mask(4)
        }
    }

    fn address(&self) -> u64 {
        let Address {
            segment,
            base,
            index,
            displacement,
            is_relative,
            size,
        } = self.instruction.address;
        let general = |number: u8| self.registers.general[usize::from(number)];
        let mut offset = match is_relative {
            true => self.next_rip(),
            false => base.map_or(0, general),
        };
        offset = offset.wrapping_add_signed(displacement);
        if let Some((index, scale)) = index {
            offset = offset.wrapping_add(general(index) << scale);
        }
        if let What::Bit(_, Source::Register(register)) = self.instruction.what {
            // The bit may be far from there, on both sides.
            let bit = sign_extended(self.registers.get(register), register.size);
            let bits = 8 * i64::from(register.size);
            let bytes = bit.div_euclid(bits) * i64::from(register.size);
            offset = offset.wrapping_add_signed(bytes);
        }
        self.segments.linear(segment, offset & mask(size))
    }

    fn string(&mut self, operation: StringOperation, repeats: bool, loaded: u128) -> Need {
        let Instruction { size, address, .. } = self.instruction;
        let part = |number: usize| Register {
            number: number as u8,
            size: address.size,
            is_high: false,
        };
        if self.step == Step::Over {
            return Need::Done(None);
        }
        if self.step == Step::Moved {
            let moved = i64::from(size);
            let moved = match self.registers.flags & DOWN {
                0 => moved,
                _ => -moved,
            };
            let (loads, stores) = match operation {
                StringOperation::Move => (true, true),
                StringOperation::Load | StringOperation::Out => (true, false),
                StringOperation::Store | StringOperation::In => (false, true),
            };
            for (number, is_used) in [(RSI, loads), (RDI, stores)] {
                if is_used {
                    let at = self.registers.get(part(number));
                    let at = at.wrapping_add_signed(moved);
                    self.registers.set(part(number), at);
                }
            }
            if !repeats {
                return self.end();
            }
            let left = self.registers.get(part(RCX)).wrapping_sub(1);
            self.registers.set(part(RCX), left);
            self.step = Step::Start;
            // With none left it is over at once.
            if left & mask(address.size) != 0 {
                return Need::More;
            }
        }
        let port = self.registers.general[RDX] as u16;
        if self.step == Step::Start {
            if repeats && self.registers.get(part(RCX)) == 0 {
                return self.end();
            }
            match operation {
                StringOperation::Store => {}
                StringOperation::In => {
                    self.step = Step::Loaded;
                    return Need::In { port, size };
                }
                _ => {
                    self.step = Step::Loaded;
                    let at = self.registers.get(part(RSI));
                    let at = self.segments.linear(address.segment, at);
                    return Need::Load { at, size };
                }
            }
        }
        let accumulator = Register {
            number: RAX,
            size,
            is_high: false,
        };
        let value = match operation {
            StringOperation::Store => self.registers.get(accumulator),
            _ => loaded as u64 & mask(size),
        };
        self.step = Step::Moved;
        match operation {
            StringOperation::Load => {
                self.registers.set(accumulator, value);
                self.string(operation, repeats, 0)
            }
            StringOperation::Out => Need::Out {
                port,
                size,
                value: value as u32,
            },
            _ => {
                let at = self.registers.get(part(RDI));
                Need::Store {
                    at: self.segments.linear(Segment::Es, at),
                    size,
                    value: value.into(),
                }
            }
        }
    }
}

/// The result of `one` and `other`, each of `size` bytes, and the flags with it.
fn compute(operation: Operation, size: u8, one: u64, other: u64, flags: u64) -> (u64, u64) {
    let carry = flags & CARRY;
    let mask = mask(size);
    // Each bit of `carries` is one that the bit above got.
    let (value, carries, overflows) = match operation {
        Operation::Add | Operation::AddCarry => {
            let carry = if operation == Operation::Add {
                0
            } else {
                carry
            };
            let value = one.wrapping_add(other).wrapping_add(carry);
            let carries = one & other | (one | other) & !value;
            (value, carries, (one ^ value) & (other ^ value))
        }
        Operation::Sub | Operation::Compare | Operation::SubBorrow => {
            let carry = if operation == Operation::SubBorrow {
                carry
            } else {
                0
            };
            let value = one.wrapping_sub(other).wrapping_sub(carry);
            let carries = !one & other | (!one | other) & value;
            (value, carries, (one ^ other) & (one ^ value))
        }
        Operation::And | Operation::Test => (one & other, 0, 0),
        Operation::Or => (one | other, 0, 0),
        Operation::Xor => (one ^ other, 0, 0),
    };
    let value = value & mask;
    let highest = 8 * u32::from(size) - 1;
    let set = [
        (CARRY, carries >> highest & 1 != 0),
        (PARITY, (value as u8).count_ones().is_multiple_of(2)),
        (ADJUST, carries >> 3 & 1 != 0),
        (ZERO, value == 0),
        (SIGN, value >> highest & 1 != 0),
        (OVERFLOW, overflows >> highest & 1 != 0),
    ];
    let set = set.into_iter().filter(|(_, is_set)| *is_set);
    let flags = set.fold(flags & !OF_RESULT, |all, (flag, _)| all | flag);
    (value, flags)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decode::{decode, Code};
    use std::{collections::BTreeMap, vec::Vec};

    /// Memory and ports for a guest, and what it wanted of them.
    #[derive(Default)]
    struct Machine {
        registers: Registers,
        segments: Segments,
        vectors: [u128; 16],
        memory: BTreeMap<u64, u8>,
        ports: Vec<(u16, u32)>,
        /// How often a string said that it goes on.
        breaks: usize,
    }

    impl Machine {
        fn new(rip: u64) -> Machine {
            Machine {
                registers: Registers {
                    rip,
                    flags: RESUME | 2,
                    ..Registers::default()
                },
                segments: Segments {
                    is_long: true,
                    ..Segments::default()
                },
                ..Machine::default()
            }
        }

        fn with(general: &[(usize, u64)]) -> Machine {
            let mut machine = Machine::new(0x1000);
            for (number, value) in general {
                machine.registers.general[*number] = *value;
            }
            machine
        }

        fn put(&mut self, at: u64, bytes: &[u8]) {
            self.memory.extend((at..).zip(bytes.iter().copied()));
        }

        fn load(&self, at: u64, size: u8) -> u128 {
            let bytes = (0..size).map(|place| self.memory[&(at + u64::from(place))]);
            bytes.rev().fold(0, |all, byte| all << 8 | u128::from(byte))
        }

        fn run(&mut self, code: Code, bytes: &[u8]) {
            let instruction = decode(bytes, code).unwrap();
            assert_eq!(usize::from(instruction.length), bytes.len());
            let vectors = self.vectors;
            let vector = |number| vectors[usize::from(number)];
            let mut run = Run::new(instruction, self.registers, self.segments, vector);
            let mut loaded = 0;
            loop {
                let need = run.next(loaded);
                loaded = 0;
                match need {
                    Need::Load { at, size } => loaded = self.load(at, size),
                    Need::Store { at, size, value } => {
                        self.put(at, &value.to_le_bytes()[..usize::from(size)]);
                    }
                    Need::In { port, .. } => {
                        let (from, value) = self.ports.remove(0);
                        assert_eq!(from, port);
                        loaded = value.into();
                    }
                    Need::Out { port, value, .. } => self.ports.push((port, value)),
                    Need::More => {
                        assert_eq!(run.registers().rip, self.registers.rip);
                        self.breaks += 1;
                    }
                    Need::Done(vector) => {
                        if let Some((number, value)) = vector {
                            self.vectors[usize::from(number)] = value;
                        }
                        break;
                    }
                }
            }
            self.registers = *run.registers();
            assert_eq!(self.registers.flags & RESUME, 0);
        }

        fn long(&mut self, bytes: &[u8]) {
            self.run(Code::Bits64, bytes);
        }
    }

    #[test]
    fn loads_and_stores_go_where_they_say() {
        let mut machine =
            Machine::with(&[(0, !0), (3, 0x8000), (9, 2), (6, 0x1122_3344_5566_7788)]);
        machine.put(0x8010, &[0x81, 0x92, 0xa3, 0xb4, 0xc5, 0xd6, 0xe7, 0xf8]);
        for (bytes, register, wanted) in [
            // mov eax, [rbx+r9*8]
            (&[0x42, 0x8b, 0x04, 0xcb][..], 0, 0xb4a3_9281),
            // mov ax, [rbx+0x12], after which the rest is still there
            (&[0x66, 0x8b, 0x43, 0x12], 0, 0xb4a3_b4a3),
            // mov ah, [rbx+0x10]
            (&[0x8a, 0x63, 0x10], 0, 0xb4a3_81a3),
            // movsx rcx, byte [rbx+0x10]
            (&[0x48, 0x0f, 0xbe, 0x4b, 0x10], 1, -127i64 as u64),
            // movzx ecx, word [rbx+0x10]
            (&[0x0f, 0xb7, 0x4b, 0x10], 1, 0x9281),
            // movsxd rcx, dword [rbx+0x10]
            (&[0x48, 0x63, 0x4b, 0x10], 1, 0xffff_ffff_b4a3_9281),
            // mov rcx, [0x8010] as a number of eight bytes, into rax alone
            (
                &[0x48, 0xa1, 0x10, 0x80, 0, 0, 0, 0, 0, 0],
                0,
                0xf8e7_d6c5_b4a3_9281,
            ),
        ] {
            let rip = machine.registers.rip;
            machine.long(bytes);
            assert_eq!(machine.registers.general[register], wanted, "{bytes:x?}");
            assert_eq!(machine.registers.rip, rip + bytes.len() as u64);
        }
        // mov [rip+0x100], rsi
        let rip = machine.registers.rip;
        machine.long(&[0x48, 0x89, 0x35, 0, 1, 0, 0]);
        assert_eq!(machine.load(rip + 0x107, 8), 0x1122_3344_5566_7788);
        // mov qword [rbx], -2 and mov byte gs:[rbx], 7
        machine.long(&[0x48, 0xc7, 0x03, 0xfe, 0xff, 0xff, 0xff]);
        assert_eq!(machine.load(0x8000, 8), u128::from(-2i64 as u64));
        machine.segments.bases = [0x5_0000; 6];
        machine.long(&[0x65, 0xc6, 0x03, 7]);
        assert_eq!(machine.load(0x5_8000, 1), 7);
        // xchg [rbx], esi
        machine.long(&[0x87, 0x33]);
        assert_eq!(machine.load(0x8000, 4), 0x5566_7788);
        assert_eq!(machine.registers.general[6], 0xffff_fffe);
    }

    #[test]
    fn registers_may_change_on_the_way() {
        const RDX: usize = 2;
        let start = Machine::with(&[(0, 1), (3, 0x8000)]).registers;
        let segments = Segments {
            is_long: true,
            ..Segments::default()
        };
        let changed = |flags: u64| {
            let mut registers = start;
            registers.general[RDX] = 9;
            registers.flags = flags | 2;
            registers
        };
        let run = |bytes: &[u8]| {
            let instruction = decode(bytes, Code::Bits64).unwrap();
            Run::new(instruction, start, segments, |_| 0)
        };
        let store = |value: u128| Need::Store {
            at: 0x8000,
            size: 4,
            value,
        };

        // add [rbx], eax
        let mut add = run(&[0x01, 0x03]);
        assert!(matches!(add.next(0), Need::Load { at: 0x8000, .. }));
        add.set_registers(&changed(SIGN));
        assert_eq!(add.next(0xffff_ffff), store(0));
        add.set_registers(&changed(SIGN | DOWN));
        assert_eq!(add.next(0), Need::Done(None));
        assert_eq!(add.registers().general[RDX], 9);
        let of_result = CARRY | PARITY | ADJUST | ZERO;
        assert_eq!(add.registers().flags, of_result | DOWN | 2);
        assert_eq!(add.registers().rip, start.rip + 2);

        // mov [rbx], eax
        let mut mov = run(&[0x89, 0x03]);
        assert_eq!(mov.next(0), store(1));
        mov.set_registers(&changed(CARRY));
        assert_eq!(mov.next(0), Need::Done(None));
        assert_eq!(mov.registers().flags, CARRY | 2);
    }

    #[test]
    fn short_addresses_wrap_around() {
        let mut machine = Machine::with(&[(3, 0xdead_fff0), (6, 0x18)]);
        machine.segments = Segments {
            bases: [0, 0, 0, 0xf_0000, 0, 0],
            is_long: false,
        };
        machine.registers.rip = 0xffff_ffff;
        machine.put(0xf_0008, &[0x34, 0x12]);
        // mov ax, [bx+si] with 16 bits
        machine.run(Code::Bits16, &[0x8b, 0x00]);
        assert_eq!(machine.registers.general[0], 0x1234);
        assert_eq!(machine.registers.rip, 1);
        // mov byte [ebx], 1 with a base that leads over the end of 32 bits
        machine.segments.bases[3] = 0x3000_0000;
        machine.run(Code::Bits32, &[0xc6, 0x03, 1]);
        assert_eq!(machine.load(0x0ead_fff0, 1), 1);
    }

    #[test]
    fn vectors_get_zeros_above() {
        let mut machine = Machine::with(&[(3, 0x8000)]);
        machine.put(
            0x8000,
            &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
        );
        machine.vectors[9] = !0;
        // movss xmm9, [rbx], movq xmm9, [rbx] and movups xmm9, [rbx]
        for (bytes, wanted) in [
            (&[0xf3, 0x44, 0x0f, 0x10, 0x0b][..], 0x0403_0201),
            (&[0xf3, 0x44, 0x0f, 0x7e, 0x0b], 0x0807_0605_0403_0201),
            (&[0x44, 0x0f, 0x10, 0x0b], machine.load(0x8000, 16)),
        ] {
            machine.long(bytes);
            assert_eq!(machine.vectors[9], wanted, "{bytes:x?}");
        }
        // movsd [rbx+16], xmm9 and movdqa [rbx+32], xmm9
        machine.put(0x8010, &[0xee; 32]);
        machine.long(&[0xf2, 0x44, 0x0f, 0x11, 0x4b, 0x10]);
        machine.long(&[0x66, 0x44, 0x0f, 0x7f, 0x4b, 0x20]);
        assert_eq!(machine.load(0x8010, 8), 0x0807_0605_0403_0201);
        assert_eq!(machine.load(0x8018, 8), 0xeeee_eeee_eeee_eeee);
        assert_eq!(machine.load(0x8020, 16), machine.vectors[9]);
    }

    #[test]
    fn a_bit_may_be_far_from_its_address() {
        for (bit, at) in [(5i64, 0x8000), (69, 0x8008), (-1, 0x7ffc), (-33, 0x7ff8)] {
            let mut machine = Machine::with(&[(3, 0x8000), (1, bit as u32 as u64)]);
            machine.put(at, &[0; 4]);
            let mask = 1 << bit.rem_euclid(32);
            // bts [rbx], ecx, twice, then btr, btc and bt
            for (opcode, carry, wanted) in [
                (0xab, false, mask),
                (0xab, true, mask),
                (0xb3, true, 0),
                (0xbb, false, mask),
                (0xa3, true, mask),
            ] {
                machine.long(&[0x0f, opcode, 0x0b]);
                let flags = machine.registers.flags;
                assert_eq!((flags & CARRY != 0, flags & !CARRY), (carry, 2), "{bit}");
                assert_eq!(machine.load(at, 4), wanted, "{bit}");
            }
        }
        // A bit as a number stays in the operand: bts dword [rbx], 33
        let mut machine = Machine::with(&[(3, 0x8000)]);
        machine.put(0x8000, &[0; 8]);
        machine.long(&[0x0f, 0xba, 0x2b, 33]);
        assert_eq!(machine.load(0x8000, 8), 2);
    }

    #[test]
    fn strings_go_through_memory() {
        let general = [(1, 3), (2, 0x3f8), (6, 0x8000), (7, 0x9000)];
        let text: Vec<u8> = (1..=16).collect();
        let mut machine = Machine::with(&general);
        machine.put(0x8000, &text);
        // rep movsw
        machine.long(&[0xf3, 0x66, 0xa5]);
        assert_eq!(machine.load(0x9000, 6), 0x0605_0403_0201);
        assert!(!machine.memory.contains_key(&0x9006));
        assert_eq!(machine.breaks, 2);
        let after = |machine: &Machine| [1, 6, 7].map(|at| machine.registers.general[at]);
        assert_eq!(after(&machine), [0, 0x8006, 0x9006]);
        // Again with nothing left: only the instruction is over.
        machine.long(&[0xf3, 0x66, 0xa5]);
        assert_eq!(after(&machine), [0, 0x8006, 0x9006]);
        assert_eq!(machine.registers.rip, 0x1006);

        // std; rep stosd, and one lodsb
        let mut machine = Machine::with(&general);
        machine.registers.general[0] = 0x1_2345_6789;
        machine.registers.flags |= DOWN;
        machine.put(0x8000, &text);
        machine.long(&[0xf3, 0xab]);
        assert_eq!(after(&machine), [0, 0x8000, 0x8ff4]);
        assert_eq!(machine.load(0x8ff8, 12), 0x2345_6789_2345_6789_2345_6789);
        machine.long(&[0xac]);
        assert_eq!(after(&machine), [0, 0x7fff, 0x8ff4]);
        assert_eq!(machine.registers.general[0], 0x1_2345_6701);

        // rep outsb and rep insb, with short addresses the second time
        let mut machine = Machine::with(&general);
        machine.put(0x8000, &text);
        machine.long(&[0xf3, 0x6e]);
        assert_eq!(machine.ports, [(0x3f8, 1), (0x3f8, 2), (0x3f8, 3)]);
        machine.registers.general[1] = 0xffff_ffff_0000_0002;
        machine.long(&[0xf3, 0x67, 0x6c]);
        assert_eq!(machine.load(0x9000, 2), 0x0201);
        assert_eq!(machine.ports.len(), 1);
        assert_eq!(after(&machine), [0, 0x8003, 0x9002]);
    }

    /// The flags by what they mean, computed with numbers that have room.
    #[test]
    fn flags_say_what_the_result_was() {
        let values = [
            0, 1, 7, 8, 0x0f, 0x10, 0x7e, 0x7f, 0x80, 0x81, 0xf0, 0xfe, 0xff,
        ];
        // The same at the upper end of longer ones.
        let stretched = |value: u64, size: u8| sign_extended(value, 1) as u64 & mask(size);
        for size in [1, 2, 4, 8] {
            for (one, other) in values
                .iter()
                .flat_map(|one| values.map(|other| (*one, other)))
            {
                let (one, other) = (stretched(one, size), stretched(other, size));
                for carry in [0, CARRY] {
                    let own = |operation| compute(operation, size, one, other, carry | DOWN);
                    for operation in [
                        Operation::Add,
                        Operation::AddCarry,
                        Operation::Sub,
                        Operation::SubBorrow,
                        Operation::Compare,
                    ] {
                        let used = match operation {
                            Operation::AddCarry | Operation::SubBorrow => i128::from(carry),
                            _ => 0,
                        };
                        let is_sum = matches!(operation, Operation::Add | Operation::AddCarry);
                        let result = |one: i128, other: i128| match is_sum {
                            true => one + other + used,
                            false => one - other - used,
                        };
                        let whole = result(one.into(), other.into());
                        let signed = |value| i128::from(sign_extended(value, size));
                        let with_sign = result(signed(one), signed(other));
                        let low = result((one & 15).into(), (other & 15).into());
                        let value = whole as u64 & mask(size);
                        let flags = [
                            (CARRY, whole != i128::from(value)),
                            (
                                PARITY,
                                (0..8).filter(|bit| value >> bit & 1 != 0).count() % 2 == 0,
                            ),
                            (ADJUST, !(0..16).contains(&low)),
                            (ZERO, value == 0),
                            (SIGN, signed(value) < 0),
                            (OVERFLOW, with_sign != signed(value)),
                        ];
                        let flags = flags.iter().filter(|(_, is_set)| *is_set);
                        let flags = flags.map(|(flag, _)| flag).sum::<u64>() | DOWN;
                        let found = own(operation);
                        let what = (operation, size, one, other, carry);
                        assert_eq!(found, (value, flags), "{what:x?}");
                    }
                    for (operation, value) in [
                        (Operation::And, one & other),
                        (Operation::Test, one & other),
                        (Operation::Or, one | other),
                        (Operation::Xor, one ^ other),
                    ] {
                        let (found, flags) = own(operation);
                        assert_eq!(found, value);
                        assert_eq!(flags & (CARRY | OVERFLOW | DOWN), DOWN);
                        assert_eq!(flags & ZERO != 0, value == 0);
                        assert_eq!(flags & SIGN != 0, sign_extended(value, size) < 0);
                    }
                }
            }
        }
    }

    #[test]
    fn a_change_reads_and_writes() {
        let mut machine = Machine::with(&[(3, 0x8000), (0, 0x10)]);
        machine.put(0x8000, &[0xf0, 0xff, 0xff, 0xff]);
        // add [rbx], eax
        machine.long(&[0x01, 0x03]);
        assert_eq!(machine.load(0x8000, 4), 0);
        assert_eq!(machine.registers.flags, CARRY | ZERO | PARITY | 2);
        // cmp dword [rbx], 1 and test byte [rbx], 1 store nothing
        machine.memory.remove(&0x8004);
        machine.long(&[0x83, 0x3b, 1]);
        assert_eq!(machine.registers.flags & (CARRY | SIGN), CARRY | SIGN);
        machine.long(&[0xf6, 0x03, 1]);
        assert_eq!(machine.load(0x8000, 4), 0);
        // sub eax, [rbx+4] and cmp eax, [rbx+4]
        machine.put(0x8004, &[1, 0, 0, 0]);
        machine.long(&[0x2b, 0x43, 4]);
        machine.long(&[0x3b, 0x43, 4]);
        assert_eq!(machine.registers.general[0], 0xf);
        // or qword [rbx], -16
        machine.long(&[0x48, 0x83, 0x0b, 0xf0]);
        assert_eq!(machine.load(0x8000, 8), u128::from(-16i64 as u64));
    }
}
