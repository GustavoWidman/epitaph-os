//! What the records in a ring look like.
//!
//! Each starts with a header that says its type, a few bits and its size. A
//! sample has the fields that the `sample_type` of its event asks for. Every
//! other record ends, with `sample_id_all`, with those of them that say which
//! event, thread, CPU and time it belongs to.

/// The bytes of a header.
pub const HEADER: usize = 8;
/// The bytes of a record of lost ones, without what comes after its fields.
pub const LOST: usize = HEADER + 16;
/// The most bytes of a record. Its size has 16 bits, and is a multiple of 8.
pub const MOST: usize = 0xfff8;

/// The bits of `sample_type`, each of which asks for one field.
pub mod field {
    pub const IP: u64 = 1 << 0;
    pub const TID: u64 = 1 << 1;
    pub const TIME: u64 = 1 << 2;
    pub const ADDR: u64 = 1 << 3;
    pub const READ: u64 = 1 << 4;
    pub const CALLCHAIN: u64 = 1 << 5;
    pub const ID: u64 = 1 << 6;
    pub const CPU: u64 = 1 << 7;
    pub const PERIOD: u64 = 1 << 8;
    pub const STREAM_ID: u64 = 1 << 9;
    pub const RAW: u64 = 1 << 10;
    pub const BRANCH_STACK: u64 = 1 << 11;
    pub const REGS_USER: u64 = 1 << 12;
    pub const STACK_USER: u64 = 1 << 13;
    pub const IDENTIFIER: u64 = 1 << 16;
}

/// The types of records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Kind {
    Mmap = 1,
    Lost = 2,
    Comm = 3,
    Exit = 4,
    Throttle = 5,
    Unthrottle = 6,
    Fork = 7,
    Sample = 9,
    Mmap2 = 10,
    Switch = 14,
    SwitchCpuWide = 15,
    Namespaces = 16,
}

/// The bits of a header.
pub mod misc {
    /// Where the instruction of a sample is.
    pub const KERNEL: u16 = 1;
    pub const USER: u16 = 2;
    /// A mapping that holds no program, a name that came with an `execve`, or a
    /// switch from the thread, by the type of the record.
    pub const MMAP_DATA: u16 = 1 << 13;
    pub const COMM_EXEC: u16 = 1 << 13;
    pub const SWITCH_OUT: u16 = 1 << 13;
    /// The address of the sample is that of the instruction itself.
    pub const EXACT_IP: u16 = 1 << 14;
    /// The thread was still ready to run when it was switched from.
    pub const SWITCH_OUT_PREEMPT: u16 = 1 << 14;
    pub const MMAP_BUILD_ID: u16 = 1 << 14;
}

/// What a chain of calls has before the addresses of the kernel and of the
/// program.
pub mod context {
    pub const KERNEL: u64 = -128_i64 as u64;
    pub const USER: u64 = -512_i64 as u64;
}

/// Takes the bytes of a record, one piece after the other.
pub trait Out {
    fn put(&mut self, bytes: &[u8]);

    /// Puts `len` bytes of the stack of the interrupted program, and returns how
    /// many of them it could read. The others are zero.
    fn stack(&mut self, len: usize) -> usize;

    fn word(&mut self, word: u64) {
        self.put(&word.to_ne_bytes());
    }

    fn halves(&mut self, first: u32, second: u32) {
        self.put(&first.to_ne_bytes());
        self.put(&second.to_ne_bytes());
    }
}

/// Which event a record is of, and where and when it was written.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Origin {
    /// The process and the thread, by the numbers of whoever opened the event.
    pub pid: u32,
    pub tid: u32,
    pub time: u64,
    pub id: u64,
    pub stream: u64,
    pub cpu: u32,
}

impl Origin {
    /// The fields that a record other than a sample ends with.
    const TRAILER: u64 =
        field::TID | field::TIME | field::ID | field::STREAM_ID | field::CPU | field::IDENTIFIER;

    /// How many bytes those are for an event with `fields`.
    pub fn len(fields: u64) -> usize {
        8 * (fields & Self::TRAILER).count_ones() as usize
    }

    pub fn write(&self, fields: u64, out: &mut impl Out) {
        let has = |field| fields & field != 0;
        if has(field::TID) {
            out.halves(self.pid, self.tid);
        }
        if has(field::TIME) {
            out.word(self.time);
        }
        if has(field::ID) {
            out.word(self.id);
        }
        if has(field::STREAM_ID) {
            out.word(self.stream);
        }
        if has(field::CPU) {
            out.halves(self.cpu, 0);
        }
        if has(field::IDENTIFIER) {
            out.word(self.id);
        }
    }
}

/// A sample. Fields that the event does not ask for are not looked at.
#[derive(Clone, Copy, Debug)]
pub struct Sample<'a> {
    pub origin: Origin,
    pub misc: u16,
    pub ip: u64,
    pub address: u64,
    pub period: u64,
    /// What a read of the event gives.
    pub values: &'a [u8],
    /// The calls, with those of [`context`] in between.
    pub chain: &'a [u64],
    /// The registers of the program that the event asks for. A thread without a
    /// program has none.
    pub registers: Option<&'a [u64]>,
    /// How much of the stack of the program the event asks for.
    pub stack: usize,
}

impl Sample<'_> {
    /// What programs know as registers of 64 bits.
    const ABI_64: u64 = 2;

    /// The bytes of all but the stack.
    fn fixed(&self, fields: u64) -> usize {
        let has = |field| fields & field != 0;
        let single = field::IDENTIFIER
            | field::IP
            | field::TID
            | field::TIME
            | field::ADDR
            | field::ID
            | field::STREAM_ID
            | field::CPU
            | field::PERIOD
            | field::RAW;
        let mut len = HEADER + 8 * (fields & single).count_ones() as usize;
        if has(field::READ) {
            len += self.values.len();
        }
        if has(field::CALLCHAIN) {
            len += 8 + 8 * self.chain.len();
        }
        if has(field::REGS_USER) {
            len += 8 + 8 * self.registers.map_or(0, <[u64]>::len);
        }
        if has(field::STACK_USER) {
            len += 8;
        }
        len
    }

    /// How much of the stack fits, and of a thread without a program none.
    fn stack_len(&self, fields: u64) -> usize {
        if fields & field::STACK_USER == 0 {
            return 0;
        }
        // How much of it was read comes after it.
        let room = MOST.saturating_sub(self.fixed(fields) + 8);
        self.stack.min(room) & !7
    }

    /// How many bytes the sample takes, for an event with `fields`.
    pub fn len(&self, fields: u64) -> usize {
        self.fixed(fields)
            + match self.stack_len(fields) {
                0 => 0,
                stack => stack + 8,
            }
    }

    pub fn write(&self, fields: u64, out: &mut impl Out) {
        let has = |field| fields & field != 0;
        let Origin {
            pid,
            tid,
            time,
            id,
            stream,
            cpu,
        } = self.origin;
        header(Kind::Sample, self.misc, self.len(fields), out);
        for (field, word) in [(field::IDENTIFIER, id), (field::IP, self.ip)] {
            if has(field) {
                out.word(word);
            }
        }
        if has(field::TID) {
            out.halves(pid, tid);
        }
        let words = [
            (field::TIME, time),
            (field::ADDR, self.address),
            (field::ID, id),
            (field::STREAM_ID, stream),
        ];
        for (field, word) in words {
            if has(field) {
                out.word(word);
            }
        }
        if has(field::CPU) {
            out.halves(cpu, 0);
        }
        if has(field::PERIOD) {
            out.word(self.period);
        }
        if has(field::READ) {
            out.put(self.values);
        }
        if has(field::CALLCHAIN) {
            out.word(self.chain.len() as u64);
            self.chain.iter().for_each(|&call| out.word(call));
        }
        if has(field::RAW) {
            // Four bytes of nothing, which make the length a whole word.
            out.halves(4, 0);
        }
        if has(field::REGS_USER) {
            out.word(self.registers.map_or(0, |_| Self::ABI_64));
            for &register in self.registers.unwrap_or_default() {
                out.word(register);
            }
        }
        if has(field::STACK_USER) {
            let len = self.stack_len(fields);
            out.word(len as u64);
            if len != 0 {
                let read = out.stack(len);
                out.word(read as u64);
            }
        }
    }
}

/// Writes the header of a record of `len` bytes.
pub fn header(kind: Kind, misc: u16, len: usize, out: &mut impl Out) {
    debug_assert!(
        len <= MOST && len.is_multiple_of(8),
        "a record of {len} bytes"
    );
    out.put(&(kind as u32).to_ne_bytes());
    out.put(&misc.to_ne_bytes());
    out.put(&(len as u16).to_ne_bytes());
}

/// Writes the record of `lost` ones, which an event with `fields` tells of.
pub fn lost(lost: u64, origin: &Origin, fields: u64, trailer: bool, out: &mut impl Out) {
    let after = if trailer { Origin::len(fields) } else { 0 };
    header(Kind::Lost, 0, LOST + after, out);
    out.word(origin.id);
    out.word(lost);
    if trailer {
        origin.write(fields, out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use alloc::{vec, vec::Vec};

    #[derive(Default)]
    struct Bytes(Vec<u8>);

    impl Out for Bytes {
        fn put(&mut self, bytes: &[u8]) {
            self.0.extend(bytes);
        }

        fn stack(&mut self, len: usize) -> usize {
            self.0.extend(vec![0xaa; len]);
            len / 2
        }
    }

    impl Bytes {
        fn words(&self) -> Vec<u64> {
            let (words, rest) = self.0.as_chunks::<8>();
            assert!(rest.is_empty());
            words.iter().map(|&word| u64::from_ne_bytes(word)).collect()
        }
    }

    const ORIGIN: Origin = Origin {
        pid: 1,
        tid: 2,
        time: 3,
        id: 4,
        stream: 5,
        cpu: 6,
    };
    const PID_TID: u64 = 2 << 32 | 1;

    fn sample() -> Sample<'static> {
        Sample {
            origin: ORIGIN,
            misc: misc::USER,
            ip: 7,
            address: 8,
            period: 9,
            values: &[0; 16],
            chain: &[context::USER, 7],
            registers: Some(&[10, 11]),
            stack: 16,
        }
    }

    /// The words after the header, whose fields are checked.
    fn written(sample: &Sample<'_>, fields: u64) -> Vec<u64> {
        let mut out = Bytes::default();
        sample.write(fields, &mut out);
        assert_eq!(out.0.len(), sample.len(fields));
        let words = out.words();
        let header = (out.0.len() as u64) << 48 | u64::from(sample.misc) << 32 | 9;
        assert_eq!(words[0], header);
        words[1..].to_vec()
    }

    #[test]
    fn a_sample_has_its_fields_in_their_order() {
        let stack = 0xaaaa_aaaa_aaaa_aaaa;
        let every = ((1 << 14) - 1) & !field::BRANCH_STACK | field::IDENTIFIER;
        assert_eq!(
            written(&sample(), every),
            [
                4,
                7,
                PID_TID,
                3,
                8,
                4,
                5,
                6,
                9,
                0,
                0,
                2,
                context::USER,
                7,
                4,
                2,
                10,
                11,
                16,
                stack,
                stack,
                8
            ]
        );
        assert_eq!(written(&sample(), 0), []);
        assert_eq!(written(&sample(), field::IP | field::PERIOD), [7, 9]);
    }

    #[test]
    fn a_thread_without_a_program_has_no_registers_and_no_stack() {
        let none = Sample {
            registers: None,
            stack: 0,
            ..sample()
        };
        assert_eq!(written(&none, field::REGS_USER | field::STACK_USER), [0, 0]);
    }

    #[test]
    fn a_stack_is_cut_to_what_a_record_holds() {
        let large = Sample {
            stack: 0xfff8,
            ..sample()
        };
        let fields = field::IP | field::STACK_USER;
        assert_eq!(large.len(fields), MOST);
        let words = written(&large, fields);
        assert_eq!(words[1] as usize, MOST - HEADER - 24);
    }

    #[test]
    fn other_records_end_with_what_they_belong_to() {
        let mut out = Bytes::default();
        let fields = ((1 << 14) - 1) | field::IDENTIFIER;
        lost(12, &ORIGIN, fields, true, &mut out);
        let header = 72 << 48 | 2;
        assert_eq!(out.words(), [header, 4, 12, PID_TID, 3, 4, 5, 6, 4]);
        let mut out = Bytes::default();
        lost(12, &ORIGIN, fields, false, &mut out);
        assert_eq!(out.words(), [24 << 48 | 2, 4, 12]);
    }
}
