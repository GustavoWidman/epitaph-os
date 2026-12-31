//! `struct perf_event_attr`, by which a program says what to count.
//!
//! The structure grew over the years and grows on. A program passes the size
//! that it knows, and finds out what a kernel has by trying: so a kernel has to
//! refuse each bit that it does nothing for, with the error that the program
//! waits for.

use abi::Errno;

use crate::record::field;

/// The size of the first version.
const FIRST: usize = 64;
/// A size above this is no structure of any version.
const MOST: usize = 4096;

/// The type of the kernel's own counters. Each device in
/// `/sys/bus/event_source/devices` says which type its events have.
pub const SOFTWARE: u32 = 1;

/// The fields of a sample that there are: `IP` to `STACK_USER`, and
/// `IDENTIFIER`. What a branch stack, a weight and a data source are, a
/// processor's own counters alone can tell.
const FIELDS: u64 = (((1 << 14) - 1) & !field::BRANCH_STACK) | field::IDENTIFIER;

/// The bits of the flag word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Flags(pub u64);

impl Flags {
    pub const DISABLED: Flags = Flags(1 << 0);
    pub const INHERIT: Flags = Flags(1 << 1);
    pub const PINNED: Flags = Flags(1 << 2);
    pub const EXCLUSIVE: Flags = Flags(1 << 3);
    pub const EXCLUDE_USER: Flags = Flags(1 << 4);
    pub const EXCLUDE_KERNEL: Flags = Flags(1 << 5);
    pub const EXCLUDE_IDLE: Flags = Flags(1 << 7);
    pub const MMAP: Flags = Flags(1 << 8);
    pub const COMM: Flags = Flags(1 << 9);
    pub const FREQ: Flags = Flags(1 << 10);
    pub const ENABLE_ON_EXEC: Flags = Flags(1 << 12);
    pub const TASK: Flags = Flags(1 << 13);
    pub const WATERMARK: Flags = Flags(1 << 14);
    pub const MMAP_DATA: Flags = Flags(1 << 17);
    pub const SAMPLE_ID_ALL: Flags = Flags(1 << 18);
    pub const EXCLUDE_CALLCHAIN_KERNEL: Flags = Flags(1 << 21);
    pub const EXCLUDE_CALLCHAIN_USER: Flags = Flags(1 << 22);
    pub const MMAP2: Flags = Flags(1 << 23);
    pub const COMM_EXEC: Flags = Flags(1 << 24);
    pub const USE_CLOCKID: Flags = Flags(1 << 25);
    pub const CONTEXT_SWITCH: Flags = Flags(1 << 26);
    const WRITE_BACKWARD: Flags = Flags(1 << 27);
    pub const NAMESPACES: Flags = Flags(1 << 28);
    const AUX_OUTPUT: Flags = Flags(1 << 31);
    const CGROUP: Flags = Flags(1 << 32);
    const TEXT_POKE: Flags = Flags(1 << 33);
    const BUILD_ID: Flags = Flags(1 << 34);
    pub const INHERIT_THREAD: Flags = Flags(1 << 35);
    pub const REMOVE_ON_EXEC: Flags = Flags(1 << 36);
    const SIGTRAP: Flags = Flags(1 << 37);
    /// The first bit that means nothing yet.
    const END: u32 = 38;

    /// What nothing here does.
    const REFUSED: Flags = Flags(
        Self::WRITE_BACKWARD.0
            | Self::NAMESPACES.0
            | Self::AUX_OUTPUT.0
            | Self::CGROUP.0
            | Self::TEXT_POKE.0
            | Self::BUILD_ID.0
            | Self::SIGTRAP.0,
    );

    pub const fn has(self, flag: Flags) -> bool {
        self.0 & flag.0 != 0
    }
}

/// How much of the structure to read, from the size that the program gives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Size {
    /// What there is to read. All after [`Attr::SIZE`] has to be zero.
    pub len: usize,
}

impl Size {
    /// `None` if there is no such version: the caller fails with `E2BIG`, and
    /// tells the program [`Attr::SIZE`].
    pub fn given(size: u32) -> Option<Size> {
        let len = match size as usize {
            0 => FIRST,
            size => size,
        };
        (FIRST..=MOST).contains(&len).then_some(Size { len })
    }
}

/// The clock that the times of an event go by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Clock {
    /// The one that nobody named.
    Own,
    Monotonic,
    MonotonicRaw,
    Realtime,
    Boottime,
    Tai,
}

/// When the program is told that there are records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wakeup {
    /// After so many samples. After none, at each half of the ring.
    Samples(u32),
    /// After so many bytes.
    Bytes(u32),
}

/// What a program asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attr {
    pub kind: u32,
    pub config: u64,
    /// The period, or with [`Flags::FREQ`] the samples in a second.
    pub period: u64,
    pub sample_type: u64,
    pub read_format: u64,
    pub flags: Flags,
    pub clock: Clock,
    pub wakeup: Wakeup,
    /// The registers of the program that a sample has, a bit for each by its
    /// number.
    pub registers: u64,
    /// How many bytes of the stack of the program a sample has.
    pub stack: u32,
    /// The most calls of a chain, or 0 for as many as the kernel lets it have.
    pub depth: u16,
}

impl Attr {
    /// How long the structure is that this knows.
    pub const SIZE: usize = 136;

    /// Takes the structure apart. `bytes` is what [`Size`] says, or its first
    /// [`Attr::SIZE`] if it is longer.
    pub fn parse(bytes: &[u8]) -> Result<Attr, Errno> {
        let mut whole = [0; Self::SIZE];
        whole
            .get_mut(..bytes.len())
            .ok_or(Errno::E2BIG)?
            .copy_from_slice(bytes);
        let word = |at: usize| u32::from_ne_bytes(whole[at..at + 4].try_into().expect("4 bytes"));
        let long = |at: usize| u64::from_ne_bytes(whole[at..at + 8].try_into().expect("8 bytes"));

        let flags = Flags(long(40));
        let reserved = u16::from_ne_bytes([whole[110], whole[111]]) != 0 || word(116) >> 3 != 0;
        if flags.0 >> Flags::END != 0 || reserved || flags.has(Flags::REFUSED) {
            return Err(Errno::EINVAL);
        }
        let attr = Attr {
            kind: word(0),
            config: long(8),
            period: long(16),
            sample_type: long(24),
            read_format: long(32),
            flags,
            clock: clock(flags, word(92) as i32)?,
            wakeup: match flags.has(Flags::WATERMARK) {
                true => Wakeup::Bytes(word(48)),
                false => Wakeup::Samples(word(48)),
            },
            registers: long(80),
            stack: word(88),
            depth: u16::from_ne_bytes([whole[108], whole[109]]),
        };
        attr.check()?;
        Ok(attr)
    }

    fn check(&self) -> Result<(), Errno> {
        let Attr {
            sample_type, flags, ..
        } = *self;
        let has = |field| sample_type & field != 0;
        let has_odd_stack = self.stack >= 0xffff || !self.stack.is_multiple_of(8);
        if sample_type & !(FIELDS | field::BRANCH_STACK) != 0
            || has(field::STACK_USER) && has_odd_stack
            || self.read_format & !crate::Format::KNOWN != 0
            || flags.has(Flags::INHERIT_THREAD) && !flags.has(Flags::INHERIT)
            || flags.has(Flags::REMOVE_ON_EXEC) && flags.has(Flags::ENABLE_ON_EXEC)
            || !flags.has(Flags::FREQ) && self.period >> 63 != 0
        {
            return Err(Errno::EINVAL);
        }
        // A sample of a counter that others count into would say whose part it
        // has. None says what the counters of a group have.
        let reads = has(field::READ);
        if reads && (self.samples() || flags.has(Flags::INHERIT) && !has(field::TID)) {
            return Err(Errno::EINVAL);
        }
        match has(field::BRANCH_STACK) {
            true => Err(Errno::EOPNOTSUPP),
            false => Ok(()),
        }
    }

    /// Whether it is for one of the counters of the kernel itself.
    pub fn is_software(&self) -> bool {
        self.kind == SOFTWARE
    }

    /// Whether it writes samples, rather than only counts.
    pub fn samples(&self) -> bool {
        self.period != 0
    }

    pub fn has(&self, flag: Flags) -> bool {
        self.flags.has(flag)
    }

    /// Whether a sample has `field`, one of [`field`](mod@field).
    pub fn has_field(&self, field: u64) -> bool {
        self.sample_type & field != 0
    }

    /// `EINVAL` if a sample is to have registers that are none of `known`, or no
    /// register at all.
    pub fn check_registers(&self, known: u64) -> Result<(), Errno> {
        let is_right = self.registers != 0 && self.registers & !known == 0;
        match self.has_field(field::REGS_USER) && !is_right {
            true => Err(Errno::EINVAL),
            false => Ok(()),
        }
    }

    /// Whether it wants records of what threads do beside what it counts.
    pub fn wants_records(&self) -> bool {
        let wanted = [
            Flags::MMAP,
            Flags::MMAP2,
            Flags::MMAP_DATA,
            Flags::COMM,
            Flags::TASK,
            Flags::CONTEXT_SWITCH,
        ];
        wanted.iter().any(|&flag| self.has(flag))
    }

    /// Whether what happens in the kernel, or in a program, counts.
    pub fn counts(&self, in_kernel: bool) -> bool {
        !self.has(match in_kernel {
            true => Flags::EXCLUDE_KERNEL,
            false => Flags::EXCLUDE_USER,
        })
    }
}

/// The clock number `id`, which counts only with the flag for it.
fn clock(flags: Flags, id: i32) -> Result<Clock, Errno> {
    if !flags.has(Flags::USE_CLOCKID) {
        return Ok(Clock::Own);
    }
    Ok(match id {
        0 => Clock::Realtime,
        1 => Clock::Monotonic,
        4 => Clock::MonotonicRaw,
        7 => Clock::Boottime,
        11 => Clock::Tai,
        _ => return Err(Errno::EINVAL),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use alloc::vec::Vec;

    /// A structure of `size` bytes with `fields`, each at its offset.
    fn structure(size: usize, fields: &[(usize, u64)]) -> Vec<u8> {
        let mut bytes = alloc::vec![0; size];
        for &(at, value) in fields {
            bytes[at..at + 8].copy_from_slice(&value.to_ne_bytes());
        }
        bytes
    }

    fn parsed(fields: &[(usize, u64)]) -> Result<Attr, Errno> {
        Attr::parse(&structure(Attr::SIZE, fields))
    }

    const FLAGS: usize = 40;

    #[test]
    fn sizes_of_every_version_are_taken() {
        assert_eq!(Size::given(0), Some(Size { len: 64 }));
        for size in [64, 72, 80, 96, 104, 112, 120, 128, 136, 144, 4096] {
            assert_eq!(Size::given(size), Some(Size { len: size as usize }));
        }
        for size in [1, 63, 4097, u32::MAX] {
            assert_eq!(Size::given(size), None);
        }
    }

    #[test]
    fn the_first_version_has_all_that_matters() {
        let bytes = structure(
            64,
            &[(0, 1 | 64 << 32), (8, 3), (24, 1), (32, 3), (FLAGS, 0b11)],
        );
        let attr = Attr::parse(&bytes).unwrap();
        assert!(attr.is_software() && !attr.samples());
        assert_eq!((attr.config, attr.sample_type, attr.read_format), (3, 1, 3));
        assert!(attr.has(Flags::DISABLED) && attr.has(Flags::INHERIT));
        assert_eq!(attr.clock, Clock::Own);
    }

    #[test]
    fn a_longer_one_than_this_knows_is_cut_by_the_caller() {
        assert_eq!(
            Attr::parse(&structure(Attr::SIZE + 8, &[])),
            Err(Errno::E2BIG)
        );
    }

    #[test]
    fn unknown_bits_are_refused() {
        assert!(parsed(&[]).is_ok());
        for bit in 38..64 {
            assert_eq!(parsed(&[(FLAGS, 1 << bit)]), Err(Errno::EINVAL), "{bit}");
        }
        for bit in 25..64 {
            assert_eq!(parsed(&[(24, 1 << bit)]), Err(Errno::EINVAL), "{bit}");
        }
        for bit in 5..64 {
            assert_eq!(parsed(&[(32, 1 << bit)]), Err(Errno::EINVAL), "{bit}");
        }
        // The two reserved fields: bytes 110 and 111, and all but the first
        // three bits of the word at 116.
        assert_eq!(parsed(&[(104, 1 << 48)]), Err(Errno::EINVAL));
        assert_eq!(parsed(&[(112, 8 << 32)]), Err(Errno::EINVAL));
    }

    #[test]
    fn what_nothing_does_is_refused() {
        for flag in [27, 28, 31, 32, 33, 34, 37] {
            assert_eq!(parsed(&[(FLAGS, 1 << flag)]), Err(Errno::EINVAL), "{flag}");
        }
        assert_eq!(parsed(&[(24, 1 << 11)]), Err(Errno::EOPNOTSUPP));
        // A weight, a data source, registers of the kernel.
        for bit in [14, 15, 18] {
            assert_eq!(parsed(&[(24, 1 << bit)]), Err(Errno::EINVAL), "{bit}");
        }
    }

    #[test]
    fn flags_that_need_or_exclude_another() {
        let with = |flags: &[Flags]| {
            let all = flags.iter().fold(0, |all, flag| all | flag.0);
            parsed(&[(FLAGS, all)]).map(drop)
        };
        assert_eq!(with(&[Flags::INHERIT_THREAD]), Err(Errno::EINVAL));
        assert_eq!(with(&[Flags::INHERIT_THREAD, Flags::INHERIT]), Ok(()));
        assert_eq!(
            with(&[Flags::REMOVE_ON_EXEC, Flags::ENABLE_ON_EXEC]),
            Err(Errno::EINVAL)
        );
        let inherits = Flags::INHERIT.0;
        assert_eq!(
            parsed(&[(FLAGS, inherits), (24, field::READ)]),
            Err(Errno::EINVAL)
        );
        assert!(parsed(&[(FLAGS, inherits), (24, field::READ | field::TID)]).is_ok());
    }

    #[test]
    fn a_sample_does_not_read_the_group() {
        let read = [(24, field::READ | field::TID), (16, 1000)];
        assert_eq!(parsed(&read), Err(Errno::EINVAL));
        assert!(parsed(&read[..1]).is_ok());
    }

    #[test]
    fn a_stack_is_a_number_of_words_that_a_record_holds() {
        let of = |size| parsed(&[(24, field::STACK_USER), (88, size)]).map(|attr| attr.stack);
        assert_eq!(of(65_528), Ok(65_528));
        assert_eq!(of(0), Ok(0));
        for size in [4, 65_535, 65_536, 1 << 31] {
            assert_eq!(of(size), Err(Errno::EINVAL), "{size}");
        }
        assert!(parsed(&[(88, 4)]).is_ok());
    }

    #[test]
    fn registers_have_to_be_known() {
        let of = |mask| parsed(&[(24, field::REGS_USER), (80, mask)]).unwrap();
        assert_eq!(of(0b101).check_registers(0b111), Ok(()));
        assert_eq!(of(0b1001).check_registers(0b111), Err(Errno::EINVAL));
        assert_eq!(of(0).check_registers(0b111), Err(Errno::EINVAL));
        assert_eq!(parsed(&[]).unwrap().check_registers(0b111), Ok(()));
    }

    #[test]
    fn whoever_waits_is_told_by_samples_or_bytes() {
        let of = |flags| parsed(&[(FLAGS, flags), (48, 7)]).unwrap().wakeup;
        assert_eq!(of(0), Wakeup::Samples(7));
        assert_eq!(of(Flags::WATERMARK.0), Wakeup::Bytes(7));
    }

    #[test]
    fn a_period_with_the_top_bit_is_refused_and_a_frequency_is_not() {
        assert_eq!(parsed(&[(16, 1 << 63)]), Err(Errno::EINVAL));
        assert!(parsed(&[(16, 1 << 63), (FLAGS, Flags::FREQ.0)]).is_ok());
    }

    #[test]
    fn a_clock_counts_only_with_its_flag() {
        let id = |id: i32| u64::from(id as u32) << 32;
        assert_eq!(parsed(&[(88, id(77))]).unwrap().clock, Clock::Own);
        let named = |number| parsed(&[(88, id(number)), (FLAGS, Flags::USE_CLOCKID.0)]);
        assert_eq!(named(1).unwrap().clock, Clock::Monotonic);
        assert_eq!(named(4).unwrap().clock, Clock::MonotonicRaw);
        for number in [-1, 2, 3, 5, 77] {
            assert_eq!(named(number), Err(Errno::EINVAL), "{number}");
        }
    }

    #[test]
    fn what_is_excluded_does_not_count() {
        let user_only = parsed(&[(FLAGS, Flags::EXCLUDE_KERNEL.0)]).unwrap();
        assert!(user_only.counts(false) && !user_only.counts(true));
        let kernel_only = parsed(&[(FLAGS, Flags::EXCLUDE_USER.0)]).unwrap();
        assert!(!kernel_only.counts(false) && kernel_only.counts(true));
    }
}
