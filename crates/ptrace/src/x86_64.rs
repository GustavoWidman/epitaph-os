//! The register sets of `x86_64`, its debug registers and the part of
//! `struct user` that `PTRACE_PEEKUSER` reads.

use abi::{x86_64::UserRegs, Errno, Pod};

/// The flags a debugger may set: CF, PF, AF, ZF, SF, TF, DF, OF, NT, RF and
/// AC.
const FLAGS_USER: u64 = 0x0005_4dd5;

/// `offsetof(struct user, u_debugreg)`, where its eight debug registers
/// start.
const DEBUG_REGISTERS: u64 = 848;
/// `sizeof(struct user)`.
const USER_SIZE: u64 = 928;

/// A word of `struct user`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserWord {
    /// This word of [`UserRegs`].
    Register(usize),
    Debug(usize),
    /// What the kernel does not keep: it reads as zero.
    Nothing,
}

impl UserWord {
    /// The word at `offset`, or `None` if there is none.
    pub fn at(offset: u64) -> Option<UserWord> {
        if !offset.is_multiple_of(8) || offset >= USER_SIZE {
            return None;
        }
        Some(if offset < size_of::<UserRegs>() as u64 {
            UserWord::Register(offset as usize / 8)
        } else if (DEBUG_REGISTERS..DEBUG_REGISTERS + 64).contains(&offset) {
            UserWord::Debug((offset - DEBUG_REGISTERS) as usize / 8)
        } else {
            UserWord::Nothing
        })
    }
}

/// Word `n` of `registers`.
pub fn word(registers: &UserRegs, n: usize) -> u64 {
    let bytes = &registers.as_bytes()[n * 8..][..8];
    u64::from_ne_bytes(bytes.try_into().expect("8 bytes"))
}

/// `registers` with word `n` replaced.
pub fn with_word(registers: &UserRegs, n: usize, value: u64) -> UserRegs {
    let mut bytes = [0; size_of::<UserRegs>()];
    bytes.copy_from_slice(registers.as_bytes());
    bytes[n * 8..][..8].copy_from_slice(&value.to_ne_bytes());
    UserRegs::read_from(&bytes).expect("as many bytes")
}

/// The size of the `syscall` instruction.
const SYSCALL_SIZE: u64 = 2;

/// Whether `address` has copies of bit 47 in the bits above it.
fn is_canonical(address: u64) -> bool {
    (address as i64) << 16 >> 16 == address as i64
}

/// What a debugger that writes `new` over `old` gets, for a kernel whose
/// programs use one code and one data selector: `EIO` for another selector,
/// or a segment base past `limit`, where user addresses end. The flags only
/// the kernel may set stay.
///
/// `rip` may be an address of the kernel's, where the program faults, as
/// it does once it jumped there. `EIO` is for one that is not canonical, or
/// that is not when the program goes back over a `syscall`: the CPU faults
/// in the kernel if it returns to such an address.
pub fn checked(old: &UserRegs, new: &UserRegs, limit: u64) -> Result<UserRegs, Errno> {
    let segments = |regs: &UserRegs| [regs.ds, regs.es, regs.fs, regs.gs].map(|one| one as u16);
    // No program has a GS base of its own.
    if new.cs as u16 != old.cs as u16
        || new.ss as u16 != old.ss as u16
        || segments(new) != segments(old)
        || new.fs_base >= limit
        || new.gs_base != 0
        || !is_canonical(new.rip)
        || !is_canonical(new.rip.wrapping_sub(SYSCALL_SIZE))
    {
        return Err(Errno::EIO);
    }
    Ok(UserRegs {
        eflags: old.eflags & !FLAGS_USER | new.eflags & FLAGS_USER,
        cs: old.cs,
        ss: old.ss,
        ..*new
    })
}

/// The size of an FXSAVE image, which `NT_PRFPREG` is.
pub const FXSAVE_SIZE: usize = 512;
/// The size of an XSAVE image of the x87 and SSE registers, which
/// `NT_X86_XSTATE` is for a kernel that gives its programs no more.
pub const XSAVE_SIZE: usize = 576;
/// The x87 and SSE bits of `XCR0`.
const FEATURES: u64 = 0b11;
/// Where the kernel notes in the image which features it may have.
const SOFTWARE_FEATURES: usize = 464;
/// The word of the image's header that says which registers it holds, not
/// counting those in their first state.
const XSTATE_BV: usize = 512;

/// The XSAVE image of the registers that `fxsave` holds.
pub fn xsave_image(fxsave: &[u8; FXSAVE_SIZE]) -> [u8; XSAVE_SIZE] {
    let mut image = [0; XSAVE_SIZE];
    image[..FXSAVE_SIZE].copy_from_slice(fxsave);
    image[SOFTWARE_FEATURES..FXSAVE_SIZE].fill(0);
    for at in [SOFTWARE_FEATURES, XSTATE_BV] {
        image[at..at + 8].copy_from_slice(&FEATURES.to_le_bytes());
    }
    image
}

/// The registers an XSAVE image holds. Those it leaves out are as a new
/// program finds them, in `initial`. `EINVAL` for an image with registers
/// the kernel has not enabled.
pub fn from_xsave_image(
    image: &[u8; XSAVE_SIZE],
    initial: &[u8; FXSAVE_SIZE],
) -> Result<[u8; FXSAVE_SIZE], Errno> {
    let header = &image[XSTATE_BV..];
    let present = u64::from_le_bytes(header[..8].try_into().expect("8 bytes"));
    if present & !FEATURES != 0 || header[8..].iter().any(|&byte| byte != 0) {
        return Err(Errno::EINVAL);
    }
    // MXCSR and its mask go with neither part alone.
    let (control, vectors) = (24..32, 160..416);
    let mut fxsave = *initial;
    if present & 1 != 0 {
        fxsave[..24].copy_from_slice(&image[..24]);
        fxsave[32..160].copy_from_slice(&image[32..160]);
    }
    if present & 2 != 0 {
        fxsave[vectors.clone()].copy_from_slice(&image[vectors]);
    }
    if present != 0 {
        fxsave[control.clone()].copy_from_slice(&image[control]);
    }
    Ok(fxsave)
}

/// What bits a debugger sees set in DR6 whatever happened.
const DR6_RESERVED: u64 = 0xffff_0ff0;
/// What bits a debugger may not set in DR7.
const DR7_RESERVED: u64 = 0xffff_ffff_0000_fc00;
/// DR7: breakpoints match data accesses exactly, and a bit that reads as
/// one.
const DR7_FIXED: u64 = 1 << 8 | 1 << 10;
/// DR6: a step, and a hit of each breakpoint.
const DR6_STEP: u64 = 1 << 14;
const DR6_HITS: u64 = 0xf;

/// Why the processor raised a debug exception.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DebugCause {
    Step,
    Breakpoint,
    /// An instruction that raises it, `int1`.
    Instruction,
}

/// The debug registers of a thread, as its debugger wrote them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DebugRegisters {
    pub addresses: [u64; 4],
    /// DR7.
    control: u64,
    /// DR6, without the bits that are always set.
    status: u64,
}

impl DebugRegisters {
    pub fn read(&self, n: usize) -> u64 {
        match n {
            0..=3 => self.addresses[n],
            6 => self.status ^ DR6_RESERVED,
            7 => self.control,
            _ => 0,
        }
    }

    /// Writes register `n`. A breakpoint must lie below `limit`, where user
    /// addresses end, and be one that the processor takes.
    pub fn write(&mut self, n: usize, value: u64, limit: u64) -> Result<(), Errno> {
        let mut new = *self;
        match n {
            0..=3 => new.addresses[n] = value,
            6 => {
                self.status = value ^ DR6_RESERVED;
                return Ok(());
            }
            7 => new.control = value & !DR7_RESERVED,
            _ => return Err(Errno::EIO),
        }
        new.check(limit)?;
        *self = new;
        Ok(())
    }

    fn check(&self, limit: u64) -> Result<(), Errno> {
        for n in 0..4 {
            let (kind, len) = self.kind(n);
            let address = self.addresses[n];
            // Two bits encode the length: 1, 2, 8 and 4 bytes.
            let mask = [0, 1, 7, 3][len as usize];
            let known = match kind {
                0 => len == 0,
                1 | 3 => true,
                _ => false,
            };
            if address >= limit || self.is_enabled(n) && (!known || address & mask != 0) {
                return Err(Errno::EINVAL);
            }
        }
        Ok(())
    }

    fn is_enabled(&self, n: usize) -> bool {
        self.control >> (2 * n) & 0b11 != 0
    }

    /// What register `n` matches, and the code of its length.
    fn kind(&self, n: usize) -> (u64, u64) {
        let field = self.control >> (16 + 4 * n);
        (field & 0b11, field >> 2 & 0b11)
    }

    /// Whether the processor has to look for anything.
    pub fn is_armed(&self) -> bool {
        self.control & 0xff != 0
    }

    /// What DR7 has to hold while the thread runs: each breakpoint in use
    /// is local, and no other bit is there but the fixed ones.
    pub fn hardware_control(&self) -> u64 {
        let mut control = DR7_FIXED;
        for n in (0..4).filter(|&n| self.is_enabled(n)) {
            control |= 1 << (2 * n) | self.control & 0xf << (16 + 4 * n);
        }
        control
    }

    /// Notes a debug exception with `status` in DR6. Reports why it came,
    /// and whether the instruction it stopped is one to run next, which a
    /// breakpoint on it would stop again.
    pub fn hit(&mut self, status: u64) -> (DebugCause, bool) {
        let in_use = |n: &usize| self.is_enabled(*n) && status & 1 << n != 0;
        let hits = (0..4).filter(in_use);
        let (mut seen, mut before) = (0, false);
        for n in hits {
            seen |= 1 << n;
            before |= self.kind(n).0 == 0;
        }
        self.status = status & DR6_STEP | seen & DR6_HITS;
        let cause = if status & DR6_STEP != 0 {
            DebugCause::Step
        } else if seen != 0 {
            DebugCause::Breakpoint
        } else {
            DebugCause::Instruction
        };
        (cause, before)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMIT: u64 = 1 << 47;

    #[test]
    fn struct_user_has_registers_and_debug_registers() {
        assert_eq!(UserWord::at(0), Some(UserWord::Register(0)));
        assert_eq!(UserWord::at(128), Some(UserWord::Register(16)));
        assert_eq!(UserWord::at(216), Some(UserWord::Nothing));
        assert_eq!(UserWord::at(848), Some(UserWord::Debug(0)));
        assert_eq!(UserWord::at(904), Some(UserWord::Debug(7)));
        assert_eq!(UserWord::at(912), Some(UserWord::Nothing));
        assert_eq!(UserWord::at(920), Some(UserWord::Nothing));
        assert_eq!(UserWord::at(928), None);
        assert_eq!(UserWord::at(4), None);
    }

    fn registers() -> UserRegs {
        UserRegs {
            cs: 0x33,
            ss: 0x2b,
            eflags: 0x202,
            rip: 0x1000,
            ..UserRegs::zeroed()
        }
    }

    #[test]
    fn a_debugger_changes_no_privilege() {
        let old = registers();
        let write = |change: &dyn Fn(&mut UserRegs)| {
            let mut new = old;
            change(&mut new);
            checked(&old, &new, LIMIT)
        };
        assert_eq!(write(&|_| ()), Ok(old));
        // The interrupt flag and the I/O privilege level stay.
        let flags = write(&|regs| regs.eflags = 0x3001).unwrap().eflags;
        assert_eq!(flags, 0x203);
        assert_eq!(write(&|regs| regs.cs = 0x10), Err(Errno::EIO));
        assert_eq!(write(&|regs| regs.ss = 0), Err(Errno::EIO));
        assert_eq!(write(&|regs| regs.ds = 0x2b), Err(Errno::EIO));
        for rip in [0, (1 << 47) - 1, 0xffff_8000_0000_0002, u64::MAX] {
            assert_eq!(write(&|regs| regs.rip = rip).unwrap().rip, rip);
        }
        for rip in [1 << 47, 0xffff_7fff_ffff_ffff, 0xffff_8000_0000_0000] {
            assert_eq!(write(&|regs| regs.rip = rip), Err(Errno::EIO));
        }
        assert_eq!(write(&|regs| regs.fs_base = u64::MAX), Err(Errno::EIO));
        assert_eq!(write(&|regs| regs.fs_base = 64).unwrap().fs_base, 64);
    }

    #[test]
    fn words_are_in_the_order_of_the_structure() {
        let regs = registers();
        assert_eq!(word(&regs, 16), 0x1000);
        let changed = with_word(&regs, 10, 7);
        assert_eq!((changed.rax, changed.rip), (7, 0x1000));
    }

    #[test]
    fn xsave_images_read_back() {
        let mut fxsave = [0; FXSAVE_SIZE];
        for (at, byte) in fxsave[..SOFTWARE_FEATURES - 48].iter_mut().enumerate() {
            *byte = at as u8;
        }
        let initial = [0; FXSAVE_SIZE];
        let image = xsave_image(&fxsave);
        assert_eq!(image[464], 3);
        assert_eq!(from_xsave_image(&image, &initial), Ok(fxsave));
        let mut without = image;
        without[512] = 1;
        let x87 = from_xsave_image(&without, &initial).unwrap();
        assert_eq!(x87[32..160], fxsave[32..160]);
        assert_eq!(x87[160..416], initial[160..416]);
        without[512] = 4;
        assert_eq!(from_xsave_image(&without, &initial), Err(Errno::EINVAL));
    }

    #[test]
    fn debug_registers_take_what_the_processor_does() {
        let mut registers = DebugRegisters::default();
        registers.write(0, 0x1001, LIMIT).unwrap();
        // Four bytes written, at an address that is no multiple of four.
        let write_four = 1 | 0b1101 << 16;
        assert_eq!(registers.write(7, write_four, LIMIT), Err(Errno::EINVAL));
        assert_eq!(registers.read(7), 0);
        registers.write(0, 0x1000, LIMIT).unwrap();
        registers.write(7, write_four, LIMIT).unwrap();
        assert!(registers.is_armed());
        assert_eq!(registers.hardware_control(), write_four | DR7_FIXED);
        // Execution takes length 1 alone, and there are no I/O breakpoints.
        for control in [1 | 0b0100 << 16, 1 | 0b0010 << 16] {
            assert_eq!(registers.write(7, control, LIMIT), Err(Errno::EINVAL));
        }
        assert_eq!(registers.write(1, LIMIT, LIMIT), Err(Errno::EINVAL));
        assert_eq!(registers.write(4, 0, LIMIT), Err(Errno::EIO));
        registers.write(7, 0, LIMIT).unwrap();
        assert!(!registers.is_armed());
    }

    #[test]
    fn exceptions_say_what_happened() {
        let mut registers = DebugRegisters::default();
        registers.write(0, 0x1000, LIMIT).unwrap();
        registers.write(1, 0x2000, LIMIT).unwrap();
        // The first on execution, the second on writes.
        registers.write(7, 0b101 | 0b0001 << 20, LIMIT).unwrap();
        assert_eq!(registers.hit(0xffff_0ff1), (DebugCause::Breakpoint, true));
        assert_eq!(registers.read(6), 0xffff_0ff1);
        assert_eq!(registers.hit(0b10), (DebugCause::Breakpoint, false));
        assert_eq!(registers.hit(DR6_STEP), (DebugCause::Step, false));
        // One that is not in use.
        assert_eq!(registers.hit(0b100), (DebugCause::Instruction, false));
    }
}
