use crate::generated::{aarch64, i386, x86_64, Sysno};

/// ELF `e_machine` of `x86_64` binaries.
pub const EM_X86_64: u16 = 62;
/// ELF `e_machine` of `aarch64` binaries.
pub const EM_AARCH64: u16 = 183;

/// The number 32-bit x86 programs know a call by. No personality runs them;
/// what filters the calls of an x86-64 Linux has to name theirs too.
pub fn i386_number(name: &str) -> Option<u32> {
    let place = i386::NUMBERS
        .binary_search_by(|(known, _)| (*known).cmp(name))
        .ok()?;
    Some(i386::NUMBERS[place].1.into())
}

/// A user ABI: the syscall table, flag encodings, and structure layouts one
/// kind of Linux binary expects.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Personality {
    LinuxX86_64,
    LinuxAarch64,
}

impl Personality {
    /// Each is at the index that it is as a number.
    pub const ALL: [Personality; 2] = [Personality::LinuxX86_64, Personality::LinuxAarch64];

    /// The personality of an ELF binary with this `e_machine`.
    pub const fn from_elf_machine(machine: u16) -> Option<Personality> {
        match machine {
            EM_X86_64 => Some(Personality::LinuxX86_64),
            EM_AARCH64 => Some(Personality::LinuxAarch64),
            _ => None,
        }
    }

    pub const fn elf_machine(self) -> u16 {
        match self {
            Personality::LinuxX86_64 => EM_X86_64,
            Personality::LinuxAarch64 => EM_AARCH64,
        }
    }

    const fn decoding(self) -> &'static [Option<Sysno>] {
        match self {
            Personality::LinuxX86_64 => &x86_64::DECODE,
            Personality::LinuxAarch64 => &aarch64::DECODE,
        }
    }

    /// Every number of this personality is below.
    pub(crate) const fn syscall_count(self) -> u32 {
        self.decoding().len() as u32
    }

    /// The call this personality numbers `nr`, without folding legacy calls.
    pub const fn sysno(self, nr: u32) -> Option<Sysno> {
        let table = self.decoding();
        if (nr as usize) < table.len() {
            table[nr as usize]
        } else {
            None
        }
    }

    /// This personality's number for `sysno`, if it has the call.
    pub const fn syscall_number(self, sysno: Sysno) -> Option<u32> {
        let number = match self {
            Personality::LinuxX86_64 => x86_64::ENCODE[sysno as usize],
            Personality::LinuxAarch64 => aarch64::ENCODE[sysno as usize],
        };
        match number {
            Some(number) => Some(number as u32),
            None => None,
        }
    }

    /// `AUDIT_ARCH_*`, which names the personality to seccomp filters and
    /// tracers: the ELF machine, 64 bits, little-endian.
    pub const fn audit_arch(self) -> u32 {
        const AUDIT_ARCH_64BIT_LE: u32 = 0xc000_0000;
        AUDIT_ARCH_64BIT_LE | self.elf_machine() as u32
    }

    /// `MINSIGSTKSZ`: the smallest alternate signal stack `sigaltstack` accepts.
    pub const fn min_sigstksz(self) -> usize {
        match self {
            Personality::LinuxX86_64 => 2048,
            Personality::LinuxAarch64 => 5120,
        }
    }

    /// `SIGSTKSZ`: the alternate signal stack size the C library suggests.
    pub const fn sigstksz(self) -> usize {
        match self {
            Personality::LinuxX86_64 => 8192,
            Personality::LinuxAarch64 => 16384,
        }
    }
}
