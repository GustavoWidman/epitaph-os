//! The initial stack of the System V ABI, the same on both architectures:
//! from the stack pointer up, `argc`, the `argv` pointers and a null, the
//! `envp` pointers and a null, the auxiliary vector ending in `AT_NULL`,
//! then the strings and the `AT_RANDOM` bytes they point at.

use alloc::vec::Vec;
use core::iter;

use abi::{
    native::translation::{AT_PROGRAM_ENTRY, AT_PROGRAM_STACK},
    rseq::Rseq,
    AuxType, Errno, Personality,
};

use super::{
    elf::{LoadedElf, PHDR_SIZE},
    ExecArgs, Strings, HOST_PERSONALITY,
};
use crate::{
    arch::{contract::user::User, CurrentArch},
    cgroup::memory,
    mm::{
        user::{page_ceil, AddressSpace, Backing, Placement, Protection, Sharing, Traits, VmaName},
        VirtAddr, PAGE_SIZE,
    },
    random, time,
};

/// The free part of a stack that is there before anything needs it.
const SPARE: u64 = 128 << 10;
/// More than everything on it takes but for the strings and the pointers to
/// them.
const OTHERS: u64 = PAGE_SIZE as u64;

/// What a stack is for and where it goes.
pub(super) struct Start<'a> {
    pub program: &'a LoadedElf,
    pub interpreter: Option<&'a LoadedElf>,
    pub top: u64,
    /// Where the program starts that `program` translates, and its stack
    /// pointer.
    pub translates: Option<(VirtAddr, VirtAddr)>,
}

/// Maps the stack and fills it, returning the initial stack pointer.
pub(super) fn build(
    space: &mut AddressSpace,
    start: &Start<'_>,
    args: &ExecArgs<'_>,
) -> Result<VirtAddr, Errno> {
    let &Start {
        program,
        interpreter,
        top,
        translates,
    } = start;
    let mut protection = Protection::READ.union(Protection::WRITE);
    if program.executable_stack {
        protection = protection.union(Protection::EXEC);
    }
    let below_strings = args.layout.below_strings;
    let strings = args.started_as.len() + 1 + args.argv.bytes() + args.envp.bytes();
    let pointers = 8 * (args.argv.len() + args.envp.len()) as u64;
    let used = strings as u64 + below_strings + pointers + OTHERS;
    let size = (used + SPARE).min(args.stack_limit).max(used);
    let size = page_ceil(size).ok_or(Errno::E2BIG)?;
    let start = VirtAddr::new(top.checked_sub(size).ok_or(Errno::E2BIG)?);
    space.map(
        Placement::Fixed(start),
        size as usize,
        protection,
        Sharing::Private,
        Backing::Anonymous,
        VmaName::Stack,
    )?;
    space.change_traits(start.as_u64()..top, Traits::GROWS_DOWN, Traits::NONE);

    let mut stack = Stack { space, top };
    let execfn = stack.push_string(args.started_as)?;
    let env_start = stack.push_strings(args.envp)?;
    let arg_start = stack.push_strings(args.argv)?;
    let image = stack.space.image_mut();
    image.args = arg_start..env_start;
    image.env = env_start..execfn;
    stack.top -= below_strings;
    let platform = stack.push_string(platform(program.personality))?;
    let mut random_bytes = [0u8; 16];
    random::fill(&mut random_bytes);
    let random_bytes = stack.push(&random_bytes)?;

    let credentials = args.credentials;
    // What a translated program has of this, its translator says.
    let is_translated = program.personality != HOST_PERSONALITY;
    let [hwcap, hwcap2, hwcap3] = match is_translated {
        true => [0; 3],
        false => CurrentArch::hwcaps(),
    };
    let mut auxv = Vec::from([
        (AuxType::AT_HWCAP, hwcap),
        (AuxType::AT_PAGESZ, PAGE_SIZE as u64),
        (AuxType::AT_CLKTCK, time::USER_HZ),
        (AuxType::AT_PHDR, program.phdr.as_u64()),
        (AuxType::AT_PHENT, PHDR_SIZE as u64),
        (AuxType::AT_PHNUM, program.phnum as u64),
        (
            AuxType::AT_BASE,
            interpreter.map_or(0, |interpreter| interpreter.bias),
        ),
        (AuxType::AT_FLAGS, 0),
        (AuxType::AT_ENTRY, program.entry.as_u64()),
        (AuxType::AT_UID, credentials.uid.into()),
        (AuxType::AT_EUID, credentials.euid.into()),
        (AuxType::AT_GID, credentials.gid.into()),
        (AuxType::AT_EGID, credentials.egid.into()),
        (AuxType::AT_SECURE, credentials.secure.into()),
        (AuxType::AT_RANDOM, random_bytes),
        (AuxType::AT_HWCAP2, hwcap2),
        (AuxType::AT_EXECFN, execfn),
        (AuxType::AT_PLATFORM, platform),
    ]);
    if program.personality == Personality::LinuxAarch64 {
        auxv.push((AuxType::AT_HWCAP3, hwcap3));
    }
    let least_signal_stack = if is_translated {
        auxv.push((AuxType::AT_SYSINFO_EHDR, 0));
        program.personality.min_sigstksz() as u64
    } else {
        auxv.push((AuxType::AT_RSEQ_FEATURE_SIZE, Rseq::FEATURES as u64));
        auxv.push((AuxType::AT_RSEQ_ALIGN, Rseq::ALIGN as u64));
        if let Some(vdso) = stack.space.vdso() {
            auxv.push((AuxType::AT_SYSINFO_EHDR, vdso.as_u64()));
        }
        CurrentArch::least_signal_stack()
    };
    auxv.push((AuxType::AT_MINSIGSTKSZ, least_signal_stack));
    if let Some((entry, stack_pointer)) = translates {
        auxv.push((AuxType(AT_PROGRAM_ENTRY), entry.as_u64()));
        auxv.push((AuxType(AT_PROGRAM_STACK), stack_pointer.as_u64()));
    }
    auxv.push((AuxType::AT_NULL, 0));

    stack.space.image_mut().auxv = auxv
        .iter()
        .flat_map(|(kind, value)| [kind.0, *value])
        .flat_map(u64::to_le_bytes)
        .collect();
    let count = 3 + args.argv.len() + args.envp.len() + 2 * auxv.len();
    let words = iter::once(args.argv.len() as u64)
        .chain(args.argv.addresses(arg_start))
        .chain([0])
        .chain(args.envp.addresses(env_start))
        .chain([0])
        .chain(auxv.iter().flat_map(|(kind, value)| [kind.0, *value]));
    let size = count * size_of::<u64>();
    let stack_pointer = (stack.top - size as u64) & !15;
    let mut at = stack_pointer;
    let mut bytes = Vec::with_capacity(size.min(PAGE_SIZE));
    for word in words {
        bytes.extend(word.to_le_bytes());
        if bytes.len() == PAGE_SIZE {
            stack.write(at, &bytes)?;
            at += PAGE_SIZE as u64;
            bytes.clear();
        }
    }
    stack.write(at, &bytes)?;
    debug_assert_eq!(at + bytes.len() as u64, stack_pointer + size as u64);
    Ok(VirtAddr::new(stack_pointer))
}

/// The bytes above the pointer block, written downward from the top.
struct Stack<'a> {
    space: &'a mut AddressSpace,
    top: u64,
}

impl Stack<'_> {
    /// Nobody else has the memory yet, so this may wait for more of it.
    fn write(&mut self, at: u64, bytes: &[u8]) -> Result<(), Errno> {
        memory::patiently(|| self.space.copy_to_user(VirtAddr::new(at), bytes))
    }

    fn push(&mut self, bytes: &[u8]) -> Result<u64, Errno> {
        self.top -= bytes.len() as u64;
        self.write(self.top, bytes)?;
        Ok(self.top)
    }

    fn push_string(&mut self, string: &[u8]) -> Result<u64, Errno> {
        self.push(&[0])?;
        self.push(string)
    }

    /// Pushes the strings so that they end up in order, and returns the
    /// address of the first.
    fn push_strings(&mut self, strings: &Strings) -> Result<u64, Errno> {
        for piece in strings.pieces().rev() {
            self.push(piece)?;
        }
        Ok(self.top)
    }
}

fn platform(personality: Personality) -> &'static [u8] {
    match personality {
        Personality::LinuxX86_64 => b"x86_64",
        Personality::LinuxAarch64 => b"aarch64",
    }
}
