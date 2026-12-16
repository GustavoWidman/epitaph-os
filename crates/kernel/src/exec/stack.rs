//! The initial stack of the System V ABI, the same on both architectures:
//! from the stack pointer up, `argc`, the `argv` pointers and a null, the
//! `envp` pointers and a null, the auxiliary vector ending in `AT_NULL`,
//! then the strings and the `AT_RANDOM` bytes they point at.

use alloc::vec::Vec;

use abi::{rseq::Rseq, AuxType, Errno, Personality};

use super::{
    elf::{LoadedElf, PHDR_SIZE},
    ExecArgs,
};
use crate::{
    arch::{contract::user::User, CurrentArch},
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

/// Maps the stack and fills it, returning the initial stack pointer.
pub(super) fn build(
    space: &mut AddressSpace,
    program: &LoadedElf,
    interpreter: Option<&LoadedElf>,
    args: &ExecArgs<'_>,
) -> Result<VirtAddr, Errno> {
    let mut protection = Protection::READ.union(Protection::WRITE);
    if program.executable_stack {
        protection = protection.union(Protection::EXEC);
    }
    let (top, below_strings) = (args.layout.stack_top, args.layout.below_strings);
    let strings = [args.started_as]
        .into_iter()
        .chain(args.argv.iter().copied());
    let strings = strings.chain(args.envp.iter().copied());
    let strings: u64 = strings.map(|string| string.len() as u64 + 1).sum();
    let pointers = 8 * (args.argv.len() + args.envp.len()) as u64;
    let used = strings + below_strings + pointers + OTHERS;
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
    let envp = stack.push_strings(args.envp)?;
    let env_start = stack.top;
    let argv = stack.push_strings(args.argv)?;
    let arg_start = stack.top;
    let image = stack.space.image_mut();
    image.args = arg_start..env_start;
    image.env = env_start..execfn;
    stack.top -= below_strings;
    let platform = stack.push_string(platform(program.personality))?;
    let mut random_bytes = [0u8; 16];
    random::fill(&mut random_bytes);
    let random_bytes = stack.push(&random_bytes)?;

    let credentials = args.credentials;
    #[cfg(target_arch = "aarch64")]
    let [hwcap, hwcap2, hwcap3] = crate::arch::aarch64::features::hwcaps();
    #[cfg(target_arch = "x86_64")]
    let (hwcap, hwcap2) = (hwcap::hwcap(), hwcap::hwcap2());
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
        #[cfg(target_arch = "aarch64")]
        (AuxType::AT_HWCAP3, hwcap3),
        (AuxType::AT_EXECFN, execfn),
        (AuxType::AT_PLATFORM, platform),
        (AuxType::AT_RSEQ_FEATURE_SIZE, Rseq::FEATURES as u64),
        (AuxType::AT_RSEQ_ALIGN, Rseq::ALIGN as u64),
    ]);
    if let Some(vdso) = stack.space.vdso() {
        auxv.push((AuxType::AT_SYSINFO_EHDR, vdso.as_u64()));
    }
    auxv.push((AuxType::AT_MINSIGSTKSZ, CurrentArch::least_signal_stack()));
    auxv.push((AuxType::AT_NULL, 0));

    stack.space.image_mut().auxv = auxv
        .iter()
        .flat_map(|(kind, value)| [kind.0, *value])
        .flat_map(u64::to_le_bytes)
        .collect();
    let mut words = Vec::with_capacity(3 + argv.len() + envp.len() + 2 * auxv.len());
    words.push(argv.len() as u64);
    words.extend(&argv);
    words.push(0);
    words.extend(&envp);
    words.push(0);
    for (kind, value) in auxv {
        words.extend([kind.0, value]);
    }
    let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    let stack_pointer = (stack.top - bytes.len() as u64) & !15;
    stack
        .space
        .copy_to_user(VirtAddr::new(stack_pointer), &bytes)?;
    Ok(VirtAddr::new(stack_pointer))
}

/// The bytes above the pointer block, written downward from the top.
struct Stack<'a> {
    space: &'a mut AddressSpace,
    top: u64,
}

impl Stack<'_> {
    fn push(&mut self, bytes: &[u8]) -> Result<u64, Errno> {
        self.top -= bytes.len() as u64;
        self.space.copy_to_user(VirtAddr::new(self.top), bytes)?;
        Ok(self.top)
    }

    fn push_string(&mut self, string: &[u8]) -> Result<u64, Errno> {
        self.push(&[0])?;
        self.push(string)
    }

    /// Pushes the strings so that they end up in order, and returns their
    /// addresses in that order.
    fn push_strings(&mut self, strings: &[&[u8]]) -> Result<Vec<u64>, Errno> {
        let mut addresses = strings
            .iter()
            .rev()
            .map(|string| self.push_string(string))
            .collect::<Result<Vec<u64>, Errno>>()?;
        addresses.reverse();
        Ok(addresses)
    }
}

fn platform(personality: Personality) -> &'static [u8] {
    match personality {
        Personality::LinuxX86_64 => b"x86_64",
        Personality::LinuxAarch64 => b"aarch64",
    }
}

#[cfg(target_arch = "x86_64")]
mod hwcap {
    use core::sync::atomic::{AtomicU32, Ordering};

    /// `CPUID.1:EDX`, as Linux reports it. A hypervisor traps `CPUID`, so it
    /// runs once.
    pub(super) fn hwcap() -> u64 {
        static FEATURES: AtomicU32 = AtomicU32::new(0);
        let mut features = FEATURES.load(Ordering::Relaxed);
        if features == 0 {
            features = core::arch::x86_64::__cpuid(1).edx;
            FEATURES.store(features, Ordering::Relaxed);
        }
        features.into()
    }

    /// The `HWCAP2` bits name kernel-enabled features, `FSGSBASE` and
    /// `MWAIT` from ring 3, neither of which this kernel enables.
    pub(super) fn hwcap2() -> u64 {
        0
    }
}
