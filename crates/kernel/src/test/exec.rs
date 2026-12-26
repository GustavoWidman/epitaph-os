use alloc::{boxed::Box, collections::BTreeMap, vec, vec::Vec};
use core::sync::atomic::Ordering;

use abi::{AuxType, Errno};

use super::{check, memory::Memory, Test, TestResult};
use crate::{
    exec::{
        self, Credentials, ExecArgs, ExecFile, Image, Loaded, Script, Strings, HOST_PERSONALITY,
    },
    initrd,
    mm::{
        code::seen,
        user::{
            self,
            layout::{Layout, PROGRAM, STACK_LIMIT},
        },
        VirtAddr, PAGE_SIZE,
    },
    uaccess,
};

const PATH: &[u8] = b"/bin/busybox";
const ARGV: &[&[u8]] = &[b"busybox", b"sh", b"-c", b"echo hello from a long argument"];
const ENVP: &[&[u8]] = &[b"HOME=/", b"TERM=linux", b"PATH=/bin:/sbin"];

pub(super) const TESTS: &[Test] = &[
    ("static_busybox", || static_busybox(find_busybox()?)),
    ("pie_with_interpreter", || {
        pie_with_interpreter(find_busybox()?)
    }),
    ("code_in_step", || code_in_step(find_busybox()?)),
    ("script", script),
    ("foreign_machine", || foreign_machine(find_busybox()?)),
    ("returns_memory", returns_memory),
];

fn returns_memory() -> TestResult {
    let busybox = find_busybox()?;
    let before = Memory::at_rest()?;
    static_busybox(busybox)?;
    pie_with_interpreter(busybox)?;
    script()?;
    foreign_machine(busybox)?;
    before.is_back()
}

/// The CPUs are told of code that `exec` copies into a page after the copy,
/// not only when the page is mapped before it.
fn code_in_step(file: &'static [u8]) -> TestResult {
    let header = parse(file);
    let word = |at: usize| u64::from_le_bytes(file[at..at + 8].try_into().unwrap());
    let (offset, size) = (0..header.phnum)
        .map(|index| header.phoff + index * 56)
        .find(|&ph| file[ph..ph + 4] == [1, 0, 0, 0] && file[ph + 4] & 1 != 0)
        .map(|ph| (word(ph + 8), word(ph + 32)))
        .ok_or("no code in the file")?;
    let page = (offset as usize).next_multiple_of(PAGE_SIZE);
    check(page + PAGE_SIZE <= (offset + size) as usize, "little code")?;
    seen::TIMES.store(0, Ordering::Relaxed);
    seen::WANTED.store(word(page), Ordering::Relaxed);
    let image = image(load(file, PATH, None));
    seen::WANTED.store(0, Ordering::Relaxed);
    image?;
    check(
        seen::TIMES.load(Ordering::Relaxed) != 0,
        "no CPU was told of the code after it was written",
    )
}

fn find_busybox() -> Result<&'static [u8], &'static str> {
    cpio::Reader::new(initrd::archive())
        .filter_map(Result::ok)
        .find(|entry| entry.name == b"bin/busybox")
        .map(|entry| entry.data)
        .ok_or("the initramfs has no bin/busybox")
}

fn args<'a>(path: &'a [u8], argv: &'a Strings, envp: &'a Strings) -> ExecArgs<'a> {
    ExecArgs {
        path,
        started_as: path,
        argv,
        envp,
        credentials: Credentials {
            uid: 1000,
            euid: 1000,
            gid: 100,
            egid: 100,
            secure: false,
        },
        layout: Layout::fixed(STACK_LIMIT),
        stack_limit: STACK_LIMIT,
        clocks_apart: false,
        translator: None,
    }
}

fn load(file: &[u8], path: &[u8], interpreter: Option<&'static [u8]>) -> Result<Loaded, Errno> {
    let mut open = |name: &[u8]| -> Result<Box<dyn ExecFile>, Errno> {
        match interpreter {
            Some(bytes) if name == PATH => Ok(Box::new(bytes.to_vec()) as Box<dyn ExecFile>),
            _ => Err(Errno::ENOENT),
        }
    };
    let (argv, envp) = (
        Strings::of(ARGV.iter().copied())?,
        Strings::of(ENVP.iter().copied())?,
    );
    exec::load(&file, &args(path, &argv, &envp), &mut open)
}

fn image(loaded: Result<Loaded, Errno>) -> Result<Image, &'static str> {
    match loaded {
        Ok(Loaded::Image(image)) => Ok(*image),
        Ok(Loaded::Script(_)) => Err("an ELF file loaded as a script"),
        Err(_) => Err("exec failed"),
    }
}

/// The fields of an ELF file this test needs, read here rather than through
/// the loader under test.
struct Elf {
    entry: u64,
    phoff: usize,
    phnum: usize,
    /// `(offset, vaddr, filesz, memsz)` of each `PT_LOAD`.
    loads: Vec<(u64, u64, u64, u64)>,
}

fn parse(file: &[u8]) -> Elf {
    let word = |at: usize| u64::from_le_bytes(file[at..at + 8].try_into().unwrap());
    let half = |at: usize| usize::from(u16::from_le_bytes([file[at], file[at + 1]]));
    let phoff = word(32) as usize;
    let phnum = half(56);
    let loads = (0..phnum)
        .map(|index| phoff + index * 56)
        .filter(|&ph| file[ph..ph + 4] == [1, 0, 0, 0])
        .map(|ph| (word(ph + 8), word(ph + 16), word(ph + 32), word(ph + 40)))
        .collect();
    Elf {
        entry: word(24),
        phoff,
        phnum,
        loads,
    }
}

/// The file offset of virtual address `vaddr` of an unrelocated file.
fn file_offset(elf: &Elf, vaddr: u64) -> Option<usize> {
    elf.loads
        .iter()
        .find(|&&(_, start, filesz, _)| start <= vaddr && vaddr < start + filesz)
        .map(|&(offset, start, _, _)| (offset + vaddr - start) as usize)
}

/// What the initial stack holds, read back through the address space.
struct InitialStack {
    argv: Vec<Vec<u8>>,
    envp: Vec<Vec<u8>>,
    auxv: BTreeMap<u64, u64>,
}

fn decode_stack(image: &mut Image) -> Result<InitialStack, &'static str> {
    let mut words = StackWords {
        space: &mut image.address_space,
        at: image.stack_pointer.as_u64(),
    };
    let argc = words.next()?;
    let argv = words.strings()?;
    if argv.len() as u64 != argc {
        return Err("argc disagrees with argv");
    }
    let envp = words.strings()?;
    let mut auxv = BTreeMap::new();
    loop {
        let kind = words.next()?;
        let value = words.next()?;
        if kind == AuxType::AT_NULL.0 {
            break;
        }
        auxv.insert(kind, value);
    }
    Ok(InitialStack { argv, envp, auxv })
}

struct StackWords<'a> {
    space: &'a mut user::AddressSpace,
    at: u64,
}

impl StackWords<'_> {
    fn next(&mut self) -> Result<u64, &'static str> {
        let mut word = [0u8; 8];
        self.space
            .copy_from_user(VirtAddr::new(self.at), &mut word)
            .map_err(|_| "stack word is unreadable")?;
        self.at += 8;
        Ok(u64::from_le_bytes(word))
    }

    /// The strings of a null-terminated pointer array.
    fn strings(&mut self) -> Result<Vec<Vec<u8>>, &'static str> {
        let mut strings = Vec::new();
        loop {
            let pointer = self.next()?;
            if pointer == 0 {
                return Ok(strings);
            }
            strings.push(
                self.space
                    .read_c_string(VirtAddr::new(pointer), 4096)
                    .map_err(|_| "stack string is unreadable")?,
            );
        }
    }
}

fn read(space: &mut user::AddressSpace, addr: u64, len: usize) -> Result<Vec<u8>, &'static str> {
    let mut bytes = vec![0; len];
    space
        .copy_from_user(VirtAddr::new(addr), &mut bytes)
        .map_err(|_| "user memory is unreadable")?;
    Ok(bytes)
}

fn static_busybox(busybox: &[u8]) -> TestResult {
    let elf = parse(busybox);
    let mut image = image(load(busybox, PATH, None))?;
    check(
        image.personality == HOST_PERSONALITY,
        "busybox loaded with another personality",
    )?;
    check(
        image.entry.as_u64() == elf.entry,
        "entry is not the ELF entry point",
    )?;

    let offset = file_offset(&elf, elf.entry).ok_or("entry is outside the file")?;
    let expected = &busybox[offset..offset + 64];
    check(
        read(&mut image.address_space, elf.entry, 64)? == expected,
        "bytes at the entry point differ from the file",
    )?;
    // The same bytes through the CPU's own translation of the user half.
    image.address_space.root().activate();
    let mut seen = [0u8; 64];
    let copied = uaccess::copy_from_user_in(&mut image.address_space, elf.entry, &mut seen);
    user::deactivate();
    let seen = copied == seen.len() && seen == expected;
    check(
        seen,
        "the active address space shows other bytes at the entry",
    )?;

    let bss_end = elf
        .loads
        .iter()
        .map(|&(_, vaddr, _, memsz)| vaddr + memsz)
        .max()
        .unwrap();
    let (_, data_vaddr, data_filesz, _) = *elf.loads.iter().max_by_key(|load| load.1).unwrap();
    check(
        read(&mut image.address_space, data_vaddr + data_filesz, 16)? == [0; 16],
        "bss after the file bytes is not zero",
    )?;
    check(
        image.address_space.brk().as_u64() == bss_end.next_multiple_of(4096),
        "initial break is not the page after the bss",
    )?;

    check(
        image.stack_pointer.as_u64().is_multiple_of(16),
        "initial stack pointer is not 16-byte aligned",
    )?;
    let stack = decode_stack(&mut image)?;
    check(
        stack
            .argv
            .iter()
            .map(Vec::as_slice)
            .eq(ARGV.iter().copied()),
        "argv read back wrong",
    )?;
    check(
        stack
            .envp
            .iter()
            .map(Vec::as_slice)
            .eq(ENVP.iter().copied()),
        "envp read back wrong",
    )?;

    let aux = |kind: AuxType| stack.auxv.get(&kind.0).copied();
    check(
        aux(AuxType::AT_PAGESZ) == Some(4096),
        "AT_PAGESZ is not 4096",
    )?;
    check(
        aux(AuxType::AT_ENTRY) == Some(elf.entry),
        "AT_ENTRY is wrong",
    )?;
    check(
        aux(AuxType::AT_BASE) == Some(0),
        "AT_BASE of a static binary is not 0",
    )?;
    check(aux(AuxType::AT_PHENT) == Some(56), "AT_PHENT is not 56")?;
    check(
        aux(AuxType::AT_PHNUM) == Some(elf.phnum as u64),
        "AT_PHNUM is wrong",
    )?;
    let phdr = aux(AuxType::AT_PHDR).ok_or("no AT_PHDR")?;
    check(
        read(&mut image.address_space, phdr, elf.phnum * 56)?
            == busybox[elf.phoff..elf.phoff + elf.phnum * 56],
        "AT_PHDR does not point at the program headers",
    )?;
    check(
        [
            (AuxType::AT_UID, 1000),
            (AuxType::AT_EUID, 1000),
            (AuxType::AT_GID, 100),
            (AuxType::AT_EGID, 100),
            (AuxType::AT_SECURE, 0),
            (AuxType::AT_FLAGS, 0),
            (AuxType::AT_CLKTCK, 100),
        ]
        .iter()
        .all(|&(kind, value)| aux(kind) == Some(value)),
        "credentials, AT_FLAGS or AT_CLKTCK are wrong",
    )?;
    check(
        aux(AuxType::AT_HWCAP).is_some() && aux(AuxType::AT_HWCAP2).is_some(),
        "AT_HWCAP or AT_HWCAP2 is missing",
    )?;
    check(
        aux(AuxType::AT_MINSIGSTKSZ).is_some_and(|size| size >= 1024),
        "AT_MINSIGSTKSZ is missing or too small",
    )?;
    let random = aux(AuxType::AT_RANDOM).ok_or("no AT_RANDOM")?;
    check(
        read(&mut image.address_space, random, 16)? != [0; 16],
        "AT_RANDOM bytes are all zero",
    )?;
    let string = |space: &mut user::AddressSpace, kind| {
        aux(kind)
            .and_then(|addr| space.read_c_string(VirtAddr::new(addr), 64).ok())
            .unwrap_or_default()
    };
    check(
        string(&mut image.address_space, AuxType::AT_EXECFN) == PATH,
        "AT_EXECFN is not the path",
    )?;
    let platform: &[u8] = match HOST_PERSONALITY {
        abi::Personality::LinuxX86_64 => b"x86_64",
        abi::Personality::LinuxAarch64 => b"aarch64",
    };
    check(
        string(&mut image.address_space, AuxType::AT_PLATFORM) == platform,
        "AT_PLATFORM is wrong",
    )?;

    let stack = image
        .address_space
        .vma_at(image.stack_pointer)
        .ok_or("stack pointer is outside every mapping")?;
    check(
        stack.name == user::VmaName::Stack
            && stack.traits.contains(user::Traits::GROWS_DOWN)
            && image.stack_pointer.as_u64() - stack.start.as_u64() >= 128 << 10,
        "stack mapping is not a [stack] with room to spare",
    )
}

/// A position-independent program whose `PT_INTERP` names busybox: the
/// program loads at `PROGRAM` and starts at busybox's entry.
fn pie_with_interpreter(busybox: &'static [u8]) -> TestResult {
    const CODE: u64 = 0x200;
    let mut file = vec![0u8; 0x300];
    let phoff = 64;
    let interp_at = 64 + 3 * 56;
    file[..8].copy_from_slice(b"\x7fELF\x02\x01\x01\0");
    file[16..18].copy_from_slice(&3u16.to_le_bytes());
    file[18..20].copy_from_slice(&HOST_PERSONALITY.elf_machine().to_le_bytes());
    file[20..24].copy_from_slice(&1u32.to_le_bytes());
    file[24..32].copy_from_slice(&CODE.to_le_bytes());
    file[32..40].copy_from_slice(&(phoff as u64).to_le_bytes());
    file[52..54].copy_from_slice(&64u16.to_le_bytes());
    file[54..56].copy_from_slice(&56u16.to_le_bytes());
    file[56..58].copy_from_slice(&3u16.to_le_bytes());
    let interp = b"/bin/busybox\0";
    let headers: [(u32, u32, u64, u64, u64); 3] = [
        (6, 4, phoff as u64, 3 * 56, 3 * 56),
        (
            3,
            4,
            interp_at as u64,
            interp.len() as u64,
            interp.len() as u64,
        ),
        (1, 5, 0, file.len() as u64, file.len() as u64 + 0x3000),
    ];
    for (index, (kind, flags, offset, filesz, memsz)) in headers.into_iter().enumerate() {
        let ph = &mut file[phoff + index * 56..phoff + (index + 1) * 56];
        ph[0..4].copy_from_slice(&kind.to_le_bytes());
        ph[4..8].copy_from_slice(&flags.to_le_bytes());
        ph[8..16].copy_from_slice(&offset.to_le_bytes());
        ph[16..24].copy_from_slice(&offset.to_le_bytes());
        ph[32..40].copy_from_slice(&filesz.to_le_bytes());
        ph[40..48].copy_from_slice(&memsz.to_le_bytes());
    }
    file[interp_at..interp_at + interp.len()].copy_from_slice(interp);
    for (index, byte) in file[CODE as usize..].iter_mut().enumerate() {
        *byte = index as u8 ^ 0x5a;
    }

    let busybox_entry = parse(busybox).entry;
    let mut image = image(load(&file, b"/bin/pie", Some(busybox)))?;
    check(
        image.entry.as_u64() == busybox_entry,
        "a program with PT_INTERP does not start at the interpreter",
    )?;
    let stack = decode_stack(&mut image)?;
    let aux = |kind: AuxType| stack.auxv.get(&kind.0).copied();
    check(
        aux(AuxType::AT_ENTRY) == Some(PROGRAM + CODE),
        "AT_ENTRY of a PIE is not its entry at the load bias",
    )?;
    check(
        aux(AuxType::AT_PHDR) == Some(PROGRAM + phoff as u64) && aux(AuxType::AT_PHNUM) == Some(3),
        "AT_PHDR of a PIE does not follow PT_PHDR at the load bias",
    )?;
    check(
        aux(AuxType::AT_BASE) == Some(0),
        "AT_BASE is not the load bias of a fixed-address interpreter",
    )?;
    check(
        read(&mut image.address_space, PROGRAM + CODE, 0x100)? == file[CODE as usize..],
        "PIE bytes at the load bias differ from the file",
    )?;
    let offset = file_offset(&parse(busybox), busybox_entry).ok_or("entry is outside busybox")?;
    check(
        read(&mut image.address_space, busybox_entry, 32)? == busybox[offset..offset + 32],
        "interpreter bytes differ from its file",
    )?;
    check(
        read(&mut image.address_space, PROGRAM + file.len() as u64, 0x100)? == [0; 0x100],
        "PIE bss is not zero",
    )
}

fn script() -> TestResult {
    let loaded = load(b"#!/bin/sh  -e \necho hi\n", b"/etc/script", None);
    check(
        matches!(
            loaded,
            Ok(Loaded::Script(Script { ref interpreter, argument: Some(ref argument) }))
                if interpreter == b"/bin/sh" && argument == b"-e"
        ),
        "#! line did not give the interpreter and its argument",
    )?;
    check(
        matches!(
            load(b"#!/bin/sh\n", b"/etc/script", None),
            Ok(Loaded::Script(Script { argument: None, .. }))
        ),
        "#! line without an argument gave one",
    )?;
    check(
        matches!(
            load(b"plain text\n", b"/etc/text", None),
            Err(Errno::ENOEXEC)
        ),
        "a text file without #! did not fail with ENOEXEC",
    )
}

fn foreign_machine(busybox: &[u8]) -> TestResult {
    let foreign = match HOST_PERSONALITY {
        abi::Personality::LinuxX86_64 => abi::EM_AARCH64,
        abi::Personality::LinuxAarch64 => abi::EM_X86_64,
    };
    let mut file = busybox.to_vec();
    file[18..20].copy_from_slice(&foreign.to_le_bytes());
    check(
        matches!(load(&file, PATH, None), Err(Errno::ENOEXEC)),
        "a binary for the other architecture did not fail with ENOEXEC",
    )
}
