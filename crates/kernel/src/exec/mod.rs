//! `execve` short of entering user mode: turns an executable into a new
//! address space with its segments, its initial stack and the registers to
//! start it with.

mod elf;
mod stack;

use alloc::{boxed::Box, sync::Arc, vec::Vec};

use abi::{Errno, Personality};
use spin::Once;

use crate::mm::{
    user::{AddressSpace, MemoryObject, Trampoline},
    VirtAddr,
};

use self::elf::Role;
pub use self::elf::ET_DYN_BASE;
pub use self::stack::hwcap;

/// The personality of the binaries this CPU runs natively.
#[cfg(target_arch = "x86_64")]
pub const HOST_PERSONALITY: Personality = Personality::LinuxX86_64;
#[cfg(target_arch = "aarch64")]
pub const HOST_PERSONALITY: Personality = Personality::LinuxAarch64;

/// A file `exec` reads, which the VFS will supply. Bytes in memory are one.
pub trait ExecFile {
    fn size(&self) -> u64;

    /// Reads at most `buf.len()` bytes at `offset` and returns how many it
    /// read, fewer only at the end of the file.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, Errno>;

    /// The file's pages, for a file `exec` maps rather than copies.
    fn memory_object(&self) -> Option<Arc<dyn MemoryObject>> {
        None
    }
}

impl<T: AsRef<[u8]>> ExecFile for T {
    fn size(&self) -> u64 {
        self.as_ref().len() as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, Errno> {
        let bytes = self.as_ref();
        let start = usize::try_from(offset).map_or(bytes.len(), |offset| offset.min(bytes.len()));
        let len = buf.len().min(bytes.len() - start);
        buf[..len].copy_from_slice(&bytes[start..start + len]);
        Ok(len)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Credentials {
    pub uid: u32,
    pub euid: u32,
    pub gid: u32,
    pub egid: u32,
}

/// What the new program sees: its path for `AT_EXECFN`, its arguments and
/// environment, already copied out of the old address space.
pub struct ExecArgs<'a> {
    pub path: &'a [u8],
    pub argv: &'a [&'a [u8]],
    pub envp: &'a [&'a [u8]],
    pub credentials: Credentials,
}

/// A program ready to enter user mode: activate `address_space`, then jump
/// to `entry` with the stack pointer at `stack_pointer` and every other
/// general register zero.
pub struct Image {
    pub address_space: AddressSpace,
    pub entry: VirtAddr,
    pub stack_pointer: VirtAddr,
    pub personality: Personality,
}

/// A `#!` script. The caller runs `interpreter` instead, with the arguments
/// `interpreter`, `argument` when present, the script's path, and the
/// original arguments after the first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Script {
    pub interpreter: Vec<u8>,
    pub argument: Option<Vec<u8>>,
}

pub enum Loaded {
    Image(Image),
    Script(Script),
}

/// Opens the `PT_INTERP` interpreter a dynamic executable names.
pub type OpenInterpreter<'a> = dyn FnMut(&[u8]) -> Result<Box<dyn ExecFile>, Errno> + 'a;

/// Loads `file` into a new address space. Fails with `ENOEXEC` for a file
/// that is neither a script nor an ELF executable this CPU runs.
pub fn load(
    file: &dyn ExecFile,
    args: &ExecArgs<'_>,
    open_interpreter: &mut OpenInterpreter<'_>,
) -> Result<Loaded, Errno> {
    let mut head = [0u8; SCRIPT_LINE_MAX];
    let read = file.read_at(0, &mut head)?;
    if let Some(script) = parse_script(&head[..read])? {
        return Ok(Loaded::Script(script));
    }

    let mut address_space = AddressSpace::new()?;
    let program = elf::load(&mut address_space, file, args.path, Role::Program)?;
    let interpreter = match &program.interpreter {
        Some(path) => {
            let interpreter_file = open_interpreter(path)?;
            let interpreter = elf::load(
                &mut address_space,
                interpreter_file.as_ref(),
                path,
                Role::Interpreter,
            )?;
            if interpreter.interpreter.is_some() {
                return Err(Errno::ELIBBAD);
            }
            Some(interpreter)
        }
        None => None,
    };
    address_space.init_brk(program.end);

    if let Some(trampoline) = sigreturn_trampoline(program.personality) {
        address_space.map_sigreturn(trampoline)?;
    }
    let stack_pointer = stack::build(&mut address_space, &program, interpreter.as_ref(), args)?;
    let entry = interpreter
        .as_ref()
        .map_or(program.entry, |interpreter| interpreter.entry);
    Ok(Loaded::Image(Image {
        address_space,
        entry,
        stack_pointer,
        personality: program.personality,
    }))
}

/// The page a signal handler returns through when its action names no
/// restorer, for the personalities whose C libraries rely on the kernel
/// for one: `aarch64` Linux puts `mov x8, #139; svc #0` in its vDSO, and
/// glibc's handlers return there.
fn sigreturn_trampoline(personality: Personality) -> Option<Arc<Trampoline>> {
    const AARCH64_RT_SIGRETURN: [u32; 2] = [0xd280_1168, 0xd400_0001];
    static AARCH64: Once<Option<Arc<Trampoline>>> = Once::new();
    match personality {
        Personality::LinuxX86_64 => None,
        Personality::LinuxAarch64 => AARCH64
            .call_once(|| {
                let mut code = [0u8; 8];
                for (bytes, word) in code.chunks_exact_mut(4).zip(AARCH64_RT_SIGRETURN) {
                    bytes.copy_from_slice(&word.to_le_bytes());
                }
                Trampoline::new(&code).map(Arc::new)
            })
            .clone(),
    }
}

/// `BINPRM_BUF_SIZE`: how much of a script's first line counts.
const SCRIPT_LINE_MAX: usize = 256;

fn parse_script(head: &[u8]) -> Result<Option<Script>, Errno> {
    let Some(line) = head.strip_prefix(b"#!") else {
        return Ok(None);
    };
    let line = match line.iter().position(|&byte| byte == b'\n') {
        Some(end) => &line[..end],
        None => line,
    };
    let is_blank = |byte: &u8| *byte == b' ' || *byte == b'\t';
    let line = trim(line, is_blank);
    let (interpreter, rest) = match line.iter().position(is_blank) {
        Some(end) => (&line[..end], trim(&line[end..], is_blank)),
        None => (line, &[][..]),
    };
    if interpreter.is_empty() {
        return Err(Errno::ENOEXEC);
    }
    Ok(Some(Script {
        interpreter: interpreter.to_vec(),
        argument: (!rest.is_empty()).then(|| rest.to_vec()),
    }))
}

fn trim(bytes: &[u8], is_blank: impl Fn(&u8) -> bool) -> &[u8] {
    let start = bytes
        .iter()
        .position(|b| !is_blank(b))
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|b| !is_blank(b))
        .map_or(start, |end| end + 1);
    &bytes[start..end]
}
