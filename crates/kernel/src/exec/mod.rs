//! `execve` short of entering user mode: turns an executable into a new
//! address space with its segments, its initial stack and the registers to
//! start it with.

mod elf;
mod stack;
mod strings;

use alloc::{boxed::Box, sync::Arc, vec::Vec};

use abi::{Errno, Personality};

use crate::{
    cgroup::memory,
    mm::{
        user::{layout::Layout, AddressSpace, MemoryObject, Placement},
        VirtAddr,
    },
};

pub use self::{elf::build_id, strings::Strings};
use self::{elf::Role, stack::Start};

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
    /// `AT_SECURE`: the program has privileges its caller does not, and
    /// must not trust its environment.
    pub secure: bool,
}

/// What the new program sees: its arguments and environment, already copied
/// out of the old address space, and where it goes.
pub struct ExecArgs<'a> {
    pub path: &'a [u8],
    /// What `execve` was to run, for `AT_EXECFN`: a script, if `path` is its
    /// interpreter.
    pub started_as: &'a [u8],
    pub argv: &'a Strings,
    pub envp: &'a Strings,
    pub credentials: Credentials,
    /// Where its parts go, for a stack of up to `stack_limit` bytes.
    pub layout: Layout,
    pub stack_limit: u64,
    /// Its clocks are those of a time namespace, not the kernel's.
    pub clocks_apart: bool,
    /// What runs the programs of the other architecture.
    pub translator: Option<&'a dyn ExecFile>,
}

/// A program ready to enter user mode: activate `address_space`, then jump
/// to `entry` with the stack pointer at `stack_pointer` and every other
/// general register zero.
pub struct Image {
    pub address_space: AddressSpace,
    pub entry: VirtAddr,
    pub stack_pointer: VirtAddr,
    pub personality: Personality,
    /// It makes calls of Epitaph's own.
    pub is_native: bool,
    /// What starts is the translator of the program.
    pub is_translated: bool,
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
    Image(Box<Image>),
    Script(Script),
}

/// Opens the `PT_INTERP` interpreter a dynamic executable names.
pub type OpenInterpreter<'a> = dyn FnMut(&[u8]) -> Result<Box<dyn ExecFile>, Errno> + 'a;

/// Whether `file` is a program of this CPU's, as a translator has to be.
pub fn is_for_host(file: &dyn ExecFile) -> Result<bool, Errno> {
    let mut head = [0u8; 64];
    let read = file.read_at(0, &mut head)?;
    Ok(elf::personality_of(&head[..read]) == Some(HOST_PERSONALITY))
}

/// Loads `file` into a new address space. Fails with `ENOEXEC` for a file
/// that is neither a script nor an ELF executable that this CPU runs or that a
/// translator runs on it.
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

    let personality = elf::personality_of(&head[..read]).ok_or(Errno::ENOEXEC)?;
    let translator = match personality == HOST_PERSONALITY {
        true => None,
        false => Some(args.translator.ok_or(Errno::ENOEXEC)?),
    };
    let layout = match translator {
        Some(_) => args.layout.below_translator(),
        None => args.layout,
    };
    let mut address_space = memory::patiently(|| AddressSpace::with_layout(layout))?;
    let mut load = |file: &dyn ExecFile, path: &[u8], role| {
        elf::load(&mut address_space, file, path, personality, role)
    };
    let program = load(file, args.path, Role::Program)?;
    let interpreter = match &program.interpreter {
        Some(path) => {
            let file = open_interpreter(path)?;
            let interpreter = load(file.as_ref(), path, Role::Interpreter);
            Some(interpreter.map_err(|err| interpreter_error(file.as_ref(), err))?)
        }
        None => None,
    };
    let heap = program.end.as_u64() + layout.before_heap;
    address_space.init_brk(VirtAddr::new(heap));

    let entry = interpreter
        .as_ref()
        .map_or(program.entry, |interpreter| interpreter.entry);
    let start = Start {
        program: &program,
        interpreter: interpreter.as_ref(),
        top: layout.stack_top,
        translates: None,
    };
    let image = match translator {
        None => {
            crate::vdso::map(&mut address_space, args.clocks_apart, Placement::Anywhere)?;
            let stack_pointer = stack::build(&mut address_space, &start, args)?;
            Image {
                address_space,
                entry,
                stack_pointer,
                personality,
                is_native: program.is_native,
                is_translated: false,
            }
        }
        Some(file) => {
            let stack_pointer = stack::build(&mut address_space, &start, args)?;
            load_translator(address_space, file, args, entry, stack_pointer, personality)?
        }
    };
    Ok(Loaded::Image(Box::new(image)))
}

/// What `execve` fails with when loading the interpreter in `file` failed with
/// `err`. `ENOEXEC` would say that the program itself is none, which a shell
/// then runs as a script.
fn interpreter_error(file: &dyn ExecFile, err: Errno) -> Errno {
    match err {
        Errno::ENOEXEC if file.size() < elf::HEADER_SIZE as u64 => Errno::EIO,
        Errno::ENOEXEC => Errno::ELIBBAD,
        err => err,
    }
}

/// Puts the translator in `file` above a program of another architecture that
/// starts at `entry` with its stack at `stack_pointer`.
fn load_translator(
    mut address_space: AddressSpace,
    file: &dyn ExecFile,
    args: &ExecArgs<'_>,
    entry: VirtAddr,
    stack_pointer: VirtAddr,
    personality: Personality,
) -> Result<Image, Errno> {
    const NAME: &[u8] = b"[translator]";
    let translator = elf::load(
        &mut address_space,
        file,
        NAME,
        HOST_PERSONALITY,
        Role::Translator,
    )?;
    if translator.interpreter.is_some() {
        return Err(Errno::ENOEXEC);
    }
    // What `/proc` says of the process is of the program.
    let shown = address_space.image_mut().clone();
    let placement = Placement::ForTranslator;
    crate::vdso::map(&mut address_space, args.clocks_apart, placement)?;
    let start = Start {
        program: &translator,
        interpreter: None,
        top: args.layout.translator.stack_top,
        translates: Some((entry, stack_pointer)),
    };
    let args = ExecArgs {
        path: NAME,
        started_as: NAME,
        argv: &Strings::of([NAME])?,
        envp: &Strings::default(),
        ..*args
    };
    let stack_pointer = stack::build(&mut address_space, &start, &args)?;
    *address_space.image_mut() = shown;
    Ok(Image {
        address_space,
        entry: translator.entry,
        stack_pointer,
        personality,
        is_native: translator.is_native,
        is_translated: true,
    })
}

/// `BINPRM_BUF_SIZE`: how much of a script's first line counts.
const SCRIPT_LINE_MAX: usize = 256;

fn parse_script(head: &[u8]) -> Result<Option<Script>, Errno> {
    let Some(read) = head.strip_prefix(b"#!") else {
        return Ok(None);
    };
    let end = read.iter().position(|&byte| byte == b'\n' || byte == 0);
    let is_blank = |byte: &u8| *byte == b' ' || *byte == b'\t';
    let line = trim(&read[..end.unwrap_or(read.len())], is_blank);
    let is_cut = end.is_none() && head.len() == SCRIPT_LINE_MAX;
    let (interpreter, rest) = match line.iter().position(is_blank) {
        Some(end) => (&line[..end], trim(&line[end..], is_blank)),
        // The path goes on past what was read. Its start may name another file.
        None if is_cut && !read.last().is_some_and(is_blank) => return Err(Errno::ENOEXEC),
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
