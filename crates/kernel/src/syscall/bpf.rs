//! The BPF programs of control groups and their maps.

mod links;
mod maps;

use alloc::{collections::BTreeMap, format, sync::Arc, sync::Weak, vec::Vec};
use core::{
    fmt,
    sync::atomic::{AtomicU32, Ordering},
};

use ::bpf::socket::Kind;
use ::bpf::{
    device::{self, Instruction, Refused, MAX_INSTRUCTIONS},
    map::Map,
    skb, socket,
};
use ::cgroup::devices::{Hook, Program, Sharing};
use abi::{Errno, OpenFlags};
use cred::Capability;
use vfs::{FileOps, OpenFile, PollEvents};

use super::Result;
use crate::{
    cgroup::{self, Filter},
    mm::asked,
    process,
    sync::SpinLock,
    time, uaccess,
};

const PROG_LOAD: u32 = 5;
const PROG_ATTACH: u32 = 8;
const PROG_DETACH: u32 = 9;
const PROG_GET_NEXT_ID: u32 = 11;
const PROG_GET_FD_BY_ID: u32 = 13;
const OBJ_GET_INFO_BY_FD: u32 = 15;
const PROG_QUERY: u32 = 16;
const MAP_FREEZE: u32 = 22;
const LINK_CREATE: u32 = 28;
const LINK_UPDATE: u32 = 29;
const LINK_GET_FD_BY_ID: u32 = 30;
const LINK_GET_NEXT_ID: u32 = 31;
const LINK_DETACH: u32 = 34;

/// `BPF_PROG_TYPE_CGROUP_DEVICE` and what attaches one, `BPF_CGROUP_DEVICE`.
const DEVICE_PROGRAM: u32 = 15;
const TO_DEVICES: u32 = 6;
const SKB_PROGRAM: u32 = 8;
/// `BPF_PROG_TYPE_SOCKET_FILTER`, `BPF_PROG_TYPE_CGROUP_SOCK` and
/// `BPF_PROG_TYPE_CGROUP_SOCK_ADDR`.
const FILTER_PROGRAM: u32 = 1;
const SOCKET_PROGRAM: u32 = 9;
const ADDRESS_PROGRAM: u32 = 18;

/// What attaches a program that runs when something happens to a socket.
const SOCKET_HOOKS: [(u32, Kind); 8] = [
    (2, Kind::Create),
    (34, Kind::Release),
    (8, Kind::Bind4),
    (9, Kind::Bind6),
    (10, Kind::Connect4),
    (11, Kind::Connect6),
    (14, Kind::Send4),
    (15, Kind::Send6),
];

fn hook(attach_type: u32) -> Result<Hook> {
    match attach_type {
        0 => Ok(Hook::Ingress),
        1 => Ok(Hook::Egress),
        TO_DEVICES => Ok(Hook::Device),
        _ => {
            let known = SOCKET_HOOKS.iter().find(|(known, _)| *known == attach_type);
            known
                .map(|&(_, kind)| Hook::Socket(kind))
                .ok_or(Errno::EINVAL)
        }
    }
}

/// What a program of `program_type` is for when it was loaded for
/// `attach_type`.
fn socket_kind(program_type: u32, attach_type: u32) -> Result<Kind> {
    let kind = match (program_type, attach_type) {
        (FILTER_PROGRAM, _) => return Ok(Kind::Filter),
        // Loaders from before there was a choice leave it out.
        (SOCKET_PROGRAM, 0) => return Ok(Kind::Create),
        _ => match hook(attach_type)? {
            Hook::Socket(kind) => kind,
            _ => return Err(Errno::EINVAL),
        },
    };
    let is_event = matches!(kind, Kind::Create | Kind::Release);
    match is_event == (program_type == SOCKET_PROGRAM) {
        true => Ok(kind),
        false => Err(Errno::EINVAL),
    }
}

fn program_type(program: &Program) -> u32 {
    match program {
        Program::Packet(_) => SKB_PROGRAM,
        Program::Device(_) => DEVICE_PROGRAM,
        Program::Socket(program) => match program.kind() {
            Kind::Filter => FILTER_PROGRAM,
            Kind::Create | Kind::Release => SOCKET_PROGRAM,
            _ => ADDRESS_PROGRAM,
        },
    }
}

/// `BPF_F_REPLACE`.
const REPLACE: u32 = 4;
/// `BPF_F_QUERY_EFFECTIVE`.
const EFFECTIVE: u32 = 1;
/// `BPF_F_STRICT_ALIGNMENT` and `BPF_F_ANY_ALIGNMENT`, about loads that no
/// such program can have.
const ALIGNMENT: u32 = 3;

/// The size of `union bpf_attr`, in words.
const WORDS: usize = 42;
/// The size of `struct bpf_prog_info`, in words.
const INFO_WORDS: usize = 58;
/// The largest size of either that a newer program may pass.
const MAX_SIZE: usize = 4096;

/// `BPF_MAXINSNS`, the instruction limit for unprivileged `BPF_PROG_LOAD`.
const UNPRIVILEGED_MAX_INSTRUCTIONS: usize = 4096;

/// `kernel.unprivileged_bpf_disabled`: 0 allows unprivileged `bpf()` where the
/// object type permits it, 1 disables it until reboot, and 2 disables it while
/// allowing later changes. Defaults to 2, matching Linux with
/// `CONFIG_BPF_UNPRIV_DEFAULT_OFF`.
static UNPRIVILEGED_DISABLED: AtomicU32 = AtomicU32::new(2);

/// The current value of `kernel.unprivileged_bpf_disabled`.
pub(crate) fn unprivileged_disabled() -> u32 {
    UNPRIVILEGED_DISABLED.load(Ordering::Relaxed)
}

/// Sets `kernel.unprivileged_bpf_disabled` to 0, 1 or 2, for a caller that
/// has `CAP_SYS_ADMIN`. Once it is 1 it stays 1.
pub(crate) fn set_unprivileged_disabled(value: u32) -> core::result::Result<(), Errno> {
    if value > 2 {
        return Err(Errno::EINVAL);
    }
    UNPRIVILEGED_DISABLED
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
            (current != 1 || value == 1).then_some(value)
        })
        .map(|_| ())
        .map_err(|_| Errno::EPERM)
}

/// The programs there are, by number.
static LOADED: SpinLock<Loaded> = SpinLock::new(Loaded {
    programs: BTreeMap::new(),
    last: 0,
});

struct Loaded {
    programs: BTreeMap<u32, Weak<Filter>>,
    last: u32,
}

/// Whether a descriptor, a control group or a link holds a program.
pub(crate) fn has_programs() -> bool {
    let programs = &LOADED.lock().programs;
    programs.values().any(|program| program.strong_count() > 0)
}

/// `union bpf_attr` or `struct bpf_prog_info`, at `address`.
struct Fields<const N: usize> {
    words: [u32; N],
    address: u64,
    size: usize,
}

impl<const N: usize> Fields<N> {
    /// Reads `size` bytes, or fewer when there are no more fields. `E2BIG`
    /// if something is set in one that the kernel does not know.
    fn read(address: u64, size: u32) -> Result<Fields<N>> {
        let size = size as usize;
        if size > MAX_SIZE {
            return Err(Errno::E2BIG);
        }
        let known = size.min(N * 4);
        let rest = address.checked_add(known as u64).ok_or(Errno::EFAULT)?;
        if uaccess::read_vec(rest, size - known)?
            .iter()
            .any(|&byte| byte != 0)
        {
            return Err(Errno::E2BIG);
        }
        let mut bytes = uaccess::read_vec(address, known)?;
        bytes.resize(N * 4, 0);
        let mut words = [0; N];
        for (word, bytes) in words.iter_mut().zip(bytes.as_chunks().0) {
            *word = u32::from_ne_bytes(*bytes);
        }
        Ok(Fields {
            words,
            address,
            size: known,
        })
    }

    /// The field at byte `at`.
    fn word(&self, at: usize) -> u32 {
        self.words[at / 4]
    }

    fn long(&self, at: usize) -> u64 {
        u64::from(self.word(at)) | u64::from(self.word(at + 4)) << 32
    }

    /// `EINVAL` if a field from byte `end` on is set.
    fn end_at(&self, end: usize) -> Result<()> {
        match self.words[end / 4..].iter().all(|&word| word == 0) {
            true => Ok(()),
            false => Err(Errno::EINVAL),
        }
    }

    /// Sets the field at byte `at` in the caller's memory, if that has it.
    fn put(&self, at: usize, value: u32) -> Result<()> {
        match at + 4 <= self.size {
            true => uaccess::write(self.address + at as u64, &value),
            false => Ok(()),
        }
    }
}

type Attributes = Fields<WORDS>;

/// The descriptor of a loaded program.
struct ProgramFile(Arc<Filter>);

impl FileOps for ProgramFile {
    fn read(&self, _file: &OpenFile, _buf: &mut [u8]) -> vfs::Result<usize> {
        Err(Errno::EINVAL)
    }

    fn write(&self, _file: &OpenFile, _buf: &[u8]) -> vfs::Result<usize> {
        Err(Errno::EINVAL)
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        PollEvents::IN | PollEvents::OUT | PollEvents::RDNORM | PollEvents::WRNORM
    }

    fn name(&self) -> Vec<u8> {
        b"anon_inode:bpf-prog".to_vec()
    }

    fn fdinfo(&self, out: &mut dyn fmt::Write) -> fmt::Result {
        write!(
            out,
            "prog_type:\t{}\nprog_jited:\t0\nprog_id:\t{}\n",
            program_type(&self.0.program),
            self.0.id
        )
    }
}

pub fn bpf(command: u32, attributes: u64, size: u32) -> Result {
    let attributes = Attributes::read(attributes, size)?;
    match command {
        0 => maps::create(&attributes),
        1..=4 => maps::element(command, &attributes),
        PROG_LOAD => load(&attributes),
        PROG_ATTACH => attach(&attributes),
        PROG_DETACH => detach(&attributes),
        PROG_QUERY => query(&attributes),
        PROG_GET_NEXT_ID => next_id(&attributes),
        PROG_GET_FD_BY_ID => by_id(&attributes),
        OBJ_GET_INFO_BY_FD => info(&attributes),
        MAP_FREEZE => maps::freeze(&attributes),
        LINK_CREATE => links::create(&attributes),
        LINK_UPDATE => links::update(&attributes),
        LINK_GET_FD_BY_ID => links::by_id(&attributes),
        LINK_GET_NEXT_ID => links::next_id(&attributes),
        LINK_DETACH => links::detach(&attributes),
        _ => Err(Errno::EINVAL),
    }
}

/// Whether the caller has `capability` or the one that held all of them.
fn capable(capability: Capability) -> bool {
    process::capable(capability) || process::capable(Capability::SysAdmin)
}

fn load(attributes: &Attributes) -> Result {
    let (kind, count) = (attributes.word(0), attributes.word(4) as usize);
    attributes.end_at(72)?;
    if attributes.word(44) & !ALIGNMENT != 0 {
        return Err(Errno::EINVAL);
    }
    let bpf_cap = capable(Capability::Bpf);
    if unprivileged_disabled() != 0 && !bpf_cap {
        return Err(Errno::EPERM);
    }
    let limit = if bpf_cap {
        MAX_INSTRUCTIONS
    } else {
        UNPRIVILEGED_MAX_INSTRUCTIONS
    };
    if count == 0 || count > limit {
        return Err(Errno::E2BIG);
    }
    if !matches!(kind, FILTER_PROGRAM | SKB_PROGRAM) && !bpf_cap {
        return Err(Errno::EPERM);
    }
    let for_groups = matches!(kind, DEVICE_PROGRAM | SOCKET_PROGRAM | ADDRESS_PROGRAM);
    if for_groups && !capable(Capability::NetAdmin) {
        return Err(Errno::EPERM);
    }
    // The legacy skb programs may be attached in either direction.
    let socket_kind = match kind {
        DEVICE_PROGRAM | SKB_PROGRAM => None,
        FILTER_PROGRAM | SOCKET_PROGRAM | ADDRESS_PROGRAM => {
            Some(socket_kind(kind, attributes.word(68))?)
        }
        _ => return Err(Errno::EINVAL),
    };
    if attributes.word(64) != 0 || (kind == SKB_PROGRAM && attributes.word(68) > 1) {
        return Err(Errno::EINVAL);
    }
    let bytes = uaccess::read_vec(attributes.long(8), count * Instruction::SIZE)?;
    let (chunks, _) = bytes.as_chunks();
    let instructions = asked::list(count, chunks.iter().copied().map(Instruction::decode))?;
    uaccess::read::<u8>(attributes.long(16))?;
    let name = name(attributes, 48)?;
    let mut error = Errno::EBADF;
    let find = |fd| match maps::table(fd as u32) {
        Ok(map) => Some(map as Arc<dyn Map>),
        Err(e) => {
            error = e;
            None
        }
    };
    let program = if let Some(kind) = socket_kind {
        use socket::Refused::*;
        let checked = socket::Program::check(instructions, kind, find).map_err(|refused| {
            let told = tell(attributes, &format!("{refused:?}\n"));
            told.err().unwrap_or(match refused {
                Descriptor(_) => error,
                Access(_) => Errno::EACCES,
                Length | Complex => Errno::E2BIG,
                Operation(_) | Result(_) | Loop(_) => Errno::EINVAL,
            })
        })?;
        Program::Socket(checked)
    } else if kind == SKB_PROGRAM {
        let checked = skb::Program::check(instructions, find).map_err(|refused| {
            let told = tell(attributes, &format!("{refused:?}\n"));
            told.err().unwrap_or(match refused {
                skb::Refused::Descriptor(_) => error,
                skb::Refused::Access(_) => Errno::EACCES,
                skb::Refused::Operation(_) => Errno::EINVAL,
            })
        })?;
        Program::Packet(checked)
    } else {
        Program::Device(device::Program::check(instructions).map_err(|refused| {
            let told = tell(attributes, &format!("{refused:?}\n"));
            told.err().unwrap_or(match refused {
                Refused::Length => Errno::E2BIG,
                Refused::Unset(_) | Refused::Load(_) => Errno::EACCES,
                _ => Errno::EINVAL,
            })
        })?)
    };
    let filter = {
        let uid = process::cred().uid;
        let mut loaded = LOADED.lock();
        loaded
            .programs
            .retain(|_, filter| filter.strong_count() > 0);
        let id = loop {
            loaded.last = loaded.last % (i32::MAX as u32) + 1;
            if !loaded.programs.contains_key(&loaded.last) {
                break loaded.last;
            }
        };
        let filter = Arc::new(Filter {
            id,
            program,
            name,
            uid,
            loaded: time::now().as_nanos(),
        });
        loaded.programs.insert(id, Arc::downgrade(&filter));
        filter
    };
    descriptor(filter)
}

/// The name that a program is loaded with: letters, digits, `_` and `.`.
fn name(attributes: &Attributes, start: usize) -> Result<[u8; 16]> {
    let mut name = [0; 16];
    for (at, four) in name.as_chunks_mut().0.iter_mut().enumerate() {
        *four = attributes.word(start + at * 4).to_ne_bytes();
    }
    let end = name.iter().position(|&byte| byte == 0);
    let (text, _) = name.split_at(end.ok_or(Errno::EINVAL)?);
    let fits = |byte: &u8| byte.is_ascii_alphanumeric() || b"_.".contains(byte);
    match text.iter().all(fits) {
        true => Ok(name),
        false => Err(Errno::EINVAL),
    }
}

/// Writes why a program is refused to the log that its loader asks for.
fn tell(attributes: &Attributes, text: &str) -> Result<()> {
    let (level, size) = (attributes.word(24), attributes.word(28) as usize);
    if level == 0 || size == 0 {
        return Ok(());
    }
    let length = text.len().min(size - 1);
    let buffer = attributes.long(32);
    uaccess::copy_to_user(buffer, &text.as_bytes()[..length])?;
    uaccess::copy_to_user(buffer + length as u64, &[0])?;
    match length == text.len() {
        true => Ok(()),
        false => Err(Errno::ENOSPC),
    }
}

/// A new descriptor of `filter`, which `execve` closes.
fn descriptor(filter: Arc<Filter>) -> Result {
    let file = OpenFile::anonymous(Arc::new(ProgramFile(filter)), OpenFlags::O_RDWR)?;
    let fd = process::install(file, true)?;
    Ok(fd as u64)
}

fn file(fd: u32) -> Result<Arc<OpenFile>> {
    process::file(fd as i32)
}

/// The program that `fd` is of; `EINVAL` if it is something else.
fn program(fd: u32) -> Result<Arc<Filter>> {
    let file = file(fd)?.ops_as::<ProgramFile>().ok_or(Errno::EINVAL)?;
    Ok(file.0.clone())
}

fn attach(attributes: &Attributes) -> Result {
    let (kind, flags) = (attributes.word(8), attributes.word(12));
    attributes.end_at(32)?;
    let hook = hook(kind)?;
    if attributes.word(20) != 0 {
        return Err(Errno::EINVAL);
    }
    let sharing = Sharing::from_flags(flags & !REPLACE)?;
    let filter = program(attributes.word(4))?;
    if !capable(Capability::NetAdmin) || !filter.program.fits(hook) {
        return Err(Errno::EINVAL);
    }
    let group = file(attributes.word(0))?;
    cgroup::change_filters(group.path(), |_, _| Ok(()))?;
    let old = match flags & REPLACE != 0 {
        true if sharing != Sharing::Several => return Err(Errno::EINVAL),
        true => Some(program(attributes.word(16))?),
        false => None,
    };
    cgroup::change_filters(group.path(), |tree, id| {
        tree.attach_filter(id, hook, filter, old.as_ref(), sharing, attributes.long(24))?;
        cgroup::refresh(tree, id, hook);
        Ok(())
    })?;
    Ok(0)
}

fn detach(attributes: &Attributes) -> Result {
    attributes.end_at(32)?;
    let hook = hook(attributes.word(8))?;
    if attributes.word(12) != 0 || attributes.word(20) != 0 {
        return Err(Errno::EINVAL);
    }
    let group = file(attributes.word(0))?;
    let filter = program(attributes.word(4)).ok();
    cgroup::change_filters(group.path(), |tree, id| {
        tree.detach_filter(id, hook, filter.as_ref(), attributes.long(24))?;
        cgroup::refresh(tree, id, hook);
        Ok(())
    })?;
    Ok(0)
}

fn query(attributes: &Attributes) -> Result {
    if !capable(Capability::NetAdmin) {
        return Err(Errno::EPERM);
    }
    attributes.end_at(64)?;
    let (flags, room) = (attributes.word(8), attributes.word(24) as usize);
    let effective = flags & EFFECTIVE != 0;
    let each = attributes.long(32);
    let hook = hook(attributes.word(4))?;
    if flags & !EFFECTIVE != 0 || effective && each != 0 {
        return Err(Errno::EINVAL);
    }
    let group = file(attributes.word(0))?;
    let (filters, flags, revision) = cgroup::change_filters(group.path(), |tree, id| {
        let own = tree.filters(id, hook)?;
        Ok(match effective {
            true => (tree.effective_filters(id, hook), 0, 0),
            false => (own.filters, own.sharing.flags(), own.revision),
        })
    })?;
    attributes.put(12, flags)?;
    attributes.put(24, filters.len() as u32)?;
    attributes.put(56, revision as u32)?;
    attributes.put(60, (revision >> 32) as u32)?;
    let ids = attributes.long(16);
    if room == 0 || ids == 0 {
        return Ok(0);
    }
    for (at, filter) in filters.iter().take(room).enumerate() {
        uaccess::write(ids + at as u64 * 4, &filter.id)?;
        if each != 0 {
            uaccess::write(each + at as u64 * 4, &flags)?;
        }
    }
    match filters.len() > room {
        true => Err(Errno::ENOSPC),
        false => Ok(0),
    }
}

fn next_id(attributes: &Attributes) -> Result {
    attributes.end_at(8)?;
    process::require(Capability::SysAdmin)?;
    let from = attributes.word(0).checked_add(1).ok_or(Errno::EINVAL)?;
    let next = {
        let loaded = LOADED.lock();
        let mut after = loaded.programs.range(from..);
        after
            .find(|(_, filter)| filter.strong_count() > 0)
            .map(|(&id, _)| id)
    };
    attributes.put(4, next.ok_or(Errno::ENOENT)?)?;
    Ok(0)
}

fn by_id(attributes: &Attributes) -> Result {
    attributes.end_at(4)?;
    process::require(Capability::SysAdmin)?;
    let filter = {
        let loaded = LOADED.lock();
        let filter = loaded.programs.get(&attributes.word(0));
        filter.and_then(Weak::upgrade)
    };
    descriptor(filter.ok_or(Errno::ENOENT)?)
}

/// `BPF_OBJ_GET_INFO_BY_FD` of a program. Its tag, a hash of it, is zero.
fn info(attributes: &Attributes) -> Result {
    attributes.end_at(16)?;
    if let Some(map) = file(attributes.word(0))?.ops_as::<maps::Table>() {
        return map.info(attributes);
    }
    if let Some(link) = file(attributes.word(0))?.ops_as::<links::Link>() {
        return link.info(attributes);
    }
    let filter = program(attributes.word(0))?;
    let asked = Fields::<INFO_WORDS>::read(attributes.long(8), attributes.word(4))?;
    let mut words = asked.words;
    let mut set = |at: usize, value: u32| words[at / 4] = value;
    // How much there is of what it has not: machine code and its symbols,
    // descriptions of its functions and lines, and tags of its parts.
    for count in [16, 20, 52, 104, 108, 144, 148, 168, 180] {
        set(count, 0);
    }
    set(0, program_type(&filter.program));
    let maps = filter.program.maps();
    set(52, maps.len() as u32);
    for (i, map) in maps.iter().take(asked.word(52) as usize).enumerate() {
        uaccess::write(asked.long(56) + i as u64 * 4, &map.id())?;
    }
    set(4, filter.id);
    set(40, filter.loaded as u32);
    set(44, (filter.loaded >> 32) as u32);
    set(48, process::cred().user_ns.shown_uid(filter.uid));
    for (at, four) in filter.name.as_chunks().0.iter().enumerate() {
        set(64 + at * 4, u32::from_ne_bytes(*four));
    }
    let instructions = filter.program.instructions();
    if capable(Capability::Bpf) {
        let (room, to) = (asked.word(20) as usize, asked.long(32));
        let bytes: Vec<u8> = instructions.iter().flat_map(|one| one.encode()).collect();
        set(20, bytes.len() as u32);
        uaccess::copy_to_user(to, &bytes[..bytes.len().min(room)])?;
    }
    let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_ne_bytes()).collect();
    uaccess::copy_to_user(asked.address, &bytes[..asked.size])?;
    attributes.put(4, asked.size as u32)?;
    Ok(0)
}
