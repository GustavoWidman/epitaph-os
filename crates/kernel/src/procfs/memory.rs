//! What `/proc/<pid>` says of an address space: its mappings, and how much
//! of them is in memory.

use alloc::{format, string::String, vec::Vec};
use core::fmt::Write;

use abi::{Errno, Pod, ProcmapQuery};

use super::{
    pid::{caller_root, path_name},
    text::{Lines, LINE, USAGE},
};
use crate::{
    arch::{CurrentArch, User},
    fs::text::Place,
    mm::{
        user::{AddressSpace, Backing, Protection, Resident, Sharing, Traits, Usage, Vma, VmaName},
        VirtAddr, PAGE_SIZE,
    },
    process::Mm,
    uaccess,
};

const fn kib(pages: u64) -> u64 {
    pages * PAGE_SIZE as u64 / 1024
}

/// Calls `f` with each mapping in order, letting go of the address space in
/// between: what changes meanwhile shows or not, as it comes.
fn for_each_mapping(mm: &Mm, mut f: impl FnMut(&AddressSpace, &Vma)) {
    let mut next = Some(VirtAddr::new(0));
    while let Some(at) = next {
        next = mapping_after(mm, at, |space, vma| {
            f(space, vma);
            vma.end
        });
    }
}

/// What `f` makes of the first mapping that ends after `at`.
fn mapping_after<T>(mm: &Mm, at: VirtAddr, f: impl FnOnce(&AddressSpace, &Vma) -> T) -> Option<T> {
    mm.with(|space| {
        let vma = space.mapping_from(at)?;
        // A translator is no part of its program.
        let is_shown = !space.layout().is_of_translator(vma.start.as_u64());
        is_shown.then(|| f(space, vma))
    })
}

/// The offset of a mapping that has no file. One of a file that went with the
/// last kernel keeps its own, as whoever looks for symbols counts with it.
fn offset_without_file(vma: &Vma) -> u64 {
    match (&vma.backing, &vma.name) {
        (Backing::Object { object, first_page }, VmaName::Path(_)) if object.kept().is_some() => {
            first_page * PAGE_SIZE as u64
        }
        _ => 0,
    }
}

/// The offset, device, inode number and name that a mapping is listed with.
fn describe(vma: &Vma, root: &vfs::Path) -> (u64, vfs::Dev, u64, Vec<u8>) {
    let file = match &vma.backing {
        Backing::Object { object, first_page } => object.file().map(|file| (file, *first_page)),
        Backing::Anonymous => None,
    };
    let (offset, dev, ino) = match file {
        Some((file, first_page)) => {
            let stat = file.stat();
            let dev = vfs::Dev::decode(stat.dev);
            (first_page * PAGE_SIZE as u64, dev, stat.ino)
        }
        None => (offset_without_file(vma), vfs::Dev::default(), 0),
    };
    let name = match (&vma.name, file) {
        (_, Some((file, _))) => path_name(file, root),
        (VmaName::Path(name), None) => name.to_vec(),
        (VmaName::Heap, None) => b"[heap]".to_vec(),
        (VmaName::Stack, None) => b"[stack]".to_vec(),
        (VmaName::Vdso, None) => b"[vdso]".to_vec(),
        (VmaName::Vvar, None) => b"[vvar]".to_vec(),
        (VmaName::Anonymous | VmaName::Segment(_), None) => Vec::new(),
    };
    (offset, dev, ino, name)
}

/// `PROCMAP_QUERY` on `maps`: what it says about the mapping at an address.
pub(super) fn query(mm: &Mm, arg: u64) -> vfs::Result<u64> {
    /// Readable, writable, executable and shared, which a mapping has and a
    /// query may ask for.
    const RIGHTS: u64 = 15;
    /// Takes the first one after the address if there is none at it.
    const NEXT: u64 = 16;
    /// Takes only one of a file.
    const FILE: u64 = 32;
    /// The size of the structure up to the address, the least there is.
    const LEAST: usize = 24;
    let size = uaccess::read::<u64>(arg)? as usize;
    if size > PAGE_SIZE {
        return Err(Errno::E2BIG);
    }
    if size < LEAST {
        return Err(Errno::EINVAL);
    }
    let mut query = uaccess::read_sized::<ProcmapQuery>(arg, size)?;
    let flags = query.query_flags;
    if flags & !(RIGHTS | NEXT | FILE) != 0
        || (query.vma_name_size == 0) != (query.vma_name_addr == 0)
        || (query.build_id_size == 0) != (query.build_id_addr == 0)
    {
        return Err(Errno::EINVAL);
    }
    let root = caller_root();
    let mut at = VirtAddr::new(query.query_addr);
    let (mut name, inode) = mm.with(|space| loop {
        let vma = space.mapping_from(at).ok_or(Errno::ENOENT)?;
        let rights = u64::from(vma.protection.contains(Protection::READ))
            | (u64::from(vma.protection.contains(Protection::WRITE)) << 1)
            | (u64::from(vma.protection.contains(Protection::EXEC)) << 2)
            | (u64::from(vma.sharing == Sharing::Shared) << 3);
        let inode = match &vma.backing {
            Backing::Object { object, .. } => object.inode(),
            Backing::Anonymous => None,
        };
        if flags & NEXT == 0 && vma.start > at {
            return Err(Errno::ENOENT);
        }
        if flags & RIGHTS & !rights != 0 || (flags & FILE != 0 && inode.is_none()) {
            if flags & NEXT == 0 {
                return Err(Errno::ENOENT);
            }
            at = vma.end;
            continue;
        }
        let (offset, dev, ino, name) = describe(vma, &root);
        query.vma_start = vma.start.as_u64();
        query.vma_end = vma.end.as_u64();
        query.vma_page_size = PAGE_SIZE as u64;
        query.vma_flags = rights;
        query.vma_offset = offset;
        query.dev_major = dev.major;
        query.dev_minor = dev.minor;
        query.inode = ino;
        return Ok((name, inode.cloned()));
    })?;
    if query.vma_name_size != 0 && !name.is_empty() {
        name.push(0);
        if name.len() > query.vma_name_size.min(4096) as usize {
            return Err(Errno::ENAMETOOLONG);
        }
    } else {
        name.clear();
    }
    query.vma_name_size = name.len() as u32;
    // Reading a note or touching the caller's buffers can fault or sleep.
    let mut id = Vec::new();
    if query.build_id_size != 0 {
        id = inode
            .as_deref()
            .and_then(crate::exec::build_id)
            .unwrap_or_default();
        if id.len() > query.build_id_size as usize {
            return Err(Errno::ENAMETOOLONG);
        }
    }
    query.build_id_size = id.len() as u32;
    if !name.is_empty() {
        uaccess::copy_to_user(query.vma_name_addr, &name)?;
    }
    if !id.is_empty() {
        uaccess::copy_to_user(query.build_id_addr, &id)?;
    }
    let bytes = query.as_bytes();
    uaccess::copy_to_user(arg, &bytes[..size.min(bytes.len())])?;
    Ok(0)
}

/// The line that `maps` and `smaps` have for a mapping.
fn line(vma: &Vma, root: &vfs::Path) -> Lines {
    let flag = |right: Protection, letter: char| match vma.protection.contains(right) {
        true => letter,
        false => '-',
    };
    let (offset, dev, ino, name) = describe(vma, root);
    let mut line = Lines::default();
    let _ = write!(
        line,
        "{:08x}-{:08x} {}{}{}{} {offset:08x} {:02x}:{:02x} {ino}",
        vma.start.as_u64(),
        vma.end.as_u64(),
        flag(Protection::READ, 'r'),
        flag(Protection::WRITE, 'w'),
        flag(Protection::EXEC, 'x'),
        match vma.sharing {
            Sharing::Shared => 's',
            Sharing::Private => 'p',
        },
        dev.major,
        dev.minor,
    );
    if !name.is_empty() {
        let _ = write!(line, "{:1$}", "", 73usize.saturating_sub(line.len()));
        line.push_name(&name, LINE);
    }
    line.push("\n");
    line
}

/// What `/proc/<pid>/maps`, or `smaps` if it is `detailed`, says about the
/// first mapping that ends after `at`, and where that one ends. The files go
/// on from there, so what changes while they are read shows or not, as it
/// comes.
pub(super) fn piece(
    mm: &Mm,
    at: u64,
    detailed: bool,
    root: &vfs::Path,
) -> Result<Option<(Vec<u8>, Place)>, Errno> {
    let piece = mapping_after(mm, VirtAddr::new(at), |space, vma| {
        let mut out = line(vma, root);
        if detailed {
            write_details(&mut out, vma.pages(), &space.usage(vma), &flags(vma));
        }
        Ok((out.into_bytes()?, Place::from(vma.end.as_u64())))
    });
    match piece {
        Some(piece) => piece.map(Some),
        None => vsyscall_piece(mm, at, detailed),
    }
}

/// The page that a program may jump into past the end of its addresses, which
/// is no mapping of any program and comes after them all.
fn vsyscall_piece(mm: &Mm, at: u64, detailed: bool) -> Result<Option<(Vec<u8>, Place)>, Errno> {
    let Some(start) = CurrentArch::vsyscall_page().filter(|&page| at <= page) else {
        return Ok(None);
    };
    if mm.with(|space| space.layout().has_translator) {
        return Ok(None);
    }
    let end = start + PAGE_SIZE as u64;
    let mut out = Lines::default();
    let _ = write!(out, "{start:08x}-{end:08x} --xp 00000000 00:00 0");
    let _ = writeln!(
        out,
        "{:1$}[vsyscall]",
        "",
        73usize.saturating_sub(out.len())
    );
    if detailed {
        write_details(&mut out, 1, &Usage::default(), " ex");
    }
    Ok(Some((out.into_bytes()?, Place::from(end))))
}

/// What `smaps` says after its line about a mapping of so many `pages`.
fn write_details(out: &mut Lines, pages: u64, usage: &Usage, flags: &str) {
    let page = PAGE_SIZE / 1024;
    let _ = write!(
        out,
        "Size:           {:8} kB\n\
         KernelPageSize: {page:8} kB\n\
         MMUPageSize:    {page:8} kB\n",
        kib(pages),
    );
    write_usage(out, usage, false);
    let _ = write!(
        out,
        "THPeligible:    {:8}\n\
         VmFlags:{flags} \n",
        0,
    );
}

/// `/proc/<pid>/numa_maps` of a thread whose memory policy reads `policy`:
/// how much of the first mapping that ends after `at` the only node has, and
/// where that one ends.
pub(super) fn numa_piece(
    mm: &Mm,
    at: u64,
    policy: &str,
    root: &vfs::Path,
) -> Result<Option<(Vec<u8>, Place)>, Errno> {
    mapping_after(mm, VirtAddr::new(at), |space, vma| {
        let mut line = Lines::default();
        let _ = write!(line, "{:08x} {policy}", vma.start.as_u64());
        match vma.name {
            VmaName::Heap => line.push(" heap"),
            VmaName::Stack => line.push(" stack"),
            _ => {
                let (.., name) = describe(vma, root);
                if name.starts_with(b"/") {
                    line.push(" file=");
                    line.push_name(&name, USAGE);
                }
            }
        }
        // What the kernel itself lends a program is on no node.
        let usage = match vma.name {
            VmaName::Vdso | VmaName::Vvar => Usage::default(),
            _ => space.usage(vma),
        };
        line.push(&pages_text(&usage));
        line.push("\n");
        Ok((line.into_bytes()?, Place::from(vma.end.as_u64())))
    })
    .transpose()
}

/// What a line of `numa_maps` says of the pages in memory.
fn pages_text(usage: &Usage) -> String {
    let (all, anonymous, dirty) = (
        usage.resident().pages,
        usage.anonymous.pages,
        usage.dirty.pages,
    );
    let mut text = String::new();
    if all == 0 {
        return text;
    }
    for (name, count, shown) in [
        ("anon", anonymous, anonymous != 0),
        ("dirty", dirty, dirty != 0),
        ("mapped", all, all != anonymous && all != dirty),
        ("mapmax", usage.most_mappings, usage.most_mappings > 1),
        ("N0", all, true),
        ("kernelpagesize_kB", kib(1), true),
    ] {
        if shown {
            let _ = write!(text, " {name}={count}");
        }
    }
    text
}

/// `/proc/<pid>/smaps_rollup`: the sum over all mappings.
pub(super) fn smaps_rollup(mm: &Mm) -> String {
    let (mut start, mut end) = (None, 0);
    let mut all = Usage::default();
    for_each_mapping(mm, |space, vma| {
        start.get_or_insert(vma.start.as_u64());
        end = vma.end.as_u64();
        all += space.usage(vma);
    });
    let start = start.unwrap_or(0);
    let mut out = format!("{start:08x}-{end:08x} ---p 00000000 00:00 0");
    let _ = writeln!(out, "{:1$}[rollup]", "", 73usize.saturating_sub(out.len()));
    write_usage(&mut out, &all, true);
    out
}

fn write_usage(out: &mut impl Write, usage: &Usage, whole: bool) {
    let resident = usage.resident();
    let mut field = |name: &str, kib: u64| {
        let _ = writeln!(out, "{name:<15} {kib:8} kB");
    };
    field("Rss:", kib(resident.pages));
    field("Pss:", resident.kib());
    field("Pss_Dirty:", usage.dirty.kib());
    if whole {
        field("Pss_Anon:", usage.anonymous.kib());
        field("Pss_File:", usage.file.kib());
        field("Pss_Shmem:", usage.shared.kib());
    }
    field("Shared_Clean:", kib(usage.shared_clean));
    field("Shared_Dirty:", kib(usage.shared_dirty));
    field("Private_Clean:", kib(usage.private_clean));
    field("Private_Dirty:", kib(usage.private_dirty));
    field("Referenced:", kib(resident.pages));
    field("Anonymous:", kib(usage.anonymous.pages));
    for none in [
        "KSM:",
        "LazyFree:",
        "AnonHugePages:",
        "ShmemPmdMapped:",
        "FilePmdMapped:",
        "Shared_Hugetlb:",
        "Private_Hugetlb:",
    ] {
        field(none, 0);
    }
    field("Swap:", kib(usage.swap));
    field("SwapPss:", usage.swap_pss / 1024);
    field("Locked:", usage.locked.kib());
}

/// The two letters `smaps` has for each property of a mapping, in the order
/// of Linux's `VM_*` bits.
fn flags(vma: &Vma) -> String {
    let may = |right| vma.protection.contains(right);
    let is = |trait_| vma.traits.contains(trait_);
    let shared = vma.sharing == Sharing::Shared;
    let may_write = !shared || vma.writable();
    [
        ("rd", may(Protection::READ)),
        ("wr", may(Protection::WRITE)),
        ("ex", may(Protection::EXEC)),
        ("sh", shared && may_write),
        ("mr", true),
        ("mw", may_write),
        ("me", true),
        ("ms", shared),
        ("gd", is(Traits::GROWS_DOWN)),
        ("lo", is(Traits::LOCKED)),
        ("sr", is(Traits::SEQUENTIAL)),
        ("rr", is(Traits::RANDOM)),
        ("dc", is(Traits::DONT_FORK)),
        ("lf", is(Traits::ON_FAULT)),
        (
            "ac",
            !shared && may(Protection::WRITE) && !is(Traits::NO_RESERVE),
        ),
        ("nr", is(Traits::NO_RESERVE)),
        ("wf", is(Traits::WIPE_ON_FORK)),
        ("dd", is(Traits::DONT_DUMP)),
        ("hg", is(Traits::HUGE)),
        ("nh", is(Traits::NO_HUGE)),
        ("dp", is(Traits::DROPPABLE)),
        ("sl", is(Traits::SEALED)),
    ]
    .into_iter()
    .filter(|(_, set)| *set)
    .fold(String::new(), |mut all, (letters, _)| {
        all.push(' ');
        all.push_str(letters);
        all
    })
}

/// How large an address space is, in pages.
#[derive(Default)]
pub(super) struct Sizes {
    pub mapped: u64,
    most_mapped: u64,
    locked: u64,
    resident: Resident,
    most_resident: u64,
    /// Private memory that can change, without the stack.
    data: u64,
    stack: u64,
    /// The program's own code, and that of its libraries.
    code: u64,
    libraries: u64,
    tables: u64,
    swapped: u64,
}

impl Sizes {
    pub fn of(mm: &Mm) -> Sizes {
        mm.with(|space| {
            let mut sizes = Sizes {
                mapped: space.mapped(),
                most_mapped: space.most_mapped(),
                locked: space.locked() / PAGE_SIZE as u64,
                resident: space.resident(),
                most_resident: space.most_resident(),
                data: 0,
                stack: 0,
                code: 0,
                libraries: 0,
                tables: space.table_pages(),
                swapped: space.swapped(),
            };
            let program = space.image().exe.as_deref();
            for vma in space.vmas() {
                let pages = vma.pages();
                let writable = vma.protection.contains(Protection::WRITE);
                if vma.name == VmaName::Stack {
                    sizes.stack += pages;
                } else if vma.protection.contains(Protection::EXEC) && !writable {
                    let of_program = match &vma.backing {
                        Backing::Object { object, .. } => match (object.file(), program) {
                            (Some(file), Some(program)) => file.same(program),
                            // Both went with the last kernel.
                            (None, None) => object
                                .kept()
                                .is_some_and(|kept| kept.is_file(&space.image().last_name)),
                            _ => false,
                        },
                        Backing::Anonymous => false,
                    };
                    match of_program {
                        true => sizes.code += pages,
                        false => sizes.libraries += pages,
                    }
                } else if vma.is_data() {
                    sizes.data += pages;
                }
            }
            sizes
        })
    }

    pub fn resident(&self) -> u64 {
        self.resident.total()
    }

    /// `/proc/<pid>/statm`.
    pub fn statm(&self) -> String {
        format!(
            "{} {} {} {} 0 {} 0\n",
            self.mapped,
            self.resident(),
            self.resident.file + self.resident.shared,
            self.code,
            self.data + self.stack,
        )
    }

    /// The lines of `/proc/<pid>/status`.
    pub fn status(&self) -> String {
        let mut out = String::new();
        for (name, pages) in [
            ("VmPeak:", self.most_mapped),
            ("VmSize:", self.mapped),
            ("VmLck:", self.locked),
            ("VmPin:", 0),
            ("VmHWM:", self.most_resident),
            ("VmRSS:", self.resident()),
            ("RssAnon:", self.resident.anonymous),
            ("RssFile:", self.resident.file),
            ("RssShmem:", self.resident.shared),
            ("VmData:", self.data),
            ("VmStk:", self.stack),
            ("VmExe:", self.code),
            ("VmLib:", self.libraries),
            ("VmPTE:", self.tables),
            ("VmSwap:", self.swapped),
            ("HugetlbPages:", 0),
        ] {
            let _ = writeln!(out, "{name}\t{:8} kB", kib(pages));
        }
        out
    }
}
