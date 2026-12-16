//! What `/proc/<pid>` says of an address space: its mappings, and how much
//! of them is in memory.

use alloc::{format, string::String, vec::Vec};
use core::fmt::Write;

use super::pid::{caller_root, path_name};
use crate::{
    mm::{
        user::{AddressSpace, Backing, Protection, Resident, Sharing, Traits, Usage, Vma, VmaName},
        VirtAddr, PAGE_SIZE,
    },
    process::Mm,
};

const fn kib(pages: u64) -> u64 {
    pages * PAGE_SIZE as u64 / 1024
}

/// Calls `f` with each mapping in order, letting go of the address space in
/// between: what changes meanwhile shows or not, as it comes.
fn for_each_mapping(mm: &Mm, mut f: impl FnMut(&AddressSpace, &Vma)) {
    let mut next = Some(VirtAddr::new(0));
    while let Some(at) = next {
        next = mm.with(|space| {
            let vma = space.mapping_from(at)?;
            f(space, vma);
            Some(vma.end)
        });
    }
}

/// The line that `maps` and `smaps` have for a mapping.
fn line(vma: &Vma, root: &vfs::Path) -> String {
    let flag = |right: Protection, letter: char| match vma.protection.contains(right) {
        true => letter,
        false => '-',
    };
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
        None => (0, vfs::Dev::default(), 0),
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
    let mut line = format!(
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
        line.push_str(&String::from_utf8_lossy(&name));
    }
    line.push('\n');
    line
}

/// `/proc/<pid>/maps`.
pub(super) fn maps(mm: &Mm) -> String {
    let root = caller_root();
    let mut out = String::new();
    for_each_mapping(mm, |_, vma| out.push_str(&line(vma, &root)));
    out
}

/// `/proc/<pid>/smaps`.
pub(super) fn smaps(mm: &Mm) -> String {
    let root = caller_root();
    let mut out = String::new();
    for_each_mapping(mm, |space, vma| {
        out.push_str(&line(vma, &root));
        let page = PAGE_SIZE / 1024;
        let _ = write!(
            out,
            "Size:           {:8} kB\n\
             KernelPageSize: {page:8} kB\n\
             MMUPageSize:    {page:8} kB\n",
            kib(vma.pages()),
        );
        write_usage(&mut out, &space.usage(vma), false);
        let _ = write!(
            out,
            "THPeligible:    {:8}\n\
             VmFlags:{} \n",
            0,
            flags(vma),
        );
    });
    out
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

fn write_usage(out: &mut String, usage: &Usage, whole: bool) {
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
        "Swap:",
        "SwapPss:",
    ] {
        field(none, 0);
    }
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
        ("ac", !shared && may(Protection::WRITE)),
        ("wf", is(Traits::WIPE_ON_FORK)),
        ("dd", is(Traits::DONT_DUMP)),
        ("hg", is(Traits::HUGE)),
        ("nh", is(Traits::NO_HUGE)),
        ("mg", is(Traits::MERGEABLE)),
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
            };
            let program = space.image().exe.as_deref();
            for vma in space.vmas() {
                let pages = vma.pages();
                let writable = vma.protection.contains(Protection::WRITE);
                if vma.name == VmaName::Stack {
                    sizes.stack += pages;
                } else if vma.protection.contains(Protection::EXEC) && !writable {
                    let of_program = match &vma.backing {
                        Backing::Object { object, .. } => object
                            .file()
                            .zip(program)
                            .is_some_and(|(file, program)| file.same(program)),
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
            ("VmSwap:", 0),
            ("HugetlbPages:", 0),
        ] {
            let _ = writeln!(out, "{name}\t{:8} kB", kib(pages));
        }
        out
    }
}
