//! The memory of a program in the form that the next kernel reads. The pages
//! stay where they are. The record names those that are the program's alone,
//! and of each file that it maps all pages that a mapping covers, as the next
//! kernel has no file to read them from.

use alloc::{sync::Arc, vec::Vec};

use abi::Errno;
use handover::{
    parts::{Contents, Mapping, Marks, Name, Object, Owner, Protection as Rights, Space},
    sort_by_key, Bytes,
};
use vfs::{ahead::Nearby, Path};

use super::{
    layout::Layout,
    object::{is_guard, zero_page, SharedAnonymous},
    AddressSpace, Backing, Fault, Image, MemoryObject, Sharing, Traits, Vma, VmaName,
};
use crate::{
    kexec::{
        kept::{Kept, Page},
        memory::{bytes_of, list_of, make_room, push},
        programs::refused,
    },
    mm::{
        frame,
        paging::{self, Entry, TABLE_SPAN},
        PhysAddr, VirtAddr, PAGE_SIZE, USER_END,
    },
    process::Mm,
    sched::reschedule_if_needed,
    vdso,
};

const PAGE: u64 = PAGE_SIZE as u64;
/// The pages that one last-level table has.
const IN_TABLE: usize = (TABLE_SPAN / PAGE) as usize;

/// The objects that mappings show. Each has its place in the list, counted
/// from 1, for its number.
#[derive(Default)]
pub struct Objects {
    all: Vec<Object>,
    /// [`MemoryObject::serial`] of each, in rising order.
    serials: Vec<u64>,
}

impl Objects {
    pub fn into_all(self) -> Vec<Object> {
        self.all
    }

    fn number_of(&self, object: &dyn MemoryObject) -> Option<u32> {
        let at = self.serials.binary_search(&object.serial()).ok()?;
        Some(self.all[at].number)
    }
}

/// The pages of an object that one mapping covers.
struct Covered {
    object: Arc<dyn MemoryObject>,
    first: u64,
    end: u64,
}

impl Covered {
    fn by(vma: &Vma) -> Option<Self> {
        match &vma.backing {
            Backing::Anonymous => None,
            Backing::Object { object, first_page } => Some(Self {
                object: object.clone(),
                first: *first_page,
                end: first_page + vma.pages(),
            }),
        }
    }
}

/// Brings all pages that the mappings of all `spaces` cover of a file into
/// memory, and keeps them, and those of memory that they share. The names of
/// files are as seen from `top`.
pub fn objects(spaces: &[Arc<Mm>], top: &Path, kept: &mut Kept) -> Result<Objects, Errno> {
    let mut objects = Objects::default();
    let covered = covered(spaces)?;
    let is_same = |one: &Covered, next: &Covered| one.object.serial() == next.object.serial();
    for same in covered.chunk_by(is_same) {
        let object = &*same[0].object;
        let number = objects.all.len() as u32 + 1;
        let (contents, len) = contents_of(object, top)?;
        let owner = Owner::Object(number);
        // A mapping of memory may get longer than it is.
        let same = match object.memory() {
            Some(memory) => {
                keep_memory(memory, &owner, kept)?;
                &[]
            }
            None => same,
        };
        let mut next = 0;
        for Covered { first, end, .. } in same {
            for index in next.max(*first)..len.div_ceil(PAGE).min(*end) {
                if let Some(frame) = bring(object, index)? {
                    let added = kept.add(&owner, index, Page::Frame(frame), false);
                    frame::put_frames(frame);
                    added?;
                }
                reschedule_if_needed();
            }
            next = next.max(*end);
        }
        push(
            &mut objects.all,
            Object {
                number,
                contents,
                len,
            },
        )?;
        push(&mut objects.serials, object.serial())?;
    }
    Ok(objects)
}

/// Keeps all pages that `memory` has.
fn keep_memory(memory: &SharedAnonymous, owner: &Owner, kept: &mut Kept) -> Result<(), Errno> {
    for first in (0..memory.pages()).step_by(IN_TABLE) {
        kept.make_room(owner, IN_TABLE)?;
        let end = memory.pages().min(first + IN_TABLE as u64);
        let mut result = Ok(());
        memory.frames_in(first..end, &mut |index, frame| {
            if result.is_ok() {
                result = kept.add(owner, index, Page::Frame(frame), false);
            }
        });
        result?;
        reschedule_if_needed();
    }
    Ok(())
}

/// What each mapping covers, by object and then by page.
fn covered(spaces: &[Arc<Mm>]) -> Result<Vec<Covered>, Errno> {
    let mut all = Vec::new();
    for mm in spaces {
        make_room(&mut all, mm.with(|space| space.vmas.len()))?;
        mm.with(|space| {
            let mut covered = space.vmas().filter_map(Covered::by);
            covered.try_for_each(|covered| push(&mut all, covered))
        })?;
        reschedule_if_needed();
    }
    sort_by_key(&mut all, |covered: &Covered| {
        (covered.object.serial(), covered.first)
    });
    Ok(all)
}

fn contents_of(object: &dyn MemoryObject, top: &Path) -> Result<(Contents, u64), Errno> {
    if let Some((version, len)) = vdso::recorded(object.serial()) {
        return Ok((Contents::Vdso(version), len));
    }
    if let Some(memory) = object.memory() {
        let contents = Contents::Memory(memory.writable());
        return Ok((contents, memory.pages() * PAGE));
    }
    if let Some(kept) = object.kept() {
        return Ok((kept.contents().clone(), kept.bytes()));
    }
    match (object.file(), object.inode()) {
        (Some(file), Some(inode)) => {
            let name = Bytes(file.name_from(top));
            Ok((Contents::File(name), inode.metadata().size))
        }
        _ => Err(refused(&"a mapping of what is no file")),
    }
}

/// Page `index` with a reference for the caller, or `None` for one of zeroes
/// that the object does not have.
fn bring(object: &dyn MemoryObject, index: u64) -> Result<Option<PhysAddr>, Errno> {
    loop {
        let why = match object.frame(index, false) {
            Ok(frame) if frame == zero_page() => return Ok(None),
            Ok(frame) => return Ok(Some(frame)),
            Err(Fault::Missing) => match object.load(index, Nearby::Following) {
                Ok(()) => continue,
                Err(why) => why,
            },
            Err(why) => why,
        };
        return Err(match why {
            Fault::OutOfMemory => Errno::ENOMEM,
            Fault::Unmapped | Fault::Forbidden | Fault::Bus | Fault::Missing => {
                refused(&"a page of a file that cannot be read")
            }
        });
    }
}

/// The address space of `mm` with the number `number`, but for what `mm` says
/// of it besides, which is 0 here. Keeps the pages that are its own.
pub fn space(
    mm: &Mm,
    number: u32,
    objects: &Objects,
    top: &Path,
    kept: &mut Kept,
) -> Result<Space, Errno> {
    let (exe, last_name) = mm.with(|space| {
        let Image { exe, last_name, .. } = &space.image;
        (exe.clone(), last_name.clone())
    });
    let executable = exe.map_or(last_name, |exe| exe.name_from(top));
    let mut mappings = list_of(mm.with(|space| space.vmas.len()))?;
    let space = mm.with(|space| {
        for vma in space.vmas() {
            push(&mut mappings, mapping(vma, objects)?)?;
        }
        space.recorded(number, Bytes(executable), mappings)
    })?;
    let owner = Owner::Space(number);
    let mut at = 0;
    while at < USER_END {
        kept.make_room(&owner, IN_TABLE)?;
        at = mm.with(|space| {
            let mut last = None;
            space.look_at_table(at, |entry| {
                let vma = vma_of(space, &mut last, &entry)?;
                keep(vma, entry, &owner, objects, kept)
            })
        })?;
        reschedule_if_needed();
    }
    Ok(space)
}

/// Fails if a frame that `mm` has in place is not `marked`, by its number.
/// That finds a kind of page that [`space`] does not know to be one.
pub fn check(mm: &Mm, marked: impl Fn(u64) -> bool) -> Result<(), Errno> {
    let mut at = 0;
    while at < USER_END {
        at = mm.with(|space| {
            space.look_at_table(at, |entry| match entry {
                // It went there after its frame was kept.
                Entry::Swapped(_) => Ok(()),
                Entry::Page(leaf) => {
                    let frame = leaf.frame();
                    let is_special = is_guard(frame) || frame == zero_page();
                    match is_special || marked(frame.pfn() as u64) {
                        true => Ok(()),
                        false => Err(refused(&format_args!(
                            "nobody keeps the page at {:#x}",
                            leaf.virt.as_u64()
                        ))),
                    }
                }
            })
        })?;
        reschedule_if_needed();
    }
    Ok(())
}

/// The mapping that `entry` is in, which is often that of the `last` one.
fn vma_of<'a>(
    space: &'a AddressSpace,
    last: &mut Option<&'a Vma>,
    entry: &Entry<'_>,
) -> Result<&'a Vma, Errno> {
    let virt = match entry {
        Entry::Page(leaf) => leaf.virt,
        Entry::Swapped(swapped) => swapped.virt,
    };
    if last.is_none_or(|vma| virt >= vma.end) {
        *last = space.vma_at(virt);
    }
    last.ok_or_else(|| refused(&"a page that no mapping covers"))
}

/// Keeps the page of `entry` in `vma` if it is the program's alone.
fn keep(
    vma: &Vma,
    entry: Entry<'_>,
    owner: &Owner,
    objects: &Objects,
    kept: &mut Kept,
) -> Result<(), Errno> {
    let leaf = match entry {
        Entry::Page(leaf) => leaf,
        Entry::Swapped(_) => {
            refused(&"a page in swap");
            return Err(Errno::EBUSY);
        }
    };
    let (virt, frame) = (leaf.virt.as_u64(), leaf.frame());
    if frame == zero_page() {
        return Ok(());
    }
    let what = match is_guard(frame) {
        true => Page::Guard,
        // What `kept` has of it is of another address space.
        false if frame::page_info(frame).refcount() > 1 => Page::Copied(frame),
        false => Page::Frame(frame),
    };
    match &vma.backing {
        Backing::Anonymous => {}
        Backing::Object { object, first_page } => {
            let number = objects.number_of(&**object).ok_or(Errno::EAGAIN)?;
            let index = first_page + (virt - vma.start.as_u64()) / PAGE;
            let of_object = kept.frame_of(&Owner::Object(number), index);
            if of_object == Some(frame.pfn() as u64) {
                return Ok(());
            }
        }
    }
    kept.add(owner, virt / PAGE, what, virt == vma.start.as_u64())
}

impl AddressSpace {
    /// Has `look` see each page, in place or in swap, of the first last-level
    /// table that has any from `at` on. Returns where the next one begins.
    fn look_at_table(
        &self,
        at: u64,
        mut look: impl FnMut(Entry<'_>) -> Result<(), Errno>,
    ) -> Result<u64, Errno> {
        let root = self.root.table();
        let Some(first) = paging::first_table(root, at..USER_END) else {
            return Ok(USER_END);
        };
        let end = (first.as_u64() / TABLE_SPAN + 1) * TABLE_SPAN;
        let end = end.min(USER_END);
        let mut result = Ok(());
        paging::entries(root, first, VirtAddr::new(end), |entry| {
            if result.is_ok() {
                result = look(entry);
            }
        });
        result.map(|()| end)
    }

    fn recorded(
        &self,
        number: u32,
        executable: Bytes,
        mappings: Vec<Mapping>,
    ) -> Result<Space, Errno> {
        // Without `..`, as whoever adds a field has to see to it here.
        let AddressSpace {
            layout,
            future,
            brk_start,
            brk,
            vdso,
            sigreturn,
            image,
            // They are in `mappings`, and their pages in runs.
            vmas: _,
            root: _,
            // The rest of it follows from those, as the gaps do.
            counts: _,
            gaps: _,
            // For a call that is under way, of which there is none.
            missing: _,
            pushed: _,
            remains: _,
            is_clear: _,
        } = self;
        let Layout {
            stack_top,
            below_strings,
            mmap_top,
            program,
            before_heap,
            // Nothing goes on that has one.
            translator: _,
            has_translator: _,
        } = *layout;
        let Image {
            // Its name is `executable`.
            exe: _,
            last_name: _,
            args,
            env,
            auxv,
        } = image;
        let address = |address: &Option<VirtAddr>| address.map_or(0, VirtAddr::as_u64);
        Ok(Space {
            number,
            executable,
            stack_top,
            below_strings,
            mmap_top,
            program,
            before_heap,
            heap_start: *brk_start,
            heap_end: *brk,
            vdso: address(vdso),
            sigreturn: address(sigreturn),
            arguments: [args.start, args.end],
            environment: [env.start, env.end],
            auxv: bytes_of(auxv)?,
            most_pages: [self.most_mapped(), self.most_resident()],
            future: marks_of(*future)?,
            dumpable: 0,
            dump_filter: 0,
            barriers: 0,
            mappings,
        })
    }
}

fn mapping(vma: &Vma, objects: &Objects) -> Result<Mapping, Errno> {
    // Without `..`, as whoever adds a field has to see to it here.
    let Vma {
        start,
        end,
        protection,
        sharing,
        backing,
        traits,
        name,
    } = vma;
    let is_shared = match (sharing, backing) {
        (Sharing::Private, _) => false,
        (Sharing::Shared, Backing::Object { object, .. }) if object.memory().is_some() => true,
        (Sharing::Shared, _) => return Err(refused(&"a shared mapping of a file")),
    };
    let (object, first_page) = match backing {
        Backing::Anonymous => (0, 0),
        Backing::Object { object, first_page } => {
            // One that is not there came after the objects were looked at.
            let number = objects.number_of(&**object).ok_or(Errno::EAGAIN)?;
            (number, *first_page)
        }
    };
    let name = match name {
        VmaName::Anonymous => Name::Nothing,
        VmaName::Heap => Name::Heap,
        VmaName::Stack => Name::Stack,
        VmaName::Vdso => Name::Vdso,
        VmaName::Vvar => Name::Vvar,
        VmaName::Path(path) => Name::Path(bytes_of(path)?),
        VmaName::Segment(_) => return Err(refused(&"a mapping of shmget")),
    };
    Ok(Mapping {
        start: start.as_u64(),
        end: end.as_u64(),
        protection: Rights(protection.to_prot().into()),
        marks: marks_of(*traits)?,
        object,
        is_shared,
        first_page,
        name,
    })
}

pub(super) const MARKS: [(Traits, Marks); 13] = [
    (Traits::DONT_FORK, Marks::DONT_FORK),
    (Traits::WIPE_ON_FORK, Marks::WIPE_ON_FORK),
    (Traits::DONT_DUMP, Marks::DONT_DUMP),
    (Traits::LOCKED, Marks::LOCKED),
    (Traits::ON_FAULT, Marks::ON_FAULT),
    (Traits::RANDOM, Marks::RANDOM),
    (Traits::SEQUENTIAL, Marks::SEQUENTIAL),
    (Traits::HUGE, Marks::HUGE),
    (Traits::NO_HUGE, Marks::NO_HUGE),
    (Traits::SEALED, Marks::SEALED),
    (Traits::DROPPABLE, Marks::DROPPABLE),
    (Traits::GROWS_DOWN, Marks::GROWS_DOWN),
    (Traits::NO_RESERVE, Marks::NO_RESERVE),
];

/// Fails for one that [`MARKS`] does not have, which a program would miss.
fn marks_of(traits: Traits) -> Result<Marks, Errno> {
    let mut left = traits;
    let mut marks = Marks::default();
    for (of_kernel, of_record) in MARKS {
        if traits.contains(of_kernel) {
            left = left.changed(Traits::NONE, of_kernel);
            marks = marks.with(of_record);
        }
    }
    match left == Traits::NONE {
        true => Ok(marks),
        false => Err(refused(
            &"a mark of a mapping that the record does not have",
        )),
    }
}
