//! The memory of a program in the form that the next kernel reads. The pages
//! stay where they are. The record names those that are the program's alone,
//! and says of each file that it maps where that is.

use alloc::{sync::Arc, vec::Vec};

use abi::{native::BLOCK, Errno};
use handover::{
    parts::{
        self, Contents, LentBlock, MappedFile, Mapping, Marks, Name, Object, Owner, Place,
        Protection as Rights, Space, To,
    },
    sort_by_key, Record,
};
use vfs::{OpenFile, Path};

use super::{
    layout::Layout,
    object::{is_guard, zero_page, SharedAnonymous},
    AddressSpace, Backing, Image, MemoryObject, Sharing, Traits, Vma, VmaName,
};
use crate::{
    fs::places::Places,
    ipc::record::Segments,
    kexec::{
        kept::{Kept, Page},
        memory::{bytes_of, list_of, make_room, push},
        programs::refused,
    },
    mm::{
        frame,
        paging::{self, Entry, Leaf, TABLE_SPAN},
        swap::record::Leaving as InSwap,
        PhysAddr, VirtAddr, PAGE_SIZE, USER_END,
    },
    native::{
        self,
        pool::{self, Pool},
        queue::Queue,
    },
    netdev::packet,
    process::{leave::shared::Shared, Mm},
    sched::reschedule_if_needed,
    uring, vdso,
};

const PAGE: u64 = PAGE_SIZE as u64;
/// The pages that one last-level table has.
const IN_TABLE: usize = (TABLE_SPAN / PAGE) as usize;

/// The objects that mappings show, by [`MemoryObject::serial`] in rising order.
/// A file that was mapped under two names, or in two [ways](Way), is there
/// twice.
pub struct Objects<'a> {
    known: Vec<Known>,
    files: &'a Shared<OpenFile>,
    segments: Segments,
}

struct Known {
    serial: u64,
    name: Option<Path>,
    way: Way,
    number: u32,
}

impl Known {
    fn is(&self, object: &dyn MemoryObject, way: &Way) -> bool {
        let is_named = match (&self.name, object.file()) {
            (Some(own), Some(name)) => own.same(name),
            (own, name) => own.is_none() && name.is_none(),
        };
        self.serial == object.serial() && self.way == *way && is_named
    }
}

/// How a mapping leads to its file.
#[derive(PartialEq, Eq)]
struct Way {
    /// The number of the open file that keeps its locks and its rights, if that
    /// is in the record.
    through: Option<u32>,
    takes_stores: bool,
}

impl<'a> Objects<'a> {
    fn new((files, segments): (&'a Shared<OpenFile>, Segments)) -> Self {
        Self {
            known: Vec::new(),
            files,
            segments,
        }
    }

    fn way(&self, object: &dyn MemoryObject, sharing: Sharing) -> Way {
        let file = object.open_file();
        let is_shared = sharing == Sharing::Shared;
        Way {
            through: file.and_then(|file| self.files.number_of(file).ok()),
            takes_stores: file.is_some() && is_shared && object.writable(),
        }
    }

    /// The number of a ring of `io_setup`, or of what an `io_uring` or a
    /// packet socket has its memory in.
    pub fn ring(&self, object: &dyn MemoryObject) -> Option<u32> {
        self.number_of(object, Sharing::Shared)
    }

    /// The number of what a mapping shows.
    fn number_of(&self, object: &dyn MemoryObject, sharing: Sharing) -> Option<u32> {
        let (serial, way) = (object.serial(), self.way(object, sharing));
        let first = self.known.partition_point(|known| known.serial < serial);
        let same = self.known[first..].iter();
        let mut same = same.take_while(|known| known.serial == serial);
        Some(same.find(|known| known.is(object, &way))?.number)
    }
}

impl Vma {
    /// The open file that it shows, if more of that has to go on than its place:
    /// others see what is stored here, or it has a lock, or it keeps the file
    /// from being run, or it shows what the file had before it was copied, or a
    /// server has it open.
    pub fn keeps_open(&self) -> Option<&Arc<OpenFile>> {
        let Backing::Object { object, .. } = &self.backing else {
            return None;
        };
        let file = object.open_file()?;
        let may_write = file.access().is_some_and(|access| access.writable());
        let is_shared = self.sharing == Sharing::Shared;
        let is_kept = is_shared || may_write || file.has_attachments();
        let is_other = file.maps_the_old() || file.view().is_some();
        (is_kept || is_other).then_some(file)
    }
}

/// The open files that the mappings of `spaces` [keep](Vma::keeps_open), many
/// of them more than once.
pub fn kept_open(spaces: &[Arc<Mm>]) -> Result<Vec<Arc<OpenFile>>, Errno> {
    let mut all = Vec::new();
    for mm in spaces {
        mm.with(|space| {
            let mut files = space.vmas().filter_map(Vma::keeps_open);
            files.try_for_each(|file| push(&mut all, file.clone()))
        })?;
        reschedule_if_needed();
    }
    Ok(all)
}

/// Adds to `record` what the mappings of all `spaces` show, and keeps the pages
/// of those that are no files. It has the open files with their queues and the
/// segments of `shmget` by then, which are `known` by these numbers. The queues
/// get the numbers of their memory.
pub fn objects<'a>(
    spaces: &[Arc<Mm>],
    known: (&'a Shared<OpenFile>, Segments),
    places: &mut Places<'_>,
    record: &mut Record,
    kept: &mut Kept,
) -> Result<Objects<'a>, Errno> {
    let pools = pools_of(known.0, record)?;
    let mut objects = Objects::new(known);
    for (object, sharing) in mapped(spaces, objects.files, &pools)? {
        let object = &*object;
        if objects.number_of(object, sharing).is_some() {
            continue;
        }
        let number = record.objects.last().map_or(0, |last| last.number) + 1;
        let owner = Owner::Object(number);
        let (contents, len) = if let Some(memory) = object.memory() {
            keep_memory(memory, &owner, kept)?;
            let contents = Contents::Memory(memory.writable());
            (contents, memory.pages() * PAGE)
        } else if let Some((version, len)) = vdso_of(object) {
            for index in 0..len.div_ceil(PAGE) {
                let frame = object.frame(index, false);
                let frame = frame.map_err(|_| refused(&"a vDSO that is not whole"))?;
                let added = kept.add(&owner, index, Page::Frame(frame), false);
                frame::put_frames(frame);
                added?;
            }
            (Contents::Vdso(version), len)
        } else if let Some(vdso) = object.copied_from() {
            // It came before this one.
            let number = objects.number_of(&**vdso, sharing).ok_or(Errno::EAGAIN)?;
            let (_, len) = vdso_of(&**vdso).ok_or(Errno::EINVAL)?;
            (Contents::VdsoInTime(number), len)
        } else if let Some(ring) = object.ring() {
            for index in 0..ring.len() {
                let page = Page::Frame(ring.frame(index));
                kept.add(&owner, index as u64, page, false)?;
            }
            (Contents::Ring, ring.len() as u64 * PAGE)
        } else if let Some(pool) = object.pool() {
            let serial = |(pool, _): &(Arc<Pool>, usize)| pool.serial();
            // Without its queue nobody has anything of it.
            if let Ok(at) = pools.binary_search_by_key(&pool.serial(), serial) {
                let own = &mut record.native_queues[pools[at].1];
                own.pool = number;
                keep_lent(pool, &own.lent, &owner, kept)?;
            }
            let contents = Contents::Pool(parts::Pool {
                revision: native::REVISION,
                block: BLOCK as u32,
            });
            (contents, pool.len() as u64)
        } else if let (Some(name), Some(_)) = (object.file(), object.open_file()) {
            (Contents::File(places.place(name)?), 0)
        } else {
            return Err(refused(&"a mapping of what is no file"));
        };
        let object_of_record = Object {
            number,
            contents,
            len,
        };
        push(&mut record.objects, object_of_record)?;
        let way = objects.way(object, sharing);
        if let Some(file) = way.through {
            let mapped = MappedFile {
                object: number,
                file,
                takes_stores: way.takes_stores,
            };
            push(&mut record.mapped_files, mapped)?;
        }
        let known = Known {
            serial: object.serial(),
            name: object.file().cloned(),
            way,
            number,
        };
        push(&mut objects.known, known)?;
        reschedule_if_needed();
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

/// The memory of the queues in `record` that `files` lead to, by
/// [`MemoryObject::serial`], and the place of each queue there.
fn pools_of(files: &Shared<OpenFile>, record: &Record) -> Result<Vec<(Arc<Pool>, usize)>, Errno> {
    let mut pools = Vec::new();
    for ((_, file), left) in files.all().zip(&record.files) {
        let (Some(queue), To::NativeQueue(number)) = (file.ops_as::<Queue>(), &left.to) else {
            continue;
        };
        let all = &record.native_queues;
        let at = all.binary_search_by_key(number, |own| own.number);
        push(
            &mut pools,
            (queue.pool().clone(), at.map_err(|_| Errno::EAGAIN)?),
        )?;
    }
    sort_by_key(&mut pools, |(pool, _)| pool.serial());
    Ok(pools)
}

/// Keeps the pages of the blocks of `pool` that are `lent`. Those of others
/// hold nothing that a program may read.
fn keep_lent(pool: &Pool, lent: &[LentBlock], owner: &Owner, kept: &mut Kept) -> Result<(), Errno> {
    for lent in lent {
        kept.make_room(owner, pool::PAGES as usize)?;
        let first = u64::from(lent.block) * pool::PAGES;
        let mut result = Ok(());
        pool.frames_in(first..first + pool::PAGES, &mut |index, frame| {
            if result.is_ok() {
                result = kept.add(owner, index, Page::Frame(frame), false);
            }
        });
        result?;
        reschedule_if_needed();
    }
    Ok(())
}

/// What a mapping shows, and whether others see what is stored there.
type Seen = (Arc<dyn MemoryObject>, Sharing);

/// What the mappings show, the rings of `io_setup`, the memory of the
/// `io_uring`s and packet sockets among `files` and the `pools`, whose programs
/// may have unmapped them, and the vDSO that a copy for time namespaces is of.
/// By [`MemoryObject::serial`], and many of them more than once.
fn mapped(
    spaces: &[Arc<Mm>],
    files: &Shared<OpenFile>,
    pools: &[(Arc<Pool>, usize)],
) -> Result<Vec<Seen>, Errno> {
    let mut all: Vec<Seen> = list_of(pools.len())?;
    for (pool, _) in pools {
        all.push((pool.clone(), Sharing::Shared));
    }
    for memory in files
        .all()
        .flat_map(|(_, file)| uring::record::memory_of(file).chain(packet::record::memory_of(file)))
    {
        push(&mut all, (memory, Sharing::Shared))?;
    }
    for mm in spaces {
        make_room(&mut all, mm.with(|space| space.vmas.len()))?;
        mm.with(|space| {
            space.vmas().try_for_each(|vma| {
                let Backing::Object { object, .. } = &vma.backing else {
                    return Ok(());
                };
                if let Some(vdso) = object.copied_from() {
                    push(&mut all, (vdso.clone(), vma.sharing))?;
                }
                push(&mut all, (object.clone(), vma.sharing))
            })
        })?;
        for (_, context) in mm.aio.all()? {
            push(&mut all, (context.ring().clone(), Sharing::Shared))?;
        }
        reschedule_if_needed();
    }
    sort_by_key(&mut all, |(object, _)| object.serial());
    Ok(all)
}

/// The version and the length of the vDSO, if `object` is one, this kernel's or
/// that of an earlier one.
fn vdso_of(object: &dyn MemoryObject) -> Option<(u32, u64)> {
    let earlier = || object.kept().map(|kept| (kept.version(), kept.bytes()));
    vdso::recorded(object.serial()).or_else(earlier)
}

/// The address space of `mm` with the number `number`, but for what `mm` says
/// of it besides, which is 0 here. Keeps the pages that are its own, and adds
/// those that are not in memory to `in_swap`. Its program is in the file at
/// `executable`.
pub fn space(
    mm: &Mm,
    number: u32,
    executable: Option<Place>,
    objects: &Objects<'_>,
    kept: &mut Kept,
    in_swap: &mut InSwap,
) -> Result<Space, Errno> {
    let mut mappings = list_of(mm.with(|space| space.vmas.len()))?;
    let space = mm.with(|space| {
        for vma in space.vmas() {
            push(&mut mappings, mapping(vma, objects)?)?;
        }
        space.recorded(number, executable, mappings)
    })?;
    let owner = Owner::Space(number);
    let mut at = 0;
    while at < USER_END {
        kept.make_room(&owner, IN_TABLE)?;
        in_swap.make_room(number, IN_TABLE)?;
        at = mm.with(|space| {
            let mut last = None;
            space.look_at_table(at, |entry| {
                let vma = vma_of(space, &mut last, &entry)?;
                match entry {
                    Entry::Page(leaf) => keep(vma, leaf, &owner, objects, kept),
                    Entry::Swapped(swapped) => {
                        let page = swapped.virt.as_u64() / PAGE;
                        let begins = swapped.virt == vma.start;
                        in_swap.add(number, page, swapped.entry, begins, kept)
                    }
                }
            })
        })?;
        reschedule_if_needed();
    }
    Ok(space)
}

/// Fails if a frame that `mm` has in place is not `marked`, by its number, and
/// the next kernel does not [have it again](is_made_again) either. That finds a
/// kind of page that [`space`] does not know to be one.
pub fn check(mm: &Mm, marked: impl Fn(u64) -> bool) -> Result<(), Errno> {
    let mut at = 0;
    while at < USER_END {
        at = mm.with(|space| {
            let mut last = None;
            space.look_at_table(at, |entry| {
                let Entry::Page(leaf) = &entry else {
                    // [`InSwap::finish`] has seen to those.
                    return Ok(());
                };
                let (virt, frame) = (leaf.virt.as_u64(), leaf.frame());
                let is_special = is_guard(frame) || frame == zero_page();
                if is_special || marked(frame.pfn() as u64) {
                    return Ok(());
                }
                let vma = vma_of(space, &mut last, &entry)?;
                match shown_by(vma, virt) {
                    Some((object, index)) if is_made_again(object, index, frame) => Ok(()),
                    _ => Err(refused(&format_args!("nobody keeps the page at {virt:#x}"))),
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

/// Keeps the page of `leaf` in `vma` if it is the program's alone.
fn keep(
    vma: &Vma,
    leaf: Leaf<'_>,
    owner: &Owner,
    objects: &Objects<'_>,
    kept: &mut Kept,
) -> Result<(), Errno> {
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
    if let Some((object, index)) = shown_by(vma, virt) {
        let number = objects.number_of(object, vma.sharing);
        let number = number.ok_or(Errno::EAGAIN)?;
        let own = kept.frame_of(&Owner::Object(number), index);
        if own == Some(frame.pfn() as u64) || is_made_again(object, index, frame) {
            return Ok(());
        }
    }
    if vma.sharing == Sharing::Shared && !matches!(what, Page::Guard) {
        return Err(refused(&"a shared page that its file does not have"));
    }
    kept.add(owner, virt / PAGE, what, virt == vma.start.as_u64())
}

/// The object that `vma` shows at `virt`, and which page of it.
fn shown_by(vma: &Vma, virt: u64) -> Option<(&dyn MemoryObject, u64)> {
    match &vma.backing {
        Backing::Anonymous => None,
        Backing::Object { object, first_page } => {
            let index = first_page + (virt - vma.start.as_u64()) / PAGE;
            Some((&**object, index))
        }
    }
}

/// Whether `frame` is page `index` of the file that `object` is of, which the
/// next kernel finds there, or of a copy of the vDSO, which that one makes, or
/// of a queue's memory, which that one fills anew where nothing is lent.
fn is_made_again(object: &dyn MemoryObject, index: u64, frame: PhysAddr) -> bool {
    let mut is_its = false;
    if object.file().is_some() || object.pool().is_some() {
        object.frames_in(index..index + 1, &mut |_, own| is_its |= own == frame);
    } else if object.copied_from().is_some() {
        if let Ok(own) = object.frame(index, false) {
            is_its = own == frame;
            frame::put_frames(own);
        }
    }
    is_its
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
        executable: Option<Place>,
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
            // It is at `executable`.
            exe: _,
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
            exec_gain: 0,
            dump_filter: 0,
            barriers: 0,
            user_namespace: 0,
            mappings,
        })
    }
}

fn mapping(vma: &Vma, objects: &Objects<'_>) -> Result<Mapping, Errno> {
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
        (Sharing::Shared, Backing::Object { .. }) => true,
        (Sharing::Shared, Backing::Anonymous) => {
            return Err(refused(&"a shared mapping of nothing"))
        }
    };
    let (object, first_page) = match backing {
        Backing::Anonymous => (0, 0),
        Backing::Object { object, first_page } => {
            // One that is not there came after the objects were looked at, or
            // after the open files were.
            if let Some(file) = vma.keeps_open() {
                objects.files.number_of(file)?;
            }
            let number = objects
                .number_of(&**object, *sharing)
                .ok_or(Errno::EAGAIN)?;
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
        VmaName::Segment(attached) => Name::Segment(objects.segments.number_of(attached)?),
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

pub(super) const MARKS: [(Traits, Marks); 14] = [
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
    (Traits::PINNED, Marks::OF_RING),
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
