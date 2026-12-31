//! The memory of a program that ran under the last kernel, from the record
//! that [`super::leave`] writes. Its pages are where they were. Everything that
//! leads to them is made anew.
//!
//! Whoever builds from a record has [checked](handover::Record::check) it, so
//! what an object names is there, and no page or frame is there twice.

use alloc::{sync::Arc, vec::Vec};
use core::ops::Range;

use ::swap::Entry;
use abi::{native::BLOCK, Errno, OpenFlags, ProtFlags};
use cgroup::memory::Kind;
use handover::{
    copied_frames,
    parts::{
        Contents, Mapping, Marks, Name, Owner, Place, RingMemory, Run, RunMarks, Space, SwappedRun,
    },
    Record,
};
use vfs::{OpenFile, Path, Serial};

use super::{
    file::FileObject,
    layout::{Layout, STACK_LIMIT},
    leave::MARKS,
    object::{guard_page, shared_ref, zero_page, KernelPages, SharedAnonymous, Source},
    page_flags, AddressSpace, Backing, Counts, Fault, Image, MemoryObject, Protection, Resident,
    Sharing, Traits, Vma, VmaName,
};
use crate::{
    ipc::shm::Attachment,
    kexec::{
        kept::has_frames,
        memory::{list_of, make_room},
    },
    mm::{
        frame,
        paging::{LeafTable, PageFlags},
        PhysAddr, VirtAddr, PAGE_SIZE,
    },
    native::pool::{self, Pool},
    sched::reschedule_if_needed,
    vdso,
};

const PAGE: u64 = PAGE_SIZE as u64;

/// Gives whoever builds a reference of its own to a frame, whose page is of
/// this kind.
pub type Own<'a> = &'a mut dyn FnMut(PhysAddr, Kind);

/// Gives the file at a place, whose use as a program or as memory this is.
pub type Find<'a> = &'a mut dyn FnMut(&Place) -> Result<Path, Errno>;

/// Gives the open file with a number.
pub type Opened<'a> = &'a dyn Fn(u32) -> Result<Arc<OpenFile>, Errno>;

/// The vDSO of an earlier kernel, whose programs have it still.
pub struct KeptPages {
    /// Of the page with its data.
    version: u32,
    /// In bytes.
    len: u64,
    /// In the order of their pages. The object has a reference to each frame.
    runs: Vec<Run>,
    serial: Serial,
}

impl KeptPages {
    fn new(version: u32, len: u64, runs: Vec<Run>, own: Own<'_>) -> Self {
        for frame in runs.iter().flat_map(frames_of) {
            own(frame, Kind::File);
            reschedule_if_needed();
        }
        Self {
            version,
            len,
            runs,
            serial: Serial::new(),
        }
    }

    pub fn version(&self) -> u32 {
        self.version
    }

    pub fn bytes(&self) -> u64 {
        self.len
    }

    /// The frame of the first page, if that is there.
    pub fn first(&self) -> Option<PhysAddr> {
        self.get(0)
    }

    /// The frame of page `index`, if that is there.
    fn get(&self, index: u64) -> Option<PhysAddr> {
        let after = self.runs.partition_point(|run| run.page <= index);
        let run = &self.runs[after.checked_sub(1)?];
        let within = index - run.page;
        (within < run.count.into()).then(|| PhysAddr::from_pfn((run.frame + within) as usize))
    }
}

impl MemoryObject for KeptPages {
    fn serial(&self) -> u64 {
        self.serial.get()
    }

    fn frame(&self, index: u64, create: bool) -> Result<PhysAddr, Fault> {
        match self.get(index) {
            _ if index >= self.len.div_ceil(PAGE) => Err(Fault::Bus),
            Some(frame) => Ok(shared_ref(frame)),
            None if create => Err(Fault::Bus),
            None => Ok(shared_ref(zero_page())),
        }
    }

    fn frames_in(&self, range: Range<u64>, visit: &mut dyn FnMut(u64, PhysAddr)) {
        for index in range {
            if let Some(frame) = self.get(index) {
                visit(index, frame);
            }
        }
    }

    fn writable(&self) -> bool {
        false
    }

    fn kept(&self) -> Option<&KeptPages> {
        Some(self)
    }
}

impl Drop for KeptPages {
    fn drop(&mut self) {
        for frame in self.runs.iter().flat_map(frames_of) {
            frame::put_frames(frame);
        }
    }
}

fn frames_of(run: &Run) -> impl Iterator<Item = PhysAddr> {
    let count = match has_frames(run) {
        true => run.count.into(),
        false => 0,
    };
    (run.frame..run.frame + count).map(|frame| PhysAddr::from_pfn(frame as usize))
}

/// The objects of a record, in the order of their numbers.
pub struct Objects(Vec<(u32, One)>);

enum One {
    Vdso(Arc<KeptPages>),
    /// Its copy for time namespaces, and its number.
    VdsoInTime(u32, Arc<KernelPages>),
    Memory(Arc<SharedAnonymous>),
    Ring(Arc<KernelPages>),
    File(Arc<FileObject>),
    Pool(Arc<Pool>),
}

impl Objects {
    /// Those that are a vDSO, each with its copy for time namespaces if that is
    /// there.
    pub fn vdsos(&self) -> impl Iterator<Item = (Arc<KeptPages>, Option<Arc<KernelPages>>)> + '_ {
        self.0.iter().filter_map(|(number, object)| match object {
            One::Vdso(pages) => Some((pages.clone(), self.copy_of(*number))),
            One::VdsoInTime(..) | One::Memory(_) | One::Ring(_) | One::File(_) | One::Pool(_) => {
                None
            }
        })
    }

    fn copy_of(&self, vdso: u32) -> Option<Arc<KernelPages>> {
        self.0.iter().find_map(|(_, object)| match object {
            One::VdsoInTime(number, copy) if *number == vdso => Some(copy.clone()),
            _ => None,
        })
    }

    /// The ring of `io_setup` with this number.
    pub fn ring(&self, number: u32) -> Option<Arc<KernelPages>> {
        match self.find(number)? {
            One::Ring(ring) => Some(ring.clone()),
            _ => None,
        }
    }

    /// The pages of an `io_uring` or of a packet socket in `memory`, which are all there.
    pub fn pages_of(&self, memory: &RingMemory) -> Result<Arc<KernelPages>, Errno> {
        let RingMemory {
            object,
            first_page,
            pages: count,
        } = *memory;
        if let Some(ring) = self.ring(object) {
            if first_page == 0 && ring.len() == count as usize {
                return Ok(ring);
            }
        }
        let object = self.get(object)?;
        let mut pages = KernelPages::none();
        let mut sources = Vec::new();
        for index in first_page..first_page + u64::from(count) {
            pages.push(object.frame(index, true).map_err(|_| Errno::ENOMEM)?);
            Source::add(&mut sources, &object, index);
        }
        pages.keep(sources);
        Ok(Arc::new(pages))
    }

    /// The memory of a queue with this number.
    pub fn pool(&self, number: u32) -> Option<Arc<Pool>> {
        match self.find(number)? {
            One::Pool(pool) => Some(pool.clone()),
            _ => None,
        }
    }

    fn find(&self, number: u32) -> Option<&One> {
        let at = self.0.binary_search_by_key(&number, |(number, _)| *number);
        Some(&self.0[at.ok()?].1)
    }

    fn get(&self, number: u32) -> Result<Arc<dyn MemoryObject>, Errno> {
        Ok(match self.find(number).ok_or(Errno::EINVAL)? {
            One::Pool(pool) => pool.clone(),
            One::Vdso(pages) => pages.clone(),
            One::VdsoInTime(_, copy) => copy.clone(),
            One::Memory(memory) => memory.clone(),
            One::Ring(ring) => ring.clone(),
            One::File(file) => file.clone(),
        })
    }
}

/// What the mappings of a record show.
#[derive(Clone, Copy)]
pub struct Shows<'a> {
    pub objects: &'a Objects,
    /// Attaches the segment of `shmget` with a number.
    pub segments: &'a dyn Fn(u32) -> Result<Attachment, Errno>,
}

impl<'a> Shows<'a> {
    /// These, and no segment.
    #[cfg(feature = "ktest")]
    pub fn only(objects: &'a Objects) -> Self {
        let segments = &|_| Err(Errno::EINVAL);
        Self { objects, segments }
    }
}

/// `opened` has the files that mappings [keep open](parts::MappedFile).
pub fn objects(
    record: &Record,
    opened: Opened<'_>,
    find: Find<'_>,
    own: Own<'_>,
) -> Result<Objects, Errno> {
    let mut objects = list_of(record.objects.len())?;
    for object in &record.objects {
        let runs = || record.runs_of(Owner::Object(object.number));
        let made = match &object.contents {
            Contents::Memory(writable) => {
                let pages = object.len.div_ceil(PAGE);
                let frames = runs().flatten().flat_map(|run| {
                    let frames = frames_of(run).enumerate();
                    frames.map(|(within, frame)| (run.page + within as u64, frame))
                });
                let frames = frames.inspect(|(_, frame)| {
                    own(*frame, Kind::Shared);
                    reschedule_if_needed();
                });
                let memory = SharedAnonymous::arrived(pages, *writable, frames);
                One::Memory(Arc::new(memory))
            }
            Contents::Ring => {
                let mut frames = list_of((object.len / PAGE) as usize)?;
                for frame in runs().flatten().flat_map(frames_of) {
                    own(frame, Kind::Buffer);
                    frames.push(frame);
                }
                One::Ring(Arc::new(KernelPages::arrived_ring(frames)))
            }
            Contents::Pool(_) => {
                for frame in runs().flatten().flat_map(frames_of) {
                    own(frame, Kind::Shared);
                    reschedule_if_needed();
                }
                // Each run has whole blocks.
                let lent = runs().flatten().flat_map(|run| {
                    let frames = frames_of(run).enumerate().step_by(pool::PAGES as usize);
                    frames.map(|(within, frame)| {
                        let page = run.page + within as u64;
                        ((page / pool::PAGES) as u32, frame)
                    })
                });
                One::Pool(Pool::arrived((object.len / BLOCK as u64) as usize, lent)?)
            }
            Contents::File(place) => {
                let mapped = &record.mapped_files;
                let through = mapped.binary_search_by_key(&object.number, |own| own.object);
                let file = match through.map(|at| &mapped[at]) {
                    Ok(own) => FileObject::go_on(opened(own.file)?, own.takes_stores)?,
                    Err(_) => private(find(place)?)?,
                };
                One::File(Arc::new(file))
            }
            Contents::Vdso(version) => {
                let mut all = Vec::new();
                for some in runs() {
                    make_room(&mut all, some.len())?;
                    all.extend_from_slice(some);
                }
                let pages = KeptPages::new(*version, object.len, all, own);
                One::Vdso(Arc::new(pages))
            }
            Contents::VdsoInTime(vdso) => {
                let before = objects.binary_search_by_key(vdso, |(number, _)| *number);
                let Ok(Some((_, One::Vdso(pages)))) = before.map(|at| objects.get(at)) else {
                    return Err(Errno::EINVAL);
                };
                let copy = vdso::copy_for_time(pages).ok_or(Errno::ENOMEM)?;
                One::VdsoInTime(*vdso, Arc::new(copy))
            }
        };
        objects.push((object.number, made));
    }
    Ok(Objects(objects))
}

/// The file at `path` as a private mapping has it.
fn private(path: Path) -> Result<FileObject, Errno> {
    FileObject::new(OpenFile::regular(path, OpenFlags::O_RDONLY)?, false)
}

/// The frames that several address spaces have, with a reference to each until
/// all of those are made.
pub struct Copied(Vec<Range<u64>>);

impl Copied {
    pub fn of(record: &Record, own: Own<'_>) -> Result<Self, Errno> {
        let runs = record.runs.iter().flat_map(|runs| &runs.runs);
        let frames = copied_frames(runs.cloned()).map_err(|_| Errno::ENOMEM)?;
        let copied = Self(frames);
        for frame in copied.all() {
            own(frame, Kind::Private);
            reschedule_if_needed();
        }
        Ok(copied)
    }

    fn all(&self) -> impl Iterator<Item = PhysAddr> + '_ {
        let frames = self.0.iter().cloned().flatten();
        frames.map(|frame| PhysAddr::from_pfn(frame as usize))
    }
}

impl Drop for Copied {
    fn drop(&mut self) {
        self.all().for_each(frame::put_frames);
    }
}

/// The address space `space` of `record`, but for what `Mm` has of it.
pub fn space(
    record: &Record,
    space: &Space,
    shown: Shows<'_>,
    find: Find<'_>,
    own: Own<'_>,
) -> Result<AddressSpace, Errno> {
    let mut made = AddressSpace::arrived(space)?;
    if let Some(place) = &space.executable {
        made.image.exe = Some(find(place)?.run()?);
    }
    for mapping in &space.mappings {
        made.insert(mapping_of(mapping, shown)?);
    }
    for run in record.runs_of(Owner::Space(space.number)).flatten() {
        made.map_run(run, own)?;
    }
    let swapped = record.swapped_of(space.number).iter();
    for run in swapped.flat_map(|part| &part.runs) {
        made.place_swapped(run)?;
    }
    Ok(made)
}

fn mapping_of(mapping: &Mapping, shown: Shows<'_>) -> Result<Vma, Errno> {
    // Without `..`, as whoever adds a field has to see to it here.
    let Mapping {
        start,
        end,
        protection,
        marks,
        object,
        is_shared,
        first_page,
        name,
    } = mapping;
    let protection = Protection::from_prot(ProtFlags(protection.0));
    let object = match *object {
        0 => None,
        number => Some(shown.objects.get(number)?),
    };
    if let Some(object) = object
        .as_ref()
        .filter(|_| protection.contains(Protection::EXEC))
    {
        object.will_run();
    }
    Ok(Vma {
        start: VirtAddr::new(*start),
        end: VirtAddr::new(*end),
        protection,
        sharing: match is_shared {
            true => Sharing::Shared,
            false => Sharing::Private,
        },
        backing: match object {
            None => Backing::Anonymous,
            Some(object) => Backing::Object {
                object,
                first_page: *first_page,
            },
        },
        traits: traits_of(*marks),
        name: match name {
            Name::Nothing => VmaName::Anonymous,
            Name::Heap => VmaName::Heap,
            Name::Stack => VmaName::Stack,
            Name::Vdso => VmaName::Vdso,
            Name::Vvar => VmaName::Vvar,
            Name::Path(path) => VmaName::Path(path.0[..].into()),
            Name::Segment(number) => VmaName::Segment((shown.segments)(*number)?),
        },
    })
}

fn traits_of(marks: Marks) -> Traits {
    let has = MARKS.iter().filter(|(_, mark)| marks.contains(*mark));
    has.fold(Traits::NONE, |traits, (of_kernel, _)| traits | *of_kernel)
}

impl AddressSpace {
    /// One without its mappings and its program.
    fn arrived(space: &Space) -> Result<Self, Errno> {
        // Without `..`, as whoever adds a field has to see to it here.
        let Space {
            number: _,
            // The caller finds it.
            executable: _,
            stack_top,
            below_strings,
            mmap_top,
            program,
            before_heap,
            heap_start,
            heap_end,
            vdso,
            sigreturn,
            arguments,
            environment,
            auxv,
            most_pages,
            future,
            // `Mm` has them.
            dumpable: _,
            exec_gain: _,
            dump_filter: _,
            barriers: _,
            user_namespace: _,
            mappings: _,
        } = space;
        let layout = Layout {
            stack_top: *stack_top,
            below_strings: *below_strings,
            mmap_top: *mmap_top,
            program: *program,
            before_heap: *before_heap,
            translator: Layout::new(STACK_LIMIT).translator,
            has_translator: false,
        };
        let address = |address: u64| (address != 0).then(|| VirtAddr::new(address));
        let mut made = Self::with_layout(layout)?;
        made.brk_start = *heap_start;
        made.brk = *heap_end;
        made.vdso = address(*vdso);
        made.sigreturn = address(*sigreturn);
        made.future = traits_of(*future);
        made.counts = Counts::arrived(*most_pages);
        made.image = Image {
            exe: None,
            args: arguments[0]..arguments[1],
            env: environment[0]..environment[1],
            auxv: auxv.0.clone(),
        };
        Ok(made)
    }

    fn insert(&mut self, vma: Vma) {
        self.counts.grow(vma.pages());
        self.counts.ask(vma.asked() as i64);
        self.vmas.insert(vma.start.as_u64(), vma);
    }

    /// Puts the pages of `run`, which one mapping covers, in their places. The
    /// caller has a reference to those that others have too.
    fn map_run(&mut self, run: &Run, own: Own<'_>) -> Result<(), Errno> {
        let vma = self.vma_at(VirtAddr::new(run.page * PAGE));
        let protection = vma.ok_or(Errno::EINVAL)?.protection;
        let is_guard = run.marks.contains(RunMarks::GUARD);
        let is_copied = run.marks.contains(RunMarks::COPIED);
        let flags = match is_guard {
            true => PageFlags::READ | PageFlags::NO_ACCESS,
            // The page is the program's alone, or a store makes it a copy.
            false => page_flags(
                protection,
                protection.contains(Protection::WRITE) && !is_copied,
            ),
        };
        let mut table: Option<LeafTable> = None;
        let mut come = Resident::default();
        for within in 0..run.count.into() {
            let virt = VirtAddr::new((run.page + within) * PAGE);
            if !table.as_ref().is_some_and(|table| table.covers(virt)) {
                let made = LeafTable::make(&self.root, virt);
                table = Some(made.map_err(|_| Errno::ENOMEM)?);
                reschedule_if_needed();
            }
            let frame = match is_guard {
                true => shared_ref(guard_page()),
                false => {
                    let frame = PhysAddr::from_pfn((run.frame + within) as usize);
                    match is_copied {
                        true => shared_ref(frame),
                        false => {
                            own(frame, Kind::Private);
                            frame
                        }
                    }
                }
            };
            let table = table.as_mut().expect("made above");
            if !table.map(virt, frame, flags) {
                frame::put_frames(frame);
                return Err(Errno::EINVAL);
            }
            come.count(frame);
        }
        self.counts.bring(come);
        Ok(())
    }

    /// Has the pages of `run`, which one mapping covers, be in swap. Their
    /// slots count these entries already.
    fn place_swapped(&mut self, run: &SwappedRun) -> Result<(), Errno> {
        let mut table: Option<LeafTable> = None;
        for within in 0..run.count {
            let virt = VirtAddr::new((run.page + u64::from(within)) * PAGE);
            if !table.as_ref().is_some_and(|table| table.covers(virt)) {
                let made = LeafTable::make(&self.root, virt);
                table = Some(made.map_err(|_| Errno::ENOMEM)?);
                reschedule_if_needed();
            }
            let entry = Entry::new(run.area as usize, run.slot + within);
            let table = table.as_mut().expect("made above");
            table.place_swapped(virt, entry);
        }
        Ok(())
    }
}
