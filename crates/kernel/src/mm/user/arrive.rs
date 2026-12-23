//! The memory of a program that ran under the last kernel, from the record
//! that [`super::leave`] writes. Its pages are where they were. Everything that
//! leads to them is made anew.
//!
//! Whoever builds from a record has [checked](handover::Record::check) it, so
//! what an object names is there, and no page or frame is there twice.

use alloc::{sync::Arc, vec::Vec};
use core::ops::Range;

use abi::{Errno, ProtFlags};
use cgroup::memory::Kind;
use handover::{
    parts::{Contents, Mapping, Marks, Name, Owner, Run, RunMarks, Space},
    Record,
};
use vfs::Serial;

use super::{
    layout::{Layout, STACK_LIMIT},
    leave::MARKS,
    object::{guard_page, shared_ref, zero_page},
    page_flags, AddressSpace, Backing, Counts, Fault, Image, MemoryObject, Protection, Resident,
    Sharing, Traits, Vma, VmaName,
};
use crate::{
    kexec::{
        kept::has_frames,
        memory::{list_of, make_room},
    },
    mm::{
        frame,
        paging::{LeafTable, PageFlags},
        PhysAddr, VirtAddr, PAGE_SIZE,
    },
    sched::reschedule_if_needed,
};

const PAGE: u64 = PAGE_SIZE as u64;

/// Gives whoever builds a reference of its own to a frame, whose page is of
/// this kind.
pub type Own<'a> = &'a mut dyn FnMut(PhysAddr, Kind);

/// The pages that the last kernel had of an object. Nothing can read another
/// one: those that are not there were zeroes.
pub struct KeptPages {
    contents: Contents,
    /// In bytes.
    len: u64,
    /// In the order of their pages. The object has a reference to each frame.
    runs: Vec<Run>,
    serial: Serial,
}

impl KeptPages {
    fn new(contents: Contents, len: u64, runs: Vec<Run>, own: Own<'_>) -> Self {
        for frame in runs.iter().flat_map(frames_of) {
            own(frame, Kind::File);
            reschedule_if_needed();
        }
        Self {
            contents,
            len,
            runs,
            serial: Serial::new(),
        }
    }

    pub fn contents(&self) -> &Contents {
        &self.contents
    }

    /// Whether they are of the file `name`.
    pub fn is_file(&self, name: &[u8]) -> bool {
        matches!(&self.contents, Contents::File(own) if own.0 == name)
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

    /// Only private mappings have come along, and nobody can open the file.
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
pub struct Objects(Vec<(u32, Arc<KeptPages>)>);

impl Objects {
    pub fn all(&self) -> impl Iterator<Item = &Arc<KeptPages>> {
        self.0.iter().map(|(_, object)| object)
    }

    fn get(&self, number: u32) -> Result<Arc<KeptPages>, Errno> {
        let at = self.0.binary_search_by_key(&number, |(number, _)| *number);
        at.map(|at| self.0[at].1.clone()).map_err(|_| Errno::EINVAL)
    }
}

pub fn objects(record: &Record, own: Own<'_>) -> Result<Objects, Errno> {
    let mut objects = list_of(record.objects.len())?;
    for object in &record.objects {
        let mut runs = Vec::new();
        for some in runs_of(record, Owner::Object(object.number)) {
            make_room(&mut runs, some.len())?;
            runs.extend_from_slice(some);
        }
        let pages = KeptPages::new(object.contents.clone(), object.len, runs, own);
        objects.push((object.number, Arc::new(pages)));
    }
    Ok(Objects(objects))
}

fn runs_of(record: &Record, owner: Owner) -> impl Iterator<Item = &[Run]> {
    let of_owner = record.runs.iter().filter(move |runs| runs.owner == owner);
    of_owner.map(|runs| &runs.runs[..])
}

/// The address space `space` of `record`, but for what `Mm` has of it.
pub fn space(
    record: &Record,
    space: &Space,
    objects: &Objects,
    own: Own<'_>,
) -> Result<AddressSpace, Errno> {
    let mut made = AddressSpace::arrived(space)?;
    for mapping in &space.mappings {
        made.insert(mapping_of(mapping, objects)?);
    }
    for run in runs_of(record, Owner::Space(space.number)).flatten() {
        made.map_run(run, own)?;
    }
    Ok(made)
}

fn mapping_of(mapping: &Mapping, objects: &Objects) -> Result<Vma, Errno> {
    // Without `..`, as whoever adds a field has to see to it here.
    let Mapping {
        start,
        end,
        protection,
        marks,
        object,
        first_page,
        name,
    } = mapping;
    Ok(Vma {
        start: VirtAddr::new(*start),
        end: VirtAddr::new(*end),
        protection: Protection::from_prot(ProtFlags(protection.0)),
        sharing: Sharing::Private,
        backing: match *object {
            0 => Backing::Anonymous,
            number => Backing::Object {
                object: objects.get(number)?,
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
        },
    })
}

fn traits_of(marks: Marks) -> Traits {
    let has = MARKS.iter().filter(|(_, mark)| marks.contains(*mark));
    has.fold(Traits::NONE, |traits, (of_kernel, _)| traits | *of_kernel)
}

impl AddressSpace {
    /// One without its mappings.
    fn arrived(space: &Space) -> Result<Self, Errno> {
        // Without `..`, as whoever adds a field has to see to it here.
        let Space {
            number: _,
            executable,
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
            dump_filter: _,
            barriers: _,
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
            last_name: executable.0.clone(),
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

    /// Puts the pages of `run`, which one mapping covers, in their places.
    fn map_run(&mut self, run: &Run, own: Own<'_>) -> Result<(), Errno> {
        let vma = self.vma_at(VirtAddr::new(run.page * PAGE));
        let protection = vma.ok_or(Errno::EINVAL)?.protection;
        let is_guard = run.marks.contains(RunMarks::GUARD);
        let flags = match is_guard {
            true => PageFlags::READ | PageFlags::NO_ACCESS,
            // The page is the program's alone.
            false => page_flags(protection, protection.contains(Protection::WRITE)),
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
                    own(frame, Kind::Private);
                    frame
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
}
