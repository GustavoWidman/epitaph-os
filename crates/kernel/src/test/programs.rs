//! What a kernel leaves to the next one of its programs, read again in the
//! same kernel.

mod bpf;
mod confined;
mod consoles;
mod datagrams;
mod files;
mod filter;
mod groups;
mod ipc;
mod made;
mod many;
mod network;
mod opened;
mod packets;
mod process;
mod queues;
mod reading;
mod requests;
mod rings;
mod settings;
mod sockets;
mod swapped;
mod terminals;
mod tunnels;
mod tuns;
mod values;
mod watches;

use alloc::{boxed::Box, sync::Arc, vec, vec::Vec};
use core::{iter, ops::Range};

use abi::{Errno, OpenFlags, AT_FDCWD};
use buffer::Buffer;
use cred::{record::Arrived as UserNamespaces, UserNs};
use epitaph_boot::{map, UEFI_MEMORY_TYPE_CONVENTIONAL};
use handover::{
    parts::{
        Contents, Holder, Key, KeyKind, MemoryNode, Object, Owner, Payload, Place, Run, RunMarks,
        Setting, INITIAL, LONGEST_PAYLOAD,
    },
    waiting::Writer,
    Record, Surroundings,
};
use vfs::{OpenFile, Path, Vfs};

use self::process::Damage;

use super::{
    check, file_map,
    memory::Memory as Before,
    net::{comes_soon, Shortage},
    process::as_root,
    Test, TestResult,
};
use crate::{
    dev,
    fs::{memory, places, resume::OnDisks},
    ipc::record::Segments,
    kexec::{
        kept::Kept,
        memory::{buffer_of, scarce, Memory, Supply},
        programs::{pages_to_make, Holding, Programs, Room},
    },
    log,
    mm::{
        self,
        frame::{self, FrameState},
        left::Left,
        paging,
        user::{
            arrive::{self, Copied, Shows},
            AddressSpace, Advice, Backing, FileObject, Placement, Protection, SharedAnonymous,
            Sharing, VmaName,
        },
        PhysAddr, VirtAddr, PAGE_SIZE, USER_END,
    },
    namespace::UtsNs,
    process::{
        arrive::check as check_values,
        leave::{self as left_by, shared::Shared},
        Mm,
    },
    vdso,
};

const PAGE: u64 = PAGE_SIZE as u64;

pub(super) const TESTS: &[Test] = &[
    ("marks_what_somebody_owns", marks_what_somebody_owns),
    ("marks_the_pages_of_a_program", marks_the_pages_of_a_program),
    ("damage_is_seen", damage_is_seen),
    ("the_next_kernel_can_read_it", the_next_kernel_can_read_it),
    (
        "no_memory_leaves_all_as_it_was",
        no_memory_leaves_all_as_it_was,
    ),
    (
        "no_memory_leaves_a_program_alone",
        no_memory_leaves_a_program_alone,
    ),
    ("no_secret_stays_behind", no_secret_stays_behind),
    ("a_record_is_wiped", a_record_is_wiped),
    ("bpf_maps_come_back", bpf::bpf_maps_come_back),
    ("contexts_come_back", requests::contexts_come_back),
    (
        "a_ready_file_ends_a_request",
        requests::a_ready_file_ends_a_request,
    ),
    ("rings_come_back", rings::rings_come_back),
    ("names_every_page_once", names_every_page_once),
    ("a_page_nobody_keeps_is_seen", a_page_nobody_keeps_is_seen),
    ("memory_comes_back", memory_comes_back),
    ("shared_memory_comes_back", shared_memory_comes_back),
    ("pages_in_swap_come_back", swapped::pages_in_swap_come_back),
    (
        "what_waits_takes_the_last_memory",
        what_waits_takes_the_last_memory,
    ),
    (
        "files_in_memory_come_back",
        files::files_in_memory_come_back,
    ),
    (
        "no_memory_leaves_files_alone",
        files::no_memory_leaves_files_alone,
    ),
    (
        "a_file_is_in_the_record_once",
        files::a_file_is_in_the_record_once,
    ),
    (
        "drivers_find_devices_meanwhile",
        files::drivers_find_devices_meanwhile,
    ),
    ("no_memory_for_registers", process::no_memory_for_registers),
    ("terminals_come_back", terminals::terminals_come_back),
    (
        "no_memory_leaves_consoles_alone",
        consoles::no_memory_leaves_consoles_alone,
    ),
    ("consoles_come_back", consoles::consoles_come_back),
    ("screens_come_back", consoles::screens_come_back),
    ("has_all_of_a_process", process::has_all_of_a_process),
    ("a_process_comes_back", process::a_process_comes_back),
    ("a_family_comes_back", process::a_family_comes_back),
    ("open_files_come_back", opened::open_files_come_back),
    (
        "takes_no_file_that_it_cannot_open",
        opened::takes_no_file_that_it_cannot_open,
    ),
    (
        "sockets_are_gone_to_once",
        sockets::sockets_are_gone_to_once,
    ),
    (
        "takes_no_process_that_it_cannot_run",
        process::takes_no_process_that_it_cannot_run,
    ),
    (
        "leaves_no_value_that_nobody_has",
        values::leaves_no_value_that_nobody_has,
    ),
    ("a_file_keeps_the_names", process::a_file_keeps_the_names),
    (
        "an_alarm_that_runs_out_stays",
        process::an_alarm_that_runs_out_stays,
    ),
    (
        "a_timer_that_runs_out_stays",
        process::a_timer_that_runs_out_stays,
    ),
    (
        "a_deleted_timer_counts_for_nobody",
        process::a_deleted_timer_counts_for_nobody,
    ),
    (
        "what_somebody_set_up_is_named",
        network::what_somebody_set_up_is_named,
    ),
    (
        "queues_are_the_same_again",
        queues::queues_are_the_same_again,
    ),
    (
        "connections_are_the_same_again",
        network::connections_are_the_same_again,
    ),
    ("closed_ones_go_on", network::closed_ones_go_on),
    (
        "a_wrong_closed_one_is_found",
        network::a_wrong_closed_one_is_found,
    ),
    (
        "readers_of_the_log_come_back",
        reading::readers_of_the_log_come_back,
    ),
    (
        "objects_of_system_v_come_back",
        ipc::objects_of_system_v_come_back,
    ),
    ("queues_of_posix_come_back", ipc::queues_of_posix_come_back),
    (
        "a_queue_tells_the_program_that_asked",
        ipc::a_queue_tells_the_program_that_asked,
    ),
    ("watches_come_back", watches::watches_come_back),
    ("a_card_is_known_again", network::a_card_is_known_again),
    (
        "a_tun_device_is_known_again",
        tuns::a_tun_device_is_known_again,
    ),
    ("many_devices_go_on", many::many_devices_go_on),
    (
        "many_made_interfaces_go_on",
        many::many_made_interfaces_go_on,
    ),
    (
        "made_interfaces_are_known_again",
        made::made_interfaces_are_known_again,
    ),
    (
        "made_interfaces_have_their_queues_again",
        made::made_interfaces_have_their_queues_again,
    ),
    ("a_veth_keeps_its_link", made::a_veth_keeps_its_link),
    (
        "a_bridge_forgets_a_port_that_is_gone",
        made::a_bridge_forgets_a_port_that_is_gone,
    ),
    (
        "a_bridge_waits_for_the_links_of_its_ports",
        made::a_bridge_waits_for_the_links_of_its_ports,
    ),
    ("routers_are_known_again", groups::routers_are_known_again),
    ("a_tunnel_is_known_again", tunnels::a_tunnel_is_known_again),
    ("keys_are_forgotten", tunnels::keys_are_forgotten),
    (
        "answers_with_keys_are_forgotten",
        tunnels::answers_with_keys_are_forgotten,
    ),
    (
        "paths_are_the_same_again",
        network::paths_are_the_same_again,
    ),
    ("many_routes_are_counted", network::many_routes_are_counted),
    (
        "a_place_has_no_number_of_its_turn",
        network::a_place_has_no_number_of_its_turn,
    ),
    ("domains_come_back", confined::domains_come_back),
    ("settings_come_back", settings::settings_come_back),
    (
        "a_filter_is_left_as_it_was_seen",
        filter::a_filter_is_left_as_it_was_seen,
    ),
    (
        "a_filter_looks_while_something_times_out",
        filter::a_filter_looks_while_something_times_out,
    ),
];

fn machine() -> Box<Record> {
    left_by::machine_only(&UtsNs::initial())
}

fn holding() -> Result<Holding, Errno> {
    Holding::new(machine(), Kept::default(), Vec::new())
}

/// What is left of a program that has just this memory, and files in `vfs` that
/// it does not share.
fn left(spaces: Vec<Arc<Mm>>, vfs: &Vfs) -> Result<Holding, Errno> {
    let files = Shared::of(iter::empty())?;
    left_by::with_files(machine(), vfs.mounts(), |_, _, _| {
        Ok((spaces, files, Segments::default()))
    })
}

/// None of its files is open.
fn nothing_open(_: u32) -> Result<Arc<OpenFile>, Errno> {
    Err(Errno::ENOENT)
}

/// The files of a record as the next kernel has them.
struct Next {
    files: places::Arrived,
    vfs: Vfs,
}

impl Next {
    /// Never inlined, as whoever makes programs next needs the stack.
    #[inline(never)]
    fn of(record: &Record) -> Result<Self, handover::Error> {
        let mut record = copy_of(record);
        // Here the files of the last kernel have their pages still.
        let mut own = |frame: PhysAddr, _| frame::page_info(frame).get();
        let in_memory = memory::arrive(&mut record, &mut own)?;
        let users = UserNamespaces::of(&record.user_namespaces).expect("user namespaces");
        let mut files = places::Arrived::new(OnDisks::default(), in_memory, users);
        files.mount(&mut record)?;
        let mounts = files.namespace().expect("it was just made").clone();
        let vfs = Vfs::arrived(mounts, Arc::new(dev::Devices));
        Ok(Self { files, vfs })
    }

    fn find(&mut self) -> impl FnMut(&Place) -> Result<Path, Errno> + '_ {
        |place| self.files.path(place).map_err(|_| Errno::ENOENT)
    }
}

/// The part of `record` that programs have, without the pages of files.
#[inline(never)]
fn of_programs(record: &Record) -> Box<Record> {
    let mut record = copy_of(record);
    let mut own = |frame: PhysAddr, _| frame::page_info(frame).get();
    // Those that it takes are given back at once.
    let taken = memory::arrive(&mut record, &mut own);
    drop(taken);
    record
}

/// What leads to `place` in its filesystem.
fn name_at(record: &Record, place: &Place) -> Vec<u8> {
    let mut parts = Vec::new();
    let mut at = place.file;
    while let Some(index) = at.checked_sub(1) {
        let file = &record.named_files[index as usize];
        parts.push(&file.name.0);
        at = file.directory;
    }
    parts.reverse();
    // The first one is the root, which has no name.
    let names = parts.iter().skip(1);
    names.flat_map(|name| [b"/", &name[..]].concat()).collect()
}

/// Whether the object with this `number` is the copy of the vDSO, which the next
/// kernel makes again.
fn is_copy(record: &Record, number: u32) -> bool {
    let mut objects = record.objects.iter();
    let is_it = |object: &Object| {
        object.number == number && matches!(object.contents, Contents::VdsoInTime(_))
    };
    objects.any(is_it)
}

/// The object with the pages that the one with `number` shows. Those of a file
/// in memory are with its filesystem.
fn with_pages(record: &Record, number: u32) -> Option<u32> {
    let mut objects = record.objects.iter();
    let object = objects.find(|object| object.number == number)?;
    let Contents::File(place) = &object.contents else {
        return Some(number);
    };
    let file = &record.named_files[place.file as usize - 1];
    let filesystem = record.mounted_filesystems[file.mounted as usize - 1].filesystem;
    let sections = record.memory_inodes.iter();
    let mut inodes = sections
        .filter(|section| section.filesystem == filesystem)
        .flat_map(|section| &section.inodes);
    match &inodes.find(|inode| Some(inode.inode) == file.inode)?.node {
        MemoryNode::File(file) => Some(file.object),
        _ => None,
    }
}

/// The memory of a program with a page of each kind.
struct Program {
    mm: Arc<Mm>,
    vfs: Vfs,
    /// Of two pages, then one that was never written.
    file: VirtAddr,
}

/// The pages that the file has, and those that its mapping covers.
const FILE_PAGES: u64 = 3;
const FILE_MAPPED: u64 = 4;

impl Program {
    fn new() -> Result<Self, &'static str> {
        let vfs = file_map::tree();
        let file = file_map::create_in(&vfs, b"file")?;
        let len = (FILE_PAGES * PAGE) as i64;
        file.truncate(len).map_err(|_| "sizing the file failed")?;
        // One that is open for writing would have to be in the record itself.
        let path = file.path().ok_or("a file without a place")?.clone();
        let file = OpenFile::regular(path, OpenFlags::O_RDONLY);
        let file = file.map_err(|_| "opening the file failed")?;
        let mut space = AddressSpace::new().map_err(|_| "no memory for an address space")?;
        let file = Self::fill(&mut space, file).map_err(|_| "filling the memory failed")?;
        let mm = Mm::new(space, UserNs::INITIAL);
        Ok(Self { mm, vfs, file })
    }

    fn fill(space: &mut AddressSpace, file: Arc<OpenFile>) -> Result<VirtAddr, Errno> {
        let rw = Protection::READ.union(Protection::WRITE);
        let private = |space: &mut AddressSpace, placement, pages, protection| {
            space.map(
                placement,
                pages * PAGE_SIZE,
                protection,
                Sharing::Private,
                Backing::Anonymous,
                VmaName::Anonymous,
            )
        };
        let start = private(space, Placement::Anywhere, 16, rw)?;
        let at = |page: u64| VirtAddr::new(start.as_u64() + page * PAGE);
        // The second half is a mapping of its own, right behind the first.
        let all = rw.union(Protection::EXEC);
        private(space, Placement::Fixed(at(8)), 8, all)?;
        for page in [0, 1, 6, 7, 8, 9] {
            space.copy_to_user(at(page), b"private")?;
        }
        // Zeroes, which have no page of their own.
        space.copy_from_user(at(2), &mut [0])?;
        space.advise(at(3).as_u64()..at(5).as_u64(), Advice::Guard)?;

        let object = FileObject::new(file, false)?;
        let backing = Backing::Object {
            object: Arc::new(object),
            first_page: 0,
        };
        let file = space.map(
            Placement::Anywhere,
            FILE_MAPPED as usize * PAGE_SIZE,
            rw,
            Sharing::Private,
            backing,
            VmaName::Anonymous,
        )?;
        // The first page stays the file's, the second one is a copy, and the
        // third one shows a hole.
        space.copy_from_user(file, &mut [0])?;
        space.copy_to_user(VirtAddr::new(file.as_u64() + PAGE), b"copy")?;
        space.copy_from_user(VirtAddr::new(file.as_u64() + 2 * PAGE), &mut [0])?;
        for clocks_apart in [true, false] {
            let code = vdso::map(space, clocks_apart, Placement::Anywhere)?;
            space.copy_from_user(code, &mut [0])?;
        }
        Ok(file)
    }

    fn holding(&self) -> Result<Holding, Errno> {
        left(vec![self.mm.clone()], &self.vfs)
    }

    /// Each page that is in place, with its frame.
    fn pages(&self) -> Vec<(VirtAddr, PhysAddr)> {
        let mut pages = Vec::new();
        self.mm.with(|space| {
            let (start, end) = (VirtAddr::new(0), VirtAddr::new(USER_END));
            paging::leaves(space.root().table(), start, end, |leaf| {
                pages.push((leaf.virt, leaf.frame()));
            });
        });
        pages
    }

    /// How many owners each of those has.
    fn owners(&self) -> Vec<u32> {
        let pages = self.pages().into_iter();
        pages
            .map(|(_, frame)| frame::page_info(frame).refcount())
            .collect()
    }
}

fn page() -> Result<Memory, &'static str> {
    let mut anywhere = Supply::new(0..0);
    let page = Memory::new(
        UEFI_MEMORY_TYPE_CONVENTIONAL,
        PAGE_SIZE as u64,
        &mut anywhere,
    );
    page.ok_or("no memory for a page")
}

fn leave(page: &mut Memory) -> Result<Programs, &'static str> {
    let programs = holding().and_then(|holding| Programs::leave(holding, page, &room(u64::MAX)));
    programs.map_err(|_| "leaving no program failed")
}

/// What `record` says of page `page` of `owner`.
fn named(record: &Record, owner: &Owner, page: u64) -> Result<Option<Run>, &'static str> {
    let runs = record.runs.iter().filter(|runs| runs.owner == *owner);
    let runs = runs.flat_map(|runs| runs.runs.iter());
    let mut has = runs.filter(|run| (run.page..run.page + u64::from(run.count)).contains(&page));
    let first = has.next().map(|run| Run {
        page,
        frame: run.frame + (page - run.page),
        count: 1,
        marks: run.marks,
    });
    check(has.next().is_none(), "a page is there twice")?;
    Ok(first)
}

/// Every page that `record` names, with whose it is and its frame, and whether
/// it is a guard. Not whether others have the frame: here somebody else always
/// does, as the memory that a record is of stays.
fn pages_in(record: &Record) -> Vec<(Owner, u64, u64, bool)> {
    let mut all = Vec::new();
    for runs in &record.runs {
        for run in &runs.runs {
            let is_guard = run.marks.contains(RunMarks::GUARD);
            let step = u64::from(!is_guard);
            let pages = (0..run.count.into()).map(|at| (run.page + at, run.frame + at * step));
            all.extend(pages.map(|(page, frame)| (runs.owner.clone(), page, frame, is_guard)));
        }
    }
    all
}

/// A copy of `record`, which has room for a list of each kind of section and so
/// takes too much of a stack that has several.
#[inline(never)]
fn copy_of(record: &Record) -> Box<Record> {
    Box::new(record.clone())
}

/// Fails unless the kernel that leaves `record` takes it, and finds what is wrong
/// with it after each change of `wrong`: the next one has no way back.
fn check_found(record: &Record, wrong: &[Damage]) -> TestResult {
    let check_of = |record: &Record| {
        let around = Surroundings {
            user_end: USER_END,
            take: &mut |_| true,
        };
        record.check(around).and_then(|()| check_values(record))
    };
    check_of(record).map_err(|error| {
        log!(Error, "ktest: {error}");
        "it leaves no good one"
    })?;
    wrong.iter().try_for_each(|(what, change)| {
        let mut record = copy_of(record);
        change(&mut record);
        let is_found = check_of(&record).is_err();
        if !is_found {
            log!(Error, "ktest: leaves {what}");
        }
        check(is_found, "it leaves what the next kernel refuses")
    })
}

/// `record` with its objects in the order in which the mappings name them
/// first. The kernel numbers them as it comes to look at them.
fn by_use(mut record: Box<Record>) -> Box<Record> {
    let mut order: Vec<u32> = Vec::new();
    let mut place_of = |object: u32| -> u32 {
        let place = order.iter().position(|one| *one == object);
        let place = place.unwrap_or_else(|| {
            order.push(object);
            order.len() - 1
        });
        place as u32 + 1
    };
    let mappings = record.spaces.iter_mut();
    for mapping in mappings.flat_map(|space| &mut space.mappings) {
        if mapping.object != 0 {
            mapping.object = place_of(mapping.object);
        }
    }
    for ring in &mut record.io_rings {
        for memory in [&mut ring.shared, &mut ring.requests] {
            memory.object = place_of(memory.object);
        }
    }
    let rings = record.packet_rings.iter_mut();
    for ring in rings.filter_map(|own| own.ring.as_mut()) {
        ring.memory.object = place_of(ring.memory.object);
    }
    for object in &mut record.objects {
        object.number = place_of(object.number);
        if let Contents::VdsoInTime(vdso) = &mut object.contents {
            *vdso = place_of(*vdso);
        }
    }
    record.objects.sort_unstable_by_key(|object| object.number);
    for runs in &mut record.runs {
        if let Owner::Object(number) = &mut runs.owner {
            *number = place_of(*number);
        }
    }
    record.runs.sort_by_key(|runs| match runs.owner {
        Owner::Space(number) => (0, number),
        Owner::Object(number) => (1, number),
    });
    record
}

fn read(page: &Memory) -> Result<Left<'static>, handover::Error> {
    Left::at(mm::boot_info(), page.pieces()[0].phys)
}

/// `frames` in order, with those next to each other in one. `None` if one is
/// there twice.
fn joined(frames: impl Iterator<Item = Range<u64>>) -> Option<Vec<Range<u64>>> {
    let mut frames: Vec<_> = frames.collect();
    frames.sort_unstable_by_key(|run| run.start);
    let mut all: Vec<Range<u64>> = Vec::new();
    for run in frames {
        match all.last_mut() {
            Some(last) if run.start < last.end => return None,
            Some(last) if run.start == last.end => last.end = run.end,
            _ => all.push(run),
        }
    }
    Some(all)
}

fn marks_what_somebody_owns() -> TestResult {
    marks_what_is_owned(holding().map_err(|_| "no memory for a record")?)
}

fn marks_the_pages_of_a_program() -> TestResult {
    let program = Program::new()?;
    let holding = program.holding();
    marks_what_is_owned(holding.map_err(|_| "the program cannot be kept")?)
}

/// The frames that are not free are those that have an owner, and no others.
fn marks_what_is_owned(holding: Holding) -> TestResult {
    let mut page = page()?;
    let programs =
        Programs::leave(holding, &mut page, &room(u64::MAX)).map_err(|_| "leaving it failed")?;
    let left = read(&page).map_err(|_| "it cannot be read")?;
    let owned = joined(programs.marked()).ok_or("a frame has two owners")?;
    let mut end = 0;
    let mut marked = Vec::new();
    for free in left.free() {
        let free = free.start as u64..free.end as u64;
        if end != free.start {
            marked.push(end..free.start);
        }
        end = free.end;
    }
    check(end != 0, "nothing is free")?;
    // After the last free frame there may be marks for what is no RAM.
    let inside = owned.iter().filter(|run| run.start < end);
    check(inside.eq(&marked), "the marks are not those of the owners")
}

/// A next kernel that takes nothing for itself.
fn room(pages: u64) -> Room {
    Room {
        frames: iter::once(0..pages).collect(),
        own: 0,
    }
}

/// The next kernel needs memory besides what the last one keeps.
fn the_next_kernel_can_read_it() -> TestResult {
    let mut page = page()?;
    let programs = leave(&mut page)?;
    let kept = programs.marked().flatten().count() as u64;
    drop(programs);
    let mut leave = |usable| Programs::leave(holding()?, &mut page, &room(usable)).map(drop);
    let result = leave(kept);
    check(result == Err(Errno::ENOMEM), "it has no memory to read it")?;
    // Without a program the record is a few hundred bytes.
    let needs = 1 + pages_to_make(&machine()) + frame::kept_from_programs() as u64;
    let result = leave(kept + needs - 1);
    check(result == Err(Errno::ENOMEM), "it has less than it needs")?;
    check(leave(kept + needs).is_ok(), "it has the memory to read it")
}

fn damage_is_seen() -> TestResult {
    let mut page = page()?;
    let programs = leave(&mut page)?;
    let own = page.pieces()[0].phys / PAGE_SIZE as u64;
    let is_whole = || read(&page).and_then(|left| left.record()).is_ok();
    check(is_whole(), "it cannot be read")?;
    for frame in programs.marked().flatten().chain([own]) {
        let first = PhysAddr::from_pfn(frame as usize).to_virt().as_ptr::<u8>();
        // SAFETY: the page belongs to `programs` or is `page`, and nothing
        // reads it before the byte is as it was.
        let flip = || unsafe { first.write_volatile(first.read_volatile() ^ 0x10) };
        flip();
        let is_seen = !is_whole();
        flip();
        check(is_seen, "a wrong bit is not seen")?;
    }
    check(is_whole(), "it cannot be read any more")
}

fn no_memory_leaves_all_as_it_was() -> TestResult {
    let mut page = page()?;
    drop(leave(&mut page)?);
    let before = Before::at_rest()?;
    each_request_fails(&mut page, holding, || before.is_back())
}

fn no_memory_leaves_a_program_alone() -> TestResult {
    let program = Program::new()?;
    leaves_alone(&program, || program.holding())
}

/// Fails if one that failed changed who has the pages of `program`, which
/// `holding` keeps.
fn leaves_alone(program: &Program, holding: impl Fn() -> Result<Holding, Errno>) -> TestResult {
    let mut page = page()?;
    let first = program
        .holding()
        .map_err(|_| "the program cannot be kept")?;
    drop(Programs::leave(first, &mut page, &room(u64::MAX)).map_err(|_| "leaving it failed")?);
    let owners = program.owners();
    let before = Before::at_rest()?;
    let is_back = || {
        before.is_back()?;
        check(program.owners() == owners, "a page has other owners")
    };
    each_request_fails(&mut page, holding, is_back)
}

/// Every request for memory on the way fails once, and each one after it.
fn each_request_fails(
    page: &mut Memory,
    holding: impl Fn() -> Result<Holding, Errno>,
    is_back: impl Fn() -> TestResult,
) -> TestResult {
    for granted in 0..1000 {
        scarce::after(granted);
        let result = holding().and_then(|holding| Programs::leave(holding, page, &room(u64::MAX)));
        scarce::after(usize::MAX);
        match result {
            Err(Errno::ENOMEM) => is_back()?,
            Err(_) => return Err("another error than ENOMEM"),
            Ok(programs) => {
                drop(programs);
                is_back()?;
                return check(granted > 4, "memory was asked for too rarely");
            }
        }
    }
    Err("it never has enough memory")
}

/// Whether the page with this number, which is RAM, has the `text` all over.
fn is_full_of(frame: usize, text: [u8; 8]) -> bool {
    // Whoever has a free page may have written to its start.
    const BEHIND: usize = 64;
    let words = PhysAddr::from_pfn(frame).to_virt().as_ptr::<u64>();
    // SAFETY: it is RAM, and whatever somebody writes there meanwhile is a number
    // as well.
    let word = |at| unsafe { words.add(at).read_volatile() };
    // It may begin at any byte of a word.
    let first: u64 = word(BEHIND);
    (0..u64::BITS)
        .step_by(8)
        .any(|bits| first == u64::from_ne_bytes(text).rotate_left(bits))
        && (BEHIND..PAGE_SIZE / size_of::<u64>()).all(|at| word(at) == first)
}

/// The payload of a key is in no page any more once its record is gone, wherever
/// the way of that ended.
fn no_secret_stays_behind() -> TestResult {
    // No other test fills a page with it.
    const SECRET: [u8; 8] = *b"a secret";
    let is_somewhere = || {
        let mut ram = map::usable(map::in_reach(mm::firmware_map(mm::boot_info())));
        ram.any(|mut frames| frames.any(|frame| is_full_of(frame, SECRET)))
    };
    let program = Program::new()?;
    let holding = || {
        let mut record = machine();
        record.keys.push(Key {
            serial: 3,
            kind: KeyKind::User,
            description: handover::Bytes(b"a".to_vec()),
            namespace: Some(INITIAL),
            is_of_user: false,
            made: 1,
            counts_for: 0,
            user: 0,
            group: 0,
            permissions: 0,
            expires: None,
            revoked: None,
            is_invalid: false,
            is_negative: false,
            payload: Payload(SECRET.repeat(LONGEST_PAYLOAD / SECRET.len())),
            is_restricted: false,
            links: Vec::new(),
        });
        let files = Shared::of(iter::empty())?;
        let spaces = vec![program.mm.clone()];
        left_by::with_files(record, program.vfs.mounts(), |_, _, _| {
            Ok((spaces, files, Segments::default()))
        })
    };
    check(
        !is_somewhere(),
        "a page has the payload before there is a record",
    )?;
    let mut page = page()?;
    let programs =
        holding().and_then(|holding| Programs::leave(holding, &mut page, &room(u64::MAX)));
    let programs = programs.map_err(|_| "leaving a key failed")?;
    check(is_somewhere(), "no page of the record is found")?;
    drop(programs);
    check(
        !is_somewhere(),
        "a page has the payload once the record is gone",
    )?;
    let result = holding().and_then(|holding| Programs::leave(holding, &mut page, &room(0)));
    check(
        matches!(result, Err(Errno::ENOMEM)),
        "the next kernel has no memory to read it",
    )?;
    check(
        !is_somewhere(),
        "a page has the payload of a record that is refused",
    )?;
    each_request_fails(&mut page, holding, || {
        check(
            !is_somewhere(),
            "a page has the payload though there was no memory",
        )
    })
}

/// Whatever is in a record is a secret, so its pages have nothing of that once it
/// is gone.
fn a_record_is_wiped() -> TestResult {
    const SECRET: [u8; 8] = *b"a letter";
    let mut record = machine();
    record.settings = vec![Setting {
        path: handover::Bytes(b"a".to_vec()),
        value: handover::Bytes(SECRET.repeat(PAGE_SIZE)),
    }];
    let holding = Holding::new(record, Kept::default(), Vec::new());
    let mut page = page()?;
    let programs = holding.and_then(|holding| Programs::leave(holding, &mut page, &room(u64::MAX)));
    let programs = programs.map_err(|_| "leaving a setting failed")?;
    let own: Vec<_> = programs.marked().collect();
    let is_there = || {
        let mut own = own.iter().cloned().flatten();
        own.any(|frame| is_full_of(frame as usize, SECRET))
    };
    check(is_there(), "no page of the record has the secret")?;
    drop(programs);
    check(!is_there(), "a page of the record has the secret still")
}

/// Whoever has only the record finds each page that the program has in place,
/// and those of the file that it has not touched.
fn names_every_page_once() -> TestResult {
    let program = Program::new()?;
    let holding = program.holding();
    let holding = holding.map_err(|_| "the program cannot be kept")?;
    let record = holding.record();
    let space = &record.spaces[0];
    let own = Owner::Space(space.number);
    let mut own_pages = 0;
    for (virt, frame) in program.pages() {
        let at = virt.as_u64();
        let mut mappings = space.mappings.iter();
        let mapping = mappings.find(|mapping| (mapping.start..mapping.end).contains(&at));
        let mapping = mapping.ok_or("a page is in no mapping")?;
        let index = mapping.first_page + (at - mapping.start) / PAGE;
        let of_program = named(record, &own, at / PAGE)?;
        own_pages += u64::from(of_program.is_some());
        let of_object = match mapping.object {
            0 => None,
            object if is_copy(record, object) => continue,
            object => {
                let object = with_pages(record, object).ok_or("a file without its pages")?;
                named(record, &Owner::Object(object), index)?
            }
        };
        let is_named = match (of_program.or(of_object), frame::page_info(frame).state()) {
            (Some(run), FrameState::Kept) => run.marks == RunMarks::GUARD,
            (None, FrameState::Kept) => true,
            (Some(run), _) => run.frame == frame.pfn() as u64,
            (None, _) => false,
        };
        check(is_named, "the record does not name what is in place")?;
    }
    let runs = |owner: &Owner| -> u64 {
        let of_owner = record.runs.iter().filter(|runs| runs.owner == *owner);
        let runs = of_owner.flat_map(|runs| runs.runs.iter());
        runs.map(|run| u64::from(run.count)).sum()
    };
    check(runs(&own) == own_pages, "a page that is not in place")?;
    // Six that were written, two guards, and the copy of one of the file.
    check(own_pages == 9, "not the pages that were written")?;
    for object in &record.objects {
        let pages = match &object.contents {
            Contents::File(place) => {
                let name = name_at(record, place);
                check(name == b"/file", "the file has another name")?;
                0
            }
            Contents::Vdso(_) | Contents::Ring => object.len / PAGE,
            // The next kernel makes the copy for time namespaces again.
            Contents::VdsoInTime(_) | Contents::Pool(_) => 0,
            // The file has all but its hole.
            Contents::Memory(_) => FILE_PAGES - 1,
        };
        let has = runs(&Owner::Object(object.number));
        check(has == pages, "not all pages of an object")?;
    }
    let count = record.objects.len();
    check(count == 4, "not the file, its pages and both vDSOs")
}

/// A page that came after the others were kept stands for one of a kind that
/// nobody knows of.
fn a_page_nobody_keeps_is_seen() -> TestResult {
    let program = Program::new()?;
    let mut page = page()?;
    let holding = program.holding();
    let holding = holding.map_err(|_| "the program cannot be kept")?;
    let last = VirtAddr::new(program.file.as_u64() + (FILE_PAGES - 1) * PAGE);
    let written = program.mm.with(|space| space.copy_to_user(last, b"new"));
    written.map_err(|_| "writing the page failed")?;
    let result = Programs::leave(holding, &mut page, &room(u64::MAX));
    check(result.err() == Some(Errno::EIO), "nobody missed the page")?;
    let again = program.holding();
    let again = again.map_err(|_| "the program cannot be kept again")?;
    let result = Programs::leave(again, &mut page, &room(u64::MAX));
    check(result.is_ok(), "it fails with the page as well")
}

/// An address space made from a record leaves the same record, and what it had
/// besides goes with it.
fn memory_comes_back() -> TestResult {
    let program = Program::new()?;
    let run = as_root(&program.vfs, |caller| {
        let flags = OpenFlags::O_CREAT | OpenFlags::O_RDONLY;
        let file = program.vfs.open(caller, AT_FDCWD, b"/init", flags, 0o755)?;
        file.path().ok_or(Errno::ENOENT)?.clone().run()
    });
    let run = run.map_err(|_| "no file to run")?;
    program.mm.with(|space| space.image_mut().exe = Some(run));
    let before = program.owners();
    let holding = program.holding();
    let holding = holding.map_err(|_| "the program cannot be kept")?;
    let record = holding.record();
    // The next kernel is the only owner of what it finds. Here there are
    // others, and what they are of is noted.
    let mut own = |frame: PhysAddr, _| frame::page_info(frame).get();
    let mut next = Next::of(record).map_err(|_| "no files")?;
    let left_over = of_programs(record);
    let mut find = next.find();
    let objects = arrive::objects(&left_over, &nothing_open, &mut find, &mut own)
        .map_err(|_| "no objects")?;
    let space = &record.spaces[0];
    let space = arrive::space(record, space, Shows::only(&objects), &mut find, &mut own);
    let mm = Mm::new(space.map_err(|_| "no address space")?, UserNs::INITIAL);
    drop((find, objects));
    let resident = |mm: &Mm| mm.with(|space| space.resident());
    let is_resident = resident(&mm).anonymous == resident(&program.mm).anonymous;
    let again = left(vec![mm], &next.vfs);
    let again = again.map_err(|_| "it cannot be kept again")?;
    let (found, wanted) = (by_use(copy_of(again.record())), by_use(copy_of(record)));
    check(found.spaces == wanted.spaces, "another address space")?;
    check(found.objects == wanted.objects, "other objects")?;
    check(pages_in(&found) == pages_in(&wanted), "other pages")?;
    check(is_resident, "another count of pages")?;
    drop((again, next));
    drop(holding);
    check(program.owners() == before, "a page has too many owners")
}

/// The pages that a parent and its child have after `fork`, and memory that
/// both map as shared.
fn shared_memory_comes_back() -> TestResult {
    const PAGES: usize = 5;
    let program = Program::new()?;
    let map = |space: &mut AddressSpace| {
        let object = Arc::new(SharedAnonymous::new(PAGES as u64));
        let start = space.map(
            Placement::Anywhere,
            PAGES * PAGE_SIZE,
            Protection::READ.union(Protection::WRITE),
            Sharing::Shared,
            Backing::Object {
                object,
                first_page: 0,
            },
            VmaName::Anonymous,
        )?;
        space.copy_to_user(VirtAddr::new(start.as_u64() + PAGE), b"shared")?;
        Ok::<_, Errno>(start)
    };
    let shared = program.mm.with(map).map_err(|_| "no shared memory")?;
    let child = program.mm.with(|space| space.fork());
    let child = Mm::new(child.map_err(|_| "no fork")?, UserNs::INITIAL);
    // A page of its own, and one that both have from here on.
    let write = |at: u64, bytes: &[u8]| {
        let result = child.with(|space| space.copy_to_user(VirtAddr::new(at), bytes));
        result.map_err(|_| "the child cannot write")
    };
    write(program.file.as_u64() + PAGE, b"another copy")?;
    write(shared.as_u64() + 3 * PAGE, b"by the child")?;

    let both = vec![program.mm.clone(), child];
    let owners = |all: &[Arc<Mm>]| -> Vec<u32> {
        let pages = all.iter().map(|mm| {
            mm.with(|space| {
                let mut pages = Vec::new();
                let (start, end) = (VirtAddr::new(0), VirtAddr::new(USER_END));
                paging::leaves(space.root().table(), start, end, |leaf| {
                    pages.push(frame::page_info(leaf.frame()).refcount());
                });
                pages
            })
        });
        pages.flatten().collect()
    };
    let before = owners(&both);
    let holding = left(both.clone(), &program.vfs).map_err(|_| "both cannot be kept")?;
    let record = holding.record();
    let has_memory = |object: &Object| object.contents == Contents::Memory(true);
    // That of the file comes after it.
    let memory = record.objects.iter().find(|object| has_memory(object));
    let memory = Owner::Object(memory.ok_or("no shared memory in the record")?.number);
    for (page, is_there) in [(0, false), (1, true), (2, false), (3, true), (4, false)] {
        let run = named(record, &memory, page)?;
        check(run.is_some() == is_there, "other pages of shared memory")?;
    }
    let is_copied = |run: &Run| run.marks.contains(RunMarks::COPIED);
    let count = |number| -> u32 {
        let own = Owner::Space(number);
        let runs = record.runs.iter().filter(|runs| runs.owner == own);
        let runs = runs.flat_map(|runs| &runs.runs);
        runs.filter(|run| is_copied(run)).map(|run| run.count).sum()
    };
    // Six private ones. The file's has a copy in each of the two.
    check([count(1), count(2)] == [6, 6], "other pages after fork")?;

    let mut own = |frame: PhysAddr, _| frame::page_info(frame).get();
    let copied = Copied::of(record, &mut own).map_err(|_| "no list of frames")?;
    let mut next = Next::of(record).map_err(|_| "no files")?;
    let left_over = of_programs(record);
    let mut find = next.find();
    let objects = arrive::objects(&left_over, &nothing_open, &mut find, &mut own)
        .map_err(|_| "no objects")?;
    let mut made = Vec::new();
    for space in &record.spaces {
        let space = arrive::space(record, space, Shows::only(&objects), &mut find, &mut own);
        let space = space.map_err(|_| "no address space")?;
        made.push(Mm::new(space, UserNs::INITIAL));
    }
    drop((copied, find, objects));
    let again = left(made.clone(), &next.vfs).map_err(|_| "they cannot be kept again")?;
    let (found, wanted) = (by_use(copy_of(again.record())), by_use(copy_of(record)));
    let same = [
        (found.spaces == wanted.spaces, "other spaces"),
        (found.objects == wanted.objects, "other objects"),
        (pages_in(&found) == pages_in(&wanted), "other pages"),
    ];
    same.into_iter()
        .try_for_each(|(is_so, why)| check(is_so, why))?;
    drop(again);
    // Who stores to a page gets a copy, and memory stays shared.
    let read = |mm: &Mm, at: u64| {
        let mut byte = [0];
        let result = mm.with(|space| space.copy_from_user(VirtAddr::new(at), &mut byte));
        result.map(|()| byte[0]).map_err(|_| "a page is not there")
    };
    let mapping = record.spaces[0].mappings.iter();
    let mut mapping = mapping.filter(|mapping| mapping.object == 0);
    let private = mapping.next().ok_or("no private mapping")?.start;
    for (at, seen) in [(private, b'p'), (shared.as_u64() + PAGE, b'X')] {
        let result = made[0].with(|space| space.copy_to_user(VirtAddr::new(at), b"X"));
        result.map_err(|_| "the parent cannot write")?;
        check(read(&made[0], at)? == b'X', "what it wrote is gone")?;
        check(read(&made[1], at)? == seen, "the child sees something else")?;
    }
    check(read(&program.mm, private)? == b'p', "the old page changed")?;
    drop((made, next));
    drop(holding);
    check(owners(&both) == before, "a page has too many owners")
}

/// The kernel before counts the memory for what waits in the sockets, but not
/// that which this kernel keeps from packets.
fn what_waits_takes_the_last_memory() -> TestResult {
    // The heap has none of these at hand.
    const LEN: usize = 5 * PAGE_SIZE;
    let holder = Holder::pipe(1);
    let mut record = machine();
    let left = Writer::new(&mut record.waiting, holder.clone()).add(&vec![7; LEN]);
    left.map_err(|_| "no memory for a record")?;
    let mut shortage = Shortage::new();
    let is_short = comes_soon(|| {
        shortage.take();
        Buffer::try_new(LEN).is_none()
    });
    let bytes = buffer_of(&mut record.waiting_in(&holder), LEN);
    drop(shortage);
    check(is_short, "packets have memory still")?;
    let bytes = bytes.map_err(|_| "no memory for what waits")?;
    check(
        bytes.len() == LEN && bytes.iter().all(|byte| *byte == 7),
        "other bytes come back",
    )
}
