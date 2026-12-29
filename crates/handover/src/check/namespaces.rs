//! Whether whoever makes the namespaces of a record in their order finds the
//! one around each, and can translate each id in both directions.

use alloc::vec::Vec;

use super::{each, find, groups, list_of, rising, Checked, SIGNALS};
use crate::{
    parts::{
        Extent, Kind, Life, Namespace, Numbers, Offsets, Process, Thread, UserNamespace, View,
        ViewTime, Was, DEEPEST, DEEPEST_NUMBERS, FIRST_NUMBER, INITIAL, MOST_EXTENTS, MOST_NUMBERS,
    },
    section::Section,
    sort_by_key, Error, Record, Why,
};

const CLONE_NEWTIME: u64 = 0x80;
const CLONE_NEWNS: u64 = 0x2_0000;
const CLONE_NEWCGROUP: u64 = 0x200_0000;
const CLONE_NEWUTS: u64 = 0x400_0000;
const CLONE_NEWIPC: u64 = 0x800_0000;
const CLONE_NEWUSER: u64 = 0x1000_0000;
const CLONE_NEWPID: u64 = 0x2000_0000;
const CLONE_NEWNET: u64 = 0x4000_0000;

pub fn check(record: &Record) -> Result<(), Error> {
    rising(&record.user_namespaces, |own| own.number)?;
    each(&record.user_namespaces, |own| check_one(record, own))?;
    rising(&record.namespaces, |own| own.number)?;
    each(&record.namespaces, |own| {
        exists(record, own.owner)?;
        is_given(record, own.inode)?;
        match &own.kind {
            // The checks of IPC look for the tables.
            Kind::Names(_) | Kind::Mounts | Kind::Ipc | Kind::Net => Ok(()),
            Kind::Numbers(numbers) => check_numbers(record, own, numbers),
            Kind::Groups(group) => groups::is_there(record, *group),
            Kind::Time(offsets) => check_offsets(offsets),
        }
    })?;
    rising(&record.views, |own| own.number)?;
    each(&record.views, |own| check_view(record, own))?;
    rising(&record.view_times, |own| own.view)?;
    each(&record.view_times, |own| check_view_time(record, own))?;
    check_once(record).map_err(|why| why.of(Namespace::NAME))
}

/// Whether no two namespaces have one inode.
fn check_once(record: &Record) -> Result<(), Why> {
    let users = record.user_namespaces.iter().map(|own| own.inode);
    let others = record.namespaces.iter().map(|own| own.inode);
    let mut inodes = list_of(record.user_namespaces.len() + record.namespaces.len())?;
    inodes.extend(users.chain(others));
    sort_by_key(&mut inodes, |inode| *inode);
    match inodes.is_sorted_by(|one, next| one < next) {
        true => Ok(()),
        false => Err(Why::Value("an inode that is there twice")),
    }
}

/// What a namespace is one of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Of {
    Users,
    Names,
    Mounts,
    Numbers,
    Groups,
    Ipc,
    Net,
    Time,
}

impl Of {
    /// The `CLONE_NEW*` that asks for one.
    pub fn flag(self) -> u64 {
        match self {
            Of::Users => CLONE_NEWUSER,
            Of::Names => CLONE_NEWUTS,
            Of::Mounts => CLONE_NEWNS,
            Of::Numbers => CLONE_NEWPID,
            Of::Groups => CLONE_NEWCGROUP,
            Of::Ipc => CLONE_NEWIPC,
            Of::Net => CLONE_NEWNET,
            Of::Time => CLONE_NEWTIME,
        }
    }
}

/// The inodes of those that every machine starts with.
const FIRST: [(u64, Of); 8] = [
    (0xefff_fff8, Of::Mounts),
    (0xefff_fff9, Of::Net),
    (0xefff_fffa, Of::Time),
    (0xefff_fffb, Of::Groups),
    (0xefff_fffc, Of::Numbers),
    (0xefff_fffd, Of::Users),
    (0xefff_fffe, Of::Names),
    (0xefff_ffff, Of::Ipc),
];

/// The inode of the one of this `kind` that `number` stands for.
pub fn inode_of(record: &Record, kind: u64, number: u32) -> Option<u64> {
    if number == INITIAL {
        let mut first = FIRST.iter();
        return first.find_map(|(inode, of)| (of.flag() == kind).then_some(*inode));
    }
    match kind {
        CLONE_NEWUSER => get(record, number).map(|own| own.inode),
        _ => find(&record.namespaces, |own| own.number, number).map(|own| own.inode),
    }
}

/// The namespaces of a record by their inodes, which rise.
pub struct ByInode(Vec<(u64, Of, u32)>);

impl ByInode {
    /// The kind and the number of the one with this `inode`.
    pub fn get(&self, inode: u64) -> Option<(Of, u32)> {
        let at = self.0.binary_search_by_key(&inode, |(own, _, _)| *own);
        let (_, kind, number) = self.0[at.ok()?];
        Some((kind, number))
    }
}

pub fn by_inode(record: &Record) -> Result<ByInode, Why> {
    let count = FIRST.len() + record.user_namespaces.len() + record.namespaces.len();
    let mut all = list_of(count)?;
    all.extend(FIRST.map(|(inode, of)| (inode, of, INITIAL)));
    let users = record.user_namespaces.iter();
    all.extend(users.map(|own| (own.inode, Of::Users, own.number)));
    all.extend(record.namespaces.iter().map(|own| {
        let of = match own.kind {
            Kind::Names(_) => Of::Names,
            Kind::Mounts => Of::Mounts,
            Kind::Numbers(_) => Of::Numbers,
            Kind::Groups(_) => Of::Groups,
            Kind::Ipc => Of::Ipc,
            Kind::Net => Of::Net,
            Kind::Time(_) => Of::Time,
        };
        (own.inode, of, own.number)
    }));
    sort_by_key(&mut all, |(inode, _, _)| *inode);
    Ok(ByInode(all))
}

/// Whether the machine has given a namespace this `inode`.
fn is_given(record: &Record, inode: u64) -> Checked {
    match inode < record.machine.next_namespace {
        true => Ok(()),
        false => Err("an inode that is yet to come"),
    }
}

fn check_view(record: &Record, own: &View) -> Checked {
    is_there(record, CLONE_NEWUTS, own.names)?;
    is_there(record, CLONE_NEWNS, own.mounts)?;
    is_there(record, CLONE_NEWPID, own.processes)?;
    is_there(record, CLONE_NEWCGROUP, own.groups)?;
    is_there(record, CLONE_NEWIPC, own.ipc)?;
    is_there(record, CLONE_NEWNET, own.net)
}

fn check_view_time(record: &Record, own: &ViewTime) -> Checked {
    find(&record.views, |view| view.number, own.view).ok_or("no such view")?;
    is_there(record, CLONE_NEWTIME, own.time)?;
    is_there(record, CLONE_NEWTIME, own.for_children)?;
    let inside = find(&record.namespaces, |at| at.number, own.time);
    let may_jump = |own: &Namespace| matches!(&own.kind, Kind::Time(own) if !own.is_entered);
    match inside.is_some_and(may_jump) {
        true => Err("somebody whose clocks may jump"),
        false => Ok(()),
    }
}

/// Whether both can be taken away as well as added.
fn check_offsets(own: &Offsets) -> Checked {
    match [own.monotonic, own.boottime].contains(&i64::MIN) {
        true => Err("an offset that no clock has"),
        false => Ok(()),
    }
}

/// Whether `number` stands for a namespace of the kind that this `CLONE_NEW*`
/// asks for.
pub fn is_there(record: &Record, kind: u64, number: u32) -> Checked {
    match kind {
        CLONE_NEWUSER => exists(record, number),
        CLONE_NEWUTS => is_of_kind(record, number, |own| matches!(own, Kind::Names(_))),
        CLONE_NEWNS => is_of_kind(record, number, |own| *own == Kind::Mounts),
        CLONE_NEWPID => is_of_kind(record, number, |own| matches!(own, Kind::Numbers(_))),
        CLONE_NEWCGROUP => is_of_kind(record, number, |own| matches!(own, Kind::Groups(_))),
        CLONE_NEWIPC => is_of_kind(record, number, |own| *own == Kind::Ipc),
        CLONE_NEWNET => is_of_kind(record, number, |own| *own == Kind::Net),
        CLONE_NEWTIME => is_of_kind(record, number, |own| matches!(own, Kind::Time(_))),
        _ => Err("no such kind of namespaces"),
    }
}

/// Whether `number` stands for a namespace of the right kind.
pub fn is_of_kind(record: &Record, number: u32, is_right: impl Fn(&Kind) -> bool) -> Checked {
    let own = find(&record.namespaces, |at| at.number, number);
    match number == INITIAL || own.is_some_and(|own| is_right(&own.kind)) {
        true => Ok(()),
        false => Err("no such namespace"),
    }
}

/// Whether `number` stands for one.
pub fn exists(record: &Record, number: u32) -> Checked {
    match number == INITIAL || get(record, number).is_some() {
        true => Ok(()),
        false => Err("no such user namespace"),
    }
}

/// Whether `number` stands for one that has users and groups.
pub fn with_maps(record: &Record, number: u32) -> Checked {
    let own = get(record, number).ok_or("no such user namespace")?;
    match own.users.is_some() && own.groups.is_some() {
        true => Ok(()),
        false => Err("a user namespace without users or groups"),
    }
}

fn get(record: &Record, number: u32) -> Option<&UserNamespace> {
    find(&record.user_namespaces, |own| own.number, number)
}

fn check_one(record: &Record, own: &UserNamespace) -> Checked {
    is_given(record, own.inode)?;
    if own.parent >= own.number {
        return Err("one before its parent");
    }
    exists(record, own.parent)?;
    let mut around = own;
    let mut depth = 1;
    while let Some(parent) = get(record, around.parent) {
        around = parent;
        depth += 1;
        // Each number is lower than the last, so there is an end.
        if depth > DEEPEST {
            return Err("one that is too deep");
        }
    }
    own.users.iter().try_for_each(|map| check_map(map))?;
    own.groups.iter().try_for_each(|map| check_map(map))
}

/// The PID namespace with this `number`, unless it is the initial one.
fn numbers_of(record: &Record, number: u32) -> Option<&Numbers> {
    match &find(&record.namespaces, |own| own.number, number)?.kind {
        Kind::Numbers(numbers) => Some(numbers),
        _ => None,
    }
}

/// Those with this `number` and around it, but for the initial one. Each number
/// is lower than the last, so there is an end.
fn around(record: &Record, number: u32) -> impl Iterator<Item = (u32, &Numbers)> {
    let one = move |number| Some((number, numbers_of(record, number)?));
    core::iter::successors(one(number), move |(_, own)| one(own.parent))
}

fn is_within(record: &Record, number: u32, other: u32) -> bool {
    other == INITIAL || around(record, number).any(|(own, _)| own == other)
}

/// Whether the user namespace `number` is `other` or below it.
fn is_user_within(record: &Record, mut number: u32, other: u32) -> bool {
    while number > other {
        number = get(record, number).map_or(INITIAL, |own| own.parent);
    }
    number == other
}

/// What can be said of a PID namespace without its processes.
fn check_numbers(record: &Record, own: &Namespace, numbers: &Numbers) -> Checked {
    if numbers.parent >= own.number {
        return Err("one before its parent");
    }
    is_there(record, CLONE_NEWPID, numbers.parent)?;
    if around(record, own.number).count() > DEEPEST_NUMBERS {
        return Err("one that is too deep");
    }
    let outer = find(&record.namespaces, |at| at.number, numbers.parent);
    let owner = outer.map_or(INITIAL, |outer| outer.owner);
    if !is_user_within(record, own.owner, owner) {
        return Err("one of a user namespace that its parent is not of");
    }
    // A program may have said that the last one was the highest that there is.
    if !(1..=MOST_NUMBERS + 1).contains(&numbers.next) || numbers.reboot > SIGNALS {
        return Err("no such number or signal");
    }
    let all = &numbers.all;
    let is_number = |number: &i32| (1..MOST_NUMBERS).contains(number);
    if !all.iter().flatten().all(is_number) || !all.is_sorted_by(|[one, _], [next, _]| one < next) {
        return Err("ids or numbers that there are not");
    }
    if let Some(outer) = numbers_of(record, numbers.parent) {
        let has = |id: &i32| outer.all.binary_search_by_key(id, |[own, _]| *own).is_ok();
        if !all.iter().all(|[id, _]| has(id)) {
            return Err("somebody whom its parent does not know");
        }
    }
    let mut sorted = list_of(all.len()).map_err(|_| "more numbers than there is memory for")?;
    sorted.extend(all.iter().map(|[_, number]| *number));
    sort_by_key(&mut sorted, |number| *number);
    if !sorted.is_sorted_by(|one, next| one < next) {
        return Err("a number that is there twice");
    }
    let has_first = sorted.first() == Some(&FIRST_NUMBER);
    match (numbers.has_started, numbers.is_closed) {
        (false, true) => Err("one that ended before it started"),
        (false, false) if !all.is_empty() => Err("somebody before the first process"),
        (true, false) if !has_first => Err("no first process"),
        _ => Ok(()),
    }
}

/// Whether each PID namespace has the numbers of those that are in it, and no
/// others.
pub fn check_members(record: &Record) -> Result<(), Error> {
    each(&record.processes, |process| check_process(record, process))?;
    let wrong = |why: Why| why.of(Namespace::NAME);
    let depth = |process: &Process| around(record, process.namespace).count();
    let of_threads = record.threads.iter().filter_map(|thread| {
        let process = find(&record.processes, |at| at.pid, thread.process)?;
        Some((thread, process.namespace))
    });
    let processes = record.processes.iter();
    let of_processes = processes.map(|own| 3 * depth(own)).sum::<usize>();
    let depths = of_threads
        .clone()
        .map(|(_, number)| around(record, number).count());
    let mut used = list_of(of_processes + depths.sum::<usize>()).map_err(wrong)?;
    for process in &record.processes {
        let Process {
            pid,
            group,
            session,
            ..
        } = *process;
        for (number, _) in around(record, process.namespace) {
            used.extend([pid, group, session].map(|id| (number, id)));
        }
    }
    for (thread, namespace) in of_threads.clone() {
        let own = numbers_of(record, namespace);
        if own.is_some_and(|own| !has_number(own, thread.tid)) {
            return Err(Why::Value("one without a number").of(Thread::NAME));
        }
        let all = around(record, namespace);
        used.extend(all.map(|(number, _)| (number, thread.tid)));
    }
    sort_by_key(&mut used, |one| *one);
    each(&record.namespaces, |own| {
        let Kind::Numbers(numbers) = &own.kind else {
            return Ok(());
        };
        let is_used = |id: i32| used.binary_search(&(own.number, id)).is_ok();
        match numbers.all.iter().all(|[id, _]| is_used(*id)) {
            true => Ok(()),
            false => Err("a number of nobody"),
        }
    })?;
    each(&record.threads, |thread| {
        let process = find(&record.processes, |at| at.pid, thread.process);
        let view = find(&record.views, |at| at.number, thread.view);
        match process.zip(view) {
            Some((process, view)) if !is_within(record, view.processes, process.namespace) => {
                Err("one whose children go around it")
            }
            _ => Ok(()),
        }
    })?;
    each(&record.gone, |gone| {
        is_there(record, CLONE_NEWPID, gone.namespace)?;
        let Was::Process(ended) = &gone.was else {
            return Ok(());
        };
        let depth = around(record, gone.namespace).count();
        match ended.numbers.len() == depth && ended.numbers.iter().all(|&own| own > 0) {
            true => Ok(()),
            false => Err("another number than it had"),
        }
    })
}

fn has_number(own: &Numbers, id: i32) -> bool {
    own.all.binary_search_by_key(&id, |[own, _]| *own).is_ok()
}

fn check_process(record: &Record, process: &Process) -> Checked {
    is_there(record, CLONE_NEWPID, process.namespace)?;
    let Some(own) = numbers_of(record, process.namespace) else {
        return Ok(());
    };
    if !has_number(own, process.pid) {
        return Err("one without a number");
    }
    let has_ended = matches!(process.life, Life::Ended(_));
    // Those around it end with it.
    let is_over = around(record, process.namespace).any(|(_, own)| own.is_closed);
    match is_over && !has_ended {
        true => Err("one that outlives its namespace"),
        false => Ok(()),
    }
}

fn check_map(map: &[Extent]) -> Checked {
    if !(1..=MOST_EXTENTS).contains(&map.len()) {
        return Err("no such number of extents");
    }
    for (at, extent) in map.iter().enumerate() {
        // The highest number is nobody's id.
        let fits = |first: u32| first.checked_add(extent.count).is_some();
        if extent.count == 0 || !fits(extent.inside) || !fits(extent.outside) {
            return Err("ids that there are not");
        }
        if map[..at].iter().any(|other| overlap(extent, other)) {
            return Err("an id that is mapped twice");
        }
    }
    Ok(())
}

/// Whether two extents, whose ends are ids, share one on either side.
fn overlap(one: &Extent, other: &Extent) -> bool {
    let meet = |a: u32, b: u32| a < b + other.count && b < a + one.count;
    meet(one.inside, other.inside) || meet(one.outside, other.outside)
}
