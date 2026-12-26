//! The programs and maps on their way to the next kernel, and the control
//! groups that they run for. Links do not go on, so no program is there that
//! one holds.

use alloc::{
    collections::BTreeMap,
    sync::{Arc, Weak},
    vec::Vec,
};

use ::bpf::{
    device::{self, Instruction},
    map::Map,
    skb,
    socket::{self, Kind},
};
use ::cgroup::devices::{Attached, Hook, KeptPrograms, Program, Sharing};
use abi::Errno;
use handover::{
    parts::{
        BpfMap, BpfNumbers, BpfProgram, BpfPurpose, BpfSharing, GroupHook, GroupPrograms,
        SocketEvent, To,
    },
    section::Section,
    Bytes, Error, Record, Why,
};
use vfs::{FileOps, OpenFile};

use super::{
    links,
    maps::{self, Table},
    ProgramFile, LOADED,
};
use crate::{
    cgroup::{self, Filter, Id, ROOT},
    kexec::{
        memory::{gather, list_of, push},
        programs::refused,
    },
    log,
    sched::reschedule_if_needed,
};

const UNKNOWN: Why = Why::Value("a program that this kernel does not take");

/// All programs that there are, in the order of their numbers.
fn programs() -> Result<Vec<Arc<Filter>>, Errno> {
    let mut all = Vec::new();
    gather(&mut all, |take| {
        let loaded = LOADED.lock();
        loaded
            .programs
            .values()
            .filter_map(Weak::upgrade)
            .for_each(|filter| take(&filter));
    })?;
    Ok(all)
}

/// The maps that have too many bytes for a record.
pub fn maps_too_large() -> Result<Vec<Arc<Table>>, Errno> {
    let mut maps = maps::record::all()?;
    maps.retain(|map| map.is_too_large());
    Ok(maps)
}

/// Fails with `EIO` if there is a program that this kernel would not take from
/// a record, which the log names. The check asks for memory as the one of a new
/// program does, so this is for the time before the programs rest. One that
/// somebody loads later has just passed that.
pub fn try_programs() -> Result<(), Errno> {
    // They keep their maps, which are all there after this.
    let programs = programs()?;
    let maps = maps::record::all()?;
    let find = |number| {
        let at = maps.binary_search_by_key(&number, |map| map.id());
        at.ok().map(|at| maps[at].clone())
    };
    for filter in programs {
        let left = recorded(&filter)?;
        arrived(&left, find).map_err(|why| no("program", filter.id, &why))?;
        reschedule_if_needed();
    }
    Ok(())
}

/// Adds all of it to `record`, which has the control groups. Neither a program
/// nor a packet changes any of it by now.
pub fn leave(record: &mut Record) -> Result<(), Errno> {
    let numbers = BpfNumbers {
        map: maps::record::last(),
        program: LOADED.lock().last,
        link: links::last(),
    };
    let BpfNumbers { map, program, link } = numbers;
    if [map, program, link] == [0; 3] {
        return Ok(());
    }
    record.bpf_numbers = Some(numbers);
    for map in maps::record::all()? {
        let left = map.recorded()?;
        // The next kernel could not refuse it any more.
        Table::check_left(&left).map_err(|why| no("map", map.id(), &why))?;
        push(&mut record.bpf_maps, left)?;
        reschedule_if_needed();
    }
    for filter in programs()? {
        push(&mut record.bpf_programs, recorded(&filter)?)?;
        reschedule_if_needed();
    }
    let mut next = Some(ROOT);
    while let Some(id) = next {
        for hook in Hook::all() {
            if let Some(own) = attached(id, hook)? {
                push(&mut record.group_programs, own)?;
            }
        }
        next = cgroup::with_tree(|tree| tree.after(id));
    }
    Ok(())
}

/// The programs that group `id` has at `hook`, or `None` if nobody ever changed
/// those. Asks for memory without the lock of the hierarchy, as others wait for
/// that.
fn attached(id: Id, hook: Hook) -> Result<Option<GroupPrograms>, Errno> {
    let look = |take: &mut dyn FnMut(KeptPrograms<'_>)| {
        cgroup::with_tree(|tree| tree.kept_filters(id, hook).map(take))
            .map_err(|_| refused(&"a link holds a BPF program"))
    };
    let mut count = 0;
    look(&mut |kept| count = kept.numbers().len())?;
    let mut programs = list_of(count)?;
    let (mut shared, mut changes) = (Sharing::Alone, 1);
    look(&mut |kept| {
        // Nobody attaches one meanwhile.
        programs.extend(kept.numbers().take(count));
        (shared, changes) = (kept.sharing, kept.revision);
    })?;
    if programs.is_empty() && changes == 1 {
        return Ok(None);
    }
    Ok(Some(GroupPrograms {
        group: id,
        hook: hook_left(hook),
        sharing: match shared {
            Sharing::Alone => BpfSharing::Alone,
            Sharing::Overridable => BpfSharing::Overridable,
            Sharing::Several => BpfSharing::Several,
        },
        programs,
        revision: changes,
    }))
}

/// Why there is no change because of this `what`.
fn no(what: &str, number: u32, why: &Why) -> Errno {
    match why {
        Why::NoMemory => Errno::ENOMEM,
        why => refused(&format_args!("BPF {what} {number}: {why}")),
    }
}

fn recorded(filter: &Filter) -> Result<BpfProgram, Errno> {
    // Without `..`, as whoever adds a field has to see to it here.
    let Filter {
        id,
        program,
        name,
        uid,
        loaded,
    } = filter;
    let instructions = program.instructions();
    let mut bytes = list_of(size_of_val(instructions))?;
    bytes.extend(instructions.iter().flat_map(|one| one.encode()));
    Ok(BpfProgram {
        number: *id,
        purpose: match program {
            Program::Device(_) => BpfPurpose::Devices,
            Program::Packet(_) => BpfPurpose::Packets,
            Program::Socket(program) => match event_left(program.kind()) {
                Some(event) => BpfPurpose::Sockets(event),
                None => BpfPurpose::Filter,
            },
        },
        name: *name,
        user: *uid,
        loaded: *loaded,
        instructions: Bytes(bytes),
    })
}

/// The program of the last kernel, whose maps `find` finds by their numbers.
/// Nobody knows it yet.
fn arrived(left: &BpfProgram, find: impl Fn(u32) -> Option<Arc<Table>>) -> Result<Filter, Why> {
    let BpfProgram {
        number,
        purpose,
        name,
        user,
        loaded,
        instructions,
    } = left;
    let (chunks, _) = instructions.0.as_chunks();
    let mut raw = list_of(chunks.len()).map_err(|_| Why::NoMemory)?;
    raw.extend(chunks.iter().copied().map(Instruction::decode));
    let find = |number: i32| find(number as u32).map(|map| map as Arc<dyn Map>);
    let for_socket = |kind, raw| socket::Program::check(raw, kind, find).map(Program::Socket);
    let program = match purpose {
        BpfPurpose::Filter => for_socket(Kind::Filter, raw).map_err(|_| UNKNOWN),
        BpfPurpose::Sockets(event) => for_socket(event_again(event), raw).map_err(|_| UNKNOWN),
        BpfPurpose::Packets => skb::Program::check(raw, find)
            .map(Program::Packet)
            .map_err(|_| UNKNOWN),
        BpfPurpose::Devices => device::Program::check(raw)
            .map(Program::Device)
            .map_err(|_| UNKNOWN),
    };
    Ok(Filter {
        id: *number,
        program: program?,
        name: *name,
        uid: *user,
        loaded: *loaded,
    })
}

/// The maps and programs of a record, until the files are open that lead to
/// them.
#[derive(Default)]
pub struct Arrived {
    maps: BTreeMap<u32, Arc<Table>>,
    programs: BTreeMap<u32, Arc<Filter>>,
}

impl Arrived {
    /// Makes them again and attaches those that the control groups have, which
    /// are there. No process and no socket is yet.
    pub fn of(record: &Record) -> Result<Self, Error> {
        let of = |part: &'static str| move |why| Error { part, why };
        let mut all = Self::default();
        for left in &record.bpf_maps {
            let map = Table::arrived(left).inspect_err(|_| name("map", left.number, &left.name));
            let map = map.map_err(of(BpfMap::NAME))?;
            all.maps.insert(left.number, map);
            reschedule_if_needed();
        }
        for left in &record.bpf_programs {
            let program = arrived(left, |number| all.maps.get(&number).cloned());
            let program = program.inspect_err(|_| name("program", left.number, &left.name));
            let program = program.map_err(of(BpfProgram::NAME))?;
            all.programs.insert(left.number, Arc::new(program));
            reschedule_if_needed();
        }
        let Some(BpfNumbers { map, program, link }) = record.bpf_numbers else {
            return Ok(all);
        };
        maps::record::go_on(all.maps.values(), map);
        links::go_on_from(link);
        {
            let programs = all.programs.values();
            let mut loaded = LOADED.lock();
            loaded.last = program;
            loaded
                .programs
                .extend(programs.map(|filter| (filter.id, Arc::downgrade(filter))));
        }
        for left in &record.group_programs {
            all.attach(left).map_err(of(GroupPrograms::NAME))?;
        }
        Ok(all)
    }

    fn attach(&self, left: &GroupPrograms) -> Result<(), Why> {
        let GroupPrograms {
            group,
            hook,
            sharing,
            programs,
            revision,
        } = left;
        let hook = hook_again(hook);
        let filters = programs.iter().map(|number| self.programs.get(number));
        let filters = filters.map(Option::<&Arc<Filter>>::cloned).collect();
        let filters: Option<Vec<_>> = filters;
        let attached = Attached {
            sharing: match sharing {
                BpfSharing::Alone => Sharing::Alone,
                BpfSharing::Overridable => Sharing::Overridable,
                BpfSharing::Several => Sharing::Several,
            },
            filters: filters.ok_or(Why::Value("no such program"))?,
            revision: *revision,
        };
        let attached = cgroup::go_on_with_filters(*group, hook, attached);
        attached.map_err(|_| Why::Value("a program in the wrong place"))
    }

    pub fn map(&self, number: u32) -> Option<Arc<dyn FileOps>> {
        Some(self.maps.get(&number)?.clone())
    }

    pub fn program(&self, number: u32) -> Option<Arc<dyn FileOps>> {
        let filter = self.programs.get(&number)?.clone();
        Some(Arc::new(ProgramFile(filter)))
    }
}

/// Says which `what` of the last kernel this one does not take. Without it a
/// group could be open where it was closed.
fn name(what: &str, number: u32, name: &[u8; 16]) {
    let name = name.split(|&byte| byte == 0).next().unwrap_or_default();
    log!(
        Error,
        "Epitaph cannot go on with BPF {what} {number}, {:?}",
        alloc::string::String::from_utf8_lossy(name)
    );
}

/// The map or program that `file` leads to, if it does to one.
pub fn behind(file: &OpenFile) -> Option<To> {
    if let Some(map) = file.ops_as::<Table>() {
        return Some(To::BpfMap(map.id()));
    }
    let program = file.ops_as::<ProgramFile>()?;
    Some(To::BpfProgram(program.0.id))
}

fn hook_left(hook: Hook) -> GroupHook {
    match hook {
        Hook::Ingress => GroupHook::Received,
        Hook::Egress => GroupHook::Sent,
        Hook::Device => GroupHook::Devices,
        Hook::Socket(kind) => {
            GroupHook::Sockets(event_left(kind).expect("a group has no filter for sockets"))
        }
    }
}

fn hook_again(hook: &GroupHook) -> Hook {
    match hook {
        GroupHook::Received => Hook::Ingress,
        GroupHook::Sent => Hook::Egress,
        GroupHook::Devices => Hook::Device,
        GroupHook::Sockets(event) => Hook::Socket(event_again(event)),
    }
}

/// None for a filter, which waits for nothing.
fn event_left(kind: Kind) -> Option<SocketEvent> {
    Some(match kind {
        Kind::Create => SocketEvent::Create,
        Kind::Release => SocketEvent::Release,
        Kind::Bind4 => SocketEvent::Bind4,
        Kind::Bind6 => SocketEvent::Bind6,
        Kind::Connect4 => SocketEvent::Connect4,
        Kind::Connect6 => SocketEvent::Connect6,
        Kind::Send4 => SocketEvent::Send4,
        Kind::Send6 => SocketEvent::Send6,
        Kind::Filter => return None,
    })
}

fn event_again(event: &SocketEvent) -> Kind {
    match event {
        SocketEvent::Create => Kind::Create,
        SocketEvent::Release => Kind::Release,
        SocketEvent::Bind4 => Kind::Bind4,
        SocketEvent::Bind6 => Kind::Bind6,
        SocketEvent::Connect4 => Kind::Connect4,
        SocketEvent::Connect6 => Kind::Connect6,
        SocketEvent::Send4 => Kind::Send4,
        SocketEvent::Send6 => Kind::Send6,
    }
}
