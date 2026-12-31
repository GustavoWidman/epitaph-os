//! What the mounts of the machine show, on its way to the next kernel. The
//! files on a disk are there again once its filesystem
//! [goes on](super::resume), and those [in memory](super::memory) are
//! in the record. A filesystem whose files the kernel makes itself is made
//! anew, and has its device number and its options from the last one.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    string::String,
    sync::Arc,
    vec::Vec,
};
use core::{any::Any, mem, sync::atomic::Ordering};

use abi::Errno;
use cred::{record, Cred};
use handover::{
    parts::{
        self, Devpts, FuseConnection, KernelFilesystem, Kind, NamedFile, Place, Shows,
        CONTROL_GROUPS, INITIAL, OVERLAY, PIPES, VARIABLES,
    },
    section::Section,
    sort_by_key, Error, Record, Why,
};
use landlock::{Object, Pin};
use overlay::Overlay;
use vfs::{
    nothing,
    notify::Watched,
    places::{self, Files, Held, Known, Mounts, Trees, NO_FILESYSTEM},
    tmpfs::Tmpfs,
    Dev, FileSystem, Inode, MountNs, OpenFile, Path, NOTHING,
};

use super::{
    autofs::Autofs,
    cairn::CairnFs,
    devpts::DevPts,
    efivars,
    ext4::{self, Ext4Fs},
    fuse::{self, FuseFs},
    memory,
    nfs::{self, NfsFs},
    nfsd::control::{self, Control},
    nsfs, overlays,
    pseudo::{self, Huge},
    pstore,
    resume::OnDisks,
    vfat, vfs, DEVFS, MEMFD, NEXT_MINOR,
};
use crate::{
    cgroup,
    ipc::{
        self,
        mqueue::{self, Queue, Queues},
    },
    kexec::{
        kept::Kept,
        memory::{bytes_of, list_of, push},
        programs::refused,
    },
    log,
    mm::asked,
    namespace::{CgroupNs, First, Namespace, Net, NetNs, PidNs, TimeNs, UtsNs},
    process::arrive,
    procfs::ProcFs,
    sysfs::SysFs,
    terminal::Terminal,
};

/// How the next kernel has a filesystem again.
enum Way {
    /// From its disk.
    Disk,
    Memory(Arc<Tmpfs>),
    /// From its layers.
    Overlay(Arc<Overlay>),
    /// From another machine, which has its files.
    Server(Arc<NfsFs>),
    /// From a program, which has its files.
    Program(Arc<FuseFs>),
    /// Made by itself.
    Made,
}

impl Way {
    /// Whether the kernel has to ask somebody for the files, whom the next one
    /// cannot ask before its programs run.
    fn is_elsewhere(&self) -> bool {
        matches!(self, Self::Server(_) | Self::Program(_))
    }
}

/// Why the next kernel cannot have the mount at `path`, or what that shows, if
/// it cannot.
pub fn in_the_way(path: &Path) -> Option<&'static str> {
    let of_mount = places::in_the_way(path);
    let of_namespace = || {
        let is_own = nsfs::at(path).is_some() && nsfs::mount_id() == Some(path.mount_id());
        is_own.then_some("a mount that only this kernel has")
    };
    of_mount
        .or_else(of_namespace)
        .or_else(|| way_of(path.filesystem()).err())
}

fn way_of(filesystem: &Arc<dyn FileSystem>) -> Result<Way, &'static str> {
    let any: Arc<dyn Any + Send + Sync> = filesystem.clone();
    let any = match any.downcast::<Tmpfs>() {
        Ok(tmpfs) => return Ok(Way::Memory(tmpfs)),
        Err(any) => any,
    };
    let any = match any.downcast::<Overlay>() {
        Ok(overlay) => {
            if overlay.mounter().domain.is_some() {
                return Err("an overlay that somebody within a Landlock domain mounted");
            }
            if let Some(why) = overlays::why_not_left(&overlay) {
                return Err(why);
            }
            let is_there = overlay.layers().all(has_numbers);
            let why = "an overlay with a layer that the next kernel cannot have";
            return is_there.then_some(Way::Overlay(overlay)).ok_or(why);
        }
        Err(any) => any,
    };
    let any = match any.downcast::<NfsFs>() {
        Ok(served) => return Ok(Way::Server(served)),
        Err(any) => any,
    };
    let any = match any.downcast::<FuseFs>() {
        Ok(served) => {
            return match served.why_not_left() {
                Some(why) => Err(why),
                None => Ok(Way::Program(served)),
            };
        }
        Err(any) => any,
    };
    if let Some(huge) = any.downcast_ref::<Huge>() {
        return Ok(Way::Memory(huge.tree().clone()));
    }
    if any.is::<Ext4Fs>() || any.is::<CairnFs>() || filesystem.name() == vfat::NAME {
        return Ok(Way::Disk);
    }
    let why_not = if let Some(sys) = any.downcast_ref::<SysFs>() {
        let is_gone = sys.net().try_hold().is_none();
        is_gone.then_some("a sysfs of a network namespace that is gone")
    } else if let Some(autofs) = any.downcast_ref::<Autofs>() {
        autofs.why_not_left()
    } else if let Some(queues) = any.downcast_ref::<Queues>() {
        mqueue::record::why_not_left(queues)
    } else {
        match filesystem.name() {
            // There are no files in the last unless something in the way is
            // mounted.
            NOTHING | "devpts" | "efivarfs" | "fusectl" | "nsfs" | "proc" => None,
            cgroup::files::NAME => cgroup::files::why_not_left(&**filesystem),
            "configfs" | "debugfs" | "rpc_pipefs" | "tracefs" => {
                pseudo::why_not_left(&**filesystem)
            }
            pstore::NAME => pstore::why_not_left(&**filesystem),
            "nfsd" => Some("the files that the NFS server is run by"),
            _ => Some("a filesystem that the next kernel cannot make again"),
        }
    };
    why_not.map_or(Ok(Way::Made), Err)
}

/// Whether the next kernel has the files of `filesystem` before any program has
/// one open: from its disk or out of memory.
pub fn has_files(filesystem: &Arc<dyn FileSystem>) -> bool {
    matches!(way_of(filesystem), Ok(Way::Disk | Way::Memory(_)))
}

/// Whether whoever looks up a name of `filesystem`, which the next kernel can
/// have, waits for a disk at most, and not for a server.
pub fn is_on_disk(filesystem: &Arc<dyn FileSystem>) -> bool {
    match way_of(filesystem) {
        Ok(Way::Disk) => true,
        Ok(Way::Overlay(_)) => !overlays::has_served_layer(filesystem),
        _ => false,
    }
}

/// Whether the next kernel has the file at `path` and finds it by its number.
fn has_numbers(path: &Path) -> bool {
    places::in_the_way(path).is_none() && why_not_watched(path.filesystem()).is_none()
}

/// The filesystems that go into a record, with a number each.
pub struct Filesystems {
    on_disks: Vec<(Dev, u32)>,
    in_memory: Vec<(u32, Arc<Tmpfs>)>,
    memory_at: ByDevice,
    made: Vec<KernelFilesystem>,
    made_at: ByDevice,
    /// Those of `made` that have the names of terminals.
    terminals: Vec<Devpts>,
    /// Those of `made` that show the processes of a nested namespace.
    processes: Vec<(u32, PidNs)>,
    /// Those of `made` that show the interfaces of another namespace than the
    /// first, or its server of NFS.
    interfaces: Vec<(u32, Net)>,
    /// Those of `made` that have layers.
    overlays: Vec<(u32, Arc<Overlay>)>,
    /// Those of `made` whose files a server has.
    served: Vec<nfs::record::Numbered>,
    /// Those of `made` whose files a program has.
    of_programs: Vec<fuse::record::Numbered>,
    /// The numbers rise, those of disks come first.
    last: u32,
}

/// The places of filesystems in a list, by their device numbers: a machine has
/// thousands of them, and asks for each several times.
#[derive(Default)]
struct ByDevice(BTreeSet<(u64, usize)>);

impl ByDevice {
    /// For how many it asks for memory at once.
    const COUNT: usize = 512;
    /// More than one of them takes, with the tree at its emptiest.
    const EACH: usize = 64;

    /// Those with the number `device`, which are few.
    fn at(&self, device: u64) -> impl Iterator<Item = usize> + use<'_> {
        let own = self.0.range((device, 0)..=(device, usize::MAX));
        own.map(|(_, place)| *place)
    }

    fn add(&mut self, device: u64, place: usize) -> Result<(), Errno> {
        let is_short = self.0.len().is_multiple_of(Self::COUNT);
        if is_short && !asked::has_room(Self::COUNT * Self::EACH) {
            return Err(Errno::ENOMEM);
        }
        self.0.insert((device, place));
        Ok(())
    }
}

impl Filesystems {
    /// Those of `record`, which are on disks, and that of `/dev`, which is
    /// there whether or not somebody mounted it.
    pub fn of(record: &Record) -> Result<Self, Errno> {
        let parts = &record.disk_filesystems;
        let mut on_disks = list_of(parts.len())?;
        on_disks.extend(parts.iter().map(|at| (Dev::decode(at.device), at.number)));
        let mut filesystems = Self {
            on_disks,
            in_memory: Vec::new(),
            memory_at: ByDevice::default(),
            made: Vec::new(),
            made_at: ByDevice::default(),
            terminals: Vec::new(),
            processes: Vec::new(),
            interfaces: Vec::new(),
            overlays: Vec::new(),
            served: Vec::new(),
            of_programs: Vec::new(),
            last: parts.last().map_or(0, |last| last.number),
        };
        if let Some(devices) = DEVFS.get() {
            filesystems.number_in_memory(devices)?;
        }
        Ok(filesystems)
    }

    /// The number of `filesystem`, which gets one if it has none.
    pub fn know(
        &mut self,
        filesystem: &Arc<dyn FileSystem>,
        is_internal: bool,
    ) -> Result<Known, Why> {
        let dev = filesystem.dev();
        let is_of_queues = filesystem.name() == mqueue::NAME;
        let is_nameless = || MEMFD.get().is_some_and(|(own, _)| own.dev() == dev);
        if is_internal && !is_of_queues && !is_nameless() {
            return Err(Why::Value("a file that only this kernel has"));
        }
        let way = way_of(filesystem).map_err(Why::Value)?;
        let is_served = way.is_elsewhere();
        let is_elsewhere = is_served || overlays::has_served_layer(filesystem);
        let (number, is_made) = match way {
            Way::Disk => {
                let own = self.on_disks.iter().find(|(own, _)| *own == dev);
                let own = own.ok_or(Why::Value("a disk that is not at rest"))?;
                (Ok(own.1), false)
            }
            Way::Memory(tmpfs) => (self.number_in_memory(&tmpfs), false),
            Way::Overlay(overlay) => (self.number_overlay(&overlay), false),
            Way::Server(served) => (self.number_served(&served), false),
            Way::Program(served) => (self.number_of_program(&served), false),
            Way::Made => (self.number_made(&**filesystem), true),
        };
        let number = number.map_err(|_| Why::NoMemory)?;
        Ok(Known {
            number,
            is_made,
            keeps_numbers: !is_made && !is_served || has_fixed_numbers(filesystem),
            is_elsewhere,
        })
    }

    fn number_in_memory(&mut self, filesystem: &Arc<Tmpfs>) -> Result<u32, Errno> {
        let device = filesystem.dev().encode();
        for place in self.memory_at.at(device) {
            let (number, own) = &self.in_memory[place];
            if Arc::ptr_eq(own, filesystem) {
                return Ok(*number);
            }
        }
        self.memory_at.add(device, self.in_memory.len())?;
        self.last += 1;
        push(&mut self.in_memory, (self.last, filesystem.clone()))?;
        Ok(self.last)
    }

    fn number_overlay(&mut self, overlay: &Arc<Overlay>) -> Result<u32, Errno> {
        let last = self.last;
        let number = self.number_made(&**overlay)?;
        if number > last {
            push(&mut self.overlays, (number, overlay.clone()))?;
        }
        Ok(number)
    }

    fn number_served(&mut self, served: &Arc<NfsFs>) -> Result<u32, Errno> {
        let last = self.last;
        let number = self.number_made(&**served)?;
        if number > last {
            push(&mut self.served, (number, served.clone()))?;
        }
        Ok(number)
    }

    fn number_of_program(&mut self, served: &Arc<FuseFs>) -> Result<u32, Errno> {
        let last = self.last;
        let number = self.number_made(&**served)?;
        if number > last {
            push(&mut self.of_programs, (number, served.clone()))?;
        }
        Ok(number)
    }

    /// Two that look the same are one to whoever uses them.
    fn number_made(&mut self, filesystem: &dyn FileSystem) -> Result<u32, Errno> {
        // With a comma before each.
        let any: &dyn Any = filesystem;
        let options = match any.downcast_ref::<Autofs>() {
            Some(autofs) => autofs.settings(),
            None => filesystem.options(),
        };
        let options = options.strip_prefix(',').unwrap_or(&options);
        let mut part = KernelFilesystem {
            number: 0,
            kind: bytes_of(filesystem.name().as_bytes())?,
            device: filesystem.dev().encode(),
            options: bytes_of(options.as_bytes())?,
            shows: match cgroup::files::first_of(filesystem) {
                Some(group) if group != cgroup::ROOT => Shows::Groups(group),
                // `leave` finds out which processes.
                _ => Shows::All,
            },
        };
        for place in self.made_at.at(part.device) {
            let own = &self.made[place];
            part.number = own.number;
            if *own == part {
                return Ok(own.number);
            }
        }
        self.made_at.add(part.device, self.made.len())?;
        self.last += 1;
        part.number = self.last;
        push(&mut self.made, part)?;
        if let Some(terminals) = any.downcast_ref::<DevPts>() {
            push(&mut self.terminals, terminals.recorded(self.last))?;
        }
        if let Some(proc) = any.downcast_ref::<ProcFs>() {
            if !proc.namespace().is_initial() {
                push(&mut self.processes, (self.last, proc.namespace().clone()))?;
            }
        }
        if let Some(sys) = any.downcast_ref::<SysFs>() {
            if !sys.net().is_initial() {
                push(&mut self.interfaces, (self.last, sys.net().clone()))?;
            }
        }
        if let Some(control) = any.downcast_ref::<Control>() {
            if !control.net().is_initial() {
                push(&mut self.interfaces, (self.last, control.net().clone()))?;
            }
        }
        Ok(self.last)
    }

    /// Adds all but those on disks to `record`, and the pages of files to
    /// `kept`. The files that are `held` go along, and among the `credentials`
    /// those of who mounted an overlay or the files of a server.
    pub fn leave(
        self,
        held: Held,
        record: &mut Record,
        kept: &mut Kept,
        credentials: &mut overlays::Credentials<'_>,
    ) -> Result<(), Errno> {
        record.kernel_filesystems = self.made;
        record.devpts = self.terminals;
        let mut show = |number: u32, inode: u64, shows: fn(u32) -> Shows| {
            let mut all = record.namespaces.iter();
            let namespace = all.find(|left| left.inode == inode)?.number;
            let all = &mut record.kernel_filesystems;
            let at = all.binary_search_by_key(&number, |at| at.number);
            all[at.ok()?].shows = shows(namespace);
            Some(())
        };
        for (number, own) in &self.processes {
            show(*number, own.inode(), Shows::Processes).ok_or_else(|| {
                refused(&"a procfs of a PID namespace that nothing else leads to")
            })?;
        }
        for (number, own) in &self.interfaces {
            show(*number, own.origin.inode, Shows::Interfaces).ok_or_else(|| {
                refused(&"a filesystem of a network namespace that nothing else leads to")
            })?;
        }
        let variables = record.kernel_filesystems.iter();
        for at in variables.filter(|at| at.kind.0 == VARIABLES) {
            efivars::leave(at.number, &mut record.variable_files)?;
        }
        let is_served = |number: u32| {
            let (served, of_programs) = (&self.served, &self.of_programs);
            served.binary_search_by_key(&number, |own| own.0).is_ok()
                || (of_programs.binary_search_by_key(&number, |own| own.0)).is_ok()
        };
        let overlays = &self.overlays;
        let below = overlays::leave_all(overlays, held, is_served, record, credentials)?;
        let mut elsewhere = below.elsewhere;
        sort_by_key(&mut elsewhere, |(filesystem, _)| *filesystem);
        nfs::record::leave_all(&self.served, &elsewhere, record, credentials)?;
        fuse::record::leave_all(&self.of_programs, &elsewhere, record)?;
        memory::leave_all(&self.in_memory, below.nameless, record, kept)?;
        ext4::rest::leave_inodes(&self.on_disks, record)
    }
}

/// Where in the tree of files somebody has something, by the numbers of a
/// record.
pub struct Places<'a>(places::Leaving<'a>, &'a MountNs);

impl<'a> Places<'a> {
    /// With all mounts of `namespace`, whose filesystems `know` numbers.
    pub fn of(namespace: &'a MountNs, know: &'a mut places::Know<'a>) -> Result<Self, Errno> {
        let mut places = Self(places::Leaving::new(know), namespace);
        places.add_tree(namespace, INITIAL)?;
        Ok(places)
    }

    /// The namespace that the machine started with.
    pub fn first(&self) -> &'a MountNs {
        self.1
    }

    /// Adds the mounts of another namespace, which has this `number`, before
    /// anybody has a place in one.
    pub fn add_tree(&mut self, namespace: &MountNs, number: u32) -> Result<(), Errno> {
        let added = self.0.add_tree(namespace, number);
        added.map_err(|why| refused_at(&namespace.root(), why))
    }

    pub fn place(&mut self, path: &Path) -> Result<Place, Errno> {
        let place = self.0.place(path);
        place.map_err(|why| refused_at(path, why))
    }

    /// The number of the file that a rule of Landlock with this `pin` is on, or
    /// nothing if nobody can reach that any more.
    pub fn ruled(&mut self, pin: &Pin) -> Result<Option<u32>, Errno> {
        self.0.ruled(pin).map_err(|why| match why {
            Why::NoMemory => Errno::ENOMEM,
            why => refused(&format_args!("a Landlock rule: {why}")),
        })
    }

    /// The number of `filesystem`, whose files have the same numbers under the
    /// next kernel, for who has its file `inode` without a place.
    pub fn number_of(
        &mut self,
        filesystem: &Arc<dyn FileSystem>,
        inode: &Arc<dyn Inode>,
    ) -> Result<u32, Why> {
        self.0.number_of(filesystem, inode)
    }

    /// The number of a `filesystem` whose files the kernel makes itself, which
    /// may be mounted nowhere.
    pub fn number_of_made(&mut self, filesystem: &Arc<dyn FileSystem>) -> Result<u32, Errno> {
        let known = self.0.known(filesystem);
        let name = filesystem.name();
        let known = known.map_err(|why| refused(&format_args!("a filesystem {name}: {why}")))?;
        Ok(known.number)
    }

    /// Puts all into `record`, with the user namespaces of mounts among
    /// `users`. Returns the files that others have to see to.
    pub fn finish(
        self,
        namespace: &MountNs,
        record: &mut Record,
        users: &mut record::Leaving,
    ) -> Result<Held, Errno> {
        let device = NEXT_MINOR.load(Ordering::Relaxed);
        let held = self.0.finish(record, users, device);
        if let Some(next) = &mut record.next_numbers {
            next.namespace_files = nsfs::mount_id();
        }
        held.map_err(|why| refused_at(&namespace.root(), why))
    }
}

/// What a rule of Landlock with this `pin` is on, and why the next kernel
/// cannot find that, if it cannot.
pub fn rule_in_the_way(pin: &Pin) -> Option<(Vec<u8>, &'static str)> {
    places::rule_in_the_way(pin, |filesystem| way_of(filesystem).err())
}

/// Why the next kernel cannot watch files of `filesystem`, if it cannot.
pub fn why_not_watched(filesystem: &Arc<dyn FileSystem>) -> Option<&'static str> {
    match way_of(filesystem) {
        Ok(Way::Disk | Way::Memory(_) | Way::Overlay(_)) => None,
        Ok(Way::Server(_) | Way::Program(_)) => None,
        Ok(Way::Made) if has_fixed_numbers(filesystem) => None,
        Ok(Way::Made) => Some(places::MADE),
        Err(why) => Some(why),
    }
}

/// Whether `filesystem` has the files of control groups, or the directories of
/// rpc_pipefs. These are made anew but have the same numbers under the next
/// kernel.
fn has_fixed_numbers(filesystem: &Arc<dyn FileSystem>) -> bool {
    matches!(filesystem.name().as_bytes(), CONTROL_GROUPS | PIPES)
}

/// Says why the file at `path` has no place in the record.
fn refused_at(path: &Path, why: Why) -> Errno {
    match why {
        Why::NoMemory => Errno::ENOMEM,
        why => {
            let name = String::from_utf8_lossy(&path.name_from(&vfs().root())).into_owned();
            refused(&format_args!("{}: {why}", name.escape_debug()))
        }
    }
}

/// The filesystems of the last kernel, and what it had mounted. Whatever nobody
/// took from here is gone with this.
#[derive(Default)]
pub struct Arrived {
    on_disks: OnDisks,
    pub(super) in_memory: memory::Arrived,
    /// The numbers rise.
    made: Vec<(u32, Arc<dyn FileSystem>)>,
    overlays: overlays::Arrived,
    /// Those of `made` whose files servers have.
    served: nfs::record::Arrived,
    /// Those of `made` whose files programs have.
    of_programs: fuse::record::Arrived,
    /// Those with a master, by their numbers, until who has them open does.
    terminals: BTreeMap<u32, Arc<Terminal>>,
    /// The queues of `mq_open`, by their numbers.
    queues: BTreeMap<u32, Arc<Queue>>,
    /// The filesystems of those, and the namespaces that they belong to.
    directories: Vec<(u32, Arc<ipc::Namespace>)>,
    tree: Option<places::Arrived>,
    users: Arc<record::Arrived>,
    first: First,
    /// The others of UTS, by their numbers.
    names: Vec<(u32, Arc<UtsNs>)>,
    /// The same of processes.
    pids: Vec<(u32, PidNs)>,
    /// The same of control groups.
    groups: Vec<(u32, Arc<CgroupNs>)>,
    /// The same of System V, without their objects.
    ipcs: Vec<(u32, Arc<ipc::Namespace>)>,
    /// The same of the network, without anything in them.
    nets: Vec<(u32, NetNs)>,
    /// The same of time.
    times: Vec<(u32, Arc<TimeNs>)>,
    /// Those whose files mounts show, by their inodes, until the mounts are
    /// there.
    shown: BTreeMap<u64, Shown>,
}

/// A namespace whose file a mount shows.
enum Shown {
    /// By its number.
    Mounts(u32),
    Other(Namespace),
}

impl Arrived {
    /// Those of `users` are the owners of files in some mounts.
    pub fn new(on_disks: OnDisks, in_memory: memory::Arrived, users: record::Arrived) -> Self {
        Self {
            on_disks,
            in_memory,
            made: Vec::new(),
            overlays: overlays::Arrived::default(),
            served: nfs::record::Arrived::default(),
            of_programs: fuse::record::Arrived::default(),
            terminals: BTreeMap::new(),
            queues: BTreeMap::new(),
            directories: Vec::new(),
            tree: None,
            users: Arc::new(users),
            ..Self::default()
        }
    }

    /// The namespaces that this machine starts with, but for its mounts.
    pub fn first(&self) -> &First {
        &self.first
    }

    /// The namespace of UTS with this number in the record.
    pub fn names(&self, number: u32) -> Result<Arc<UtsNs>, Why> {
        let at = self.names.binary_search_by_key(&number, |(own, _)| *own);
        let at = at.map_err(|_| Why::Value("no such namespace of names"))?;
        Ok(self.names[at].1.clone())
    }

    /// The PID namespace with this number in the record.
    pub fn pids(&self, number: u32) -> Result<PidNs, Why> {
        if number == INITIAL {
            return Ok(PidNs::INITIAL);
        }
        let at = self.pids.binary_search_by_key(&number, |(own, _)| *own);
        let at = at.map_err(|_| Why::Value("no such PID namespace"))?;
        Ok(self.pids[at].1.clone())
    }

    /// The control group namespace with this number in the record.
    pub fn groups(&self, number: u32) -> Result<Arc<CgroupNs>, Why> {
        let at = self.groups.binary_search_by_key(&number, |(own, _)| *own);
        let at = at.map_err(|_| Why::Value("no such control group namespace"))?;
        Ok(self.groups[at].1.clone())
    }

    /// The namespace of System V with this number in the record.
    pub fn ipc(&self, number: u32) -> Result<Arc<ipc::Namespace>, Why> {
        if number == INITIAL {
            return Ok(self.first.ipc().clone());
        }
        let at = self.ipcs.binary_search_by_key(&number, |(own, _)| *own);
        let at = at.map_err(|_| Why::Value("no such IPC namespace"))?;
        Ok(self.ipcs[at].1.clone())
    }

    /// The network namespace with this number in the record.
    pub fn net(&self, number: u32) -> Result<NetNs, Why> {
        if number == INITIAL {
            return Ok(NetNs::INITIAL);
        }
        let at = self.nets.binary_search_by_key(&number, |(own, _)| *own);
        let at = at.map_err(|_| Why::Value("no such network namespace"))?;
        Ok(self.nets[at].1.clone())
    }

    /// The time namespace with this number in the record.
    pub fn time(&self, number: u32) -> Result<Arc<TimeNs>, Why> {
        let at = self.times.binary_search_by_key(&number, |(own, _)| *own);
        let at = at.map_err(|_| Why::Value("no such time namespace"))?;
        Ok(self.times[at].1.clone())
    }

    /// Makes the namespaces in `record` that are not of mounts.
    fn make_namespaces(&mut self, record: &Record) -> Result<(), Why> {
        for left in &record.namespaces {
            let owner = || self.users.get(left.owner);
            let made = match &left.kind {
                Kind::Names(names) => {
                    let own = UtsNs::arrived(left, names, owner()?)?;
                    push(&mut self.names, (left.number, own))
                }
                // Those of mounts are made with these.
                Kind::Mounts => Ok(()),
                Kind::Numbers(numbers) => {
                    // That comes before it.
                    let parent = self.pids(numbers.parent)?;
                    let own = PidNs::arrived(left, numbers, parent, owner()?);
                    let own = own.ok_or(Why::Value("a number that is there twice"))?;
                    push(&mut self.pids, (left.number, own))
                }
                Kind::Groups(group) => {
                    let own = CgroupNs::arrived(left, *group, owner()?);
                    let own = own.ok_or(Why::Value("no such control group"))?;
                    push(&mut self.groups, (left.number, own))
                }
                Kind::Ipc => {
                    let own = ipc::Namespace::arrived(left, owner()?);
                    push(&mut self.ipcs, (left.number, own))
                }
                Kind::Net => {
                    let own = NetNs::arrived(left, owner()?);
                    push(&mut self.nets, (left.number, own))
                }
                Kind::Time(offsets) => {
                    let own = TimeNs::arrived(left, offsets, owner()?);
                    push(&mut self.times, (left.number, own))
                }
            };
            made.map_err(|_| Why::NoMemory)?;
        }
        Ok(())
    }

    /// Finds the namespaces of `record` by their inodes, if a mount shows the
    /// file of one.
    fn find_shown(&mut self, record: &Record) -> Result<(), Why> {
        if !record.named_files.iter().any(NamedFile::is_of_namespace) {
            return Ok(());
        }
        let first = self.first.each().into_iter();
        let mut shown: BTreeMap<_, _> = first.map(|own| (own.inode(), Shown::Other(own))).collect();
        for left in &record.user_namespaces {
            let own = Namespace::User(self.users.get(left.number)?);
            shown.insert(left.inode, Shown::Other(own));
        }
        for left in &record.namespaces {
            let own = match left.kind {
                Kind::Mounts => Shown::Mounts(left.number),
                Kind::Names(_) => Shown::Other(Namespace::Uts(self.names(left.number)?)),
                Kind::Numbers(_) => Shown::Other(Namespace::Pid(self.pids(left.number)?)),
                Kind::Groups(_) => Shown::Other(Namespace::Cgroup(self.groups(left.number)?)),
                Kind::Ipc => Shown::Other(Namespace::Ipc(self.ipc(left.number)?)),
                Kind::Net => Shown::Other(Namespace::Net(self.net(left.number)?)),
                Kind::Time(_) => Shown::Other(Namespace::Time(self.time(left.number)?)),
            };
            shown.insert(left.inode, own);
        }
        self.shown = shown;
        Ok(())
    }

    /// The user namespaces of the last kernel, for its programs too.
    pub fn users(&self) -> Arc<record::Arrived> {
        self.users.clone()
    }

    /// Makes the mounts of `record`, if it has any, and what the kernel makes
    /// itself for them. Those are not in the record any more then.
    pub fn mount(&mut self, record: &mut Record) -> Result<(), Error> {
        let made = self.make_namespaces(record);
        let found = made.and_then(|()| self.find_shown(record));
        found.map_err(|why| Error {
            part: parts::Namespace::NAME,
            why,
        })?;
        let kinds = mem::take(&mut record.kernel_filesystems);
        let users = self.users.clone();
        let credentials = |record: &Record, number| arrive::credentials(record, number, &users);
        let overlays = overlays::Arrived::of(record, &kinds, credentials);
        self.overlays = overlays.map_err(|why| Error {
            part: "overlay",
            why,
        })?;
        let pids = |number| self.pids(number);
        let of_programs = fuse::record::Arrived::of(record, &kinds, &users, pids);
        self.of_programs = of_programs.map_err(|why| Error {
            part: FuseConnection::NAME,
            why,
        })?;
        for part in kinds.iter().filter(|part| part.kind.0 != OVERLAY) {
            let made = make(part, record, self);
            let made = made.map_err(|why| Error {
                part: "kernel filesystem",
                why,
            })?;
            self.made.push((part.number, made));
        }
        if record.mounts.is_empty() {
            return Ok(());
        }
        if let Some(next) = &record.next_numbers {
            NEXT_MINOR.fetch_max(next.device, Ordering::Relaxed);
            if let Some(id) = next.namespace_files {
                nsfs::go_on_as(id);
            }
        }
        let tree = places::Arrived::build(record, &mut *self, &users);
        let tree = tree.map_err(|why| Error { part: "mount", why })?;
        for name in tree.let_go() {
            let name = String::from_utf8_lossy(name);
            log!(
                Warning,
                "Epitaph has nothing at {}, so what was mounted there is gone",
                name.escape_debug()
            );
        }
        for (filesystem, namespace) in &self.directories {
            if let Some(id) = tree.internal_mount(*filesystem) {
                namespace.has_queues_at(id);
            }
        }
        self.tree = Some(tree);
        self.shown.clear();
        Ok(())
    }

    /// The first namespace, if the last kernel left its mounts.
    pub fn namespace(&self) -> Option<&Arc<MountNs>> {
        self.tree.as_ref().map(places::Arrived::namespace)
    }

    /// The one with this number in the record.
    pub fn with_number(&self, number: u32) -> Result<Arc<MountNs>, Why> {
        let own = self.tree.as_ref();
        let own = own.and_then(|tree| tree.with_number(number));
        own.cloned().ok_or(Why::Value("no such mount namespace"))
    }

    /// Has the daemon of an autofs that the last kernel `left` hear of visitors
    /// again, through the pipe that `file` finds by its number.
    pub fn go_on_with_daemon(
        &self,
        left: &parts::Autofs,
        file: impl Fn(u32) -> Result<Arc<OpenFile>, Why>,
    ) -> Result<(), Why> {
        let Some(daemon) = &left.daemon else {
            return Ok(());
        };
        let filesystem: Option<Arc<dyn Any + Send + Sync>> =
            self.made_with(left.filesystem).map(|own| own.clone() as _);
        let autofs = filesystem.and_then(|own| own.downcast::<Autofs>().ok());
        let (autofs, mounts) = autofs
            .zip(self.namespace())
            .ok_or(Why::Value("no such filesystem"))?;
        autofs.go_on(daemon, file(daemon.file)?, mounts)
    }

    /// The mounts whose files servers have.
    pub fn served(&mut self) -> &mut nfs::record::Arrived {
        &mut self.served
    }

    /// The filesystems whose files programs have.
    pub fn of_programs(&mut self) -> &mut fuse::record::Arrived {
        &mut self.of_programs
    }

    /// Has the servers of mounts be asked again, now that the network and all
    /// programs are there.
    pub fn begin_served(&self) -> Result<(), Errno> {
        self.of_programs.begin();
        self.served.begin()
    }

    /// The pseudo-terminal with this number in the record, once.
    pub fn take_terminal(&mut self, number: u32) -> Option<Arc<Terminal>> {
        self.terminals.remove(&number)
    }

    /// The queue of `mq_open` with this number in the record.
    pub fn queue(&self, number: u32) -> Result<Arc<Queue>, Why> {
        let queue = self.queues.get(&number).cloned();
        queue.ok_or(Why::Value("no such message queue"))
    }

    /// The id of the mount of files without a name, if somebody has one.
    pub fn internal_mount(&self) -> Option<u64> {
        let filesystem = self.in_memory.number_of_nameless()?;
        self.tree.as_ref()?.internal_mount(filesystem)
    }

    /// The file with this number in the filesystem with that one.
    pub fn file(&self, filesystem: u32, inode: u64) -> Result<Watched, Why> {
        let tree = self.tree.as_ref();
        let own = tree.and_then(|tree| tree.filesystem(filesystem)).cloned();
        let file = Files::inode(self, filesystem, inode);
        let file = own.zip(file);
        file.ok_or(Why::Value("a file that is not there"))
    }

    /// The location that the last kernel had at `place`.
    pub fn path(&mut self, place: &Place) -> Result<Path, Why> {
        self.in_tree(|tree, files| tree.path(place, files))
    }

    /// How a rule of Landlock names the `file` with this number in the record,
    /// what keeps that, and whether it is a directory.
    pub fn ruled(&mut self, file: u32) -> Result<(Object, Pin, bool), Why> {
        self.in_tree(|tree, files| tree.ruled(file, files))
    }

    fn in_tree<T>(
        &mut self,
        find: impl FnOnce(&mut places::Arrived, &mut dyn Files) -> Result<T, Why>,
    ) -> Result<T, Why> {
        let tree = self.tree.take();
        let mut tree = tree.ok_or(Why::Value("no mounts"))?;
        let found = find(&mut tree, &mut *self);
        self.tree = Some(tree);
        found
    }

    fn made_with(&self, number: u32) -> Option<&Arc<dyn FileSystem>> {
        let at = self.made.binary_search_by_key(&number, |(own, _)| *own);
        Some(&self.made[at.ok()?].1)
    }
}

impl Files for Arrived {
    fn filesystem(&mut self, number: u32, mounts: &Mounts<'_>) -> Result<Arc<dyn FileSystem>, Why> {
        if let Some(left) = self.overlays.take(number) {
            let made = left.build(mounts, |of, inode| Files::inode(self, of, inode))?;
            self.overlays.put(number, made);
        }
        let found = if let Some(disk) = self.on_disks.with_number(number) {
            disk.mount()
        } else if let Some(memory) = self.in_memory.with_number(number) {
            Some(Huge::of(memory.filesystem().clone()))
        } else if let Some(served) = self.of_programs.filesystem(number) {
            Some(served)
        } else {
            let made = self.made_with(number).cloned();
            made.or_else(|| self.overlays.made(number))
        };
        found.ok_or(Why::Value(NO_FILESYSTEM))
    }

    fn internal(&self, filesystem: u32) -> Option<Path> {
        let mut directories = self.directories.iter();
        if let Some((_, own)) = directories.find(|(own, _)| *own == filesystem) {
            return Some(own.queues_root().clone());
        }
        let memory = self.in_memory.with_number(filesystem)?;
        let (own, root) = MEMFD.get()?;
        Arc::ptr_eq(own, memory.filesystem()).then(|| root.clone())
    }

    fn inode(&self, filesystem: u32, inode: u64) -> Option<Arc<dyn Inode>> {
        if let Some(disk) = self.on_disks.with_number(filesystem) {
            return disk.inode(inode);
        }
        if let Some(memory) = self.in_memory.with_number(filesystem) {
            return memory.inode(inode);
        }
        if let Some(found) = self.overlays.inode(filesystem, inode) {
            return Some(found);
        }
        if let Some(found) = self.served.file(filesystem, inode) {
            return Some(found);
        }
        if let Some(found) = self.of_programs.file(filesystem, inode) {
            return Some(found);
        }
        let made = self.made_with(filesystem)?;
        match made.name().as_bytes() {
            CONTROL_GROUPS => cgroup::files::with_number(inode),
            PIPES => pseudo::directory(&**made, inode),
            _ => None,
        }
    }

    fn knows_numbers(&self, filesystem: u32) -> bool {
        match self.on_disks.with_number(filesystem) {
            Some(disk) => disk.knows_numbers(),
            None => {
                self.served.has(filesystem)
                    || self.of_programs.has(filesystem)
                    || self.overlays.made(filesystem).is_some()
            }
        }
    }

    fn namespace(&self, inode: u64, trees: &Trees) -> Option<Arc<dyn Inode>> {
        let own = match self.shown.get(&inode)? {
            Shown::Mounts(number) => Namespace::Mount(trees.with_number(*number)?.clone()),
            Shown::Other(own) => own.clone(),
        };
        Some(nsfs::inode(own))
    }
}

const NO_KIND: Why = Why::Value("no such kind of filesystem");
const NO_OPTIONS: Why = Why::Value("options that are not known");

/// Whether this kernel has filesystems like `left` and knows its options.
pub fn check(left: &KernelFilesystem) -> Result<(), Why> {
    let options = &left.options.0[..];
    let known = match str::from_utf8(&left.kind.0).unwrap_or_default() {
        NOTHING | "sysfs" | "fusectl" | "nsfs" | "nfsd" | mqueue::NAME => Ok(()),
        // Its layers have a part of their own.
        kind if kind.as_bytes() == OVERLAY => Ok(()),
        "autofs" => ::autofs::options::Shown::parse(options).map(drop),
        kind @ ("fuse" | "fuseblk") => fuse::check_options(options, kind == "fuseblk"),
        kind @ ("proc"
        | "devpts"
        | cgroup::files::NAME
        | "configfs"
        | "debugfs"
        | "tracefs"
        | "efivarfs"
        | pstore::NAME
        | "nfs"
        | "nfs4"
        | "rpc_pipefs") => super::check_option(kind.as_bytes(), options, &Cred::root()),
        _ => return Err(NO_KIND),
    };
    known.map_err(|_| NO_OPTIONS)
}

/// The filesystem `part` of `record` as the last kernel had it. Its terminals and
/// message queues are there with it, as something may be mounted on one, and join
/// those that have `arrived`.
fn make(
    part: &KernelFilesystem,
    record: &Record,
    arrived: &mut Arrived,
) -> Result<Arc<dyn FileSystem>, Why> {
    let KernelFilesystem {
        number,
        kind,
        device,
        options,
        shows,
    } = part;
    let (dev, options) = (Dev::decode(*device), &options.0[..]);
    let kind = str::from_utf8(&kind.0).unwrap_or_default();
    let made: Result<Arc<dyn FileSystem>, Errno> = match kind {
        NOTHING => Ok(nothing()),
        "proc" => {
            let shown = match shows {
                Shows::Processes(number) => arrived.pids(*number)?,
                _ => PidNs::INITIAL,
            };
            ProcFs::arrived(shown, options, dev).map(|made| made as _)
        }
        "sysfs" => match shows {
            Shows::Interfaces(number) => Ok(SysFs::arrived(&*arrived.net(*number)?, dev)),
            _ => Ok(SysFs::new(&Net::INITIAL)),
        },
        "nfsd" => {
            let net = match shows {
                Shows::Interfaces(number) => arrived.net(*number)?,
                _ => NetNs::INITIAL,
            };
            Ok(control::of_net(net, || dev))
        }
        "devpts" => {
            let mut all = record.devpts.iter();
            let left = all.find(|own| own.filesystem == *number);
            let left = left.ok_or(Why::Value("a devpts without its state"))?;
            let all = &record.pseudo_terminals;
            DevPts::arrived(dev, options, left, all, &mut arrived.terminals).map(|made| made as _)
        }
        cgroup::files::NAME => {
            let group = match shows {
                Shows::Groups(group) => *group,
                _ => cgroup::ROOT,
            };
            cgroup::files::arrived(dev, options, group)
        }
        "autofs" => Autofs::arrived(dev, options, *number, record).map(|made| made as _),
        "configfs" | "debugfs" | "rpc_pipefs" | "tracefs" => pseudo::arrived(kind, options, dev),
        "efivarfs" => {
            let files = record.variable_files.iter();
            let changed = files.filter(|file| file.filesystem == *number);
            efivars::arrived(options, dev, changed)
        }
        pstore::NAME => Ok(pstore::arrived(dev)),
        "nfs" | "nfs4" => {
            let mut all = record.nfs_mounts.iter();
            let left = all.find(|own| own.filesystem == *number);
            let left = left.ok_or(Why::Value("a mount of NFS without its state"))?;
            let mounter = arrive::credentials(record, left.mounter, &arrived.users)?;
            let net = arrived.net(left.net)?;
            Ok(arrived.served.make(part, record, mounter, net)? as _)
        }
        "fuse" | "fuseblk" => {
            let served = arrived.of_programs.filesystem(*number);
            Ok(served.ok_or(Why::Value("a filesystem of FUSE without its connection"))?)
        }
        "fusectl" => Ok(fuse::control(|| dev)),
        "nsfs" => Ok(nsfs::filesystem()),
        mqueue::NAME => {
            let mut all = record.queue_directories.iter();
            let left = all.find(|own| own.filesystem == *number);
            let left = left.ok_or(Why::Value("message queues without their directory"))?;
            let namespace = arrived.ipc(left.namespace)?;
            let queues = &namespace.mqueue;
            queues.go_on_as(left, dev, record, &mut arrived.queues)?;
            let made = queues.clone();
            push(&mut arrived.directories, (*number, namespace)).map_err(|_| Why::NoMemory)?;
            Ok(made as _)
        }
        _ => return Err(NO_KIND),
    };
    let made = made.map_err(|_| NO_OPTIONS)?;
    match made.dev() == dev {
        true => Ok(made),
        false => {
            log!(Error, "Epitaph has {kind} with another device number");
            Err(Why::Value("the device number of another filesystem"))
        }
    }
}
