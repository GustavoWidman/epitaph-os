//! What the threads that leave see the system through, and the namespaces that
//! only a file or a mount keeps.

use alloc::{sync::Arc, vec::Vec};
use core::any::Any;

use abi::Errno;
use handover::{
    parts::{self, ApartTree, Kind, TreeHolder, View, ViewTime, INITIAL},
    sort_by_key, Record,
};
use vfs::{MountNs, OpenFile, Path};

use super::{shared::Shared, Everybody, UserNamespaces};
use crate::{
    cgroup::{self, Id},
    fs::{
        nsfs::{self, NsFile},
        places::Places,
    },
    ipc,
    kexec::{
        memory::{list_of, make_room, push},
        programs::refused,
    },
    namespace::{net, CgroupNs, Namespace, Namespaces, Net, NetNs, PidNs, TimeNs, UtsNs},
    pidfd::Target,
    process::{Group, Mm, Pid, Thread},
    procfs::ProcFs,
    sched::reschedule_if_needed,
};

pub struct Views {
    all: Shared<Namespaces>,
    /// The names of the machine, unless nobody can find them out any more.
    pub first_names: Option<Arc<UtsNs>>,
    /// But for the initial one.
    names: Shared<UtsNs>,
    /// The same, the oldest first. Their numbers come after those of the names.
    mounts: Vec<Arc<MountNs>>,
    /// The same, the ones that others were made in before those. Their numbers
    /// come after those of the mounts.
    pids: Vec<PidNs>,
    /// The same as of the names. Their numbers come after those of the PIDs.
    groups: Shared<CgroupNs>,
    /// Those of System V, unless nobody can find them any more.
    first_ipc: Option<Arc<ipc::Namespace>>,
    /// But for the first one. Their numbers come after those of the groups.
    ipcs: Shared<ipc::Namespace>,
    /// But for the initial one, the oldest first. Their numbers come after
    /// those of System V.
    nets: Vec<NetNs>,
    /// The same as of the names. Their numbers come after those of the network.
    times: Shared<TimeNs>,
    /// The trees of mounts that are in no namespace, each with the number of the
    /// file that it goes with. Their numbers come after those of time.
    apart: Vec<(u32, Arc<MountNs>)>,
    /// Those whose files are open or mounted, and those that a `proc` shows.
    kept: Vec<Namespace>,
}

impl Views {
    /// Those of `everybody` and of what they `named`, the ones whose files are
    /// among `files` or mounted, in the namespace `first` or in one of these,
    /// those that have segments which `spaces` map, and all of the network.
    pub fn of(
        everybody: &Everybody,
        files: &Shared<OpenFile>,
        spaces: &[Arc<Mm>],
        named: &[Target],
        first: &MountNs,
    ) -> Result<Self, Errno> {
        let threads = everybody.threads.iter();
        let threads = || threads.clone().filter_map(|leaving| leaving.task.user());
        let all = Shared::of(threads().filter_map(Thread::live_namespaces))?;
        let mut kept = Vec::new();
        let mut of_files = files.list().iter().filter_map(|file| kept_by(file));
        of_files.try_for_each(|own| push(&mut kept, own))?;
        for (root, working, _) in threads().filter_map(Thread::live_fs).map(|fs| fs.all()) {
            for own in [root, working].iter().filter_map(kept_at) {
                push(&mut kept, own)?;
            }
        }
        mounted_in(first, &mut kept)?;
        let mut apart = Vec::new();
        for (number, file) in files.all() {
            if let Some(tree) = file.tree() {
                mounted_in(tree, &mut kept)?;
                push(&mut apart, (number, tree.clone()))?;
            }
        }
        let mounts = all.list().iter().map(|own| own.mounts.clone());
        let mounts = Shared::of(
            mounts
                .chain(kept.iter().filter_map(of_mounts))
                .filter(is_later),
        )?;
        let mut mounts = mounts.into_all();
        sort_by_key(&mut mounts, |mounts| mounts.serial());
        // One shows only the files of younger ones, which come later here.
        let mut next = 0;
        while let Some(own) = mounts.get(next).cloned() {
            next += 1;
            let known = kept.len();
            mounted_in(&own, &mut kept)?;
            for more in kept[known..].iter().filter_map(of_mounts) {
                let at = mounts.binary_search_by_key(&more.serial(), |mounts| mounts.serial());
                if let Err(at) = at {
                    mounts.try_reserve(1).map_err(|_| Errno::ENOMEM)?;
                    mounts.insert(at, more);
                }
            }
        }
        let mut pids = Vec::new();
        let of_processes = everybody.processes.iter().map(|process| process.pid_ns());
        let of_children = all.list().iter().map(|own| &own.pids);
        let of_kept = kept.iter().filter_map(|own| match own {
            Namespace::Pid(own) => Some(own),
            _ => None,
        });
        let of_named = named.iter().map(Target::pid_ns);
        let mut all_pids = of_processes
            .chain(of_children)
            .chain(of_kept)
            .chain(of_named);
        all_pids.try_for_each(|own| add_pids(&mut pids, own))?;
        let names = || {
            let kept = kept.iter().filter_map(|own| match own {
                Namespace::Uts(uts) => Some(uts.clone()),
                _ => None,
            });
            all.list().iter().map(|own| own.uts.clone()).chain(kept)
        };
        let of_kept = kept.iter().filter_map(|own| match own {
            Namespace::Cgroup(own) => Some(own.clone()),
            _ => None,
        });
        let of_files = files.list().iter();
        let of_files = of_files.filter_map(|file| cgroup::files::namespace_of(file));
        let of_threads = all.list().iter().map(|own| own.cgroup.clone());
        let groups = of_threads.chain(of_kept).chain(of_files);
        let groups = Shared::of(groups.filter(|own| !own.is_initial()))?;
        let first_names = names().find(|uts| uts.origin.is_initial());
        let names = Shared::of(names().filter(|uts| !uts.origin.is_initial()))?;
        let of_kept = kept.iter().filter_map(|own| match own {
            Namespace::Ipc(own) => Some(own.clone()),
            _ => None,
        });
        let of_threads = all.list().iter().map(|own| own.ipc.clone());
        let mut found = shown_by(spaces)?;
        for ipc in of_threads.chain(of_kept) {
            push(&mut found, ipc)?;
        }
        let first_ipc = found.iter().find(|ipc| ipc.origin.is_initial()).cloned();
        let ipcs = Shared::of(found.into_iter().filter(|ipc| !ipc.origin.is_initial()))?;
        // Also one that only a socket has.
        let mut nets = net::all()?;
        nets.retain(|own| !own.is_initial());
        let of_kept = kept.iter().filter_map(|own| match own {
            Namespace::Time(own) => Some(own.clone()),
            _ => None,
        });
        let of_threads = all.list().iter();
        let of_threads =
            of_threads.flat_map(|own| [&own.time, &own.time_for_children].map(Arc::clone));
        let times = of_threads.chain(of_kept);
        let times = Shared::of(times.filter(|own| !own.is_initial()))?;
        Ok(Self {
            all,
            first_names,
            names,
            mounts,
            pids,
            groups,
            first_ipc,
            ipcs,
            nets,
            times,
            apart,
            kept,
        })
    }

    /// Adds all mounts of each, and those that are in none, before anybody has a
    /// place in one.
    pub fn add_trees(&self, places: &mut Places<'_>) -> Result<(), Errno> {
        let apart = self.apart().map(|(number, _, tree)| (number, tree));
        let mut all = self.trees().chain(apart);
        all.try_for_each(|(number, mounts)| places.add_tree(mounts, number))
    }

    fn trees(&self) -> impl Iterator<Item = (u32, &Arc<MountNs>)> {
        (self.names.len() as u32 + 1..).zip(&self.mounts)
    }

    /// Those with objects of System V, in the order of their numbers.
    pub fn ipcs(&self) -> impl Iterator<Item = (u32, &Arc<ipc::Namespace>)> {
        let first = self.first_ipc.iter().map(|ipc| (INITIAL, ipc));
        first.chain(self.new_ipcs())
    }

    fn new_ipcs(&self) -> impl Iterator<Item = (u32, &Arc<ipc::Namespace>)> {
        let before = self.before_ipcs();
        let all = self.ipcs.all();
        all.map(move |(number, ipc)| (before + number, ipc))
    }

    fn number_of_ipc(&self, own: &Arc<ipc::Namespace>) -> Result<u32, Errno> {
        if own.origin.is_initial() {
            return Ok(INITIAL);
        }
        Ok(self.before_ipcs() + self.ipcs.number_of(own)?)
    }

    fn number_of_names(&self, own: &Arc<UtsNs>) -> Result<u32, Errno> {
        match own.origin.is_initial() {
            true => Ok(INITIAL),
            false => self.names.number_of(own),
        }
    }

    fn number_of_tree(&self, own: &Arc<MountNs>) -> Result<u32, Errno> {
        if own.is_initial() {
            return Ok(INITIAL);
        }
        let serial = own.serial();
        let place = (self.mounts).binary_search_by_key(&serial, |mounts| mounts.serial());
        let place = place.map_err(|_| Errno::EAGAIN)?;
        Ok((self.names.len() + place) as u32 + 1)
    }

    pub fn number_of_pids(&self, own: &PidNs) -> Result<u32, Errno> {
        if own.is_initial() {
            return Ok(INITIAL);
        }
        let place = place_of(&self.pids, own).map_err(|_| Errno::EAGAIN)?;
        Ok((self.names.len() + self.mounts.len() + place) as u32 + 1)
    }

    fn pids(&self) -> impl Iterator<Item = (u32, &PidNs)> {
        ((self.names.len() + self.mounts.len()) as u32 + 1..).zip(&self.pids)
    }

    pub fn number_of_groups(&self, own: &Arc<CgroupNs>) -> Result<u32, Errno> {
        match own.is_initial() {
            true => Ok(INITIAL),
            false => Ok(self.before_groups() + self.groups.number_of(own)?),
        }
    }

    /// The last number that is not of control groups.
    fn before_groups(&self) -> u32 {
        (self.names.len() + self.mounts.len() + self.pids.len()) as u32
    }

    /// The last number that is not of System V.
    fn before_ipcs(&self) -> u32 {
        self.before_groups() + self.groups.len() as u32
    }

    /// The last number that is not of the network.
    fn before_nets(&self) -> u32 {
        self.before_ipcs() + self.ipcs.len() as u32
    }

    /// The network namespaces in the order of their numbers, but for the
    /// initial one.
    pub fn nets(&self) -> impl Iterator<Item = (u32, &NetNs)> {
        (self.before_nets() + 1..).zip(&self.nets)
    }

    /// The number of `own`, which something that goes on has a hold of.
    pub fn number_of_net(&self, own: &Net) -> Result<u32, Errno> {
        if own.is_initial() {
            return Ok(INITIAL);
        }
        let place = place_of_net(&self.nets, own).map_err(|_| Errno::EAGAIN)?;
        Ok(self.before_nets() + place as u32 + 1)
    }

    /// The last number that is not of time.
    fn before_times(&self) -> u32 {
        self.before_nets() + self.nets.len() as u32
    }

    fn number_of_time(&self, own: &Arc<TimeNs>) -> Result<u32, Errno> {
        match own.is_initial() {
            true => Ok(INITIAL),
            false => Ok(self.before_times() + self.times.number_of(own)?),
        }
    }

    /// The number of each tree that is in no namespace, and that of its file.
    fn apart(&self) -> impl Iterator<Item = (u32, u32, &Arc<MountNs>)> {
        let first = self.before_times() + self.times.len() as u32 + 1;
        let all = (first..).zip(&self.apart);
        all.map(|(number, (file, tree))| (number, *file, tree))
    }

    /// Whether nobody but the namespaces here names others from one of `all`
    /// groups. The next kernel would forget one that is removed.
    pub fn check_groups(&self, all: &[parts::Group]) -> Result<(), Errno> {
        let mut held = list_of(self.groups.len())?;
        held.extend(self.groups.list().iter().map(|own| own.root()));
        sort_by_key(&mut held, |group| *group);
        for parts::Group { number, .. } in all {
            let up_to = |last: Id| held.partition_point(|group| *group <= last);
            let count = up_to(*number) - up_to(*number - 1);
            if cgroup::with_tree(|tree| tree.viewpoints(*number)) as usize != count {
                return Err(refused(&"a control group that something else names"));
            }
        }
        Ok(())
    }

    /// Whether the PID namespaces have the numbers that `everybody` holds, and
    /// each as often as it is held. The next kernel cannot tell one that is
    /// missing from that of somebody outside.
    pub fn check_numbers(&self, everybody: &Everybody) -> Result<(), Errno> {
        let mut held: Vec<(u32, Pid)> = Vec::new();
        let mut hold = |own: &PidNs, ids: &[Pid]| {
            own.upward().try_for_each(|own| {
                let number = self.number_of_pids(own)?;
                let mut ids = ids.iter();
                ids.try_for_each(|id| push(&mut held, (number, *id)))
            })
        };
        for process in &everybody.processes {
            let Group { pgid, sid } = process.group();
            hold(process.pid_ns(), &[process.pid(), pgid, sid])?;
        }
        for leaving in &everybody.threads {
            let thread = leaving.task.user().ok_or(Errno::ESRCH)?;
            let process = thread.process();
            if thread.tid() != process.pid() {
                hold(process.pid_ns(), &[thread.tid()])?;
            }
        }
        sort_by_key(&mut held, |one| *one);
        for (number, own) in self.pids() {
            let from = held.partition_point(|(other, _)| *other < number);
            let held = &held[from..];
            let held = &held[..held.partition_point(|(other, _)| *other == number)];
            let mut ids = list_of(held.len())?;
            ids.extend(held.iter().map(|(_, id)| *id));
            if !own.is_held_by(&ids) {
                return Err(refused(&"a PID namespace with the number of nobody"));
            }
        }
        Ok(())
    }

    pub fn number_of(&self, thread: &Thread) -> Result<u32, Errno> {
        self.all
            .number_of(&thread.live_namespaces().ok_or(Errno::ESRCH)?)
    }

    /// The number that a file of `namespace` has for it.
    pub fn number_in_file(
        &self,
        namespace: &Namespace,
        users: &mut UserNamespaces,
    ) -> Result<u32, Errno> {
        match namespace {
            Namespace::User(own) => users.number_of(own),
            Namespace::Uts(own) => self.number_of_names(own),
            Namespace::Mount(own) => self.number_of_tree(own),
            Namespace::Pid(own) => self.number_of_pids(own),
            Namespace::Cgroup(own) => self.number_of_groups(own),
            Namespace::Ipc(own) => self.number_of_ipc(own),
            Namespace::Net(own) => self.number_of_net(own),
            Namespace::Time(own) => self.number_of_time(own),
        }
    }

    /// Adds the namespaces, whose owners are among the `users`, and which of
    /// them each view has.
    pub fn add_to(&self, record: &mut Record, users: &mut UserNamespaces) -> Result<(), Errno> {
        // A mount has only the inode of the one that it shows the file of.
        for own in &self.kept {
            self.number_in_file(own, users)?;
        }
        let mut namespaces = list_of(self.before_times() as usize + self.times.len())?;
        for (number, uts) in self.names.all() {
            let origin = &uts.origin;
            let namespace = parts::Namespace {
                number,
                inode: origin.inode,
                owner: users.number_of(&origin.owner)?,
                maker: origin.maker(),
                kind: Kind::Names(uts.names()),
            };
            push(&mut namespaces, namespace)?;
        }
        for (number, mounts) in self.trees() {
            let namespace = parts::Namespace {
                number,
                inode: mounts.inode(),
                owner: users.number_of(mounts.owner())?,
                maker: mounts.maker(),
                kind: Kind::Mounts,
            };
            push(&mut namespaces, namespace)?;
        }
        for (number, pids) in self.pids() {
            let origin = pids.origin().ok_or(Errno::EINVAL)?;
            let parent = pids
                .parent()
                .map_or(Ok(INITIAL), |own| self.number_of_pids(own))?;
            let namespace = parts::Namespace {
                number,
                inode: origin.inode,
                owner: users.number_of(&origin.owner)?,
                maker: origin.maker(),
                kind: Kind::Numbers(pids.recorded(parent)?),
            };
            push(&mut namespaces, namespace)?;
        }
        for (_, groups) in self.groups.all() {
            let origin = &groups.origin;
            let namespace = parts::Namespace {
                number: self.number_of_groups(groups)?,
                inode: origin.inode,
                owner: users.number_of(&origin.owner)?,
                maker: origin.maker(),
                kind: Kind::Groups(groups.root()),
            };
            push(&mut namespaces, namespace)?;
        }
        for (number, ipc) in self.new_ipcs() {
            let origin = &ipc.origin;
            let namespace = parts::Namespace {
                number,
                inode: origin.inode,
                owner: users.number_of(&origin.owner)?,
                maker: origin.maker(),
                kind: Kind::Ipc,
            };
            push(&mut namespaces, namespace)?;
        }
        for (number, net) in self.nets() {
            let origin = &net.origin;
            let namespace = parts::Namespace {
                number,
                inode: origin.inode,
                owner: users.number_of(&origin.owner)?,
                maker: origin.maker(),
                kind: Kind::Net,
            };
            push(&mut namespaces, namespace)?;
        }
        for (number, time) in self.times.all() {
            let origin = &time.origin;
            let namespace = parts::Namespace {
                number: self.before_times() + number,
                inode: origin.inode,
                owner: users.number_of(&origin.owner)?,
                maker: origin.maker(),
                kind: Kind::Time(time.recorded()),
            };
            push(&mut namespaces, namespace)?;
        }
        record.namespaces = namespaces;
        for (number, file, tree) in self.apart() {
            let owner = users.number_of(tree.owner())?;
            push(&mut record.apart_trees, ApartTree { number, owner })?;
            let tree = number;
            push(&mut record.tree_holders, TreeHolder { file, tree })?;
        }
        make_room(&mut record.views, self.all.len())?;
        for (number, own) in self.all.all() {
            // Without `..`, as whoever adds a field has to see to it here.
            let Namespaces {
                uts,
                mounts,
                pids,
                cgroup,
                ipc,
                net,
                time,
                time_for_children,
            } = &**own;
            let view = View {
                number,
                names: self.number_of_names(uts)?,
                mounts: self.number_of_tree(mounts)?,
                processes: self.number_of_pids(pids)?,
                groups: self.number_of_groups(cgroup)?,
                ipc: self.number_of_ipc(ipc)?,
                net: self.number_of_net(net)?,
            };
            push(&mut record.views, view)?;
            let time = ViewTime {
                view: number,
                time: self.number_of_time(time)?,
                for_children: self.number_of_time(time_for_children)?,
            };
            if [time.time, time.for_children] != [INITIAL; 2] {
                push(&mut record.view_times, time)?;
            }
        }
        Ok(())
    }
}

/// Where `own` is among `all`, or where it would be.
fn place_of(all: &[PidNs], own: &PidNs) -> Result<usize, usize> {
    let key = |own: &PidNs| (own.level(), own.inode());
    all.binary_search_by_key(&key(own), key)
}

/// Adds `own` and those that it is within to `all`, unless they are there.
fn add_pids(all: &mut Vec<PidNs>, own: &PidNs) -> Result<(), Errno> {
    for own in own.upward() {
        // Those around it came with it.
        let Err(place) = place_of(all, own) else {
            break;
        };
        make_room(all, 1)?;
        all.insert(place, own.clone());
    }
    Ok(())
}

/// Where `own` is among `all`, or where it would be.
fn place_of_net(all: &[NetNs], own: &Net) -> Result<usize, usize> {
    all.binary_search_by_key(&own.origin.inode, |net| net.origin.inode)
}

/// The namespace whose file this is, or that it shows.
fn kept_by(file: &OpenFile) -> Option<Namespace> {
    // That of one that `O_PATH` opened is only at its place.
    match file.ops_as::<NsFile>() {
        Some(own) => Some(own.namespace().clone()),
        None => kept_at(file.path()?),
    }
}

/// The namespace whose file is at `path`, or whose processes are there.
fn kept_at(path: &Path) -> Option<Namespace> {
    let of_file = nsfs::at(path).cloned();
    of_file.or_else(|| {
        let shown: &dyn Any = &**path.filesystem();
        let shown = shown.downcast_ref::<ProcFs>()?.namespace();
        (!shown.is_initial()).then(|| Namespace::Pid(shown.clone()))
    })
}

/// Adds those whose files or processes the mounts of `mounts` show.
fn mounted_in(mounts: &MountNs, all: &mut Vec<Namespace>) -> Result<(), Errno> {
    let mut done = Ok(());
    mounts.visit_roots(|root| {
        if let (Some(own), Ok(())) = (kept_at(root), done) {
            done = push(all, own);
        }
    });
    done
}

fn of_mounts(own: &Namespace) -> Option<Arc<MountNs>> {
    match own {
        Namespace::Mount(mounts) => Some(mounts.clone()),
        _ => None,
    }
}

/// Whether the machine did not start with it.
fn is_later(mounts: &Arc<MountNs>) -> bool {
    !mounts.is_initial()
}

/// Those whose segments `spaces` map, some of them more than once.
fn shown_by(spaces: &[Arc<Mm>]) -> Result<Vec<Arc<ipc::Namespace>>, Errno> {
    let mut all: Vec<Arc<ipc::Namespace>> = Vec::new();
    for mm in spaces {
        mm.with(|space| {
            let mut shown = ipc::record::shown_in(space);
            shown.try_for_each(|ipc| push(&mut all, ipc.clone()))
        })?;
        reschedule_if_needed();
    }
    Ok(all)
}
