//! What the threads of a record see the system through.

use alloc::sync::Arc;

use abi::CloneFlags;
use handover::{
    parts::{self, Kind, NamespaceFile, View, INITIAL},
    section::Section,
    Error, Record, Why,
};
use vfs::MountNs;

use super::{of, Made, Numbered, UserNamespaces};
use crate::{
    fs::places,
    ipc,
    namespace::{CgroupNs, Namespace, Namespaces, NetNs},
};

pub struct Views {
    /// What the first process of a machine sees.
    pub first: Arc<Namespaces>,
    users: Arc<UserNamespaces>,
    /// Those that a thread or a file has.
    each: Numbered<Namespace>,
    all: Numbered<Arc<Namespaces>>,
}

impl Views {
    /// Those of `record`, whose user namespaces are `users` and whose files are
    /// `among` these. The first tree is `mounts`.
    pub fn of(
        record: &Record,
        users: Arc<UserNamespaces>,
        among: &places::Arrived,
        mounts: Arc<MountNs>,
    ) -> Result<Self, Error> {
        let first = among.first().clone().with(mounts);
        let named = first.uts.go_on_as(&record.machine);
        named.map_err(of("machine"))?;
        let make = |left: &parts::Namespace| made(left, among);
        let namespaces = Numbered::of(&record.namespaces, |left| left.number, make);
        let namespaces = namespaces.map_err(of(parts::Namespace::NAME))?;
        let make = |left: &View| {
            // Without `..`, as whoever adds a field has to see to it here.
            let View {
                number: _,
                names,
                mounts,
                processes,
                groups,
                ipc,
                net,
            } = left;
            let mut view = (*first).clone();
            for number in [names, mounts, processes, groups, ipc, net] {
                if *number == INITIAL {
                    continue;
                }
                match namespaces.get(*number)? {
                    Namespace::Uts(uts) => view.uts = uts,
                    Namespace::Mount(mounts) => view.mounts = mounts,
                    Namespace::Pid(pids) => view.pids = pids,
                    Namespace::Cgroup(groups) => view.cgroup = groups,
                    Namespace::Ipc(ipc) => view.ipc = ipc,
                    Namespace::Net(net) => view.net = net,
                    _ => return Err(Why::Value("a namespace that no thread has")),
                }
            }
            let times = &record.view_times;
            if let Ok(at) = times.binary_search_by_key(&left.number, |own| own.view) {
                let time = |number| match number {
                    INITIAL => Ok(first.time.clone()),
                    _ => among.time(number),
                };
                view.time = time(times[at].time)?;
                view.time_for_children = time(times[at].for_children)?;
            }
            Ok(Arc::new(view))
        };
        let all = Numbered::of(&record.views, |left| left.number, make).map_err(of(View::NAME))?;
        Ok(Self {
            first,
            users,
            each: namespaces,
            all,
        })
    }

    /// The one that a file `left` by the last kernel leads to.
    pub fn of_file(&self, left: &NamespaceFile) -> Made<Namespace> {
        let number = left.namespace;
        let of_kind = |own: &Namespace| own.flag() == left.kind;
        if left.kind == CloneFlags::CLONE_NEWUSER.0 {
            return self.users.get(number).map(Namespace::User);
        }
        let found = match number {
            INITIAL => self.first.each().into_iter().find(of_kind),
            _ => Some(self.each.get(number)?).filter(of_kind),
        };
        found.ok_or(Why::Value("a file of no such namespace"))
    }

    /// The control group namespace with this number.
    pub fn groups(&self, number: u32) -> Made<Arc<CgroupNs>> {
        if number == INITIAL {
            return Ok(self.first.cgroup.clone());
        }
        match self.each.get(number)? {
            Namespace::Cgroup(own) => Ok(own),
            _ => Err(Why::Value("no such control group namespace")),
        }
    }

    /// The one whose objects of System V have this number for it.
    pub fn ipc(&self, number: u32) -> Made<Arc<ipc::Namespace>> {
        if number == INITIAL {
            return Ok(self.first.ipc.clone());
        }
        match self.each.get(number)? {
            Namespace::Ipc(own) => Ok(own),
            _ => Err(Why::Value("objects of no IPC namespace")),
        }
    }

    /// The network namespace with this number, for whatever has a hold of it.
    pub fn net(&self, number: u32) -> Made<NetNs> {
        if number == INITIAL {
            return Ok(NetNs::INITIAL);
        }
        match self.each.get(number)? {
            Namespace::Net(own) => Ok(own),
            _ => Err(Why::Value("no such network namespace")),
        }
    }

    pub fn get(&self, number: u32) -> Made<Arc<Namespaces>> {
        self.all.get(number)
    }
}

/// It came with the files, as a mount may show the one of a namespace.
fn made(left: &parts::Namespace, among: &places::Arrived) -> Made<Namespace> {
    Ok(match &left.kind {
        Kind::Names(_) => Namespace::Uts(among.names(left.number)?),
        Kind::Mounts => Namespace::Mount(among.with_number(left.number)?),
        Kind::Numbers(_) => Namespace::Pid(among.pids(left.number)?),
        Kind::Groups(_) => Namespace::Cgroup(among.groups(left.number)?),
        Kind::Ipc => Namespace::Ipc(among.ipc(left.number)?),
        Kind::Net => Namespace::Net(among.net(left.number)?),
        Kind::Time(_) => Namespace::Time(among.time(left.number)?),
    })
}
