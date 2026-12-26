//! What the threads that leave see the system through.

use alloc::{sync::Arc, vec::Vec};

use abi::Errno;
use handover::{
    parts::{Kind, Namespace, View, INITIAL},
    sort_by_key,
};
use vfs::MountNs;

use super::{shared::Shared, UserNamespaces};
use crate::{
    fs::places::Places,
    kexec::memory::{list_of, push},
    namespace::{Namespaces, UtsNs},
    process::Thread,
};

pub struct Views {
    all: Shared<Namespaces>,
    /// But for the initial one.
    names: Shared<UtsNs>,
    /// The same, the oldest first. Their numbers come after those of the names.
    mounts: Vec<Arc<MountNs>>,
}

impl Views {
    pub fn of<'a>(threads: impl Iterator<Item = &'a Thread>) -> Result<Self, Errno> {
        let all = Shared::of(threads.filter_map(Thread::live_namespaces))?;
        let names = all.list().iter().map(|own| own.uts.clone());
        let names = Shared::of(names.filter(|uts| !uts.origin.is_initial()))?;
        let mounts = all.list().iter().map(|own| own.mounts.clone());
        let mounts = Shared::of(mounts.filter(|mounts| !mounts.is_initial()))?;
        let mut mounts = mounts.into_all();
        sort_by_key(&mut mounts, |mounts| mounts.serial());
        Ok(Self { all, names, mounts })
    }

    /// Adds all mounts of each, before anybody has a place in one.
    pub fn add_trees(&self, places: &mut Places<'_>) -> Result<(), Errno> {
        let mut all = self.trees();
        all.try_for_each(|(number, mounts)| places.add_tree(mounts, number))
    }

    fn trees(&self) -> impl Iterator<Item = (u32, &Arc<MountNs>)> {
        (self.names.len() as u32 + 1..).zip(&self.mounts)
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

    pub fn number_of(&self, thread: &Thread) -> Result<u32, Errno> {
        self.all
            .number_of(&thread.live_namespaces().ok_or(Errno::ESRCH)?)
    }

    /// The namespaces whose owners are among the `users`, and which of them
    /// each view has.
    pub fn recorded(
        &self,
        users: &mut UserNamespaces,
    ) -> Result<(Vec<Namespace>, Vec<View>), Errno> {
        let mut namespaces = list_of(self.names.len() + self.mounts.len())?;
        for (number, uts) in self.names.all() {
            let origin = &uts.origin;
            let namespace = Namespace {
                number,
                inode: origin.inode,
                owner: users.number_of(&origin.owner)?,
                maker: origin.maker(),
                kind: Kind::Names(uts.names()),
            };
            push(&mut namespaces, namespace)?;
        }
        for (number, mounts) in self.trees() {
            let namespace = Namespace {
                number,
                inode: mounts.inode(),
                owner: users.number_of(mounts.owner())?,
                maker: mounts.maker(),
                kind: Kind::Mounts,
            };
            push(&mut namespaces, namespace)?;
        }
        let mut views = list_of(self.all.len())?;
        for (number, own) in self.all.all() {
            // Without `..`, as whoever adds a field has to see to it here.
            let Namespaces {
                uts,
                mounts,
                // The survey found that they are the first ones.
                pids: _,
                ipc: _,
                cgroup: _,
                net: _,
                time: _,
                time_for_children: _,
            } = &**own;
            let names = match uts.origin.is_initial() {
                true => INITIAL,
                false => self.names.number_of(uts)?,
            };
            let view = View {
                number,
                names,
                mounts: self.number_of_tree(mounts)?,
            };
            push(&mut views, view)?;
        }
        Ok((namespaces, views))
    }
}
