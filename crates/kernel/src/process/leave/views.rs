//! What the threads that leave see the system through.

use alloc::vec::Vec;

use abi::Errno;
use handover::parts::{Kind, Namespace, View, INITIAL};

use super::{shared::Shared, UserNamespaces};
use crate::{
    kexec::memory::{list_of, push},
    namespace::{Namespaces, UtsNs},
    process::Thread,
};

pub struct Views {
    all: Shared<Namespaces>,
    /// But for the initial one.
    names: Shared<UtsNs>,
}

impl Views {
    pub fn of<'a>(threads: impl Iterator<Item = &'a Thread>) -> Result<Self, Errno> {
        let all = Shared::of(threads.filter_map(Thread::live_namespaces))?;
        let names = all.list().iter().map(|own| own.uts.clone());
        let names = Shared::of(names.filter(|uts| !uts.origin.is_initial()))?;
        Ok(Self { all, names })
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
        let mut namespaces = list_of(self.names.len())?;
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
        let mut views = list_of(self.all.len())?;
        for (number, own) in self.all.all() {
            // Without `..`, as whoever adds a field has to see to it here.
            let Namespaces {
                uts,
                // The survey found that they are the first ones.
                mounts: _,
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
            push(&mut views, View { number, names })?;
        }
        Ok((namespaces, views))
    }
}
