//! What the threads that leave see the system through, and the namespaces that
//! only a file keeps.

use alloc::{sync::Arc, vec::Vec};

use abi::Errno;
use handover::{
    parts::{self, Kind, View, INITIAL},
    sort_by_key,
};
use vfs::{MountNs, OpenFile};

use super::{shared::Shared, UserNamespaces};
use crate::{
    fs::{
        nsfs::{self, NsFile},
        places::Places,
    },
    kexec::{
        memory::{list_of, push},
        programs::refused,
    },
    namespace::{Namespace, Namespaces, UtsNs},
    process::Thread,
};

pub struct Views {
    all: Shared<Namespaces>,
    /// The names of the machine, unless nobody can find them out any more.
    pub first_names: Option<Arc<UtsNs>>,
    /// But for the initial one.
    names: Shared<UtsNs>,
    /// The same, the oldest first. Their numbers come after those of the names.
    mounts: Vec<Arc<MountNs>>,
    /// Those whose files are open or mounted.
    kept: Vec<Namespace>,
}

impl Views {
    /// Those of `threads`, and the ones whose files are among `files` or
    /// mounted, in the namespace `first` or in one of these.
    pub fn of<'a>(
        threads: impl Iterator<Item = &'a Thread>,
        files: &Shared<OpenFile>,
        first: &MountNs,
    ) -> Result<Self, Errno> {
        let all = Shared::of(threads.filter_map(Thread::live_namespaces))?;
        let mut kept = Vec::new();
        let mut of_files = files.list().iter().filter_map(|file| kept_by(file));
        of_files.try_for_each(|own| push(&mut kept, own))?;
        mounted_in(first, &mut kept)?;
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
        let names = || {
            let kept = kept.iter().filter_map(|own| match own {
                Namespace::Uts(uts) => Some(uts.clone()),
                _ => None,
            });
            all.list().iter().map(|own| own.uts.clone()).chain(kept)
        };
        let first_names = names().find(|uts| uts.origin.is_initial());
        let names = Shared::of(names().filter(|uts| !uts.origin.is_initial()))?;
        Ok(Self {
            all,
            first_names,
            names,
            mounts,
            kept,
        })
    }

    /// Adds all mounts of each, before anybody has a place in one.
    pub fn add_trees(&self, places: &mut Places<'_>) -> Result<(), Errno> {
        let mut all = self.trees();
        all.try_for_each(|(number, mounts)| places.add_tree(mounts, number))
    }

    fn trees(&self) -> impl Iterator<Item = (u32, &Arc<MountNs>)> {
        (self.names.len() as u32 + 1..).zip(&self.mounts)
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
            other if other.is_initial() => Ok(INITIAL),
            other => Err(refused(&format_args!(
                "a file of a new {} namespace",
                other.kind()
            ))),
        }
    }

    /// The namespaces whose owners are among the `users`, and which of them
    /// each view has.
    pub fn recorded(
        &self,
        users: &mut UserNamespaces,
    ) -> Result<(Vec<parts::Namespace>, Vec<View>), Errno> {
        // A mount has only the inode of the one that it shows the file of.
        for own in &self.kept {
            self.number_in_file(own, users)?;
        }
        let mut namespaces = list_of(self.names.len() + self.mounts.len())?;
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
            let view = View {
                number,
                names: self.number_of_names(uts)?,
                mounts: self.number_of_tree(mounts)?,
                processes: INITIAL,
                groups: INITIAL,
            };
            push(&mut views, view)?;
        }
        Ok((namespaces, views))
    }
}

/// The namespace whose file this is.
fn kept_by(file: &OpenFile) -> Option<Namespace> {
    // That of one that `O_PATH` opened is only at its place.
    match file.ops_as::<NsFile>() {
        Some(own) => Some(own.namespace().clone()),
        None => nsfs::at(file.path()?).cloned(),
    }
}

/// Adds those whose files are mounted in `mounts`.
fn mounted_in(mounts: &MountNs, all: &mut Vec<Namespace>) -> Result<(), Errno> {
    let mut done = Ok(());
    mounts.visit_roots(|root| {
        if let (Some(own), Ok(())) = (nsfs::at(root), done) {
            done = push(all, own.clone());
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
