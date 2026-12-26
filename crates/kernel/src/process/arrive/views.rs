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
    namespace::{Namespace, Namespaces, UtsNs},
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
        let first = Namespaces::initial(mounts);
        let named = first.uts.go_on_as(&record.machine);
        named.map_err(|_| of("machine")(TOO_LONG))?;
        let make = |left: &parts::Namespace| made(left, &users, among);
        let namespaces = Numbered::of(&record.namespaces, |left| left.number, make);
        let namespaces = namespaces.map_err(of(parts::Namespace::NAME))?;
        let make = |left: &View| {
            // Without `..`, as whoever adds a field has to see to it here.
            let View {
                number: _,
                names,
                mounts,
            } = left;
            let mut view = (*first).clone();
            for number in [names, mounts] {
                if *number == INITIAL {
                    continue;
                }
                match namespaces.get(*number)? {
                    Namespace::Uts(uts) => view.uts = uts,
                    Namespace::Mount(mounts) => view.mounts = mounts,
                    _ => return Err(Why::Value("a namespace that no thread has")),
                }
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

    pub fn get(&self, number: u32) -> Made<Arc<Namespaces>> {
        self.all.get(number)
    }
}

const TOO_LONG: Why = Why::Value("a name that is too long");

fn made(
    left: &parts::Namespace,
    users: &UserNamespaces,
    among: &places::Arrived,
) -> Made<Namespace> {
    Ok(match &left.kind {
        Kind::Names(names) => {
            let own = UtsNs::arrived(left, names, users.get(left.owner)?);
            Namespace::Uts(own.map_err(|_| TOO_LONG)?)
        }
        // It came with the files.
        Kind::Mounts => Namespace::Mount(among.with_number(left.number)?),
    })
}
