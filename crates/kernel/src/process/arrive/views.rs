//! What the threads of a record see the system through.

use alloc::sync::Arc;

use handover::{
    parts::{Kind, Namespace, View, INITIAL},
    section::Section,
    Error, Record, Why,
};
use vfs::MountNs;

use super::{of, Made, Numbered, UserNamespaces};
use crate::namespace::{Namespaces, UtsNs};

pub struct Views {
    /// What the first process of a machine sees.
    pub first: Arc<Namespaces>,
    all: Numbered<Arc<Namespaces>>,
}

impl Views {
    /// Those of `record`, whose user namespaces are `users` and whose files are
    /// in `mounts`.
    pub fn of(
        record: &Record,
        users: &UserNamespaces,
        mounts: Arc<MountNs>,
    ) -> Result<Self, Error> {
        let first = Namespaces::initial(mounts);
        let named = first.uts.go_on_as(&record.machine);
        named.map_err(|_| of("machine")(TOO_LONG))?;
        let names = Numbered::of(
            &record.namespaces,
            |left| left.number,
            |left| made(left, users),
        );
        let names = names.map_err(of(Namespace::NAME))?;
        let make = |left: &View| {
            // Without `..`, as whoever adds a field has to see to it here.
            let View {
                number: _,
                names: own,
            } = left;
            let mut view = (*first).clone();
            if *own != INITIAL {
                view.uts = names.get(*own)?;
            }
            Ok(Arc::new(view))
        };
        let all = Numbered::of(&record.views, |left| left.number, make).map_err(of(View::NAME))?;
        Ok(Self { first, all })
    }

    pub fn get(&self, number: u32) -> Made<Arc<Namespaces>> {
        self.all.get(number)
    }
}

const TOO_LONG: Why = Why::Value("a name that is too long");

fn made(left: &Namespace, users: &UserNamespaces) -> Made<Arc<UtsNs>> {
    let Kind::Names(names) = &left.kind;
    UtsNs::arrived(left, names, users.get(left.owner)?).map_err(|_| TOO_LONG)
}
