use alloc::{sync::Arc, vec::Vec};
use core::fmt;

use abi::Errno;

use crate::{ruleset::FS_RIGHTS, Fs, Net, Object, Result, Ruleset, Scope};

/// The most rulesets a thread takes on itself.
pub const MAX_LAYERS: usize = 16;

/// The limits of a thread, which it passes on to the threads and programs it
/// starts.
///
/// A domain is the list of its layers. Each `landlock_restrict_self` makes a
/// layer of its own, so a domain has another for its ancestor exactly when
/// its list begins with the other's.
#[derive(Clone)]
pub struct Domain(Arc<Vec<Arc<Ruleset>>>);

/// What each layer still has to allow, for a question to be answered with
/// yes.
#[derive(Clone, Copy)]
pub(crate) struct Missing(pub(crate) [Fs; MAX_LAYERS]);

impl Missing {
    pub(crate) fn is_empty(&self) -> bool {
        self.0.iter().all(|&rights| rights == Fs(0))
    }

    /// Asks for `rights` only.
    pub(crate) fn narrow(&mut self, rights: Fs) {
        for missing in &mut self.0 {
            *missing = *missing & rights;
        }
    }

    /// What any layer does not allow.
    pub(crate) fn any(&self) -> Fs {
        self.0.iter().fold(Fs(0), |any, &rights| any | rights)
    }
}

impl Domain {
    /// The domain of a thread in `outer` that takes `ruleset` on itself as
    /// it is, which takes no memory for its rules. `E2BIG` if it has as many
    /// as a thread may have.
    pub fn enter(outer: Option<&Domain>, ruleset: &Ruleset) -> Result<Domain> {
        let outer = outer.map_or(&[][..], |outer| &outer.0);
        if outer.len() == MAX_LAYERS {
            return Err(Errno::E2BIG);
        }
        let mut layers = Vec::new();
        let room = layers.try_reserve_exact(outer.len() + 1);
        room.map_err(|_| Errno::ENOMEM)?;
        layers.extend_from_slice(outer);
        layers.push(Arc::new(ruleset.clone()));
        Ok(Domain(Arc::new(layers)))
    }

    /// The rulesets, the outermost first. The last one tells the domain from
    /// every other.
    pub fn layers(&self) -> &[Arc<Ruleset>] {
        &self.0
    }

    /// Whether the domain limits what its threads do with files.
    pub fn handles_fs(&self) -> bool {
        self.0.iter().any(|layer| layer.handled.fs != Fs(0))
    }

    /// The part of `rights` that every layer allows on a file. `up` is the
    /// file and the directories it is in, from there to the root.
    pub fn allowed(&self, rights: Fs, up: impl IntoIterator<Item = Object>) -> Fs {
        if !self.handles_fs() {
            return rights;
        }
        self.check_path(self.missing(rights), up, rights)
    }

    /// A pathname socket is reachable through every layer that the
    /// server already shares with the client. Each remaining layer
    /// must allow the socket by path.
    pub fn resolves_unix(
        &self,
        server: Option<&Domain>,
        up: impl IntoIterator<Item = Object>,
    ) -> bool {
        let right = Fs::LANDLOCK_ACCESS_FS_RESOLVE_UNIX;
        let mut missing = self.missing(right);
        if let Some(server) = server {
            for (level, layer) in self.0.iter().enumerate() {
                if !server.has(level, layer) {
                    break;
                }
                missing.0[level] = Fs(0);
            }
        }
        self.check_path(missing, up, right) == right
    }

    fn check_path(
        &self,
        mut missing: Missing,
        up: impl IntoIterator<Item = Object>,
        rights: Fs,
    ) -> Fs {
        for object in up {
            if missing.is_empty() {
                break;
            }
            self.allow(&mut missing, object);
        }
        rights & !missing.any()
    }

    /// What each layer has to allow of `rights` by a rule. To give a file
    /// another directory is for rules to allow in any layer that limits what
    /// is done with files, whether it handles that right or not: one from
    /// before the right existed counted on it.
    pub(crate) fn missing(&self, rights: Fs) -> Missing {
        let mut missing = Missing([Fs(0); MAX_LAYERS]);
        for (missing, layer) in missing.0.iter_mut().zip(self.0.iter()) {
            let handled = layer.handled.fs;
            *missing = match handled == Fs(0) {
                true => Fs(0),
                false => rights & (handled | Fs::LANDLOCK_ACCESS_FS_REFER),
            };
        }
        missing
    }

    /// What the file `object` alone, without the directories it is in, is
    /// not allowed.
    pub(crate) fn missing_on(&self, object: Object) -> Missing {
        let mut missing = self.missing(FS_RIGHTS);
        self.allow(&mut missing, object);
        missing
    }

    /// Takes what the rules on `object` allow from what is missing.
    pub(crate) fn allow(&self, missing: &mut Missing, object: Object) {
        for (missing, layer) in missing.0.iter_mut().zip(self.0.iter()) {
            if *missing != Fs(0) {
                *missing = *missing & !layer.on_file(object);
            }
        }
    }

    /// Whether the domain limits the ports that `right` is about.
    pub fn handles_port(&self, right: Net) -> bool {
        self.0
            .iter()
            .any(|layer| layer.handled.net.intersects(right))
    }

    /// Whether every layer allows `right` on the port `port`.
    pub fn allows_port(&self, right: Net, port: u16) -> bool {
        self.0.iter().all(|layer| {
            !layer.handled.net.intersects(right) || layer.on_port(port).contains(right)
        })
    }

    /// Whether the domain keeps its threads from reaching one in `other` in
    /// the way `scope` says: a layer that has it lets them reach only those
    /// who are under the same layer.
    pub fn keeps_from(&self, other: Option<&Domain>, scope: Scope) -> bool {
        self.0.iter().enumerate().any(|(level, layer)| {
            layer.handled.scoped.contains(scope)
                && !other.is_some_and(|other| other.has(level, layer))
        })
    }

    /// Whether a thread in `this` may look into one in `other`: it must not
    /// find a way out of its limits there, so the other has to have all of
    /// them.
    pub fn may_inspect(this: Option<&Domain>, other: Option<&Domain>) -> bool {
        let Some(this) = this else {
            return true;
        };
        let level = this.0.len() - 1;
        other.is_some_and(|other| other.has(level, &this.0[level]))
    }

    /// Whether `layer` is the one at `level`, and with it all those below.
    fn has(&self, level: usize, layer: &Arc<Ruleset>) -> bool {
        self.0
            .get(level)
            .is_some_and(|mine| Arc::ptr_eq(mine, layer))
    }
}

impl PartialEq for Domain {
    fn eq(&self, other: &Domain) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for Domain {}

impl fmt::Debug for Domain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Domain({} layers)", self.0.len())
    }
}
