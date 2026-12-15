use alloc::{collections::BTreeMap, sync::Arc};
use core::any::Any;

use abi::Errno;

use crate::{Fs, Net, Object, Result, Scope};

/// Every right that exists.
pub(crate) const FS_RIGHTS: Fs = Fs((Fs::LANDLOCK_ACCESS_FS_IOCTL_DEV.0 << 1) - 1);
const NET_RIGHTS: Net = Net((Net::LANDLOCK_ACCESS_NET_CONNECT_TCP.0 << 1) - 1);
const SCOPES: Scope = Scope((Scope::LANDLOCK_SCOPE_SIGNAL.0 << 1) - 1);

/// The rights that say something about a file that is no directory.
pub const FILE_RIGHTS: Fs = Fs(Fs::LANDLOCK_ACCESS_FS_EXECUTE.0
    | Fs::LANDLOCK_ACCESS_FS_WRITE_FILE.0
    | Fs::LANDLOCK_ACCESS_FS_READ_FILE.0
    | Fs::LANDLOCK_ACCESS_FS_TRUNCATE.0
    | Fs::LANDLOCK_ACCESS_FS_IOCTL_DEV.0);

/// The most rules of one ruleset. They are in memory of the kernel that
/// nobody is charged for.
pub const MAX_RULES: usize = 1 << 16;

/// What a ruleset takes away but for what its rules allow.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Handled {
    pub fs: Fs,
    pub net: Net,
    /// What no rule allows: to reach out of the domain in these ways.
    pub scoped: Scope,
}

/// Keeps the file that an [`Object`] names, so that no other gets the name.
pub type Pin = Arc<dyn Any + Send + Sync>;

#[derive(Clone)]
struct Beneath {
    allowed: Fs,
    _pin: Pin,
}

/// What a program writes before it takes it on itself.
#[derive(Clone)]
pub struct Ruleset {
    pub(crate) handled: Handled,
    files: BTreeMap<Object, Beneath>,
    ports: BTreeMap<u16, Net>,
}

impl Ruleset {
    /// A ruleset without rules. `EINVAL` for rights that do not exist, and
    /// `ENOMSG` for one that handles nothing.
    pub fn new(handled: Handled) -> Result<Ruleset> {
        let Handled { fs, net, scoped } = handled;
        if !FS_RIGHTS.contains(fs) || !NET_RIGHTS.contains(net) || !SCOPES.contains(scoped) {
            return Err(Errno::EINVAL);
        }
        if handled == Handled::default() {
            return Err(Errno::ENOMSG);
        }
        Ok(Ruleset {
            handled,
            files: BTreeMap::new(),
            ports: BTreeMap::new(),
        })
    }

    /// Whether a rule may allow `rights`: `ENOMSG` for none, and `EINVAL`
    /// for one the ruleset does not handle.
    pub fn check_fs(&self, rights: Fs) -> Result<()> {
        match rights {
            Fs(0) => Err(Errno::ENOMSG),
            _ if !self.handled.fs.contains(rights) => Err(Errno::EINVAL),
            _ => Ok(()),
        }
    }

    /// Allows `rights` on the file `object` and, if it is a directory, on
    /// everything beneath it, besides what rules before allowed there.
    pub fn allow_beneath(
        &mut self,
        object: Object,
        is_dir: bool,
        pin: Pin,
        rights: Fs,
    ) -> Result<()> {
        self.check_fs(rights)?;
        if !is_dir && !FILE_RIGHTS.contains(rights) {
            return Err(Errno::EINVAL);
        }
        if let Some(rule) = self.files.get_mut(&object) {
            rule.allowed |= rights;
            return Ok(());
        }
        self.has_room()?;
        let rule = Beneath {
            allowed: rights,
            _pin: pin,
        };
        self.files.insert(object, rule);
        Ok(())
    }

    /// Allows `rights` on the TCP port `port`.
    pub fn allow_port(&mut self, port: u64, rights: Net) -> Result<()> {
        if rights == Net(0) {
            return Err(Errno::ENOMSG);
        }
        if !self.handled.net.contains(rights) {
            return Err(Errno::EINVAL);
        }
        let port = u16::try_from(port).map_err(|_| Errno::EINVAL)?;
        if !self.ports.contains_key(&port) {
            self.has_room()?;
        }
        *self.ports.entry(port).or_default() |= rights;
        Ok(())
    }

    fn has_room(&self) -> Result<()> {
        match self.files.len() + self.ports.len() < MAX_RULES {
            true => Ok(()),
            false => Err(Errno::E2BIG),
        }
    }

    /// What the rule on `object` itself allows.
    pub(crate) fn on_file(&self, object: Object) -> Fs {
        self.files
            .get(&object)
            .map_or(Fs(0), |beneath| beneath.allowed)
    }

    /// What the rule on `port` allows.
    pub(crate) fn on_port(&self, port: u16) -> Net {
        self.ports.get(&port).copied().unwrap_or_default()
    }
}
