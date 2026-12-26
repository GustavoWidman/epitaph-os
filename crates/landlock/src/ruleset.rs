use alloc::sync::Arc;
use core::any::Any;

use abi::Errno;

use crate::{
    table::{Charge, Table},
    Fs, Net, Object, Result, Scope,
};

/// Every right that exists.
pub const FS_RIGHTS: Fs = Fs((Fs::LANDLOCK_ACCESS_FS_RESOLVE_UNIX.0 << 1) - 1);
pub const NET_RIGHTS: Net = Net((Net::LANDLOCK_ACCESS_NET_CONNECT_SEND_UDP.0 << 1) - 1);
pub const SCOPES: Scope = Scope((Scope::LANDLOCK_SCOPE_SIGNAL.0 << 1) - 1);

/// The rights that say something about a file that is no directory.
pub const FILE_RIGHTS: Fs = Fs(Fs::LANDLOCK_ACCESS_FS_EXECUTE.0
    | Fs::LANDLOCK_ACCESS_FS_WRITE_FILE.0
    | Fs::LANDLOCK_ACCESS_FS_READ_FILE.0
    | Fs::LANDLOCK_ACCESS_FS_TRUNCATE.0
    | Fs::LANDLOCK_ACCESS_FS_IOCTL_DEV.0
    | Fs::LANDLOCK_ACCESS_FS_RESOLVE_UNIX.0);

/// What a ruleset takes away but for what its rules allow.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Handled {
    pub fs: Fs,
    pub net: Net,
    /// What no rule allows: to reach out of the domain in these ways.
    pub scoped: Scope,
}

/// Keeps the file that an [`Object`] names, so that no other gets the name.
pub trait Anchor: Any + Send + Sync {
    /// Whether the file can still be reached. A rule on one that cannot says
    /// nothing any more, whatever goes by its name.
    fn stands(&self) -> bool;
}

/// An [`Anchor`] that the copies of a rule share.
pub type Pin = Arc<dyn Anchor>;

#[derive(Clone)]
struct Beneath {
    allowed: Fs,
    pin: Pin,
}

/// What the rules of a ruleset allow.
struct Rules {
    files: Table<Object, Beneath>,
    ports: Table<u16, Net>,
    /// Of both kinds. There may be as many as this can count.
    count: u32,
}

/// What a program writes before it takes it on itself.
///
/// A clone has the same rules in the same memory, until either gets more.
#[derive(Clone)]
pub struct Ruleset {
    pub(crate) handled: Handled,
    rules: Arc<Rules>,
    charge: Charge,
}

impl Ruleset {
    /// A ruleset without rules. `EINVAL` for rights that do not exist, and
    /// `ENOMSG` for one that handles nothing. `charge` hears of the memory
    /// its rules take.
    pub fn new(handled: Handled, charge: Charge) -> Result<Ruleset> {
        let Handled { fs, net, scoped } = handled;
        if !FS_RIGHTS.contains(fs) || !NET_RIGHTS.contains(net) || !SCOPES.contains(scoped) {
            return Err(Errno::EINVAL);
        }
        if handled == Handled::default() {
            return Err(Errno::ENOMSG);
        }
        Ok(Ruleset {
            handled,
            rules: Arc::new(Rules {
                files: Table::new(),
                ports: Table::new(),
                count: 0,
            }),
            charge,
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
        let known = self.rules.files.get(object).is_some();
        let charge = self.charge;
        let rules = self.change(!known)?;
        let new = Beneath {
            allowed: Fs(0),
            pin,
        };
        let rule = rules.files.entry(object, new.clone(), charge)?;
        if !rule.pin.stands() {
            *rule = new;
        }
        rule.allowed |= rights;
        rules.count += u32::from(!known);
        Ok(())
    }

    /// Allows `rights` on the port `port`.
    pub fn allow_port(&mut self, port: u64, rights: Net) -> Result<()> {
        if rights == Net(0) {
            return Err(Errno::ENOMSG);
        }
        if !self.handled.net.contains(rights) {
            return Err(Errno::EINVAL);
        }
        let port = u16::try_from(port).map_err(|_| Errno::EINVAL)?;
        let known = self.rules.ports.get(port).is_some();
        let charge = self.charge;
        let rules = self.change(!known)?;
        *rules.ports.entry(port, Net(0), charge)? |= rights;
        rules.count += u32::from(!known);
        Ok(())
    }

    /// The rules, to change them, which no other ruleset has then. `E2BIG`
    /// if they are to be more than can be.
    fn change(&mut self, more: bool) -> Result<&mut Rules> {
        if more && self.rules.count == u32::MAX {
            return Err(Errno::E2BIG);
        }
        if Arc::get_mut(&mut self.rules).is_none() {
            self.rules = Arc::new(Rules {
                files: self.rules.files.try_clone()?,
                ports: self.rules.ports.try_clone()?,
                count: self.rules.count,
            });
        }
        Ok(Arc::get_mut(&mut self.rules).expect("the rules are this ruleset's alone"))
    }

    pub fn handled(&self) -> Handled {
        self.handled
    }

    /// The same for two that have the same rules in the same memory.
    pub fn address_of_rules(&self) -> usize {
        Arc::as_ptr(&self.rules).addr()
    }

    /// What is allowed on each file that can still be reached.
    pub fn files(&self) -> impl Iterator<Item = (&Pin, Fs)> {
        let all = self.rules.files.entries();
        let all = all.map(|(_, own)| (&own.pin, own.allowed));
        all.filter(|(pin, _)| pin.stands())
    }

    /// What is allowed on each port.
    pub fn ports(&self) -> impl Iterator<Item = (u16, Net)> + '_ {
        self.rules
            .ports
            .entries()
            .map(|&(port, allowed)| (port, allowed))
    }

    /// What the rule on `object` itself allows.
    pub(crate) fn on_file(&self, object: Object) -> Fs {
        let rule = self.rules.files.get(object);
        rule.filter(|rule| rule.pin.stands())
            .map_or(Fs(0), |rule| rule.allowed)
    }

    /// What the rule on `port` allows.
    pub(crate) fn on_port(&self, port: u16) -> Net {
        self.rules.ports.get(port).copied().unwrap_or_default()
    }
}
