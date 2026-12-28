//! UTS namespaces: the names the system goes by, which `uname` reports and
//! `sethostname` and `setdomainname` change.

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};

use abi::Errno;
use cred::{Cred, NsKind, UserNs};
use handover::{
    parts::{self, Machine, Names},
    Bytes, Why,
};

use super::Origin;
use crate::{process::current, procfs, sync::IrqSpinLock};

/// `__NEW_UTS_LEN`.
pub const NAME_MAX: usize = 64;

/// The number Linux keeps for the initial one.
const INITIAL: u64 = 0xeffffffe;

const TOO_LONG: Why = Why::Value("a name that is too long");

static HOST_CHANGES: AtomicU64 = AtomicU64::new(0);
static DOMAIN_CHANGES: AtomicU64 = AtomicU64::new(0);

pub struct UtsNs {
    pub origin: Origin,
    pub host: Name,
    pub domain: Name,
}

/// Whether a machine can have these names.
pub fn check(host: &Bytes, domain: &Bytes) -> Result<(), Why> {
    match host.0.len().max(domain.0.len()) > NAME_MAX {
        true => Err(TOO_LONG),
        false => Ok(()),
    }
}

impl UtsNs {
    pub fn initial() -> Arc<UtsNs> {
        Arc::new(UtsNs {
            origin: Origin::initial(INITIAL),
            host: Name::new(b"epitaph", &HOST_CHANGES),
            domain: Name::new(b"(none)", &DOMAIN_CHANGES),
        })
    }

    /// The calling thread's.
    pub fn current() -> Arc<UtsNs> {
        current().thread().namespaces().uts.clone()
    }

    /// Has the names that the last kernel `left`.
    pub fn go_on_as(&self, left: &Machine) -> Result<(), Why> {
        let set = self.host.set(&left.host_name.0);
        let set = set.and_then(|()| self.domain.set(&left.domain_name.0));
        set.map_err(|_| TOO_LONG)
    }

    /// Its names, for the next kernel.
    pub fn names(&self) -> Names {
        Names {
            host: Bytes(self.host.get()),
            domain: Bytes(self.domain.get()),
        }
    }

    /// The one that the last kernel `left`, which belongs to `owner`.
    pub fn arrived(
        left: &parts::Namespace,
        names: &Names,
        owner: UserNs,
    ) -> Result<Arc<UtsNs>, Why> {
        let Names { host, domain } = names;
        check(host, domain)?;
        Ok(Arc::new(UtsNs {
            origin: Origin::arrived(NsKind::Uts, left, owner),
            host: Name::new(&host.0, &HOST_CHANGES),
            domain: Name::new(&domain.0, &DOMAIN_CHANGES),
        }))
    }

    /// A new one for a thread with `cred`, with the names that this has.
    pub fn copy(&self, cred: &Cred) -> Result<Arc<UtsNs>, Errno> {
        Ok(Arc::new(UtsNs {
            origin: Origin::new(NsKind::Uts, cred)?,
            host: Name::new(&self.host.get(), &HOST_CHANGES),
            domain: Name::new(&self.domain.get(), &DOMAIN_CHANGES),
        }))
    }
}

/// One of the names, of at most [`NAME_MAX`] bytes.
pub struct Name {
    text: IrqSpinLock<([u8; NAME_MAX], usize)>,
    changes: &'static AtomicU64,
}

impl Name {
    fn new(text: &[u8], changes: &'static AtomicU64) -> Name {
        let mut name = [0; NAME_MAX];
        name[..text.len()].copy_from_slice(text);
        Name {
            text: IrqSpinLock::new((name, text.len())),
            changes,
        }
    }

    pub fn get(&self) -> Vec<u8> {
        let (name, len) = *self.text.lock();
        name[..len].to_vec()
    }

    /// `EINVAL` for a name that is too long.
    pub fn set(&self, text: &[u8]) -> Result<(), Errno> {
        let mut name = [0; NAME_MAX];
        name.get_mut(..text.len())
            .ok_or(Errno::EINVAL)?
            .copy_from_slice(text);
        *self.text.lock() = (name, text.len());
        self.changes.fetch_add(1, Ordering::Relaxed);
        procfs::names_changed();
        Ok(())
    }

    /// How often that name of any namespace was set, as Linux tells who polls
    /// its file.
    pub fn changes(&self) -> u64 {
        self.changes.load(Ordering::Relaxed)
    }

    /// The name as its file in `/proc/sys/kernel` reads.
    pub fn line(&self) -> Vec<u8> {
        let mut line = self.get();
        line.push(b'\n');
        line
    }

    /// Takes the name from a write to its file: the first line, cut to
    /// what fits.
    pub fn set_line(&self, text: &[u8]) -> Result<(), Errno> {
        let end = text.iter().position(|byte| matches!(byte, b'\n' | 0));
        let line = &text[..end.unwrap_or(text.len())];
        self.set(&line[..line.len().min(NAME_MAX)])
    }
}
