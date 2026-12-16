//! The calls with which a thread takes [Landlock](landlock) limits on
//! itself.

use alloc::sync::Arc;

use ::cgroup::memory::Kind;
use abi::{
    Errno, LandlockCreate, LandlockNetPortAttr, LandlockPathBeneathAttr, LandlockRestrict,
    LandlockRule, LandlockRulesetAttr, OpenFlags,
};
use landlock::{Domain, Fs, Handled, Net, Ruleset, Scope};
use vfs::{FileOps, OpenFile, PollEvents};

use super::Result;
use crate::{
    cgroup::memory,
    mm::{PhysAddr, PAGE_SIZE},
    process::{self, current},
    sync::Mutex,
    uaccess,
};

/// Includes acquisition of no_new_privs on successful restriction.
const VERSION: u64 = 11;

/// What Linux calls its errata 1 to 3, none of which is the case here: TCP
/// rules are for TCP alone, a process may signal itself, and a directory
/// moved out of what a mount shows keeps its limits.
const ERRATA: u64 = 0b111;

/// `struct landlock_ruleset_attr` as it first was.
const FIRST_SIZE: u64 = 8;

/// What a descriptor of a ruleset stands for.
struct Written {
    rules: Mutex<Ruleset>,
    quiet_fs: bool,
    quiet_net: bool,
}

impl FileOps for Written {
    fn read(&self, _file: &OpenFile, _buf: &mut [u8]) -> Result<usize> {
        Err(Errno::EINVAL)
    }

    fn write(&self, _file: &OpenFile, _buf: &[u8]) -> Result<usize> {
        Err(Errno::EINVAL)
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        PollEvents::IN | PollEvents::OUT | PollEvents::RDNORM | PollEvents::WRNORM
    }

    fn name(&self) -> alloc::vec::Vec<u8> {
        b"anon_inode:[landlock-ruleset]".to_vec()
    }
}

/// The ruleset `fd` stands for: `EBADFD` for another file, and `EBADF` for a
/// descriptor that only names one.
fn written(fd: i32) -> Result<Arc<Written>> {
    let file = process::file(fd)?;
    if file.is_path_only() {
        return Err(Errno::EBADF);
    }
    file.ops_as::<Written>().ok_or(Errno::EBADFD)
}

/// `landlock_create_ruleset`: a descriptor of a ruleset without rules, or
/// with a flag what the kernel knows of Landlock.
pub fn create_ruleset(attr: u64, size: u64, flags: u32) -> Result {
    if flags != 0 {
        if attr != 0 || size != 0 {
            return Err(Errno::EINVAL);
        }
        return match LandlockCreate(flags) {
            LandlockCreate::LANDLOCK_CREATE_RULESET_VERSION => Ok(VERSION),
            LandlockCreate::LANDLOCK_CREATE_RULESET_ERRATA => Ok(ERRATA),
            _ => Err(Errno::EINVAL),
        };
    }
    let attr = read_attr(attr, size)?;
    let handled = Handled {
        fs: Fs(attr.handled_access_fs),
        net: Net(attr.handled_access_net),
        scoped: Scope(attr.scoped),
    };
    let ruleset = Ruleset::new(handled, |page| {
        let frame = PhysAddr::from_direct(page as u64);
        memory::charge(frame, Kind::Kernel);
    })?;
    let file = Arc::new(Written {
        rules: Mutex::new(ruleset),
        quiet_fs: attr.quiet_access_fs != 0,
        quiet_net: attr.quiet_access_net != 0,
    });
    let file = OpenFile::anonymous(file, OpenFlags::O_RDWR)?;
    Ok(process::install(file, true)? as u64)
}

/// The structure of a program built for an older or newer kernel: what it
/// does not have is 0, and what this one does not know has to be.
fn read_attr(address: u64, size: u64) -> Result<LandlockRulesetAttr> {
    if address == 0 {
        return Err(Errno::EFAULT);
    }
    if size < FIRST_SIZE {
        return Err(Errno::EINVAL);
    }
    if size > PAGE_SIZE as u64 {
        return Err(Errno::E2BIG);
    }
    let attr: LandlockRulesetAttr = uaccess::read_sized(address, size as usize)?;
    if attr.quiet_access_fs & !attr.handled_access_fs != 0
        || attr.quiet_access_net & !attr.handled_access_net != 0
        || attr.quiet_scoped & !attr.scoped != 0
    {
        return Err(Errno::EINVAL);
    }
    Ok(attr)
}

/// `landlock_add_rule`.
pub fn add_rule(fd: i32, kind: u32, attr: u64, flags: u32) -> Result {
    const QUIET: u32 = 1;
    if flags & !QUIET != 0 {
        return Err(Errno::EINVAL);
    }
    let quiet = flags == QUIET;
    let ruleset = written(fd)?;
    match LandlockRule(kind) {
        LandlockRule::LANDLOCK_RULE_PATH_BENEATH => {
            let attr: LandlockPathBeneathAttr = uaccess::read(attr)?;
            let rights = Fs(attr.allowed_access);
            if quiet && !ruleset.quiet_fs {
                return Err(Errno::EINVAL);
            }
            if !quiet || rights != Fs(0) {
                ruleset.rules.lock().check_fs(rights)?;
            }
            let file = process::file(attr.parent_fd)?;
            let path = file
                .path()
                .filter(|path| path.is_in_tree())
                .ok_or(Errno::EBADFD)?;
            // A rule with no grants affects audit records alone.
            if rights == Fs(0) {
                return Ok(0);
            }
            let (object, pin) = path.object();
            let mut ruleset = ruleset.rules.lock();
            ruleset.allow_beneath(object, path.is_dir(), pin, rights)?;
        }
        LandlockRule::LANDLOCK_RULE_NET_PORT => {
            let attr: LandlockNetPortAttr = uaccess::read(attr)?;
            let rights = Net(attr.allowed_access);
            if quiet && !ruleset.quiet_net {
                return Err(Errno::EINVAL);
            }
            if quiet && rights == Net(0) {
                u16::try_from(attr.port).map_err(|_| Errno::EINVAL)?;
            } else {
                ruleset.rules.lock().allow_port(attr.port, rights)?;
            }
        }
        _ => return Err(Errno::EINVAL),
    }
    Ok(0)
}

/// `landlock_restrict_self`: the calling thread takes the ruleset as it is
/// on itself, and with `LANDLOCK_RESTRICT_SELF_TSYNC` the other threads of
/// its process get the limits it has then. A program with more privileges
/// could be tricked by what it is denied, so the thread must have given up
/// getting any or be privileged.
///
/// The other flags say what an audit log gets, of which there is none.
pub fn restrict_self(fd: i32, flags: u32) -> Result {
    let acquire = LandlockRestrict::LANDLOCK_RESTRICT_SELF_NO_NEW_PRIVS;
    let flags = LandlockRestrict(flags);
    let quiet = LandlockRestrict::LANDLOCK_RESTRICT_SELF_LOG_SUBDOMAINS_OFF;
    let everywhere = LandlockRestrict::LANDLOCK_RESTRICT_SELF_TSYNC;
    let known = LandlockRestrict::LANDLOCK_RESTRICT_SELF_LOG_SAME_EXEC_OFF
        | LandlockRestrict::LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON
        | everywhere
        | acquire
        | quiet;
    if !known.contains(flags) {
        return Err(Errno::EINVAL);
    }
    if !flags.contains(acquire)
        && !current().thread().no_new_privs()
        && !process::cred().capable_here(::cred::Capability::SysAdmin)
    {
        return Err(Errno::EPERM);
    }
    let ruleset = match fd == -1 && flags | everywhere == quiet | everywhere {
        true => None,
        false => Some(written(fd)?),
    };
    process::confine(
        flags.contains(everywhere),
        flags.contains(acquire),
        |outer| match &ruleset {
            Some(ruleset) => Domain::enter(outer, &ruleset.rules.lock()).map(Some),
            None => Ok(outer.cloned()),
        },
    )?;
    Ok(0)
}
