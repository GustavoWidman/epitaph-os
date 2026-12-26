//! Links: descriptors that hold a program at a hook of a control group. The
//! last one closed takes the program off.

use alloc::{
    collections::BTreeMap,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    fmt,
    sync::atomic::{AtomicBool, Ordering},
};

use abi::{Errno, OpenFlags};
use cgroup::devices::{Hook, Program};
use cred::Capability;
use vfs::{FileOps, OpenFile, PollEvents};

use super::{capable, file, hook, program, Attributes, Fields, Result, REPLACE};
use crate::{
    cgroup::{self as groups, Filter, Id},
    process,
    sync::SpinLock,
    uaccess,
};

/// `BPF_LINK_TYPE_CGROUP`
const TO_GROUP: u32 = 3;
/// The size of `struct bpf_link_info`, in words.
const INFO_WORDS: usize = 16;

/// The links there are, by number.
static LINKS: SpinLock<Links> = SpinLock::new(Links {
    known: BTreeMap::new(),
    last: 0,
});

struct Links {
    known: BTreeMap<u32, Weak<Link>>,
    last: u32,
}

/// The number of the last one that somebody made.
pub(super) fn last() -> u32 {
    LINKS.lock().last
}

/// Has no link get a number up to `last`.
pub(super) fn go_on_from(last: u32) {
    LINKS.lock().last = last;
}

pub(super) struct Link {
    id: u32,
    group: Id,
    hook: Hook,
    /// The number that attaches a program there.
    attach_type: u32,
    filter: SpinLock<Arc<Filter>>,
    /// The program was taken off, or never got there.
    detached: AtomicBool,
}

impl Link {
    fn detach(&self) {
        if self.detached.swap(true, Ordering::AcqRel) {
            return;
        }
        groups::with_tree(|tree| {
            // A group that was removed took its programs with it.
            if tree.detach_link(self.group, self.hook, self.id).is_ok() {
                groups::refresh(tree, self.group, self.hook);
            }
        });
    }

    /// The number of the group that programs and processes know it by, zero
    /// once the program is no longer there.
    fn group(&self) -> u64 {
        let gone = self.detached.load(Ordering::Acquire)
            || groups::with_tree(|tree| tree.is_removed(self.group));
        if gone {
            0
        } else {
            groups::inode_number(self.group)
        }
    }

    /// `BPF_OBJ_GET_INFO_BY_FD`
    pub(super) fn info(&self, attributes: &Attributes) -> Result {
        let mut info = Fields::<INFO_WORDS>::read(attributes.long(8), attributes.word(4))?;
        let group = self.group();
        let program = self.filter.lock().id;
        info.words.fill(0);
        info.words[..7].copy_from_slice(&[
            TO_GROUP,
            self.id,
            program,
            0,
            group as u32,
            (group >> 32) as u32,
            self.attach_type,
        ]);
        let words = info.words.iter();
        let bytes: Vec<u8> = words.flat_map(|word| word.to_ne_bytes()).collect();
        uaccess::copy_to_user(info.address, &bytes[..info.size])?;
        attributes.put(4, info.size as u32)?;
        Ok(0)
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        self.detach();
    }
}

impl FileOps for Link {
    fn read(&self, _: &OpenFile, _: &mut [u8]) -> vfs::Result<usize> {
        Err(Errno::EINVAL)
    }

    fn write(&self, _: &OpenFile, _: &[u8]) -> vfs::Result<usize> {
        Err(Errno::EINVAL)
    }

    fn poll(&self, _: &OpenFile) -> PollEvents {
        PollEvents::IN | PollEvents::OUT | PollEvents::RDNORM | PollEvents::WRNORM
    }

    fn name(&self) -> Vec<u8> {
        b"anon_inode:bpf_link".to_vec()
    }

    fn fdinfo(&self, out: &mut dyn fmt::Write) -> fmt::Result {
        let program = self.filter.lock().id;
        write!(
            out,
            "link_type:\tcgroup\nlink_id:\t{}\nprog_tag:\t{:016x}\nprog_id:\t{program}\n\
             cgroup_id:\t{}\nattach_type:\t{}\n",
            self.id,
            0,
            self.group(),
            self.attach_type,
        )
    }
}

fn descriptor(link: Arc<Link>) -> Result {
    let file = OpenFile::anonymous(link, OpenFlags::O_RDWR)?;
    Ok(process::install(file, true)? as u64)
}

fn link(fd: u32) -> Result<Arc<Link>> {
    file(fd)?.ops_as::<Link>().ok_or(Errno::EINVAL)
}

pub(super) fn create(attributes: &Attributes) -> Result {
    attributes.end_at(32)?;
    let attach_type = attributes.word(8);
    let filter = program(attributes.word(0))?;
    let hook = hook(attach_type)?;
    if !filter.program.fits(hook) {
        return Err(Errno::EINVAL);
    }
    // Anybody may have loaded one for packets.
    if matches!(filter.program, Program::Packet(_)) && !capable(Capability::NetAdmin) {
        return Err(Errno::EPERM);
    }
    // No flag, and no program to go before or after.
    if attributes.word(12) != 0 || attributes.word(16) != 0 {
        return Err(Errno::EINVAL);
    }
    let directory = file(attributes.word(4))?;
    let group = groups::change_filters(directory.path(), |_, id| Ok(id))?;
    let link = {
        let mut links = LINKS.lock();
        links.known.retain(|_, link| link.strong_count() > 0);
        let id = loop {
            links.last = links.last % (i32::MAX as u32) + 1;
            if !links.known.contains_key(&links.last) {
                break links.last;
            }
        };
        let link = Arc::new(Link {
            id,
            group,
            hook,
            attach_type,
            filter: SpinLock::new(filter.clone()),
            detached: AtomicBool::new(true),
        });
        links.known.insert(id, Arc::downgrade(&link));
        link
    };
    groups::with_tree(|tree| {
        tree.attach_link(group, hook, filter, link.id, attributes.long(24))?;
        groups::refresh(tree, group, hook);
        Ok(())
    })?;
    link.detached.store(false, Ordering::Release);
    descriptor(link)
}

pub(super) fn update(attributes: &Attributes) -> Result {
    attributes.end_at(16)?;
    let flags = attributes.word(8);
    if flags & !REPLACE != 0 {
        return Err(Errno::EINVAL);
    }
    let link = link(attributes.word(0))?;
    let filter = program(attributes.word(4))?;
    let old = match flags & REPLACE != 0 {
        true => Some(program(attributes.word(12))?),
        false if attributes.word(12) != 0 => return Err(Errno::EINVAL),
        false => None,
    };
    if link.detached.load(Ordering::Acquire) {
        return Err(Errno::ENOLINK);
    }
    if !filter.program.fits(link.hook) {
        return Err(Errno::EINVAL);
    }
    let last = groups::with_tree(|tree| {
        let mut held = link.filter.lock();
        if old.is_some_and(|old| !Arc::ptr_eq(&old, &held)) {
            return Err(Errno::EPERM);
        }
        tree.replace_link(link.group, link.hook, filter.clone(), link.id)
            .map_err(|_| Errno::ENOLINK)?;
        groups::refresh(tree, link.group, link.hook);
        Ok(core::mem::replace(&mut *held, filter))
    })?;
    drop(last);
    Ok(0)
}

pub(super) fn detach(attributes: &Attributes) -> Result {
    attributes.end_at(4)?;
    link(attributes.word(0))?.detach();
    Ok(0)
}

pub(super) fn next_id(attributes: &Attributes) -> Result {
    attributes.end_at(8)?;
    process::require(Capability::SysAdmin)?;
    let from = attributes.word(0).checked_add(1).ok_or(Errno::EINVAL)?;
    let next = {
        let links = LINKS.lock();
        let mut after = links.known.range(from..);
        after
            .find(|(_, link)| link.strong_count() > 0)
            .map(|(&id, _)| id)
    };
    attributes.put(4, next.ok_or(Errno::ENOENT)?)?;
    Ok(0)
}

pub(super) fn by_id(attributes: &Attributes) -> Result {
    attributes.end_at(4)?;
    process::require(Capability::SysAdmin)?;
    let link = {
        let links = LINKS.lock();
        let link = links.known.get(&attributes.word(0));
        link.and_then(Weak::upgrade)
    };
    descriptor(link.ok_or(Errno::ENOENT)?)
}
