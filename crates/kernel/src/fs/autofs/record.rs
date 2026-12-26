//! Each autofs on its way to the next kernel. That makes it again with what the
//! daemon has made in it and what it works on, and with the daemon once its
//! pipe is open. Whoever waits for the daemon makes the call again.

use alloc::{
    collections::BTreeMap,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    mem, ptr,
    sync::atomic::{AtomicU64, Ordering},
};

use ::autofs::{
    names::{Named, Names},
    options::Shown,
    packet::Kind,
    requests::{Requests, Sent},
    state::Place,
};
use abi::{Errno, Timespec};
use cred::UserNs;
use handover::{
    parts::{
        self, AutofsDaemon, AutofsFile, AutofsFiles, AutofsNode, AutofsPlace, AutofsRequest,
        FileTime, AUTOFS, AUTOFS_ROOT,
    },
    Bytes, Record, Why,
};
use vfs::{Dev, FileType, MountNs, OpenFile};

use super::{
    node::{Entry, Node, Own},
    Autofs, Daemon, Now, Shared, State, NEXT_TOKEN, ROOT,
};
use crate::{
    kexec::memory::{bytes_of, gather, list_of, make_room, push},
    namespace::PidNs,
    pipe::Outlet,
    poll::Head,
    sync::IrqSpinLock,
};

const _: () = assert!(ROOT == AUTOFS_ROOT);

/// All that are there with their device numbers, the newest last. Nobody asks
/// for memory with the lock held.
static ALL: IrqSpinLock<Vec<(u64, Weak<Shared>)>> = IrqSpinLock::new(Vec::new());

pub(super) fn enter(autofs: &Arc<Shared>) -> Result<(), Errno> {
    let own = (autofs.dev.encode(), Arc::downgrade(autofs));
    let mut room = Vec::new();
    loop {
        let count = {
            let mut all = ALL.lock();
            if all.len() == all.capacity() && room.capacity() > all.len() {
                room.append(&mut all);
                mem::swap(&mut *all, &mut room);
            }
            if all.len() < all.capacity() {
                all.push(own);
                return Ok(());
            }
            all.len()
        };
        room = list_of(2 * count + 1)?;
    }
}

impl Drop for Shared {
    fn drop(&mut self) {
        let mut all = ALL.lock();
        let is_own = |(_, own): &(u64, Weak<Shared>)| ptr::eq(own.as_ptr(), self);
        // There is none if there was no memory for it.
        if let Some(at) = all.iter().position(is_own) {
            // It has no memory to give back, as there still is `self`.
            all.remove(at);
        }
    }
}

/// The ends of pipes that the kernel tells daemons through, which may be open
/// nowhere else.
pub fn pipes() -> Result<Vec<Arc<OpenFile>>, Errno> {
    let mut known = Vec::new();
    gather(&mut known, |take| {
        ALL.lock().iter().for_each(|(_, own)| take(own))
    })?;
    let mut pipes = list_of(known.len())?;
    for autofs in known.iter().filter_map(Weak::upgrade) {
        let daemon = autofs.now.lock().daemon.clone();
        pipes.extend(daemon.map(|daemon| daemon.pipe.file().clone()));
    }
    Ok(pipes)
}

/// Adds what each autofs in `record` has. `number_of` says which file a pipe
/// is there.
pub fn leave(
    record: &mut Record,
    number_of: impl Fn(&Arc<OpenFile>) -> Result<u32, Errno>,
) -> Result<(), Errno> {
    for at in &record.kernel_filesystems {
        if at.kind.0 != AUTOFS {
            continue;
        }
        let own = {
            let all = ALL.lock();
            // An older one may have had the same number.
            let mut newest = all.iter().rev();
            let own = newest.find(|(number, _)| *number == at.device);
            own.and_then(|(_, own)| own.upgrade())
        };
        let own = own.ok_or(Errno::EIO)?;
        push(&mut record.autofs, own.recorded(at.number, &number_of)?)?;
        own.leave_files(at.number, &mut record.autofs_files)?;
    }
    Ok(())
}

impl Shared {
    fn recorded(
        &self,
        filesystem: u32,
        number_of: impl Fn(&Arc<OpenFile>) -> Result<u32, Errno>,
    ) -> Result<parts::Autofs, Errno> {
        // Without `..`, as whoever adds a field has to see to it here.
        let Shared {
            // These are in the record of the filesystem.
            dev: _,
            shown: _,
            // `why_not_left` looks at them.
            pid_ns: _,
            user_ns: _,
            root,
            next_number,
            names,
            now,
        } = self;
        let next_place = names.lock().next_place(ROOT);
        let (timeout, group, daemon) = {
            let Now {
                state,
                pgrp,
                daemon,
            } = &*now.lock();
            (state.timeout(), *pgrp, daemon.clone())
        };
        let daemon = daemon.as_ref().map(|daemon| {
            let Daemon {
                pipe,
                fd,
                pgrp: _,
                mounts: _,
            } = &**daemon;
            Ok(AutofsDaemon {
                file: number_of(pipe.file())?,
                descriptor: *fd,
            })
        });
        Ok(parts::Autofs {
            filesystem,
            root: recorded(root),
            next_place,
            next_inode: next_number.load(Ordering::Relaxed),
            next_token: NEXT_TOKEN.load(Ordering::Relaxed),
            timeout,
            group,
            daemon: daemon.transpose()?,
            requests: self.requests()?,
        })
    }

    /// What the daemon works on.
    fn requests(&self) -> Result<Vec<AutofsRequest>, Errno> {
        let mut requests = Vec::new();
        let mut last = 0;
        let mut copy = Vec::new();
        loop {
            copy.clear();
            // One at a time, and what asks for memory after that, as others
            // wait for the lock.
            let (request, length) = {
                let now = self.now.lock();
                let Some(sent) = now.state.requests.sent_after(last) else {
                    return Ok(requests);
                };
                if sent.name.len() <= copy.capacity() {
                    copy.extend_from_slice(sent.name);
                }
                let (user, group) = sent.owner;
                let request = AutofsRequest {
                    token: sent.token,
                    name: Bytes::default(),
                    is_expiry: sent.kind == Kind::Expire,
                    user: sent.user,
                    owner: [user, group],
                    visitors: sent.visitors as u32,
                };
                (request, sent.name.len())
            };
            if copy.len() < length {
                make_room(&mut copy, length)?;
                continue;
            }
            last = request.token;
            let name = bytes_of(&copy)?;
            push(&mut requests, AutofsRequest { name, ..request })?;
        }
    }

    fn leave_files(&self, filesystem: u32, sections: &mut Vec<AutofsFiles>) -> Result<(), Errno> {
        let mut files = Vec::new();
        let mut name = list_of(vfs::NAME_MAX)?;
        let mut last = None;
        loop {
            name.clear();
            // One at a time, and what asks for memory after that, as others
            // wait for the lock.
            let (directory, place, node, next) = {
                let names = self.names.lock();
                let Some(named) = names.after(last) else {
                    break;
                };
                name.extend_from_slice(named.name);
                let Entry(node) = named.node;
                let next = names.next_place(node.number);
                (named.directory, named.place, node.clone(), next)
            };
            last = Some((directory, place));
            if files.len() == AutofsFiles::MOST {
                let files = core::mem::take(&mut files);
                push(sections, AutofsFiles { filesystem, files })?;
            }
            let file = AutofsFile {
                inode: node.number,
                directory,
                place,
                name: bytes_of(&name)?,
                node: match node.is_symlink() {
                    true => AutofsNode::Link(bytes_of(&node.target)?),
                    false => AutofsNode::Directory(next),
                },
                own: recorded(node.own()),
            };
            push(&mut files, file)?;
        }
        match files.is_empty() {
            true => Ok(()),
            false => push(sections, AutofsFiles { filesystem, files }),
        }
    }
}

fn recorded(own: &Own) -> AutofsPlace {
    let Own { attributes, place } = own;
    let shown = attributes.metadata(ROOT, FileType::Directory, Dev::new(0, 0));
    let time = |time: Timespec| FileTime {
        seconds: time.tv_sec,
        nanos: time.tv_nsec as u32,
    };
    let Place {
        owner: (user, group),
        last_used,
        timeout,
    } = *place.lock();
    AutofsPlace {
        mode: shown.perm,
        user: shown.uid,
        group: shown.gid,
        accessed: time(shown.atime),
        modified: time(shown.mtime),
        changed: time(shown.ctime),
        mounted_for: [user, group],
        used_at: last_used,
        timeout,
    }
}

fn arrived(left: &AutofsPlace) -> Own {
    // Without `..`, as whoever adds a field has to see to it here.
    let AutofsPlace {
        mode,
        user,
        group,
        accessed,
        modified,
        changed,
        mounted_for: [owner, owning_group],
        used_at,
        timeout,
    } = left;
    let time = |time: &FileTime| Timespec {
        tv_sec: time.seconds,
        tv_nsec: time.nanos.into(),
    };
    let times = [accessed, modified, changed].map(time);
    Own::arrived(
        *mode,
        *user,
        *group,
        times,
        Place {
            owner: (*owner, *owning_group),
            last_used: *used_at,
            timeout: *timeout,
        },
    )
}

impl Autofs {
    /// Why the next kernel cannot go on with it, if it cannot.
    pub fn why_not_left(&self) -> Option<&'static str> {
        let own = &self.shared;
        if own.pid_ns != PidNs::INITIAL {
            return Some("an autofs of another pid namespace");
        }
        if !own.user_ns.is_initial() {
            return Some("an autofs of another user namespace");
        }
        let daemon = own.now.lock().daemon.clone()?;
        if daemon.mounts.strong_count() == 0 {
            return Some("an autofs of a mount namespace that is gone");
        }
        let is_named = daemon.pipe.file().path().is_some();
        is_named.then_some("an autofs that writes to a FIFO")
    }

    /// The options that it goes on with. Others are of its daemon, or are what
    /// `chown` changes.
    pub fn settings(&self) -> alloc::string::String {
        self.shared.shown.settings()
    }

    /// The one that `record` has under the number `filesystem`, still without
    /// its daemon.
    pub fn arrived(
        dev: Dev,
        options: &[u8],
        filesystem: u32,
        record: &Record,
    ) -> Result<Arc<Autofs>, Errno> {
        let mut all = record.autofs.iter();
        let left = all.find(|left| left.filesystem == filesystem);
        // Without `..`, as whoever adds a field has to see to it here.
        let parts::Autofs {
            filesystem: _,
            root,
            next_place,
            next_inode,
            next_token,
            timeout,
            group,
            daemon: _,
            requests: sent,
        } = left.ok_or(Errno::ENOENT)?;
        NEXT_TOKEN.fetch_max(*next_token, Ordering::Relaxed);
        let mut requests = Requests::default();
        for AutofsRequest {
            token,
            name,
            is_expiry,
            user,
            owner: [owner, owning_group],
            visitors,
        } in sent
        {
            let sent = Sent {
                token: *token,
                kind: match is_expiry {
                    true => Kind::Expire,
                    false => Kind::Missing,
                },
                name: &name.0,
                user: *user,
                owner: (*owner, *owning_group),
                visitors: *visitors as usize,
            };
            requests.go_on(sent, Arc::new(Head::new()));
        }
        let shared = Arc::new(Shared {
            dev,
            shown: Shown::parse(options)?,
            pid_ns: PidNs::INITIAL,
            user_ns: UserNs::INITIAL,
            root: arrived(root),
            next_number: AtomicU64::new(*next_inode),
            names: IrqSpinLock::new(Names::arrived(ROOT, *next_place)),
            now: IrqSpinLock::new(Now {
                state: State::arrived(requests, *timeout),
                pgrp: *group,
                daemon: None,
            }),
        });
        let sections = record.autofs_files.iter();
        let sections = sections.filter(|section| section.filesystem == filesystem);
        shared.take_files(sections.flat_map(|section| &section.files))?;
        Autofs::of(shared)
    }

    /// Has the daemon that it `left` hear of visitors again through `pipe`,
    /// and mount something among these `mounts`.
    pub fn go_on(
        &self,
        left: &AutofsDaemon,
        pipe: Arc<OpenFile>,
        mounts: &Arc<MountNs>,
    ) -> Result<(), Why> {
        let pipe = Outlet::new(pipe).ok_or(Why::Value("a daemon without a pipe to write to"))?;
        let pgrp = self.shared.now.lock().pgrp;
        let daemon = Arc::new(Daemon {
            pipe,
            fd: left.descriptor,
            pgrp,
            mounts: Arc::downgrade(mounts),
        });
        let mut now = self.shared.now.lock();
        let gained = now.state.gain_daemon();
        gained.map_err(|_| Why::Value("two daemons"))?;
        now.daemon = Some(daemon);
        Ok(())
    }
}

impl Shared {
    /// Puts `files` back to where they were, each after its directory.
    fn take_files<'a>(
        self: &Arc<Self>,
        files: impl Iterator<Item = &'a AutofsFile>,
    ) -> Result<(), Errno> {
        let mut directories = BTreeMap::from([(ROOT, Arc::new(Node::root(self.clone())))]);
        for left in files {
            // Without `..`, as whoever adds a field has to see to it here.
            let AutofsFile {
                inode,
                directory,
                place,
                name,
                node,
                own,
            } = left;
            let parent = directories.get(directory).ok_or(Errno::ENOENT)?;
            let (target, next) = match node {
                AutofsNode::Directory(next) => (None, *next),
                AutofsNode::Link(to) => (Some(&to.0[..]), 0),
            };
            let node = Arc::new(parent.with_file(*inode, &name.0, target, arrived(own)));
            if target.is_none() {
                directories.insert(*inode, node.clone());
            }
            let named = Named {
                directory: *directory,
                place: *place,
                name: &name.0,
                node: &Entry(node),
            };
            self.names.lock().put(named, next)?;
        }
        Ok(())
    }
}
