//! Whether there is one at most of what the next kernel has one place for: a lock
//! on the bytes of a file that keeps others out, the watch of an instance on a
//! file, and the socket with a name.

use alloc::vec::Vec;

use super::{find, list_of, mounts::inode_at, nfsd, sort_by_key};
use crate::{
    parts::{Locks, Place, SocketKind, To, UnixAddress, UnixSocket, Watches},
    section::Section,
    Error, Record, Why,
};

/// The rest of the record has passed its checks.
pub fn check(record: &Record) -> Result<(), Error> {
    check_locks(record).map_err(|why| why.of(Locks::NAME))?;
    check_watches(record).map_err(|why| why.of(Watches::NAME))?;
    check_names(record).map_err(|why| why.of(UnixSocket::NAME))
}

/// The inode of a file, whether a lock is one of `flock`, and its first byte.
type At = ((u32, u64), bool, u64);

/// Whether no two locks on a file exclude each other, those that clients of NFS
/// have among them. Those of one owner are on bytes of their own, too.
fn check_locks(record: &Record) -> Result<(), Why> {
    let of_clients = nfsd::locks(record)?;
    let count = record
        .locks
        .iter()
        .map(|own| own.locks.len())
        .sum::<usize>();
    // Each with its last byte, and whether it is for its owner alone.
    let mut all: Vec<(At, u64, bool)> = list_of(count + of_clients.len())?;
    // Nobody else in the record names a file that the kernel makes itself by its
    // inode.
    let inode_of = |file: u32| {
        let file = find(&record.files, |at| at.number, file)?;
        inode_at(record, place_of(&file.to)?).ok()
    };
    for own in &record.locks {
        if let Some(inode) = inode_of(own.file) {
            let locks = own.locks.iter();
            all.extend(locks.map(|lock| {
                let place = (inode, own.is_whole, lock.first);
                (place, lock.last, lock.is_exclusive)
            }));
        }
    }
    all.extend(of_clients.iter().filter_map(|(file, lock)| {
        let place = (inode_of(*file)?, false, lock.first);
        Some((place, lock.last, lock.is_exclusive))
    }));
    sort_by_key(&mut all, |(place, ..)| *place);
    let of_file = |(inode, is_whole, _): At| (inode, is_whole);
    for of_file in all.chunk_by(|one, next| of_file(one.0) == of_file(next.0)) {
        // The last byte that somebody has, and the last one that somebody has
        // alone, of all that begin before.
        let (mut shared, mut alone) = (None, None);
        for &((_, _, first), last, is_exclusive) in of_file {
            let first = Some(first);
            if alone >= first || is_exclusive && shared >= first {
                return Err(Why::Value("two that exclude each other"));
            }
            shared = shared.max(Some(last));
            if is_exclusive {
                alone = shared;
            }
        }
    }
    Ok(())
}

/// The place of a file that can have locks.
fn place_of(to: &To) -> Option<&Place> {
    match to {
        To::Node(node) => Some(&node.place),
        To::Fifo(fifo) => Some(&fifo.node.place),
        _ => None,
    }
}

fn check_watches(record: &Record) -> Result<(), Why> {
    let mut all = list_of(record.watches.iter().map(|own| own.watches.len()).sum())?;
    for own in &record.watches {
        let watches = own.watches.iter();
        all.extend(watches.map(|watch| (own.file, watch.filesystem, watch.inode)));
    }
    sort_by_key(&mut all, |watch| *watch);
    match all.is_sorted_by(|one, next| one < next) {
        true => Ok(()),
        false => Err(Why::Value("two on one file")),
    }
}

fn check_names(record: &Record) -> Result<(), Why> {
    let all = record.unix_sockets.iter().filter(|own| own.is_found);
    let mut names = list_of(all.clone().count())?;
    let mut files = list_of(names.capacity())?;
    for own in all {
        // Each kind has its own names.
        let kind = match own.kind {
            SocketKind::Stream => 0,
            SocketKind::Datagram => 1,
            SocketKind::Packets => 2,
        };
        match (&own.address, &own.bound) {
            (UnixAddress::Abstract(name), _) => names.push((own.net, kind, &name.0[..])),
            (_, Some(place)) => files.extend(inode_at(record, place).ok()),
            _ => {}
        }
    }
    sort_by_key(&mut names, |name| *name);
    if !names.is_sorted_by(|one, next| one < next) {
        return Err(Why::Value("two with one name"));
    }
    sort_by_key(&mut files, |file| *file);
    match files.is_sorted_by(|one, next| one < next) {
        true => Ok(()),
        false => Err(Why::Value("two at one file")),
    }
}
