//! Ids, groups and capabilities of the calling thread.

use alloc::{sync::Arc, vec, vec::Vec};

use abi::{Errno, Pod};
use cred::{Ambient, CapSet, Cred, IdKind};

use super::{signal::find_thread, Result};
use crate::{
    process::{self, change_cred, current, Pid},
    uaccess,
};

fn cred() -> Arc<Cred> {
    process::cred()
}

/// The user and the group `ids` picks out of the calling thread's, as its
/// user namespace names it.
fn shown(ids: impl FnOnce(&Cred) -> (IdKind, u32)) -> Result {
    process::with_cred(|cred| {
        let (kind, id) = ids(cred);
        Ok(cred.user_ns.shown(kind, id).into())
    })
}

pub fn getuid() -> Result {
    shown(|cred| (IdKind::User, cred.uid))
}

pub fn geteuid() -> Result {
    shown(|cred| (IdKind::User, cred.euid))
}

pub fn getgid() -> Result {
    shown(|cred| (IdKind::Group, cred.gid))
}

pub fn getegid() -> Result {
    shown(|cred| (IdKind::Group, cred.egid))
}

pub fn getresuid(real: u64, effective: u64, saved: u64) -> Result {
    let cred = cred();
    let ids = [cred.uid, cred.euid, cred.suid];
    write_ids(
        [real, effective, saved],
        ids.map(|id| cred.user_ns.shown_uid(id)),
    )
}

pub fn getresgid(real: u64, effective: u64, saved: u64) -> Result {
    let cred = cred();
    let ids = [cred.gid, cred.egid, cred.sgid];
    write_ids(
        [real, effective, saved],
        ids.map(|id| cred.user_ns.shown_gid(id)),
    )
}

fn write_ids(addresses: [u64; 3], ids: [u32; 3]) -> Result {
    for (address, id) in addresses.into_iter().zip(ids) {
        uaccess::write(address, &id)?;
    }
    Ok(0)
}

/// The ids a caller gives, as the initial user namespace has them. One of
/// -1 leaves the one it stands for as it is, and one that the caller's
/// namespace does not have is `EINVAL`.
fn optional<const N: usize>(kind: IdKind, ids: [u32; N]) -> Result<[Option<u32>; N]> {
    let names = cred().user_ns.clone();
    let mut given = [None; N];
    for (given, id) in given.iter_mut().zip(ids) {
        if id != u32::MAX {
            *given = Some(names.global(kind, id).ok_or(Errno::EINVAL)?);
        }
    }
    Ok(given)
}

/// The same for an id that has to be one.
fn required(kind: IdKind, id: u32) -> Result<u32> {
    cred().user_ns.global(kind, id).ok_or(Errno::EINVAL)
}

/// Runs a change of credentials that returns nothing.
fn change(change: impl FnOnce(&mut Cred) -> cred::Result<()>) -> Result {
    change_cred(change)?;
    Ok(0)
}

pub fn setuid(uid: u32) -> Result {
    let uid = required(IdKind::User, uid)?;
    change(|cred| cred.setuid(uid))
}

pub fn setgid(gid: u32) -> Result {
    let gid = required(IdKind::Group, gid)?;
    change(|cred| cred.setgid(gid))
}

pub fn setreuid(real: u32, effective: u32) -> Result {
    let [real, effective] = optional(IdKind::User, [real, effective])?;
    change(|cred| cred.setreuid(real, effective))
}

pub fn setregid(real: u32, effective: u32) -> Result {
    let [real, effective] = optional(IdKind::Group, [real, effective])?;
    change(|cred| cred.setregid(real, effective))
}

pub fn setresuid(ids: [u32; 3]) -> Result {
    let ids = optional(IdKind::User, ids)?;
    change(|cred| cred.setresuid(ids))
}

pub fn setresgid(ids: [u32; 3]) -> Result {
    let ids = optional(IdKind::Group, ids)?;
    change(|cred| cred.setresgid(ids))
}

/// `setfsuid` returns the old id and never fails.
pub fn setfsuid(uid: u32) -> Result {
    change_cred(|cred| {
        let uid = cred.user_ns.global_uid(uid).unwrap_or(u32::MAX);
        let old = cred.setfsuid(uid);
        Ok(cred.user_ns.shown_uid(old).into())
    })
}

pub fn setfsgid(gid: u32) -> Result {
    change_cred(|cred| {
        let gid = cred.user_ns.global_gid(gid).unwrap_or(u32::MAX);
        let old = cred.setfsgid(gid);
        Ok(cred.user_ns.shown_gid(old).into())
    })
}

pub fn getgroups(size: i32, list: u64) -> Result {
    let cred = cred();
    let count = cred.groups.len();
    if size < 0 {
        return Err(Errno::EINVAL);
    }
    if size == 0 {
        return Ok(count as u64);
    }
    if (size as usize) < count {
        return Err(Errno::EINVAL);
    }
    let bytes: Vec<u8> = cred
        .groups
        .iter()
        .flat_map(|&gid| cred.user_ns.shown_gid(gid).to_ne_bytes())
        .collect();
    uaccess::copy_to_user(list, &bytes)?;
    Ok(count as u64)
}

pub fn setgroups(count: i32, list: u64) -> Result {
    let count = usize::try_from(count).unwrap_or(usize::MAX);
    let cred = cred();
    cred.may_setgroups(count)?;
    let bytes = uaccess::read_vec(list, count * size_of::<u32>())?;
    let groups = bytes
        .chunks_exact(size_of::<u32>())
        .map(|gid| {
            let gid = u32::from_ne_bytes(gid.try_into().expect("four bytes"));
            cred.user_ns.global_gid(gid).ok_or(Errno::EINVAL)
        })
        .collect::<Result<_>>()?;
    change(|cred| cred.setgroups(groups))
}

/// The versions of `struct __user_cap_header_struct`, and how many
/// `struct __user_cap_data_struct` follow each.
const CAPABILITY_VERSIONS: [(u32, usize); 3] =
    [(0x1998_0330, 1), (0x2007_1026, 2), (0x2008_0522, 2)];
/// Effective, permitted and inheritable bits, 32 of each.
const CAPABILITY_DATA_SIZE: usize = 12;

/// Reads the version and the pid of a capability header, and returns how
/// many data structures go with it, and the pid. A version the kernel does
/// not know is `EINVAL`, after the newest is written in its place.
fn capability_header(header: u64) -> Result<(usize, Pid)> {
    let version: u32 = uaccess::read(header)?;
    let known = CAPABILITY_VERSIONS
        .iter()
        .find(|&&(known, _)| known == version);
    let Some(&(_, count)) = known else {
        let (newest, _) = CAPABILITY_VERSIONS[CAPABILITY_VERSIONS.len() - 1];
        uaccess::write(header, &newest)?;
        return Err(Errno::EINVAL);
    };
    Ok((count, uaccess::read(header + size_of::<u32>() as u64)?))
}

pub fn capget(header: u64, data: u64) -> Result {
    let (count, pid) = match capability_header(header) {
        // A caller that only asks for the version passes no room for data.
        Err(Errno::EINVAL) if data == 0 => return Ok(0),
        other => other?,
    };
    if data == 0 {
        return Ok(0);
    }
    if pid < 0 {
        return Err(Errno::EINVAL);
    }
    let cred = if pid == 0 || pid == current().thread().shown_tid() {
        cred()
    } else {
        let (_, task) = find_thread(None, pid)?;
        task.user().ok_or(Errno::ESRCH)?.own_cred()
    };
    let sets = [cred.effective, cred.permitted, cred.inheritable];
    let mut bytes = Vec::new();
    for word in 0..count {
        for set in sets {
            bytes.extend_from_slice(&((set.bits() >> (32 * word)) as u32).to_ne_bytes());
        }
    }
    uaccess::copy_to_user(data, &bytes)?;
    Ok(0)
}

pub fn capset(header: u64, data: u64) -> Result {
    let (count, pid) = capability_header(header)?;
    if pid != 0 && pid != current().thread().shown_tid() {
        return Err(Errno::EPERM);
    }
    let mut bytes = vec![0u8; count * CAPABILITY_DATA_SIZE];
    uaccess::copy_from_user(data, &mut bytes)?;
    let mut sets = [0u64; 3];
    for (index, word) in bytes.chunks_exact(size_of::<u32>()).enumerate() {
        let bits = u32::read_from(word).expect("four bytes");
        sets[index % 3] |= u64::from(bits) << (32 * (index / 3));
    }
    let [effective, permitted, inheritable] = sets.map(CapSet::from_bits);
    change(|cred| cred.capset(effective, inheritable, permitted))
}

/// `PR_CAPBSET_READ`.
pub fn bounding_has(capability: u64) -> Result {
    let capability = CapSet::single(capability).ok_or(Errno::EINVAL)?;
    Ok(capability.is_subset(cred().bounding).into())
}

/// `PR_CAPBSET_DROP`.
pub fn bounding_drop(capability: u64) -> Result {
    change(|cred| cred.drop_bounding(capability))
}

const PR_CAP_AMBIENT_IS_SET: u64 = 1;
const PR_CAP_AMBIENT_RAISE: u64 = 2;
const PR_CAP_AMBIENT_LOWER: u64 = 3;
const PR_CAP_AMBIENT_CLEAR_ALL: u64 = 4;

/// `PR_CAP_AMBIENT`.
pub fn ambient(operation: u64, capability: u64) -> Result {
    if operation == PR_CAP_AMBIENT_CLEAR_ALL {
        return match capability {
            0 => change(|cred| cred.change_ambient(Ambient::ClearAll)),
            _ => Err(Errno::EINVAL),
        };
    }
    let capability = CapSet::single(capability).ok_or(Errno::EINVAL)?;
    match operation {
        PR_CAP_AMBIENT_IS_SET => Ok(capability.is_subset(cred().ambient).into()),
        PR_CAP_AMBIENT_RAISE => change(|cred| cred.change_ambient(Ambient::Raise(capability))),
        PR_CAP_AMBIENT_LOWER => change(|cred| cred.change_ambient(Ambient::Lower(capability))),
        _ => Err(Errno::EINVAL),
    }
}

/// `PR_GET_SECUREBITS`.
pub fn securebits() -> Result {
    Ok(cred().securebits.bits().into())
}

/// `PR_SET_SECUREBITS`.
pub fn set_securebits(bits: u64) -> Result {
    change(|cred| cred.set_securebits(bits))
}

/// `PR_GET_KEEPCAPS`.
pub fn keepcaps() -> Result {
    Ok(cred().securebits.has(cred::Securebits::KEEP_CAPS).into())
}

/// `PR_SET_KEEPCAPS`.
pub fn set_keepcaps(keep: u64) -> Result {
    if keep > 1 {
        return Err(Errno::EINVAL);
    }
    change(|cred| cred.set_keepcaps(keep == 1))
}
