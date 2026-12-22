//! Where memory comes from on a machine with several nodes. All memory is
//! one node here, node 0, so each policy that Linux takes means the same.

use alloc::string::String;
use core::sync::atomic::Ordering;

use abi::Errno;

use super::{between_steps, process::process_or_self, Result};
use crate::{
    mm::{VirtAddr, PAGE_SIZE},
    process::{current, trace::access, Pid},
    uaccess,
};

const MPOL_DEFAULT: u32 = 0;
const MPOL_PREFERRED: u32 = 1;
const MPOL_LOCAL: u32 = 4;
const MPOL_WEIGHTED_INTERLEAVE: u32 = 6;
const MODE_FLAGS: u32 = 0xe000;
const MPOL_F_STATIC_NODES: u32 = 1 << 15;
const MPOL_F_RELATIVE_NODES: u32 = 1 << 14;
const MPOL_F_NUMA_BALANCING: u32 = 1 << 13;

/// What `numa_maps` calls each mode.
const MODES: [&str; 7] = [
    "default",
    "prefer",
    "bind",
    "interleave",
    "local",
    "prefer (many)",
    "weighted interleave",
];

const MPOL_F_NODE: u32 = 1;
const MPOL_F_ADDR: u32 = 2;
const MPOL_F_MEMS_ALLOWED: u32 = 4;
const MPOL_MF_FLAGS: u32 = 7;
const MPOL_MF_MOVE_ALL: u32 = 4;

/// The most nodes a mask may speak of, as Linux bounds it.
const MAX_MASK_BITS: u64 = PAGE_SIZE as u64 * 8;

/// Reads the mask of `bits` nodes at `address`; `EINVAL` if it names a node
/// that is not there. Returns whether it names node 0.
fn read_mask(address: u64, bits: u64) -> Result<bool> {
    // Linux leaves out the last bit it is told of.
    let bits = bits.saturating_sub(1);
    if address == 0 || bits == 0 {
        return Ok(false);
    }
    if bits > MAX_MASK_BITS {
        return Err(Errno::EINVAL);
    }
    let words = bits.div_ceil(64);
    let mut first = 0;
    for at in 0..words {
        let mut word: u64 = uaccess::read(address + at * 8)?;
        if at == words - 1 && !bits.is_multiple_of(64) {
            word &= (1 << (bits % 64)) - 1;
        }
        match at {
            0 => first = word,
            _ if word != 0 => return Err(Errno::EINVAL),
            _ => {}
        }
    }
    match first {
        0 | 1 => Ok(first == 1),
        _ => Err(Errno::EINVAL),
    }
}

/// Checks a policy as `set_mempolicy` and `mbind` take it, and returns it in
/// one number: the mode, and whether it has node 0.
fn policy(mode: u32, mask: u64, bits: u64) -> Result<u64> {
    let (flags, mode) = (mode & MODE_FLAGS, mode & !MODE_FLAGS);
    let both = MPOL_F_STATIC_NODES | MPOL_F_RELATIVE_NODES;
    if mode > MPOL_WEIGHTED_INTERLEAVE || flags & both == both {
        return Err(Errno::EINVAL);
    }
    let node = read_mask(mask, bits)?;
    let mode = match mode {
        MPOL_PREFERRED if !node => MPOL_LOCAL,
        mode => mode,
    };
    let fits = match mode {
        MPOL_DEFAULT | MPOL_LOCAL => !node,
        _ => node,
    };
    match fits {
        true => Ok(u64::from(node) << 32 | u64::from(flags | mode)),
        false => Err(Errno::EINVAL),
    }
}

/// How `numa_maps` tells a policy that [`policy`] made.
pub fn policy_text(policy: u64) -> String {
    let (flags, mode) = (policy as u32 & MODE_FLAGS, policy as u32 & !MODE_FLAGS);
    let mut text = String::from(MODES[mode as usize]);
    let mut separator = '=';
    for (flag, name) in [
        (MPOL_F_STATIC_NODES, "static"),
        (MPOL_F_RELATIVE_NODES, "relative"),
        (MPOL_F_NUMA_BALANCING, "balancing"),
    ] {
        if flags & flag != 0 {
            text.push(separator);
            text.push_str(name);
            separator = '|';
        }
    }
    if policy >> 32 != 0 {
        text.push_str(":0");
    }
    text
}

pub fn set_mempolicy(mode: u32, mask: u64, bits: u64) -> Result {
    let policy = policy(mode, mask, bits)?;
    let current = current();
    current.thread().policy.store(policy, Ordering::Relaxed);
    Ok(0)
}

pub fn get_mempolicy(mode: u64, mask: u64, bits: u64, address: u64, flags: u32) -> Result {
    if flags & !(MPOL_F_NODE | MPOL_F_ADDR | MPOL_F_MEMS_ALLOWED) != 0 {
        return Err(Errno::EINVAL);
    }
    if mask != 0 && bits == 0 {
        return Err(Errno::EINVAL);
    }
    let policy = current().thread().policy.load(Ordering::Relaxed);
    let (mut shown_mode, mut node) = (policy as u32, policy >> 32 != 0);
    if flags & MPOL_F_MEMS_ALLOWED != 0 {
        if flags & (MPOL_F_NODE | MPOL_F_ADDR) != 0 {
            return Err(Errno::EINVAL);
        }
        (shown_mode, node) = (0, true);
    } else if flags & MPOL_F_ADDR != 0 {
        let mm = current().thread().mm();
        if !mm.with(|space| space.vma_at(VirtAddr::new(address)).is_some()) {
            return Err(Errno::EFAULT);
        }
        (shown_mode, node) = (MPOL_DEFAULT, false);
    } else if address != 0 {
        return Err(Errno::EINVAL);
    }
    if flags & MPOL_F_NODE != 0 {
        // The node of the page, or the next to interleave from.
        shown_mode = 0;
    }
    if mode != 0 {
        uaccess::write(mode, &shown_mode)?;
    }
    if mask != 0 {
        for at in 0..bits.min(MAX_MASK_BITS).div_ceil(64) {
            uaccess::write(mask + at * 8, &u64::from(at == 0 && node))?;
        }
    }
    Ok(0)
}

pub fn mbind(address: u64, len: u64, mode: u32, mask: u64, bits: u64, flags: u32) -> Result {
    let page = PAGE_SIZE as u64;
    if flags & !MPOL_MF_FLAGS != 0 || !address.is_multiple_of(page) {
        return Err(Errno::EINVAL);
    }
    if flags & MPOL_MF_MOVE_ALL != 0 {
        crate::process::require(cred::Capability::SysNice)?;
    }
    policy(mode, mask, bits)?;
    let end = address
        .checked_add(len.checked_next_multiple_of(page).ok_or(Errno::EINVAL)?)
        .ok_or(Errno::EINVAL)?;
    let mm = current().thread().mm();
    match mm.with(|space| space.covers(address, end)) {
        true => Ok(0),
        false => Err(Errno::EFAULT),
    }
}

/// `set_mempolicy_home_node`: the node that a range prefers of those its
/// policy names.
pub fn set_home_node(address: u64, len: u64, node: u64, flags: u64) -> Result {
    let aligned = address.is_multiple_of(PAGE_SIZE as u64);
    match flags == 0 && node == 0 && aligned && address.checked_add(len).is_some() {
        true => Ok(0),
        false => Err(Errno::EINVAL),
    }
}

/// `migrate_pages`: every page of the process is on the only node.
pub fn migrate_pages(pid: Pid, bits: u64, from: u64, to: u64) -> Result {
    read_mask(from, bits)?;
    read_mask(to, bits)?;
    let process = process_or_self(pid)?;
    process.check_named()?;
    Ok(0)
}

/// How many pages `move_pages` looks at in one step.
const LOOK: u64 = 256;

/// `move_pages`: says where each page is, whether or not it is to move.
pub fn move_pages(pid: Pid, count: u64, pages: u64, nodes: u64, status: u64, flags: u32) -> Result {
    if flags & !(MPOL_MF_FLAGS & !1) != 0 {
        return Err(Errno::EINVAL);
    }
    if flags & MPOL_MF_MOVE_ALL != 0 {
        crate::process::require(cred::Capability::SysNice)?;
    }
    let process = process_or_self(pid)?;
    let mm = access::within_program(&process, || {
        process.check_named()?;
        process.memory().ok_or(Errno::EINVAL)
    })?;
    for at in 0..count {
        if at % LOOK == 0 {
            between_steps()?;
        }
        let address: u64 = uaccess::read(pages + at * 8)?;
        if nodes != 0 && uaccess::read::<i32>(nodes + at * 4)? != 0 {
            return Err(Errno::ENODEV);
        }
        let place = mm.with(|space| space.check_page(VirtAddr::new(address)));
        let shown = match place {
            Ok(()) => 0,
            Err(err) => -(err as i32),
        };
        uaccess::write(status + at * 4, &shown)?;
    }
    Ok(0)
}
