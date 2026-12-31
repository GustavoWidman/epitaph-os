//! The options of `ip_tables` and `ip6_tables`, with which programs read and
//! change the [tables of `iptables-legacy`](legacy).

use alloc::sync::Arc;

use abi::Errno;
use cred::Capability;
use filter::{
    legacy::{self, Request, Table, Which, ADDITION, COUNTERS, HEADER, INFO, REVISION},
    ruleset::Ruleset,
    wire::Refused,
};

use super::super::{net::OptionRoom, Result};
use crate::{
    cgroup::memory::{self, Holds},
    inet::netfilter::{limits, Machine},
    mm::asked,
    namespace::Net,
    uaccess,
};

/// `IPT_SO_GET_INFO`
const GET_INFO: u32 = 64;
/// `IPT_SO_GET_ENTRIES`
const GET_ENTRIES: u32 = 65;
/// `IPT_SO_SET_REPLACE`
const REPLACE: u32 = 64;
/// `IPT_SO_SET_ADD_COUNTERS`
const ADD_COUNTERS: u32 = 65;
/// `struct ipt_get_entries` before the entries: the name of the table and its
/// size.
const ENTRIES: usize = 40;

/// Why there is no new ruleset, and whether that is because the machine had too
/// little memory just then.
struct Failed {
    errno: Errno,
    is_short: bool,
}

/// Whether the option `name` asks for the revision of a target, or of a match.
/// Nothing if it does neither.
fn asks_target(v6: bool, name: u32) -> Option<bool> {
    // IPv6 has `IPV6_RECVTCLASS` where these begin for IPv4.
    match name.checked_sub(if v6 { 68 } else { 66 })? {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

/// Reads an option, if it is one of the tables.
pub fn get(net: &Net, v6: bool, name: u32, room: OptionRoom) -> Option<Result> {
    let target = asks_target(v6, name);
    if target.is_none() && !matches!(name, GET_INFO | GET_ENTRIES) {
        return None;
    }
    if !net.allows(Capability::NetAdmin) {
        return Some(Err(Errno::EPERM));
    }
    Some(match (target, name) {
        (Some(target), _) => get_revision(v6, target, room),
        (None, GET_INFO) => get_info(net, v6, room),
        (None, _) => get_entries(net, v6, room),
    })
}

fn get_info(net: &Net, v6: bool, room: OptionRoom) -> Result {
    if room.bytes()? != INFO {
        return Err(Errno::EINVAL);
    }
    let name: [u8; 32] = uaccess::read(room.address)?;
    let table = table(net, v6, Which::named(&name).map_err(errno_of)?)?;
    room.write(&table.info(), INFO)
}

fn get_entries(net: &Net, v6: bool, room: OptionRoom) -> Result {
    let length = room.bytes()?;
    if length < ENTRIES {
        return Err(Errno::EINVAL);
    }
    let name: [u8; 32] = uaccess::read(room.address)?;
    let size: u32 = uaccess::read(room.address + 32)?;
    if length - ENTRIES != size as usize {
        return Err(Errno::EINVAL);
    }
    let table = table(net, v6, Which::named(&name).map_err(errno_of)?)?;
    // Somebody has changed it since the program asked how long it is.
    if table.size() != size as usize {
        return Err(Errno::EAGAIN);
    }
    let entries = table.blob().map_err(errno_of)?;
    uaccess::copy_to_user(room.address + ENTRIES as u64, &entries)?;
    room.write(&[], length)
}

fn get_revision(v6: bool, target: bool, room: OptionRoom) -> Result {
    if room.bytes()? != REVISION {
        return Err(Errno::EINVAL);
    }
    let asked: [u8; REVISION] = uaccess::read(room.address)?;
    legacy::revision(v6, &asked, target).map_err(errno_of)?;
    room.write(&[], REVISION)
}

/// Sets an option to the `length` bytes at `value`, if it is one of the tables.
pub fn set(net: &Net, v6: bool, name: u32, value: u64, length: u32) -> Option<Result<()>> {
    if !matches!(name, REPLACE | ADD_COUNTERS) {
        return None;
    }
    if !net.allows(Capability::NetAdmin) {
        return Some(Err(Errno::EPERM));
    }
    Some(match name {
        REPLACE => replace(net, v6, value, length as usize),
        _ => add_counters(net, v6, value, length as usize),
    })
}

/// Puts the table of a program in the place of the one that is there, whose
/// counters the program gets.
fn replace(net: &Net, v6: bool, value: u64, length: usize) -> Result<()> {
    if length < HEADER {
        return Err(Errno::EINVAL);
    }
    let request = Request::parse(&uaccess::read(value)?).map_err(errno_of)?;
    let size = request.size as usize;
    if length - HEADER < size {
        return Err(Errno::EINVAL);
    }
    // Only a table that may be there is worth the memory to look at it.
    let most = limits(net).memory;
    let bytes = request.old_count as usize * COUNTERS;
    if size > most || bytes > most {
        return Err(Errno::ENOMEM);
    }
    let mut counters = asked::room(bytes)?;
    table(net, v6, request.which)?;
    let old = twice(|| {
        // Not with the lock of the rules, as this may wait for a disk.
        let entries = uaccess::read_vec(value + HEADER as u64, size)?;
        let mut old = None;
        change(net, |ruleset, machine| {
            old = ruleset.legacy.get(v6, request.which).cloned();
            let new = legacy::replace(ruleset, v6, &request, entries, machine, limits(net))?;
            Ok(Some(new))
        })?;
        Ok(old)
    })?;
    // No packet is in the old one any more, so these are its last counters.
    let old = old.iter().flat_map(|old| old.counters());
    counters.extend(old.flatten());
    // The new table is there, whatever becomes of them.
    let _ = uaccess::copy_to_user(request.old_counters, &counters);
    Ok(())
}

/// Adds to the counters of a table what a program has for each of its entries.
fn add_counters(net: &Net, v6: bool, value: u64, length: usize) -> Result<()> {
    if length <= ADDITION {
        return Err(Errno::EINVAL);
    }
    let (which, bytes) = legacy::addition(&uaccess::read(value)?).map_err(errno_of)?;
    if length - ADDITION != bytes {
        return Err(Errno::EINVAL);
    }
    if bytes > limits(net).memory {
        return Err(Errno::ENOMEM);
    }
    let counters = uaccess::read_vec(value + ADDITION as u64, bytes)?;
    table(net, v6, which)?;
    // Whoever replaces the table meanwhile would not get these.
    let _writer = net.netfilter.writer();
    let ruleset = net.netfilter.ruleset();
    let table = ruleset.legacy.get(v6, which).ok_or(Errno::ENOENT)?;
    table.add(&counters).map_err(errno_of)
}

/// A table of a namespace, which has it from the first time that somebody asks.
fn table(net: &Net, v6: bool, which: Which) -> Result<Arc<Table>> {
    twice(|| {
        change(net, |ruleset, machine| {
            legacy::open(ruleset, v6, which, machine, limits(net))
        })
    })?;
    let ruleset = net.netfilter.ruleset();
    ruleset.legacy.get(v6, which).cloned().ok_or(Errno::ENOENT)
}

/// Publishes the ruleset that `make` makes of the one that is there, if it makes
/// one, and waits until no packet is in the old one.
fn change(
    net: &Net,
    make: impl FnOnce(&Ruleset, &Machine) -> core::result::Result<Option<Ruleset>, Refused>,
) -> core::result::Result<(), Failed> {
    let filter = &net.netfilter;
    let _writer = filter.writer();
    let old = filter.ruleset();
    let config = net.config();
    let machine = Machine::of(net, &config);
    let new = make(&old, &machine).map_err(|refused| Failed {
        errno: refused.errno,
        is_short: machine.is_short(),
    })?;
    if let Some(new) = new {
        filter.publish(net, old, new);
    }
    Ok(())
}

/// Runs `change`, and once more if there was no memory for it, which it may wait
/// for only without the lock of the rules.
fn twice<T>(mut change: impl FnMut() -> core::result::Result<T, Failed>) -> Result<T> {
    let done = change().or_else(|failed| match failed.is_short {
        true => {
            memory::wait_for_some(Holds::Nothing);
            change()
        }
        false => Err(failed),
    });
    done.map_err(|failed| failed.errno)
}

impl From<Errno> for Failed {
    fn from(errno: Errno) -> Failed {
        Failed {
            errno,
            is_short: false,
        }
    }
}

fn errno_of(refused: Refused) -> Errno {
    refused.errno
}
