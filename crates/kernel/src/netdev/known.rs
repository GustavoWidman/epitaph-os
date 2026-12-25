//! The interfaces that the last kernel had. Programs know each by a number and
//! a name, which a card gets again when its driver finds it, with all that
//! somebody set of it: a card is known by where it is and by the address that
//! it was made with. One that is at the place of another is a new card, and
//! gets neither the number nor the name of one that the last kernel had.
//!
//! Until the programs are there, each stays down. So no other machine hears
//! of this one while it cannot answer for its connections.

use alloc::{format, string::String, vec::Vec};
use core::{mem, time::Duration};

use abi::Errno;
use handover::parts::{Card, Interface as Left, InterfaceMarks, Interfaces};
use net::wire::ethernet::Mac;

use super::{flags, Name, LOOPBACK};
use crate::{log, namespace::Net, sched::WaitQueue, sync::Mutex, time};

/// How long a card may take to show up, such as one on USB.
const PATIENCE: Duration = Duration::from_secs(10);

static KNOWN: Mutex<Known> = Mutex::new(Known {
    missing: Vec::new(),
    up: Vec::new(),
});
/// Another card is there.
static FOUND: WaitQueue = WaitQueue::new();

struct Known {
    /// Those that no driver has found.
    missing: Vec<Left>,
    /// The numbers of those that are there and have to come up.
    up: Vec<u32>,
}

/// Has the network be as the last kernel had it, as far as it is there before
/// the drivers look for cards, and has these wait for theirs.
pub fn expect(all: &Interfaces, left: &[Left]) -> Result<(), Errno> {
    let mut known = KNOWN.lock();
    for left in left {
        if left.card.is_some() {
            known.missing.push(left.clone());
            continue;
        }
        let config = Net::INITIAL.config();
        let lo = &config.link(LOOPBACK).ok_or(Errno::ENODEV)?.interface;
        lo.port.go_on_from(left);
        Net::INITIAL.change(|draft| {
            draft.take_all_again(all);
            draft.take_link_again(LOOPBACK, left)?;
            let link = draft.config().link(LOOPBACK).ok_or(Errno::ENODEV)?;
            let without = link.flags & !flags::UP;
            match left.marks.contains(InterfaceMarks::UP) {
                true => Ok(()),
                false => draft.set_flags(LOOPBACK, without),
            }
        })?;
    }
    Ok(())
}

/// The interface that `card` had under the last kernel. It is missing until
/// it has [`arrived`].
pub(super) fn of(card: &Card) -> Option<Left> {
    let known = KNOWN.lock();
    let mut missing = known.missing.iter();
    missing
        .find(|left| left.card.as_ref() == Some(card))
        .cloned()
}

/// Those names that a new card must not get.
pub(super) fn names() -> Vec<Name> {
    let known = KNOWN.lock();
    let names = known.missing.iter().map(|left| Name::new(&left.name.0));
    names.flatten().collect()
}

/// The interface is there again as `left` has it, but down.
pub(super) fn arrived(left: &Left) {
    let mut known = KNOWN.lock();
    known.missing.retain(|other| other.number != left.number);
    if left.marks.contains(InterfaceMarks::UP) {
        known.up.push(left.number);
    }
    drop(known);
    FOUND.wake_all();
}

/// Waits for all cards. Fails if one does not come that was up: programs have
/// connections by it.
pub fn wait_for_all() -> Result<(), String> {
    let are_there = || KNOWN.lock().missing.is_empty().then_some(());
    let deadline = Some(time::now() + PATIENCE);
    let _ = FOUND.wait_until_deadline(deadline, are_there);
    let known = KNOWN.lock();
    for left in &known.missing {
        let what = described(left);
        if left.marks.contains(InterfaceMarks::UP) {
            return Err(format!("no driver finds {what}"));
        }
        log!(Warning, "Epitaph no longer finds {what}");
    }
    Ok(())
}

fn described(left: &Left) -> String {
    let name = String::from_utf8_lossy(&left.name.0);
    let card = left.card.as_ref();
    let place = card.map_or_else(Default::default, |card| {
        String::from_utf8_lossy(&card.place.0)
    });
    let address = card.and_then(|card| card.address);
    let address = address.map_or_else(|| "none".into(), |mac| format!("{}", Mac(mac)));
    format!("the network interface {name}, a card at /sys/{place} with the address {address}")
}

/// Brings up those that were. The sockets have to be there, as whoever sends to
/// one that is not gets told that there is none.
pub fn bring_up() -> Result<(), Errno> {
    let up = mem::take(&mut KNOWN.lock().up);
    for index in up {
        Net::INITIAL.change(|draft| {
            let link = draft.config().link(index).ok_or(Errno::ENODEV)?;
            let wanted = link.flags | flags::UP;
            draft.set_flags(index, wanted)
        })?;
    }
    Ok(())
}
