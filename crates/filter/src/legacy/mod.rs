//! The tables of `iptables-legacy`, which programs change with the options of
//! `ip_tables` and `ip6_tables` on their sockets.
//!
//! A table is one blob: entries behind each other, each with its addresses,
//! interfaces and protocol, its matches, its target and a counter. A chain is
//! only a place in it. Packets go on from one entry to the next, a target may
//! send them to the start of any other, and a policy is an entry as well. So a
//! table is not turned into chains and rules of `nf_tables`. It keeps the blob
//! to hand back as it came, and beside it a decoded [`Entry`] for each of its
//! entries, which is what packets run through. Matches and targets are those of
//! [`compat`](crate::compat).
//!
//! The tables are part of a [`Ruleset`], as packets need all hooks in one order.
//! `nf_tables` does not list them, and a change of one is no new generation of
//! its rules. As on Linux, a table is there from when somebody first asks for
//! it.
//!
//! [`blob`] says what a blob has to be like.

use alloc::{boxed::Box, sync::Arc, vec::Vec};

use abi::Errno;

use crate::{
    compat,
    context::{Hook, Host},
    data::Verdict,
    expr::{Counter, Expression, Kind},
    ruleset::{self, Batch, Limits, Ruleset},
    wire::Result,
};

mod blob;
mod record;
mod walk;

use blob::Layout;
pub use blob::{Request, COUNTERS, HEADER};
pub(crate) use record::{name, Reader as Recorded, SUBSYSTEM};
use walk::Test;

/// The length of `struct ipt_getinfo`.
pub const INFO: usize = 84;
/// The length of `struct xt_counters_info` before the counters.
pub const ADDITION: usize = 40;
/// `NF_INET_NUMHOOKS`
const HOOKS: usize = 5;
/// The length of `struct xt_get_revision`.
pub const REVISION: usize = 30;
/// The target of an entry that starts a chain or ends a table.
const ERROR: &str = "ERROR";
/// The hook of an offset that is not there.
const NOWHERE: u32 = u32::MAX;

/// Which table of a family one is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Which {
    Raw,
    Mangle,
    Nat,
    Filter,
    Security,
}

impl Which {
    pub const ALL: [Which; 5] = [
        Which::Raw,
        Which::Mangle,
        Which::Nat,
        Which::Filter,
        Which::Security,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Which::Raw => "raw",
            Which::Mangle => "mangle",
            Which::Nat => "nat",
            Which::Filter => "filter",
            Which::Security => "security",
        }
    }

    /// The one that a field of 32 bytes names.
    pub fn named(field: &[u8]) -> Result<Which> {
        let name = field.split(|&byte| byte == 0).next().unwrap_or_default();
        let mut all = Which::ALL.into_iter();
        let found = all.find(|which| which.name().as_bytes() == name);
        Ok(found.ok_or(Errno::ENOENT)?)
    }

    /// The hooks that it has chains in, as [`Hook::bit`].
    pub fn hooks(self) -> u32 {
        const LOCAL: u32 = Hook::Input.bit() | Hook::Forward.bit() | Hook::Output.bit();
        const ALL: u32 = (1 << HOOKS) - 1;
        match self {
            Which::Raw => Hook::Prerouting.bit() | Hook::Output.bit(),
            Which::Mangle => ALL,
            Which::Nat => ALL & !Hook::Forward.bit(),
            Which::Filter | Which::Security => LOCAL,
        }
    }

    /// Where it is among the chains of a hook, `NF_IP_PRI_*`.
    pub(crate) fn priority(self, hook: Hook) -> i32 {
        match self {
            Which::Raw => -300,
            Which::Mangle => -150,
            Which::Nat if matches!(hook, Hook::Prerouting | Hook::Output) => -100,
            Which::Nat => 100,
            Which::Filter => 0,
            Which::Security => 50,
        }
    }

    pub(crate) fn kind(self, hook: Hook) -> Kind {
        match (self, hook) {
            (Which::Nat, _) => Kind::Nat,
            (Which::Mangle, Hook::Output) => Kind::Route,
            _ => Kind::Filter,
        }
    }
}

/// An entry as packets run through it.
struct Entry {
    test: Test,
    matches: Vec<Arc<dyn Expression>>,
    counter: Counter,
    action: Action,
}

impl Entry {
    /// Counts more packets and bytes, `struct xt_counters`.
    fn count(&self, both: &[u8; COUNTERS]) {
        let number = |at: usize| u64::from_ne_bytes(blob::array(both, at));
        self.counter.add(number(0), number(8));
    }
}

/// What an entry does with the packets that it is for.
enum Action {
    Verdict(Verdict),
    /// Back to behind the last [`Action::Call`], or to the policy without one.
    Return,
    /// On at an entry, and back when the chain there ends.
    Call(u32),
    /// On at an entry, without a way back.
    Go(u32),
    Target(Arc<dyn Expression>),
}

/// One table of a network namespace.
pub struct Table {
    pub which: Which,
    layout: &'static Layout,
    /// What an expression sees of the table that it is in: the family and the
    /// name.
    frame: ruleset::Table,
    /// Greater than of every table and base chain that was hooked in before.
    pub serial: u64,
    /// The entries as programs see them, but with counters of zero.
    blob: Vec<u8>,
    /// Where in the blob the chain and the policy of each hook are.
    starts: [u32; HOOKS],
    policies: [u32; HOOKS],
    /// The same as numbers of entries, for the hooks that it has.
    hooks: [Option<(u32, u32)>; HOOKS],
    /// The most chains that a packet is in at once, by calls.
    depth: u16,
    /// [`need`](crate::expr::need), of all entries.
    pub(crate) needs: u32,
    /// Where in the blob each entry is.
    places: Vec<u32>,
    entries: Vec<Entry>,
    /// What it counts for against the most of the namespace.
    pub(crate) cost: usize,
}

/// The tables that a namespace has.
#[derive(Clone, Default)]
pub struct Tables([[Option<Arc<Table>>; Which::ALL.len()]; 2]);

impl Tables {
    pub fn get(&self, v6: bool, which: Which) -> Option<&Arc<Table>> {
        self.0[usize::from(v6)][which as usize].as_ref()
    }

    pub(crate) fn put(&mut self, table: Box<Table>) {
        let place = &mut self.0[usize::from(table.is_v6())][table.which as usize];
        *place = Some(table.into());
    }

    /// All of them, those of IPv4 first.
    pub fn iter(&self) -> impl Iterator<Item = &Arc<Table>> {
        self.0.iter().flatten().flatten()
    }

    pub fn is_empty(&self) -> bool {
        self.iter().next().is_none()
    }
}

impl Table {
    pub fn is_v6(&self) -> bool {
        self.layout.is_v6()
    }

    /// How many bytes its entries take.
    pub fn size(&self) -> usize {
        self.blob.len()
    }

    /// How many entries it has.
    pub fn count(&self) -> usize {
        self.entries.len()
    }

    /// Adds to the counters of all entries what a program has for each, in the
    /// form of [`Table::counters`].
    pub fn add(&self, counters: &[u8]) -> Result<()> {
        let (all, rest) = counters.as_chunks();
        if all.len() != self.count() || !rest.is_empty() {
            return Err(Errno::EINVAL.into());
        }
        let pairs = self.entries.iter().zip(all);
        pairs.for_each(|(entry, both)| entry.count(both));
        Ok(())
    }

    /// The matches and targets that packets come to, in an order that the next
    /// kernel has as well.
    pub(crate) fn expressions(&self) -> impl Iterator<Item = &Arc<dyn Expression>> {
        self.entries.iter().flat_map(|entry| {
            let target = match &entry.action {
                Action::Target(target) => Some(target),
                _ => None,
            };
            entry.matches.iter().chain(target)
        })
    }

    /// The counter of each entry, `struct xt_counters`.
    pub fn counters(&self) -> impl Iterator<Item = [u8; COUNTERS]> + '_ {
        self.entries.iter().map(|entry| {
            let (packets, bytes) = entry.counter.read(false);
            let mut both = [0; COUNTERS];
            both[..8].copy_from_slice(&packets.to_ne_bytes());
            both[8..].copy_from_slice(&bytes.to_ne_bytes());
            both
        })
    }

    /// What a program needs to know to ask for the entries, `struct ipt_getinfo`.
    pub fn info(&self) -> [u8; INFO] {
        let mut info = [0; INFO];
        info[..self.which.name().len()].copy_from_slice(self.which.name().as_bytes());
        let numbers = [self.which.hooks()].into_iter();
        let numbers = numbers.chain(self.starts).chain(self.policies);
        let numbers = numbers.chain([self.count() as u32, self.size() as u32]);
        for (place, number) in info[32..].as_chunks_mut::<4>().0.iter_mut().zip(numbers) {
            *place = number.to_ne_bytes();
        }
        info
    }

    /// The entries as a program gets them, with their counters.
    pub fn blob(&self) -> Result<Vec<u8>> {
        let mut blob = asked::list(self.blob.len(), self.blob.iter().copied())?;
        for (&place, both) in self.places.iter().zip(self.counters()) {
            let at = place as usize + self.layout.counters;
            blob[at..at + both.len()].copy_from_slice(&both);
        }
        Ok(blob)
    }

    /// The table that is there before anybody changes it: one policy for each
    /// hook, which accepts.
    fn initial(v6: bool, which: Which, batch: &mut Batch, serial: u64) -> Result<Box<Table>> {
        let layout = Layout::of(v6);
        let (request, entries) = layout.initial(which)?;
        blob::read(layout, &request, entries, batch, serial)
    }
}

/// What `struct xt_counters_info` says before the counters: the table and how
/// many there are.
pub fn addition(bytes: &[u8; ADDITION]) -> Result<(Which, usize)> {
    let count = blob::u32_at(bytes, 32);
    Ok((Which::named(&bytes[..32])?, count as usize * COUNTERS))
}

/// Fails unless there is the match or target that `struct xt_get_revision` names,
/// with the revision that it says.
pub fn revision(v6: bool, asked: &[u8; REVISION], target: bool) -> Result<()> {
    let (name, revision) = (&asked[..REVISION - 2], asked[REVISION - 1]);
    let name = name.split(|&byte| byte == 0).next().unwrap_or_default();
    // Verdicts and the names of chains are targets as well.
    if target && (name.is_empty() || name == ERROR.as_bytes()) {
        return match revision {
            0 => Ok(()),
            _ => Err(Errno::EPROTONOSUPPORT.into()),
        };
    }
    let family = Layout::of(v6).family;
    compat::last_revision(name, revision.into(), family, target).map(drop)
}

/// The matches or targets that entries may have, each as often as there are
/// revisions of it.
pub fn names(v6: bool, target: bool) -> impl Iterator<Item = &'static str> {
    let known = compat::names(Layout::of(v6).family, target);
    known.chain(target.then_some(ERROR))
}

/// The ruleset with a table, which it gets if it has not got it yet.
pub fn open(
    ruleset: &Ruleset,
    v6: bool,
    which: Which,
    host: &dyn Host,
    limits: Limits,
) -> Result<Option<Ruleset>> {
    if ruleset.legacy.get(v6, which).is_some() {
        return Ok(None);
    }
    let make = |batch: &mut Batch, serial| Table::initial(v6, which, batch, serial);
    Batch::change_legacy(ruleset, v6, which, host, limits, make).map(Some)
}

/// The ruleset with the table that `request` asks for in the place of the one
/// that is there. That one goes on counting until the last packet has left it.
pub fn replace(
    ruleset: &Ruleset,
    v6: bool,
    request: &Request,
    entries: Vec<u8>,
    host: &dyn Host,
    limits: Limits,
) -> Result<Ruleset> {
    let layout = Layout::of(v6);
    let old = ruleset.legacy.get(v6, request.which);
    let make = |batch: &mut Batch, serial| {
        let new = blob::read(layout, request, entries, batch, serial)?;
        // Whoever changes a table knows how many counters it had.
        match old.map(|old| old.count()) == Some(request.old_count as usize) {
            true => Ok(new),
            false => Err(Errno::EAGAIN.into()),
        }
    };
    Batch::change_legacy(ruleset, v6, request.which, host, limits, make)
}
