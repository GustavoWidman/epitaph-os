//! The packet filter in the record of the programs that the next kernel goes on
//! with: its rules, its sets, and the lists of `recent`.
//!
//! What it says is the `filter` crate's, which [describes](::filter::record) it.
//! A kernel that cannot make the rules anew must not go on, as a machine
//! without its filter takes what it was told to refuse. So this one reads its
//! own record first and compares the filter that comes of it, which takes as
//! much time and memory as the rules did when they came: programs run
//! meanwhile. At rest it only looks again if somebody has changed anything.
//!
//! The next kernel makes the filter before it looks for the first card.

use alloc::{format, string::String, vec::Vec};
use core::sync::atomic::Ordering;

use abi::Errno;
use filter::record::{self, Unfit};
use handover::{parts::PacketFilter, sort_by_key, Bytes};

use super::{limits, Machine, Netfilter};
use crate::{
    kexec::{
        memory::{list_of, push},
        programs::refused,
    },
    log,
    namespace::Net,
    time,
};

/// How often to write it down while packets take away what is half written.
const TRIES: usize = 10;

impl Netfilter {
    /// Whether nobody has ever used it.
    fn is_new(&self) -> bool {
        self.published.get().is_none() && self.ipsets.is_empty()
    }

    /// The messages that say what it is, and about how much memory it takes to
    /// make it of them. Whoever calls this keeps others from changing the rules.
    fn written(&self, net: &Net) -> Result<(Vec<Vec<u8>>, usize), Unfit> {
        let ruleset = (*self.ruleset()).clone();
        let config = net.config();
        let machine = Machine::of(net, &config);
        let mut tries = 0;
        loop {
            let mut pieces = Vec::new();
            let mut take = |piece| Ok(push(&mut pieces, piece)?);
            let need = record::write(&ruleset, &self.ipsets, &self.recent, &machine, &mut take);
            tries += 1;
            match need {
                Ok(need) => return Ok((pieces, need)),
                Err(Unfit::Errno(Errno::EAGAIN)) if tries < TRIES => {}
                Err(why) => return Err(why),
            }
        }
    }

    /// Fails unless a kernel can make the same filter of what this one writes.
    fn check(&self, net: &Net) -> Result<(), Unfit> {
        let (pieces, changes) = {
            let _writer = self.writer();
            let changes = self.changes.load(Ordering::Relaxed);
            if self.checked.load(Ordering::Relaxed) == changes {
                return Ok(());
            }
            (self.written(net)?.0, changes)
        };
        let config = net.config();
        record::check(&pieces, &Machine::of(net, &config), limits(net))?;
        self.checked.store(changes, Ordering::Relaxed);
        Ok(())
    }
}

/// Why the filter of the first namespace cannot go on, if so.
pub fn in_the_way() -> Option<String> {
    let net = &Net::INITIAL;
    let filter = &net.netfilter;
    if filter.space.count() != 0 {
        return Some("there are connections that a packet filter looks after".into());
    }
    if filter.is_new() {
        return None;
    }
    match filter.check(net) {
        Ok(()) => None,
        Err(Unfit::Because(why)) => Some(format!("in the packet filter, {why}")),
        Err(Unfit::Errno(errno)) => {
            Some(format!("nobody can look at the packet filter: {errno:?}"))
        }
    }
}

/// The filter of the first namespace, once no program runs and no packet comes.
pub fn recorded() -> Result<Vec<PacketFilter>, Errno> {
    let net = &Net::INITIAL;
    let filter = &net.netfilter;
    if filter.is_new() {
        return Ok(Vec::new());
    }
    let from = time::now();
    // Who rests in the middle of a change does not end it.
    let Some(_writer) = filter.writer.try_lock() else {
        return Err(refused(&"somebody is changing the packet filter"));
    };
    let is_checked =
        filter.checked.load(Ordering::Relaxed) == filter.changes.load(Ordering::Relaxed);
    if !is_checked || filter.space.count() != 0 {
        return Err(refused(&"the packet filter changed"));
    }
    let (pieces, need) = filter.written(net).map_err(|why| match why {
        Unfit::Errno(errno) => errno,
        Unfit::Because(why) => refused(&why),
    })?;
    let ruleset = filter.ruleset();
    let mut owners = list_of(ruleset.owners().count())?;
    owners.extend(ruleset.owners());
    sort_by_key(&mut owners, |port| *port);
    owners.dedup();
    let mut parts = list_of(pieces.len())?;
    let bytes: usize = pieces.iter().map(Vec::len).sum();
    for (at, messages) in pieces.into_iter().enumerate() {
        let is_first = at == 0;
        parts.push(PacketFilter {
            owners: core::mem::take(&mut owners),
            memory: if is_first { need as u64 } else { 0 },
            messages: Bytes(messages),
        });
    }
    let us = time::now().saturating_duration_since(from).as_micros();
    log!(
        Info,
        "Epitaph leaves a packet filter of {bytes} bytes, which took {us} us and takes {need} bytes"
    );
    Ok(parts)
}

/// Goes on with the filter that the last kernel left, before any packet comes.
/// Without it this one must not go on.
pub fn go_on(left: &[PacketFilter]) -> Result<(), String> {
    let Some(first) = left.first() else {
        return Ok(());
    };
    let from = time::now();
    let net = &Net::INITIAL;
    let filter = &net.netfilter;
    let _writer = filter.writer();
    let ruleset = {
        let config = net.config();
        let machine = Machine::of(net, &config);
        let pieces = left.iter().map(|part| &part.messages.0[..]);
        let made = record::read(
            pieces,
            &filter.ipsets,
            &filter.recent,
            &machine,
            limits(net),
        );
        made.map_err(|why| match why {
            Unfit::Because(why) => why,
            Unfit::Errno(errno) => format!("{errno:?}"),
        })?
    };
    if ruleset.owners().any(|port| !first.owners.contains(&port)) {
        return Err("a table belongs to a socket that nobody named".into());
    }
    filter.publish(net, filter.ruleset(), ruleset);
    if filter.ipsets.timed() {
        filter.sweep(net);
    }
    let us = time::now().saturating_duration_since(from).as_micros();
    log!(Info, "Epitaph has its packet filter again after {us} us");
    Ok(())
}
