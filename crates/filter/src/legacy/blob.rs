//! What the blob of a table has to be like, and what becomes of it.
//!
//! A program may send anything. What packets rely on is seen to here:
//!
//! - Every entry, match and target lies inside of what it is part of, and the
//!   entries make up all of the blob.
//! - A chain that packets come to from a hook starts at an entry, and so does
//!   its policy, which decides about every packet that gets there.
//! - A jump leads to the start of an entry, and nothing that packets come to
//!   runs over the end of the blob.
//! - No packet goes round, and none is in more than [`DEEPEST`] chains at once.
//!   The way of one has a bound where the [limits](ruleset::Limits) have one.
//!
//! Then each match and target sees to itself, as in a rule of `nf_tables`.
//! Errors are those of Linux, which bounds neither the depth nor the way.

use alloc::{boxed::Box, sync::Arc, vec::Vec};

use abi::Errno;

use super::{walk::Test, Action, Entry, Table, Which, HOOKS, NOWHERE};
use crate::{
    compat,
    context::{family, Hook},
    data::Verdict,
    expr::{Build, Counter, Expression},
    ruleset::{self, Batch},
    wire::Result,
};

/// The length of `struct ipt_replace` and `struct ip6t_replace`, behind which
/// the entries are.
pub const HEADER: usize = 96;
/// Of `struct xt_counters`.
pub const COUNTERS: usize = 16;
/// Of the name of a table, `XT_TABLE_MAXNAMELEN`.
const NAME: usize = 32;
/// Of `struct xt_entry_match` and `struct xt_entry_target` before their data.
const EXTENSION: usize = 32;
/// Of `struct xt_standard_target` and `struct xt_error_target`.
const STANDARD: usize = 40;
const ERROR: usize = 64;
/// What everything in a blob is aligned to.
const ALIGN: usize = 8;
/// The name of the target at the start of a chain and at the end of a table. The
/// standard target has none.
const ERROR_NAME: &[u8] = b"ERROR";
/// `IPT_INV_PROTO` or `IP6T_INV_PROTO`.
pub const NOT_PROTOCOL: u8 = 0x40;
/// All that may be inverted, `IPT_INV_MASK`.
const INVERTED: u8 = 0x7f;

/// The most chains that a packet is in at once, by calls.
pub const DEEPEST: usize = 128;
/// After how many entries others get to run.
const STEP: usize = 32;

/// Where the parts of an entry are: `struct ipt_entry` or `struct ip6t_entry`.
pub struct Layout {
    pub family: u8,
    /// The length of an entry before its matches.
    pub head: usize,
    /// The protocol, the flags and what is inverted.
    pub protocol: usize,
    pub flags: usize,
    pub inverted: usize,
    /// Where what a packet is compared with ends.
    compared: usize,
    /// Where the target is and where the next entry is, both from the start of
    /// this one.
    target: usize,
    next: usize,
    /// The hooks that packets come from, which the kernel tells.
    comefrom: usize,
    pub counters: usize,
    /// The flags there are, and the one for a jump without a way back.
    all_flags: u8,
    goto: u8,
}

const V4: Layout = Layout {
    family: family::IPV4,
    head: 112,
    protocol: 80,
    flags: 82,
    inverted: 83,
    compared: 84,
    target: 88,
    next: 90,
    comefrom: 92,
    counters: 96,
    all_flags: 3,
    goto: 2,
};

const V6: Layout = Layout {
    family: family::IPV6,
    head: 168,
    protocol: 128,
    flags: 131,
    inverted: 132,
    compared: 136,
    target: 140,
    next: 142,
    comefrom: 144,
    counters: 152,
    all_flags: 7,
    goto: 4,
};

/// `N` bytes of `bytes`, which are there.
pub fn array<const N: usize>(bytes: &[u8], at: usize) -> [u8; N] {
    let mut out = [0; N];
    out.copy_from_slice(&bytes[at..at + N]);
    out
}

pub fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_ne_bytes(array(bytes, at))
}

pub fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes(array(bytes, at))
}

fn invalid<T>() -> Result<T> {
    Err(Errno::EINVAL.into())
}

/// What a program says of the table that it wants, before the entries.
#[derive(Clone, Debug)]
pub struct Request {
    pub which: Which,
    hooks: u32,
    count: u32,
    pub size: u32,
    starts: [u32; HOOKS],
    policies: [u32; HOOKS],
    /// How many entries the table there has, by what the program knows.
    pub old_count: u32,
    /// Where in the program's memory the old counters go.
    pub old_counters: u64,
}

impl Request {
    /// The one that a table was made for which is there already.
    pub(super) fn again(
        which: Which,
        count: u32,
        size: u32,
        starts: [u32; HOOKS],
        policies: [u32; HOOKS],
    ) -> Request {
        Request {
            which,
            hooks: which.hooks(),
            count,
            size,
            starts,
            policies,
            old_count: 0,
            old_counters: 0,
        }
    }

    /// Reads `struct ipt_replace`.
    pub fn parse(bytes: &[u8; HEADER]) -> Result<Request> {
        let offsets = |at: usize| core::array::from_fn(|hook| u32_at(bytes, at + hook * 4));
        let request = Request {
            which: Which::named(&bytes[..NAME])?,
            hooks: u32_at(bytes, 32),
            count: u32_at(bytes, 36),
            size: u32_at(bytes, 40),
            starts: offsets(44),
            policies: offsets(64),
            old_count: u32_at(bytes, 84),
            old_counters: u64::from_ne_bytes(array(bytes, 88)),
        };
        match request.old_count == 0 || request.hooks != request.which.hooks() {
            true => invalid(),
            false => Ok(request),
        }
    }
}

/// The two parts of a match or target: what names it, and its struct.
struct Extension<'a> {
    name: &'a [u8],
    revision: u8,
    info: &'a [u8],
}

impl<'a> Extension<'a> {
    /// The one at the start of `bytes`, with its whole length.
    fn first(bytes: &'a [u8]) -> Result<(Extension<'a>, usize)> {
        if bytes.len() < EXTENSION {
            return invalid();
        }
        let size = usize::from(u16_at(bytes, 0));
        if size < EXTENSION || size > bytes.len() {
            return invalid();
        }
        let field = &bytes[2..31];
        let end = field.iter().position(|&byte| byte == 0);
        let extension = Extension {
            name: &field[..end.ok_or(Errno::EINVAL)?],
            revision: bytes[31],
            info: &bytes[EXTENSION..size],
        };
        Ok((extension, size))
    }
}

/// The matches in `bytes`, each with where it starts.
fn matches(bytes: &[u8]) -> impl Iterator<Item = Result<(usize, Extension<'_>)>> {
    let mut at = 0;
    core::iter::from_fn(move || {
        if at >= bytes.len() {
            return None;
        }
        let found = Extension::first(&bytes[at..]).and_then(|(one, size)| {
            let start = at;
            at += size;
            match size % ALIGN {
                0 => Ok((start, one)),
                _ => invalid(),
            }
        });
        if found.is_err() {
            at = bytes.len();
        }
        Some(found)
    })
}

/// What an entry does, as far as its own bytes say.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Does {
    Verdict(Verdict),
    Return,
    /// On at the entry that is here in the blob, or none for the next one.
    Jump(u32),
    /// The target at the start of a chain, which no packet should come to.
    Error,
    Target,
}

/// The bytes of one entry, whose parts are inside of it.
#[derive(Clone, Copy)]
struct Raw<'a> {
    layout: &'static Layout,
    bytes: &'a [u8],
}

impl<'a> Raw<'a> {
    /// The one at `at` in `blob`.
    fn at(layout: &'static Layout, blob: &'a [u8], at: usize) -> Result<Raw<'a>> {
        let rest = blob.get(at..).unwrap_or_default();
        if rest.len() < layout.head {
            return invalid();
        }
        let next = usize::from(u16_at(rest, layout.next));
        if next < layout.head + EXTENSION || next > rest.len() || !next.is_multiple_of(ALIGN) {
            return invalid();
        }
        let raw = Raw {
            layout,
            bytes: &rest[..next],
        };
        raw.check()?;
        Ok(raw)
    }

    fn check(&self) -> Result<()> {
        let Raw { layout, bytes } = *self;
        let flags = bytes[layout.flags] & !layout.all_flags;
        if flags != 0 || bytes[layout.inverted] & !INVERTED != 0 {
            return invalid();
        }
        let target = self.target_at();
        if target < layout.head || target + EXTENSION > bytes.len() || !target.is_multiple_of(ALIGN)
        {
            return invalid();
        }
        let (extension, size) = Extension::first(&bytes[target..])?;
        let is_whole = target + size == bytes.len();
        match extension.name {
            b"" if size != STANDARD || !is_whole => return invalid(),
            b"" => self.does().map(|_| ())?,
            ERROR_NAME if size != ERROR || !extension.info[..30].contains(&0) => {
                return invalid();
            }
            _ => {}
        }
        self.matches().try_for_each(|one| one.map(|_| ()))
    }

    fn target_at(&self) -> usize {
        u16_at(self.bytes, self.layout.target).into()
    }

    fn target(&self) -> Result<Extension<'a>> {
        Extension::first(&self.bytes[self.target_at()..]).map(|(target, _)| target)
    }

    fn matches(&self) -> impl Iterator<Item = Result<(usize, Extension<'a>)>> {
        matches(&self.bytes[self.layout.head..self.target_at()])
    }

    fn does(&self) -> Result<Does> {
        const DROP: i32 = -1;
        const ACCEPT: i32 = -2;
        const QUEUE: i32 = -4;
        const RETURN: i32 = -5;
        let target = self.target()?;
        match target.name {
            b"" => {}
            ERROR_NAME => return Ok(Does::Error),
            _ => return Ok(Does::Target),
        }
        Ok(match u32_at(target.info, 0) as i32 {
            DROP => Does::Verdict(Verdict::Drop),
            ACCEPT => Does::Verdict(Verdict::Accept),
            QUEUE => Does::Verdict(Verdict::Queue {
                number: 0,
                bypass: false,
            }),
            RETURN => Does::Return,
            to @ 1.. => Does::Jump(to as u32),
            _ => return invalid(),
        })
    }

    /// Whether it is for every packet.
    fn is_for_all(&self) -> bool {
        let compared = &self.bytes[..self.layout.compared];
        self.target_at() == self.layout.head && compared.iter().all(|&byte| byte == 0)
    }

    /// Whether it decides about every packet, as a policy does.
    fn is_policy(&self) -> bool {
        let decides = Does::Verdict(Verdict::Accept);
        let refuses = Does::Verdict(Verdict::Drop);
        self.is_for_all()
            && self
                .does()
                .is_ok_and(|does| does == decides || does == refuses)
    }

    /// Whether packets may go on behind it.
    fn goes_on(&self) -> bool {
        let ends = matches!(self.does(), Ok(Does::Verdict(_) | Does::Return));
        !(ends && self.is_for_all())
    }
}

/// Where packets go from an entry, by the numbers of others.
#[derive(Clone, Copy, Default)]
pub struct Links {
    /// Where a jump leads, and whether packets come back from there.
    to: Option<(u32, bool)>,
    /// Packets may go on behind it.
    goes_on: bool,
    /// What it takes itself: one step, and one for each match.
    own: u16,
    seen: Seen,
    /// The hooks that packets come to it from, as [`Hook::bit`].
    from: u8,
    /// How many calls deep the way from here on goes, and the most steps that a
    /// packet takes on it until its chain ends.
    depth: u16,
    steps: u64,
}

/// How far a walk over all entries is with one.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Seen {
    #[default]
    Never,
    /// The way from it on is being looked at.
    Open,
    Done,
}

/// Looks at all that packets come to from the entries `starts`, and returns
/// these entries, each behind those that it leads to.
fn walk(links: &mut [Links], starts: impl Iterator<Item = u32>, batch: &Batch) -> Result<Vec<u32>> {
    let mut order = asked::room(links.len())?;
    // An entry, and how many of its two ways are done.
    let mut way: Vec<(u32, u8)> = Vec::new();
    for start in starts {
        if links[start as usize].seen == Seen::Never {
            asked::push(&mut way, (start, 0))?;
        }
        while let Some((at, done)) = way.last_mut() {
            let (at, turn) = (*at, *done);
            *done += 1;
            let one = links[at as usize];
            let next = match turn {
                0 => {
                    links[at as usize].seen = Seen::Open;
                    one.to.map(|(to, _)| to)
                }
                1 => one.goes_on.then_some(at + 1),
                _ => {
                    way.pop();
                    if order.len() % STEP == 0 {
                        batch.host().breathe()?;
                    }
                    order.push(at);
                    finish(links, at);
                    continue;
                }
            };
            let Some(next) = next else {
                continue;
            };
            // The last entry has nothing behind it.
            let there = links.get(next as usize).ok_or(Errno::ELOOP)?;
            match there.seen {
                Seen::Never => asked::push(&mut way, (next, 0))?,
                Seen::Open => return Err(Errno::ELOOP.into()),
                Seen::Done => {}
            }
        }
    }
    Ok(order)
}

/// Adds up what the way from an entry on takes, once it is known for those that
/// it leads to.
fn finish(links: &mut [Links], at: u32) {
    let one = links[at as usize];
    let behind = match one.goes_on {
        true => links[at as usize + 1],
        false => Links::default(),
    };
    let (depth, steps) = match one.to {
        Some((to, comes_back)) => {
            let there = links[to as usize];
            match comes_back {
                true => (there.depth + 1, there.steps.saturating_add(behind.steps)),
                false => (there.depth, there.steps.max(behind.steps)),
            }
        }
        None => (0, behind.steps),
    };
    let one = &mut links[at as usize];
    one.seen = Seen::Done;
    one.depth = depth.max(behind.depth).min(DEEPEST as u16 + 1);
    one.steps = steps.saturating_add(one.own.into());
}

/// The number of the entry that starts at `place`.
fn number(places: &[u32], place: u32) -> Option<u32> {
    places.binary_search(&place).ok().map(|at| at as u32)
}

/// Where each entry of `blob` starts, all of which are whole.
fn places(
    layout: &'static Layout,
    request: &Request,
    blob: &[u8],
    batch: &Batch,
) -> Result<Vec<u32>> {
    let count = request.count as usize;
    let least = layout.head + EXTENSION;
    if count.checked_mul(least).is_none_or(|all| all > blob.len()) {
        return invalid();
    }
    let mut places = asked::room(count)?;
    let mut at = 0;
    while at < blob.len() {
        if places.len() == count {
            return invalid();
        }
        if places.len() % STEP == 0 {
            batch.host().breathe()?;
        }
        places.push(at as u32);
        at += Raw::at(layout, blob, at)?.bytes.len();
    }
    match places.len() == count {
        true => Ok(places),
        false => invalid(),
    }
}

/// Fails unless each hook of the table has a chain and a policy, in the order
/// of the hooks. Returns the places of both, and none for other hooks.
fn check_hooks(
    layout: &'static Layout,
    request: &Request,
    blob: &[u8],
    places: &[u32],
) -> Result<([u32; HOOKS], [u32; HOOKS])> {
    let (mut starts, mut policies) = ([NOWHERE; HOOKS], [NOWHERE; HOOKS]);
    let mut last = None;
    for hook in (0..HOOKS).filter(|hook| request.hooks & 1 << hook != 0) {
        let (start, policy) = (request.starts[hook], request.policies[hook]);
        let is_there = number(places, start).and(number(places, policy)).is_some();
        if !is_there || !Raw::at(layout, blob, policy as usize)?.is_policy() {
            return invalid();
        }
        if last.is_some_and(|(chain, end)| start <= chain || policy <= end) {
            return invalid();
        }
        last = Some((start, policy));
        (starts[hook], policies[hook]) = (start, policy);
    }
    Ok((starts, policies))
}

/// Where packets go from each entry of `blob` and which hooks they come from, if
/// every way through the entries ends. Its own frame on the stack is gone when
/// the matches and targets are made, which goes deep.
#[inline(never)]
fn links(
    layout: &'static Layout,
    blob: &[u8],
    places: &[u32],
    starts: &[u32; HOOKS],
    batch: &Batch,
) -> Result<Vec<Links>> {
    let mut links: Vec<Links> = asked::room(places.len())?;
    for (at, &place) in places.iter().enumerate() {
        if at % STEP == 0 {
            batch.host().breathe()?;
        }
        let raw = Raw::at(layout, blob, place as usize)?;
        let to = match raw.does()? {
            Does::Jump(to) => {
                let to = number(places, to).ok_or(Errno::ELOOP)?;
                let goes = raw.bytes[layout.flags] & layout.goto != 0;
                // A jump to the next entry is no jump.
                Some((to, !goes && to as usize != at + 1))
            }
            _ => None,
        };
        links.push(Links {
            to,
            goes_on: raw.goes_on(),
            own: 1 + raw.matches().count() as u16,
            ..Links::default()
        });
    }
    let of_hooks = || {
        let starts = starts.iter().enumerate();
        starts.filter_map(|(hook, &start)| Some((hook, number(places, start)?)))
    };
    let order = walk(&mut links, of_hooks().map(|(_, start)| start), batch)?;
    for (hook, start) in of_hooks() {
        let start = &mut links[start as usize];
        if usize::from(start.depth) > DEEPEST || start.steps > batch.limits().steps {
            return Err(Errno::ELOOP.into());
        }
        start.from |= 1 << hook;
    }
    // Everyone who leads to an entry comes before it.
    for &at in order.iter().rev() {
        let one = links[at as usize];
        if let Some((to, _)) = one.to {
            links[to as usize].from |= one.from;
        }
        if one.goes_on {
            links[at as usize + 1].from |= one.from;
        }
    }
    Ok(links)
}

/// Makes a table of a blob, or says why it is none.
pub(super) fn read(
    layout: &'static Layout,
    request: &Request,
    blob: Vec<u8>,
    batch: &mut Batch,
    serial: u64,
) -> Result<Box<Table>> {
    if blob.len() != request.size as usize {
        return invalid();
    }
    let cost_before = batch.cost();
    let places = places(layout, request, &blob, batch)?;
    let count = places.len();
    batch.charge(blob.len() + count * size_of::<u32>())?;
    let (starts, policies) = check_hooks(layout, request, &blob, &places)?;
    let links = links(layout, &blob, &places, &starts, batch)?;
    let hooks: [_; HOOKS] = core::array::from_fn(|hook| {
        number(&places, starts[hook]).zip(number(&places, policies[hook]))
    });
    let chains = hooks.iter().flatten();
    let depths = chains.map(|&(start, _)| links[start as usize].depth);
    let mut table = Box::new(Table {
        which: request.which,
        layout,
        frame: ruleset::Table::frame(layout.family, request.which.name().as_bytes()),
        serial,
        blob,
        starts,
        policies,
        hooks,
        depth: depths.max().unwrap_or(0),
        needs: 0,
        places,
        entries: asked::room(count)?,
        cost: 0,
    });
    fill(&mut table, &links, batch)?;
    table.cost = batch.cost() - cost_before;
    Ok(table)
}

/// Makes all entries of a table ready to run.
#[inline(never)]
fn fill(table: &mut Table, links: &[Links], batch: &mut Batch) -> Result<()> {
    for (at, (&place, links)) in table.places.iter().zip(links).enumerate() {
        if at % STEP == 0 {
            batch.host().breathe()?;
        }
        let (blob, frame) = (&mut table.blob, &table.frame);
        let entry = make(table.layout, blob, place as usize, links, frame, batch)?;
        table.needs |= entry.needs();
        table.entries.push(entry);
    }
    Ok(())
}

/// Makes the entry at `at` ready to run. What the kernel says of it goes to the
/// blob, and what programs do not see is taken out.
fn make(
    layout: &'static Layout,
    blob: &mut [u8],
    at: usize,
    links: &Links,
    frame: &ruleset::Table,
    batch: &mut Batch,
) -> Result<Entry> {
    /// The most that a match or target takes beside its struct.
    const EACH: usize = 256;
    let raw = Raw::at(layout, blob, at)?;
    let test = Test::read(layout, raw.bytes);
    let count = links.own as usize - 1;
    batch.charge(size_of::<Entry>() + Counter::size() + (count + 1) * EACH + raw.bytes.len())?;
    let inverted = raw.bytes[layout.inverted] & NOT_PROTOCOL != 0;
    let mut build = Build {
        batch,
        table: 0,
        legacy: Some(frame),
        family: layout.family,
        stored: Default::default(),
        compat: Some((u16_at(raw.bytes, layout.protocol), inverted)),
        hooks: links.from.into(),
        sets: Vec::new(),
    };
    // Where bytes are that programs do not see.
    let mut hidden = Vec::new();
    let mut extension =
        |start: usize, one: &Extension, target: bool| -> Result<Arc<dyn Expression>> {
            let (made, shown) =
                compat::entry(one.name, one.revision, one.info, target, &mut build)?;
            let info = at + start + EXTENSION;
            if shown < one.info.len() {
                asked::push(&mut hidden, info + shown..info + one.info.len())?;
            }
            Ok(made)
        };
    let mut matches = asked::room(count)?;
    for one in raw.matches() {
        let (start, one) = one?;
        matches.push(extension(layout.head + start, &one, false)?);
    }
    let action = match raw.does()? {
        Does::Verdict(verdict) => Action::Verdict(verdict),
        Does::Return => Action::Return,
        Does::Error => Action::Verdict(Verdict::Drop),
        Does::Jump(_) => match links.to {
            Some((to, true)) => Action::Call(to),
            Some((to, false)) => Action::Go(to),
            None => return invalid(),
        },
        Does::Target => Action::Target(extension(raw.target_at(), &raw.target()?, true)?),
    };
    for hidden in hidden {
        blob[hidden].fill(0);
    }
    let from = at + layout.comefrom;
    blob[from..from + 4].copy_from_slice(&u32::from(links.from).to_ne_bytes());
    let counters = at + layout.counters;
    blob[counters..counters + COUNTERS].fill(0);
    Ok(Entry {
        test,
        matches,
        counter: Counter::default(),
        action,
    })
}

impl Entry {
    fn needs(&self) -> u32 {
        let target = match &self.action {
            Action::Target(target) => target.needs(),
            _ => 0,
        };
        self.matches
            .iter()
            .fold(target, |all, one| all | one.needs())
    }
}

impl Layout {
    pub fn is_v6(&self) -> bool {
        self.family == family::IPV6
    }

    pub fn of(v6: bool) -> &'static Layout {
        match v6 {
            true => &V6,
            false => &V4,
        }
    }

    /// An entry for every packet with a target of `size` bytes.
    fn entry(&self, blob: &mut Vec<u8>, size: usize, target: &[u8], data: &[u8]) {
        let start = blob.len();
        blob.resize(start + self.head + size, 0);
        let entry = &mut blob[start..];
        let lengths = [
            (self.target, self.head),
            (self.next, self.head + size),
            (self.head, size),
        ];
        for (at, length) in lengths {
            entry[at..at + 2].copy_from_slice(&(length as u16).to_ne_bytes());
        }
        let name = self.head + 2;
        entry[name..name + target.len()].copy_from_slice(target);
        let info = self.head + EXTENSION;
        entry[info..info + data.len()].copy_from_slice(data);
    }

    /// What a program would ask for to get a table that accepts everything.
    pub(super) fn initial(&self, which: Which) -> Result<(Request, Vec<u8>)> {
        const ACCEPT: i32 = -2;
        let mut blob = asked::room((HOOKS + 1) * (self.head + ERROR))?;
        let (mut places, mut count) = ([NOWHERE; HOOKS], 1);
        for hook in Hook::ALL.into_iter().take(HOOKS) {
            if which.hooks() & hook.bit() != 0 {
                places[hook as usize] = blob.len() as u32;
                self.entry(&mut blob, STANDARD, b"", &ACCEPT.to_ne_bytes());
                count += 1;
            }
        }
        self.entry(&mut blob, ERROR, ERROR_NAME, ERROR_NAME);
        let request = Request::again(which, count, blob.len() as u32, places, places);
        Ok((request, blob))
    }
}
