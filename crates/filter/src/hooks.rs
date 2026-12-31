//! Taking packets through a ruleset.

use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};
use core::cmp::Reverse;

use abi::Errno;
use net::{pieces::Pieces, wire::ethernet::ethertype};

use crate::{
    context::{family, Context, Hook, Query, Reject},
    data::{Registers, Verdict},
    expr::{need, Kind, Op},
    legacy::{self, Which},
    meter::Meter,
    ruleset::{Rule, Ruleset, Table},
    set::Set,
};

/// What packets go through in one hook, in this order.
#[derive(Clone)]
enum Step {
    /// Puts IPv4 fragments together at the bridge tracking priority.
    Reassemble,
    /// Looks for the connection.
    Track,
    Rules {
        rules: Rules,
        route: bool,
    },
    /// Translates addresses, and asks these how for the first packet of a
    /// connection.
    Nat(Pieces<Rules>),
    /// Puts a new connection in the table.
    Confirm,
}

/// What decides about packets in a hook, at one priority.
#[derive(Clone)]
enum Rules {
    /// A base chain of a table.
    Chain(Arc<Table>, u32),
    /// The chain that a table of `iptables-legacy` has for the hook.
    Legacy(Arc<legacy::Table>),
}

impl Rules {
    fn serial(&self) -> u64 {
        match self {
            Rules::Chain(table, chain) => {
                let base = table.chain(*chain).and_then(|chain| chain.base.as_ref());
                base.map_or(0, |base| base.serial)
            }
            Rules::Legacy(table) => table.serial,
        }
    }

    fn run(&self, context: &mut Context) -> Verdict {
        match self {
            Rules::Chain(table, chain) => run_base(table, *chain, context),
            Rules::Legacy(table) => table.run(context),
        }
    }
}

/// Which step of a hook a packet is at. It names the same one for as long as
/// that is there, whatever comes and goes around it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum At {
    Reassemble,
    Track,
    /// The chain, or the table of `iptables-legacy`, with this serial.
    Chain(u64),
    Nat,
    Confirm,
}

impl Step {
    fn at(&self) -> At {
        match self {
            Step::Reassemble => At::Reassemble,
            Step::Track => At::Track,
            Step::Rules { rules, .. } => At::Chain(rules.serial()),
            Step::Nat(_) => At::Nat,
            Step::Confirm => At::Confirm,
        }
    }
}

/// The families of packets that have hooks of their own.
const FAMILIES: usize = 5;
const BRIDGE: usize = 2;
const ARP: usize = 3;
const DEVICE: usize = 4;
/// IPv4 and IPv6 hooks in the active mask.
pub const IP_MASK: u32 = 0xffff;
/// All bridge hooks in the active mask.
pub const BRIDGE_MASK: u32 = bridge_bits(0x1f);
/// ARP input in the active mask.
pub const ARP_INPUT: u32 = 1 << 24;
/// ARP output in the active mask.
pub const ARP_OUTPUT: u32 = 1 << 25;
/// Netdev and inet ingress in the active mask.
pub const INGRESS: u32 = 1 << 26;
/// Netdev egress in the active mask.
pub const EGRESS: u32 = 1 << 27;

/// Converts a mask of hook numbers to bridge bits in the active mask.
pub const fn bridge_bits(bits: u32) -> u32 {
    bits << (BRIDGE * 8)
}

const V4: usize = 0;
const V6: usize = 1;

/// `NF_IP_PRI_*`
mod priority {
    pub const TRACK: i32 = -200;
    pub const DESTINATION: i32 = -100;
    pub const SOURCE: i32 = 100;
    pub const LAST: i32 = i32::MAX;
}

/// Everything that packets go through in a network namespace.
#[derive(Default)]
pub struct Hooks {
    steps: [[Pieces<Step>; Hook::COUNT]; FAMILIES],
    /// Where br_netfilter calls into IP, by bridge hook.
    bridge_split: [usize; Hook::COUNT],
    /// Bits a frame must match before any bridge rule can act.
    bridge_test: [Option<RequiredBits>; Hook::COUNT],
    /// [`need`], of all rules.
    needs: u32,
}

/// A necessary condition shared by every rule in an accepting hook.
/// Keep only bits on which all compared words agree. A hit still runs
/// the original rules, including their counters and verdicts.
#[derive(Clone, Copy)]
struct RequiredBits {
    offset: usize,
    value: u32,
    mask: u32,
}

impl RequiredBits {
    fn of(steps: &Pieces<Step>) -> Option<Self> {
        let mut common: Option<Self> = None;
        for step in steps.iter() {
            let Step::Rules {
                rules: Rules::Chain(table, chain),
                ..
            } = step
            else {
                return None;
            };
            let chain = table.chain(*chain)?;
            let base = chain.base.as_ref()?;
            if !base.accepts || base.counter.is_some() {
                return None;
            }
            let mut start = 0;
            while let Some(Op::Rule(end)) = chain.code.get(start) {
                let end = *end as usize;
                let (offset, value) = Self::required(&chain.code[start + 1..end])?;
                let test = common.get_or_insert(Self {
                    offset,
                    value,
                    mask: u32::MAX,
                });
                if test.offset != offset {
                    return None;
                }
                test.mask &= !(test.value ^ value);
                start = end;
            }
        }
        common.filter(|test| test.mask != 0)
    }

    fn required(rule: &[Op]) -> Option<(usize, u32)> {
        for op in rule {
            match op {
                Op::PayloadCompare(payload, comparison) => {
                    if let (Some(offset), Some(value)) =
                        (payload.network_offset(), comparison.required_word())
                    {
                        return Some((offset, value));
                    }
                }
                Op::Meta(crate::expr::MetaKey::Protocol, _) | Op::Compare(..) => {}
                // No counter, jump or other observable operation may be skipped.
                _ => return None,
            }
        }
        None
    }

    fn misses(self, front: &[u8]) -> bool {
        let Some(bytes) = front.get(self.offset..).and_then(<[u8]>::first_chunk) else {
            return false;
        };
        (u32::from_be_bytes(*bytes) ^ self.value) & self.mask != 0
    }
}

/// About what it takes to have a chain in the list of all, and once more in that
/// of a hook.
const EACH: usize = 256;

/// Rules that packets come to from outside, for one of [`FAMILIES`].
struct Based {
    of: usize,
    hook: Hook,
    priority: i32,
    kind: Kind,
    rules: Rules,
}

/// What becomes of a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Accept,
    /// It goes on, but its route may be another one.
    Reroute,
    Drop,
    /// It goes no further, and its sender is told.
    Reject(Reject),
    /// A program decides about it.
    Queue(Queued),
}

/// Where a packet waits for the verdict of a program.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Queued {
    pub number: u16,
    /// It goes on when nobody listens.
    pub bypass: bool,
    /// The step that it was at.
    pub at: At,
    /// At a bridge, whether it was behind the hook of IP, or none if it goes
    /// through both sides at once.
    pub behind_ip: Option<bool>,
    /// Its route may be another one for what came before.
    pub reroute: bool,
}

/// The steps of one rule: expressions that can be one are.
pub fn compile(rules: &Pieces<Arc<Rule>>) -> Result<Vec<Op>, Errno> {
    let mut ops: Vec<Op> = Vec::new();
    for rule in rules.iter() {
        let start = ops.len();
        asked::push(&mut ops, Op::Rule(0))?;
        for expression in &rule.expressions {
            let op = expression.op();
            let op = op.unwrap_or_else(|| Op::Call(expression.clone()));
            let fused = match (ops.last(), &op) {
                (Some(Op::Payload(payload)), Op::Compare(reg, compare))
                    if payload.fills(*reg, compare.length()) =>
                {
                    Some((*payload, *compare))
                }
                _ => None,
            };
            if let Some((payload, compare)) = fused {
                // The register keeps the value, in case a later expression
                // reads it.
                let end = ops.len() - 1;
                ops[end] = Op::PayloadCompare(payload, compare);
                continue;
            }
            asked::push(&mut ops, op)?;
        }
        let end = ops.len() as u32;
        ops[start] = Op::Rule(end);
    }
    Ok(ops)
}

impl Hooks {
    /// None in any place. They take 1 KiB, which is on the stack of nobody who
    /// calls this.
    #[inline(never)]
    pub(crate) fn none() -> Arc<Hooks> {
        Arc::default()
    }

    /// The hooks of the tables of `ruleset`, made where they stay, in `built`.
    /// That has [none](Hooks::none), and comes from the caller so that making it
    /// takes no stack on top of what this does. `needs_of` says what a set needs,
    /// by the places of its table and of itself.
    pub(crate) fn build(
        mut built: Arc<Hooks>,
        ruleset: &Ruleset,
        needs_of: impl Fn((u32, u32), &Set) -> u32,
        meter: &Meter,
    ) -> Result<Arc<Hooks>, Errno> {
        let hooks = Arc::get_mut(&mut built).expect("nobody else has them");
        let mut needs = [0; FAMILIES];
        // By priority; of two with the same one, the newer goes first.
        let mut found: BTreeMap<_, Based> = BTreeMap::new();
        for (at, table) in ruleset.each_table() {
            let families: &[usize] = match table.family {
                family::IPV4 => &[V4],
                family::IPV6 => &[V6],
                family::INET => &[V4, V6, DEVICE],
                family::BRIDGE => &[BRIDGE],
                family::ARP => &[ARP],
                family::NETDEV => &[DEVICE],
                _ => &[],
            };
            if table.is_dormant() {
                continue;
            }
            let mut of_table = table
                .each_chain()
                .flat_map(|(_, chain)| chain.rules.iter())
                .flat_map(|rule| &rule.expressions)
                .fold(0, |all, expression| all | expression.needs());
            for object in table.each_object() {
                of_table |= object.state.needs();
            }
            for (place, set) in table.each_set() {
                of_table |= needs_of((at, place), set);
            }
            for &of in families {
                if matches!(of, V4 | V6 | BRIDGE) {
                    needs[of] |= of_table;
                }
                for (place, chain) in table.each_chain() {
                    let Some(base) = &chain.base else {
                        continue;
                    };
                    if (of == DEVICE) != matches!(base.hook, Hook::Ingress | Hook::Egress) {
                        continue;
                    }
                    if base.kind == Kind::Nat {
                        needs[of] |= need::TRACK | need::NAT;
                    }
                    meter.take(EACH)?;
                    let order = (base.priority, Reverse(base.serial));
                    let based = Based {
                        of,
                        hook: base.hook,
                        priority: base.priority,
                        kind: base.kind,
                        rules: Rules::Chain(table.clone(), place),
                    };
                    found.insert((order, found.len()), based);
                }
            }
        }
        for table in ruleset.legacy.iter() {
            let of = if table.is_v6() { V6 } else { V4 };
            needs[of] |= table.needs;
            for hook in Hook::ALL {
                if table.which.hooks() & hook.bit() == 0 {
                    continue;
                }
                meter.take(EACH)?;
                let priority = table.which.priority(hook);
                let based = Based {
                    of,
                    hook,
                    priority,
                    kind: table.which.kind(hook),
                    rules: Rules::Legacy(table.clone()),
                };
                found.insert(((priority, Reverse(table.serial)), found.len()), based);
            }
        }
        for (v6, of) in [(false, V4), (true, V6)] {
            // It asks nobody to look for connections, but sees the first packet
            // of each if somebody else does.
            let has_nat = ruleset.legacy.get(v6, Which::Nat).is_some();
            if has_nat && needs[of] & need::TRACK != 0 {
                needs[of] |= need::NAT;
            }
        }
        for (of, family) in hooks.steps.iter_mut().enumerate() {
            for hook in Hook::ALL {
                let here = found
                    .values()
                    .filter(|based| based.of == of && based.hook == hook);
                let steps = steps(of, hook, needs[of], here, meter)?;
                if of == BRIDGE {
                    hooks.bridge_test[hook as usize] = RequiredBits::of(&steps);
                    let priority = match hook {
                        Hook::Postrouting => i32::MAX,
                        _ => 0,
                    };
                    hooks.bridge_split[hook as usize] = steps.partition_point(|step| match step {
                        Step::Reassemble | Step::Track => true,
                        Step::Rules {
                            rules: Rules::Chain(table, chain),
                            ..
                        } => table
                            .chain(*chain)
                            .and_then(|chain| chain.base.as_ref())
                            .is_some_and(|base| base.priority <= priority),
                        _ => false,
                    });
                }
                family[hook as usize] = steps;
            }
        }
        hooks.needs = needs[V4] | needs[V6] | needs[BRIDGE];
        Ok(built)
    }

    /// Whether packets go through something in some hook.
    pub fn is_empty(&self) -> bool {
        self.active() == 0
    }

    /// The hooks that do something, a bit for each: those of IPv4, then those
    /// of IPv6 from bit 8 on.
    pub fn active(&self) -> u32 {
        let mut mask = 0;
        for (of, family) in self.steps.iter().enumerate() {
            for (hook, steps) in family.iter().enumerate() {
                if !steps.is_empty() {
                    mask |= match (of, Hook::ALL[hook]) {
                        (ARP, Hook::Input) => ARP_INPUT,
                        (ARP, _) => ARP_OUTPUT,
                        (DEVICE, Hook::Ingress) => INGRESS,
                        (DEVICE, _) => EGRESS,
                        _ => 1 << (of * 8 + hook),
                    };
                }
            }
        }
        mask
    }

    /// Whether packets have connections.
    pub fn tracks(&self) -> bool {
        self.needs & need::TRACK != 0
    }

    /// Whether a rule counts what connections carry.
    pub fn accounts(&self) -> bool {
        self.needs & need::ACCOUNT != 0
    }

    /// Whether a rule looks at the supplementary groups of socket owners.
    pub fn asks_groups(&self) -> bool {
        self.needs & need::GROUPS != 0
    }

    /// Takes a packet through a hook.
    pub fn run(&self, context: &mut Context) -> Outcome {
        let of = match context.ethertype {
            ethertype::IPV6 => V6,
            _ => V4,
        };
        self.evaluate(of, context)
    }

    /// Runs the link-layer hooks. The two ingress families share priority
    /// order, but only IP packets reach an inet chain.
    pub fn frame(&self, family: u8, context: &mut Context) -> Outcome {
        let of = match family {
            family::BRIDGE => BRIDGE,
            family::ARP => ARP,
            family::NETDEV => DEVICE,
            _ => return Outcome::Drop,
        };
        self.evaluate(of, context)
    }

    /// Whether bytes at the start of a network packet rule out every
    /// action at this bridge hook, including a drop by policy.
    pub fn misses_bridge(&self, hook: Hook, front: &[u8]) -> bool {
        self.bridge_test[hook as usize].is_some_and(|test| test.misses(front))
    }

    /// Whether the bridge needs to hand a frame to this part of a hook.
    pub fn has_bridge(&self, hook: Hook, after: Option<bool>) -> bool {
        let count = self.steps[BRIDGE][hook as usize].len();
        let split = self.bridge_split[hook as usize];
        match after {
            Some(true) => count != split,
            Some(false) => split != 0,
            None => count != 0,
        }
    }

    /// Runs one side of the bridge hook that passes frames to IP.
    pub fn bridge(&self, context: &mut Context, after: bool) -> Outcome {
        let hook = context.hook as usize;
        let (steps, split) = (&self.steps[BRIDGE][hook], self.bridge_split[hook]);
        match after {
            true => Self::walk(steps.from(split), context, Some(after), false),
            false => Self::walk(steps.iter().take(split), context, Some(after), false),
        }
    }

    fn evaluate(&self, of: usize, context: &mut Context) -> Outcome {
        let steps = &self.steps[of][context.hook as usize];
        Self::walk(steps.iter(), context, None, false)
    }

    /// Takes a packet of `family` on that a program let go: through the step
    /// that it waited at once more if it is to do that `again`, and then
    /// through those behind it. A packet is dropped whose step is gone.
    pub fn resume(&self, family: u8, context: &mut Context, from: Queued, again: bool) -> Outcome {
        let of = match family {
            family::IPV4 => V4,
            family::IPV6 => V6,
            family::BRIDGE => BRIDGE,
            _ => return Outcome::Drop,
        };
        let hook = context.hook as usize;
        let steps = &self.steps[of][hook];
        let Some(place) = steps.iter().position(|step| step.at() == from.at) else {
            return Outcome::Drop;
        };
        let end = match from.behind_ip {
            Some(false) => self.bridge_split[hook],
            _ => steps.len(),
        };
        let start = place + usize::from(!again);
        let rest = steps.from(start).take(end.saturating_sub(start));
        Self::walk(rest, context, from.behind_ip, from.reroute)
    }

    /// Whether packets go through something here that `new` has not got.
    pub fn loses(&self, new: &Hooks) -> bool {
        let mut hooks = self.steps.iter().flatten().zip(new.steps.iter().flatten());
        hooks.any(|(old, new)| {
            // What stays keeps its order.
            let mut rest = new.iter();
            !old.iter()
                .all(|step| rest.any(|other| other.at() == step.at()))
        })
    }

    fn walk<'a>(
        steps: impl Iterator<Item = &'a Step>,
        context: &mut Context,
        behind_ip: Option<bool>,
        mut reroute: bool,
    ) -> Outcome {
        for step in steps {
            let verdict = match step {
                Step::Reassemble => {
                    if context.is_ip() && context.datagram.fragment {
                        let Some(whole) = context.iif.and_then(|input| {
                            context.host.reassemble(input.index(), context.datagram)
                        }) else {
                            return Outcome::Drop;
                        };
                        *context.datagram = whole;
                        context.meta.longest = context.datagram.longest;
                    }
                    Verdict::Accept
                }
                Step::Track => {
                    if context.is_ip() {
                        context.space.track(context);
                    }
                    Verdict::Accept
                }
                Step::Rules {
                    rules,
                    route: false,
                } => rules.run(context),
                Step::Rules { rules, .. } => {
                    let before = Query::of(context);
                    let verdict = rules.run(context);
                    reroute |= !before.leads_like(&Query::of(context));
                    verdict
                }
                Step::Nat(all) => {
                    let before = context.datagram.dst;
                    let space = context.space;
                    let verdict = space.nat(context, |context| {
                        for rules in all.iter() {
                            match rules.run(context) {
                                Verdict::Accept => {}
                                verdict => return verdict,
                            }
                            let end = crate::conntrack::nat::End::of(context.hook);
                            if space.is_decided(context, end) {
                                break;
                            }
                        }
                        Verdict::Accept
                    });
                    reroute |= context.hook == Hook::Output && before != context.datagram.dst;
                    verdict
                }
                Step::Confirm => match context.space.confirm(context) {
                    true => Verdict::Accept,
                    false => Verdict::Drop,
                },
            };
            match verdict {
                Verdict::Accept => {}
                Verdict::Queue { number, bypass } => {
                    return Outcome::Queue(Queued {
                        number,
                        bypass,
                        at: step.at(),
                        behind_ip,
                        reroute,
                    });
                }
                _ => {
                    return match context.reject.take() {
                        Some(reject) => Outcome::Reject(reject),
                        None => Outcome::Drop,
                    };
                }
            }
        }
        match reroute {
            true => Outcome::Reroute,
            false => Outcome::Accept,
        }
    }
}

/// The steps of a hook with the chains `here`, in order.
fn steps<'a>(
    of: usize,
    hook: Hook,
    needs: u32,
    here: impl Iterator<Item = &'a Based>,
    meter: &Meter,
) -> Result<Pieces<Step>, Errno> {
    let mut all: BTreeMap<_, Step> = BTreeMap::new();
    let mut add = |at: i32, step: Step| {
        let is_last = matches!(step, Step::Confirm);
        all.insert((at, is_last, all.len()), step);
    };
    if matches!(hook, Hook::Ingress | Hook::Egress) && of != DEVICE {
        return Ok(Pieces::new());
    }
    if needs & need::TRACK != 0 {
        match hook {
            Hook::Prerouting if of == BRIDGE => {
                add(priority::TRACK, Step::Reassemble);
                add(priority::TRACK, Step::Track);
            }
            Hook::Output if of == BRIDGE => {}
            Hook::Prerouting | Hook::Output => add(priority::TRACK, Step::Track),
            Hook::Input | Hook::Postrouting => add(priority::LAST, Step::Confirm),
            Hook::Forward | Hook::Ingress | Hook::Egress => {}
        }
    }
    let mut nat = Pieces::new();
    for based in here {
        meter.take(EACH)?;
        let rules = based.rules.clone();
        let route = based.kind == Kind::Route;
        match based.kind {
            Kind::Nat => nat.push(rules),
            _ => add(based.priority, Step::Rules { rules, route }),
        }
    }
    if needs & need::NAT != 0 && hook != Hook::Forward {
        let at = match hook {
            Hook::Prerouting | Hook::Output => priority::DESTINATION,
            _ => priority::SOURCE,
        };
        add(at, Step::Nat(nat));
    }
    Ok(all.into_values().collect())
}

/// Takes a packet through a chain that packets come to from outside.
fn run_base(table: &Table, place: u32, context: &mut Context) -> Verdict {
    let Some(base) = table.chain(place).and_then(|chain| chain.base.as_ref()) else {
        return Verdict::Accept;
    };
    if !base.devices.is_empty() {
        let Some(device) = context.iif.or(context.oif) else {
            return Verdict::Accept;
        };
        let name = device.name();
        let end = name
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(name.len());
        if table.family == family::INET && !context.is_ip()
            || !base
                .devices
                .iter()
                .any(|binding| binding.matches(&name[..end]))
        {
            return Verdict::Accept;
        }
    }
    context.nfproto = table.family;
    match run(table, place, context) {
        verdict @ (Verdict::Accept | Verdict::Drop | Verdict::Queue { .. }) => verdict,
        _ => {
            if let Some(counter) = &base.counter {
                counter.count(context);
            }
            match base.accepts {
                true => Verdict::Accept,
                false => Verdict::Drop,
            }
        }
    }
}

/// Runs a chain and those it jumps to; [`Verdict::Continue`] when the packet
/// comes to the end.
fn run(table: &Table, place: u32, context: &mut Context) -> Verdict {
    /// One more than a checked ruleset needs.
    const DEEPEST: usize = 17;
    let mut registers = Registers::default();
    let mut stack: [(&[Op], usize); DEEPEST] = [(&[], 0); DEEPEST];
    let mut depth = 0_usize;
    let Some(chain) = table.chain(place) else {
        return Verdict::Continue;
    };
    let mut code: &[Op] = &chain.code;
    let mut at = 0;
    // Where the next rule starts.
    let mut next = 0;
    loop {
        let Some(op) = code.get(at) else {
            // The end of a chain goes back to the one that jumped to it.
            let Some(before) = depth.checked_sub(1) else {
                return Verdict::Continue;
            };
            depth = before;
            (code, at) = stack[depth];
            continue;
        };
        at += 1;
        let verdict = match op {
            Op::Rule(end) => {
                next = *end as usize;
                continue;
            }
            Op::PayloadCompare(payload, compare) => {
                let found = payload.short(context);
                match found.is_some_and(|bytes| compare.holds(&bytes)) {
                    true => {
                        payload.load(&mut registers, context);
                        continue;
                    }
                    false => {
                        at = next;
                        continue;
                    }
                }
            }
            Op::Payload(payload) => match payload.load(&mut registers, context) {
                true => continue,
                false => Verdict::Break,
            },
            Op::Meta(key, reg) => match key.load(&mut registers, *reg, context) {
                true => continue,
                false => Verdict::Break,
            },
            Op::Compare(reg, compare) => {
                let value = registers.short(*reg);
                match compare.holds(&value) {
                    true => continue,
                    false => Verdict::Break,
                }
            }
            Op::Mask(from, to, mask, xor) => {
                let value = registers.word(*from) & mask ^ xor;
                registers.set(*to, value);
                continue;
            }
            Op::Counter(counter) => {
                counter.count(context);
                continue;
            }
            Op::Verdict(verdict) => *verdict,
            Op::Lookup(lookup) => lookup.find(&mut registers, context, table),
            Op::Call(expression) => expression.run(&mut registers, context, table),
        };
        let to = match verdict {
            Verdict::Continue => continue,
            Verdict::Break => {
                at = next;
                continue;
            }
            Verdict::Accept | Verdict::Drop | Verdict::Queue { .. } => return verdict,
            Verdict::Return => {
                at = code.len();
                continue;
            }
            Verdict::Jump(to) => {
                let Some(place) = stack.get_mut(depth) else {
                    return Verdict::Drop;
                };
                *place = (code, next);
                depth += 1;
                to
            }
            Verdict::Goto(to) => to,
        };
        code = table.chain(to).map_or(&[], |chain| &chain.code);
        at = 0;
    }
}
