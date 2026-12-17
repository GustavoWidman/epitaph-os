//! Taking packets through a ruleset.

use alloc::{sync::Arc, vec::Vec};
use core::cmp::Reverse;

use net::wire::ethernet::ethertype;

use crate::{
    context::{family, Context, Hook, Query, Reject},
    data::{Registers, Verdict},
    expr::{need, Kind, Op},
    ruleset::{Rule, Ruleset, Table},
};

/// What packets go through in one hook, in this order.
#[derive(Clone)]
enum Step {
    /// Looks for the connection.
    Track,
    Chain {
        table: Arc<Table>,
        chain: u32,
        route: bool,
    },
    /// Translates addresses, and asks these chains how for the first packet
    /// of a connection.
    Nat(Vec<(Arc<Table>, u32)>),
    /// Puts a new connection in the table.
    Confirm,
}

/// The families of packets that have hooks of their own.
const FAMILIES: usize = 5;
const BRIDGE: usize = 2;
const ARP: usize = 3;
const DEVICE: usize = 4;
/// Bits in the namespace's active mask for link-layer hooks.
pub const BRIDGE_MASK: u32 = 0x1f << 16;
pub const ARP_INPUT: u32 = 1 << 24;
pub const ARP_OUTPUT: u32 = 1 << 25;
pub const INGRESS: u32 = 1 << 26;
pub const EGRESS: u32 = 1 << 27;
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
    steps: [[Vec<Step>; Hook::COUNT]; FAMILIES],
    /// Where br_netfilter calls into IP, by bridge hook.
    bridge_split: [usize; Hook::COUNT],
    /// [`need`], of all rules.
    needs: u32,
}

/// A chain that packets come to from outside, for one of [`FAMILIES`].
struct Based {
    of: usize,
    hook: Hook,
    order: (i32, Reverse<u64>),
    kind: Kind,
    table: Arc<Table>,
    chain: u32,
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
}

/// The steps of one rule: expressions that can be one are.
pub fn compile(rules: &[Arc<Rule>]) -> Vec<Op> {
    let mut ops: Vec<Op> = Vec::new();
    for rule in rules {
        let start = ops.len();
        ops.push(Op::Rule(0));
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
            ops.push(op);
        }
        let end = ops.len() as u32;
        ops[start] = Op::Rule(end);
    }
    ops
}

impl Hooks {
    /// The hooks of the tables of `ruleset`.
    pub fn build(ruleset: &Ruleset) -> Hooks {
        let mut hooks = Hooks::default();
        let mut needs = [0; FAMILIES];
        // By priority; of two with the same one, the newer goes first.
        let mut found: Vec<Based> = Vec::new();
        for (_, table) in ruleset.tables(0) {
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
            let chains = table.chains();
            let mut of_table = chains
                .iter()
                .flat_map(|(_, chain)| &*chain.rules)
                .flat_map(|rule| &rule.expressions)
                .fold(0, |all, expression| all | expression.needs());
            for (_, object) in table.objects() {
                of_table |= object.state.needs();
            }
            for (_, set) in table.sets() {
                of_table |= set.needs();
            }
            for &of in families {
                if matches!(of, V4 | V6 | BRIDGE) {
                    needs[of] |= of_table;
                }
                for (place, chain) in &chains {
                    let Some(base) = &chain.base else {
                        continue;
                    };
                    if (of == DEVICE) != matches!(base.hook, Hook::Ingress | Hook::Egress) {
                        continue;
                    }
                    if base.kind == Kind::Nat {
                        needs[of] |= need::TRACK | need::NAT;
                    }
                    found.push(Based {
                        of,
                        hook: base.hook,
                        order: (base.priority, Reverse(base.serial)),
                        kind: base.kind,
                        table: table.clone(),
                        chain: *place,
                    });
                }
            }
        }
        found.sort_by_key(|based| based.order);
        for (of, family) in hooks.steps.iter_mut().enumerate() {
            for hook in Hook::ALL {
                let here = found
                    .iter()
                    .filter(|based| based.of == of && based.hook == hook);
                let steps = steps(of, hook, needs[of], here);
                if of == BRIDGE {
                    let priority = match hook {
                        Hook::Postrouting => i32::MAX,
                        _ => 0,
                    };
                    hooks.bridge_split[hook as usize] = steps.partition_point(|step| match step {
                        Step::Track => true,
                        Step::Chain { table, chain, .. } => table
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
        hooks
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

    /// Runs one side of the bridge hook that passes frames to IP.
    pub fn bridge(&self, context: &mut Context, after: bool) -> Outcome {
        let hook = context.hook as usize;
        let (early, late) = self.steps[BRIDGE][hook].split_at(self.bridge_split[hook]);
        Self::walk(if after { late } else { early }, context)
    }

    fn evaluate(&self, of: usize, context: &mut Context) -> Outcome {
        Self::walk(&self.steps[of][context.hook as usize], context)
    }

    fn walk(steps: &[Step], context: &mut Context) -> Outcome {
        let mut reroute = false;
        for step in steps {
            let verdict = match step {
                Step::Track => {
                    if context.is_ip() {
                        context.space.track(context);
                    }
                    Verdict::Accept
                }
                Step::Chain {
                    table,
                    chain,
                    route: false,
                } => run_base(table, *chain, context),
                Step::Chain { table, chain, .. } => {
                    let before = Query::of(context);
                    let verdict = run_base(table, *chain, context);
                    reroute |= !before.leads_like(&Query::of(context));
                    verdict
                }
                Step::Nat(chains) => {
                    let before = context.datagram.dst;
                    let space = context.space;
                    let verdict = space.nat(context, |context| {
                        for (table, chain) in chains {
                            match run_base(table, *chain, context) {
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
            if verdict != Verdict::Accept {
                return match context.reject.take() {
                    Some(reject) => Outcome::Reject(reject),
                    None => Outcome::Drop,
                };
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
) -> Vec<Step> {
    let mut all: Vec<(i32, Step)> = Vec::new();
    if matches!(hook, Hook::Ingress | Hook::Egress) && of != DEVICE {
        return Vec::new();
    }
    if needs & need::TRACK != 0 {
        match hook {
            Hook::Output if of == BRIDGE => {}
            Hook::Prerouting | Hook::Output => all.push((priority::TRACK, Step::Track)),
            Hook::Input | Hook::Postrouting => all.push((priority::LAST, Step::Confirm)),
            Hook::Forward | Hook::Ingress | Hook::Egress => {}
        }
    }
    let mut nat = Vec::new();
    for based in here {
        let (table, chain) = (based.table.clone(), based.chain);
        let route = based.kind == Kind::Route;
        match based.kind {
            Kind::Nat => nat.push((table, chain)),
            _ => all.push((
                based.order.0,
                Step::Chain {
                    table,
                    chain,
                    route,
                },
            )),
        }
    }
    if needs & need::NAT != 0 && hook != Hook::Forward {
        let at = match hook {
            Hook::Prerouting | Hook::Output => priority::DESTINATION,
            _ => priority::SOURCE,
        };
        all.push((at, Step::Nat(nat)));
    }
    all.sort_by_key(|&(at, _)| at);
    all.into_iter().map(|(_, step)| step).collect()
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
        Verdict::Accept => Verdict::Accept,
        Verdict::Drop => Verdict::Drop,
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
            Verdict::Accept | Verdict::Drop => return verdict,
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
