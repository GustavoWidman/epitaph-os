//! The connection of a packet.

use core::sync::atomic::Ordering::Relaxed;

use abi::Errno;
use net::netlink::AttributeWriter;

use super::{need, Build, Expression, Keeps};
use crate::{
    conntrack::zone::{Template, Zone},
    context::{family, Context, State, Track},
    data::{Reg, Registers, Verdict},
    ruleset::Table,
    wire::{blame, Attrs, Put, Result},
};

/// `NFT_CT_*`
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Key {
    State = 0,
    Direction = 1,
    Status = 2,
    Mark = 3,
    Expiration = 5,
    Helper = 6,
    Family = 7,
    Src = 8,
    Dst = 9,
    Protocol = 10,
    SrcPort = 11,
    DstPort = 12,
    Labels = 13,
    Packets = 14,
    Bytes = 15,
    Average = 16,
    Zone = 17,
    SrcV4 = 19,
    DstV4 = 20,
    SrcV6 = 21,
    DstV6 = 22,
    Id = 23,
}

const KEYS: [Key; 22] = [
    Key::State,
    Key::Direction,
    Key::Status,
    Key::Mark,
    Key::Expiration,
    Key::Helper,
    Key::Family,
    Key::Src,
    Key::Dst,
    Key::Protocol,
    Key::SrcPort,
    Key::DstPort,
    Key::Labels,
    Key::Packets,
    Key::Bytes,
    Key::Average,
    Key::Zone,
    Key::SrcV4,
    Key::DstV4,
    Key::SrcV6,
    Key::DstV6,
    Key::Id,
];

/// The bit of `ct state` for what a packet is to its connection,
/// `NF_CT_STATE_BIT`.
pub fn state_bit(track: &Track) -> u32 {
    match track.state {
        State::Invalid | State::Unknown => 1,
        State::Established => 2,
        State::Related => 4,
        State::New => 8,
        State::Untracked => 64,
    }
}

pub struct Ct {
    key: Key,
    /// Of the answers, for what both directions have.
    reply: Option<bool>,
    reg: Reg,
    sets: bool,
    length: usize,
}

impl Ct {
    const DESTINATION: u16 = 1;
    const KEY: u16 = 2;
    const DIRECTION: u16 = 3;
    const SOURCE: u16 = 4;

    pub fn parse(attrs: &Attrs, build: &mut Build) -> Result<Ct> {
        let raw = attrs.need32(Self::KEY)?;
        let key = KEYS.into_iter().find(|&key| key as u32 == raw);
        let Some(key) = key else {
            return blame(Errno::EOPNOTSUPP, attrs.get(Self::KEY));
        };
        let reply = match attrs.u8(Self::DIRECTION)? {
            None => None,
            Some(0) => Some(false),
            Some(1) => Some(true),
            Some(_) => return Err(Errno::EINVAL.into()),
        };
        let (length, directed) = match key {
            Key::State | Key::Status | Key::Mark | Key::Expiration | Key::Id => (4, Some(false)),
            Key::Direction | Key::Family | Key::Protocol => (1, None),
            Key::Helper | Key::Labels => (16, Some(false)),
            Key::Src | Key::Dst => match build.family {
                family::IPV4 => (4, Some(true)),
                family::IPV6 | family::INET => (16, Some(true)),
                _ => return Err(Errno::EAFNOSUPPORT.into()),
            },
            Key::SrcPort | Key::DstPort => (2, Some(true)),
            Key::Packets | Key::Bytes | Key::Average => (8, None),
            Key::Zone => (2, None),
            Key::SrcV4 | Key::DstV4 => (4, Some(true)),
            Key::SrcV6 | Key::DstV6 => (16, Some(true)),
        };
        if directed.is_some_and(|directed| directed != reply.is_some()) {
            return Err(Errno::EINVAL.into());
        }
        let sets = attrs.has(Self::SOURCE);
        if sets && attrs.has(Self::DESTINATION) {
            return Err(Errno::EINVAL.into());
        }
        if sets && !matches!(key, Key::Mark | Key::Zone) {
            return blame(Errno::EOPNOTSUPP, attrs.get(Self::KEY));
        }
        let reg = match sets {
            true => build.stored.load(attrs, Self::SOURCE, length)?,
            false => build.stored.store(attrs, Self::DESTINATION, length)?,
        };
        Ok(Ct {
            key,
            reply,
            reg,
            sets,
            length,
        })
    }

    /// Puts a packet that nobody has tracked yet in a zone. Unlike `CT` it
    /// takes one that a rule before it said to leave alone.
    fn set_zone(&self, id: u16, track: &mut Track) {
        if track.state == State::Untracked {
            track.state = State::Unknown;
        }
        if track.is_open() {
            track.template = Some(Template {
                zone: Zone {
                    id,
                    only: self.reply,
                },
                by_mark: false,
                events: None,
            });
        }
    }

    fn load(&self, registers: &mut Registers, context: &Context) -> Option<()> {
        let track = &context.meta.track;
        if self.key == Key::State {
            registers.set(self.reg, state_bit(track));
            return Some(());
        }
        let conn = track.conn.as_ref()?;
        let tuple = conn.tuple(self.reply.unwrap_or(false));
        let count = |bytes: bool| {
            let counters = conn.counters.iter().enumerate();
            counters
                .filter(|&(index, _)| self.reply.is_none_or(|reply| index == usize::from(reply)))
                .map(|(_, counter)| match bytes {
                    true => counter.bytes.load(Relaxed),
                    false => counter.packets.load(Relaxed),
                })
                .sum::<u64>()
        };
        match self.key {
            Key::State => {}
            Key::Direction => registers.set8(self.reg, track.reply.into()),
            Key::Status => registers.set(self.reg, conn.status()),
            Key::Mark => registers.set(self.reg, conn.mark.load(Relaxed)),
            Key::Expiration => {
                let left = conn.left(context.host.now()).as_millis();
                registers.set(self.reg, u32::try_from(left).unwrap_or(u32::MAX));
            }
            Key::Id => registers.set(self.reg, conn.id),
            Key::Helper => return None,
            Key::Labels => registers.put(self.reg, &[0; 16]),
            Key::Family => registers.set8(
                self.reg,
                match conn.original.v6 {
                    true => family::IPV6,
                    false => family::IPV4,
                },
            ),
            Key::Protocol => registers.set8(self.reg, conn.original.protocol),
            Key::Src | Key::Dst | Key::SrcV4 | Key::DstV4 | Key::SrcV6 | Key::DstV6 => {
                match self.key {
                    Key::SrcV4 | Key::DstV4 if tuple.v6 => return None,
                    Key::SrcV6 | Key::DstV6 if !tuple.v6 => return None,
                    _ => {}
                }
                let of_src = matches!(self.key, Key::Src | Key::SrcV4 | Key::SrcV6);
                let address = if of_src { tuple.src } else { tuple.dst };
                let bytes = address.to_be_bytes();
                let width = if tuple.v6 { 16 } else { 4 };
                let mut out = [0; 16];
                out[..width].copy_from_slice(&bytes[16 - width..]);
                registers.put(self.reg, &out[..self.length]);
            }
            Key::SrcPort => registers.put(self.reg, &tuple.sport.to_be_bytes()),
            Key::DstPort => registers.put(self.reg, &tuple.dport.to_be_bytes()),
            Key::Packets => registers.put64(self.reg, count(false)),
            Key::Bytes => registers.put64(self.reg, count(true)),
            Key::Average => {
                let average = count(true).checked_div(count(false));
                registers.put64(self.reg, average.unwrap_or(0));
            }
            Key::Zone => {
                let zone = self.reply.map_or(conn.zone.id, |reply| conn.zone.of(reply));
                registers.set16(self.reg, zone);
            }
        }
        Some(())
    }
}

fn set_mark(mark: u32, context: &Context) {
    let Some(conn) = &context.meta.track.conn else {
        return;
    };
    if conn.mark.load(Relaxed) != mark {
        conn.mark.store(mark, Relaxed);
        context.space.changed(conn, context.host.now());
    }
}

impl Expression for Ct {
    fn name(&self) -> &'static str {
        "ct"
    }

    fn keeps(&self) -> Keeps {
        Keeps::Nothing
    }

    fn write(&self, out: &mut AttributeWriter, _: &Table, _: bool) {
        let register = match self.sets {
            true => Self::SOURCE,
            false => Self::DESTINATION,
        };
        out.be32(register, self.reg.raw());
        out.be32(Self::KEY, self.key as u32);
        if let Some(reply) = self.reply {
            out.u8(Self::DIRECTION, reply.into());
        }
    }

    fn run(&self, registers: &mut Registers, context: &mut Context, _: &Table) -> Verdict {
        if self.sets {
            match self.key {
                Key::Zone => self.set_zone(registers.word16(self.reg), &mut context.meta.track),
                _ => set_mark(registers.word(self.reg), context),
            }
            return Verdict::Continue;
        }
        match self.load(registers, context) {
            Some(()) => Verdict::Continue,
            None => Verdict::Break,
        }
    }

    fn needs(&self) -> u32 {
        match self.key {
            Key::Packets | Key::Bytes | Key::Average => need::TRACK | need::ACCOUNT,
            _ => need::TRACK,
        }
    }
}

/// Keeps a packet from being tracked.
pub struct Notrack;

impl Notrack {
    pub const NAME: &str = "notrack";

    pub fn apply(context: &mut Context) {
        let track = &mut context.meta.track;
        if track.is_open() {
            track.state = State::Untracked;
        }
    }
}

impl Expression for Notrack {
    fn name(&self) -> &'static str {
        Notrack::NAME
    }

    fn keeps(&self) -> Keeps {
        Keeps::Nothing
    }

    fn write(&self, _: &mut AttributeWriter, _: &Table, _: bool) {}

    fn run(&self, _: &mut Registers, context: &mut Context, _: &Table) -> Verdict {
        Notrack::apply(context);
        Verdict::Continue
    }
}
