//! xt_set used arrays of source and destination flags in revision zero,
//! then a dimension and one byte of flags. Match revisions 3 and 4 differ
//! in the order of the operation and value in each counter comparison.

use super::{Fields, Info};
use crate::{
    context::Context,
    data::{Registers, Verdict},
    expr::{Build, Expression, Keeps, Place},
    ipset::{flag, Options, Selector, INVERTED},
    ruleset::Table,
    wire::Result,
};
use abi::Errno;
use net::netlink::AttributeWriter;

pub(super) struct Rule {
    info: Info,
    first: Option<Selector>,
    delete: Option<Selector>,
    map: Option<Selector>,
    options: Options,
    timeout: u32,
}

impl Rule {
    pub(super) fn parse(info: Info, build: &Build) -> Result<Self> {
        let rev = info.revision;
        let fields = info.fields();
        let target = info.known.name == "SET";
        // Only chains of `mangle` change what `--map-set` changes.
        let mapping = target && rev == 3 && fields.u16(8) != u16::MAX;
        if mapping && build.table().name.as_ref() != b"mangle" {
            return Err(Errno::EINVAL.into());
        }
        let select = |at| selector(fields, at, rev, build);
        let first = select(0)?;
        let mut delete = None;
        let mut map = None;
        let mut options = Options::default();
        let mut timeout = u32::MAX;
        if target {
            delete = select(if rev == 0 { 32 } else { 4 })?;
            if rev == 3 {
                map = select(8)?;
            }
            if rev >= 2 {
                let offset = if rev == 2 { 8 } else { 12 };
                options.flags = fields.u32(offset);
                timeout = fields.u32(offset + 4);
            }
        } else {
            let flags = first.as_ref().ok_or(Errno::ENOENT)?.flags;
            if rev >= 3 {
                let counter = |at| {
                    let (op, value) = if rev == 3 { (at, at + 8) } else { (at + 8, at) };
                    (fields.u8(op), u64::from_ne_bytes(fields.array(value)))
                };
                options = Options {
                    flags: fields.u32(40),
                    packets: counter(8),
                    bytes: counter(24),
                };
            } else {
                options.flags = u32::from(flags) & flag::RETURN_NOMATCH;
            }
        }
        Ok(Rule {
            info,
            first,
            delete,
            map,
            options,
            timeout,
        })
    }
}

fn selector(fields: Fields, at: usize, revision: u32, build: &Build) -> Result<Option<Selector>> {
    let index = fields.u16(at);
    if index == u16::MAX {
        return Ok(None);
    }
    let slot = build
        .batch
        .ipsets()
        .and_then(|s| s.at(index))
        .ok_or(Errno::ENOENT)?;
    let (dim, flags) = if revision == 0 {
        let mut flags = match fields.u32(at + 4) & 4 {
            0 => 0,
            _ => INVERTED,
        };
        let mut dim = 0;
        if fields.u32(at + 24) != 0 {
            return Err(Errno::ERANGE.into());
        }
        for i in 1..=5 {
            let word = fields.u32(at + i * 4);
            if word == 0 {
                break;
            }
            dim += 1;
            flags |= ((word & 1) as u8) << dim;
        }
        (dim, flags)
    } else {
        (fields.u8(at + 2), fields.u8(at + 3))
    };
    if dim > 6 {
        return Err(Errno::ERANGE.into());
    }
    Ok(Some(Selector { slot, dim, flags }))
}

impl Expression for Rule {
    fn name(&self) -> &'static str {
        if self.info.known.name == "set" {
            "match"
        } else {
            "target"
        }
    }

    fn title(&self) -> &'static str {
        self.info.known.name
    }

    fn keeps(&self) -> Keeps {
        Keeps::Nothing
    }
    fn write(&self, out: &mut AttributeWriter, _: &Table, _: bool) {
        self.info.write(out);
    }
    fn check(&self, place: &Place) -> Result<()> {
        self.info.validate(place)
    }
    fn run(&self, _: &mut Registers, ctx: &mut Context, _: &Table) -> Verdict {
        let flags = self.options.flags;
        if let Some(first) = &self.first {
            if self.info.known.name == "set" {
                return if first.test(ctx, self.options).is_some() {
                    Verdict::Continue
                } else {
                    Verdict::Break
                };
            }
            first.change(ctx, true, flags, self.timeout);
        }
        if let Some(delete) = &self.delete {
            delete.change(ctx, false, 0, u32::MAX);
        }
        if let Some(skb) = self.map.as_ref().and_then(|s| s.test(ctx, self.options)) {
            if flags & flag::MAP_SKBMARK != 0 {
                ctx.meta.mark = (ctx.meta.mark & !(skb.mark as u32)) ^ (skb.mark >> 32) as u32;
            }
            if flags & flag::MAP_SKBPRIO != 0 {
                ctx.meta.priority = skb.priority;
            }
            if flags & flag::MAP_SKBQUEUE != 0 {
                ctx.meta.queue = Some(skb.queue);
            }
        }
        Verdict::Continue
    }
}
