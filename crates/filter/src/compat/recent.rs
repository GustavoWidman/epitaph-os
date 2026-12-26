//! xt_recent: whether the address of a packet was seen lately. Revision 1
//! added a mask at the end of the struct.

use alloc::sync::Arc;

use abi::Errno;
use net::{hash::Secret, netlink::AttributeWriter};

use super::Info;
use crate::{
    context::{Context, Hook, Origin},
    data::{Registers, Verdict},
    expr::{Build, Expression, Keeps, Place},
    recent::{flag, List, Question},
    ruleset::Table,
    wire::Result,
};

/// `XT_RECENT_NAME_LEN`
const NAME: usize = 200;
/// Rules count fewer packets than this.
const MOST_HITS: u32 = 65536;

pub(super) struct Rule {
    info: Info,
    list: Arc<List>,
    question: Question,
    /// The address is that of the destination.
    destination: bool,
}

impl Rule {
    pub(super) fn parse(info: Info, build: &Build) -> Result<Rule> {
        let fields = info.fields();
        let question = Question {
            seconds: fields.u32(0),
            hits: fields.u32(4),
            flags: fields.u8(8),
            inverted: fields.u8(9) != 0,
        };
        let Question { flags, hits, .. } = question;
        let does = flags & (flag::SET | flag::REMOVE | flag::CHECK | flag::UPDATE);
        let changes = flags & (flag::SET | flag::REMOVE) != 0;
        let counts = question.seconds != 0 || hits != 0 || flags & (flag::TTL | flag::REAP) != 0;
        if flags & !flag::ALL != 0
            || does.count_ones() != 1
            || changes && counts
            || flags & flag::REAP != 0 && question.seconds == 0
            || hits >= MOST_HITS
        {
            return Err(Errno::EINVAL.into());
        }
        let bytes = fields.array::<NAME>(10);
        let end = bytes.iter().position(|&byte| byte == 0);
        let name = &bytes[..end.ok_or(Errno::ENAMETOOLONG)?];
        if matches!(name, b"" | b"." | b"..") || name.contains(&b'/') {
            return Err(Errno::EINVAL.into());
        }
        let mask = match info.revision {
            0 => [0xff; 16],
            _ => fields.array(212),
        };
        let batch = &build.batch;
        let lists = batch.host().recent().ok_or(Errno::ENOENT)?;
        let allowance = batch.allowance().ok_or(Errno::ENOENT)?;
        let half = || u64::from(batch.random()) << 32 | u64::from(batch.random());
        let secret = Secret([half(), half()]);
        let list = lists.open(name, hits, mask, secret, allowance.clone())?;
        Ok(Rule {
            list,
            question,
            destination: fields.u8(210) != 0,
            info,
        })
    }
}

/// The time to live, or hop limit, that the packet came with: a router has
/// taken one off when it leaves.
fn ttl(context: &Context) -> u8 {
    let datagram = &context.datagram;
    let passes = match context.hook {
        Hook::Forward => true,
        Hook::Postrouting => context.origin == Origin::Nobody && context.host.sender().is_none(),
        _ => false,
    };
    datagram.ttl.wrapping_add(passes.into())
}

impl Expression for Rule {
    fn name(&self) -> &'static str {
        "match"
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

    fn run(&self, _: &mut Registers, context: &mut Context, _: &Table) -> Verdict {
        let address = match self.destination {
            true => context.datagram.dst,
            false => context.datagram.src,
        };
        let (ttl, now) = (ttl(context), context.host.now());
        match self.list.ask(&self.question, address, ttl, now) {
            Some(true) => Verdict::Continue,
            Some(false) => Verdict::Break,
            None => Verdict::Drop,
        }
    }
}
