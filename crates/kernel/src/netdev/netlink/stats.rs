//! The counts of a link: in the messages about it, and on their own, as
//! `ip stats` asks for them.

use alloc::vec::Vec;

use abi::Errno;
use net::netlink::{ifla, kind, stats, AttributeWriter, Header, Message, StatsBody, Writer};

use super::{
    link::numbered,
    request::{parse, refuse, with, Answer, Dump, Result},
};
use crate::{
    namespace::Net,
    netdev::config::{Config, Link},
    walk::Walk,
};

/// The fields of `struct rtnl_link_stats64`.
const FIELDS: usize = 25;

fn counts(link: &Link) -> [u64; FIELDS] {
    let stats = link.interface.stats();
    let mut counts = [0; FIELDS];
    counts[..9].copy_from_slice(&[
        stats.rx_packets,
        stats.tx_packets,
        stats.rx_bytes,
        stats.tx_bytes,
        stats.rx_errors,
        stats.tx_errors,
        stats.rx_dropped,
        stats.tx_dropped,
        stats.rx_multicast,
    ]);
    counts
}

fn bytes(counts: &[u64; FIELDS]) -> Vec<u8> {
    counts.iter().flat_map(|c| c.to_ne_bytes()).collect()
}

/// Writes the counts among the attributes of a link, once in 64 bits and
/// once, without the last, in 32.
pub(super) fn describe(out: &mut AttributeWriter, link: &Link) {
    let counts = counts(link);
    out.bytes(ifla::STATS64, &bytes(&counts));
    let words: Vec<u32> = counts[..FIELDS - 1].iter().map(|&c| c as u32).collect();
    out.words(ifla::STATS, &words);
}

/// Writes what `asked` selects of the counts of `link`. There are none but
/// those every link has, and what else is selected is left out, as Linux
/// does for a link without it.
fn message(writer: &mut Writer, header: Header, link: &Link, asked: u32) -> bool {
    let body = StatsBody {
        index: link.index() as i32,
        filter: asked,
        ..StatsBody::default()
    };
    writer.message(with(header, kind::NEW_STATS), &body, |out| {
        if asked & stats::filter(stats::LINK_64) != 0 {
            out.bytes(stats::LINK_64, &bytes(&counts(link)));
        }
    })
}

fn check(request: &Message, strict: bool, is_dump: bool) -> Result<StatsBody> {
    let Ok((body, _)) = parse::<StatsBody>(request) else {
        return refuse(Errno::EINVAL, "Invalid header for stats dump");
    };
    if strict && (body.padding != 0 || is_dump && body.index != 0) {
        let why = "Invalid values in header for stats dump request";
        return refuse(Errno::EINVAL, why);
    }
    if strict && body.filter >= stats::filter(stats::MAX + 1) {
        let why = "Invalid stats requested through filter mask";
        return refuse(Errno::EINVAL, why);
    }
    Ok(body)
}

pub(super) fn get(net: &Net, strict: bool, request: &Message, reply: Header) -> Result<Answer> {
    let body = check(request, strict, false)?;
    let index = u32::try_from(body.index).map_err(|_| Errno::EINVAL)?;
    if index == 0 {
        return Err(Errno::EINVAL.into());
    }
    let config = net.config();
    let link = config.link(index).ok_or(Errno::ENODEV)?;
    if body.filter == 0 {
        return refuse(Errno::EINVAL, "Filter mask must be set for stats get");
    }
    let mut writer = Writer::new(usize::MAX);
    message(&mut writer, reply, link, body.filter);
    Ok(Answer::Reply(writer.into_bytes()))
}

pub(super) fn dump(strict: bool, request: &Message, header: Header) -> Result<Dump> {
    let body = check(request, strict, true)?;
    if body.filter == 0 {
        return refuse(Errno::EINVAL, "Filter mask must be set for stats dump");
    }
    let mut walk = Walk::default();
    let fill = move |_: &Net, config: &Config, writer: &mut Writer, header: Header| {
        Ok(walk.over(numbered(config), Some, |link| {
            message(writer, header, link, body.filter)
        }))
    };
    Ok(Dump::of_config(header, |config| config.link_changes, fill))
}
