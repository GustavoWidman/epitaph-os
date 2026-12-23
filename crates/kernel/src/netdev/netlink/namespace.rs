//! The requests about the numbers by which the messages of one network
//! namespace name others, `ip netns set` and `ip netns list-id`. The checks
//! and errors are those of Linux's `net_namespace.c`.

use abi::Errno;
use net::netlink::{kind, netnsa, Attributes, GeneralBody, Header, Message, Writer};

use super::request::{parse, refuse, with, Answer, Asker, Dump, Refused, Result};
use crate::{
    fs::nsfs::NsFile,
    namespace::{Namespace, Net, NetNs, Taken},
    process::{self, Pid},
};

/// `NETNSA_NSID_NOT_ASSIGNED`: a namespace without a number.
const NONE: u32 = u32::MAX;

/// The namespace that `attributes` name by a process in it, in attribute
/// `pid`, or by a descriptor of it, in `fd`.
pub(super) fn named(attributes: &Attributes, pid: u16, fd: u16) -> Result<Option<NetNs>> {
    if let Some(pid) = attributes.u32(pid)? {
        let process = process::find_here(pid as Pid).ok_or(Errno::ESRCH)?;
        return Ok(Some(process.net().ok_or(Errno::ESRCH)?));
    }
    let Some(fd) = attributes.u32(fd)? else {
        return Ok(None);
    };
    let file = process::file(fd as i32)?;
    let file = file.ops_as::<NsFile>().ok_or(Errno::EINVAL)?;
    match file.namespace() {
        Namespace::Net(net) => Ok(Some(net.clone())),
        _ => Err(Errno::EINVAL.into()),
    }
}

/// [`named`] for a request that is about another namespace.
fn peer(attributes: &Attributes) -> Result<Option<NetNs>> {
    named(attributes, netnsa::PID, netnsa::FD).map_err(|refused| Refused {
        why: Some("Peer netns reference is invalid"),
        ..refused
    })
}

pub(super) fn numbered(net: &Net, number: u32) -> Option<NetNs> {
    let mut others = net.numbered().into_iter();
    others.find_map(|(n, other)| (n == number).then_some(other))
}

/// The namespace that `NETNSA_TARGET_NSID` has a request look in, or refuses
/// with `why`.
fn target(
    net: &Net,
    asker: &Asker,
    attributes: &Attributes,
    why: &'static str,
) -> Result<Option<NetNs>> {
    let Some(number) = attributes.u32(netnsa::TARGET)? else {
        return Ok(None);
    };
    match numbered(net, number) {
        None => refuse(Errno::EINVAL, why),
        Some(target) if !asker.rights.over(&target) => refuse(Errno::EACCES, why),
        target => Ok(target),
    }
}

/// Adds the message of a namespace with `number`, and with `current` in the
/// namespace that asks if that is another one.
fn message(writer: &mut Writer, header: Header, number: u32, current: Option<u32>) -> bool {
    let header = with(header, kind::NEW_NAMESPACE);
    writer.message(header, &GeneralBody::default(), |out| {
        out.u32(netnsa::NUMBER, number);
        if let Some(current) = current {
            out.u32(netnsa::CURRENT, current);
        }
    })
}

pub(super) fn get(net: &Net, asker: &Asker, request: &Message, reply: Header) -> Result<Answer> {
    let (_, attributes) = parse::<GeneralBody>(request)?;
    let known = netnsa::NUMBER..=netnsa::TARGET;
    if asker.strict && attributes.iter().any(|(kind, _)| !known.contains(&kind)) {
        let why = "Unsupported attribute in peer netns getid request";
        return refuse(Errno::EINVAL, why);
    }
    let peer = match (peer(&attributes)?, attributes.u32(netnsa::NUMBER)?) {
        (Some(peer), _) => peer,
        (None, Some(number)) => match numbered(net, number) {
            Some(peer) => peer,
            None => return refuse(Errno::ENOENT, "Peer netns reference is invalid"),
        },
        (None, None) => return refuse(Errno::EINVAL, "Peer netns reference is missing"),
    };
    let target = target(net, asker, &attributes, "Target netns reference is invalid")?;
    let number_in = |net: &Net| net.known_number(&peer).unwrap_or(NONE);
    let mut writer = Writer::new(usize::MAX);
    match target {
        None => message(&mut writer, reply, number_in(net), None),
        Some(target) => message(&mut writer, reply, number_in(&target), Some(number_in(net))),
    };
    Ok(Answer::Reply(writer.into_bytes()))
}

/// Gives the namespace that `request` names a number: the one it asks for, or
/// for a negative one the first that is free.
pub(super) fn add(net: &Net, request: &Message) -> Result<()> {
    let (_, attributes) = parse::<GeneralBody>(request)?;
    let Some(number) = attributes.u32(netnsa::NUMBER)? else {
        return refuse(Errno::EINVAL, "nsid is missing");
    };
    let Some(peer) = peer(&attributes)? else {
        return refuse(Errno::EINVAL, "Peer netns reference is missing");
    };
    let number = i32::try_from(number).is_ok().then_some(number);
    match net.give_number(&peer, number) {
        Ok(_) => Ok(()),
        Err(Taken::Has(_)) => {
            let why = "Peer netns already has a nsid assigned";
            refuse(Errno::EEXIST, why)
        }
        Err(Taken::Used) => refuse(Errno::EEXIST, "The specified nsid is already used"),
    }
}

pub(super) fn dump(net: &Net, asker: &Asker, request: &Message, header: Header) -> Result<Dump> {
    let mut other = None;
    if asker.strict {
        let (_, attributes) = parse::<GeneralBody>(request)?;
        if attributes.iter().any(|(kind, _)| kind != netnsa::TARGET) {
            return refuse(Errno::EINVAL, "Unsupported attribute in dump request");
        }
        let why = "Invalid target network namespace id";
        other = target(net, asker, &attributes, why)?;
    }
    let listed = other.as_deref().unwrap_or(net).numbered();
    let numbers = listed.into_iter().map(|(number, peer)| {
        let current = || net.known_number(&peer).unwrap_or(NONE);
        (number, other.is_some().then(current))
    });
    Ok(Dump::new(
        header,
        numbers.collect(),
        |writer, header, &(number, current)| message(writer, header, number, current),
    ))
}
